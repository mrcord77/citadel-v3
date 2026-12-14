//! Pinned issuer access tokens for domain-scoped native record readers and writers.
use super::{ApiKeyEntry, ApiKeyStore, Scope};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    issuer: String,
    audience: String,
    kid: Option<String>,
    rsa_modulus: Option<String>,
    rsa_exponent: Option<String>,
    jwks: Option<KeySet>,
    workloads: Vec<Binding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeySet {
    keys: Vec<PublicJwk>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicJwk {
    kty: String,
    kid: String,
    n: String,
    e: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
}

impl Config {
    fn decoding_keys(&self) -> Result<HashMap<String, DecodingKey>, &'static str> {
        let mut keys = HashMap::new();
        let mut moduli = std::collections::HashSet::new();
        let mut insert = |kid: &str, n: &str, e: &str| {
            if kid.is_empty() || e != "AQAB" || !(342..=1366).contains(&n.len()) {
                return Err("invalid issuer RSA public key");
            }
            let key = DecodingKey::from_rsa_components(n, e)
                .map_err(|_| "invalid issuer RSA public key")?;
            let jsonwebtoken::DecodingKeyKind::RsaModulusExponent { n: bytes, .. } = key.kind()
            else {
                return Err("invalid issuer RSA public key");
            };
            if !(256..=1024).contains(&bytes.len())
                || bytes[0] == 0
                || (bytes.len() == 256 && bytes[0] < 128)
                || bytes.last().is_none_or(|last| last & 1 == 0)
            {
                return Err("invalid issuer RSA modulus");
            }
            if !moduli.insert(bytes.clone()) || keys.insert(kid.to_owned(), key).is_some() {
                return Err("duplicate issuer signing key or identifier");
            }
            Ok(())
        };
        match (&self.jwks, &self.kid, &self.rsa_modulus, &self.rsa_exponent) {
            (None, Some(kid), Some(n), Some(e)) => insert(kid, n, e)?,
            (Some(set), None, None, None) if !set.keys.is_empty() => {
                for jwk in &set.keys {
                    if jwk.kty != "RSA"
                        || jwk.alg.as_deref().is_some_and(|a| a != "RS256")
                        || jwk.usage.as_deref().is_some_and(|u| u != "sig")
                        || jwk
                            .key_ops
                            .as_ref()
                            .is_some_and(|ops| ops.as_slice() != ["verify"])
                    {
                        return Err("unsupported workload verification JWK");
                    }
                    insert(&jwk.kid, &jwk.n, &jwk.e)?;
                }
            }
            _ => return Err("configure a single issuer key or a nonempty issuer JWK set"),
        }
        Ok(keys)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    sub: String,
    client_id: String,
    credential_id: String,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    client_id: String,
    jti: String,
    exp: u64,
    iat: u64,
    scope: String,
}

pub(super) struct Verifier {
    keys: HashMap<String, DecodingKey>,
    validation: Validation,
    bindings: HashMap<String, Binding>,
}

impl Verifier {
    pub(super) fn configured() -> Result<Option<Self>, &'static str> {
        let value = match std::env::var("CITADEL_WORKLOAD_TRUST_JSON") {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(_) => return Err("invalid workload configuration encoding"),
        };
        if value.len() > 65536 {
            return Err("workload trust configuration too large");
        }
        let config: Config =
            serde_json::from_str(&value).map_err(|_| "invalid workload trust configuration")?;
        if !config.issuer.starts_with("https://")
            || config.issuer.len() <= 8
            || config.audience.is_empty()
            || config.workloads.is_empty()
        {
            return Err("invalid issuer, audience or public key");
        }
        let keys = config.decoding_keys()?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[config.issuer]);
        validation.set_audience(&[config.audience]);
        validation.set_required_spec_claims(&["iss", "aud", "sub", "exp"]);
        validation.validate_nbf = true;
        validation.leeway = 0;
        let mut bindings = HashMap::new();
        let mut identities = std::collections::HashSet::new();
        for binding in config.workloads {
            if binding.sub.is_empty()
                || binding.client_id.is_empty()
                || !binding.credential_id.starts_with("ck_")
                || !identities.insert(binding.credential_id.clone())
                || bindings.insert(binding.sub.clone(), binding).is_some()
            {
                return Err("invalid or duplicate workload binding");
            }
        }
        Ok(Some(Self {
            keys,
            validation,
            bindings,
        }))
    }

    pub(super) fn authenticate(
        &self,
        token: &str,
        store: &ApiKeyStore,
        path: &str,
        method: &str,
    ) -> Option<ApiKeyEntry> {
        let segments: Vec<_> = path.split('/').collect();
        let scope = match (method, segments.as_slice()) {
            ("POST", ["", "api", "v1", "records", _, "decrypt"]) => Some(Scope::RecordRead),
            ("POST", ["", "api", "v1", "keys", _, "records", _, "encrypt"]) => {
                Some(Scope::RecordWrite)
            }
            _ if super::permission_inspection::is_request(path, method) => None,
            _ => return None,
        };
        if token.len() > 8192 || token.bytes().filter(|b| *b == b'.').count() != 2 {
            return None;
        }
        let header = decode_header(token).ok()?;
        if header.alg != Algorithm::RS256
            || header.typ.as_deref() != Some("at+jwt")
            || header.crit.is_some()
            || header.jku.is_some()
            || header.jwk.is_some()
            || header.x5u.is_some()
            || header.x5c.is_some()
            || header.enc.is_some()
            || header.zip.is_some()
            || !header.extras.inner().is_empty()
        {
            return None;
        }
        let key = self.keys.get(header.kid.as_deref()?)?;
        let claims = decode::<Claims>(token, key, &self.validation).ok()?.claims;
        let now: u64 = jiff::Timestamp::now().as_second().try_into().ok()?;
        if claims.jti.is_empty()
            || claims.iat > now
            || claims.exp <= now
            || claims.exp.checked_sub(claims.iat)? > 300
            || scope.as_ref().is_some_and(|scope| {
                !claims
                    .scope
                    .split_ascii_whitespace()
                    .any(|s| s == scope.as_str())
            })
        {
            return None;
        }
        let binding = self.bindings.get(&claims.sub)?;
        if binding.client_id != claims.client_id {
            return None;
        }
        let entry = store.keys.iter().find(|entry| {
            entry.id == binding.credential_id && entry.usable_at(jiff::Timestamp::now())
        })?;
        if entry.allowed_domains.as_ref()?.is_empty()
            || scope
                .as_ref()
                .is_some_and(|scope| !entry.scopes.contains(scope))
            || entry
                .scopes
                .iter()
                .any(|s| !matches!(s, Scope::RecordRead | Scope::RecordWrite))
        {
            return None;
        }
        let mut identity = entry.clone();
        identity.scopes = entry
            .scopes
            .iter()
            .filter(|candidate| {
                scope.as_ref().is_none_or(|scope| *candidate == scope)
                    && claims
                        .scope
                        .split_ascii_whitespace()
                        .any(|s| s == candidate.as_str())
            })
            .cloned()
            .collect();
        if identity.scopes.is_empty() {
            return None;
        }
        identity
            .validity
            .cap_expiry(jiff::Timestamp::from_second(claims.exp.try_into().ok()?).ok()?);
        Some(identity)
    }
}
