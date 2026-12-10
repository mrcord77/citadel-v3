//! Native algorithm contracts and version-specific signing public keys.
use super::*;
use sha2::{Digest, Sha256};

/// These IDs describe existing native operations, independently of root custody.
/// Optional provider services have their own capability discovery boundaries.
pub(super) async fn algorithms() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "scope": "native-keystore",
        "algorithms": [
            {"id":"hmac-sha224", "purposes":["mac"], "format":"raw-28-byte-tag",
             "operations":["mac-sign","mac-verify"], "key_bytes":28, "tag_bytes":28,
             "message_semantics":"HMAC-SHA224 of exact message bytes", "generation":true},
            {"id":"hmac-sha256", "purposes":["mac"], "format":"raw-32-byte-tag",
             "operations":["mac-sign","mac-verify"], "key_bytes":32, "tag_bytes":32,
             "message_semantics":"HMAC-SHA256 of exact message bytes", "generation":true},
            {"id":"hmac-sha384", "purposes":["mac"], "format":"raw-48-byte-tag",
             "operations":["mac-sign","mac-verify"], "key_bytes":48, "tag_bytes":48,
             "message_semantics":"HMAC-SHA384 of exact message bytes", "generation":true},
            {"id":"hmac-sha512", "purposes":["mac"], "format":"raw-64-byte-tag",
             "operations":["mac-sign","mac-verify"], "key_bytes":64, "tag_bytes":64,
             "message_semantics":"HMAC-SHA512 of exact message bytes", "generation":true},
            {"id":"citadel-x25519-mlkem768", "purposes":["envelope-encryption","hierarchy-protection"],
             "format":"citadel-envelope", "operations":["encrypt","decrypt"],
             "nonce_owner":"server", "authentication":"AES-256-GCM", "generation":true},
            {"id":"citadel-p384-mlkem1024", "purposes":["envelope-encryption","hierarchy-protection"],
             "format":"citadel-envelope", "operations":["encrypt","decrypt"],
             "nonce_owner":"server", "authentication":"AES-256-GCM", "generation":true},
            {"id":"ml-dsa-65", "purposes":["asymmetric-sign"],
             "format":"FIPS-204-raw", "operations":["sign","verify","public-key"],
             "message_semantics":"pure ML-DSA, empty context, no prehash",
             "public_key_formats":["FIPS-204-raw","SubjectPublicKeyInfo-DER"],
             "public_key_bytes":1952, "signature_bytes":3309, "generation":true}
        ]
    }))
}

fn unavailable() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({"error":"public key unavailable"})),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
enum Format {
    #[default]
    Raw,
    SpkiDer,
}

#[derive(Deserialize)]
pub(super) struct ExportQuery {
    #[serde(default)]
    format: Format,
}

pub(super) async fn public_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path((key_id, version)): Path<(String, u32)>,
    axum::extract::Query(query): axum::extract::Query<ExportQuery>,
) -> Response {
    if version == 0
        || key_id.len() != 32
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return unavailable();
    }
    let id = KeyId::new(&key_id);
    let domain = match authorize_domain_access(&state, &auth, Operation::ReadKey, Some(&id)).await {
        Ok(domain) => domain.map(|d| d.to_string()),
        Err(response) => {
            return match response.status() {
                StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN => unavailable(),
                _ => response,
            }
        }
    };
    let meta = match state.keystore.get(&id).await {
        Ok(meta) => meta,
        Err(citadel_keystore::error::KeystoreError::KeyNotFound(_)) => return unavailable(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    if meta.key_type != citadel_keystore::KeyType::Signing
        || !matches!(meta.state, KeyState::Active | KeyState::Rotated)
    {
        return unavailable();
    }
    if state
        .enforcer
        .read()
        .await
        .authorize_api_request(
            &key_id,
            domain.as_deref(),
            "/api/v2/kms/keys/:id/versions/:version/public-key",
            "GET",
        )
        .is_err()
    {
        return unavailable();
    }
    let Some(key) = meta.get_version(version) else {
        return unavailable();
    };
    if key.disabled || key.is_destroyed() {
        return unavailable();
    }
    let bytes = match hex::decode(&key.public_key_hex) {
        Ok(bytes) if bytes.len() == 1952 => bytes,
        _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let (format, bytes) = match query.format {
        Format::Raw => ("FIPS-204-raw", bytes),
        Format::SpkiDer => match citadel_signer::dsa::public_key_spki_der(&bytes) {
            Ok(encoded) => ("SubjectPublicKeyInfo-DER", encoded),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        },
    };
    Json(serde_json::json!({
        "key_id":key_id, "version":version, "purpose":"asymmetric-sign",
        "algorithm":"ml-dsa-65", "format":format, "encoding":"hex",
        "public_key_hex":hex::encode(&bytes), "public_key_bytes":bytes.len(),
        "sha256":hex::encode(Sha256::digest(&bytes))
    }))
    .into_response()
}
