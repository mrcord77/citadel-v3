//! Native algorithm contracts and version-specific signing public keys.
use super::*;
use sha2::{Digest, Sha256};

/// These IDs describe existing native operations, independently of root custody.
/// Optional provider services have their own capability discovery boundaries.
pub(super) async fn algorithms() -> Json<serde_json::Value> {
    let mut contract = serde_json::json!({
        "scope": "native-keystore",
        "algorithms": [
            {"id":"rsa-decrypt-oaep-3072-sha256","purposes":["asymmetric-decrypt"],"format":"RFC-8017-OAEP",
             "operations":["asymmetric-decrypt","public-key"],"modulus_bits":3072,"oaep_digest":"SHA256","mgf1_digest":"SHA256",
             "label":"empty","ciphertext_bytes":384,"max_plaintext_bytes":318,"public_key_formats":["SubjectPublicKeyInfo-DER","SubjectPublicKeyInfo-PEM"],"generation":true},
            {"id":"rsa-sign-pss-3072-sha256","purposes":["asymmetric-sign"],"format":"RFC-8017-PSS",
             "operations":["sign-digest","public-key"],"modulus_bits":3072,"digest_bytes":32,"mgf1_digest":"SHA256","salt_bytes":32,"signature_bytes":384,
             "public_key_formats":["SubjectPublicKeyInfo-DER","SubjectPublicKeyInfo-PEM"],"generation":true},
            {"id":"rsa-sign-pkcs1-3072-sha256","purposes":["asymmetric-sign"],"format":"RFC-8017-PKCS1-v1_5",
             "operations":["sign-digest","public-key"],"modulus_bits":3072,"digest_bytes":32,"signature_bytes":384,
             "public_key_formats":["SubjectPublicKeyInfo-DER","SubjectPublicKeyInfo-PEM"],"generation":true},
            {"id":"ec-sign-ed25519","purposes":["asymmetric-sign"],"format":"RFC-8032-raw",
             "operations":["sign-message","public-key"],"message_semantics":"pure Ed25519 of exact message bytes, no prehash",
             "max_message_bytes":65536,"signature_bytes":64,"public_key_bytes":32,
             "public_key_formats":["RFC-8032-raw","SubjectPublicKeyInfo-DER","SubjectPublicKeyInfo-PEM"],"generation":true},
            {"id":"ec-sign-p256-sha256","purposes":["asymmetric-sign"],"format":"ASN.1-DER","operations":["sign-digest","public-key"],"digest_bytes":32,"generation":true},
            {"id":"ec-sign-p384-sha384","purposes":["asymmetric-sign"],"format":"ASN.1-DER","operations":["sign-digest","public-key"],"digest_bytes":48,"generation":true},
            {"id":"ec-sign-secp256k1-sha256","purposes":["asymmetric-sign"],"format":"ASN.1-DER","operations":["sign-digest","public-key"],"digest_bytes":32,"generation":true},
            {"id":"aes128-gcm", "purposes":["raw-symmetric-encryption"],"format":"raw-ciphertext-and-tag",
             "operations":["raw-encrypt","raw-decrypt"],"key_bytes":16,"nonce_bytes":12,"tag_bytes":16,
             "nonce_owner":"server","aad_semantics":"exact application bytes","max_plaintext_bytes":65536,
             "requirements":["explicit-version","retained-usage-authority"],"generation":true},
            {"id":"aes256-gcm", "purposes":["managed-symmetric-encryption","raw-symmetric-encryption"], "format":"citadel-managed-aes256gcm-v1",
             "operations":["symmetric-encrypt","symmetric-decrypt","raw-encrypt","raw-decrypt"],
             "raw_format":"raw-ciphertext-and-tag","raw_aad_semantics":"exact application bytes","raw_max_plaintext_bytes":65536,
             "key_bytes":32, "nonce_bytes":12,
             "tag_bytes":16, "nonce_owner":"server", "requirements":["retained-usage-authority"], "generation":true},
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
             "public_key_formats":["FIPS-204-raw","SubjectPublicKeyInfo-DER","SubjectPublicKeyInfo-PEM"],
             "public_key_bytes":1952, "signature_bytes":3309, "generation":true},
            {"id":"ml-dsa-87", "purposes":["asymmetric-sign"],
             "format":"FIPS-204-raw", "operations":["sign","verify","public-key"],
             "message_semantics":"pure ML-DSA, empty context, no prehash",
             "public_key_formats":["FIPS-204-raw","SubjectPublicKeyInfo-DER","SubjectPublicKeyInfo-PEM"],
             "public_key_bytes":2592, "signature_bytes":4627, "generation":true}
        ]
    });
    if cfg!(feature = "slh-signing") {
        contract["algorithms"].as_array_mut().expect("static array").push(serde_json::json!({
            "id":"slh-dsa-sha2-128s", "purposes":["asymmetric-sign"], "format":"FIPS-205-raw",
            "operations":["sign-message","public-key"], "message_semantics":"pure SLH-DSA, fixed empty context, no prehash",
            "max_message_bytes":65536,"public_key_bytes":32,"signature_bytes":7856,
            "public_key_formats":["FIPS-205-raw","SubjectPublicKeyInfo-DER","SubjectPublicKeyInfo-PEM"],
            "software_jobs_per_process":2,"queue":false,"generation":true
        }));
    }
    Json(contract)
}

fn unavailable() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({"error":"public key unavailable"})),
    )
        .into_response()
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Format {
    Raw,
    SpkiDer,
    SpkiPem,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ExportChecksum {
    Crc32c,
}

#[derive(Deserialize)]
pub(super) struct ExportQuery {
    #[serde(default)]
    format: Option<Format>,
    checksum: Option<ExportChecksum>,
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
    let mldsa = meta.key_type.mldsa_algorithm();
    let classical = meta.key_type.ecdsa_algorithm();
    let slh =
        cfg!(feature = "slh-signing") && meta.key_type == citadel_keystore::KeyType::SlhDsaSha2128s;
    let ed25519 = meta.key_type == citadel_keystore::KeyType::Ed25519;
    let rsa_decrypt = meta.key_type == citadel_keystore::KeyType::RsaOaep3072Sha256;
    let rsa_sign = meta.key_type.rsa_sign_algorithm();
    let rsa = rsa_decrypt || rsa_sign.is_some();
    if (mldsa.is_none()
        && classical.is_none()
        && !slh
        && !ed25519
        && !rsa)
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
        Ok(bytes)
            if classical.is_some_and(|algorithm| algorithm.valid_public_der(&bytes))
                || (slh && slh_raw(&bytes).is_some())
                || (ed25519 && citadel_signer::ed25519::raw_public_key(&bytes).is_ok())
                || (rsa && citadel_keystore::keystore::rsa_oaep::valid_public_der(&bytes))
                || mldsa.is_some_and(|algorithm| bytes.len() == algorithm.public_key_bytes()) =>
        {
            bytes
        }
        _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let mut response = serde_json::json!({
        "key_id":key_id, "version":version, "purpose":if rsa_decrypt { "asymmetric-decrypt" } else { "asymmetric-sign" }, "algorithm":if rsa_decrypt { "rsa-decrypt-oaep-3072-sha256" } else if let Some(algorithm) = rsa_sign { algorithm.id() } else if slh { "slh-dsa-sha2-128s" } else if ed25519 { "ec-sign-ed25519" } else { classical.map_or_else(|| mldsa.expect("validated signing type").id(), |alg| alg.id()) }
    });
    let requested = query.format.unwrap_or(if classical.is_some() || rsa {
        Format::SpkiDer
    } else {
        Format::Raw
    });
    let (format, payload) = match requested {
        Format::Raw if classical.is_some() || rsa => {
            return StatusCode::BAD_REQUEST.into_response()
        }
        Format::Raw if slh => {
            let Some(raw) = slh_raw(&bytes) else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            ("FIPS-205-raw", raw)
        }
        Format::Raw if ed25519 => {
            let Ok(raw) = citadel_signer::ed25519::raw_public_key(&bytes) else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            ("RFC-8032-raw", raw.to_vec())
        }
        Format::Raw => ("FIPS-204-raw", bytes),
        Format::SpkiDer | Format::SpkiPem => {
            let der = if classical.is_some() || ed25519 || slh || rsa {
                bytes
            } else {
                let Ok(der) = mldsa
                    .expect("validated signing type")
                    .public_key_spki_der(&bytes)
                else {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                };
                der
            };
            if matches!(requested, Format::SpkiPem) {
                let Ok(pem) =
                    pem_rfc7468::encode_string("PUBLIC KEY", pem_rfc7468::LineEnding::LF, &der)
                else {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                };
                ("SubjectPublicKeyInfo-PEM", pem.into_bytes())
            } else {
                ("SubjectPublicKeyInfo-DER", der)
            }
        }
    };
    response["format"] = format.into();
    response["public_key_bytes"] = payload.len().into();
    response["sha256"] = hex::encode(Sha256::digest(&payload)).into();
    if let Some(ExportChecksum::Crc32c) = query.checksum {
        response["crc32c"] = crc32c::crc32c(&payload).into();
    }
    if matches!(requested, Format::SpkiPem) {
        response["encoding"] = "pem".into();
        response["public_key_pem"] = String::from_utf8(payload).expect("PEM is ASCII").into();
    } else {
        response["encoding"] = "hex".into();
        response["public_key_hex"] = hex::encode(payload).into();
    }
    Json(response).into_response()
}

fn slh_raw(der: &[u8]) -> Option<Vec<u8>> {
    #[cfg(feature = "slh-signing")]
    {
        citadel_signer::slh::raw_public_key(der)
            .ok()
            .map(|raw| raw.to_vec())
    }
    #[cfg(not(feature = "slh-signing"))]
    {
        let _ = der;
        None
    }
}
