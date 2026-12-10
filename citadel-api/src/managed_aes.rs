//! Managed symmetric encryption has a distinct key purpose and ciphertext format.
use super::*;
use citadel_core::SymmetricRequest;
use citadel_keystore::ManagedAesBlob;
use zeroize::Zeroizing;

pub(super) fn configured_limit() -> Result<u64, &'static str> {
    match std::env::var("CITADEL_MANAGED_AES_DEFAULT_MAX_ENCRYPTIONS") {
        Err(std::env::VarError::NotPresent) => Ok(ManagedAesBlob::MAX_ENCRYPTIONS),
        Ok(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|limit| (1..=ManagedAesBlob::MAX_ENCRYPTIONS).contains(limit))
            .ok_or("invalid default AES encryption budget"),
        Err(_) => Err("invalid default AES encryption budget encoding"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EncryptRequest {
    plaintext_hex: String,
    aad_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecryptRequest {
    blob: ManagedAesBlob,
    aad_hex: String,
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"error":message}))).into_response()
}

async fn capability(
    state: &Shared,
    auth: &AuthContext,
    key_id: &str,
    request: SymmetricRequest<'_>,
) -> Result<citadel_core::AuthorizedContext, Response> {
    if key_id.len() != 32
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(failure(StatusCode::NOT_FOUND, "AES key unavailable"));
    }
    let domain =
        authorize_domain_access(state, auth, Operation::ReadKey, Some(&KeyId::new(key_id)))
            .await?
            .map(|d| d.to_string());
    state
        .enforcer
        .read()
        .await
        .authorize_managed_aes(key_id, domain.as_deref(), request)
        .map_err(|_| failure(StatusCode::NOT_FOUND, "AES key unavailable"))
}

pub(super) async fn encrypt(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    request: Result<Json<EncryptRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(request)) = request else {
        return failure(StatusCode::BAD_REQUEST, "invalid AES request");
    };
    if request.plaintext_hex.len() > ManagedAesBlob::MAX_PLAINTEXT_BYTES * 2
        || request.aad_hex.len() > ManagedAesBlob::MAX_AAD_BYTES * 2
    {
        return failure(StatusCode::PAYLOAD_TOO_LARGE, "AES input limit exceeded");
    }
    let plaintext = match hex::decode(&request.plaintext_hex) {
        Ok(plaintext) => Zeroizing::new(plaintext),
        Err(_) => return failure(StatusCode::BAD_REQUEST, "invalid AES request"),
    };
    let aad = match hex::decode(&request.aad_hex) {
        Ok(aad) => aad,
        Err(_) => return failure(StatusCode::BAD_REQUEST, "invalid AES request"),
    };
    let capability = match capability(
        &state,
        &auth,
        &id,
        SymmetricRequest::Encrypt {
            plaintext: &plaintext,
            aad: &aad,
        },
    )
    .await
    {
        Ok(capability) => capability,
        Err(r) => return r,
    };
    match state
        .keystore
        .managed_aes_encrypt_authorized(&capability, &plaintext, &aad)
        .await
    {
        Ok(blob) => Json(blob).into_response(),
        Err(citadel_keystore::KeystoreError::StorageError(_)) => {
            failure(StatusCode::SERVICE_UNAVAILABLE, "AES custody unavailable")
        }
        Err(_) => failure(StatusCode::BAD_REQUEST, "AES encryption rejected"),
    }
}

pub(super) async fn decrypt(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let deadline = tokio::time::Instant::now() + DECRYPT_FLOOR;
    let result = decrypt_inner(&state, &auth, &id, &body).await;
    // Retain the existing response floor at the new public decrypt boundary.
    // This is a mitigation and requires separate timing qualification.
    state.timing_dummy.burn();
    tokio::time::sleep_until(deadline).await;
    match result {
        Ok(plaintext) => {
            Json(serde_json::json!({"plaintext_hex":hex::encode(plaintext.as_slice())}))
                .into_response()
        }
        Err(()) => failure(StatusCode::BAD_REQUEST, "operation failed"),
    }
}

async fn decrypt_inner(
    state: &Shared,
    auth: &AuthContext,
    id: &str,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ()> {
    let request: DecryptRequest = serde_json::from_slice(body).map_err(|_| ())?;
    if request.blob.key_id != id
        || request.aad_hex.len() > ManagedAesBlob::MAX_AAD_BYTES * 2
        || request.blob.nonce_hex.len() != 24
        || request.blob.ciphertext_hex.len() > (ManagedAesBlob::MAX_PLAINTEXT_BYTES + 16) * 2
    {
        return Err(());
    }
    let aad = hex::decode(&request.aad_hex).map_err(|_| ())?;
    let nonce = hex::decode(&request.blob.nonce_hex).map_err(|_| ())?;
    let ciphertext = hex::decode(&request.blob.ciphertext_hex).map_err(|_| ())?;
    let capability = capability(
        state,
        auth,
        id,
        SymmetricRequest::Decrypt {
            version: request.blob.key_version,
            nonce: &nonce,
            ciphertext: &ciphertext,
            aad: &aad,
        },
    )
    .await
    .map_err(|_| ())?;
    state
        .keystore
        .managed_aes_decrypt_authorized(&capability, &request.blob, &aad)
        .await
        .map_err(|_| ())
}
