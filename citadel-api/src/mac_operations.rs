//! MAC verification requires its own permission because it uses secret material.
use super::*;
use citadel_keystore::{KeystoreError, MacOutput};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignRequest {
    payload_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VerifyRequest {
    payload_hex: String,
    key_version: u32,
    mac_hex: String,
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"error":message}))).into_response()
}

fn payload(value: &str) -> Result<Vec<u8>, Response> {
    if value.len() > 1024 * 1024 {
        return Err(failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "MAC payload limit exceeded",
        ));
    }
    hex::decode(value).map_err(|_| failure(StatusCode::BAD_REQUEST, "invalid MAC request"))
}

async fn execute(
    state: &Shared,
    auth: &AuthContext,
    key_id: &str,
    message: &[u8],
    verification: Option<(u32, &[u8])>,
) -> Response {
    let missing = || failure(StatusCode::NOT_FOUND, "MAC key unavailable");
    if key_id.len() != 32
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return missing();
    }
    let id = KeyId::new(key_id);
    let domain = match authorize_domain_access(state, auth, Operation::ReadKey, Some(&id)).await {
        Ok(domain) => domain.map(|d| d.to_string()),
        Err(response) => {
            return match response.status() {
                StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN => missing(),
                _ => response,
            }
        }
    };
    let capability = match state.enforcer.read().await.authorize_mac(
        key_id,
        domain.as_deref(),
        message,
        verification,
    ) {
        Ok(capability) => capability,
        Err(_) => return missing(),
    };
    match state.keystore.mac_authorized(&capability, message, verification).await {
        Ok(MacOutput::Tag { version, algorithm, tag }) => Json(serde_json::json!({
            "key_id":key_id, "key_version":version, "algorithm":algorithm, "mac_hex":hex::encode(tag)
        })).into_response(),
        Ok(MacOutput::Verification { version, algorithm, valid }) => Json(serde_json::json!({
            "key_id":key_id, "key_version":version, "algorithm":algorithm, "valid":valid
        })).into_response(),
        Err(KeystoreError::StorageError(_)) => failure(StatusCode::SERVICE_UNAVAILABLE, "MAC custody unavailable"),
        Err(_) => missing(),
    }
}

pub(super) async fn sign(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    request: Result<Json<SignRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(request)) = request else {
        return failure(StatusCode::BAD_REQUEST, "invalid MAC request");
    };
    let message = match payload(&request.payload_hex) {
        Ok(message) => message,
        Err(r) => return r,
    };
    execute(&state, &auth, &id, &message, None).await
}

pub(super) async fn verify(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    request: Result<Json<VerifyRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(request)) = request else {
        return failure(StatusCode::BAD_REQUEST, "invalid MAC request");
    };
    let tag = match hex::decode(&request.mac_hex) {
        Ok(tag) if [28, 32, 48, 64].contains(&tag.len()) && request.key_version > 0 => tag,
        _ => return failure(StatusCode::BAD_REQUEST, "invalid MAC request"),
    };
    let message = match payload(&request.payload_hex) {
        Ok(message) => message,
        Err(r) => return r,
    };
    execute(
        &state,
        &auth,
        &id,
        &message,
        Some((request.key_version, &tag)),
    )
    .await
}
