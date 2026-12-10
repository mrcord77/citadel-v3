//! Read-only metadata for a native key version. Never serialize the storage version.
use super::{authorize_domain_access, AuthContext, Operation, Shared};
use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use citadel_keystore::{error::KeystoreError, KeyId};
use serde::Serialize;

#[derive(Serialize)]
struct VersionMetadata {
    key_id: String,
    version: u32,
    created_at: String,
    current: bool,
}

pub(super) async fn get(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path((key_id, number)): Path<(String, u32)>,
) -> Response {
    let missing = || {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "version unavailable"})),
        )
            .into_response()
    };
    if key_id.len() != 32
        || !key_id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        || number == 0
    {
        return missing();
    }
    let id = KeyId::new(&key_id);
    if let Err(response) =
        authorize_domain_access(&state, &auth, Operation::ReadKey, Some(&id)).await
    {
        return match response.status() {
            StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN => missing(),
            _ => response,
        };
    }
    let key = match state.keystore.get(&id).await {
        Ok(key) => key,
        Err(KeystoreError::KeyNotFound(_)) => return missing(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    match key.versions.iter().find(|v| v.version == number) {
        Some(version) => Json(VersionMetadata {
            key_id,
            version: version.version,
            created_at: version.created_at.to_string(),
            current: key.current_version == number,
        })
        .into_response(),
        None => missing(),
    }
}
