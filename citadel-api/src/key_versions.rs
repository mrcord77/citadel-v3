//! Read-only metadata for a native key version. Never serialize the storage version.
use super::{authorize_domain_access, AuthContext, Operation, Shared};
use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use citadel_keystore::{error::KeystoreError, KeyId};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::OnceLock;

// Process-local cursors deliberately expire on restart. No stored key material is used.
static CURSOR_KEY: OnceLock<[u8; 32]> = OnceLock::new();

fn cursor_mac(auth: &AuthContext, key_id: &str, position: &[u8]) -> Hmac<Sha256> {
    let secret = CURSOR_KEY.get_or_init(|| {
        let mut secret = [0; 32];
        getrandom::getrandom(&mut secret).expect("OS randomness unavailable");
        secret
    });
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC key length");
    mac.update(b"citadel/version-list/v1");
    mac.update(&serde_json::to_vec(&(key_id, &auth.key_id, &auth.allowed_domains)).unwrap());
    mac.update(position);
    mac
}

#[derive(Deserialize)]
pub(super) struct ListQuery {
    page_size: Option<usize>,
    page_token: Option<String>,
}

pub(super) async fn list(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(key_id): Path<String>,
    query: Result<Query<ListQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let missing = || {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "version unavailable"})),
        )
            .into_response()
    };
    let invalid = || {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid pagination"})),
        )
            .into_response()
    };
    if key_id.len() != 32
        || !key_id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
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
    let query = match query {
        Ok(Query(query)) => query,
        Err(_) => return invalid(),
    };
    let size = query.page_size.unwrap_or(50);
    if !(1..=100).contains(&size) {
        return invalid();
    }
    let cursor = match query.page_token {
        None => None,
        Some(token) => {
            if token.len() != 80 {
                return invalid();
            }
            let bytes = match hex::decode(token) {
                Ok(bytes) => bytes,
                Err(_) => return invalid(),
            };
            if cursor_mac(&auth, &key_id, &bytes[..8])
                .verify_slice(&bytes[8..])
                .is_err()
            {
                return invalid();
            }
            let after = u32::from_be_bytes(bytes[..4].try_into().unwrap());
            let upper = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
            if after == 0 || after >= upper {
                return invalid();
            }
            Some((after, upper))
        }
    };
    let key = match state.keystore.get(&id).await {
        Ok(key) => key,
        Err(KeystoreError::KeyNotFound(_)) => return missing(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let (after, upper) =
        cursor.unwrap_or((0, key.versions.iter().map(|v| v.version).max().unwrap_or(0)));
    // Storage already loads the full key; retain only one bounded page here.
    let mut versions = std::collections::BTreeMap::new();
    for version in &key.versions {
        if version.version > after && version.version <= upper {
            versions.insert(version.version, version);
            if versions.len() > size + 1 {
                versions.pop_last();
            }
        }
    }
    let more = versions.len() > size;
    if more {
        versions.pop_last();
    }
    let next_page_token = if more {
        let last = *versions.last_key_value().unwrap().0;
        let position = [last.to_be_bytes(), upper.to_be_bytes()].concat();
        let tag = cursor_mac(&auth, &key_id, &position)
            .finalize()
            .into_bytes();
        Some(hex::encode([position.as_slice(), tag.as_slice()].concat()))
    } else {
        None
    };
    let versions: Vec<_> = versions
        .values()
        .map(|v| VersionMetadata {
            key_id: key_id.clone(),
            version: v.version,
            created_at: v.created_at.to_string(),
            current: key.current_version == v.version,
        })
        .collect();
    Json(serde_json::json!({"versions": versions, "next_page_token": next_page_token}))
        .into_response()
}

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
