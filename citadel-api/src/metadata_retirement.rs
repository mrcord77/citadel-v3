//! Conservative native metadata retirement and declared retention references.
use super::*;
use citadel_keystore::retirement::{RetentionChange, RetentionInventory};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RetireRequest {
    operation_id: String,
    expected_revision: u64,
    inventory_revision: u64,
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"error":message}))).into_response()
}

fn error(error: KeystoreError) -> Response {
    match error {
        KeystoreError::KeyNotFound(_) => failure(StatusCode::NOT_FOUND, "key unavailable"),
        KeystoreError::PolicyViolation(_) | KeystoreError::NotActive(_) => failure(
            StatusCode::CONFLICT,
            "retention or retirement gate rejected",
        ),
        _ => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "retention authority unavailable",
        ),
    }
}

async fn admission(
    state: &Shared,
    previous: &AuthContext,
    key: &str,
    write: bool,
) -> Result<(KeyId, AuthContext), Response> {
    if write
        && (!cfg!(target_os = "linux")
            || std::env::var("CITADEL_ENABLE_METADATA_RETIREMENT").as_deref() != Ok("1"))
    {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "metadata retirement disabled",
        ));
    }
    if key.len() != 32
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(failure(StatusCode::NOT_FOUND, "key unavailable"));
    }
    let snapshot =
        ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(state))
            .await
            .map_err(|status| failure(status, "credential authority unavailable"))?;
    let entry = snapshot
        .keys
        .iter()
        .find(|entry| entry.id == previous.key_id && entry.usable_at(jiff::Timestamp::now()))
        .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, "credential inactive"))?;
    if !has_scope(
        &entry.scopes,
        &if write { Scope::Manage } else { Scope::Read },
    ) {
        return Err(failure(StatusCode::FORBIDDEN, "insufficient scope"));
    }
    let current = AuthContext {
        validity: entry.validity,
        key_id: entry.id.clone(),
        key_name: entry.name.clone(),
        scopes: entry.scopes.clone(),
        allowed_domains: entry.allowed_domains.clone(),
    };
    let id = KeyId::new(key);
    // Terminal metadata management uses current credential/domain authority.
    // The destroyed key cannot pass a cryptographic active-key authorization.
    authorize_domain_access(
        state,
        &current,
        if write {
            Operation::DestroyKey
        } else {
            Operation::ReadKey
        },
        Some(&id),
    )
    .await
    .map_err(|response| {
        if response.status().is_server_error() {
            response
        } else {
            failure(StatusCode::NOT_FOUND, "key unavailable")
        }
    })?;
    Ok((id, current))
}

pub(super) async fn get_inventory(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(key): Path<String>,
) -> Response {
    let (id, _) = match admission(&state, &auth, &key, false).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    inventory_response(key, state.keystore.retention_inventory(&id).await)
}

fn inventory_response(
    key: String,
    result: Result<Option<RetentionInventory>, KeystoreError>,
) -> Response {
    match result {
        Ok(inventory) => {
            Json(serde_json::json!({"key_id":key,"inventory":inventory})).into_response()
        }
        Err(problem) => error(problem),
    }
}

pub(super) async fn change_inventory(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(key): Path<String>,
    body: Result<Json<RetentionChange>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let (id, current) = match admission(&state, &auth, &key, true).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Json(change) = match body {
        Ok(value) => value,
        Err(_) => return failure(StatusCode::BAD_REQUEST, "invalid retention request"),
    };
    inventory_response(
        key,
        state
            .keystore
            .change_retention_inventory(&id, &change, &current.key_id)
            .await
            .map(Some),
    )
}

pub(super) async fn get_retirement(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(key): Path<String>,
) -> Response {
    let (id, _) = match admission(&state, &auth, &key, false).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state.keystore.get(&id).await {
        Ok(metadata) => Json(serde_json::json!({"key_id":key,"state":metadata.state,"primary_revision":metadata.primary_revision,
            "retirement":metadata.retirement})).into_response(),
        Err(problem) => error(problem),
    }
}

pub(super) async fn retire(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(key): Path<String>,
    body: Result<Json<RetireRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let (id, current) = match admission(&state, &auth, &key, true).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Json(request) = match body {
        Ok(value) => value,
        Err(_) => return failure(StatusCode::BAD_REQUEST, "invalid retirement request"),
    };
    match state.collections.retire_unbound(&state.keystore, &id, &request.operation_id, request.expected_revision,
        request.inventory_revision, &current.key_id).await
    {
        Ok(receipt) => Json(serde_json::json!({"key_id":key,"state":"Destroyed","primary_revision":receipt.result_primary_revision,
            "retirement":receipt})).into_response(),
        Err(problem) => error(problem),
    }
}
