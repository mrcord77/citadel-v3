//! Explicit delayed destruction of native leaf versions with separate approval.
use super::*;
use citadel_keystore::{VersionDestruction, VersionDestructionStatus};

const ROUTE: &str = "/api/v2/kms/keys/:id/versions/:version/destruction";

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Schedule {
        operation_id: String,
        expected_revision: u64,
        destroy_at: jiff::Timestamp,
        retention_clearance_id: String,
    },
    Approve {
        operation_id: String,
        scheduled_revision: u64,
        retention_clearance_id: String,
        retained_dependencies_cleared: bool,
    },
    Restore {
        operation_id: String,
        scheduled_revision: u64,
    },
    Execute {
        operation_id: String,
        scheduled_revision: u64,
        retention_clearance_id: String,
        retained_dependencies_cleared: bool,
    },
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"error":message}))).into_response()
}

fn context(
    snapshot: &ApiKeyStore,
    credential: &str,
    scope: Scope,
) -> Result<AuthContext, Response> {
    let entry = snapshot
        .keys
        .iter()
        .find(|entry| entry.id == credential && entry.usable_at(jiff::Timestamp::now()))
        .ok_or_else(|| failure(StatusCode::FORBIDDEN, "destruction identity inactive"))?;
    if !has_scope(&entry.scopes, &scope) {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "destruction identity lacks scope",
        ));
    }
    Ok(AuthContext {
        validity: entry.validity,
        key_id: entry.id.clone(),
        key_name: entry.name.clone(),
        scopes: entry.scopes.clone(),
        allowed_domains: entry.allowed_domains.clone(),
    })
}

async fn access(
    state: &Shared,
    auth: &AuthContext,
    id: &KeyId,
    management: bool,
) -> Result<(), Response> {
    if id.as_str().len() != 32
        || !id
            .as_str()
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(failure(StatusCode::NOT_FOUND, "key unavailable"));
    }
    let operation = if management {
        Operation::DestroyKey
    } else {
        Operation::ReadKey
    };
    let domain = authorize_domain_access(state, auth, operation, Some(id))
        .await?
        .map(|d| d.to_string());
    if management {
        state
            .enforcer
            .read()
            .await
            .authorize_api_request(id.as_str(), domain.as_deref(), ROUTE, "POST")
            .map_err(|_| failure(StatusCode::FORBIDDEN, "key management denied"))?;
    }
    Ok(())
}

async fn admission(
    state: &Shared,
    auth: &AuthContext,
    id: &KeyId,
    management: bool,
) -> Result<(ApiKeyStore, AuthContext), Response> {
    if !cfg!(target_os = "linux")
        || std::env::var("CITADEL_ENABLE_VERSION_DESTRUCTION").as_deref() != Ok("1")
    {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "version destruction disabled",
        ));
    }
    let snapshot =
        ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(state))
            .await
            .map_err(|status| failure(status, "credential authority unavailable"))?;
    let current = context(
        &snapshot,
        &auth.key_id,
        if management {
            Scope::Manage
        } else {
            Scope::Read
        },
    )?;
    access(state, &current, id, management).await?;
    Ok((snapshot, current))
}

pub(super) async fn get(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path((key, version)): Path<(String, u32)>,
) -> Response {
    let id = KeyId::new(&key);
    if let Err(response) = admission(&state, &auth, &id, false).await {
        return response;
    }
    respond(
        key,
        version,
        state.keystore.version_destruction(&id, version).await,
    )
}

fn respond(
    key: String,
    version: u32,
    result: Result<Option<VersionDestruction>, KeystoreError>,
) -> Response {
    match result {
        Ok(job) => Json(serde_json::json!({"key_id":key,"version":version,"destruction":job}))
            .into_response(),
        Err(KeystoreError::KeyNotFound(_)) => failure(StatusCode::NOT_FOUND, "key unavailable"),
        Err(KeystoreError::PolicyViolation(_) | KeystoreError::NotActive(_)) => {
            failure(StatusCode::CONFLICT, "destruction request rejected")
        }
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "destruction unavailable"),
    }
}

pub(super) async fn change(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path((key, version)): Path<(String, u32)>,
    request: Result<Json<Request>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let id = KeyId::new(&key);
    let (snapshot, current) = match admission(&state, &auth, &id, true).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Json(request) = match request {
        Ok(value) => value,
        Err(_) => return failure(StatusCode::BAD_REQUEST, "invalid destruction request"),
    };
    let now = jiff::Timestamp::now();
    let result = match request {
        Request::Schedule {
            operation_id,
            expected_revision,
            destroy_at,
            retention_clearance_id,
        } => {
            state
                .keystore
                .schedule_version_destruction(
                    &id,
                    version,
                    &operation_id,
                    expected_revision,
                    destroy_at,
                    &current.key_id,
                    &retention_clearance_id,
                    now,
                )
                .await
        }
        Request::Restore {
            operation_id,
            scheduled_revision,
        } => {
            state
                .keystore
                .restore_version_destruction(
                    &id,
                    version,
                    &operation_id,
                    scheduled_revision,
                    &current.key_id,
                    now,
                )
                .await
        }
        Request::Approve {
            operation_id,
            scheduled_revision,
            retention_clearance_id,
            retained_dependencies_cleared,
        } => {
            if let Err(response) = clearance(
                &state,
                &snapshot,
                &id,
                version,
                &operation_id,
                scheduled_revision,
                &retention_clearance_id,
                retained_dependencies_cleared,
                false,
            )
            .await
            {
                return response;
            }
            state
                .keystore
                .approve_version_destruction(
                    &id,
                    version,
                    &operation_id,
                    scheduled_revision,
                    &current.key_id,
                    now,
                )
                .await
        }
        Request::Execute {
            operation_id,
            scheduled_revision,
            retention_clearance_id,
            retained_dependencies_cleared,
        } => {
            if let Err(response) = clearance(
                &state,
                &snapshot,
                &id,
                version,
                &operation_id,
                scheduled_revision,
                &retention_clearance_id,
                retained_dependencies_cleared,
                true,
            )
            .await
            {
                return response;
            }
            state
                .keystore
                .execute_version_destruction(
                    &id,
                    version,
                    &operation_id,
                    scheduled_revision,
                    &current.key_id,
                    now,
                )
                .await
        }
    };
    respond(key, version, result.map(Some))
}

#[allow(clippy::too_many_arguments)]
async fn clearance(
    state: &Shared,
    snapshot: &ApiKeyStore,
    id: &KeyId,
    version: u32,
    operation: &str,
    revision: u64,
    clearance_id: &str,
    confirmed: bool,
    execution: bool,
) -> Result<(), Response> {
    let job = state
        .keystore
        .version_destruction(id, version)
        .await
        .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE, "destruction unavailable"))?
        .ok_or_else(|| failure(StatusCode::CONFLICT, "destruction request unavailable"))?;
    if !confirmed
        || job.operation_id != operation
        || job.scheduled_revision != revision
        || job.retention_clearance_id != clearance_id
    {
        return Err(failure(
            StatusCode::CONFLICT,
            "retention clearance rejected",
        ));
    }
    let requester = context(snapshot, &job.requester_key_id, Scope::Manage)?;
    access(state, &requester, id, true).await?;
    if execution {
        let approver = job
            .approver_key_id
            .as_deref()
            .ok_or_else(|| failure(StatusCode::CONFLICT, "separate approval required"))?;
        let current = context(snapshot, approver, Scope::Manage)?;
        access(state, &current, id, true).await?;
        if !matches!(
            job.status,
            VersionDestructionStatus::Approved | VersionDestructionStatus::Destroyed
        ) {
            return Err(failure(
                StatusCode::CONFLICT,
                "destruction request unavailable",
            ));
        }
    }
    Ok(())
}
