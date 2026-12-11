//! Verify the deployment's operator-configured external connection.
//! No caller-supplied endpoint, token, key reference or protection downgrade.
use super::*;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VerifyRequest {}

async fn current_global(state: &Shared, auth: &AuthContext) -> Result<(), Response> {
    require_global_admin(auth)?;
    if !auth.validity.allows(jiff::Timestamp::now()) {
        return Err(StatusCode::UNAUTHORIZED.into_response());
    }
    let snapshot =
        ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(state))
            .await
            .map_err(IntoResponse::into_response)?;
    let current = snapshot.current_admin(auth).map_err(|response| *response)?;
    require_global_admin(&current)
}

pub(super) async fn verify(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Json(_request): Json<VerifyRequest>,
) -> Response {
    if let Err(response) = current_global(&state, &auth).await {
        return response;
    }
    let Some(provider) = state
        .device_root
        .as_ref()
        .filter(|p| p.provider_name() == "openbao-transit-v1")
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error":"external connection not configured"})),
        )
            .into_response();
    };
    let provider = Arc::clone(provider);
    let worker = Arc::clone(&provider);
    if !matches!(
        tokio::task::spawn_blocking(move || worker.probe()).await,
        Ok(Ok(()))
    ) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error":"external connection unavailable"})),
        )
            .into_response();
    }
    if let Err(response) = current_global(&state, &auth).await {
        return response;
    }
    Json(serde_json::json!({
        "verified":true,
        "provider":provider.provider_name(),
        "identity":provider.identity(),
        "protection":"external-software",
        "hardware_backed":false,
        "non_exportable":true,
        "physical_hardware_validated":false
    }))
    .into_response()
}
