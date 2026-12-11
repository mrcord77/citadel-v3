//! Pure Ed25519 signing of bounded original message bytes.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MessageRequest {
    message_hex: String,
}

pub(super) async fn sign(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(request): Json<MessageRequest>,
) -> Response {
    if request.message_hex.len() > citadel_signer::ed25519::MAX_MESSAGE_BYTES * 2 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(message) = hex::decode(request.message_hex) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let key_id = KeyId::new(&id);
    let domain =
        match authorize_domain_access(&state, &auth, Operation::ReadKey, Some(&key_id)).await {
            Ok(domain) => domain.map(|id| id.to_string()),
            Err(response) => return response,
        };
    let cap = match state
        .enforcer
        .read()
        .await
        .authorize_sign(&id, domain.as_deref(), &message)
    {
        Ok(cap) => cap,
        Err(_) => return StatusCode::FORBIDDEN.into_response(),
    };
    match state.keystore.sign_message_authorized(&cap, &message).await {
        Ok(signed) => Json(signed).into_response(),
        Err(error) if error.0 == "SLH software capacity unavailable" => {
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":"signing unavailable"})),
        )
            .into_response(),
    }
}
