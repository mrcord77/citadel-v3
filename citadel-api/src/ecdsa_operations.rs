//! Sign an explicit SHA-256 or SHA-384 digest with an ECDSA-purpose key.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DigestRequest {
    digest_hex: String,
}

pub(super) async fn sign(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(request): Json<DigestRequest>,
) -> Response {
    if !matches!(request.digest_hex.len(), 64 | 96) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(digest) = hex::decode(request.digest_hex) else {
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
        .authorize_sign(&id, domain.as_deref(), &digest)
    {
        Ok(cap) => cap,
        Err(_) => return StatusCode::FORBIDDEN.into_response(),
    };
    match state.keystore.sign_digest_authorized(&cap, &digest).await {
        Ok(signed) => Json(signed).into_response(),
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":"signing unavailable"})),
        )
            .into_response(),
    }
}
