//! External-sender RSA-OAEP decryption with opaque failures and bounded input.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    key_version: u32,
    ciphertext_hex: String,
}

pub(super) async fn decrypt(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let deadline = tokio::time::Instant::now() + DECRYPT_FLOOR;
    let result = inner(&state, &auth, &id, &body).await;
    state.timing_dummy.burn();
    tokio::time::sleep_until(deadline).await;
    match result {
        Ok(plaintext) => {
            Json(serde_json::json!({"plaintext_hex":hex::encode(&*plaintext)})).into_response()
        }
        Err(()) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":"operation failed"})),
        )
            .into_response(),
    }
}

async fn inner(
    state: &Shared,
    auth: &AuthContext,
    id: &str,
    body: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, ()> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(());
    }
    let request: Request = serde_json::from_slice(body).map_err(|_| ())?;
    if request.key_version == 0 || request.ciphertext_hex.len() != 768 {
        return Err(());
    }
    let ciphertext = hex::decode(request.ciphertext_hex).map_err(|_| ())?;
    let domain = authorize_domain_access(state, auth, Operation::ReadKey, Some(&KeyId::new(id)))
        .await
        .map_err(|_| ())?
        .map(|d| d.to_string());
    let cap = state
        .enforcer
        .read()
        .await
        .authorize_rsa_oaep(id, domain.as_deref(), request.key_version, &ciphertext)
        .map_err(|_| ())?;
    state
        .keystore
        .rsa_oaep_decrypt_authorized(&cap, request.key_version, &ciphertext)
        .await
        .map_err(|_| ())
}
