//! Self-only native-key permission inspection using the live authorization gates.
use super::*;
use std::collections::BTreeSet;

pub(super) const PATH: &str = "/api/v2/kms/keys/:id/test-permissions";

pub(super) fn is_request(path: &str, method: &str) -> bool {
    method == "POST"
        && path
            .strip_prefix("/api/v2/kms/keys/")
            .and_then(|tail| tail.split_once('/'))
            .is_some_and(|(id, action)| !id.is_empty() && action == "test-permissions")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inspection {
    permissions: Vec<Scope>,
}

fn supported(scope: &Scope) -> bool {
    matches!(
        scope,
        Scope::Read
            | Scope::Manage
            | Scope::DataEncrypt
            | Scope::DataDecrypt
            | Scope::Sign
            | Scope::AsymmetricDecrypt
            | Scope::MacSign
            | Scope::MacVerify
            | Scope::RecordRead
            | Scope::RecordWrite
    )
}

fn result(permissions: Vec<&str>) -> Response {
    Json(serde_json::json!({
        "permissions": permissions,
        "basis": "current-credential-domain-resource-policy"
    }))
    .into_response()
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"error": message}))).into_response()
}

pub(super) async fn inspect(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    body: Result<Json<Inspection>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else {
        return failure(StatusCode::BAD_REQUEST, "invalid permission inspection");
    };
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || body.permissions.len() > 10
        || body.permissions.iter().any(|scope| !supported(scope))
        || body
            .permissions
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != body.permissions.len()
    {
        return failure(StatusCode::BAD_REQUEST, "invalid permission inspection");
    }

    // Reopen the authority after body collection even for unbounded API keys.
    // Intersect with the authenticated context so a JWT never gains its backing
    // credential's other scopes or a permission added during this request.
    let snapshot =
        match ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(&state))
            .await
        {
            Ok(snapshot) => snapshot,
            Err(status) => return failure(status, "credential authority unavailable"),
        };
    let now = jiff::Timestamp::now();
    let Some(current) = snapshot
        .keys
        .iter()
        .find(|entry| entry.id == auth.key_id && entry.usable_at(now))
    else {
        return failure(StatusCode::UNAUTHORIZED, "credential inactive");
    };
    if !auth.validity.allows(now) || current.allowed_domains != auth.allowed_domains {
        return failure(StatusCode::FORBIDDEN, "credential conditions changed");
    }
    let id = KeyId::new(id);
    if let Err(response) =
        authorize_domain_access(&state, &auth, Operation::ReadKey, Some(&id)).await
    {
        return match response.status() {
            StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => {
                result(Vec::new())
            }
            _ => response,
        };
    }
    match state.keystore.get(&id).await {
        Ok(_) => {}
        Err(citadel_keystore::KeystoreError::KeyNotFound(_)) => return result(Vec::new()),
        Err(_) => return failure(StatusCode::SERVICE_UNAVAILABLE, "key authority unavailable"),
    }
    let permissions: BTreeSet<_> = body
        .permissions
        .iter()
        .filter(|permission| {
            has_scope(&auth.scopes, permission) && has_scope(&current.scopes, permission)
        })
        .map(Scope::as_str)
        .collect();
    result(permissions.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspection_authentication_exception_matches_only_the_exact_operation() {
        assert!(is_request("/api/v2/kms/keys/key/test-permissions", "POST"));
        for (path, method) in [
            ("/api/v2/kms/keys/key/test-permissions", "GET"),
            ("/api/v2/kms/keys/key/test-permissions/extra", "POST"),
            ("/api/v2/kms/keys//test-permissions", "POST"),
            ("/api/v2/kms/keys/key/sign-message", "POST"),
        ] {
            assert!(!is_request(path, method));
        }
        assert!(!supported(&Scope::Admin));
        assert!(!supported(&Scope::Encrypt));
        assert!(!supported(&Scope::OutboxDeliver));
        assert!(!supported(&Scope::KeyHandle));
    }
}
