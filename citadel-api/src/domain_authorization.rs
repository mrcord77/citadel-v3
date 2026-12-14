// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Domain authorization and global-administrator gates.
//! Authentication, scope checks, list filtering and router assembly remain with callers.

use super::{new_request_id, ApiError, AuthContext, KeyId, Scope, Shared};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use citadel_keystore::KeystoreError;

/// Reject any caller that isn't a global admin. For endpoints whose effect or visibility
/// is system-wide (threat posture, aggregate metrics, policy state, expiry sweeps) rather
/// than domain-local -- `required_scope()` only checks coarse scope (Read/Encrypt/Manage/
/// Admin), never `allowed_domains`, so a domain-scoped key otherwise passes straight
/// through to global state with no further check at all.
pub(super) fn require_global_admin(auth: &AuthContext) -> Result<(), Response> {
    let is_global_admin = auth.allowed_domains.is_none() && auth.scopes.contains(&Scope::Admin);
    if is_global_admin {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(ApiError {
                error: "this endpoint exposes/mutates global state and requires a global admin key"
                    .into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response())
    }
}

// ---------------------------------------------------------------------------
// P233: Central domain authorization gate
// ---------------------------------------------------------------------------

/// Operation types for domain authorization.
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub(super) enum Operation {
    ReadKey,
    ListKeys,
    Encrypt,
    Decrypt,
    CreateRoot,
    CreateDomain,
    CreateKek,
    CreateDek,
    CreateSigningKey, // P377 — audit-correct operation for KeyType::Signing key creation
    CreateMacKey,
    CreateSymmetricKey,
    CreateAsymmetricDecryptKey,
    ActivateKey,
    RotateKey,
    RevokeKey,
    DestroyKey,
}

/// P233: Central domain authorization helper.
///
/// Single enforcement point for all domain-related access control.
/// Prevents scattered checks and ensures no bypass paths.
///
/// Returns:
/// - Ok(None): global admin, no domain restriction
/// - Ok(Some(domain_id)): operation allowed for this domain
/// - Err(response): operation rejected (403 or 400), or authority unavailable (503)
pub(super) async fn authorize_domain_access(
    state: &Shared,
    auth: &AuthContext,
    operation: Operation,
    target_key_id: Option<&KeyId>,
) -> Result<Option<KeyId>, Response> {
    if !auth.validity.allows(jiff::Timestamp::now()) {
        let (status, error) = match operation {
            Operation::Decrypt => (StatusCode::BAD_REQUEST, "operation failed"),
            _ => (StatusCode::FORBIDDEN, "credential validity window closed"),
        };
        return Err((
            status,
            Json(ApiError {
                error: error.into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response());
    }
    if let Err(status) = super::credential_conditions::recheck_request(state, auth).await {
        let (status, error) = match operation {
            Operation::Decrypt => (StatusCode::BAD_REQUEST, "operation failed"),
            _ => (status, "credential authority denied record operation"),
        };
        return Err((
            status,
            Json(ApiError {
                error: error.into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response());
    }
    if let Some(id) = target_key_id {
        super::native_postgres::refresh(state, id).await?;
        let authority = async {
            state
                .collections
                .check_native_execution(&state.keystore, id)
                .await?;
            super::resource_policy::check_key(state, auth, id).await
        }
        .await;
        if let Err(response) = authority {
            if matches!(operation, Operation::Decrypt) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ApiError {
                        error: "operation failed".into(),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response());
            }
            return Err(response);
        }
    }
    // Global admin check: allowed_domains=None + Admin scope
    let is_global_admin = auth.allowed_domains.is_none() && auth.scopes.contains(&Scope::Admin);

    if is_global_admin {
        // Global admin can perform any operation
        return Ok(None);
    }

    // For scoped keys, resolve the target domain
    let target_domain = match operation {
        // Operations that don't require a specific key
        Operation::ListKeys => {
            // List will be filtered by allowed_domains, no rejection here
            return Ok(None);
        }

        // Root/Domain operations require global admin
        Operation::CreateRoot | Operation::CreateDomain => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ApiError {
                    error: "creating Root or Domain requires global admin access".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response());
        }

        // Operations requiring target key
        Operation::ReadKey
        | Operation::Encrypt
        | Operation::Decrypt
        | Operation::CreateKek
        | Operation::CreateDek
        | Operation::CreateSigningKey // P377
        | Operation::CreateMacKey
        | Operation::CreateSymmetricKey
        | Operation::CreateAsymmetricDecryptKey
        | Operation::ActivateKey
        | Operation::RotateKey
        | Operation::RevokeKey
        | Operation::DestroyKey => {
            let key_id = target_key_id.ok_or_else(|| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ApiError {
                        error: "target_key_id required for this operation".into(),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response()
            })?;

            // Resolve domain
            match state.keystore.resolve_domain_for_key(key_id).await {
                Ok(domain) => domain,
                Err(e) => return Err(resolution_failure(operation, e)),
            }
        }
    };

    // Check if scoped key is allowed for this domain
    if let Some(ref allowed) = auth.allowed_domains {
        if !allowed.contains(&target_domain.to_string()) {
            // Log detail for audit
            tracing::warn!(
                api_key = %auth.key_id,
                operation = ?operation,
                target_domain = %target_domain,
                "domain access denied: API key not allowed for this domain"
            );

            // Return opaque error for decrypt (same status+body as crypto failure to
            // prevent oracle), detailed for others
            let (status, error_msg) = match operation {
                Operation::Decrypt => (StatusCode::BAD_REQUEST, "operation failed".to_string()),
                Operation::Encrypt => (
                    StatusCode::FORBIDDEN,
                    format!("access denied for domain {}", target_domain),
                ),
                _ => (
                    StatusCode::FORBIDDEN,
                    format!("API key not allowed for domain {}", target_domain),
                ),
            };

            return Err((
                status,
                Json(ApiError {
                    error: error_msg,
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response());
        }
    }

    Ok(Some(target_domain))
}

fn resolution_failure(operation: Operation, error: KeystoreError) -> Response {
    let unavailable =
        matches!(error, KeystoreError::StorageError(_)) && !matches!(operation, Operation::Decrypt);
    let status = if unavailable {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::BAD_REQUEST
    };
    let message = match (operation, unavailable) {
        (Operation::Decrypt, _) => "operation failed".into(),
        (_, true) => "key authority unavailable".into(),
        (_, false) => format!("cannot resolve domain: {error}"),
    };
    (
        status,
        Json(ApiError {
            error: message,
            request_id: Some(new_request_id()),
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn storage_failure_is_retriable_and_does_not_disclose_storage_detail() {
        let response = resolution_failure(
            Operation::RotateKey,
            KeystoreError::StorageError("private-storage-path".into()),
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "key authority unavailable");
        assert!(!String::from_utf8_lossy(&bytes).contains("private-storage-path"));
    }

    #[tokio::test]
    async fn decrypt_resolution_failure_retains_opaque_status_and_message() {
        for error in [
            KeystoreError::StorageError("private-storage-path".into()),
            KeystoreError::HierarchyViolation("private-hierarchy".into()),
        ] {
            let response = resolution_failure(Operation::Decrypt, error);
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["error"], "operation failed");
        }
    }
}
