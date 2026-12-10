// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Domain authorization and global-administrator gates.
//! Authentication, scope checks, list filtering and router assembly remain with callers.

use super::{ApiError, AuthContext, KeyId, Scope, Shared, new_request_id};
use axum::{Json, http::StatusCode, response::{IntoResponse, Response}};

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
/// - Err(response): operation rejected (403 or 400)
pub(super) async fn authorize_domain_access(
    state: &Shared,
    auth: &AuthContext,
    operation: Operation,
    target_key_id: Option<&KeyId>,
) -> Result<Option<KeyId>, Response> {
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
                Err(e) => {
                    // Return opaque error for decrypt, detailed for others
                    let error_msg = match operation {
                        Operation::Decrypt => "operation failed".to_string(),
                        _ => format!("cannot resolve domain: {}", e),
                    };
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(ApiError {
                            error: error_msg,
                            request_id: Some(new_request_id()),
                        }),
                    )
                        .into_response());
                }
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

