// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! HTTP credential authentication, admission and required audit health checks.
use super::*;

/// Status polling is nonblocking: a contended healthy audit lock is temporary
/// unavailability, rather than evidence of a failed append. Other endpoints keep
/// their existing opaque failure behavior.
fn audit_availability_message(kind: std::io::ErrorKind, polling_creation: bool) -> &'static str {
    if polling_creation && kind == std::io::ErrorKind::WouldBlock {
        "audit persistence busy; retry status polling"
    } else {
        "audit persistence unavailable; operator recovery required"
    }
}

/// Report audit storage failures explicitly and withhold successful responses
/// (including decrypted plaintext) when an audit append failed during the request.
pub(super) async fn audit_health_middleware(
    State(state): State<Shared>,
    request: Request,
    next: Next,
) -> Response {
    fn unavailable(error: std::io::Error, polling_creation: bool) -> Response {
        if error.kind() != std::io::ErrorKind::WouldBlock {
            tracing::error!(%error, "audit persistence unavailable; request failed");
        }
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiError {
                error: audit_availability_message(error.kind(), polling_creation).into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response()
    }
    let polling_creation = matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) && request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .is_some_and(|path| path.as_str() == collections::KEY_CREATION_STATUS_PATH);
    let check_health = || {
        if polling_creation {
            state.keystore.poll_audit_health()
        } else {
            state.keystore.audit_health()
        }
    };
    if let Err(error) = check_health() {
        return unavailable(error, polling_creation);
    }
    let response = next.run(request).await;
    if let Err(error) = check_health() {
        return unavailable(error, polling_creation);
    }
    response
}

// ---------------------------------------------------------------------------
// Authentication middleware
// ---------------------------------------------------------------------------

pub(super) async fn auth_middleware(
    State(state): State<Shared>,
    addr: Option<ConnectInfo<SocketAddr>>,
    mut req: Request,
    next: Next,
) -> impl IntoResponse {
    let addr = addr
        .map(|a| a.0)
        .unwrap_or_else(|| "127.0.0.1:0".parse().unwrap());
    let path = req.uri().path().to_string();
    let method = req.method().to_string();

    let required = required_scope(&path, &method);
    if required.is_none() {
        return next.run(req).await.into_response();
    }
    let required =
        required.expect("required_scope returned None after is_none check — logic error");

    // Revocation handlers enforce authority-specific requirements during an outage.
    let key_revoke =
        method == "POST" && path.starts_with("/api/keys/") && path.ends_with("/revoke");
    let credential_revoke = method == "DELETE"
        && path.starts_with("/api/auth/keys/")
        && credential_revocations(&state).is_some();
    if !path.starts_with("/api/v1/revocations/")
        && !key_revoke
        && !credential_revoke
        && !history_available(&state).await
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let store =
        match ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(&state))
            .await
        {
            Ok(store) => store,
            Err(status) => return status.into_response(),
        };
    if store.keys.is_empty() {
        // No API keys configured — fail closed.
        // Operators must set CITADEL_API_KEY_HASH before the server accepts requests.
        tracing::error!(
            path = %path,
            "CITADEL_API_KEY_HASH is not configured. \
             Set CITADEL_API_KEY_HASH to an HMAC-SHA256 hex hash of your API key."
        );
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiError {
                error: "Server is not configured: no API keys are registered. \
                        Set CITADEL_API_KEY_HASH and restart."
                    .into(),
                request_id: None,
            }),
        )
            .into_response();
    }

    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    match auth_header {
        Some(val) if val.starts_with("Bearer ") => {
            let provided = &val[7..];
            let provided_hash = match credential_hash(&state, provided).await {
                Ok(value) => value,
                Err(status) => return status.into_response(),
            };

            let credential = store.authenticate(&provided_hash);
            #[cfg(feature = "workload-tokens")]
            let workload = if credential.is_none() {
                state
                    .workload_verifier
                    .as_ref()
                    .and_then(|v| v.authenticate(provided, &store, &path, &method))
            } else {
                None
            };
            #[cfg(feature = "workload-tokens")]
            let credential = credential.or(workload.as_ref());
            match credential {
                Some(entry) => {
                    if !entry.validity.is_unbounded()
                        && !credential_conditions::supports_path(&path, &method)
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(ApiError { error: "conditional credential requires a supported native record operation".into(), request_id: Some(new_request_id()) }),
                        ).into_response();
                    }
                    // Ingress already charged IP/global budgets; charge only this credential.
                    if !state.rate_limiter.check_credential(&entry.id).await {
                        tracing::warn!(
                            ip = %addr.ip(),
                            key_id = %entry.id,
                            "credential rate limit exceeded"
                        );
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            [(header::RETRY_AFTER, "1")],
                            Json(ApiError {
                                error: "rate limit exceeded for this API key or system capacity reached".into(),
                                request_id: Some(new_request_id()),
                            }),
                        )
                            .into_response();
                    }

                    if !super::permission_inspection::is_request(&path, &method)
                        && !has_scope(&entry.scopes, &required)
                    {
                        tracing::warn!(
                            ip = %addr.ip(), key_id = %entry.id,
                            required = %required.as_str(),
                            "insufficient scope"
                        );
                        return (
                            StatusCode::FORBIDDEN,
                            Json(ApiError {
                                error: format!(
                                    "insufficient scope: requires '{}' permission",
                                    required.as_str()
                                ),
                                request_id: Some(new_request_id()),
                            }),
                        )
                            .into_response();
                    }

                    let ctx = AuthContext {
                        validity: entry.validity,
                        key_id: entry.id.clone(),
                        key_name: entry.name.clone(),
                        scopes: entry.scopes.clone(),
                        allowed_domains: entry.allowed_domains.clone(), // P222/P223
                    };
                    let key_id = entry.id.clone();
                    drop(store);

                    // Hold across body collection and endpoint execution. Dropping
                    // this future (including the outer deadline) returns capacity.
                    let _tenant_permit = match state.tenant_admission.acquire(&key_id, &required) {
                        Ok(permit) => permit,
                        Err(tenant_admission::Denied::Unassigned) => {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(ApiError {
                                    error: "credential has no tenant admission assignment".into(),
                                    request_id: Some(new_request_id()),
                                }),
                            )
                                .into_response()
                        }
                        Err(tenant_admission::Denied::Busy) => {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                [(header::RETRY_AFTER, "1")],
                                Json(ApiError {
                                    error: "tenant active request capacity exhausted".into(),
                                    request_id: Some(new_request_id()),
                                }),
                            )
                                .into_response()
                        }
                    };
                    let Some(_credential_permit) = state.credential_admission.try_acquire(&key_id)
                    else {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            [(header::RETRY_AFTER, "1")],
                            Json(ApiError {
                                error: "active request capacity exhausted for this API key".into(),
                                request_id: Some(new_request_id()),
                            }),
                        )
                            .into_response();
                    };

                    if let Err(denial) = state.tenant_windows.charge(&key_id) {
                        let (status, message) = match denial {
                            tenant_windows::Denied::Unassigned => (
                                StatusCode::FORBIDDEN,
                                "credential has no shared tenant window assignment",
                            ),
                            tenant_windows::Denied::Exhausted => (
                                StatusCode::TOO_MANY_REQUESTS,
                                "shared tenant request window exhausted",
                            ),
                            tenant_windows::Denied::Unavailable => (
                                StatusCode::SERVICE_UNAVAILABLE,
                                "shared tenant window authority unavailable",
                            ),
                        };
                        return (
                            status,
                            Json(ApiError {
                                error: message.into(),
                                request_id: Some(new_request_id()),
                            }),
                        )
                            .into_response();
                    }

                    let _ = state
                        .usage_writer
                        .try_send((key_id, jiff::Timestamp::now()));

                    req.extensions_mut().insert(ctx);
                    next.run(req).await.into_response()
                }
                None => {
                    drop(store);
                    state.keystore.record_threat_event(
                        ThreatEvent::new(ThreatEventKind::AuthFailure, 0.5)
                            .with_detail(format!("invalid API key from {}", addr.ip())),
                    );
                    // P158: write auth failure to tamper-evident audit chain.
                    state.keystore.record_audit_event(
                        citadel_keystore::audit::AuditAction::AuthFailed {
                            reason: format!("invalid API key from {}", addr.ip()),
                            key_id_attempted: None,
                        },
                    );
                    tracing::warn!(ip = %addr.ip(), path = %path, "invalid API key");
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(ApiError {
                            error: "authentication failed".into(),
                            request_id: Some(new_request_id()),
                        }),
                    )
                        .into_response()
                }
            }
        }
        _ => {
            drop(store);
            state
                .keystore
                .record_audit_event(citadel_keystore::audit::AuditAction::AuthFailed {
                    reason: format!(
                        "missing or malformed authorization header from {}",
                        addr.ip()
                    ),
                    key_id_attempted: None,
                });
            (
                StatusCode::UNAUTHORIZED,
                Json(ApiError {
                    error: "missing Authorization header (use: Bearer <api-key>)".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod audit_availability_tests {
    use super::audit_availability_message;
    use std::io::ErrorKind;

    #[test]
    fn only_busy_creation_status_is_retryable() {
        assert_eq!(
            audit_availability_message(ErrorKind::WouldBlock, true),
            "audit persistence busy; retry status polling"
        );
        for kind in [
            ErrorKind::Other,
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidData,
        ] {
            assert_eq!(
                audit_availability_message(kind, true),
                "audit persistence unavailable; operator recovery required"
            );
        }
        assert_eq!(
            audit_availability_message(ErrorKind::WouldBlock, false),
            "audit persistence unavailable; operator recovery required"
        );
    }
}
