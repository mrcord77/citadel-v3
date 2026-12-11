// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! HTTP resource limits: ingress rate charging, handler admission, cooperative
//! deadlines and bounded body collection. Router composition owns their order.
//! Authentication owns the separate credential charge; this module never retries.

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use citadel_keystore::{ThreatEvent, ThreatEventKind};
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::Semaphore;

use crate::{new_request_id, ApiError, Shared};

// Bounds active request handlers, not transport connections or response bodies.
pub(super) const MAX_IN_FLIGHT_REQUESTS: usize = 128;
pub(super) const REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
pub(super) const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Bound actual body bytes before endpoint execution, including handlers that
/// do not use a bounded extractor. Authentication and rate checks run first.
pub(super) async fn request_body_middleware(req: Request, next: Next) -> Response {
    // Liveness never consumes an incoming body or waits for its completion.
    if req.uri().path() == "/health" {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    match axum::body::to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(bytes) => {
            next.run(Request::from_parts(parts, axum::body::Body::from(bytes)))
                .await
        }
        Err(error) => {
            use std::error::Error;
            let mut cause: Option<&(dyn Error + 'static)> = Some(&error);
            let mut oversized = false;
            while let Some(error) = cause {
                if error.is::<http_body_util::LengthLimitError>() {
                    oversized = true;
                    break;
                }
                cause = error.source();
            }
            (
                if oversized {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                },
                Json(ApiError {
                    error: if oversized {
                        "request body exceeds 2097152 bytes"
                    } else {
                        "request body could not be read"
                    }
                    .into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
    }
}

pub(super) async fn admission_middleware(
    State(slots): State<Arc<Semaphore>>,
    req: Request,
    next: Next,
) -> Response {
    // Liveness is independent of application saturation.
    if req.uri().path() == "/health" {
        return next.run(req).await;
    }
    let _permit = match slots.try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "1")],
                Json(ApiError {
                    error: "request capacity exhausted".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
    };
    // Cooperative deadline includes body extraction and downstream middleware.
    // Dropping the future cannot undo committed mutations or preempt blocking work.
    // RAII releases capacity on success, error, cancellation, or deadline expiry.
    match tokio::time::timeout(REQUEST_DEADLINE, next.run(req)).await {
        Ok(response) => response,
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(ApiError {
                error: "request deadline exceeded; operation outcome may be unknown".into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response(),
    }
}

pub(super) async fn rate_limit_middleware(
    State(state): State<Shared>,
    addr: Option<ConnectInfo<SocketAddr>>,
    req: Request,
    next: Next,
) -> impl IntoResponse {
    if req.uri().path() == "/health" {
        return next.run(req).await.into_response();
    }
    let ip = addr
        .map(|a| a.0.ip())
        .unwrap_or_else(|| std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));

    // Charge IP and global budgets once, including unauthenticated requests.
    if !state.rate_limiter.check_ingress(ip).await {
        state.keystore.record_threat_event(
            ThreatEvent::new(ThreatEventKind::RapidAccessPattern, 0.3)
                .with_detail(format!("rate limit exceeded: {}", ip)),
        );
        tracing::warn!(ip = %ip, path = %req.uri().path(), "rate limit exceeded");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "1")],
            Json(ApiError {
                error: "rate limit exceeded".into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response();
    }

    next.run(req).await.into_response()
}
