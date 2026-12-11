//! HTTP handlers for native signatures and Citadel assertions.
use super::*;

/// POST /api/keys/:id/sign
///
/// Sign a payload with an ML-DSA-65 signing key.
/// Requires Sign permission (also granted by the legacy Encrypt bundle).
/// The key must be KeyType::Signing and KeyState::Active.
///
/// Request: { "payload_hex": "<hex>", "context": "<optional>" }
/// Response: SignedPayload { key_id, key_version, signature_hex, signed_at }
pub(super) async fn sign_data(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<SignReq>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&id);

    // Decode hex payload FIRST — authorize_sign must bind to the real message bytes,
    // not a placeholder, or the P022 hash check in require_sign_for_payload can never
    // match what sign_authorized() later verifies against.
    let payload = match hex::decode(&req.payload_hex) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: format!("invalid payload_hex: {}", e),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
    };

    // P369: StateEnforcer is the ONLY authority — AuthorizedContext carried through, not discarded.
    // Mirrors encrypt_data exactly. Signing mints trust; raw access must not bypass enforcement.
    let resolved_domain =
        match authorize_domain_access(&state, &auth, Operation::ReadKey, Some(&key_id)).await {
            Err(response) => return response,
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    let authz_ctx = match state.enforcer.read().await.authorize_sign(
        &key_id.to_string(),
        resolved_domain.as_deref(),
        &payload,
    ) {
        Err(reason) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ApiError {
                    error: format!("StateEnforcer denied: {}", reason),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
        Ok(ctx) => ctx,
    };

    // P369: sign_authorized atomically consumes the one-shot capability at the
    // keystore execution boundary. AuthorizedContext is carried through intact.
    // Raw sign() is pub(crate) and unreachable from here.
    match state.keystore.sign_authorized(&authz_ctx, &payload).await {
        Ok(signed) => (StatusCode::OK, Json(signed)).into_response(),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("StateEnforcer") || msg.contains("revoked") || msg.contains("Active") {
                (
                    StatusCode::FORBIDDEN,
                    Json(ApiError {
                        error: msg,
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response()
            } else if msg.contains("KeyType") || msg.contains("Signing") {
                (
                    StatusCode::BAD_REQUEST,
                    Json(ApiError {
                        error: msg,
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response()
            } else {
                err(msg).into_response()
            }
        }
    }
}

/// POST /api/verify
///
/// Verify an ML-DSA-65 signature.
/// Requires Scope::Read (verification uses public key only — no secret material).
/// Stateless — can be called with any key version (Active or Rotated).
///
/// Request: { "key_id": "...", "key_version": 1, "payload_hex": "...", "signature_hex": "..." }
/// Response: { "valid": true/false, "key_id": "...", "key_version": 1 }
pub(super) async fn verify_signature_handler(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P374: domain separation for public-key reads
    Json(req): Json<VerifyReq>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&req.key_id);

    let _meta = match lookup_readable_key_or_deny(&state, &auth, &key_id).await {
        Ok(m) => m,
        Err(resp) => return resp,
    };

    // Decode hex payload
    let payload = match hex::decode(&req.payload_hex) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: format!("invalid payload_hex: {}", e),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
    };

    let signed_payload = SignedPayload {
        key_id: req.key_id.clone(),
        key_version: req.key_version,
        signature_hex: req.signature_hex.clone(),
        signed_at: jiff::Timestamp::now(),
    };

    match state
        .keystore
        .verify_signature(&key_id, &payload, &signed_payload)
        .await
    {
        Ok(valid) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "valid": valid,
                "key_id": req.key_id,
                "key_version": req.key_version,
            })),
        )
            .into_response(),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("not found") {
                (
                    StatusCode::NOT_FOUND,
                    Json(ApiError {
                        error: msg,
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response()
            } else {
                (
                    StatusCode::BAD_REQUEST,
                    Json(ApiError {
                        error: msg,
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response()
            }
        }
    }
}

/// GET /api/keys/:id/verifying-key
///
/// Return the ML-DSA-65 verifying key for a signing key.
/// Requires Scope::Read.
///
/// The verifying key can be distributed to any service that needs to verify
/// signatures without a Citadel round-trip (stateless verification).
pub(super) async fn get_verifying_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P374+P383: domain separation for key metadata reads
    Path(id): Path<String>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&id);

    match lookup_readable_key_or_deny(&state, &auth, &key_id).await {
        Ok(meta) => {
            if meta.key_type.mldsa_algorithm().is_none() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ApiError {
                        error: format!(
                            "key {} is type {} — verifying-key only available for Signing keys",
                            id, meta.key_type
                        ),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response();
            }
            if let Some(kv) = meta.current_key_version() {
                // Return hex-encoded verifying key
                let vk_hex = &kv.public_key_hex;
                let vk_bytes = match hex::decode(vk_hex) {
                    Ok(b) => b,
                    Err(e) => return err(format!("decode verifying key: {}", e)).into_response(),
                };
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "key_id": id,
                        "key_version": kv.version,
                        "key_type": format!("{}", meta.key_type),
                        "state": format!("{}", meta.state),
                        "verifying_key_hex": vk_hex,
                        "verifying_key_bytes": vk_bytes.len(),
                        "suite": meta.key_type.mldsa_algorithm().expect("validated signing type").id(),
                    })),
                )
                    .into_response()
            } else {
                err("no current key version").into_response()
            }
        }
        Err(resp) => resp,
    }
}

// ---------------------------------------------------------------------------
// P373 — CNA Assertion routes (/api/assertions/issue, /api/assertions/verify)
// ---------------------------------------------------------------------------

/// POST /api/assertions/issue
///
/// Issue a Citadel Native Assertion (post-quantum JWT replacement).
/// Requires Sign permission (also granted by the legacy Encrypt bundle).
///
/// Flow:
///   1. Authorize sign via StateEnforcer (AuthorizedContext carried through)
///   2. Validate capability token
///   3. Unwrap seed via sign_authorized path → sign canonical CNA payload
///   4. Return CitadelAssertion JSON
///
/// Request: AssertionIssueReq
/// Response: CitadelAssertion (complete JSON, ready to verify offline)
pub(super) async fn issue_assertion(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<AssertionIssueReq>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&req.signing_key_id);

    let resolved_domain =
        match authorize_domain_access(&state, &auth, Operation::ReadKey, Some(&key_id)).await {
            Err(response) => return response,
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    // Fetch key metadata to get key version for assertion
    let meta = match state.keystore.get(&key_id).await {
        Ok(m) => m,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(ApiError {
                    error: e.to_string(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
    };

    if meta.key_type != citadel_keystore::KeyType::Signing {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError {
                error: format!(
                    "key {} is type {} — assertion issue requires a Signing key",
                    req.signing_key_id, meta.key_type
                ),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response();
    }

    let key_version = meta.current_version;

    // P382: Build unsigned assertion via CitadelAssertion::build_unsigned() —
    // signature_hex is String::new() (visibly unsigned, not null-key-signed).
    // No fake seed used. If signature attachment fails, verify() fails immediately.
    let unsigned = match CitadelAssertion::build_unsigned(
        req.signing_key_id.clone(),
        key_version,
        req.public_claims.clone(),
        req.ttl_secs,
        req.sealed_claims_hex.clone(),
        req.sealed_claims_key_id.clone(),
        req.sealed_claims_key_version,
    ) {
        Ok(a) => a,
        Err(e) => return err(e.to_string()).into_response(),
    };

    // Get canonical signing input (all fields except signature_hex)
    let signing_input = match unsigned.canonical_signing_input() {
        Ok(b) => b,
        Err(e) => return err(e.to_string()).into_response(),
    };

    // StateEnforcer gate — carried through, not discarded. Bound to the REAL signing
    // input (not a placeholder), so require_sign_for_payload's hash check downstream
    // in sign_authorized() actually verifies something.
    let authz_ctx = match state.enforcer.read().await.authorize_sign(
        &key_id.to_string(),
        resolved_domain.as_deref(),
        &signing_input,
    ) {
        Err(reason) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ApiError {
                    error: format!("StateEnforcer denied: {}", reason),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
        Ok(ctx) => ctx,
    };

    // sign_authorized — AuthorizedContext carried to keystore boundary (P369 + P378)
    let signed_payload = match state
        .keystore
        .sign_authorized_for_version(&authz_ctx, &signing_input, key_version)
        .await
    {
        Ok(sp) => sp,
        Err(e) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ApiError {
                    error: e.to_string(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
    };

    // Attach real signature — assertion is now fully signed
    let mut assertion = unsigned;
    assertion.signature_hex = signed_payload.signature_hex;

    (StatusCode::OK, Json(assertion)).into_response()
}

/// POST /api/assertions/verify
///
/// Verify a Citadel Native Assertion.
/// Requires Scope::Read (uses public verifying key only — no secret material).
/// Stateless: verifying key fetched from keystore, verification done locally.
///
/// Response: { "valid": bool, "claims": { ... }, "assertion_id": "...", "expires_at": ... }
pub(super) async fn verify_assertion(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<AssertionVerifyReq>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&req.signing_key_id);

    let meta = match lookup_readable_key_or_deny(&state, &auth, &key_id).await {
        Ok(m) => m,
        Err(resp) => return resp,
    };

    if req.assertion.signing_key_id != req.signing_key_id
        || meta.key_type != citadel_keystore::KeyType::Signing
        || !matches!(meta.state, KeyState::Active | KeyState::Rotated)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error":"assertion signing key unavailable or mismatched"})),
        )
            .into_response();
    }
    // Historical assertions select their declared eligible public key version.
    let kv = match meta.get_version(req.assertion.signing_key_version) {
        Some(kv) => kv,
        None => return err("assertion key version unavailable").into_response(),
    };

    let vk_bytes = match hex::decode(&kv.public_key_hex) {
        Ok(b) => b,
        Err(e) => return err(format!("decode verifying key: {}", e)).into_response(),
    };

    if kv.disabled || kv.is_destroyed() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error":"key version unavailable"})),
        )
            .into_response();
    }
    // Verify the assertion (stateless — no secret material accessed)
    match req.assertion.verify(&vk_bytes) {
        Ok(claims) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "valid": true,
                "public_claims": claims.public_claims,
                "assertion_id": claims.assertion_id,
                "signing_key_id": claims.signing_key_id,
                "signing_key_version": claims.signing_key_version,
                "expires_at": claims.expires_at.as_second(),
                "has_sealed_claims": claims.has_sealed_claims,
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "valid": false,
                "error": e.to_string(),
            })),
        )
            .into_response(),
    }
}
