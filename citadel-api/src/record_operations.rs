//! Authenticated record encryption, decryption and migration endpoints.
use super::*;

pub(super) async fn encrypt_data(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<EncryptReq>,
) -> impl IntoResponse {
    encrypt_for(state, auth, id, req, CiphertextPurpose::ReplayProtected).await
}

pub(super) async fn encrypt_record(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path((id, record_id)): Path<(String, String)>,
    Json(req): Json<EncryptReq>,
) -> impl IntoResponse {
    encrypt_for(
        state,
        auth,
        id,
        req,
        CiphertextPurpose::StoredRecordV1(&record_id),
    )
    .await
}

async fn encrypt_for(
    state: Shared,
    auth: AuthContext,
    id: String,
    req: EncryptReq,
    purpose: CiphertextPurpose<'_>,
) -> axum::response::Response {
    let key_id = KeyId::new(&id);

    let resolved_domain =
        match authorize_domain_access(&state, &auth, Operation::Encrypt, Some(&key_id)).await {
            Err(response) => return response,
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    // P249: StateEnforcer is ONLY authority (no dual validation)
    let enforcer_result = state.enforcer.read().await.authorize_encrypt(
        &key_id.to_string(),
        resolved_domain.as_deref(),
        None,
    );

    let authz_ctx = match enforcer_result {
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
        // P315/P316: Carry AuthorizedContext through to encrypt_authorized — enforced by construction.
        Ok(ctx) => credential_conditions::bound_context(&auth, ctx),
    };

    // P316: encrypt_authorized atomically consumes the one-shot capability at
    // the keystore execution boundary and rejects expired contexts.
    let aad = citadel_envelope::Aad::raw(req.aad.as_bytes());
    let ctx = citadel_envelope::Context::raw(req.context.as_bytes());
    match state
        .keystore
        .encrypt_authorized_for(&authz_ctx, req.plaintext.as_bytes(), &aad, &ctx, purpose)
        .await
    {
        Ok(blob) => (StatusCode::OK, Json(blob)).into_response(),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("policy") || msg.contains("compliance") {
                (
                    StatusCode::FORBIDDEN,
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

pub(super) async fn decrypt_data(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    body: Bytes,
) -> impl IntoResponse {
    decrypt_for(state, auth, body, CiphertextPurpose::ReplayProtected).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MigrateRecordReq {
    destination_key_id: String,
    blob: EncryptedBlob,
    aad: String,
    context: String,
}

pub(super) async fn migrate_record(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(record_id): Path<String>,
    body: Bytes,
) -> Response {
    let deadline = tokio::time::Instant::now() + DECRYPT_FLOOR;
    let result = migrate_record_inner(&state, &auth, &record_id, &body).await;
    state.timing_dummy.burn();
    tokio::time::sleep_until(deadline).await;
    match result {
        Ok(blob) => Json(blob).into_response(),
        Err(status) => (
            status,
            Json(ApiError {
                error: "operation failed".into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response(),
    }
}

async fn migrate_record_inner(
    state: &Shared,
    auth: &AuthContext,
    record: &str,
    body: &[u8],
) -> Result<EncryptedBlob, StatusCode> {
    if !has_scope(&auth.scopes, &Scope::RecordWrite) || !has_scope(&auth.scopes, &Scope::RecordRead)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let req: MigrateRecordReq =
        serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    for id in [&req.destination_key_id, &req.blob.key_id] {
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let source = KeyId::new(&req.blob.key_id);
    let target = KeyId::new(&req.destination_key_id);
    for (key, op) in [(&source, Operation::Decrypt), (&target, Operation::Encrypt)] {
        authorize_domain_access(state, auth, op, Some(key))
            .await
            .map_err(|r| r.status())?;
    }
    let domain = state
        .keystore
        .resolve_domain_for_key(&source)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if state
        .keystore
        .resolve_domain_for_key(&target)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?
        != domain
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let (reader, writer) = {
        let rules = state.enforcer.read().await;
        (
            rules
                .authorize_decrypt(source.as_str(), Some(domain.as_str()))
                .map_err(|_| StatusCode::FORBIDDEN)?,
            rules
                .authorize_encrypt(target.as_str(), Some(domain.as_str()), None)
                .map_err(|_| StatusCode::FORBIDDEN)?,
        )
    };
    let reader = credential_conditions::bound_context(auth, reader);
    let writer = credential_conditions::bound_context(auth, writer);
    let aad = citadel_envelope::Aad::raw(req.aad.as_bytes());
    let ctx = citadel_envelope::Context::raw(req.context.as_bytes());
    let purpose = CiphertextPurpose::StoredRecordV1(record);
    let plain = state
        .keystore
        .decrypt_authorized_for(&reader, &req.blob, &aad, &ctx, purpose)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let plain = zeroize::Zeroizing::new(plain);
    state
        .keystore
        .encrypt_authorized_for(&writer, &plain, &aad, &ctx, purpose)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)
}

pub(super) async fn decrypt_record(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(record_id): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    decrypt_for(
        state,
        auth,
        body,
        CiphertextPurpose::StoredRecordV1(&record_id),
    )
    .await
}

async fn decrypt_for(
    state: Shared,
    auth: AuthContext,
    body: Bytes,
    purpose: CiphertextPurpose<'_>,
) -> axum::response::Response {
    // Timing-oracle mitigation: every decrypt response — success or failure, any
    // failure reason — takes at least DECRYPT_FLOOR_MS wall-clock time. The dummy
    // burn provides real CPU work on error paths (prevents compiler elision), and
    // the floor clamps both paths to the same observable latency regardless of how
    // much actual work each path did.
    // Release builds on this host put normal successful decrypts around 4.5ms
    // p95, with occasional scheduler spikes. A floor too close to that value is
    // still distinguishable under repeated probes, so keep the public response
    // floor comfortably above the observed success path rather than merely above
    // the fastest error path.
    let response_deadline = tokio::time::Instant::now() + DECRYPT_FLOOR;

    let response = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(body) => decrypt_data_inner(&state, &auth, body, purpose).await,
        Err(_) => {
            state.timing_dummy.burn();
            (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: "operation failed".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
    };

    // Equalize the dominant work count at the public boundary. Normal and
    // cryptographic-failure paths performed one real decrypt above; early exits
    // performed one dummy decrypt inside their branch. One unconditional dummy
    // cycle here makes both categories perform two full cryptographic cycles.
    state.timing_dummy.burn();

    // Register every path against the same absolute Tokio deadline. Computing a
    // relative sleep after the work completed made timer-wheel placement depend
    // slightly on how long that path spent before registering its timer.
    tokio::time::sleep_until(response_deadline).await;

    response
}

async fn decrypt_data_inner(
    state: &Shared,
    auth: &AuthContext,
    body: serde_json::Value,
    purpose: CiphertextPurpose<'_>,
) -> axum::response::Response {
    let req: DecryptReq = match serde_json::from_value(body) {
        Ok(r) => r,
        Err(_) => {
            state.timing_dummy.burn();
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: "operation failed".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
    };

    let key_id = KeyId::new(&req.blob.key_id);

    let admitted_policy = match super::resource_policy::snapshot(state) {
        Ok(policy) => policy,
        Err(_) => {
            state.timing_dummy.burn();
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error":"operation failed","request_id":new_request_id()})),
            )
                .into_response();
        }
    };

    let resolved_domain =
        match authorize_domain_access(state, auth, Operation::Decrypt, Some(&key_id)).await {
            Err(response) => {
                state.timing_dummy.burn();
                return response;
            }
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    let enforcer_result = state
        .enforcer
        .read()
        .await
        .authorize_decrypt(&key_id.to_string(), resolved_domain.as_deref());

    let dec_authz_ctx = match enforcer_result {
        Err(reason) => {
            state.timing_dummy.burn();
            tracing::warn!(key_id = %req.blob.key_id, detail = %reason, "decrypt: authorization denied, returning opaque error");
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: "operation failed".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
        Ok(ctx) => credential_conditions::bound_context(auth, ctx),
    };

    let aad = citadel_envelope::Aad::raw(req.aad.as_bytes());
    let ctx = citadel_envelope::Context::raw(req.context.as_bytes());
    match state
        .keystore
        .decrypt_authorized_for(&dec_authz_ctx, &req.blob, &aad, &ctx, purpose)
        .await
    {
        Ok(pt) => {
            #[cfg(test)]
            pause_for_publication_test().await;
            let authorized =
                authorize_domain_access(state, auth, Operation::Decrypt, Some(&key_id))
                    .await
                    .is_ok();
            let current_policy = super::resource_policy::snapshot(state);
            publish_decrypted(authorized, admitted_policy.as_ref(), current_policy, &pt)
        }
        Err(e) => {
            tracing::warn!(
                key_id  = %req.blob.key_id,
                key_ver = req.blob.key_version,
                detail  = %e,
                "decrypt: returning opaque error to caller"
            );
            (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: "operation failed".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
    }
}

pub(super) fn publish_decrypted(
    authorized: bool,
    admitted: Option<&super::resource_policy::Snapshot>,
    current: Result<Option<super::resource_policy::Snapshot>, Response>,
    plaintext: &[u8],
) -> Response {
    if !authorized
        || !current
            .as_ref()
            .is_ok_and(|policy| super::resource_policy::same_revision(admitted, policy.as_ref()))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError {
                error: "operation failed".into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response();
    }
    Json(serde_json::json!({"plaintext": String::from_utf8_lossy(plaintext)})).into_response()
}

#[cfg(test)]
async fn pause_for_publication_test() {
    let Some(directory) = std::env::var_os("CITADEL_TEST_PUBLICATION_BARRIER") else {
        return;
    };
    let root = std::path::PathBuf::from(directory);
    if root.join("pause").is_file() {
        std::fs::write(root.join("decrypted"), b"ready").unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            while root.join("pause").exists() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("publication rehearsal timed out");
    }
}

#[cfg(test)]
#[test]
#[ignore = "loopback worker for scripts/security/publication_rehearsal.py"]
fn publication_worker() {
    assert!(std::env::var_os("CITADEL_TEST_PUBLICATION_BARRIER").is_some());
    super::main();
}
