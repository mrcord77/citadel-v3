//! Credential administration, delegation limits and caller identity.
use super::*;

/// Action types for API-key administration.
#[derive(Debug)]
pub(super) enum ApiKeyAction {
    CreateApiKey {
        scopes: Vec<Scope>,
        allowed_domains: Option<Vec<String>>,
    },
    ListApiKeys,
    RevokeApiKey {
        target_key: ApiKeyEntry,
    },
}

/// P240: Central authorization helper for API-key admin operations.
///
/// Enforces domain boundaries for API-key administration routes.
/// Global admin can perform all actions; scoped admin has restrictions.
///
/// Returns Ok(()) if authorized, Err(response) if denied.
pub(super) fn authorize_api_key_admin_action(
    auth: &AuthContext,
    action: ApiKeyAction,
) -> Result<(), Response> {
    // Global admin check
    let is_global_admin = auth.allowed_domains.is_none() && auth.scopes.contains(&Scope::Admin);

    if is_global_admin {
        // Global admin can perform any API-key admin action
        return Ok(());
    }

    // Scoped admin restrictions
    match action {
        ApiKeyAction::CreateApiKey {
            scopes,
            allowed_domains,
        } => {
            // Rule 1: Cannot create global keys
            if allowed_domains.is_none() {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ApiError {
                        error: "scoped admin cannot create global API keys".into(),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response());
            }

            // Rule 2: Cannot create admin keys (scoped admin cannot delegate admin)
            if scopes.contains(&Scope::Admin) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ApiError {
                        error: "scoped admin cannot create admin API keys".into(),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response());
            }

            // Rule 3: Cannot create keys for domains outside own allowed_domains
            if let (Some(target_domains), Some(ref admin_domains)) =
                (&allowed_domains, &auth.allowed_domains)
            {
                for domain in target_domains {
                    if !admin_domains.contains(domain) {
                        return Err((
                            StatusCode::FORBIDDEN,
                            Json(ApiError {
                                error: format!("scoped admin cannot create API key for domain '{}' outside allowed domains", domain),
                                request_id: Some(new_request_id()),
                            }),
                        )
                            .into_response());
                    }
                }
            }

            // Rule 4: Cannot grant scopes they don't have
            for scope in &scopes {
                if !auth.scopes.contains(scope) {
                    return Err((
                        StatusCode::FORBIDDEN,
                        Json(ApiError {
                            error: format!(
                                "scoped admin cannot grant scope '{:?}' they do not have",
                                scope
                            ),
                            request_id: Some(new_request_id()),
                        }),
                    )
                        .into_response());
                }
            }

            Ok(())
        }

        ApiKeyAction::ListApiKeys => {
            // Scoped admin can list (filtering happens in handler)
            Ok(())
        }

        ApiKeyAction::RevokeApiKey { target_key } => {
            // Rule 5: Cannot revoke global admin keys
            if target_key.allowed_domains.is_none() && target_key.scopes.contains(&Scope::Admin) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ApiError {
                        error: "scoped admin cannot revoke global admin API keys".into(),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response());
            }

            // Rule 6: Cannot revoke keys outside own allowed_domains
            if let Some(ref target_domains) = target_key.allowed_domains {
                if let Some(ref admin_domains) = auth.allowed_domains {
                    // A scoped admin may revoke a target key only when every domain
                    // on the target key is inside the admin's own domain set.
                    // Partial overlap is not enough: otherwise a Domain A admin could
                    // revoke a [Domain A, Domain B] key and affect Domain B.
                    let all_target_domains_authorized =
                        target_domains.iter().all(|d| admin_domains.contains(d));
                    if !all_target_domains_authorized {
                        return Err((
                            StatusCode::FORBIDDEN,
                            Json(ApiError {
                                error: "scoped admin cannot revoke API key outside allowed domains"
                                    .into(),
                                request_id: Some(new_request_id()),
                            }),
                        )
                            .into_response());
                    }
                } else {
                    // Admin has no allowed_domains but target has domains - shouldn't happen
                    // but fail safe
                    return Err((
                        StatusCode::FORBIDDEN,
                        Json(ApiError {
                            error: "invalid admin configuration".into(),
                            request_id: Some(new_request_id()),
                        }),
                    )
                        .into_response());
                }
            }

            Ok(())
        }
    }
}

pub(super) async fn list_api_keys(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P239: Need auth for control-plane enforcement
) -> impl IntoResponse {
    // P240: Authorize list action
    if let Err(response) = authorize_api_key_admin_action(&auth, ApiKeyAction::ListApiKeys) {
        return response;
    }

    let store =
        match ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(&state))
            .await
        {
            Ok(store) => store,
            Err(status) => return status.into_response(),
        };
    let all_keys = store.list_info();

    // P240: Filter by allowed_domains for scoped admins
    let is_global_admin = auth.allowed_domains.is_none() && auth.scopes.contains(&Scope::Admin);

    if is_global_admin {
        // Global admin sees all API keys
        return Json(all_keys).into_response();
    }

    // Scoped admin: filter to only keys in allowed_domains
    if let Some(ref admin_domains) = auth.allowed_domains {
        let filtered: Vec<_> = all_keys
            .into_iter()
            .filter(|key_info| {
                // Full containment required (matches revocation's Rule 6): a key must be
                // entirely within the scoped admin's domains to be visible, not just
                // partially overlapping — otherwise a Domain A admin sees [A, B] keys.
                if let Some(ref key_domains) = key_info.allowed_domains {
                    key_domains.iter().all(|d| admin_domains.contains(d))
                } else {
                    // Key has no allowed_domains (global) - don't show to scoped admin
                    false
                }
            })
            .collect();
        Json(filtered).into_response()
    } else {
        // Shouldn't reach here (non-admin with no domains)
        Json(Vec::<ApiKeyInfo>::new()).into_response()
    }
}

pub(super) async fn create_api_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P239: Need auth for control-plane enforcement
    Json(req): Json<CreateApiKeyReq>,
) -> impl IntoResponse {
    if req.name.is_empty() || req.name.len() > 100 {
        return err("name must be 1-100 characters").into_response();
    }

    let mut scopes = Vec::new();
    for s in &req.scopes {
        match Scope::from_str(s) {
            Some(scope) => {
                if !scopes.contains(&scope) {
                    scopes.push(scope);
                }
            }
            None => {
                return err(format!(
                    "invalid scope '{}' - valid: read, encrypt, data-encrypt, data-decrypt, sign, mac-sign, mac-verify, record-read, record-write, outbox-deliver, manage, admin",
                    s
                ))
                .into_response()
            }
        }
    }
    if scopes.is_empty() {
        return err("at least one scope required").into_response();
    }

    // P240: Authorize API-key creation (before any other validation)
    if let Err(response) = authorize_api_key_admin_action(
        &auth,
        ApiKeyAction::CreateApiKey {
            scopes: scopes.clone(),
            allowed_domains: req.allowed_domains.clone(),
        },
    ) {
        return response;
    }

    // P231: Enforce domain scoping rules
    let is_admin = scopes.contains(&Scope::Admin);
    match (&req.allowed_domains, is_admin) {
        // Admin key with empty domain list → REJECT
        (Some(domains), true) if domains.is_empty() => {
            return err("empty allowed_domains list is invalid - use null for global admin or specify domains").into_response();
        }
        // Non-admin key with no domains (global) → REJECT
        (None, false) => {
            return err("non-admin API keys must be scoped to at least one domain").into_response();
        }
        // Non-admin key with empty domain list → REJECT
        (Some(domains), false) if domains.is_empty() => {
            return err("empty allowed_domains list is invalid - specify at least one domain")
                .into_response();
        }
        // Admin with None (global) → OK
        // Admin with Some([domains]) → OK (scoped admin)
        // Non-admin with Some([domains]) → OK (scoped key)
        _ => {}
    }

    if !req.validity.is_well_formed()
        || (!req.validity.is_unbounded()
            && (scopes.iter().any(|scope| {
                !matches!(
                    scope,
                    Scope::RecordRead
                        | Scope::RecordWrite
                        | Scope::DataEncrypt
                        | Scope::DataDecrypt
                )
            }) || credential_revocations(&state).is_none()
                || req
                    .validity
                    .expires_at
                    .is_some_and(|end| end <= jiff::Timestamp::now())))
    {
        return err("time conditions require a future valid window, qualified record/raw domain scopes and independent authority").into_response();
    }

    let plaintext_key = generate_api_key();
    let key_hash = match credential_hash(&state, &plaintext_key).await {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    let key_id = generate_key_id();

    let entry = ApiKeyEntry {
        validity: req.validity,
        id: key_id.clone(),
        name: req.name.clone(),
        key_hash: hex::encode(key_hash),
        scopes: scopes.clone(),
        created_at: jiff::Timestamp::now().to_string(),
        active: true,
        last_used: None,
        allowed_domains: req.allowed_domains.clone(), // P230: Set from request
    };

    let issuer = auth.clone();
    let condition_authority = credential_revocations(&state);
    if let Err(response) = ApiKeyStore::update(
        state.api_keys_path.clone(),
        credential_revocations(&state),
        move |store| {
            let current = store.current_admin(&issuer)?;
            authorize_api_key_admin_action(
                &current,
                ApiKeyAction::CreateApiKey {
                    scopes: entry.scopes.clone(),
                    allowed_domains: entry.allowed_domains.clone(),
                },
            )
            .map_err(Box::new)?;
            if let Some(digest) = entry
                .conditional_policy_digest()
                .map_err(|_| Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response()))?
            {
                let (authority, deployment) = condition_authority
                    .as_ref()
                    .ok_or_else(|| Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response()))?;
                authority
                    .retain_credential_policy_digest(deployment, &entry.id, &digest)
                    .map_err(|_| Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response()))?;
            }
            store.add(entry);
            Ok(())
        },
    )
    .await
    {
        return response;
    }

    tracing::info!(key_id = %key_id, name = %req.name, scopes = ?scopes, "created API key");

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "key_id": key_id,
            "name": req.name,
            "api_key": plaintext_key,
            "scopes": scopes,
            "warning": "Save this API key now. It cannot be retrieved again."
        })),
    )
        .into_response()
}

pub(super) async fn revoke_api_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P239: Need auth for control-plane enforcement
    Path(id): Path<String>,
) -> impl IntoResponse {
    revoke_credential(&state, &auth, id, false).await
}

pub(super) async fn revoke_credential(
    state: &Shared,
    auth: &AuthContext,
    id: String,
    idempotent: bool,
) -> Response {
    let auth = auth.clone();
    let revoked_id = id.clone();
    let retained = credential_revocations(state);
    if let Err(response) = ApiKeyStore::update(
        state.api_keys_path.clone(),
        credential_revocations(state),
        move |store| {
            let current_auth = store.current_admin(&auth)?;
            let target = store.keys.iter().find(|k| k.id == id);
            let target_entry = match target {
                None => {
                    if idempotent {
                        if let Some((history, deployment)) = &retained {
                            let denied = history.revoked_credentials(deployment).map_err(|_| {
                                Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response())
                            })?;
                            if denied.contains(&id) {
                                if let Err(response) = require_global_admin(&current_auth) {
                                    return Err(Box::new(response));
                                }
                                // A previous checkpoint replacement may have reported
                                // an ambiguous fsync before the credential file was restored.
                                history
                                    .retain_credentials(deployment, std::slice::from_ref(&id))
                                    .map_err(|_| {
                                        Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response())
                                    })?;
                                return Ok(());
                            }
                        }
                    }
                    return Err(Box::new(
                        err(format!("API key '{}' not found", id)).into_response(),
                    ));
                }
                Some(entry) => entry.clone(), // Clone to avoid borrow issues
            };

            // P240: Authorize revocation before proceeding
            if let Err(response) = authorize_api_key_admin_action(
                &current_auth,
                ApiKeyAction::RevokeApiKey {
                    target_key: target_entry.clone(),
                },
            ) {
                return Err(Box::new(response));
            }

            // Check if already revoked
            if !target_entry.active {
                if idempotent {
                    if let Some((history, deployment)) = &retained {
                        history
                            .retain_credentials(deployment, std::slice::from_ref(&id))
                            .map_err(|_| {
                                Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response())
                            })?;
                    }
                    return Ok(());
                }
                return Err(Box::new(
                    err(format!("API key '{}' already revoked", id)).into_response(),
                ));
            }

            // Check last admin protection
            if target_entry.scopes.contains(&Scope::Admin) {
                let other_admins = store
                    .keys
                    .iter()
                    .filter(|k| {
                        k.id != id
                            && k.active
                            && k.scopes.contains(&Scope::Admin)
                            && (target_entry.allowed_domains.is_some()
                                || k.allowed_domains.is_none())
                    })
                    .count();
                if other_admins == 0 {
                    return Err(Box::new(
                        err("cannot revoke the last admin key").into_response(),
                    ));
                }
            }

            if let Some((history, deployment)) = &retained {
                history
                    .retain_credentials(deployment, std::slice::from_ref(&id))
                    .map_err(|_| Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response()))?;
            }
            store.deactivate(&id);
            Ok(())
        },
    )
    .await
    {
        return response;
    }
    tracing::info!(key_id = %revoked_id, "revoked API key");
    Json(serde_json::json!({"status": "revoked", "key_id": revoked_id})).into_response()
}

pub(super) async fn whoami(req: Request) -> impl IntoResponse {
    match req.extensions().get::<AuthContext>() {
        Some(ctx) => {
            // P237: Add domain visibility
            let global_admin = ctx.allowed_domains.is_none() && ctx.scopes.contains(&Scope::Admin);
            Json(serde_json::json!({
                "key_id": ctx.key_id,
                "key_name": ctx.key_name,
                "scopes": ctx.scopes,
                "allowed_domains": ctx.allowed_domains,
                "global_admin": global_admin,
            }))
            .into_response()
        }
        None => {
            // Auth context should always be present here: auth_middleware either injects it
            // or rejects the request before reaching this handler. A missing context
            // indicates a routing or middleware bug — never claim anonymous admin scope.
            tracing::error!(
                "whoami: no auth context present - possible middleware misconfiguration"
            );
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "authentication required",
                })),
            )
                .into_response()
        }
    }
}
