//! Opt-in idempotency for native DEK, MAC and signing creation.
use super::*;
use citadel_keystore::keystore::reserved_generation::{
    CreationReservation, CreationSpec, NativeCreationRequest, NativeSigningType,
};

pub(super) fn validate(catalog: &Catalog) -> Result<(), String> {
    let mut ids: BTreeSet<&str> = catalog
        .handles
        .values()
        .map(|h| h.key_id.as_str())
        .collect();
    if !catalog.creations.is_empty() && catalog.schema_version < 4 {
        return Err("key creation reservations require catalog schema4".into());
    }
    if catalog.creations.len() > MAX_RESOURCES {
        return Err("key creation reservation catalog full".into());
    }
    for (index, reservation) in &catalog.creations {
        if !citadel_keystore::keystore::reserved_generation::reservation_index(index)
            || !reservation.valid()
            || !ids.insert(&reservation.key_id)
        {
            return Err("invalid key creation reservation".into());
        }
    }
    Ok(())
}
fn operation_index(headers: &HeaderMap, principal: &str) -> Result<String, Response> {
    if headers.get_all("idempotency-key").iter().count() != 1 {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "exactly one Idempotency-Key is required",
        ));
    }
    let operation = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| failure(StatusCode::BAD_REQUEST, "invalid Idempotency-Key"))?;
    index_for(operation, principal)
}
fn index_for(operation: &str, principal: &str) -> Result<String, Response> {
    if operation.is_empty()
        || operation.len() > 128
        || !operation
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(failure(StatusCode::BAD_REQUEST, "invalid Idempotency-Key"));
    }
    let mut hash = sha2::Sha256::new();
    hash.update(b"citadel-native-dek-create-v1");
    hash.update((principal.len() as u64).to_be_bytes());
    hash.update(principal.as_bytes());
    hash.update((operation.len() as u64).to_be_bytes());
    hash.update(operation.as_bytes());
    Ok(hex::encode(hash.finalize()))
}
async fn current(
    state: &Shared,
    auth: &AuthContext,
    parent: &KeyId,
    request: &NativeCreationRequest,
) -> Result<String, Response> {
    let operation = if NativeSigningType::from_key_type(request.key_type()).is_some() {
        super::super::Operation::CreateSigningKey
    } else if request.key_type() == KeyType::Mac {
        super::super::Operation::CreateMacKey
    } else {
        super::super::Operation::CreateDek
    };
    if !has_scope(&auth.scopes, &Scope::Manage) {
        return Err(failure(StatusCode::FORBIDDEN, "insufficient request scope"));
    }
    authorize_domain_access(state, auth, operation, Some(parent)).await?;
    let domain = state
        .keystore
        .resolve_domain_for_key(parent)
        .await
        .map_err(|_| failure(StatusCode::FORBIDDEN, "creation parent unavailable"))?;
    let refreshed = authorize(state, auth, Some(domain.as_str()), Scope::Manage).await?;
    if !auth.validity.allows(jiff::Timestamp::now()) {
        return Err(failure(
            StatusCode::UNAUTHORIZED,
            "request identity expired",
        ));
    }
    authorize_domain_access(state, &refreshed, operation, Some(parent)).await?;
    let metadata = state
        .keystore
        .get(parent)
        .await
        .map_err(|_| failure(StatusCode::FORBIDDEN, "creation parent unavailable"))?;
    if metadata.key_type != KeyType::KeyEncrypting || metadata.state != KeyState::Active {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "creation parent unavailable",
        ));
    }
    if NativeSigningType::from_key_type(request.key_type()).is_some() {
        if let Some(id) = &request.as_ref().policy_id {
            let Some(policy) = state.keystore.get_policy(&PolicyId::new(id)) else {
                return Err(failure(
                    StatusCode::BAD_REQUEST,
                    "signing creation policy unavailable",
                ));
            };
            if !policy.applies_to.contains(&request.key_type()) || policy.max_usage_count == Some(0)
            {
                return Err(failure(
                    StatusCode::BAD_REQUEST,
                    "signing creation policy inapplicable",
                ));
            }
        }
    }
    Ok(domain.to_string())
}
pub(crate) async fn generate(
    state: &Shared,
    auth: &AuthContext,
    headers: &HeaderMap,
    req: GenerateKeyReq,
) -> Response {
    let index = match operation_index(headers, &auth.key_id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if state.collections.is_postgres() {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "idempotent key creation requires native single-writer file metadata",
        );
    }
    let key_type = parse_key_type(&req.key_type);
    let signing_type = key_type.and_then(NativeSigningType::from_key_type);
    let signing_parameters = signing_type.is_some_and(|kind| kind.available())
        && req.algorithm.is_none()
        && req.record_suite.is_none();
    if req.wrapping_suite.is_some()
        || !(signing_parameters
            || matches!(
                (key_type, req.algorithm, req.record_suite),
                (Some(KeyType::Mac), _, None)
                    | (
                        Some(KeyType::DataEncrypting),
                        None,
                        None | Some(
                            citadel_keystore::types::RecordSuite::X25519
                                | citadel_keystore::types::RecordSuite::P384
                        )
                    )
            ))
    {
        return failure(
            StatusCode::BAD_REQUEST,
            "unsupported native key creation parameters",
        );
    }
    let spec = CreationSpec {
        name: req.name,
        parent_key: req.parent_id.unwrap_or_default(),
        policy_id: req.policy_id,
    };
    if !spec.valid() {
        return failure(
            StatusCode::BAD_REQUEST,
            "invalid idempotent creation request",
        );
    }
    let parent = KeyId::new(&spec.parent_key);
    let spec = if let Some(signing_key_type) = signing_type {
        NativeCreationRequest::Signing {
            signing: spec,
            signing_key_type,
        }
    } else {
        match (key_type, req.record_suite) {
            (Some(KeyType::Mac), None) => NativeCreationRequest::Mac {
                mac: spec,
                algorithm: req.algorithm.unwrap_or_default(),
            },
            (_, Some(citadel_keystore::types::RecordSuite::P384)) => NativeCreationRequest::P384 {
                p384_mlkem1024: spec,
            },
            _ => NativeCreationRequest::Default(spec),
        }
    };
    // This mutex is exclusive to general creation. No catalog or native path
    // acquires it in reverse order. Authorization may itself inspect the catalog.
    let _creation = state.collections.creation_lock.lock().await;
    if let Err(r) = current(state, auth, &parent, &spec).await {
        return r;
    }
    let entry = {
        let mut catalog = state.collections.catalog.lock().await;
        if state.collections.unavailable.load(Ordering::SeqCst) {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "resource catalog unavailable",
            );
        }
        if let Some(existing) = catalog.creations.get(&index) {
            if existing.principal != auth.key_id || existing.request != spec {
                return failure(
                    StatusCode::CONFLICT,
                    "Idempotency-Key belongs to a different creation request",
                );
            }
        } else {
            if catalog.creations.len() >= MAX_RESOURCES {
                return failure(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "key creation reservation catalog full",
                );
            }
            let mut next = catalog.clone();
            next.schema_version = next.schema_version.max(4);
            next.creations.insert(
                index.clone(),
                CreationReservation {
                    key_id: KeyId::generate().to_string(),
                    principal: auth.key_id.clone(),
                    request: spec.clone(),
                    ready: false,
                },
            );
            match state.collections.commit(next) {
                Ok(next) => *catalog = next,
                Err(r) => return r,
            }
        }
        catalog
            .creations
            .get(&index)
            .expect("reserved creation")
            .clone()
    };
    let key = KeyId::new(&entry.key_id);
    // Native restore excludes withdrawn key metadata but retains its operation
    // reservation. Distinguish that permanent denial from unavailable storage;
    // neither path may provision a replacement under the reserved identity.
    if let Some(authority) = state.revocations.clone() {
        let id = entry.key_id.clone();
        match tokio::task::spawn_blocking(move || {
            authority
                .snapshot()
                .map(|history| history.excludes_key_id(&id))
        })
        .await
        {
            Ok(Ok(true)) => {
                return failure(
                    StatusCode::CONFLICT,
                    "reserved identity no longer available",
                );
            }
            Ok(Ok(false)) => {}
            _ => {
                return failure(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "revocation history unavailable",
                )
            }
        }
    }

    if let Ok(meta) = state.keystore.get(&key).await {
        if !spec.matches(&meta)
            || meta.retirement.is_some()
            || !matches!(meta.state, KeyState::Pending | KeyState::Active)
            || meta
                .versions
                .first()
                .is_none_or(|version| version.is_destroyed())
        {
            return failure(
                StatusCode::CONFLICT,
                "reserved identity no longer available",
            );
        }
    }
    if entry.ready && state.keystore.get(&key).await.is_err() {
        return failure(StatusCode::SERVICE_UNAVAILABLE, "created key unavailable");
    }
    if state
        .keystore
        .provision_reserved_native_key(key.clone(), &spec, &index)
        .await
        .is_err()
    {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "reserved key creation unavailable",
        );
    }
    let domain = match current(state, auth, &parent, &spec).await {
        Ok(domain) => domain,
        Err(r) => return r,
    };
    {
        // Other catalog mutations may have committed while crypto/authorization
        // ran. Always publish readiness into the latest catalog, never a stale clone.
        let mut catalog = state.collections.catalog.lock().await;
        let Some(latest) = catalog.creations.get(&index) else {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "creation reservation unavailable",
            );
        };
        if latest.key_id != entry.key_id
            || latest.principal != auth.key_id
            || latest.request != spec
            || state.collections.unavailable.load(Ordering::SeqCst)
        {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "creation reservation changed",
            );
        }
        if !latest.ready {
            let mut next = catalog.clone();
            next.creations
                .get_mut(&index)
                .expect("reserved creation")
                .ready = true;
            match state.collections.commit(next) {
                Ok(next) => *catalog = next,
                Err(r) => return r,
            }
        }
    }
    state
        .enforcer
        .write()
        .await
        .register_key(key.to_string(), Some(domain));
    (
        StatusCode::CREATED,
        Json(serde_json::json!({"key_id":key.to_string()})),
    )
        .into_response()
}

pub(super) async fn status(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(operation): Path<String>,
) -> Response {
    let index = match index_for(&operation, &auth.key_id) {
        Ok(index) => index,
        Err(response) => return response,
    };
    if state.collections.is_postgres() {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "native key creation status requires single-writer file metadata",
        );
    }
    let refreshed = match authorize(&state, &auth, None, Scope::Manage).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let reservation = {
        let catalog = state.collections.catalog.lock().await;
        if state.collections.unavailable.load(Ordering::SeqCst) {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "resource catalog unavailable",
            );
        }
        match catalog.creations.get(&index) {
            Some(entry) if entry.principal == refreshed.key_id => entry.clone(),
            _ => return failure(StatusCode::NOT_FOUND, "key creation operation unavailable"),
        }
    };
    if let Err(response) = current(
        &state,
        &auth,
        &KeyId::new(&reservation.request.as_ref().parent_key),
        &reservation.request,
    )
    .await
    {
        return response;
    }
    Json(serde_json::json!({
        "operation_id": operation,
        "operation_type": "native-key-creation",
        "status": if reservation.ready { "completed" } else { "reserved" },
        "cancellation_supported": false,
        "result": if reservation.ready { Some(serde_json::json!({"key_id":reservation.key_id})) } else { None },
    })).into_response()
}
