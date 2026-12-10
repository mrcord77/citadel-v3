//! Native, location-bound workload key provisioning and use.
use super::*;

const HANDLE_PATH: &str = "/api/v2/kms/tenants/:tenant/projects/:project/locations/:location/key-rings/:ring/key-handles/:handle";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Handle {
    pub(super) key_id: String,
    principal: String,
    ring: String,
    parent_key: String,
    ready: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Configuration {
    deployment_location: String,
    grants: Vec<Grant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    principal: String,
    ring: String,
    parent_key: String,
}

pub(super) fn configured() -> Result<Option<Configuration>, String> {
    let Some(path) = std::env::var_os("CITADEL_KEY_HANDLE_POLICY") else {
        return Ok(None);
    };
    let metadata = std::fs::symlink_metadata(&path).map_err(|_| "key handle policy unavailable")?;
    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
        return Err("invalid key handle policy file".into());
    }
    let configuration: Configuration =
        serde_json::from_slice(&std::fs::read(path).map_err(|_| "key handle policy unavailable")?)
            .map_err(|_| "invalid key handle policy")?;
    if !identifier(&configuration.deployment_location) || configuration.grants.len() > 1000 {
        return Err("invalid key handle deployment location or grant count".into());
    }
    let mut identities = BTreeSet::new();
    for grant in &configuration.grants {
        let resource = target(&format!("{PREFIX}{}", grant.ring), false)
            .map_err(|_| "invalid key handle grant ring")?;
        if resource.kind != "key-rings"
            || grant.principal.is_empty()
            || grant.principal.len() > 128
            || !native_key_id(&grant.parent_key)
            || !identities.insert((&grant.principal, &grant.ring))
        {
            return Err("invalid or duplicate key handle grant".into());
        }
    }
    Ok(Some(configuration))
}

pub(super) fn validate_handles(catalog: &Catalog) -> Result<(), String> {
    let mut identities = BTreeSet::new();
    for (name, handle) in &catalog.handles {
        let (ring, id) = name
            .rsplit_once("/key-handles/")
            .ok_or("invalid key handle name")?;
        let resource =
            target(&format!("{PREFIX}{ring}"), false).map_err(|_| "invalid key handle ring")?;
        if catalog.schema_version < 3
            || resource.kind != "key-rings"
            || !identifier(id)
            || ring != handle.ring
            || !catalog.resources.contains_key(ring)
            || handle.principal.is_empty()
            || !native_key_id(&handle.key_id)
            || !native_key_id(&handle.parent_key)
            || !identities.insert(&handle.key_id)
        {
            return Err("inconsistent key handle reservation".into());
        }
    }
    Ok(())
}

type HandlePath = (String, String, String, String, String);

struct TargetHandle {
    name: String,
    ring: String,
    tenant: String,
    parent: KeyId,
}

async fn authorized(
    state: &Shared,
    auth: &AuthContext,
    path: HandlePath,
) -> Result<TargetHandle, Response> {
    let (tenant, project, location, ring, handle) = path;
    if ![&tenant, &project, &location, &ring, &handle]
        .iter()
        .all(|id| identifier(id))
    {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "invalid key handle resource",
        ));
    }
    authorize(state, auth, Some(&tenant), Scope::KeyHandle).await?;
    if state.collections.is_postgres() {
        return Err(failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "key handles require native file metadata",
        ));
    }
    let configuration = state.collections.provisioning.as_ref().ok_or_else(|| {
        failure(
            StatusCode::FORBIDDEN,
            "key handle provisioning is not configured",
        )
    })?;
    if configuration.deployment_location != location {
        return Err(failure(StatusCode::FORBIDDEN, "key handle location denied"));
    }
    let ring = format!("tenants/{tenant}/projects/{project}/locations/{location}/key-rings/{ring}");
    super::super::resource_policy::check_named(
        state,
        auth,
        &[format!("{ring}/key-handles/{handle}")],
    )?;
    let grant = configuration
        .grants
        .iter()
        .find(|grant| grant.principal == auth.key_id && grant.ring == ring)
        .ok_or_else(|| failure(StatusCode::FORBIDDEN, "workload key handle grant denied"))?;
    let parent = KeyId::new(&grant.parent_key);
    let metadata = state.keystore.get(&parent).await.map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "provisioning parent unavailable",
        )
    })?;
    if metadata.key_type != KeyType::KeyEncrypting || metadata.state != KeyState::Active {
        return Err(failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "provisioning parent unavailable",
        ));
    }
    let domain = state
        .keystore
        .resolve_domain_for_key(&parent)
        .await
        .map_err(|_| {
            failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "provisioning parent unavailable",
            )
        })?;
    if domain.as_str() != tenant {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "provisioning parent tenant denied",
        ));
    }
    Ok(TargetHandle {
        name: format!("{ring}/key-handles/{handle}"),
        ring,
        tenant,
        parent,
    })
}

fn matching<'a>(
    catalog: &'a Catalog,
    target: &TargetHandle,
    auth: &AuthContext,
) -> Result<&'a Handle, Response> {
    let handle = catalog
        .handles
        .get(&target.name)
        .ok_or_else(|| failure(StatusCode::NOT_FOUND, "key handle unavailable"))?;
    if handle.principal != auth.key_id || handle.parent_key != target.parent.as_str() {
        return Err(failure(StatusCode::FORBIDDEN, "key handle owner denied"));
    }
    Ok(handle)
}

fn view(target: &TargetHandle, handle: &Handle) -> serde_json::Value {
    serde_json::json!({"name":target.name,"key_id":handle.key_id,"purpose":"symmetric-encryption","state":if handle.ready {"ready"} else {"pending"}})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisionRequest {}

async fn provision(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(path): Path<HandlePath>,
    Json(_body): Json<ProvisionRequest>,
) -> Response {
    // The file catalog's mutation lock and the store writer lease serialize all
    // reservations. Publication happens before native generation so recovery
    // always has the identity needed to resume after process loss.
    let mut catalog = state.collections.catalog.lock().await;
    let target = match authorized(&state, &auth, path).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    if !catalog.resources.contains_key(&target.ring) {
        return failure(StatusCode::NOT_FOUND, "provisioning key ring unavailable");
    }
    if !catalog.handles.contains_key(&target.name) {
        if catalog.handles.len() >= MAX_RESOURCES {
            return failure(StatusCode::INSUFFICIENT_STORAGE, "key handle catalog full");
        }
        let mut next = catalog.clone();
        next.schema_version = next.schema_version.max(3);
        next.handles.insert(
            target.name.clone(),
            Handle {
                key_id: KeyId::generate().to_string(),
                principal: auth.key_id.clone(),
                ring: target.ring.clone(),
                parent_key: target.parent.to_string(),
                ready: false,
            },
        );
        match state.collections.commit(next) {
            Ok(next) => *catalog = next,
            Err(r) => return r,
        };
    }
    let handle = match matching(&catalog, &target, &auth) {
        Ok(h) => h.clone(),
        Err(r) => return r,
    };
    if handle.ready
        && state
            .keystore
            .get(&KeyId::new(&handle.key_id))
            .await
            .is_err()
    {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "provisioned key unavailable",
        );
    }
    let key = match state
        .keystore
        .provision_symmetric(
            KeyId::new(&handle.key_id),
            &target.name,
            target.parent.clone(),
        )
        .await
    {
        Ok(key) => key,
        Err(_) => {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "key handle provisioning unavailable",
            )
        }
    };
    let metadata = match state.keystore.get(&key).await {
        Ok(metadata) => metadata,
        Err(_) => {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "provisioned key unavailable",
            )
        }
    };
    if metadata.state == KeyState::Pending && state.keystore.activate(&key).await.is_err() {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "key handle activation unavailable",
        );
    }
    state
        .enforcer
        .write()
        .await
        .register_key(key.to_string(), Some(target.tenant.clone()));
    if !handle.ready {
        let mut next = catalog.clone();
        next.handles
            .get_mut(&target.name)
            .expect("reserved handle")
            .ready = true;
        match state.collections.commit(next) {
            Ok(next) => *catalog = next,
            Err(r) => return r,
        };
    }
    Json(view(
        &target,
        catalog.handles.get(&target.name).expect("reserved handle"),
    ))
    .into_response()
}

async fn resolve(
    state: &Shared,
    auth: &AuthContext,
    path: HandlePath,
) -> Result<(TargetHandle, Handle), Response> {
    let catalog = state.collections.catalog.lock().await;
    let target = authorized(state, auth, path).await?;
    let handle = matching(&catalog, &target, auth)?.clone();
    let metadata = state
        .keystore
        .get(&KeyId::new(&handle.key_id))
        .await
        .map_err(|_| {
            failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "provisioned key unavailable",
            )
        })?;
    if !handle.ready
        || metadata.state != KeyState::Active
        || metadata.key_type != KeyType::Symmetric
        || metadata.parent_id.as_ref() != Some(&target.parent)
    {
        return Err(failure(StatusCode::CONFLICT, "key handle is not active"));
    }
    Ok((target, handle))
}

async fn get_handle(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(path): Path<HandlePath>,
) -> Response {
    match resolve(&state, &auth, path).await {
        Ok((target, handle)) => Json(view(&target, &handle)).into_response(),
        Err(r) => r,
    }
}

async fn encrypt(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(path): Path<HandlePath>,
    request: Result<Json<managed_aes::EncryptRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let (_, handle) = match resolve(&state, &auth, path).await {
        Ok(value) => value,
        Err(r) => return r,
    };
    managed_aes::encrypt(State(state), Extension(auth), Path(handle.key_id), request).await
}

async fn decrypt(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(path): Path<HandlePath>,
    body: Bytes,
) -> Response {
    let (_, handle) = match resolve(&state, &auth, path).await {
        Ok(value) => value,
        Err(r) => return r,
    };
    managed_aes::decrypt(State(state), Extension(auth), Path(handle.key_id), body).await
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(HANDLE_PATH, get(get_handle).post(provision))
        .route(&format!("{HANDLE_PATH}/encrypt"), post(encrypt))
        .route(&format!("{HANDLE_PATH}/decrypt"), post(decrypt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_handle_state_preserves_original_catalog_serialization() {
        for original in [
            r#"{"schema_version":1,"resources":{}}"#,
            r#"{"schema_version":2,"resources":{}}"#,
            r#"{"schema_version":2,"resources":{"tenants/11111111111111111111111111111111":{"name":"tenants/11111111111111111111111111111111","id":"11111111111111111111111111111111","tenant_id":"11111111111111111111111111111111","kind":"tenants","parent":null,"labels":{},"revision":1}}}"#,
        ] {
            let catalog: Catalog = serde_json::from_str(original).unwrap();
            assert!(catalog.handles.is_empty());
            assert_eq!(serde_json::to_vec(&catalog).unwrap(), original.as_bytes());
        }
    }

    #[test]
    fn dedicated_scope_cannot_authorize_general_key_operations() {
        let path = "/api/v2/kms/tenants/t/projects/p/locations/l/key-rings/r/key-handles/h";
        for suffix in ["", "/encrypt", "/decrypt"] {
            assert_eq!(
                required_scope(&format!("{path}{suffix}"), "POST"),
                Some(Scope::KeyHandle)
            );
        }
        assert!(!has_scope(&[Scope::KeyHandle], &Scope::DataEncrypt));
        assert!(!has_scope(&[Scope::KeyHandle], &Scope::Manage));
        assert!(!has_scope(&[Scope::DataEncrypt], &Scope::KeyHandle));
    }
}
