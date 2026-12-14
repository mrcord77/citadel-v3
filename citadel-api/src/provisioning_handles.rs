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
    #[serde(default)]
    revision: u64,
    #[serde(skip)]
    checkpoint: Option<std::path::PathBuf>,
    deployment_location: String,
    grants: Vec<Grant>,
    #[serde(default)]
    execution_admission: Option<ExecutionAdmission>,
    #[serde(default)]
    native_key_subtrees: BTreeMap<String, String>,
    #[serde(skip)]
    source: Option<(std::path::PathBuf, [u8; 32])>,
}

/// Logical execution admission for the native software operation this route owns.
/// This is an operator assertion, not geography or hardware attestation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionAdmission {
    provider: String,
    role: ExecutionRole,
    routes: Vec<LocationRoute>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ExecutionRole {
    Primary,
    Fallback,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocationRoute {
    ring: String,
    fallback_locations: Vec<String>,
}

const SOFTWARE_EXECUTION_PROVIDER: &str = "native-software-aes256gcm";

fn policy_bytes(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Open once: a swapped symlink is refused and a swapped FIFO cannot block.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let metadata =
            std::fs::symlink_metadata(path).map_err(|_| "key handle policy unavailable")?;
        if !metadata.is_file() {
            return Err("invalid key handle policy file".into());
        }
    }
    let file = options
        .open(path)
        .map_err(|_| "key handle policy unavailable")?;
    // All validation below refers to the descriptor that is actually read.
    let metadata = file
        .metadata()
        .map_err(|_| "key handle policy unavailable")?;
    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
        return Err("invalid key handle policy file".into());
    }
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "key handle policy unavailable")?;
    if bytes.len() > 1024 * 1024 {
        return Err("key handle policy exceeds limit".into());
    }
    Ok(bytes)
}

impl Configuration {
    fn validate_execution(&self) -> Result<(), String> {
        let Some(admission) = &self.execution_admission else {
            return Ok(());
        };
        if admission.provider != SOFTWARE_EXECUTION_PROVIDER
            || admission.routes.is_empty()
            || admission.routes.len() > 256
        {
            return Err("unsupported key handle execution provider or route count".into());
        }
        let mut homes = BTreeSet::new();
        for route in &admission.routes {
            let fallbacks: BTreeSet<_> = route.fallback_locations.iter().collect();
            let resource = target(&format!("{PREFIX}{}", route.ring), false)
                .map_err(|_| "invalid key handle execution ring")?;
            let home = route
                .ring
                .split('/')
                .nth(5)
                .ok_or("missing home location")?;
            if resource.kind != "key-rings"
                || !homes.insert(&route.ring)
                || route.fallback_locations.len() > 32
                || fallbacks.len() != route.fallback_locations.len()
                || route
                    .fallback_locations
                    .iter()
                    .any(|location| location == home)
                || route
                    .fallback_locations
                    .iter()
                    .any(|location| !identifier(location))
            {
                return Err("invalid or duplicate key handle execution location".into());
            }
        }
        Ok(())
    }

    fn check_checkpoint(&self, expected: &[u8; 32]) -> Result<(), String> {
        let Some(path) = &self.checkpoint else {
            return Ok(());
        };
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Checkpoint {
            revision: u64,
            sha256: String,
        }
        let bytes = policy_bytes(path)?;
        if bytes.len() > 1024 {
            return Err("key handle checkpoint too large".into());
        }
        let checkpoint: Checkpoint =
            serde_json::from_slice(&bytes).map_err(|_| "invalid key handle checkpoint")?;
        if self.revision == 0
            || checkpoint.revision != self.revision
            || checkpoint.sha256 != hex::encode(expected)
        {
            return Err("key handle policy checkpoint mismatch".into());
        }
        Ok(())
    }

    fn verify_execution_source(&self) -> Result<(), String> {
        use sha2::{Digest, Sha256};
        let (path, expected) = self
            .source
            .as_ref()
            .ok_or("execution policy source unavailable")?;
        let actual: [u8; 32] = Sha256::digest(policy_bytes(path)?).into();
        if actual != *expected {
            return Err("key handle execution policy changed".into());
        }
        self.check_checkpoint(expected)
    }

    fn permits_location(&self, home: &str, ring: &str) -> Result<bool, String> {
        let Some(admission) = &self.execution_admission else {
            return Ok(self.deployment_location == home);
        };
        self.verify_execution_source()?;
        Ok(self.permits_route(admission, home, ring))
    }

    fn permits_route(&self, admission: &ExecutionAdmission, home: &str, ring: &str) -> bool {
        let Some(route) = admission.routes.iter().find(|route| route.ring == ring) else {
            return false;
        };
        let admitted = match admission.role {
            ExecutionRole::Primary => self.deployment_location == home,
            ExecutionRole::Fallback => {
                self.deployment_location != home
                    && route.fallback_locations.contains(&self.deployment_location)
            }
        };
        if admitted && admission.role == ExecutionRole::Fallback {
            tracing::info!(home_location = home, execution_location = %self.deployment_location,
                provider = SOFTWARE_EXECUTION_PROVIDER, "explicit cold fallback admission");
        }
        admitted
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    principal: String,
    ring: String,
    parent_key: String,
}

fn parse_configuration(bytes: &[u8]) -> Result<Configuration, String> {
    let configuration: Configuration =
        serde_json::from_slice(bytes).map_err(|_| "invalid key handle policy")?;
    configuration.validate_execution()?;
    if !configuration.native_key_subtrees.is_empty() {
        let admission = configuration
            .execution_admission
            .as_ref()
            .ok_or("native subtrees require execution admission")?;
        if configuration.revision == 0
            || configuration.native_key_subtrees.len() > 256
            || configuration.native_key_subtrees.iter().any(|(id, ring)| {
                id.len() != 32
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    || !admission.routes.iter().any(|route| &route.ring == ring)
            })
        {
            return Err("invalid native subtree or undeclared execution ring".into());
        }
    }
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
    Ok(configuration)
}

pub(super) fn validate_candidate(path: &std::path::Path) -> Result<serde_json::Value, String> {
    use sha2::{Digest, Sha256};
    let bytes = policy_bytes(path)?;
    let configuration = parse_configuration(&bytes)?;
    if configuration.revision == 0 || configuration.execution_admission.is_none() {
        return Err(
            "enrolled key handle policy requires positive revision and execution admission".into(),
        );
    }
    Ok(
        serde_json::json!({"revision": configuration.revision, "sha256":hex::encode(Sha256::digest(&bytes))}),
    )
}

pub(super) fn configured(directory: &std::path::Path) -> Result<Option<Configuration>, String> {
    use sha2::{Digest, Sha256};
    let checkpoint =
        std::env::var_os("CITADEL_KEY_HANDLE_POLICY_CHECKPOINT").map(std::path::PathBuf::from);
    let Some(path) = std::env::var_os("CITADEL_KEY_HANDLE_POLICY") else {
        return if checkpoint.is_some() {
            Err("key handle checkpoint requires a policy".into())
        } else {
            Ok(None)
        };
    };
    let path = std::path::PathBuf::from(path);
    let bytes = policy_bytes(&path)?;
    let mut configuration = parse_configuration(&bytes)?;
    if !configuration.native_key_subtrees.is_empty() && checkpoint.is_none() {
        return Err("native subtree admission requires a retained location checkpoint".into());
    }
    let expected: [u8; 32] = Sha256::digest(&bytes).into();
    if configuration.execution_admission.is_some() {
        configuration.source = Some((path.clone(), expected));
    }
    if let Some(anchor) = checkpoint {
        if configuration.revision == 0
            || configuration.execution_admission.is_none()
            || !path.is_absolute()
            || !anchor.is_absolute()
        {
            return Err("enrolled key handle policy requires explicit admission, revision and absolute paths".into());
        }
        let data = directory
            .canonicalize()
            .map_err(|_| "native store unavailable")?;
        let policy = path
            .canonicalize()
            .map_err(|_| "key handle policy unavailable")?;
        let retained = anchor
            .canonicalize()
            .map_err(|_| "key handle checkpoint unavailable")?;
        if policy.starts_with(&data)
            || retained == policy
            || anchor.ancestors().any(|prefix| {
                prefix
                    .canonicalize()
                    .is_ok_and(|resolved| resolved.starts_with(&data))
            })
        {
            return Err(
                "key handle policy and checkpoint require separate retention outside the store"
                    .into(),
            );
        }
        configuration.checkpoint = Some(anchor);
        configuration.check_checkpoint(&expected)?;
    }
    Ok(Some(configuration))
}

impl Store {
    pub(crate) async fn check_native_execution(
        &self,
        keystore: &Keystore,
        key: &KeyId,
    ) -> Result<(), Response> {
        let Some(policy) = self
            .provisioning
            .as_ref()
            .filter(|p| !p.native_key_subtrees.is_empty())
        else {
            return Ok(());
        };
        let unavailable = || {
            failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "native execution authority unavailable",
            )
        };
        let admission = policy
            .execution_admission
            .as_ref()
            .ok_or_else(unavailable)?;
        policy
            .verify_execution_source()
            .map_err(|_| unavailable())?;
        let mut current = Some(key.clone());
        for _ in 0..10 {
            let Some(id) = current.take() else {
                return Ok(());
            };
            if let Some(ring) = policy.native_key_subtrees.get(id.as_str()) {
                let home = ring.split('/').nth(5).ok_or_else(unavailable)?;
                if !policy.permits_route(admission, home, ring) {
                    return Err(failure(
                        StatusCode::FORBIDDEN,
                        "native execution location denied",
                    ));
                }
            }
            current = keystore
                .get(&id)
                .await
                .map_err(|_| unavailable())?
                .parent_id;
        }
        if current.is_some() {
            return Err(unavailable());
        }
        Ok(())
    }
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

pub(super) type HandlePath = (String, String, String, String, String);

pub(super) struct TargetHandle {
    pub(super) name: String,
    pub(super) ring: String,
    pub(super) tenant: String,
    pub(super) parent: KeyId,
}

pub(super) async fn authorized(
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
    let ring = format!("tenants/{tenant}/projects/{project}/locations/{location}/key-rings/{ring}");
    super::super::resource_policy::check_named(
        state,
        auth,
        &[format!("{ring}/key-handles/{handle}")],
    )?;
    match configuration.permits_location(&location, &ring) {
        Ok(true) => {}
        Ok(false) => return Err(failure(StatusCode::FORBIDDEN, "key handle location denied")),
        Err(_) => {
            return Err(failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "key handle execution policy unavailable",
            ))
        }
    }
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

async fn execution_profile(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(path): Path<HandlePath>,
) -> Response {
    if !auth.validity.allows(jiff::Timestamp::now()) {
        return failure(StatusCode::UNAUTHORIZED, "request identity expired");
    }
    let (target, handle) = match resolve(&state, &auth, path.clone()).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let metadata = match state.keystore.get(&KeyId::new(&handle.key_id)).await {
        Ok(value) if value.key_type == KeyType::Symmetric && value.state == KeyState::Active => {
            value
        }
        _ => {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "provisioned key unavailable",
            )
        }
    };
    let Some(version) = metadata.current_key_version() else {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "provisioned version unavailable",
        );
    };
    let configuration = state
        .collections
        .provisioning
        .as_ref()
        .expect("authorized configuration");
    let role =
        configuration
            .execution_admission
            .as_ref()
            .map_or("same-location-default", |admission| match admission.role {
                ExecutionRole::Primary => "primary",
                ExecutionRole::Fallback => "fallback",
            });
    let policy_sha256 = configuration
        .source
        .as_ref()
        .map(|(_, digest)| hex::encode(digest));
    let report = serde_json::json!({
        "name":target.name,"key_id":handle.key_id,"key_version":version.version,"primary_revision":metadata.primary_revision,
        "key_version_enabled":!version.disabled && !version.is_destroyed(),
        "scope":"named-native-handle-execution","provider":SOFTWARE_EXECUTION_PROVIDER,
        "provider_basis":"implementation-selected","purpose":"symmetric-encryption","algorithm":"aes256-gcm",
        "logical_home_location":target.ring.split('/').nth(5),"asserted_execution_location":configuration.deployment_location,
        "location_basis":"operator-asserted","execution_role":role,
        "policy_revision":(configuration.revision != 0).then_some(configuration.revision),"policy_sha256":policy_sha256,
        "checkpoint_enrolled":configuration.checkpoint.is_some(),
        "physical_residency":"not-attested","root_custody":"not-assessed-by-this-report",
        "external_holdings":"not-enumerated","readiness_basis":"public-metadata-snapshot"
    });
    // Preserve the original request validity while re-reading current identity,
    // grant, parent and retained location-policy authority before reporting.
    if !auth.validity.allows(jiff::Timestamp::now()) {
        return failure(StatusCode::UNAUTHORIZED, "request identity expired");
    }
    if let Err(response) = authorized(&state, &auth, path).await {
        return response;
    }
    Json(report).into_response()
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
        .route(
            &format!("{HANDLE_PATH}/execution-profile"),
            get(execution_profile),
        )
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
    fn execution_fixture(
        deployment: &str,
        role: &str,
    ) -> (tempfile::TempDir, Configuration, Vec<u8>) {
        use sha2::{Digest, Sha256};
        let directory = tempfile::tempdir().unwrap();
        let bytes = serde_json::to_vec(&serde_json::json!({"deployment_location":deployment,"grants":[],
            "execution_admission":{"provider":SOFTWARE_EXECUTION_PROVIDER,"role":role,
            "routes":[{"ring":"tenants/t/projects/p/locations/lab-a/key-rings/r","fallback_locations":["lab-b"]}]}})).unwrap();
        let path = directory.path().join("policy.json");
        std::fs::write(&path, &bytes).unwrap();
        let mut configuration: Configuration = serde_json::from_slice(&bytes).unwrap();
        configuration.validate_execution().unwrap();
        configuration.source = Some((path, Sha256::digest(&bytes).into()));
        (directory, configuration, bytes)
    }

    #[test]
    fn location_execution_matrix_is_ring_scoped_and_explicit() {
        let ring = "tenants/t/projects/p/locations/lab-a/key-rings/r";
        for (deployment, role, allowed) in [
            ("lab-a", "primary", true),
            ("lab-b", "primary", false),
            ("lab-a", "fallback", false),
            ("lab-b", "fallback", true),
            ("lab-c", "fallback", false),
        ] {
            let (_directory, configuration, _) = execution_fixture(deployment, role);
            assert_eq!(
                configuration.permits_location("lab-a", ring).unwrap(),
                allowed
            );
            assert!(!configuration
                .permits_location(
                    "lab-a",
                    "tenants/other/projects/p/locations/lab-a/key-rings/r"
                )
                .unwrap());
        }
    }

    #[test]
    fn pinned_execution_policy_does_not_fall_back_after_storage_change() {
        let (_directory, configuration, bytes) = execution_fixture("lab-b", "fallback");
        let path = &configuration.source.as_ref().unwrap().0;
        let ring = "tenants/t/projects/p/locations/lab-a/key-rings/r";
        std::fs::write(path, b"{}").unwrap();
        assert!(configuration.permits_location("lab-a", ring).is_err());
        std::fs::remove_file(path).unwrap();
        assert!(configuration.permits_location("lab-a", ring).is_err());
        std::fs::create_dir(path).unwrap();
        assert!(configuration.permits_location("lab-a", ring).is_err());
        std::fs::remove_dir(path).unwrap();
        std::fs::write(path, bytes).unwrap();
        assert!(configuration.permits_location("lab-a", ring).unwrap());
    }

    #[test]
    fn invalid_execution_provider_or_locations_are_rejected() {
        let (_directory, _, bytes) = execution_fixture("lab-a", "primary");
        let original: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for provider in ["hsm", "external-kms", ""] {
            let mut value = original.clone();
            value["execution_admission"]["provider"] = provider.into();
            let configuration: Configuration = serde_json::from_value(value).unwrap();
            assert!(configuration.validate_execution().is_err());
        }
        for locations in [
            serde_json::json!(["lab-a"]),
            serde_json::json!(["lab-b", "lab-b"]),
            serde_json::json!(["../bad"]),
        ] {
            let mut value = original.clone();
            value["execution_admission"]["routes"][0]["fallback_locations"] = locations;
            let configuration: Configuration = serde_json::from_value(value).unwrap();
            assert!(configuration.validate_execution().is_err());
        }
        let mut value = original.clone();
        value["execution_admission"]["routes"] = serde_json::json!([]);
        assert!(serde_json::from_value::<Configuration>(value)
            .unwrap()
            .validate_execution()
            .is_err());
        let mut value = original;
        value["execution_admission"]["role"] = "automatic".into();
        assert!(serde_json::from_value::<Configuration>(value).is_err());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn execution_policy_descriptor_refuses_nonregular_files_without_fifo_writer() {
        use std::os::unix::{ffi::OsStrExt, fs::symlink, net::UnixListener};
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let regular = root.join("regular");
        std::fs::write(&regular, b"bounded regular policy").unwrap();
        assert_eq!(policy_bytes(&regular).unwrap(), b"bounded regular policy");
        let linked = root.join("linked");
        symlink(&regular, &linked).unwrap();
        assert!(policy_bytes(&linked).is_err());
        assert!(policy_bytes(root).is_err());
        let socket = root.join("socket");
        let _listener = UnixListener::bind(&socket).unwrap();
        assert!(policy_bytes(&socket).is_err());
        let fifo = root.join("fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: the path is a live NUL-terminated CString; this creates only the disposable FIFO.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let (send, receive) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || send.send(policy_bytes(&fifo)).unwrap());
        assert!(receive
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("FIFO read must not wait for a writer")
            .is_err());
        reader.join().unwrap();
        std::fs::write(&regular, vec![0u8; 1024 * 1024 + 1]).unwrap();
        assert!(policy_bytes(&regular).is_err());
    }

    #[test]
    fn retained_execution_authority_blocks_old_policy_bytes() {
        use sha2::{Digest, Sha256};
        let (directory, _, original) = execution_fixture("lab-a", "primary");
        let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
        value["revision"] = 1.into();
        let bytes = serde_json::to_vec(&value).unwrap();
        let path = directory.path().join("policy.json");
        let anchor = directory.path().join("current.json");
        std::fs::write(&path, &bytes).unwrap();
        let expected: [u8; 32] = Sha256::digest(&bytes).into();
        let mut configuration = parse_configuration(&bytes).unwrap();
        configuration.source = Some((path.clone(), expected));
        configuration.checkpoint = Some(anchor.clone());
        let checkpoint = serde_json::json!({"revision":1,"sha256":hex::encode(expected)});
        std::fs::write(&anchor, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
        let ring = "tenants/t/projects/p/locations/lab-a/key-rings/r";
        assert!(configuration.permits_location("lab-a", ring).unwrap());
        let advanced = serde_json::json!({"revision":2,"sha256":"a".repeat(64)});
        std::fs::write(&anchor, serde_json::to_vec(&advanced).unwrap()).unwrap();
        assert!(configuration.permits_location("lab-a", ring).is_err());
        // A restarted parser observing old matching policy bytes is also denied.
        let mut restarted = parse_configuration(&bytes).unwrap();
        restarted.source = Some((path, expected));
        restarted.checkpoint = Some(anchor.clone());
        assert!(restarted.permits_location("lab-a", ring).is_err());
        std::fs::remove_file(anchor).unwrap();
        assert!(restarted.permits_location("lab-a", ring).is_err());
    }

    #[test]
    fn publication_validator_requires_explicit_revision_and_real_provider() {
        let (directory, _, original) = execution_fixture("lab-a", "primary");
        let path = directory.path().join("candidate.json");
        assert!(validate_candidate(&path).is_err());
        let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
        value["revision"] = 7.into();
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(validate_candidate(&path).unwrap()["revision"], 7);
        value["execution_admission"]["provider"] = "unmeasured-hardware".into();
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(validate_candidate(&path).is_err());
        std::fs::write(&path, &original).unwrap();
        assert!(parse_configuration(&original).is_ok());
        assert!(validate_candidate(&path).is_err());
        assert_eq!(required_scope("/api/v2/kms/tenants/t/projects/p/locations/l/key-rings/r/key-handles/h/execution-profile","GET"),Some(Scope::KeyHandle));
    }
}
