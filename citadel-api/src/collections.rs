//! Versioned metadata collections. A tenant is explicitly bound to an existing Domain key.
use super::*;

pub(super) fn validate_key_handle_policy(
    path: &std::path::Path,
) -> Result<serde_json::Value, String> {
    provisioning::validate_candidate(path)
}

pub(super) const KEY_CREATION_STATUS_PATH: &str = "/api/v2/kms/key-creation-operations/:operation";

use axum::extract::{OriginalUri, Query};
use axum::http::HeaderMap;
use sha2::Digest;
#[path = "general_key_creation.rs"]
mod key_creation;
#[path = "native_import_jobs.rs"]
mod native_import;
#[cfg(feature = "postgres-backend")]
#[path = "catalog_postgres.rs"]
mod postgres;
#[path = "provisioning_handles.rs"]
mod provisioning;
pub(super) use key_creation::generate as generate_idempotent;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path as FsPath, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const PREFIX: &str = "/api/v2/kms/";
const MAX_RESOURCES: usize = 10_000;
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Resource {
    name: String,
    id: String,
    tenant_id: String,
    kind: String,
    parent: Option<String>,
    labels: BTreeMap<String, String>,
    revision: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    schema_version: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    imports: BTreeMap<String, native_import::Job>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    handles: BTreeMap<String, provisioning::Handle>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    creations: BTreeMap<
        String,
        citadel_keystore::keystore::reserved_generation::CreationReservation<
            citadel_keystore::keystore::reserved_generation::NativeCreationRequest,
        >,
    >,
    resources: BTreeMap<String, Resource>,
    #[serde(skip)]
    #[cfg_attr(not(feature = "postgres-backend"), allow(dead_code))]
    generation: i64,
}

#[derive(Clone)]
#[cfg_attr(not(feature = "postgres-backend"), allow(dead_code))]
struct Operation {
    id: String,
    principal: String,
    tenant: String,
    digest: Vec<u8>,
}

pub(super) struct Store {
    _lease: std::fs::File,
    path: PathBuf,
    catalog: Mutex<Catalog>,
    creation_lock: Mutex<()>,
    unavailable: AtomicBool,
    provisioning: Option<provisioning::Configuration>,
    pub(super) policy: Option<super::resource_policy::Policy>,
    #[cfg(feature = "postgres-backend")]
    postgres: Option<postgres::Database>,
}

impl Store {
    pub(super) async fn policy_names(
        &self,
        keystore: &Keystore,
        id: &KeyId,
    ) -> Result<Vec<String>, Response> {
        let mut ids = Vec::new();
        let mut current = Some(id.clone());
        let mut tenant = None;
        let mut requires_binding = false;
        for _ in 0..10 {
            let Some(id) = current.take() else { break };
            let metadata = keystore.get(&id).await.map_err(|_| {
                failure(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "resource policy target unavailable",
                )
            })?;
            if ids.is_empty() {
                requires_binding = !matches!(metadata.key_type, KeyType::Root | KeyType::Domain);
            }
            if metadata.key_type == KeyType::Domain {
                tenant = Some(id.to_string());
            }
            ids.push(id.to_string());
            current = metadata.parent_id;
        }
        if current.is_some() {
            return Err(failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "resource policy hierarchy unavailable",
            ));
        }
        let mut catalog = self.catalog.lock().await;
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "resource catalog unavailable",
            ));
        }
        self.refresh(&mut catalog)?;
        let mut names: Vec<String> = catalog
            .resources
            .values()
            .filter(|r| r.kind == "keys" && ids.contains(&r.id))
            .map(|r| r.name.clone())
            .collect();
        names.extend(
            catalog
                .handles
                .iter()
                .filter(|(_, h)| ids.contains(&h.key_id))
                .map(|(name, _)| name.clone()),
        );
        names.extend(
            catalog
                .imports
                .values()
                .filter(|j| ids.contains(&j.scope.key_id))
                .map(|j| format!("{}/keys/{}", j.ring, j.scope.key_id)),
        );
        if requires_binding && names.is_empty() {
            return Err(failure(
                StatusCode::FORBIDDEN,
                "named resource binding required by policy profile",
            ));
        }
        if let Some(tenant) = tenant {
            names.push(format!("tenants/{tenant}"));
        }
        Ok(names)
    }

    pub(super) async fn retire_unbound(
        &self,
        keystore: &Keystore,
        id: &KeyId,
        operation: &str,
        expected_revision: u64,
        inventory_revision: u64,
        actor: &str,
    ) -> Result<citadel_keystore::retirement::KeyRetirement, KeystoreError> {
        #[cfg(feature = "postgres-backend")]
        if self.postgres.is_some() {
            return Err(KeystoreError::PolicyViolation(
                "retirement requires a native file catalog".into(),
            ));
        }
        let catalog = self.catalog.lock().await;
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(KeystoreError::StorageError(
                "resource catalog unavailable".into(),
            ));
        }
        if catalog
            .resources
            .values()
            .any(|resource| resource.kind == "keys" && resource.id == id.as_str())
            || catalog
                .handles
                .values()
                .any(|handle| handle.key_id == id.as_str())
        {
            return Err(KeystoreError::PolicyViolation(
                "named resource binding blocks retirement".into(),
            ));
        }
        keystore
            .retire_key_metadata(id, operation, expected_revision, inventory_revision, actor)
            .await
    }

    pub fn open(directory: &FsPath) -> Result<Self, String> {
        let lease = citadel_keystore::storage::acquire_store_writer(directory)?;
        let provisioning = provisioning::configured(directory)?;
        let policy = super::resource_policy::Policy::configured(directory)?;
        let path = directory.join("resource-collections.json");
        let mode = match std::env::var("CITADEL_METADATA_STORE") {
            Ok(mode) => mode,
            Err(std::env::VarError::NotPresent) => "file".into(),
            Err(_) => return Err("invalid metadata store configuration".into()),
        };
        if mode != "file" && mode != "postgres" {
            return Err("unsupported metadata store".into());
        }
        if mode == "postgres" && (provisioning.is_some() || policy.is_some()) {
            return Err("key handles require native file metadata".into());
        }
        #[cfg(not(feature = "postgres-backend"))]
        if mode == "postgres" {
            return Err("PostgreSQL metadata requires postgres-backend feature".into());
        }
        #[cfg(feature = "postgres-backend")]
        let postgres = if mode == "postgres" {
            if std::env::var("CITADEL_REPLAY_STORE").as_deref() != Ok("postgres") {
                return Err(
                    "PostgreSQL metadata requires enrolled PostgreSQL replay authority".into(),
                );
            }
            let database = postgres::Database::connect()?;
            let catalog = database
                .load()
                .map_err(|_| "PostgreSQL resource catalog unavailable")?;
            database.bind(&path)?;
            return Ok(Self {
                _lease: lease,
                path,
                catalog: Mutex::new(catalog),
                creation_lock: Mutex::new(()),
                unavailable: AtomicBool::new(false),
                provisioning,
                policy,
                postgres: Some(database),
            });
        } else {
            None
        };
        let catalog = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Catalog {
                schema_version: 1,
                imports: BTreeMap::new(),
                handles: BTreeMap::new(),
                creations: BTreeMap::new(),
                resources: BTreeMap::new(),
                generation: 0,
            },
            Err(e) => return Err(e.to_string()),
            Ok(meta) => {
                if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
                    return Err("invalid resource catalog file".into());
                }
                serde_json::from_slice(&std::fs::read(&path).map_err(|e| e.to_string())?)
                    .map_err(|e| format!("invalid resource catalog: {e}"))?
            }
        };
        validate_catalog(&catalog)?;
        Ok(Self {
            _lease: lease,
            path,
            catalog: Mutex::new(catalog),
            creation_lock: Mutex::new(()),
            unavailable: AtomicBool::new(false),
            provisioning,
            policy,
            #[cfg(feature = "postgres-backend")]
            postgres,
        })
    }

    fn is_postgres(&self) -> bool {
        #[cfg(feature = "postgres-backend")]
        {
            self.postgres.is_some()
        }
        #[cfg(not(feature = "postgres-backend"))]
        {
            false
        }
    }

    fn refresh(&self, catalog: &mut Catalog) -> Result<(), Response> {
        #[cfg(feature = "postgres-backend")]
        if let Some(database) = &self.postgres {
            *catalog = database.load()?;
        }
        let _ = catalog;
        Ok(())
    }

    fn operation(
        &self,
        headers: &HeaderMap,
        auth: &AuthContext,
        tenant: &str,
        method: &str,
        path: &str,
        body: serde_json::Value,
    ) -> Result<Option<Operation>, Response> {
        if !self.is_postgres() {
            return Ok(None);
        }
        if headers.get_all("idempotency-key").iter().count() != 1 {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                "exactly one Idempotency-Key is required",
            ));
        }
        let id = headers
            .get("idempotency-key")
            .and_then(|value| value.to_str().ok())
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
            .ok_or_else(|| {
                failure(
                    StatusCode::BAD_REQUEST,
                    "a valid Idempotency-Key is required for transactional metadata",
                )
            })?;
        let digest = sha2::Sha256::digest(
            serde_json::to_vec(&serde_json::json!({"method":method,"path":path,"body":body}))
                .map_err(|_| failure(StatusCode::BAD_REQUEST, "cannot encode operation"))?,
        )
        .to_vec();
        Ok(Some(Operation {
            id: id.into(),
            principal: auth.key_id.clone(),
            tenant: tenant.into(),
            digest,
        }))
    }

    fn prior(&self, operation: &Option<Operation>) -> Result<Option<Response>, Response> {
        #[cfg(feature = "postgres-backend")]
        if let (Some(database), Some(operation)) = (&self.postgres, operation) {
            return database.prior(operation);
        }
        let _ = operation;
        Ok(None)
    }

    fn publish(
        &self,
        catalog: Catalog,
        operation: Option<Operation>,
        status: StatusCode,
        body: serde_json::Value,
    ) -> Result<(Catalog, StatusCode, serde_json::Value), Response> {
        #[cfg(feature = "postgres-backend")]
        if let Some(database) = &self.postgres {
            return database.publish(
                catalog,
                operation
                    .ok_or_else(|| failure(StatusCode::BAD_REQUEST, "missing operation ID"))?,
                status,
                body,
            );
        }
        let _ = operation;
        self.commit(catalog).map(|catalog| (catalog, status, body))
    }

    fn commit(&self, catalog: Catalog) -> Result<Catalog, Response> {
        let bytes = serde_json::to_vec(&catalog).map_err(|_| {
            failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot encode resource catalog",
            )
        })?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(failure(
                StatusCode::INSUFFICIENT_STORAGE,
                "resource catalog full",
            ));
        }
        // Keep durable publication and in-memory publication in one uninterrupted
        // poll. A disconnected/cancelled request must not release serialization
        // while a detached blocking task is still publishing the catalog.
        match persist(&self.path, &bytes) {
            Ok(()) => Ok(catalog),
            _ => {
                // A rename may have committed before directory fsync failed. Refuse
                // further operations until restart reloads authoritative disk state.
                self.unavailable.store(true, Ordering::SeqCst);
                Err(failure(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "resource catalog unavailable",
                ))
            }
        }
    }
}

fn persist(path: &FsPath, bytes: &[u8]) -> Result<(), String> {
    let temporary = path.with_extension(format!("tmp-{}", generate_key_id()));
    let result = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(|e| e.to_string())?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        std::fs::rename(&temporary, path).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        std::fs::File::open(path.parent().ok_or("resource parent missing")?)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}

fn identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}

fn labels_valid(labels: &BTreeMap<String, String>) -> bool {
    labels.len() <= 32 && labels.iter().all(|(k, v)| identifier(k) && v.len() <= 256)
}

fn validate_catalog(catalog: &Catalog) -> Result<(), String> {
    if !matches!(catalog.schema_version, 1..=5)
        || catalog.resources.len() > MAX_RESOURCES
        || catalog.handles.len() > MAX_RESOURCES
    {
        return Err("unsupported or oversized resource catalog".into());
    }
    provisioning::validate_handles(catalog)?;
    key_creation::validate(catalog)?;
    native_import::validate(catalog)?;
    let mut bound_keys = BTreeSet::new();
    for (name, resource) in &catalog.resources {
        let target =
            target(&format!("{PREFIX}{name}"), false).map_err(|_| "invalid resource path")?;
        if resource.name != *name
            || target.name != *name
            || target.id != resource.id
            || target.tenant != resource.tenant_id
            || target.kind != resource.kind
            || target.parent != resource.parent
            || !labels_valid(&resource.labels)
            || resource.revision == 0
            || resource
                .parent
                .as_ref()
                .is_some_and(|parent| !catalog.resources.contains_key(parent))
        {
            return Err("inconsistent resource catalog".into());
        }
        if resource.kind == "keys"
            && (catalog.schema_version < 2
                || !native_key_id(&resource.id)
                || !bound_keys.insert(&resource.id))
        {
            return Err("inconsistent key binding".into());
        }
    }
    Ok(())
}

struct Target {
    name: String,
    id: String,
    tenant: String,
    kind: String,
    parent: Option<String>,
}

fn target(path: &str, collection: bool) -> Result<Target, Response> {
    let name = path
        .strip_prefix(PREFIX)
        .ok_or_else(|| failure(StatusCode::BAD_REQUEST, "invalid resource path"))?;
    let parts: Vec<_> = name.split('/').collect();
    let expected = ["tenants", "projects", "locations", "key-rings", "keys"];
    let valid_count = if collection {
        [1, 3, 5, 7, 9].contains(&parts.len())
    } else {
        [2, 4, 6, 8, 10].contains(&parts.len())
    };
    if !valid_count
        || parts.iter().enumerate().any(|(i, p)| {
            if i % 2 == 0 {
                expected[i / 2] != *p
            } else {
                !identifier(p)
            }
        })
    {
        return Err(failure(StatusCode::BAD_REQUEST, "invalid resource path"));
    }
    let level = (parts.len() - 1) / 2;
    let parent_length = level * 2;
    Ok(Target {
        name: name.to_owned(),
        id: if collection {
            String::new()
        } else {
            parts.last().unwrap().to_string()
        },
        tenant: parts.get(1).unwrap_or(&"").to_string(),
        kind: expected[level].to_owned(),
        parent: (parent_length > 0).then(|| parts[..parent_length].join("/")),
    })
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"error":message}))).into_response()
}

fn native_key_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn native_key(state: &Shared, tenant: &str, id: &str) -> Result<KeyMetadata, Response> {
    if !native_key_id(id) {
        return Err(failure(StatusCode::BAD_REQUEST, "invalid native key ID"));
    }
    let id = KeyId::new(id);
    let metadata = state
        .keystore
        .get(&id)
        .await
        .map_err(|_| failure(StatusCode::NOT_FOUND, "bound key unavailable"))?;
    if matches!(metadata.key_type, KeyType::Root | KeyType::Domain) {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "bind a key below the tenant Domain",
        ));
    }
    let domain = state
        .keystore
        .resolve_domain_for_key(&id)
        .await
        .map_err(|_| failure(StatusCode::NOT_FOUND, "bound key unavailable"))?;
    if domain.as_str() != tenant {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "key belongs to another tenant",
        ));
    }
    Ok(metadata)
}

async fn resource_view(state: &Shared, resource: &Resource) -> Result<serde_json::Value, Response> {
    let mut value = serde_json::to_value(resource).map_err(|_| {
        failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot encode resource metadata",
        )
    })?;
    if resource.kind == "keys" {
        let metadata = native_key(state, &resource.tenant_id, &resource.id).await?;
        value["key"] = serde_json::to_value(key_to_response(&metadata)).map_err(|_| {
            failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot encode key metadata",
            )
        })?;
    }
    Ok(value)
}

async fn authorize(
    state: &Shared,
    previous: &AuthContext,
    tenant: Option<&str>,
    required: Scope,
) -> Result<AuthContext, Response> {
    if state.collections.unavailable.load(Ordering::SeqCst) {
        return Err(failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "resource catalog unavailable",
        ));
    }
    let snapshot =
        ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(state))
            .await
            .map_err(|status| failure(status, "credential authority unavailable"))?;
    let entry = snapshot
        .keys
        .iter()
        .find(|entry| entry.id == previous.key_id && entry.usable_at(jiff::Timestamp::now()))
        .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, "credential inactive"))?;
    if !has_scope(&entry.scopes, &required) {
        return Err(failure(StatusCode::FORBIDDEN, "insufficient scope"));
    }
    if let Some(tenant) = tenant {
        if entry
            .allowed_domains
            .as_ref()
            .is_some_and(|domains| !domains.iter().any(|id| id == tenant))
        {
            return Err(failure(StatusCode::FORBIDDEN, "tenant access denied"));
        }
        let domain = state
            .keystore
            .get(&KeyId::new(tenant))
            .await
            .map_err(|_| failure(StatusCode::NOT_FOUND, "tenant domain unavailable"))?;
        if domain.key_type != KeyType::Domain || domain.state != KeyState::Active {
            return Err(failure(StatusCode::NOT_FOUND, "tenant domain unavailable"));
        }
    }
    Ok(AuthContext {
        validity: entry.validity,
        key_id: entry.id.clone(),
        key_name: entry.name.clone(),
        scopes: entry.scopes.clone(),
        allowed_domains: entry.allowed_domains.clone(),
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Create {
    id: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Patch {
    expected_revision: u64,
    labels: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    #[serde(default = "default_page_size")]
    page_size: usize,
    page_token: Option<String>,
}
fn default_page_size() -> usize {
    50
}

async fn create(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<Create>,
) -> Response {
    let mut target = match target(uri.path(), true) {
        Ok(t) => t,
        Err(e) => return e,
    };
    if !identifier(&body.id) || !labels_valid(&body.labels) {
        return failure(StatusCode::BAD_REQUEST, "invalid resource ID or labels");
    }
    let request_body = match serde_json::to_value(&body) {
        Ok(body) => body,
        Err(_) => return failure(StatusCode::BAD_REQUEST, "invalid operation body"),
    };
    target.id = body.id;
    target.name.push('/');
    target.name.push_str(&target.id);
    if target.kind == "tenants" {
        target.tenant = target.id.clone();
    }
    if let Err(error) =
        super::resource_policy::check_named(&state, &auth, std::slice::from_ref(&target.name))
    {
        return error;
    }
    let mut catalog = state.collections.catalog.lock().await;
    if let Err(e) = authorize(&state, &auth, Some(&target.tenant), Scope::Manage).await {
        return e;
    }
    let operation = match state.collections.operation(
        &headers,
        &auth,
        &target.tenant,
        "POST",
        uri.path(),
        request_body,
    ) {
        Ok(operation) => operation,
        Err(error) => return error,
    };
    if let Err(error) = state.collections.refresh(&mut catalog) {
        return error;
    }
    match state.collections.prior(&operation) {
        Ok(Some(response)) => return response,
        Ok(None) => {}
        Err(error) => return error,
    }
    if catalog.resources.contains_key(&target.name) {
        return failure(StatusCode::CONFLICT, "resource already exists");
    }
    if target.kind == "keys" {
        match native_key(&state, &target.tenant, &target.id).await {
            Ok(metadata) if metadata.retirement.is_some() => {
                return failure(
                    StatusCode::CONFLICT,
                    "retired identity cannot acquire a new binding",
                )
            }
            Ok(_) => {}
            Err(error) => return error,
        }
        if catalog
            .resources
            .values()
            .any(|r| r.kind == "keys" && r.id == target.id)
        {
            return failure(
                StatusCode::CONFLICT,
                "key already has an immutable ring binding",
            );
        }
    }
    if target
        .parent
        .as_ref()
        .is_some_and(|parent| !catalog.resources.contains_key(parent))
    {
        return failure(StatusCode::NOT_FOUND, "parent resource missing");
    }
    if catalog.resources.len() >= MAX_RESOURCES {
        return failure(StatusCode::INSUFFICIENT_STORAGE, "resource catalog full");
    }
    let resource = Resource {
        name: target.name.clone(),
        id: target.id,
        tenant_id: target.tenant,
        kind: target.kind,
        parent: target.parent,
        labels: body.labels,
        revision: 1,
    };
    let mut next = catalog.clone();
    if resource.kind == "keys" {
        next.schema_version = next.schema_version.max(2);
    }
    next.resources.insert(target.name, resource.clone());
    let view = match resource_view(&state, &resource).await {
        Ok(value) => value,
        Err(error) => return error,
    };
    match state
        .collections
        .publish(next, operation, StatusCode::CREATED, view)
    {
        Ok((next, status, body)) => {
            *catalog = next;
            (status, Json(body)).into_response()
        }
        Err(e) => e,
    }
}

async fn get_resource(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let target = match target(uri.path(), false) {
        Ok(t) => t,
        Err(e) => return e,
    };
    if let Err(error) =
        super::resource_policy::check_named(&state, &auth, std::slice::from_ref(&target.name))
    {
        return error;
    }
    let mut catalog = state.collections.catalog.lock().await;
    if let Err(e) = authorize(&state, &auth, Some(&target.tenant), Scope::Read).await {
        return e;
    }
    if let Err(error) = state.collections.refresh(&mut catalog) {
        return error;
    }
    match catalog.resources.get(&target.name) {
        Some(resource) => match resource_view(&state, resource).await {
            Ok(value) => Json(value).into_response(),
            Err(error) => error,
        },
        None => failure(StatusCode::NOT_FOUND, "resource missing"),
    }
}

async fn patch_resource(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<Patch>,
) -> Response {
    let target = match target(uri.path(), false) {
        Ok(t) => t,
        Err(e) => return e,
    };
    if !labels_valid(&body.labels) {
        return failure(StatusCode::BAD_REQUEST, "invalid labels");
    }
    if let Err(error) =
        super::resource_policy::check_named(&state, &auth, std::slice::from_ref(&target.name))
    {
        return error;
    }
    let mut catalog = state.collections.catalog.lock().await;
    if let Err(e) = authorize(&state, &auth, Some(&target.tenant), Scope::Manage).await {
        return e;
    }
    let request_body = match serde_json::to_value(&body) {
        Ok(body) => body,
        Err(_) => return failure(StatusCode::BAD_REQUEST, "invalid operation body"),
    };
    let operation = match state.collections.operation(
        &headers,
        &auth,
        &target.tenant,
        "PATCH",
        uri.path(),
        request_body,
    ) {
        Ok(operation) => operation,
        Err(error) => return error,
    };
    if let Err(error) = state.collections.refresh(&mut catalog) {
        return error;
    }
    match state.collections.prior(&operation) {
        Ok(Some(response)) => return response,
        Ok(None) => {}
        Err(error) => return error,
    }
    let Some(old) = catalog.resources.get(&target.name) else {
        return failure(StatusCode::NOT_FOUND, "resource missing");
    };
    if old.revision != body.expected_revision {
        return failure(StatusCode::CONFLICT, "resource revision changed");
    }
    let Some(revision) = old.revision.checked_add(1) else {
        return failure(StatusCode::CONFLICT, "revision exhausted");
    };
    let mut updated = old.clone();
    updated.labels = body.labels;
    updated.revision = revision;
    let mut next = catalog.clone();
    next.resources.insert(target.name, updated.clone());
    let view = match resource_view(&state, &updated).await {
        Ok(value) => value,
        Err(error) => return error,
    };
    match state
        .collections
        .publish(next, operation, StatusCode::OK, view)
    {
        Ok((next, status, body)) => {
            *catalog = next;
            (status, Json(body)).into_response()
        }
        Err(e) => e,
    }
}

async fn list(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    OriginalUri(uri): OriginalUri,
    Query(page): Query<Page>,
) -> Response {
    let target = match target(uri.path(), true) {
        Ok(t) => t,
        Err(e) => return e,
    };
    if page.page_size == 0
        || page.page_size > 100
        || page.page_token.as_ref().is_some_and(|id| !identifier(id))
    {
        return failure(StatusCode::BAD_REQUEST, "invalid page size or token");
    }
    let mut catalog = state.collections.catalog.lock().await;
    let current = match authorize(
        &state,
        &auth,
        (!target.tenant.is_empty()).then_some(target.tenant.as_str()),
        Scope::Read,
    )
    .await
    {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(error) = state.collections.refresh(&mut catalog) {
        return error;
    }
    if target
        .parent
        .as_ref()
        .is_some_and(|parent| !catalog.resources.contains_key(parent))
    {
        return failure(StatusCode::NOT_FOUND, "parent resource missing");
    }
    let policy = match super::resource_policy::snapshot(&state) {
        Ok(policy) => policy,
        Err(error) => return error,
    };
    let mut resources = Vec::new();
    for resource in catalog.resources.values().filter(|resource| {
        resource.kind == target.kind
            && resource.parent == target.parent
            && page
                .page_token
                .as_ref()
                .is_none_or(|token| resource.id > *token)
    }) {
        if current
            .allowed_domains
            .as_ref()
            .is_some_and(|ids| !ids.contains(&resource.tenant_id))
        {
            continue;
        }
        if target.kind == "tenants"
            && !state
                .keystore
                .get(&KeyId::new(&resource.tenant_id))
                .await
                .is_ok_and(|domain| {
                    domain.key_type == KeyType::Domain && domain.state == KeyState::Active
                })
        {
            continue;
        }
        if !super::resource_policy::allowed(
            &state,
            &auth,
            policy.as_ref(),
            std::slice::from_ref(&resource.name),
        ) {
            continue;
        }
        let value = match resource_view(&state, resource).await {
            Ok(value) => value,
            Err(error) => return error,
        };
        resources.push(value);
        if resources.len() > page.page_size {
            break;
        }
    }
    let next = if resources.len() > page.page_size {
        resources.pop();
        resources
            .last()
            .map(|r| r["id"].as_str().expect("resource ID").to_owned())
    } else {
        None
    };
    Json(serde_json::json!({"resources":resources,"next_page_token":next})).into_response()
}

pub(super) fn routes() -> Router<Shared> {
    let mut router = provisioning::routes()
        .merge(native_import::routes())
        .route(KEY_CREATION_STATUS_PATH, get(key_creation::status));
    for (collection, item) in [
        ("/api/v2/kms/tenants", "tenant"),
        ("/api/v2/kms/tenants/:tenant/projects", "project"),
        (
            "/api/v2/kms/tenants/:tenant/projects/:project/locations",
            "location",
        ),
        (
            "/api/v2/kms/tenants/:tenant/projects/:project/locations/:location/key-rings",
            "ring",
        ),
        (
            "/api/v2/kms/tenants/:tenant/projects/:project/locations/:location/key-rings/:ring/keys",
            "key",
        ),
    ] {
        router = router.route(collection, get(list).post(create));
        router = router.route(
            &format!("{collection}/:{item}"),
            get(get_resource).patch(patch_resource),
        );
    }
    #[cfg(feature = "postgres-backend")]
    let router = router
        .route(
            "/api/v2/kms/tenants/:tenant/operations/:operation",
            get(get_operation),
        )
        .route(
            "/api/v2/kms/tenants/:tenant/outbox/claim",
            axum::routing::post(claim_outbox),
        )
        .route(
            "/api/v2/kms/tenants/:tenant/outbox/:event/ack",
            axum::routing::post(acknowledge_outbox),
        );
    router
}

#[cfg(feature = "postgres-backend")]
pub(super) fn initialize_postgres_catalog() -> Result<(), String> {
    postgres::Database::initialize()
}

#[cfg(feature = "postgres-backend")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimOutbox {
    worker_id: String,
    lease_seconds: u32,
}

#[cfg(feature = "postgres-backend")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckOutbox {
    worker_id: String,
    lease_token: String,
}

#[cfg(feature = "postgres-backend")]
fn database(state: &Shared) -> Result<&postgres::Database, Response> {
    state.collections.postgres.as_ref().ok_or_else(|| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "PostgreSQL metadata is required",
        )
    })
}

#[cfg(feature = "postgres-backend")]
fn worker_owner(auth: &AuthContext, worker: &str) -> Result<String, Response> {
    if !identifier(worker) {
        return Err(failure(StatusCode::BAD_REQUEST, "invalid outbox worker ID"));
    }
    Ok(hex::encode(sha2::Sha256::digest(
        serde_json::to_vec(&(auth.key_id.as_str(), worker))
            .map_err(|_| failure(StatusCode::BAD_REQUEST, "invalid worker identity"))?,
    )))
}

#[cfg(feature = "postgres-backend")]
async fn get_operation(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path((tenant, operation)): Path<(String, String)>,
) -> Response {
    if !native_key_id(&tenant) {
        return failure(StatusCode::BAD_REQUEST, "invalid tenant ID");
    }
    if operation.is_empty()
        || operation.len() > 128
        || !operation
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return failure(StatusCode::BAD_REQUEST, "invalid operation ID");
    }
    if let Err(error) = authorize(&state, &auth, Some(&tenant), Scope::Manage).await {
        return error;
    }
    let database = match database(&state) {
        Ok(database) => database,
        Err(error) => return error,
    };
    match database.operation(auth.key_id, tenant, operation) {
        Ok(value) => Json(value).into_response(),
        Err(error) => error,
    }
}

#[cfg(feature = "postgres-backend")]
async fn claim_outbox(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(tenant): Path<String>,
    Json(body): Json<ClaimOutbox>,
) -> Response {
    if !native_key_id(&tenant) {
        return failure(StatusCode::BAD_REQUEST, "invalid tenant ID");
    }
    if body.lease_seconds == 0 || body.lease_seconds > 60 {
        return failure(
            StatusCode::BAD_REQUEST,
            "outbox lease must be 1 to 60 seconds",
        );
    }
    if let Err(error) = authorize(&state, &auth, Some(&tenant), Scope::OutboxDeliver).await {
        return error;
    }
    let owner = match worker_owner(&auth, &body.worker_id) {
        Ok(owner) => owner,
        Err(error) => return error,
    };
    let database = match database(&state) {
        Ok(database) => database,
        Err(error) => return error,
    };
    match database.claim(tenant, owner, body.lease_seconds) {
        Ok(value) => Json(value).into_response(),
        Err(error) => error,
    }
}

#[cfg(feature = "postgres-backend")]
async fn acknowledge_outbox(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path((tenant, event)): Path<(String, String)>,
    Json(body): Json<AckOutbox>,
) -> Response {
    if !native_key_id(&tenant) {
        return failure(StatusCode::BAD_REQUEST, "invalid tenant ID");
    }
    if !native_key_id(&event) {
        return failure(StatusCode::BAD_REQUEST, "invalid event ID");
    }
    if body.lease_token.len() != 32 {
        return failure(StatusCode::BAD_REQUEST, "invalid outbox lease token");
    }
    let token = match hex::decode(&body.lease_token) {
        Ok(token) if token.len() == 16 => token,
        _ => return failure(StatusCode::BAD_REQUEST, "invalid outbox lease token"),
    };
    if let Err(error) = authorize(&state, &auth, Some(&tenant), Scope::OutboxDeliver).await {
        return error;
    }
    let owner = match worker_owner(&auth, &body.worker_id) {
        Ok(owner) => owner,
        Err(error) => return error,
    };
    let database = match database(&state) {
        Ok(database) => database,
        Err(error) => return error,
    };
    match database.acknowledge(tenant, owner, event, token) {
        Ok(()) => Json(serde_json::json!({"status":"acknowledged"})).into_response(),
        Err(error) => error,
    }
}
