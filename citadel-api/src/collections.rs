//! Versioned metadata collections. A tenant is explicitly bound to an existing Domain key.
use super::*;
use axum::extract::{OriginalUri, Query};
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
    resources: BTreeMap<String, Resource>,
}

pub(super) struct Store {
    _lease: std::fs::File,
    path: PathBuf,
    catalog: Mutex<Catalog>,
    unavailable: AtomicBool,
}

impl Store {
    pub(super) async fn retire_unbound(
        &self,
        keystore: &Keystore,
        id: &KeyId,
        operation: &str,
        expected_revision: u64,
        inventory_revision: u64,
        actor: &str,
    ) -> Result<citadel_keystore::retirement::KeyRetirement, KeystoreError> {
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
        let path = directory.join("resource-collections.json");
        let catalog = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Catalog {
                schema_version: 1,
                resources: BTreeMap::new(),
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
            unavailable: AtomicBool::new(false),
        })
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
    if !matches!(catalog.schema_version, 1 | 2) || catalog.resources.len() > MAX_RESOURCES {
        return Err("unsupported or oversized resource catalog".into());
    }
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
    write: bool,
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
    if !has_scope(
        &entry.scopes,
        &if write { Scope::Manage } else { Scope::Read },
    ) {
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Create {
    id: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

#[derive(Deserialize)]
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
    Json(body): Json<Create>,
) -> Response {
    let mut target = match target(uri.path(), true) {
        Ok(t) => t,
        Err(e) => return e,
    };
    if !identifier(&body.id) || !labels_valid(&body.labels) {
        return failure(StatusCode::BAD_REQUEST, "invalid resource ID or labels");
    }
    target.id = body.id;
    target.name.push('/');
    target.name.push_str(&target.id);
    if target.kind == "tenants" {
        target.tenant = target.id.clone();
    }
    let mut catalog = state.collections.catalog.lock().await;
    if let Err(e) = authorize(&state, &auth, Some(&target.tenant), true).await {
        return e;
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
        next.schema_version = 2;
    }
    next.resources.insert(target.name, resource.clone());
    let view = match resource_view(&state, &resource).await {
        Ok(value) => value,
        Err(error) => return error,
    };
    match state.collections.commit(next) {
        Ok(next) => {
            *catalog = next;
            (StatusCode::CREATED, Json(view)).into_response()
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
    let catalog = state.collections.catalog.lock().await;
    if let Err(e) = authorize(&state, &auth, Some(&target.tenant), false).await {
        return e;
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
    Json(body): Json<Patch>,
) -> Response {
    let target = match target(uri.path(), false) {
        Ok(t) => t,
        Err(e) => return e,
    };
    if !labels_valid(&body.labels) {
        return failure(StatusCode::BAD_REQUEST, "invalid labels");
    }
    let mut catalog = state.collections.catalog.lock().await;
    if let Err(e) = authorize(&state, &auth, Some(&target.tenant), true).await {
        return e;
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
    match state.collections.commit(next) {
        Ok(next) => {
            *catalog = next;
            Json(view).into_response()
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
    let catalog = state.collections.catalog.lock().await;
    let current = match authorize(
        &state,
        &auth,
        (!target.tenant.is_empty()).then_some(target.tenant.as_str()),
        false,
    )
    .await
    {
        Ok(a) => a,
        Err(e) => return e,
    };
    if target
        .parent
        .as_ref()
        .is_some_and(|parent| !catalog.resources.contains_key(parent))
    {
        return failure(StatusCode::NOT_FOUND, "parent resource missing");
    }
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
    let mut router = Router::new();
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
    router
}
