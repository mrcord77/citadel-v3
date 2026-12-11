//! Authenticated native catalog attachments and restartable offline publication.
use super::*;
use crate::storage::{FileBackend, StorageBackend};
use crate::types::{KeyId, KeyType};
use serde_json::Value;
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;

const MARKER: &str = ".native-restore-in-progress";
const RECEIPT: &str = ".native-recovery-receipt";
const STAGE: &str = ".native-recovery-stage";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Operation {
    schema: u32,
    archive_sha256: String,
    deployment: String,
    catalog_sha256: String,
}

pub fn ensure_native_ready(directory: &Path) -> Result<(), String> {
    match fs::symlink_metadata(directory.join(MARKER)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(
            "native recovery is incomplete; retry backup restore-native with its original package"
                .into(),
        ),
    }
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn key_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("invalid native catalog {field}"))
}

fn parts(name: &str) -> Result<Vec<&str>, String> {
    let parts: Vec<_> = name.split('/').collect();
    let kinds = ["tenants", "projects", "locations", "key-rings", "keys"];
    if !matches!(parts.len(), 2 | 4 | 6 | 8 | 10)
        || parts.iter().enumerate().any(|(index, part)| {
            if index % 2 == 0 {
                kinds[index / 2] != *part
            } else {
                !identifier(part)
            }
        })
    {
        return Err("invalid native catalog resource path".into());
    }
    Ok(parts)
}

fn domain<'a>(keys: &BTreeMap<&str, &'a KeyMetadata>, id: &str) -> Result<&'a str, String> {
    let mut key = *keys
        .get(id)
        .ok_or("catalog references a key absent from native inventory")?;
    for _ in 0..10 {
        if key.key_type == KeyType::Domain {
            return Ok(key.id.as_str());
        }
        key = *keys
            .get(
                key.parent_id
                    .as_ref()
                    .ok_or("catalog key has no Domain")?
                    .as_str(),
            )
            .ok_or("catalog key parent is absent from native inventory")?;
    }
    Err("native catalog key hierarchy is cyclic or too deep".into())
}

/// Validate the recovery attachment and its references against the authenticated
/// native inventory. The API applies its normal catalog admission checks again.
pub(super) fn validate_catalog(catalog: &Value, inventory: &[KeyMetadata]) -> Result<(), String> {
    let object = catalog
        .as_object()
        .ok_or("native catalog must be an object")?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "schema_version" | "resources" | "handles" | "creations" | "imports"
        )
    }) || !matches!(catalog["schema_version"].as_u64(), Some(1..=5))
    {
        return Err("unsupported native resource catalog".into());
    }
    let resources = catalog["resources"]
        .as_object()
        .ok_or("native resource catalog missing")?;
    let empty = serde_json::Map::new();
    let handles = match catalog.get("handles") {
        None => &empty,
        Some(value) => value.as_object().ok_or("invalid native handles")?,
    };
    let creations = match catalog.get("creations") {
        None => &empty,
        Some(value) => value
            .as_object()
            .ok_or("invalid native key creation reservations")?,
    };
    if !creations.is_empty() && !matches!(catalog["schema_version"].as_u64(), Some(4..=5)) {
        return Err("native key creation reservations require schema4".into());
    }
    let imports = match catalog.get("imports") {
        None => &empty,
        Some(value) => value.as_object().ok_or("invalid native import jobs")?,
    };
    if !imports.is_empty() && catalog["schema_version"].as_u64() != Some(5) {
        return Err("native import jobs require schema 5".into());
    }
    if resources.len() > 10_000
        || imports.len() > 10_000
        || handles.len() > 10_000
        || creations.len() > 10_000
        || serde_json::to_vec(catalog)
            .map_err(|e| e.to_string())?
            .len()
            > 16 * 1024 * 1024
    {
        return Err("native resource catalog exceeds its bound".into());
    }
    let mut keys = BTreeMap::new();
    for key in inventory {
        if !key_id(key.id.as_str()) || keys.insert(key.id.as_str(), key).is_some() {
            return Err("duplicate or invalid native key identity".into());
        }
    }
    for key in inventory {
        match &key.parent_id {
            Some(parent) => {
                let parent = keys
                    .get(parent.as_str())
                    .ok_or("native inventory has a missing parent")?;
                if !crate::hierarchy::KeyRole::from(parent.key_type)
                    .can_wrap(crate::hierarchy::KeyRole::from(key.key_type))
                {
                    return Err("invalid native inventory hierarchy".into());
                }
            }
            None if key.key_type == KeyType::Root => {}
            None => return Err("native inventory has an unparented child".into()),
        }
    }
    let mut bound = BTreeSet::new();
    for (name, resource) in resources {
        let p = parts(name)?;
        let parent = (p.len() > 2).then(|| p[..p.len() - 2].join("/"));
        let fields = resource.as_object().ok_or("invalid native resource")?;
        let labels = resource["labels"]
            .as_object()
            .ok_or("invalid native labels")?;
        if fields.len() != 7
            || fields.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "name" | "id" | "tenant_id" | "kind" | "parent" | "labels" | "revision"
                )
            })
            || labels.len() > 32
            || labels.iter().any(|(key, value)| {
                !identifier(key) || value.as_str().is_none_or(|v| v.len() > 256)
            })
            || text(resource, "name")? != name
            || text(resource, "id")? != p[p.len() - 1]
            || text(resource, "tenant_id")? != p[1]
            || text(resource, "kind")? != p[p.len() - 2]
            || match &parent {
                Some(parent) => resource["parent"].as_str() != Some(parent.as_str()),
                None => !resource["parent"].is_null(),
            }
            || parent
                .as_ref()
                .is_some_and(|name| !resources.contains_key(name))
            || resource["revision"]
                .as_u64()
                .is_none_or(|revision| revision == 0)
        {
            return Err("inconsistent native catalog resource".into());
        }
        let tenant = keys
            .get(p[1])
            .ok_or("catalog tenant is absent from native inventory")?;
        if tenant.key_type != KeyType::Domain {
            return Err("catalog tenant is not a Domain".into());
        }
        if p.len() == 10
            && (catalog["schema_version"].as_u64() < Some(2)
                || domain(&keys, p[9])? != p[1]
                || !bound.insert(p[9]))
        {
            return Err("native key binding belongs to another tenant or ring".into());
        }
    }
    let mut handle_keys = BTreeSet::new();
    for (name, handle) in handles {
        let (ring, id) = name
            .rsplit_once("/key-handles/")
            .ok_or("invalid native handle name")?;
        let p = parts(ring)?;
        let native = text(handle, "key_id")?;
        let parent = text(handle, "parent_key")?;
        let principal = text(handle, "principal")?;
        if handle.as_object().is_none_or(|v| v.len() != 5)
            || !matches!(catalog["schema_version"].as_u64(), Some(3..=4))
            || p.len() != 8
            || !resources.contains_key(ring)
            || !identifier(id)
            || text(handle, "ring")? != ring
            || principal.is_empty()
            || principal.len() > 128
            || !key_id(native)
            || !key_id(parent)
            || !handle_keys.insert(native)
            || domain(&keys, parent)? != p[1]
            || keys[parent].key_type != KeyType::KeyEncrypting
        {
            return Err("native handle binding is inconsistent with its inventory".into());
        }
        let ready = handle["ready"]
            .as_bool()
            .ok_or("invalid native handle readiness")?;
        match keys.get(native) {
            Some(key)
                if key.key_type == KeyType::Symmetric
                    && key.name == *name
                    && key.parent_id.as_ref().map(KeyId::as_str) == Some(parent) => {}
            None if !ready => {}
            _ => return Err("native handle key is absent or belongs to another source".into()),
        }
    }
    let mut creation_keys: BTreeSet<String> = handle_keys.into_iter().map(str::to_string).collect();
    for (index, value) in creations {
        use crate::keystore::reserved_generation::{
            reservation_index, CreationReservation, NativeCreationRequest,
        };
        let entry: CreationReservation<NativeCreationRequest> =
            serde_json::from_value(value.clone())
                .map_err(|_| "invalid native creation reservation")?;
        if !reservation_index(index)
            || !entry.valid()
            || !creation_keys.insert(entry.key_id.clone())
        {
            return Err("invalid or duplicate native creation identity".into());
        }
        let parent = keys
            .get(entry.request.as_ref().parent_key.as_str())
            .ok_or("native creation parent is absent")?;
        if parent.key_type != KeyType::KeyEncrypting {
            return Err("native creation parent is not a KEK".into());
        }
        match keys.get(entry.key_id.as_str()) {
            Some(key) if entry.request.matches(key) => {}
            None if !entry.ready => {}
            _ => {
                return Err("native creation identity is absent or differs from its request".into())
            }
        }
    }
    for (index, value) in imports {
        use crate::keystore::native_import::catalog::{Job, Phase};
        let job: Job =
            serde_json::from_value(value.clone()).map_err(|_| "invalid archived import job")?;
        let path = parts(&job.ring)?;
        let scope = &job.scope;
        let prefix = format!("{}/native-import-jobs/", job.ring);
        if !job.consistent()
            || path.len() != 8
            || path[1] != scope.domain_id
            || !resources.contains_key(&job.ring)
            || !index.strip_prefix(&prefix).is_some_and(identifier)
            || !creation_keys.insert(scope.key_id.clone())
            || !creation_keys.insert(scope.job_id.clone())
            || keys.contains_key(scope.job_id.as_str())
            || !keys
                .get(scope.parent_id.as_str())
                .is_some_and(|key| key.key_type == KeyType::KeyEncrypting)
            || domain(&keys, &scope.parent_id)? != scope.domain_id
        {
            return Err("archived import has an invalid scope or conflicting identity".into());
        }
        match (keys.get(scope.key_id.as_str()), job.phase) {
            (Some(key), Phase::Completed | Phase::Publishing)
                if key.key_type == KeyType::Symmetric
                    && key.name == job.intent.name
                    && key.parent_id.as_ref().map(KeyId::as_str)
                        == Some(scope.parent_id.as_str()) => {}
            (None, phase) if phase != Phase::Completed => {}
            _ => {
                return Err("archived import publication and native key inventory disagree".into())
            }
        }
    }
    Ok(())
}

pub(super) fn validate_material(keys: &[KeyMetadata], master: &[u8; 32]) -> Result<(), String> {
    for key in keys {
        for version in &key.versions {
            match &version.secret_key_material {
                crate::types::SecretKeyMaterial::Encrypted(encoded) => {
                    crate::rekey::decrypt_material(master, &key.id, version.version, encoded)?;
                }
                crate::types::SecretKeyMaterial::Plaintext(_)
                | crate::types::SecretKeyMaterial::DeviceWrapped(_) => {
                    return Err("native file package requires encrypted file-master custody".into());
                }
                _ => {}
            }
        }
    }
    Ok(())
}

pub fn create_native_backup(
    keys: &[KeyMetadata],
    catalog: &[u8],
    master: &[u8; 32],
    source_deployment: &str,
) -> Result<Vec<u8>, String> {
    if catalog.len() > 16 * 1024 * 1024 {
        return Err("native catalog exceeds its byte bound".into());
    }
    let value: Value =
        serde_json::from_slice(catalog).map_err(|_| "invalid native resource catalog")?;
    validate_catalog(&value, keys)?;
    let catalog =
        String::from_utf8(catalog.to_vec()).map_err(|_| "invalid native catalog encoding")?;
    validate_material(keys, master)?;
    let history =
        current_history()?.ok_or("native backup requires independently retained authority")?;
    if history.deployment() != source_deployment {
        return Err("native source belongs to another authority".into());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    encrypt_payload(
        &BackupPayload {
            schema_version: u32::from(NATIVE_VERSION),
            deployment: Some(history.deployment().into()),
            native_catalog: Some(catalog),
            created_at: Timestamp::now(),
            keys: keys.to_vec(),
            key_count: keys.len(),
        },
        master,
        NATIVE_VERSION,
        now,
    )
}

fn publish(path: &Path, bytes: &[u8], replace: bool) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or("publication requires a parent directory")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    temporary
        .write_all(bytes)
        .and_then(|_| temporary.as_file().sync_all())
        .map_err(|e| e.to_string())?;
    if replace {
        temporary.persist(path)
    } else {
        temporary.persist_noclobber(path)
    }
    .map_err(|e| e.to_string())?;
    sync_directory(parent)
}

fn sync_directory(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    fs::File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|e| e.to_string())?;
    let _ = path;
    Ok(())
}

pub fn publish_native_backup(path: &Path, bytes: &[u8]) -> Result<(), String> {
    publish(path, bytes, false)
}

fn operation(path: &Path) -> Result<Operation, String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > 4096 {
        return Err("invalid native recovery operation record".into());
    }
    serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|_| "invalid native recovery operation record".into())
}

fn remove_owned_directory(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(metadata) if metadata.is_dir() && !metadata.is_symlink() => {
            fs::remove_dir_all(path).map_err(|e| e.to_string())
        }
        _ => Err("native recovery directory is not a regular directory".into()),
    }
}

pub fn restore_native_package(
    directory: &Path,
    archive: &[u8],
    master: &[u8; 32],
) -> Result<usize, String> {
    // Authenticate and bind the complete package before touching the destination.
    let payload = decrypt_backup(archive, master)?;
    let catalog = payload
        .native_catalog
        .ok_or("native recovery package required; use backup restore for standalone backups")?;
    let catalog = catalog.into_bytes();
    let history =
        current_history()?.ok_or("native restore requires independently retained authority")?;
    if payload.deployment.as_deref() != Some(history.deployment()) {
        return Err("native package belongs to another authority".into());
    }
    let keys: Vec<_> = payload
        .keys
        .into_iter()
        .filter_map(|mut key| {
            history.apply_requests(&mut key);
            (!history.blocks(&key)).then_some(key)
        })
        .collect();
    let expected = Operation {
        schema: 1,
        archive_sha256: hex::encode(Sha256::digest(archive)),
        deployment: history.deployment().into(),
        catalog_sha256: hex::encode(Sha256::digest(&catalog)),
    };
    fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    let _writer = crate::storage::acquire_store_writer(directory)?;
    let marker = directory.join(MARKER);
    if marker.try_exists().map_err(|e| e.to_string())? {
        if operation(&marker)? != expected {
            return Err(
                "interrupted native recovery requires its original package and authority".into(),
            );
        }
    } else if directory
        .join(RECEIPT)
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        if operation(&directory.join(RECEIPT))? != expected
            || hex::encode(Sha256::digest(
                fs::read(directory.join("resource-collections.json")).map_err(|e| e.to_string())?,
            )) != expected.catalog_sha256
        {
            return Err("destination has another recovery or a changed catalog".into());
        }
        let inventory = FileBackend::new(directory.join("keys"))
            .and_then(|s| s.list())
            .map_err(|e| e.to_string())?;
        if keys
            .iter()
            .any(|key| !inventory.iter().any(|actual| actual.id == key.id))
        {
            return Err("completed recovery is missing retained native material".into());
        }
        return Ok(keys.len());
    } else {
        if fs::read_dir(directory)
            .map_err(|e| e.to_string())?
            .any(|entry| {
                entry.is_err() || entry.is_ok_and(|e| e.file_name() != "resource-collections.lock")
            })
        {
            return Err("native recovery requires a fresh destination".into());
        }
        publish(
            &marker,
            &serde_json::to_vec(&expected).map_err(|e| e.to_string())?,
            false,
        )?;
    }
    let stage = directory.join(STAGE);
    remove_owned_directory(&stage)?;
    fs::create_dir(&stage).map_err(|e| e.to_string())?;
    fs::create_dir(stage.join("keys")).map_err(|e| e.to_string())?;
    publish(
        &stage.join("keys/.revocation-authority"),
        expected.deployment.as_bytes(),
        false,
    )?;
    let storage = FileBackend::new(stage.join("keys")).map_err(|e| e.to_string())?;
    let mut restored = 0;
    for key in keys {
        storage.put(&key).map_err(|e| e.to_string())?;
        restored += 1;
    }
    publish(&stage.join("resource-collections.json"), &catalog, false)?;
    // Only this operation can have populated a fenced fresh destination.
    // Rebuilding the stage on retry also applies the latest retained denials.
    remove_owned_directory(&directory.join("keys"))?;
    fs::rename(stage.join("keys"), directory.join("keys")).map_err(|e| e.to_string())?;
    fs::rename(
        stage.join("resource-collections.json"),
        directory.join("resource-collections.json"),
    )
    .map_err(|e| e.to_string())?;
    sync_directory(directory)?;
    FileBackend::new(directory.join("keys"))
        .and_then(|store| store.list())
        .map_err(|e| e.to_string())?;
    publish(
        &directory.join(RECEIPT),
        &serde_json::to_vec(&expected).map_err(|e| e.to_string())?,
        true,
    )?;
    remove_owned_directory(&stage)?;
    fs::remove_file(marker).map_err(|e| e.to_string())?;
    sync_directory(directory)?;
    Ok(restored)
}
