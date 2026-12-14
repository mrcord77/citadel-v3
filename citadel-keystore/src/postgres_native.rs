//! Explicit software-only native record admission. Not selected by the HTTP API.
//! One PostgreSQL authority serializes encrypted native records; conditional
//! replacement refuses stale writers and a separately retained floor rejects rollback.
use crate::postgres_replay::{PostgresReplayStore, StateTransaction};
use crate::revocations::{History, Revocations};
use crate::{
    KeyId, KeyMetadata, KeyState, KeyType, KeystoreError, ReplayError, SecretKeyMaterial,
    StorageBackend,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;
#[path = "postgres_native_checkpoint.rs"]
mod checkpoint;

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_KEYS: usize = 10_000;
const CANARY: &[u8] = b"Citadel PostgreSQL native software enrollment v1";
const MARKER: &str = ".postgres-native-binding";

#[derive(Serialize)]
struct Snapshot {
    generation: i64,
    keys: BTreeMap<String, KeyMetadata>,
}

pub struct PostgresNativeStore {
    connection: Arc<PostgresReplayStore>,
    namespace: Vec<u8>,
    deployment: String,
    history: Revocations,
    floor: checkpoint::Checkpoint,
    master: Zeroizing<[u8; 32]>,
    marker: serde_json::Value,
}
fn failure() -> ReplayError {
    ReplayError::new("transactional native key authority unavailable")
}
fn storage(error: impl std::fmt::Display) -> KeystoreError {
    KeystoreError::StorageError(error.to_string())
}
fn same(a: &KeyMetadata, b: &KeyMetadata) -> Result<bool, ReplayError> {
    Ok(serde_json::to_value(a).map_err(|_| failure())?
        == serde_json::to_value(b).map_err(|_| failure())?)
}
fn canonical_json(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let ordered: BTreeMap<_, _> = map.into_iter().collect();
            serde_json::Value::Object(
                ordered
                    .into_iter()
                    .map(|(key, value)| (key, canonical_json(value)))
                    .collect(),
            )
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(canonical_json).collect())
        }
        other => other,
    }
}
fn canonical_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}
fn identity_key(connection: &PostgresReplayStore) -> KeyId {
    let identity = connection.state_identity();
    let digest = Sha256::digest(format!(
        "citadel-native-enrollment:{}:{}",
        identity.0, identity.1
    ));
    KeyId::new(hex::encode(&digest[..16]))
}
impl PostgresNativeStore {
    fn configured(master: [u8; 32]) -> Result<Arc<Self>, KeystoreError> {
        if !cfg!(target_os = "linux") {
            return Err(storage(
                "native PostgreSQL checkpoint publication requires Linux",
            ));
        }
        let connection = Arc::new(PostgresReplayStore::from_env().map_err(storage)?);
        let history = Revocations::configured()
            .map_err(storage)?
            .ok_or_else(|| storage("native PostgreSQL requires independently retained denials"))?;
        let deployment = history.deployment().map_err(storage)?;
        let floor = checkpoint::Checkpoint::configured()
            .map_err(storage)?
            .ok_or_else(|| {
                storage("native PostgreSQL requires a separately retained checkpoint")
            })?;
        let identity = connection.state_identity();
        let marker = serde_json::json!({"backend":"postgres-native-software","version":1,"namespace":identity.0,"authority":identity.1,"deployment":deployment,"checkpoint_path":floor.path()});
        Ok(Arc::new(Self {
            namespace: hex::decode(identity.0).map_err(storage)?,
            connection,
            history,
            deployment,
            floor,
            master: Zeroizing::new(master),
            marker,
        }))
    }
    /// Explicitly enroll a new empty native store. Never imports or overwrites files.
    pub fn initialize(directory: &FsPath, master: [u8; 32]) -> Result<(), KeystoreError> {
        if !directory.is_absolute() || !directory.is_dir() {
            return Err(storage("existing absolute native directory required"));
        }
        let _writer = crate::storage::acquire_store_writer(
            directory
                .parent()
                .ok_or_else(|| storage("native directory parent required"))?,
        )
        .map_err(storage)?;
        let db = Self::configured(master)?;
        db.history.check_location(directory).map_err(storage)?;
        for item in std::fs::read_dir(directory).map_err(storage)? {
            let path = item.map_err(storage)?.path();
            if path.extension().is_some_and(|e| e == "json") {
                return Err(storage("native PostgreSQL enrollment requires an empty file store; migration is not implicit"));
            }
        }
        let mut locked = db.floor.lock(true).map_err(storage)?;
        let fresh =
            crate::rekey::encrypt_material(&db.master, &identity_key(&db.connection), 1, CANARY)
                .map_err(storage)?;
        let canary = match &fresh {
            SecretKeyMaterial::Encrypted(value) => value.clone(),
            _ => return Err(storage("encrypted enrollment required")),
        };
        let next = Arc::clone(&db);
        db.connection.state_transaction(move |tx| {
            tx.execute("SELECT pg_advisory_xact_lock(86184004311004)",&[]).map_err(|_|failure())?;
            let exists:bool=tx.query_one("SELECT to_regclass('citadel_state.native_key_schema') IS NOT NULL",&[]).map_err(|_|failure())?.get(0);
            if !exists {
                let partial:bool=tx.query_one("SELECT to_regclass('citadel_state.native_key_authorities') IS NOT NULL",&[]).map_err(|_|failure())?.get(0);
                if partial {return Err(failure());}
                tx.batch_execute(include_str!("postgres_native_schema.sql")).map_err(|_|failure())?;
            }
            next.schema(tx)?;
            if tx.query_opt("SELECT namespace FROM citadel_state.native_key_authorities WHERE namespace=$1 FOR UPDATE",&[&&next.namespace[..]]).map_err(|_|failure())?.is_none() {
                let empty=serde_json::to_vec(&BTreeMap::<String,KeyMetadata>::new()).map_err(|_|failure())?;
                tx.execute("INSERT INTO citadel_state.native_key_authorities(namespace,revision,payload,deployment,checkpoint_id,canary) VALUES($1,0,$2,$3,'',$4)",&[&&next.namespace[..],&empty,&next.deployment,&canary]).map_err(|_|failure())?;
            }
            let (snapshot,expected)=next.read_snapshot(tx,false)?;
            let id=locked.enroll(&next.connection.state_identity(),if expected.is_empty(){None}else{Some(expected.as_str())},&snapshot)?;
            tx.execute("UPDATE citadel_state.native_key_authorities SET checkpoint_id=$2 WHERE namespace=$1",&[&&next.namespace[..],&id]).map_err(|_|failure())?;
            Ok(locked)
        }).map_err(storage)?;
        db.bind(directory)
    }
    /// Open only an explicitly enrolled native store and validate its actual master.
    pub fn open(directory: &FsPath, master: [u8; 32]) -> Result<Arc<Self>, KeystoreError> {
        let db = Self::configured(master)?;
        db.history.check_location(directory).map_err(storage)?;
        db.check_binding(directory)?;
        db.transaction(|_, _| Ok(())).map_err(storage)?;
        Ok(db)
    }
    /// Erase only the handle type; the authority and worker pool remain shared.
    pub fn backend(self: Arc<Self>) -> Arc<dyn StorageBackend> {
        Arc::new(self)
    }
    fn schema(&self, tx: &mut StateTransaction<'_>) -> Result<(), ReplayError> {
        let version: i32 = tx
            .query_one(
                "SELECT version FROM citadel_state.native_key_schema WHERE singleton=true",
                &[],
            )
            .map_err(|_| failure())?
            .get(0);
        if version != 1 {
            return Err(failure());
        }
        tx.query("SELECT namespace,revision,payload,deployment,checkpoint_id,canary FROM citadel_state.native_key_authorities LIMIT 0",&[]).map_err(|_|failure())?;
        Ok(())
    }
    fn read_snapshot(
        &self,
        tx: &mut StateTransaction<'_>,
        lock: bool,
    ) -> Result<(Snapshot, String), ReplayError> {
        self.schema(tx)?;
        let sql = if lock {
            "SELECT revision,payload,deployment,checkpoint_id,canary FROM citadel_state.native_key_authorities WHERE namespace=$1 FOR UPDATE"
        } else {
            "SELECT revision,payload,deployment,checkpoint_id,canary FROM citadel_state.native_key_authorities WHERE namespace=$1"
        };
        let row = tx
            .query_opt(sql, &[&&self.namespace[..]])
            .map_err(|_| failure())?
            .ok_or_else(failure)?;
        let generation: i64 = row.get(0);
        let bytes: Vec<u8> = row.get(1);
        let deployment: String = row.get(2);
        let expected: String = row.get(3);
        let canary: String = row.get(4);
        if generation < 0 || bytes.len() > MAX_BYTES || deployment != self.deployment {
            return Err(failure());
        }
        let plain = crate::rekey::decrypt_material(
            &self.master,
            &identity_key(&self.connection),
            1,
            &canary,
        )
        .map_err(|_| failure())?;
        if plain.as_slice() != CANARY {
            return Err(failure());
        }
        let keys: BTreeMap<String, KeyMetadata> =
            serde_json::from_slice(&bytes).map_err(|_| failure())?;
        if keys.len() > MAX_KEYS {
            return Err(failure());
        }
        for (id, key) in &keys {
            if id != key.id.as_str() {
                return Err(failure());
            }
            self.validate_record(key)?;
        }
        Ok((Snapshot { generation, keys }, expected))
    }
    fn validate_record(&self, key: &KeyMetadata) -> Result<(), ReplayError> {
        if !canonical_id(key.id.as_str())
            || !matches!(
                key.key_type,
                KeyType::Root | KeyType::Domain | KeyType::KeyEncrypting | KeyType::DataEncrypting
            )
            || key.retirement.is_some()
            || key.versions.is_empty()
        {
            return Err(failure());
        }
        let mut seen = std::collections::HashSet::new();
        for version in &key.versions {
            version.validate().map_err(|_| failure())?;
            if matches!(
                version.record_suite,
                Some(crate::types::RecordSuite::DualProvider)
            ) {
                return Err(failure());
            }
            if version.version == 0
                || !seen.insert(version.version)
                || version.public_key_hex.len() > 16_384
            {
                return Err(failure());
            }
            match &version.secret_key_material {
                SecretKeyMaterial::Encrypted(encoded)
                    if matches!(key.key_type, KeyType::Root | KeyType::Domain)
                        && encoded.len() <= 65_536 =>
                {
                    crate::rekey::decrypt_material(&self.master, &key.id, version.version, encoded)
                        .map_err(|_| failure())?;
                }
                SecretKeyMaterial::CitadelWrapped(encoded)
                    if !matches!(key.key_type, KeyType::Root | KeyType::Domain)
                        && encoded.len() <= 65_536 => {}
                SecretKeyMaterial::Destroyed => {}
                _ => return Err(failure()),
            }
        }
        if !seen.contains(&key.current_version) {
            return Err(failure());
        }
        Ok(())
    }
    fn transaction<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut StateTransaction<'_>, &mut Snapshot) -> Result<T, ReplayError>
            + Send
            + 'static,
    ) -> Result<T, ReplayError> {
        let db = Arc::clone(self);
        let locked = self.floor.lock(false)?;
        let (value, snapshot, mut locked) = self.connection.state_transaction(move |tx| {
            let (mut snapshot, expected) = db.read_snapshot(tx, true)?;
            locked.check(&db.connection.state_identity(), Some(&expected), &snapshot)?;
            let value = operation(tx, &mut snapshot)?;
            Ok((value, snapshot, locked))
        })?;
        locked.advance(&snapshot)?;
        Ok(value)
    }
    fn current(self: &Arc<Self>) -> Result<Snapshot, KeystoreError> {
        self.transaction(|_, snapshot| {
            Ok(Snapshot {
                generation: snapshot.generation,
                keys: snapshot.keys.clone(),
            })
        })
        .map_err(storage)
    }
    fn effective(history: &History, mut key: KeyMetadata) -> Result<KeyMetadata, ReplayError> {
        history.apply_requests(&mut key);
        if history.blocks(&key) {
            return Err(failure());
        }
        Ok(key)
    }
    fn validate_ancestors(
        snapshot: &Snapshot,
        history: &History,
        key: &KeyMetadata,
    ) -> Result<(), ReplayError> {
        use crate::hierarchy::KeyRole;
        for version in &key.versions {
            if matches!(
                version.secret_key_material,
                SecretKeyMaterial::CitadelWrapped(_)
            ) {
                let wrapping = version.wrapping_key_id.as_ref().ok_or_else(failure)?;
                if key.parent_id.as_ref().map(KeyId::as_str) != Some(wrapping.as_str()) {
                    return Err(failure());
                }
                let parent = Self::effective(
                    history,
                    snapshot.keys.get(wrapping).cloned().ok_or_else(failure)?,
                )?;
                let number = version.wrapping_key_version.ok_or_else(failure)?;
                let retained = parent.get_version(number).ok_or_else(failure)?;
                if retained.is_destroyed() || retained.disabled {
                    return Err(failure());
                }
            }
        }
        let mut child = key.clone();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..10 {
            if !seen.insert(child.id.to_string()) {
                return Err(failure());
            }
            let Some(parent) = &child.parent_id else {
                return if child.key_type == KeyType::Root {
                    Ok(())
                } else {
                    Err(failure())
                };
            };
            let parent = Self::effective(
                history,
                snapshot
                    .keys
                    .get(parent.as_str())
                    .cloned()
                    .ok_or_else(failure)?,
            )?;
            if !KeyRole::from(parent.key_type).can_wrap(KeyRole::from(child.key_type)) {
                return Err(failure());
            }
            if matches!(
                key.state,
                KeyState::Pending | KeyState::Active | KeyState::Rotated
            ) && !matches!(parent.state, KeyState::Active | KeyState::Rotated)
            {
                return Err(failure());
            }
            child = parent;
        }
        Err(failure())
    }
    fn publish(
        self: &Arc<Self>,
        expected: Option<KeyMetadata>,
        replacement: KeyMetadata,
    ) -> Result<(), KeystoreError> {
        let db = Arc::clone(self);
        let committed = self.transaction(move |tx,snapshot| {
            db.validate_record(&replacement)?;
            if replacement.state == KeyState::Destroyed || replacement.policy_id.is_some() || !replacement.destruction_schedules.is_empty() || replacement.rotation_schedule.is_some() {
                return Err(failure());
            }
            let history=db.history.snapshot().map_err(|_|failure())?;
            match expected {
                Some(expected)=>{
                    let current=snapshot.keys.get(expected.id.as_str()).cloned().ok_or_else(failure)?;
                    let current=Self::effective(&history,current)?;
                    if !same(&current,&expected)? {return Ok(false);}
                    if replacement.id!=expected.id || replacement.key_type!=expected.key_type || replacement.parent_id!=expected.parent_id || replacement.created_at!=expected.created_at {return Err(failure());}
                }
                None=>if snapshot.keys.contains_key(replacement.id.as_str()) || replacement.state!=KeyState::Pending || replacement.current_version!=1 || replacement.versions.len()!=1 {return Err(failure());},
            }
            Self::validate_ancestors(snapshot,&history,&replacement)?;
            db.history.before_put(&replacement).map_err(|_|failure())?;
            snapshot.keys.insert(replacement.id.to_string(),replacement);
            if snapshot.keys.len()>MAX_KEYS {return Err(failure());}
            let bytes=serde_json::to_vec(&snapshot.keys).map_err(|_|failure())?;
            if bytes.len()>MAX_BYTES {return Err(failure());}
            let next=snapshot.generation.checked_add(1).ok_or_else(failure)?;
            let changed=tx.execute("UPDATE citadel_state.native_key_authorities SET revision=$2,payload=$3 WHERE namespace=$1 AND revision=$4",&[&&db.namespace[..],&next,&bytes,&snapshot.generation]).map_err(|_|failure())?;
            if changed!=1 {return Err(failure());}snapshot.generation=next;Ok(true)
        }).map_err(storage)?;
        if !committed {
            return Err(KeystoreError::PolicyViolation(
                "native record changed since observation".into(),
            ));
        }
        Ok(())
    }
    fn check_binding(&self, directory: &FsPath) -> Result<(), KeystoreError> {
        let path = directory.join(MARKER);
        let meta = std::fs::symlink_metadata(&path).map_err(storage)?;
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 2048 {
            return Err(storage("invalid native PostgreSQL binding"));
        }
        let actual: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).map_err(storage)?).map_err(storage)?;
        if actual != self.marker {
            return Err(storage("native PostgreSQL enrollment identity differs"));
        }
        Ok(())
    }
    fn bind(&self, directory: &FsPath) -> Result<(), KeystoreError> {
        let path = directory.join(MARKER);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => self.check_binding(directory),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                persist(&path, &serde_json::to_vec(&self.marker).map_err(storage)?)
                    .map_err(storage)?;
                self.check_binding(directory)
            }
            Err(e) => Err(storage(e)),
        }
    }
}

// Arc is the concrete backend handle, keeping its bounded shared worker pool
// stable while independent Keystore contexts and processes use the authority.
impl StorageBackend for Arc<PostgresNativeStore> {
    fn get(&self, id: &KeyId) -> Result<Option<KeyMetadata>, KeystoreError> {
        let snapshot = self.current()?;
        let history = self.history.snapshot().map_err(storage)?;
        snapshot
            .keys
            .get(id.as_str())
            .cloned()
            .map(|key| PostgresNativeStore::effective(&history, key).map_err(storage))
            .transpose()
    }
    fn put(&self, meta: &KeyMetadata) -> Result<(), KeystoreError> {
        self.publish(None, meta.clone())
    }
    fn compare_and_put(
        &self,
        expected: &KeyMetadata,
        replacement: &KeyMetadata,
    ) -> Result<(), KeystoreError> {
        self.publish(Some(expected.clone()), replacement.clone())
    }
    fn delete(&self, _id: &KeyId) -> Result<(), KeystoreError> {
        Err(storage(
            "native PostgreSQL metadata deletion requires a separate retirement contract",
        ))
    }
    fn list(&self) -> Result<Vec<KeyMetadata>, KeystoreError> {
        let snapshot = self.current()?;
        let history = self.history.snapshot().map_err(storage)?;
        snapshot
            .keys
            .into_values()
            .map(|key| PostgresNativeStore::effective(&history, key).map_err(storage))
            .collect()
    }
    fn list_by_state(&self, state: KeyState) -> Result<Vec<KeyMetadata>, KeystoreError> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|key| key.state == state)
            .collect())
    }
    fn list_by_parent(&self, parent: &KeyId) -> Result<Vec<KeyMetadata>, KeystoreError> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|key| key.parent_id.as_ref() == Some(parent))
            .collect())
    }
    fn destroy_key_metadata(&self, _meta: &KeyMetadata) -> Result<(), KeystoreError> {
        Err(storage("native PostgreSQL destruction is not qualified"))
    }
    fn check_version_retention(&self, _id: &KeyId, _version: u32) -> Result<(), KeystoreError> {
        Err(storage(
            "native PostgreSQL version destruction is not qualified",
        ))
    }
}
fn persist(path: &FsPath, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("native checkpoint parent required"))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_digest_input_preserves_arrays_and_sorts_nested_objects() {
        let first: serde_json::Value =
            serde_json::from_str(r#"{"z":[{"b":2,"a":1}],"a":0}"#).unwrap();
        let second: serde_json::Value =
            serde_json::from_str(r#"{"a":0,"z":[{"a":1,"b":2}]}"#).unwrap();
        let bytes = serde_json::to_vec(&canonical_json(first)).unwrap();
        assert_eq!(bytes, br#"{"a":0,"z":[{"a":1,"b":2}]}"#);
        assert_eq!(bytes, serde_json::to_vec(&canonical_json(second)).unwrap());
    }
}
