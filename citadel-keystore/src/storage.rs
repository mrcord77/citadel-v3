// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Storage backends: where key metadata and material live.

use crate::error::KeystoreError;
use crate::revocations::{History, Revocations};
use crate::types::{KeyId, KeyMetadata, KeyState, KeyType};

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

// ---------------------------------------------------------------------------
// Storage trait
// ---------------------------------------------------------------------------

/// Fence the file-store API and offline mutating tools before either initializes storage.
pub fn acquire_store_writer(directory: &Path) -> Result<std::fs::File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lease = options
        .open(directory.join("resource-collections.lock"))
        .map_err(|e| e.to_string())?;
    lease
        .try_lock()
        .map_err(|_| "resource catalog already has a writer")?;
    Ok(lease)
}

/// Read-only view of the backend's independently retained signing accounting.
/// Unknown custom adapters must not be described as rollback-protected or metadata-only.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SigningUsageAuthority {
    NotReported,
    MetadataOnly,
    RetainedAuthority {
        charged: Option<u64>,
        ceiling: Option<u64>,
    },
}

/// Backend for persisting key metadata.
///
/// Implement this for your infrastructure:
/// - InMemoryBackend (testing)
/// - FileBackend (development)
/// - Your database (production)
/// - HSM wrapper (compliance)
pub trait StorageBackend: Send + Sync {
    fn signing_usage_inventory(&self, _id: &KeyId) -> Result<SigningUsageAuthority, KeystoreError> {
        Ok(SigningUsageAuthority::NotReported)
    }

    /// Reserve a signature charge. Custom and unretained backends preserve metadata-only accounting.
    fn reserve_signing_usage(
        &self,
        id: &KeyId,
        observed: u64,
        limit: Option<u64>,
    ) -> Result<Option<u64>, KeystoreError> {
        self.reserve_mldsa_usage(id, observed, limit)
    }
    /// Existing custom storage implementations may override this reservation hook.
    fn reserve_mldsa_usage(
        &self,
        _id: &KeyId,
        observed: u64,
        limit: Option<u64>,
    ) -> Result<Option<u64>, KeystoreError> {
        Ok(observed
            .checked_add(1)
            .filter(|n| *n <= limit.unwrap_or(u64::MAX)))
    }
    /// Reserve an AES invocation outside recoverable metadata. File-backed use
    /// requires independently retained authority. Custom backends deny by default.
    fn reserve_managed_aes_usage(
        &self,
        _id: &KeyId,
        _observed: u64,
        _limit: u64,
    ) -> Result<Option<u64>, KeystoreError> {
        Err(KeystoreError::StorageError(
            "retained AES usage authority required".into(),
        ))
    }
    fn check_version_retention(&self, _id: &KeyId, _version: u32) -> Result<(), KeystoreError> {
        Ok(())
    }
    /// Publish a terminal record and perform the backend's erasure procedure.
    /// The file backend overrides this to avoid corrupting current metadata if
    /// its independent authority refuses or a publication fails.
    fn destroy_key_metadata(&self, metadata: &KeyMetadata) -> Result<(), KeystoreError> {
        self.overwrite_key_file(&metadata.id)?;
        self.put(metadata)
    }

    fn retention_inventory(
        &self,
        _id: &KeyId,
    ) -> Result<Option<crate::retirement::RetentionInventory>, KeystoreError> {
        Err(KeystoreError::PolicyViolation(
            "retained metadata authority unsupported".into(),
        ))
    }
    fn change_retention_inventory(
        &self,
        _id: &KeyId,
        _change: &crate::retirement::RetentionChange,
        _actor: &str,
        _now: jiff::Timestamp,
    ) -> Result<crate::retirement::RetentionInventory, KeystoreError> {
        Err(KeystoreError::PolicyViolation(
            "retained metadata authority unsupported".into(),
        ))
    }
    fn retire_metadata(
        &self,
        _expected: &KeyMetadata,
        _request: &crate::retirement::RetirementRequest,
        _now: jiff::Timestamp,
    ) -> Result<KeyMetadata, KeystoreError> {
        Err(KeystoreError::PolicyViolation(
            "retained metadata authority unsupported".into(),
        ))
    }

    /// Whether this backend retains permanent version denials independently of
    /// recoverable key metadata. Custom backends must explicitly implement this.
    fn retains_version_denials(&self) -> bool {
        false
    }
    fn get(&self, id: &KeyId) -> Result<Option<KeyMetadata>, KeystoreError>;
    /// Resolve one bounded parent chain, validating custody on every loaded key.
    /// Backends may hold a consistent authority snapshot until this call returns.
    /// The validator must run synchronously and must not re-enter storage or the
    /// revocation authority, because the file backend holds its shared read lock.
    fn resolve_domain(
        &self,
        id: &KeyId,
        validate: &dyn Fn(&KeyMetadata) -> Result<(), KeystoreError>,
    ) -> Result<KeyId, KeystoreError> {
        resolve_domain(id, |id| self.get(id), validate)
    }

    fn put(&self, meta: &KeyMetadata) -> Result<(), KeystoreError>;
    /// Compare the exact observed record before publication. The compatibility
    /// default retains single-writer backend semantics; transactional backends
    /// must override this to fence independently running writers.
    fn compare_and_put(
        &self,
        _expected: &KeyMetadata,
        replacement: &KeyMetadata,
    ) -> Result<(), KeystoreError> {
        self.put(replacement)
    }
    fn delete(&self, id: &KeyId) -> Result<(), KeystoreError>;
    fn list(&self) -> Result<Vec<KeyMetadata>, KeystoreError>;
    fn list_by_state(&self, state: KeyState) -> Result<Vec<KeyMetadata>, KeystoreError>;
    fn list_by_parent(&self, parent_id: &KeyId) -> Result<Vec<KeyMetadata>, KeystoreError>;

    /// Overwrite the key file with zeros before writing the Destroyed marker.
    ///
    /// This is a best-effort measure against forensic recovery from disk.
    /// It does not protect against SSD wear-leveling, filesystem journals,
    /// snapshots, or backups — those require HSM or full-disk encryption.
    /// Default implementation is a no-op (correct for in-memory backends).
    fn overwrite_key_file(&self, _id: &KeyId) -> Result<(), KeystoreError> {
        Ok(())
    }
}

fn resolve_domain(
    key_id: &KeyId,
    mut read: impl FnMut(&KeyId) -> Result<Option<KeyMetadata>, KeystoreError>,
    validate: &dyn Fn(&KeyMetadata) -> Result<(), KeystoreError>,
) -> Result<KeyId, KeystoreError> {
    const MAX_DEPTH: usize = 10;
    let mut current = key_id.clone();
    for depth in 0..MAX_DEPTH {
        let meta = read(&current)?.ok_or_else(|| KeystoreError::KeyNotFound(current.clone()))?;
        validate(&meta)?;
        if let Some(receipt) = &meta.retirement {
            return Ok(receipt.domain_id.clone());
        }
        match meta.key_type {
            KeyType::Domain => return Ok(meta.id),
            KeyType::Root => {
                return Err(KeystoreError::HierarchyViolation(
                    "Root key has no Domain ancestor".to_string(),
                ));
            }
            _ => {
                current = meta.parent_id.ok_or_else(|| {
                    KeystoreError::HierarchyViolation(format!(
                        "Key {} is orphaned (no parent) and not a Domain (depth {})",
                        current, depth
                    ))
                })?;
            }
        }
    }
    Err(KeystoreError::HierarchyViolation(format!(
        "resolve_domain_for_key exceeded max depth ({}) starting from {} — possible cycle in parent chain",
        MAX_DEPTH, key_id
    )))
}

// ---------------------------------------------------------------------------
// In-memory backend
// ---------------------------------------------------------------------------

/// In-memory storage (for testing and ephemeral use).
pub struct InMemoryBackend {
    keys: RwLock<HashMap<String, KeyMetadata>>,
    managed_aes_usage: std::sync::Mutex<HashMap<String, crate::revocations::ManagedAesUsage>>,
}

impl InMemoryBackend {
    pub fn new() -> Self {
        Self {
            keys: RwLock::new(HashMap::new()),
            managed_aes_usage: std::sync::Mutex::new(HashMap::new()),
        }
    }
}

impl Default for InMemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageBackend for InMemoryBackend {
    // Ephemeral fixture semantics. Neither keys nor reservations survive restart.
    fn reserve_managed_aes_usage(
        &self,
        id: &KeyId,
        observed: u64,
        limit: u64,
    ) -> Result<Option<u64>, KeystoreError> {
        self.managed_aes_usage
            .lock()
            .map_err(|_| KeystoreError::StorageError("AES reservation lock poisoned".into()))?
            .entry(id.to_string())
            .or_default()
            .reserve(observed, limit)
            .map_err(journal_error)
    }
    // Memory-only tests have no retained snapshots. This does not survive restart.
    fn retains_version_denials(&self) -> bool {
        true
    }
    fn get(&self, id: &KeyId) -> Result<Option<KeyMetadata>, KeystoreError> {
        let keys = self.keys.read().unwrap();
        Ok(keys.get(id.as_str()).cloned())
    }

    fn put(&self, meta: &KeyMetadata) -> Result<(), KeystoreError> {
        let mut keys = self.keys.write().unwrap();
        keys.insert(meta.id.as_str().to_string(), meta.clone());
        Ok(())
    }

    fn delete(&self, id: &KeyId) -> Result<(), KeystoreError> {
        let mut keys = self.keys.write().unwrap();
        keys.remove(id.as_str());
        Ok(())
    }

    fn list(&self) -> Result<Vec<KeyMetadata>, KeystoreError> {
        let keys = self.keys.read().unwrap();
        Ok(keys.values().cloned().collect())
    }

    fn list_by_state(&self, state: KeyState) -> Result<Vec<KeyMetadata>, KeystoreError> {
        let keys = self.keys.read().unwrap();
        Ok(keys
            .values()
            .filter(|k| k.state == state)
            .cloned()
            .collect())
    }

    fn list_by_parent(&self, parent_id: &KeyId) -> Result<Vec<KeyMetadata>, KeystoreError> {
        let keys = self.keys.read().unwrap();
        Ok(keys
            .values()
            .filter(|k| k.parent_id.as_ref() == Some(parent_id))
            .cloned()
            .collect())
    }
}

// ---------------------------------------------------------------------------
// File backend
// ---------------------------------------------------------------------------

/// Write `data` to `path` with owner-only read/write permissions (0600 on Unix).
///
/// Uses `OpenOptions` with an explicit mode to avoid the umask-dependent default
/// of `std::fs::write()`. On non-Unix platforms falls back to default OS permissions.
/// Always calls `sync_all()` before returning to ensure durability.
fn write_restricted(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600) // owner read+write only - key material must not be world-readable
            .open(path)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    }
}

/// File-based storage (one JSON file per key).
///
/// Directory layout:
/// ```text
/// keys/
///   {key_id}.json
/// ```
pub struct FileBackend {
    dir: PathBuf,
    revocations: Option<Revocations>,
    /// Serialize mutations to the filesystem backend. Atomic rename protects
    /// readers from partial files, but a fixed `<key>.tmp` path is not safe when
    /// concurrent requests update the same key metadata.
    mutation_lock: Mutex<()>,
}

fn journal_error(error: impl std::fmt::Display) -> KeystoreError {
    KeystoreError::StorageError(format!("revocation history: {error}"))
}

impl FileBackend {
    #[cfg(test)]
    pub(crate) fn with_test_authority(dir: &Path, authority: Revocations) -> Self {
        Self::open(dir.to_path_buf(), Some(authority)).unwrap()
    }

    /// Read current public metadata with the configured independently retained
    /// denials and retirement tombstones. Never creates a store, marker or audit.
    pub fn inspect_effective_keys(dir: &Path) -> Result<Vec<KeyMetadata>, KeystoreError> {
        let mut keys = Self::inspect_keys(dir)?;
        match Revocations::configured().map_err(journal_error)? {
            Some(authority) => {
                authority.check_location(dir).map_err(journal_error)?;
                let history = authority.snapshot().map_err(journal_error)?;
                let deployment = std::fs::read_to_string(dir.join(".revocation-authority"))
                    .map_err(journal_error)?;
                if deployment != history.deployment() {
                    return Err(journal_error(
                        "key directory belongs to a different authority",
                    ));
                }
                for key in &mut keys {
                    history.apply_requests(key);
                }
                for tombstone in history.retired_keys() {
                    if !keys.iter().any(|key| key.id == tombstone.id) {
                        keys.push(tombstone.clone());
                    }
                }
                if keys.iter().any(|key| history.blocks(key)) {
                    return Err(journal_error("metadata conflicts with current authority"));
                }
            }
            None => {
                if dir
                    .join(".revocation-authority")
                    .try_exists()
                    .map_err(journal_error)?
                    || keys.iter().any(|key| key.retirement.is_some())
                {
                    return Err(journal_error(
                        "current metadata inspection requires its authority",
                    ));
                }
            }
        }
        Ok(keys)
    }

    fn history(&self) -> Result<Option<History>, KeystoreError> {
        self.revocations
            .as_ref()
            .map(Revocations::snapshot)
            .transpose()
            .map_err(journal_error)
    }

    fn get_with_history(
        &self,
        id: &KeyId,
        history: Option<&History>,
    ) -> Result<Option<KeyMetadata>, KeystoreError> {
        if let Some(tombstone) = history.and_then(|history| history.retired_key(id)) {
            return Ok(Some(tombstone.clone()));
        }
        let mut key = Self::inspect_key(&self.dir, id)?;
        if history.is_none()
            && key
                .as_ref()
                .is_some_and(|metadata| metadata.retirement.is_some())
        {
            return Err(journal_error(
                "retirement requires its independent authority",
            ));
        }
        if let (Some(history), Some(key)) = (history, &mut key) {
            history.apply_requests(key);
            if history.blocks(key) {
                return Err(journal_error(
                    "local key state conflicts with revocation history",
                ));
            }
        }
        Ok(key)
    }

    pub fn new(dir: impl Into<PathBuf>) -> Result<Self, KeystoreError> {
        Self::open(
            dir.into(),
            Revocations::configured().map_err(journal_error)?,
        )
    }

    fn open(dir: PathBuf, revocations: Option<Revocations>) -> Result<Self, KeystoreError> {
        match std::fs::symlink_metadata(dir.join(".postgres-native-binding")) {
            Ok(_) => {
                return Err(KeystoreError::StorageError(
                    "enrolled PostgreSQL native store cannot use FileBackend".into(),
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(KeystoreError::StorageError(error.to_string())),
        }
        std::fs::create_dir_all(&dir)
            .map_err(|e| KeystoreError::StorageError(format!("create dir: {}", e)))?;

        // Restrict the directory to owner-only access (0700) so that key file
        // names are not visible to other users even before individual files are
        // written. This complements the 0600 file permissions on each key file.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(&dir, perms)
                .map_err(|e| KeystoreError::StorageError(format!("set dir permissions: {}", e)))?;

            // Warn about any existing key files with overly permissive modes.
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().is_some_and(|e| e == "json") {
                        if let Ok(meta) = std::fs::metadata(&path) {
                            let mode = meta.permissions().mode() & 0o777;
                            if mode & 0o077 != 0 {
                                eprintln!(
                                    "[SECURITY] key file {:?} has mode {:04o} (expected 0600) — fixing",
                                    path, mode
                                );
                                let _ = std::fs::set_permissions(
                                    &path,
                                    std::fs::Permissions::from_mode(0o600),
                                );
                            }
                        }
                    }
                }
            }
        }

        if let Some(authority) = &revocations {
            authority.check_location(&dir).map_err(journal_error)?;
            let history = authority.snapshot().map_err(journal_error)?;
            history.bind_store(&dir).map_err(journal_error)?;
            for mut key in Self::inspect_keys(&dir)? {
                history.apply_requests(&mut key);
                if history.blocks(&key) {
                    return Err(journal_error(
                        "local key state conflicts with revocation history",
                    ));
                }
            }
        }
        if revocations.is_none()
            && dir
                .join(".revocation-authority")
                .try_exists()
                .map_err(journal_error)?
        {
            return Err(journal_error(
                "existing key store requires its configured revocation authority",
            ));
        }
        Ok(Self {
            dir,
            revocations,
            mutation_lock: Mutex::new(()),
        })
    }

    fn key_path(&self, id: &KeyId) -> PathBuf {
        self.dir.join(format!("{}.json", id.as_str()))
    }

    /// Read one record without creating the storage directory or altering permissions.
    pub fn inspect_key(dir: &Path, id: &KeyId) -> Result<Option<KeyMetadata>, KeystoreError> {
        let path = dir.join(format!("{}.json", id.as_str()));
        let data = match std::fs::read_to_string(path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(KeystoreError::StorageError(format!("read: {}", e))),
        };
        serde_json::from_str(&data)
            .map(Some)
            .map_err(|e| KeystoreError::StorageError(format!("parse: {}", e)))
    }

    /// Inspect an inventory without initializing storage or changing its permissions.
    /// A store that has not yet been created has no keys.
    pub fn inspect_keys(dir: &Path) -> Result<Vec<KeyMetadata>, KeystoreError> {
        match std::fs::read_dir(dir) {
            Ok(entries) => Self::read_entries(entries),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(KeystoreError::StorageError(format!("readdir: {}", e))),
        }
    }

    fn read_entries(entries: std::fs::ReadDir) -> Result<Vec<KeyMetadata>, KeystoreError> {
        let mut keys = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| KeystoreError::StorageError(format!("entry: {}", e)))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                keys.push(Self::read_key_file(&path)?);
            }
        }
        Ok(keys)
    }

    fn read_key_file(path: &Path) -> Result<KeyMetadata, KeystoreError> {
        let data = std::fs::read_to_string(path)
            .map_err(|e| KeystoreError::StorageError(format!("read: {}", e)))?;
        serde_json::from_str(&data)
            .map_err(|e| KeystoreError::StorageError(format!("parse: {}", e)))
    }
}

impl StorageBackend for FileBackend {
    fn signing_usage_inventory(&self, id: &KeyId) -> Result<SigningUsageAuthority, KeystoreError> {
        match &self.revocations {
            Some(authority) => {
                let retained = authority
                    .read_signing_usage(id.as_str())
                    .map_err(journal_error)?;
                Ok(SigningUsageAuthority::RetainedAuthority {
                    charged: retained.map(|v| v.0),
                    ceiling: retained.map(|v| v.1),
                })
            }
            None => Ok(SigningUsageAuthority::MetadataOnly),
        }
    }

    fn reserve_mldsa_usage(
        &self,
        id: &KeyId,
        observed: u64,
        limit: Option<u64>,
    ) -> Result<Option<u64>, KeystoreError> {
        self.reserve_signing_usage(id, observed, limit)
    }
    fn reserve_signing_usage(
        &self,
        id: &KeyId,
        observed: u64,
        limit: Option<u64>,
    ) -> Result<Option<u64>, KeystoreError> {
        match &self.revocations {
            Some(authority) => authority
                .reserve_signing_usage(id.as_str(), observed, limit)
                .map_err(journal_error),
            None => Ok(observed
                .checked_add(1)
                .filter(|n| *n <= limit.unwrap_or(u64::MAX))),
        }
    }
    fn reserve_managed_aes_usage(
        &self,
        id: &KeyId,
        observed: u64,
        limit: u64,
    ) -> Result<Option<u64>, KeystoreError> {
        self.revocations
            .as_ref()
            .ok_or_else(|| {
                KeystoreError::StorageError("retained AES usage authority required".into())
            })?
            .reserve_managed_aes_usage(id.as_str(), observed, limit)
            .map_err(journal_error)
    }
    fn check_version_retention(&self, id: &KeyId, version: u32) -> Result<(), KeystoreError> {
        self.check_retained_version(id, version)
    }
    fn destroy_key_metadata(&self, metadata: &KeyMetadata) -> Result<(), KeystoreError> {
        self.put(metadata)
    }

    fn retention_inventory(
        &self,
        id: &KeyId,
    ) -> Result<Option<crate::retirement::RetentionInventory>, KeystoreError> {
        self.read_retention_inventory(id)
    }
    fn change_retention_inventory(
        &self,
        id: &KeyId,
        change: &crate::retirement::RetentionChange,
        actor: &str,
        now: jiff::Timestamp,
    ) -> Result<crate::retirement::RetentionInventory, KeystoreError> {
        self.edit_retention_inventory(id, change, actor, now)
    }
    fn retire_metadata(
        &self,
        expected: &KeyMetadata,
        request: &crate::retirement::RetirementRequest,
        now: jiff::Timestamp,
    ) -> Result<KeyMetadata, KeystoreError> {
        self.compact_retired_metadata(expected, request, now)
    }

    fn retains_version_denials(&self) -> bool {
        self.revocations.is_some()
    }
    fn get(&self, id: &KeyId) -> Result<Option<KeyMetadata>, KeystoreError> {
        let history = self.history()?;
        self.get_with_history(id, history.as_ref())
    }

    fn resolve_domain(
        &self,
        id: &KeyId,
        validate: &dyn Fn(&KeyMetadata) -> Result<(), KeystoreError>,
    ) -> Result<KeyId, KeystoreError> {
        match &self.revocations {
            Some(authority) => authority
                .with_snapshot(|history| {
                    resolve_domain(id, |id| self.get_with_history(id, Some(history)), validate)
                })
                .map_err(journal_error)?,
            None => resolve_domain(id, |id| self.get_with_history(id, None), validate),
        }
    }

    fn put(&self, meta: &KeyMetadata) -> Result<(), KeystoreError> {
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| KeystoreError::StorageError("mutation lock poisoned".into()))?;
        let path = self.key_path(&meta.id);
        let predecessor = if meta.state == KeyState::Destroyed {
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) if !metadata.is_file() => {
                    return Err(KeystoreError::StorageError(
                        "terminal predecessor must be a regular file".into(),
                    ))
                }
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(KeystoreError::StorageError(error.to_string()))
                }
                _ => {}
            }
            let mut options = std::fs::OpenOptions::new();
            options.write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            }
            match options.open(&path) {
                Ok(file) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        if file
                            .metadata()
                            .map_err(|error| KeystoreError::StorageError(error.to_string()))?
                            .nlink()
                            != 1
                        {
                            return Err(KeystoreError::StorageError(
                                "terminal predecessor cannot have external hard links".into(),
                            ));
                        }
                    }
                    Some(file)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(KeystoreError::StorageError(format!(
                        "open terminal predecessor: {error}"
                    )))
                }
            }
        } else {
            None
        };
        if let Some(authority) = &self.revocations {
            authority
                .before_put(meta)
                .map_err(retirement::authority_error)?;
        }
        let json = serde_json::to_string_pretty(meta)
            .map_err(|e| KeystoreError::StorageError(format!("serialize: {}", e)))?;
        // Atomic write: write to temp file with restricted permissions (0600), then rename.
        // This ensures the final file is never visible to other users in a partial state.
        let tmp = path.with_extension("tmp");
        write_restricted(&tmp, json.as_bytes())
            .map_err(|e| KeystoreError::StorageError(format!("write: {}", e)))?;
        std::fs::rename(&tmp, &path)
            .map_err(|e| KeystoreError::StorageError(format!("rename: {}", e)))?;

        // fsync the parent directory so the rename (directory entry change) is
        // durable on crash. Without this, the rename may not survive a power failure.
        #[cfg(unix)]
        {
            if let Some(parent) = path.parent() {
                let dir_file = std::fs::File::open(parent)
                    .map_err(|e| KeystoreError::StorageError(format!("open dir: {}", e)))?;
                dir_file
                    .sync_all()
                    .map_err(|e| KeystoreError::StorageError(format!("dir fsync: {}", e)))?;
            }
        }

        if let Some(predecessor) = predecessor {
            retirement::scrub_predecessor(predecessor).map_err(|error| {
                KeystoreError::StorageError(format!("terminal predecessor scrub: {error}"))
            })?;
        }
        Ok(())
    }

    fn delete(&self, id: &KeyId) -> Result<(), KeystoreError> {
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| KeystoreError::StorageError("mutation lock poisoned".into()))?;
        let path = self.key_path(id);
        if path.exists() {
            std::fs::remove_file(&path)
                .map_err(|e| KeystoreError::StorageError(format!("delete: {}", e)))?;
        }
        Ok(())
    }

    fn list(&self) -> Result<Vec<KeyMetadata>, KeystoreError> {
        let entries = std::fs::read_dir(&self.dir)
            .map_err(|e| KeystoreError::StorageError(format!("readdir: {}", e)))?;
        let mut keys = Self::read_entries(entries)?;
        if let Some(history) = self.history()? {
            for k in &mut keys {
                history.apply_requests(k);
            }
            for tombstone in history.retired_keys() {
                if !keys.iter().any(|key| key.id == tombstone.id) {
                    keys.push(tombstone.clone());
                }
            }
            if keys.iter().any(|key| history.blocks(key)) {
                return Err(journal_error(
                    "local inventory conflicts with revocation history",
                ));
            }
        }
        if self.revocations.is_none() && keys.iter().any(|key| key.retirement.is_some()) {
            return Err(journal_error(
                "retirement requires its independent authority",
            ));
        }
        Ok(keys)
    }

    fn list_by_state(&self, state: KeyState) -> Result<Vec<KeyMetadata>, KeystoreError> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|k| k.state == state)
            .collect())
    }

    fn list_by_parent(&self, parent_id: &KeyId) -> Result<Vec<KeyMetadata>, KeystoreError> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|k| k.parent_id.as_ref() == Some(parent_id))
            .collect())
    }

    fn overwrite_key_file(&self, id: &KeyId) -> Result<(), KeystoreError> {
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| KeystoreError::StorageError("mutation lock poisoned".into()))?;
        let path = self.key_path(id);
        if !path.exists() {
            return Ok(());
        }
        let file_len = std::fs::metadata(&path)
            .map_err(|e| KeystoreError::StorageError(format!("metadata: {}", e)))?
            .len() as usize;
        if file_len == 0 {
            return Ok(());
        }
        // Overwrite with zeros — best-effort against forensic recovery.
        // Does not protect against SSD wear-leveling or filesystem journals.
        write_restricted(&path, &vec![0u8; file_len])
            .map_err(|e| KeystoreError::StorageError(format!("overwrite: {}", e)))?;
        // fsync parent directory so the overwrite is durable before we continue.
        #[cfg(unix)]
        {
            if let Some(parent) = path.parent() {
                let dir_file = std::fs::File::open(parent)
                    .map_err(|e| KeystoreError::StorageError(format!("open dir: {}", e)))?;
                dir_file
                    .sync_all()
                    .map_err(|e| KeystoreError::StorageError(format!("dir fsync: {}", e)))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod file_backend_concurrency_tests {
    use super::*;
    use crate::types::KeyType;
    use jiff::Timestamp;
    use std::collections::HashMap;
    use std::sync::{Arc, Barrier};

    fn metadata(usage_count: u64) -> KeyMetadata {
        let now = Timestamp::now();
        KeyMetadata {
            id: KeyId::new("concurrent-put"),
            name: "concurrent-put".into(),
            key_type: KeyType::Root,
            state: KeyState::Active,
            policy_id: None,
            parent_id: None,
            created_at: now,
            updated_at: now,
            activated_at: Some(now),
            rotated_at: None,
            revoked_at: None,
            destroyed_at: None,
            versions: Vec::new(),
            current_version: 1,
            primary_revision: 0,
            rotation_schedule: None,
            destruction_schedules: Default::default(),
            retirement: None,
            usage_count,
            tags: HashMap::new(),
        }
    }

    fn domain_hierarchy() -> Vec<KeyMetadata> {
        let mut domain = metadata(0);
        domain.id = KeyId::new("domain");
        domain.key_type = KeyType::Domain;
        let mut kek = metadata(0);
        kek.id = KeyId::new("kek");
        kek.key_type = KeyType::KeyEncrypting;
        kek.parent_id = Some(domain.id.clone());
        let mut dek = metadata(0);
        dek.id = KeyId::new("dek");
        dek.key_type = KeyType::DataEncrypting;
        dek.parent_id = Some(kek.id.clone());
        vec![domain, kek, dek]
    }

    fn check_domain_traversal(backend: &dyn StorageBackend) {
        use std::cell::RefCell;
        let hierarchy = domain_hierarchy();
        for key in &hierarchy {
            backend.put(key).unwrap();
        }
        let checked = RefCell::new(Vec::new());
        let validator = |key: &KeyMetadata| {
            checked.borrow_mut().push(key.id.as_str().to_owned());
            Ok(())
        };
        assert_eq!(
            backend
                .resolve_domain(&KeyId::new("dek"), &validator)
                .unwrap(),
            KeyId::new("domain")
        );
        assert_eq!(*checked.borrow(), vec!["dek", "kek", "domain"]);
        checked.borrow_mut().clear();
        let refused = |key: &KeyMetadata| {
            checked.borrow_mut().push(key.id.as_str().to_owned());
            if key.id == KeyId::new("kek") {
                return Err(KeystoreError::StorageError("custody mismatch".into()));
            }
            Ok(())
        };
        assert!(backend
            .resolve_domain(&KeyId::new("dek"), &refused)
            .is_err());
        assert_eq!(*checked.borrow(), vec!["dek", "kek"]);

        let mut root = metadata(0);
        root.id = KeyId::new("root");
        backend.put(&root).unwrap();
        assert!(backend
            .resolve_domain(&root.id, &validator)
            .unwrap_err()
            .to_string()
            .contains("Root key has no Domain ancestor"));
        assert!(matches!(
            backend.resolve_domain(&KeyId::new("missing"), &validator),
            Err(KeystoreError::KeyNotFound(_))
        ));
        let mut orphan = hierarchy[2].clone();
        orphan.parent_id = None;
        backend.put(&orphan).unwrap();
        assert!(backend
            .resolve_domain(&orphan.id, &validator)
            .unwrap_err()
            .to_string()
            .contains("is orphaned"));
        orphan.parent_id = Some(orphan.id.clone());
        backend.put(&orphan).unwrap();
        checked.borrow_mut().clear();
        assert!(backend
            .resolve_domain(&orphan.id, &validator)
            .unwrap_err()
            .to_string()
            .contains("exceeded max depth (10)"));
        assert_eq!(checked.borrow().len(), 10);
    }

    #[test]
    fn domain_traversal_keeps_default_backend_checks_and_depth_limit() {
        check_domain_traversal(&InMemoryBackend::new());
    }

    #[test]
    fn domain_traversal_keeps_file_backend_checks_and_depth_limit() {
        let temporary = tempfile::tempdir().unwrap();
        check_domain_traversal(&FileBackend::new(temporary.path()).unwrap());
    }

    #[test]
    fn domain_traversal_holds_authority_lock_and_observes_next_revocation() {
        use std::cell::RefCell;
        let (authority_files, authority, deployment) =
            crate::revocations::credential_tests::authority();
        let keys = tempfile::tempdir().unwrap();
        let backend = FileBackend {
            dir: keys.path().to_path_buf(),
            revocations: Some(authority.clone()),
            mutation_lock: Mutex::new(()),
        };
        let mut hierarchy = domain_hierarchy();
        for (index, key) in hierarchy.iter_mut().enumerate() {
            key.id = KeyId::new(format!("{:032x}", index + 1));
            key.parent_id = (index > 0).then(|| KeyId::new(format!("{:032x}", index)));
            backend.put(key).unwrap();
        }
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(authority_files.path().join("checkpoint/authority.lock"))
            .unwrap();
        let seen = RefCell::new(Vec::new());
        let validate = |key: &KeyMetadata| {
            assert!(matches!(
                writer.try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));
            seen.borrow_mut().push((key.id.clone(), key.state));
            Ok(())
        };
        assert_eq!(
            backend.resolve_domain(&hierarchy[2].id, &validate).unwrap(),
            hierarchy[0].id
        );
        assert_eq!(
            *seen.borrow(),
            vec![
                (hierarchy[2].id.clone(), KeyState::Active),
                (hierarchy[1].id.clone(), KeyState::Active),
                (hierarchy[0].id.clone(), KeyState::Active),
            ]
        );
        writer.try_lock().unwrap();
        writer.unlock().unwrap();
        authority
            .request(&deployment, hierarchy[1].id.as_str())
            .unwrap();
        seen.borrow_mut().clear();
        backend.resolve_domain(&hierarchy[2].id, &validate).unwrap();
        assert_eq!(
            seen.borrow()[1],
            (hierarchy[1].id.clone(), KeyState::Revoked)
        );

        std::fs::write(
            authority_files.path().join("journal/revocations.json"),
            b"invalid",
        )
        .unwrap();
        seen.borrow_mut().clear();
        assert!(backend.resolve_domain(&hierarchy[2].id, &validate).is_err());
        assert!(seen.borrow().is_empty());
        writer.try_lock().unwrap();
    }

    #[test]
    fn concurrent_puts_to_same_key_are_atomic_and_error_free() {
        const WRITERS: usize = 64;
        let temp = tempfile::tempdir().unwrap();
        let backend = Arc::new(FileBackend::new(temp.path()).unwrap());
        let barrier = Arc::new(Barrier::new(WRITERS));
        let handles: Vec<_> = (0..WRITERS)
            .map(|index| {
                let backend = Arc::clone(&backend);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    backend.put(&metadata(index as u64))
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap().unwrap();
        }
        let stored = backend.get(&KeyId::new("concurrent-put")).unwrap().unwrap();
        assert!(stored.usage_count < WRITERS as u64);
        assert!(!temp.path().join("concurrent-put.tmp").exists());
    }
}

#[path = "storage_retirement.rs"]
mod retirement;
