//! File-store retention gates and terminal metadata compaction.
use super::*;
use crate::retirement::{RetentionChange, RetentionInventory, RetirementRequest};

pub(super) fn authority_error(error: std::io::Error) -> KeystoreError {
    if error.kind() == std::io::ErrorKind::InvalidInput {
        KeystoreError::PolicyViolation(error.to_string())
    } else {
        journal_error(error)
    }
}

impl FileBackend {
    pub(super) fn read_retention_inventory(
        &self,
        id: &KeyId,
    ) -> Result<Option<RetentionInventory>, KeystoreError> {
        self.revocations
            .as_ref()
            .ok_or_else(|| {
                KeystoreError::PolicyViolation("independent retention authority required".into())
            })?
            .key_retention(id)
            .map_err(authority_error)
    }

    pub(super) fn edit_retention_inventory(
        &self,
        id: &KeyId,
        change: &RetentionChange,
        actor: &str,
        now: jiff::Timestamp,
    ) -> Result<RetentionInventory, KeystoreError> {
        self.revocations
            .as_ref()
            .ok_or_else(|| {
                KeystoreError::PolicyViolation("independent retention authority required".into())
            })?
            .change_key_retention(id, change, actor, now)
            .map_err(authority_error)
    }

    pub(super) fn check_retained_version(
        &self,
        id: &KeyId,
        version: u32,
    ) -> Result<(), KeystoreError> {
        if self.revocations.is_none() {
            return Ok(());
        }
        if self.read_retention_inventory(id)?.is_some_and(|inventory| {
            inventory.references.values().any(|reference| {
                reference.active
                    && (reference.key_versions.is_empty()
                        || reference.key_versions.contains(&version))
            })
        }) {
            return Err(KeystoreError::PolicyViolation(
                "declared retained reference blocks destruction".into(),
            ));
        }
        Ok(())
    }

    fn check_native_retirement_profile(&self) -> Result<(), KeystoreError> {
        let data = self
            .dir
            .parent()
            .ok_or_else(|| KeystoreError::PolicyViolation("native data layout required".into()))?;
        for name in [
            "CITADEL_KEM_BINDINGS",
            "CITADEL_KEK_BINDINGS",
            "CITADEL_KEK_PREVIOUS_BINDINGS",
            "CITADEL_DEVICE_ROOT_CONFIG",
            "CITADEL_DEVICE_ROOT_HELPER",
        ] {
            if std::env::var_os(name).is_some() {
                return Err(KeystoreError::PolicyViolation(
                    "provider retirement requires separate qualification".into(),
                ));
            }
        }
        let mut custody_name = data
            .file_name()
            .ok_or_else(|| {
                KeystoreError::PolicyViolation("named native data layout required".into())
            })?
            .to_os_string();
        custody_name.push(".custody");
        for marker in [
            data.join(".device-root-v1"),
            data.with_file_name(custody_name),
        ] {
            match std::fs::symlink_metadata(marker) {
                Ok(_) => {
                    return Err(KeystoreError::PolicyViolation(
                        "provider custody retirement requires separate qualification".into(),
                    ))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(KeystoreError::StorageError(error.to_string())),
            }
        }
        Ok(())
    }

    fn check_named_binding(&self, id: &KeyId) -> Result<(), KeystoreError> {
        let data = self.dir.parent().ok_or_else(|| {
            KeystoreError::StorageError("native data directory unavailable".into())
        })?;
        let path = data.join("resource-collections.json");
        let meta = match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(KeystoreError::StorageError(format!(
                    "resource inventory unavailable: {error}"
                )))
            }
            Ok(meta) => meta,
        };
        if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
            return Err(KeystoreError::PolicyViolation(
                "resource inventory format unavailable".into(),
            ));
        }
        let catalog: serde_json::Value = serde_json::from_slice(
            &std::fs::read(path).map_err(|error| KeystoreError::StorageError(error.to_string()))?,
        )
        .map_err(|_| KeystoreError::StorageError("resource inventory is invalid".into()))?;
        if !matches!(catalog["schema_version"].as_u64(), Some(1 | 2)) {
            return Err(KeystoreError::PolicyViolation(
                "unknown resource inventory schema".into(),
            ));
        }
        let resources = catalog["resources"]
            .as_object()
            .ok_or_else(|| KeystoreError::StorageError("resource inventory is invalid".into()))?;
        for resource in resources.values() {
            match (resource["kind"].as_str(), resource["id"].as_str()) {
                (Some("keys"), Some(target)) if crate::retirement::canonical_id(target) => {
                    if target == id.as_str() {
                        return Err(KeystoreError::PolicyViolation(
                            "named resource binding blocks retirement".into(),
                        ));
                    }
                }
                (Some("tenants" | "projects" | "locations" | "key-rings"), Some(target))
                    if !target.is_empty() => {}
                _ => {
                    return Err(KeystoreError::PolicyViolation(
                        "unknown resource dependency".into(),
                    ))
                }
            }
        }
        Ok(())
    }

    pub(super) fn compact_retired_metadata(
        &self,
        expected: &KeyMetadata,
        request: &RetirementRequest,
        now: jiff::Timestamp,
    ) -> Result<KeyMetadata, KeystoreError> {
        if self.dir.file_name().and_then(|name| name.to_str()) != Some("keys")
            || !std::fs::symlink_metadata(&self.dir)
                .map_err(|error| KeystoreError::StorageError(error.to_string()))?
                .is_dir()
        {
            return Err(KeystoreError::PolicyViolation(
                "native retirement requires the regular keys-directory layout".into(),
            ));
        }
        let guard = self
            .mutation_lock
            .lock()
            .map_err(|_| KeystoreError::StorageError("mutation lock poisoned".into()))?;
        let current = self
            .get(&expected.id)?
            .ok_or_else(|| KeystoreError::KeyNotFound(expected.id.clone()))?;
        if crate::retirement::metadata_digest(&current)
            .map_err(|_| KeystoreError::StorageError("metadata encoding failed".into()))?
            != crate::retirement::metadata_digest(expected)
                .map_err(|_| KeystoreError::StorageError("metadata encoding failed".into()))?
        {
            return Err(KeystoreError::PolicyViolation(
                "retirement metadata changed".into(),
            ));
        }
        if current.retirement.is_none() {
            self.check_native_retirement_profile()?;
            self.check_named_binding(&expected.id)?;
            for candidate in self.list()? {
                if candidate.id == expected.id {
                    continue;
                }
                if (candidate.parent_id.as_ref() == Some(&expected.id)
                    && candidate.state != KeyState::Destroyed)
                    || candidate.versions.iter().any(|version| {
                        !version.is_destroyed()
                            && version.wrapping_key_id.as_deref() == Some(expected.id.as_str())
                    })
                {
                    return Err(KeystoreError::PolicyViolation(
                        "live native dependency blocks retirement".into(),
                    ));
                }
            }
        }
        let compacted = self
            .revocations
            .as_ref()
            .ok_or_else(|| {
                KeystoreError::PolicyViolation("independent retirement authority required".into())
            })?
            .retain_retirement(&current, request, now)
            .map_err(authority_error)?;
        drop(guard);
        // The checkpoint now makes all other writes conflict. A retry after an
        // ambiguous file write repeats this exact immutable compaction.
        self.put(&compacted)?;
        Ok(compacted)
    }
}
pub(super) fn scrub_predecessor(mut file: std::fs::File) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let mut remaining = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;
    let zeros = [0u8; 8192];
    while remaining > 0 {
        let count = remaining.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..count])?;
        remaining -= count as u64;
    }
    file.sync_all()
}
