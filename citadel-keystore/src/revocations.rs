// SPDX-License-Identifier: AGPL-3.0-or-later
//! Independently retained terminal key states for offline recovery.
use crate::types::{KeyMetadata, KeyState};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[path = "revocations_usage.rs"]
mod usage;
pub(crate) use usage::ManagedAesUsage;

#[derive(Clone)]
pub struct Revocations {
    journal_dir: PathBuf,
    checkpoint_dir: PathBuf,
}

#[derive(Serialize, Deserialize)]
pub struct History {
    deployment: String,
    terminal: BTreeMap<String, KeyState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    destroyed_versions: BTreeMap<String, BTreeSet<u32>>,
    #[serde(skip)]
    requests: BTreeSet<String>,
    #[serde(skip)]
    retirements: BTreeMap<String, KeyMetadata>,
}

impl History {
    /// Permanent whole-key exclusions remain authoritative when a native restore
    /// deliberately omits the excluded key's mutable metadata. Per-version
    /// destruction alone does not exclude a whole key or healthy sibling versions.
    pub fn excludes_key_id(&self, id: &str) -> bool {
        self.requests.contains(id)
            || self.retirements.contains_key(id)
            || matches!(
                self.terminal.get(id),
                Some(KeyState::Revoked | KeyState::Destroyed)
            )
    }

    pub fn deployment(&self) -> &str {
        &self.deployment
    }

    pub(crate) fn bind_store(&self, dir: &Path) -> io::Result<()> {
        let marker = dir.join(".revocation-authority");
        match fs::read_to_string(&marker) {
            Ok(id) if id == self.deployment => Ok(()),
            Ok(_) => Err(invalid(
                "key store belongs to a different revocation authority",
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => install(
                dir,
                ".revocation-authority",
                self.deployment.as_bytes(),
                true,
            ),
            Err(e) => Err(e),
        }
    }

    // A retained request is authoritative even if a crash left active metadata on disk.
    pub(crate) fn apply_requests(&self, key: &mut KeyMetadata) {
        if let Some(tombstone) = self.retirements.get(key.id.as_str()) {
            *key = tombstone.clone();
            return;
        }
        self.apply_destroyed_versions(key);
        if self.requests.contains(key.id.as_str()) && key.state != KeyState::Destroyed {
            key.state = KeyState::Revoked;
        }
    }

    /// Apply only permanent per-version denials, preserving whole-key exclusion rules.
    pub(crate) fn apply_destroyed_versions(&self, key: &mut KeyMetadata) {
        if let Some(versions) = self.destroyed_versions.get(key.id.as_str()) {
            for version in &mut key.versions {
                if versions.contains(&version.version) {
                    version.secret_key_material.zeroize_and_destroy();
                    version.public_key_hex = "DESTROYED".into();
                    version.wrap_nonce_hex = None;
                    version.disabled = true;
                    if let Some(job) = key.destruction_schedules.get_mut(&version.version) {
                        job.status = crate::types::VersionDestructionStatus::Destroyed;
                    }
                }
            }
        }
    }

    pub fn blocks(&self, key: &KeyMetadata) -> bool {
        if let Some(tombstone) = self.retirements.get(key.id.as_str()) {
            return match (serde_json::to_value(tombstone), serde_json::to_value(key)) {
                (Ok(expected), Ok(actual)) => expected != actual,
                _ => true,
            };
        }
        if key.retirement.is_some() {
            return true;
        }
        if self
            .destroyed_versions
            .get(key.id.as_str())
            .is_some_and(|versions| {
                versions.iter().any(|number| {
                    key.get_version(*number)
                        .is_none_or(|version| !version.is_destroyed())
                })
            })
        {
            return true;
        }
        if self.requests.contains(key.id.as_str())
            && !matches!(key.state, KeyState::Revoked | KeyState::Destroyed)
        {
            return true;
        }
        match self.terminal.get(key.id.as_str()) {
            Some(KeyState::Revoked) => {
                !matches!(key.state, KeyState::Revoked | KeyState::Destroyed)
            }
            Some(KeyState::Destroyed) => key.state != KeyState::Destroyed,
            _ => false,
        }
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn install(dir: &Path, name: &str, content: &[u8], initialize: bool) -> io::Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(content)?;
    tmp.as_file().sync_all()?;
    if initialize {
        tmp.persist_noclobber(dir.join(name))?;
    } else {
        tmp.persist(dir.join(name))?;
    }
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retention_inventories: BTreeMap<String, crate::retirement::RetentionInventory>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    native_retirements: BTreeMap<String, KeyMetadata>,
    digest: String,
    deployment: String,
    requested: BTreeSet<String>,
    /// Only these exact journal bytes are authorized during an interrupted commit.
    next_digest: Option<String>,
    #[serde(default)]
    revoked_credentials: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    credential_policy_digests: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    destroyed_versions: BTreeMap<String, BTreeSet<u32>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    managed_aes_usage: BTreeMap<String, ManagedAesUsage>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[serde(alias = "mldsa_usage")]
    // Read earlier checkpoints and fence older readers after enrollment.
    signing_usage: BTreeMap<String, usage::RetainedUsage<{ u64::MAX }>>,
}

fn canonical_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_credential_id(value: &str) -> bool {
    value == "ck_bootstrap"
        || value
            .strip_prefix("ck_")
            .is_some_and(|id| canonical_hex(id, 16))
}

impl Revocations {
    pub fn configured() -> io::Result<Option<Self>> {
        match (
            std::env::var_os("CITADEL_REVOCATION_DIR"),
            std::env::var_os("CITADEL_CHECKPOINT_DIR"),
        ) {
            (None, None) => Ok(None),
            (Some(journal), Some(checkpoint)) => {
                let journal_dir = fs::canonicalize(journal)?;
                let checkpoint_dir = fs::canonicalize(checkpoint)?;
                if journal_dir.starts_with(&checkpoint_dir)
                    || checkpoint_dir.starts_with(&journal_dir)
                {
                    return Err(invalid(
                        "journal and checkpoint require separate directories",
                    ));
                }
                Ok(Some(Self {
                    journal_dir,
                    checkpoint_dir,
                }))
            }
            _ => Err(invalid(
                "configure both revocation journal and checkpoint directories",
            )),
        }
    }

    pub fn check_location(&self, key_dir: &Path) -> io::Result<()> {
        let keys = fs::canonicalize(key_dir)?;
        let data = keys
            .parent()
            .ok_or_else(|| invalid("key directory needs a parent"))?;
        if self.journal_dir.starts_with(data) || self.checkpoint_dir.starts_with(data) {
            return Err(invalid(
                "revocation history must be outside the data directory",
            ));
        }
        Ok(())
    }

    fn lock(&self, write: bool) -> io::Result<File> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        if write {
            options.create(true).truncate(false).write(true);
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        let file = options.open(self.checkpoint_dir.join("authority.lock"))?;
        if !file.metadata()?.is_file() {
            return Err(invalid("authority lock must be a regular file"));
        }
        if write {
            file.lock()?;
        } else {
            file.lock_shared()?;
        }
        Ok(file)
    }

    fn checkpoint(&self) -> io::Result<Checkpoint> {
        let raw = fs::read_to_string(self.checkpoint_dir.join("checkpoint.sha256"))?;
        if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Checkpoint {
                retention_inventories: BTreeMap::new(),
                native_retirements: BTreeMap::new(),
                digest: raw,
                deployment: String::new(),
                requested: BTreeSet::new(),
                next_digest: None,
                revoked_credentials: BTreeSet::new(),
                credential_policy_digests: BTreeMap::new(),
                destroyed_versions: BTreeMap::new(),
                managed_aes_usage: BTreeMap::new(),
                signing_usage: BTreeMap::new(),
            });
        }
        let cp: Checkpoint = serde_json::from_str(&raw)?;
        retirement::validate_checkpoint(&cp)?;
        if !canonical_hex(&cp.deployment, 32)
            || !canonical_hex(&cp.digest, 64)
            || cp
                .next_digest
                .as_ref()
                .is_some_and(|v| !canonical_hex(v, 64))
            || cp.requested.iter().any(|v| !canonical_hex(v, 32))
            || cp
                .credential_policy_digests
                .iter()
                .any(|(id, digest)| !valid_credential_id(id) || !canonical_hex(digest, 64))
            || cp
                .destroyed_versions
                .iter()
                .any(|(id, versions)| !canonical_hex(id, 32) || versions.contains(&0))
            || cp
                .signing_usage
                .iter()
                .any(|(id, usage)| !canonical_hex(id, 32) || !usage.valid())
            || cp
                .managed_aes_usage
                .iter()
                .any(|(id, usage)| !canonical_hex(id, 32) || !usage.valid())
            || cp
                .revoked_credentials
                .iter()
                .any(|v| !valid_credential_id(v))
        {
            return Err(invalid("invalid revocation checkpoint"));
        }
        Ok(cp)
    }

    fn write_checkpoint(&self, cp: &Checkpoint, initialize: bool) -> io::Result<()> {
        install(
            &self.checkpoint_dir,
            "checkpoint.sha256",
            &serde_json::to_vec(cp)?,
            initialize,
        )
    }

    fn checked(&self, cp: &Checkpoint) -> io::Result<History> {
        let bytes = fs::read(self.journal_dir.join("revocations.json"))?;
        let digest = hex::encode(Sha256::digest(&bytes));
        if digest != cp.digest && cp.next_digest.as_ref() != Some(&digest) {
            return Err(invalid(
                "revocation journal disagrees with the independently retained checkpoint",
            ));
        }
        let mut history: History = serde_json::from_slice(&bytes)?;
        if history
            .terminal
            .values()
            .any(|state| !matches!(state, KeyState::Revoked | KeyState::Destroyed))
        {
            return Err(invalid("invalid terminal key state in revocation journal"));
        }
        if history
            .destroyed_versions
            .iter()
            .any(|(id, versions)| !canonical_hex(id, 32) || versions.contains(&0))
        {
            return Err(invalid("invalid destroyed version history"));
        }
        for (id, versions) in &cp.destroyed_versions {
            history
                .destroyed_versions
                .entry(id.clone())
                .or_default()
                .extend(versions);
        }
        if !cp.deployment.is_empty() && cp.deployment != history.deployment {
            return Err(invalid("revocation authority deployment mismatch"));
        }
        history.requests = cp.requested.clone();
        if cp
            .native_retirements
            .keys()
            .any(|id| history.terminal.get(id) != Some(&KeyState::Destroyed))
        {
            return Err(invalid(
                "retirement lacks an existing terminal destruction denial",
            ));
        }
        history.retirements = cp.native_retirements.clone();
        Ok(history)
    }

    /// Keep acknowledged revocations ordered after this synchronous read operation.
    /// The snapshot and its shared authority lock cannot escape the callback.
    pub(crate) fn with_snapshot<T>(&self, read: impl FnOnce(&History) -> T) -> io::Result<T> {
        let (_guard, history) = self.locked_snapshot()?;
        Ok(read(&history))
    }

    fn locked_snapshot(&self) -> io::Result<(File, History)> {
        let guard = self.lock(false)?;
        let history = self.checked(&self.checkpoint()?)?;
        Ok((guard, history))
    }

    pub fn snapshot(&self) -> io::Result<History> {
        Ok(self.locked_snapshot()?.1)
    }

    fn commit(&self, history: &History, cp: &mut Checkpoint) -> io::Result<()> {
        let bytes = serde_json::to_vec(history)?;
        let digest = hex::encode(Sha256::digest(&bytes));
        // Keep the exact on-disk predecessor across a retry of an interrupted transition.
        cp.digest = hex::encode(Sha256::digest(fs::read(
            self.journal_dir.join("revocations.json"),
        )?));
        cp.deployment = history.deployment.clone();
        cp.next_digest = Some(digest.clone());
        self.write_checkpoint(cp, false)?;
        install(&self.journal_dir, "revocations.json", &bytes, false)?;
        cp.digest = digest;
        cp.next_digest = None;
        self.write_checkpoint(cp, false)
    }

    /// Bind this API process to a checked authority before accepting offline requests.
    pub fn deployment(&self) -> io::Result<String> {
        let _guard = self.lock(true)?;
        let mut cp = self.checkpoint()?;
        let history = self.checked(&cp)?;
        if cp.deployment.is_empty() {
            cp.deployment = history.deployment.clone();
            self.write_checkpoint(&cp, false)?;
        }
        Ok(history.deployment)
    }

    /// A request is a permanent, idempotent denial for a canonical key ID.
    pub fn request(&self, deployment: &str, id: &str) -> io::Result<()> {
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid key ID",
            ));
        }
        let _guard = self.lock(true)?;
        let mut cp = self.checkpoint()?;
        if cp.deployment != deployment || deployment.is_empty() {
            return Err(invalid("unexpected authority"));
        }
        cp.requested.insert(id.to_owned());
        // Repeat the durable write even on a retry following an ambiguous directory fsync.
        self.write_checkpoint(&cp, false)
    }

    pub fn request_status(&self, deployment: &str, id: &str) -> io::Result<Option<bool>> {
        let _guard = self.lock(false)?;
        let cp = self.checkpoint()?;
        if cp.deployment != deployment || deployment.is_empty() {
            return Err(invalid("unexpected authority"));
        }
        if !cp.requested.contains(id) {
            return Ok(None);
        }
        Ok(Some(
            cp.next_digest.is_none()
                && self.checked(&cp).is_ok_and(|h| h.terminal.contains_key(id)),
        ))
    }

    /// Permanent credential denials survive restoration of the mutable credential file.
    /// The checkpoint must have its own current retention history.
    pub fn retain_credentials(&self, deployment: &str, ids: &[String]) -> io::Result<()> {
        if ids.iter().any(|id| !valid_credential_id(id)) {
            return Err(invalid("invalid credential ID"));
        }
        let _guard = self.lock(true)?;
        let mut cp = self.checkpoint()?;
        if cp.deployment != deployment || deployment.is_empty() {
            return Err(invalid("unexpected credential authority"));
        }
        cp.revoked_credentials.extend(ids.iter().cloned());
        // Repeat the durable write when retrying an ambiguous filesystem acknowledgement.
        self.write_checkpoint(&cp, false)
    }

    pub fn revoked_credentials(&self, deployment: &str) -> io::Result<BTreeSet<String>> {
        Ok(self.credential_constraints(deployment)?.0)
    }

    /// Read permanent denials and immutable conditional policies in one authority snapshot.
    pub fn credential_constraints(
        &self,
        deployment: &str,
    ) -> io::Result<(BTreeSet<String>, BTreeMap<String, String>)> {
        let _guard = self.lock(false)?;
        let cp = self.checkpoint()?;
        if cp.deployment != deployment || deployment.is_empty() {
            return Err(invalid("unexpected credential authority"));
        }
        Ok((cp.revoked_credentials, cp.credential_policy_digests))
    }

    /// Bind a new conditional credential to its immutable access-policy digest
    /// before its mutable credential table is published. Repeating a matching
    /// digest is safe; the identity cannot later adopt a weaker policy.
    pub fn retain_credential_policy_digest(
        &self,
        deployment: &str,
        id: &str,
        digest: &str,
    ) -> io::Result<()> {
        if !valid_credential_id(id) || !canonical_hex(digest, 64) {
            return Err(invalid("invalid conditional credential identity or digest"));
        }
        let _guard = self.lock(true)?;
        let mut cp = self.checkpoint()?;
        if cp.deployment != deployment || deployment.is_empty() {
            return Err(invalid("unexpected credential authority"));
        }
        if cp
            .credential_policy_digests
            .get(id)
            .is_some_and(|prior| prior != digest)
        {
            return Err(invalid("conditional credential policy is immutable"));
        }
        cp.credential_policy_digests
            .insert(id.to_owned(), digest.to_owned());
        self.write_checkpoint(&cp, false)
    }

    pub fn reconcile(&self) -> io::Result<()> {
        let _guard = self.lock(true)?;
        let mut cp = self.checkpoint()?;
        if cp.requested.is_empty() && cp.next_digest.is_none() {
            return Ok(());
        }
        let mut h = self.checked(&cp)?;
        let mut changed = cp.next_digest.is_some();
        for key in &cp.requested {
            if !h.terminal.contains_key(key) {
                h.terminal.insert(key.clone(), KeyState::Revoked);
                changed = true;
            }
        }
        if changed {
            self.commit(&h, &mut cp)?;
        }
        Ok(())
    }

    pub fn initialize(&self, keys: &[KeyMetadata]) -> io::Result<()> {
        let _lock = self.lock(true)?;
        if self.checkpoint_dir.join("checkpoint.sha256").try_exists()? {
            return Err(invalid("checkpoint already exists"));
        }
        let mut id = [0; 16];
        OsRng.fill_bytes(&mut id);
        let terminal = keys
            .iter()
            .filter(|k| matches!(k.state, KeyState::Revoked | KeyState::Destroyed))
            .map(|k| (k.id.as_str().to_owned(), k.state))
            .collect();
        let history = History {
            deployment: hex::encode(id),
            terminal,
            destroyed_versions: keys
                .iter()
                .filter_map(|key| {
                    let versions: BTreeSet<_> = key
                        .versions
                        .iter()
                        .filter(|version| version.is_destroyed())
                        .map(|version| version.version)
                        .collect();
                    (!versions.is_empty()).then(|| (key.id.to_string(), versions))
                })
                .collect(),
            requests: BTreeSet::new(),
            retirements: BTreeMap::new(),
        };
        let bytes = serde_json::to_vec(&history)?;
        install(&self.journal_dir, "revocations.json", &bytes, true)?;
        self.write_checkpoint(
            &Checkpoint {
                retention_inventories: BTreeMap::new(),
                native_retirements: BTreeMap::new(),
                digest: hex::encode(Sha256::digest(&bytes)),
                deployment: history.deployment,
                destroyed_versions: history.destroyed_versions.clone(),
                requested: BTreeSet::new(),
                next_digest: None,
                revoked_credentials: BTreeSet::new(),
                credential_policy_digests: BTreeMap::new(),
                managed_aes_usage: BTreeMap::new(),
                signing_usage: BTreeMap::new(),
            },
            true,
        )
    }

    pub(crate) fn before_put(&self, key: &KeyMetadata) -> io::Result<()> {
        let terminal = matches!(key.state, KeyState::Revoked | KeyState::Destroyed);
        let destroyed: BTreeSet<_> = key
            .versions
            .iter()
            .filter(|version| version.is_destroyed())
            .map(|version| version.version)
            .collect();
        let _guard = self.lock(terminal || !destroyed.is_empty())?;
        let mut cp = self.checkpoint()?;
        let mut history = self.checked(&cp)?;
        if history.blocks(key) {
            return Err(invalid("key state conflicts with revocation history"));
        }
        if retirement::blocks_new_destruction(&cp, &history, key) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "declared retained reference blocks destruction",
            ));
        }
        let mut changed = false;
        if !destroyed.is_empty() {
            if !canonical_hex(key.id.as_str(), 32) || destroyed.contains(&0) {
                return Err(invalid("invalid destroyed version identity"));
            }
            let retained = cp.destroyed_versions.entry(key.id.to_string()).or_default();
            if !destroyed.is_subset(retained) {
                retained.extend(&destroyed);
                // Independent denial becomes durable before mutable key metadata.
                // A journal or metadata outage after this point remains denied.
                self.write_checkpoint(&cp, false)?;
                history
                    .destroyed_versions
                    .entry(key.id.to_string())
                    .or_default()
                    .extend(destroyed);
                changed = true;
            }
        }
        if terminal && history.terminal.get(key.id.as_str()) != Some(&key.state) {
            history
                .terminal
                .insert(key.id.as_str().to_owned(), key.state);
            changed = true;
        }
        if changed {
            self.commit(&history, &mut cp)?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod credential_tests {
    use super::*;

    pub(crate) fn authority() -> (tempfile::TempDir, Revocations, String) {
        let root = tempfile::tempdir().unwrap();
        let journal_dir = root.path().join("journal");
        let checkpoint_dir = root.path().join("checkpoint");
        fs::create_dir(&journal_dir).unwrap();
        fs::create_dir(&checkpoint_dir).unwrap();
        let history = Revocations {
            journal_dir,
            checkpoint_dir,
        };
        history.initialize(&[]).unwrap();
        let deployment = history.deployment().unwrap();
        (root, history, deployment)
    }

    #[test]
    fn scoped_snapshot_excludes_writers_and_releases_on_every_return() {
        let (_root, history, deployment) = authority();
        let writer = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(history.checkpoint_dir.join("authority.lock"))
            .unwrap();
        let key = "0123456789abcdef0123456789abcdef";
        history
            .with_snapshot(|snapshot| {
                assert_eq!(snapshot.deployment(), deployment);
                assert!(matches!(
                    writer.try_lock(),
                    Err(fs::TryLockError::WouldBlock)
                ));
                assert!(!snapshot.requests.contains(key));
            })
            .unwrap();
        writer.try_lock().unwrap();
        writer.unlock().unwrap();
        history.request(&deployment, key).unwrap();
        let error: Result<(), &str> = history
            .with_snapshot(|snapshot| {
                assert!(snapshot.requests.contains(key));
                assert!(matches!(
                    writer.try_lock(),
                    Err(fs::TryLockError::WouldBlock)
                ));
                Err("metadata rejected")
            })
            .unwrap();
        assert!(error.is_err());
        writer.try_lock().unwrap();
        writer.unlock().unwrap();
        fs::write(history.journal_dir.join("revocations.json"), b"invalid").unwrap();
        assert!(history.with_snapshot(|_| ()).is_err());
        writer.try_lock().unwrap();
    }

    #[test]
    fn credential_denials_survive_journal_outage_and_retries() {
        let (_root, history, deployment) = authority();
        let key = "ck_0123456789abcdef".to_owned();
        fs::remove_file(history.journal_dir.join("revocations.json")).unwrap();
        history
            .retain_credentials(&deployment, std::slice::from_ref(&key))
            .unwrap();
        history
            .retain_credentials(&deployment, std::slice::from_ref(&key))
            .unwrap();
        assert_eq!(
            history.revoked_credentials(&deployment).unwrap(),
            BTreeSet::from([key])
        );
        assert!(history.snapshot().is_err());
        assert!(history
            .retain_credentials("wrong", &["ck_bootstrap".into()])
            .is_err());
        assert!(history
            .retain_credentials(&deployment, &["invalid".into()])
            .is_err());
        fs::remove_file(history.checkpoint_dir.join("checkpoint.sha256")).unwrap();
        assert!(history.revoked_credentials(&deployment).is_err());
        assert!(history
            .retain_credentials(&deployment, &["ck_bootstrap".into()])
            .is_err());
    }

    #[test]
    fn historical_checkpoint_remains_compatible_and_key_commit_preserves_denials() {
        let (_root, history, deployment) = authority();
        let path = history.checkpoint_dir.join("checkpoint.sha256");
        let mut old: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        old.as_object_mut().unwrap().remove("revoked_credentials");
        fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        assert!(history.revoked_credentials(&deployment).unwrap().is_empty());
        history
            .retain_credentials(&deployment, &["ck_bootstrap".into()])
            .unwrap();
        history
            .request(&deployment, "0123456789abcdef0123456789abcdef")
            .unwrap();
        history.reconcile().unwrap();
        assert!(history
            .revoked_credentials(&deployment)
            .unwrap()
            .contains("ck_bootstrap"));
    }
}
#[cfg(test)]
mod version_destruction_authority_tests {
    use super::*;

    #[test]
    fn empty_version_denials_preserve_legacy_authority_fields() {
        let (_directory, authority, _) = super::credential_tests::authority();
        for path in [
            authority.journal_dir.join("revocations.json"),
            authority.checkpoint_dir.join("checkpoint.sha256"),
        ] {
            let value: serde_json::Value =
                serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            assert!(value.get("destroyed_versions").is_none());
        }
    }

    #[tokio::test]
    async fn checkpoint_denial_precedes_journal_and_mutable_metadata_publication() {
        use crate::{FileBackend, InMemoryAuditSink, KeyType, Keystore, StorageBackend};
        use std::sync::Arc;
        let (_directory, authority, _) = super::credential_tests::authority();
        let data = tempfile::tempdir().unwrap();
        let storage = Arc::new(FileBackend::with_test_authority(
            &data.path().join("keys"),
            authority.clone(),
        ));
        let ks = Keystore::with_master_key(
            storage.clone(),
            Arc::new(InMemoryAuditSink::new()),
            [0x42; 32],
        );
        let id = ks
            .generate("root", KeyType::Root, None, None)
            .await
            .unwrap();
        let original = ks.get(&id).await.unwrap();
        let journal_before = fs::read(authority.journal_dir.join("revocations.json")).unwrap();
        let mut checkpoint = authority.checkpoint().unwrap();
        checkpoint
            .destroyed_versions
            .insert(id.to_string(), BTreeSet::from([1]));
        // This is the exact independently durable first publication performed
        // by before_put. Simulate interruption before its journal/key writes.
        authority.write_checkpoint(&checkpoint, false).unwrap();
        assert_eq!(
            fs::read(authority.journal_dir.join("revocations.json")).unwrap(),
            journal_before
        );
        assert!(ks.get(&id).await.unwrap().versions[0].is_destroyed());
        assert!(storage.put(&original).is_err());
        assert!(ks.get(&id).await.unwrap().versions[0].is_destroyed());
    }
}
#[cfg(test)]
mod conditional_credential_tests {

    #[test]
    fn credential_policy_retention_is_immutable_and_keeps_permanent_denial() {
        let (_directory, authority, deployment) = super::credential_tests::authority();
        let initial: serde_json::Value = serde_json::from_slice(
            &std::fs::read(authority.checkpoint_dir.join("checkpoint.sha256")).unwrap(),
        )
        .unwrap();
        assert!(initial.get("credential_policy_digests").is_none());
        let id = "ck_0123456789abcdef";
        let first = "01".repeat(32);
        authority
            .retain_credential_policy_digest(&deployment, id, &first)
            .unwrap();
        authority
            .retain_credential_policy_digest(&deployment, id, &first)
            .unwrap();
        assert!(authority
            .retain_credential_policy_digest(&deployment, id, &"02".repeat(32))
            .is_err());
        authority
            .retain_credentials(&deployment, &[id.to_owned()])
            .unwrap();
        let (revoked, policies) = authority.credential_constraints(&deployment).unwrap();
        assert!(revoked.contains(id));
        assert_eq!(policies.get(id), Some(&first));
        assert!(authority
            .retain_credential_policy_digest("wrong-deployment", id, &first)
            .is_err());
    }
}

#[path = "revocations_retirement.rs"]
mod retirement;

#[cfg(test)]
mod archive_version_overlay_tests {
    use super::*;
    use crate::{InMemoryAuditSink, InMemoryBackend, KeyType, Keystore};
    use std::sync::Arc;

    #[tokio::test]
    async fn archive_overlay_preserves_sibling_and_whole_key_exclusions() {
        let ks = Keystore::with_master_key(
            Arc::new(InMemoryBackend::new()),
            Arc::new(InMemoryAuditSink::new()),
            [0x42; 32],
        );
        let mut parent = None;
        for kind in [
            KeyType::Root,
            KeyType::Domain,
            KeyType::KeyEncrypting,
            KeyType::DataEncrypting,
        ] {
            let id = ks
                .generate("archive overlay", kind, None, parent)
                .await
                .unwrap();
            ks.activate(&id).await.unwrap();
            parent = Some(id);
        }
        let id = parent.unwrap();
        ks.rotate(&id).await.unwrap();
        let key = ks.get(&id).await.unwrap();
        let sibling = serde_json::to_value(&key.versions[1]).unwrap();
        let mut history = History {
            deployment: "test".into(),
            terminal: BTreeMap::new(),
            destroyed_versions: BTreeMap::from([(id.to_string(), BTreeSet::from([1]))]),
            requests: BTreeSet::new(),
            retirements: BTreeMap::new(),
        };
        let restored = crate::backup::recover_standalone_keys(vec![key.clone()], Some(&history));
        assert_eq!(restored.len(), 1);
        assert!(restored[0].versions[0].is_destroyed());
        assert!(restored[0].versions[0].disabled);
        assert_eq!(restored[0].versions[0].public_key_hex, "DESTROYED");
        assert!(restored[0].versions[0].wrap_nonce_hex.is_none());
        assert_eq!(
            serde_json::to_value(&restored[0].versions[1]).unwrap(),
            sibling
        );
        assert!(!history.blocks(&restored[0]));
        for terminal in [KeyState::Revoked, KeyState::Destroyed] {
            history.terminal.insert(id.to_string(), terminal);
            assert!(
                crate::backup::recover_standalone_keys(vec![key.clone()], Some(&history))
                    .is_empty()
            );
        }
        history.terminal.clear();
        history.requests.insert(id.to_string());
        assert!(
            crate::backup::recover_standalone_keys(vec![key.clone()], Some(&history)).is_empty()
        );
        history.requests.clear();
        let mut tombstone = key.clone();
        tombstone.name = "retired".into();
        tombstone.state = KeyState::Destroyed;
        tombstone.versions.clear();
        history.retirements.insert(id.to_string(), tombstone);
        assert!(crate::backup::recover_standalone_keys(vec![key], Some(&history)).is_empty());
    }
}

#[cfg(test)]
mod signing_checkpoint_format_tests {
    use super::Checkpoint;
    use serde_json::{from_value, json, to_value};

    #[test]
    fn legacy_budget_survives_conversion_and_ambiguous_counters_are_rejected() {
        let key = "a".repeat(32);
        let counters = json!({ key: {"used": 2, "limit": 3} });
        let mut old = json!({
            "digest": "b".repeat(64), "deployment": "", "requested": [],
            "next_digest": null, "mldsa_usage": counters
        });
        let migrated = to_value(from_value::<Checkpoint>(old.clone()).unwrap()).unwrap();
        assert_eq!(migrated["signing_usage"], counters);
        assert!(migrated.get("mldsa_usage").is_none());
        old["signing_usage"] = json!({});
        assert!(from_value::<Checkpoint>(old).is_err());
    }
}

#[cfg(test)]
mod key_id_exclusion_tests {
    use super::*;

    #[test]
    fn whole_key_denials_survive_without_mutable_key_metadata() {
        let mut history = History {
            deployment: "test".into(),
            terminal: BTreeMap::new(),
            destroyed_versions: BTreeMap::new(),
            requests: BTreeSet::new(),
            retirements: BTreeMap::new(),
        };
        assert!(!history.excludes_key_id("absent"));
        history.requests.insert("pending-revocation".into());
        history.terminal.insert("revoked".into(), KeyState::Revoked);
        history
            .terminal
            .insert("destroyed".into(), KeyState::Destroyed);
        history
            .destroyed_versions
            .insert("one-version".into(), BTreeSet::from([1]));
        for id in ["pending-revocation", "revoked", "destroyed"] {
            assert!(history.excludes_key_id(id));
        }
        assert!(!history.excludes_key_id("one-version"));
    }
}
