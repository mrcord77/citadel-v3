// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Main keystore: key lifecycle management with policy, audit, and envelope integration.
//!
//! V2 changes (P044, P045):
//!
//! **P044 — Real KEK hierarchy:**
//! When generating or rotating a key whose parent is a KeyEncrypting or Domain key,
//! the child's secret key is now sealed using the parent's Citadel public key
//! (hybrid X25519 + ML-KEM-768 envelope) and stored as `SecretKeyMaterial::CitadelWrapped`.
//! Unwrapping is async and recursive: the parent key's material is unwrapped first
//! (which may itself require unwrapping its own parent), up to a depth limit of 4.
//! Keys with no parent or whose parent is Root continue to use AES-256-GCM wrapping
//! with `CITADEL_MASTER_KEY`.
//!
//! **P045/P388 — Pluggable replay store (current model):**
//! `Keystore` holds `Box<dyn ReplayStore>` for nonce deduplication.
//! `MemoryReplayStore` is the default (dev/single-instance only).
//! Inject a persistent backend via `set_replay_store()`:
//!   - `FileReplayStore` — single-instance, restart-safe
//!   - `RedisReplayStore` — multi-instance (requires `redis-backend` feature)
//!
//! Semantics: `claim(key, ttl)` → exclusive one-time use; `release(key)` → undo.
//! Always use `fail_closed = true` in production.
//! (V2 types `ReplayCacheBackend`, `InMemoryReplayCache`, `FileReplayCache`
//! are deprecated — see `citadel_keystore::replay` module.)
//!
//! **P211 — Strict hierarchy enforcement at generate() time:**
//! `generate()` now calls `KeyRole::can_wrap()` for ALL key types — not just leaf keys.
//! Enforced: Root(no parent) → Domain → KeyEncrypting → DataEncrypting/HybridIdentity.
//! Any other parent/child relationship returns `HierarchyViolation` unless
//! `CITADEL_ALLOW_FLAT_DEKS=1` is set (test/dev override only).

use crate::audit::{AuditAction, AuditEvent, AuditSinkSync};
use crate::error::*;
use crate::policy::{self, KeyPolicy};
use crate::replay_store::{MemoryReplayStore, ReplayStore};
use crate::root_key_provider::{RootKeyError, RootKeyProvider};
use crate::storage::StorageBackend;
use crate::threat::{
    PolicyAdapter, SecurityMetrics, ThreatAssessor, ThreatConfig, ThreatEvent, ThreatEventKind,
    ThreatLevel,
};
use crate::types::*;
use std::pin::Pin;

use citadel_envelope::{Aad, Citadel, Context, PublicKey, SecretKey};
use jiff::Timestamp;
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};
// P378 — StateEnforcer binding for in-keystore capability validation
use citadel_core::StateEnforcer;
use tokio::sync::RwLock;

// P372 — ML-DSA-65 signing delegates entirely to citadel-signer (single algorithm surface)
// ml-dsa crate no longer imported directly in keystore — all ML-DSA ops go through citadel-signer
// ---------------------------------------------------------------------------
// Maximum hierarchy depth for recursive unwrapping (prevents infinite loops)
// ---------------------------------------------------------------------------

/// Maximum number of recursive key-unwrap steps.
///
/// The four-level hierarchy (Root → Domain → KEK → DEK) needs at most
/// 3 levels of indirection to unwrap a DEK (DEK→KEK→Domain, then Domain is
/// AES-wrapped by CITADEL_MASTER_KEY). A depth limit of 4 gives one extra level
/// of headroom while preventing infinite recursion if wrapping_key_id chains
/// are somehow circular or deeper than expected.
const MAX_UNWRAP_DEPTH: u8 = 4;

/// AAD bound into all Citadel-hierarchy-wrapped key material (V2).
const HIERARCHY_WRAP_AAD: &[u8] = b"citadel-kek-hierarchy-v2";

// ---------------------------------------------------------------------------
// Encrypted blob (output of convenience encrypt)
// ---------------------------------------------------------------------------

/// Selects the authenticated use of an application ciphertext.
#[derive(Clone, Copy)]
pub enum CiphertextPurpose<'a> {
    ReplayProtected,
    StoredRecordV1(&'a str),
    ProviderRecordV2(&'a str),
    DualProviderRecord(&'a str),
}

impl CiphertextPurpose<'_> {
    fn permits(self, suite: Option<RecordSuite>) -> bool {
        matches!(self, Self::DualProviderRecord(_))
            == matches!(suite, Some(RecordSuite::DualProvider))
    }

    fn bound_aad(self, domain: &KeyId, key: &KeyId, version: u32, aad: &Aad) -> Aad {
        let mut bytes = Vec::new();
        match self {
            Self::ReplayProtected => {
                bytes.extend_from_slice(domain.as_str().as_bytes());
                bytes.push(b':');
            }
            Self::StoredRecordV1(record)
            | Self::ProviderRecordV2(record)
            | Self::DualProviderRecord(record) => {
                // Legacy AAD starts with a UTF-8 domain. No legacy caller can
                // construct this prefix, even with arbitrary application AAD.
                bytes.extend_from_slice(if matches!(self, Self::StoredRecordV1(_)) {
                    b"\xffcitadel-stored-record-v1"
                } else if matches!(self, Self::DualProviderRecord(_)) {
                    b"\xffcitadel-record-xwing-hqc1-exp01"
                } else {
                    b"\xffcitadel-stored-record-v2"
                });
                for field in [domain.as_str(), key.as_str(), record] {
                    bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
                    bytes.extend_from_slice(field.as_bytes());
                }
                bytes.extend_from_slice(&version.to_be_bytes());
            }
        }
        bytes.extend_from_slice(aad.as_bytes());
        Aad::raw(&bytes)
    }
}

/// A ciphertext with metadata about which key encrypted it.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct EncryptedBlob {
    /// Which key ID was used.
    pub key_id: String,
    /// Which version of that key.
    pub key_version: u32,
    /// The ciphertext bytes (hex-encoded for JSON safety).
    pub ciphertext_hex: String,
    /// When this blob was created.
    pub encrypted_at: Timestamp,
}

// ---------------------------------------------------------------------------
// Keystore
// ---------------------------------------------------------------------------

pub type CustodyResult<'a, T> =
    Pin<Box<dyn std::future::Future<Output = Result<T, String>> + Send + 'a>>;

pub trait LiveKekCustody: Send + Sync {
    fn domain(&self, key: &KeyId) -> Option<&str>;
    fn matches_pins(&self, key: &KeyId, sealed: &LiveKekEnvelope) -> bool;
    fn protect<'a>(
        &'a self,
        key: &'a KeyId,
        version: u32,
        parent: &'a KeyId,
        parent_version: u32,
        inner: &'a str,
    ) -> CustodyResult<'a, LiveKekEnvelope>;
    fn recover<'a>(
        &'a self,
        key: &'a KeyId,
        version: u32,
        parent: &'a KeyId,
        parent_version: u32,
        sealed: &'a LiveKekEnvelope,
    ) -> CustodyResult<'a, Zeroizing<String>>;
}

/// Persist this encrypted candidate while the source store is fenced. The source
/// fingerprint rejects stale preparation after any metadata or lifecycle change.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveKekCandidate {
    pub format: String,
    pub source_sha256: String,
    pub replacement: KeyMetadata,
}

fn metadata_fingerprint(meta: &KeyMetadata) -> Result<String, String> {
    use sha2::Digest;
    let value = serde_json::to_value(meta).map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

struct GenerationIdentity {
    id: KeyId,
    name: String,
}

pub struct Keystore {
    live_custody: Option<Arc<dyn LiveKekCustody>>,
    // Bound memory while serializing read-modify-write operations for the same key.
    mutation_locks: [tokio::sync::Mutex<()>; 64],
    storage: Arc<dyn StorageBackend>,
    audit: Arc<dyn AuditSinkSync>,
    policies: HashMap<String, KeyPolicy>,
    envelope: Citadel,
    threat: Mutex<ThreatAssessor>,
    /// AES-256 master key for wrapping Root/Domain key material at rest.
    master_key: Option<Zeroizing<[u8; 32]>>,
    device_root: Option<Arc<crate::device_root::DeviceRootProvider>>,
    custody_inventory: std::sync::OnceLock<Result<(), String>>,
    /// Provider identifier used to obtain the process-resident root wrapping key.
    root_key_provider_name: Option<&'static str>,
    /// Pluggable nonce deduplication store (P066 — fail-closed capable).
    replay_cache: Mutex<Box<dyn ReplayStore>>,
    /// P378 — Bound StateEnforcer for in-keystore capability token validation.
    ///
    /// When set, `encrypt_authorized`, `decrypt_authorized`, and `sign_authorized`
    /// call `authz.validate(&enforcer)` at the keystore boundary — not just in the API.
    ///
    /// Security model:
    ///   StateEnforcer: authorizes identity/domain/lifecycle access (issues AuthorizedContext)
    ///   Keystore:      validates capability issuance (token from live enforcer) + enforces key role
    ///   API:           calls authorize_* then passes AuthorizedContext to keystore boundary
    ///
    /// Without this binding, a structurally valid but stale AuthorizedContext (from a
    /// replaced or restarted enforcer) could reach the keystore. With this binding,
    /// the keystore self-validates — no caller discipline required.
    enforcer: Option<Arc<RwLock<StateEnforcer>>>,
}

/// P385 — Machine-readable authority scope for Keystore.
/// Keystore is the cryptographic role authority — complements StateEnforcer
/// which is the identity/lifecycle/operation authority. Both are required.
/// See citadel-core/src/state_enforcer.rs for the full authority model diagram.
pub const AUTHORITY_SCOPE: &str = "crypto-role-key-state-replay-execution";

impl Keystore {
    pub fn with_live_custody(mut self, custody: Arc<dyn LiveKekCustody>) -> Self {
        self.live_custody = Some(custody);
        self
    }

    fn live_provider(&self, key: &KeyId) -> Option<&dyn LiveKekCustody> {
        self.live_custody
            .as_deref()
            .filter(|p| p.domain(key).is_some())
    }

    /// Offline, fenced conversion. Commit the entire key only after verified
    /// recovery of every non-destroyed version. Repeating verifies existing wraps.
    pub async fn migrate_live_kek(
        &self,
        key: &KeyId,
        previous: Option<&dyn LiveKekCustody>,
    ) -> Result<(), String> {
        let _lock = self.lock_mutation(key).await;
        let provider = self.live_provider(key).ok_or("missing KEK binding")?;
        let mut meta = self.get(key).await.map_err(|e| e.to_string())?;
        if meta.key_type != KeyType::KeyEncrypting
            || !matches!(meta.state, KeyState::Active | KeyState::Rotated)
            || meta.parent_id.as_ref().map(KeyId::as_str) != provider.domain(key)
        {
            return Err("expected a KEK under the bound domain".into());
        }
        let mut changed = false;
        for kv in &mut meta.versions {
            if kv.secret_key_material.is_destroyed() {
                continue;
            }
            let parent = meta.parent_id.as_ref().ok_or("missing domain")?;
            if kv.wrapping_key_id.as_deref() != Some(parent.as_str()) {
                return Err("unexpected wrapping parent".into());
            }
            let pv = kv.wrapping_key_version.ok_or("missing parent version")?;
            let recovered;
            let inner = match &kv.secret_key_material {
                SecretKeyMaterial::CitadelWrapped(inner) if previous.is_none() => {
                    Some(inner.as_str())
                }
                SecretKeyMaterial::LiveKek(sealed) if provider.matches_pins(key, sealed) => None,
                SecretKeyMaterial::LiveKek(sealed) => {
                    let old = previous.ok_or("previous live KEK pins required for change")?;
                    if old.domain(key) != Some(parent.as_str()) || !old.matches_pins(key, sealed) {
                        return Err("previous live KEK binding mismatch".into());
                    }
                    recovered = old.recover(key, kv.version, parent, pv, sealed).await?;
                    Some(recovered.as_str())
                }
                _ => return Err("unexpected KEK material".into()),
            };
            if let Some(inner) = inner {
                let sealed = provider.protect(key, kv.version, parent, pv, inner).await?;
                if provider
                    .recover(key, kv.version, parent, pv, &sealed)
                    .await?
                    .as_str()
                    != inner
                {
                    return Err("KEK conversion readback failed".into());
                }
                kv.secret_key_material = SecretKeyMaterial::LiveKek(sealed);
                changed = true;
            }
            self.unwrap_key_version(key, kv, 0).await?;
        }
        if changed {
            self.storage.put(&meta).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Prepare encrypted replacements without using destination private keys.
    /// The caller retains the returned candidate durably and obtains leases before commit.
    pub async fn prepare_live_kek(
        &self,
        key: &KeyId,
        previous: Option<&dyn LiveKekCustody>,
    ) -> Result<LiveKekCandidate, String> {
        let _lock = self.lock_mutation(key).await;
        let provider = self.live_provider(key).ok_or("missing KEK binding")?;
        let source = self.get(key).await.map_err(|e| e.to_string())?;
        self.validate_live_kek(&source, provider)?;
        let mut replacement = source.clone();
        let parent = source.parent_id.as_ref().ok_or("missing domain")?;
        for kv in &mut replacement.versions {
            if kv.secret_key_material.is_destroyed() {
                continue;
            }
            let pv = kv.wrapping_key_version.ok_or("missing parent version")?;
            let inner = self.migration_inner(key, kv, parent, previous).await?;
            kv.secret_key_material = SecretKeyMaterial::LiveKek(
                provider
                    .protect(key, kv.version, parent, pv, &inner)
                    .await?,
            );
        }
        Ok(LiveKekCandidate {
            format: "citadel-live-kek-candidate-v1".into(),
            source_sha256: metadata_fingerprint(&source)?,
            replacement,
        })
    }

    fn validate_live_kek(
        &self,
        meta: &KeyMetadata,
        provider: &dyn LiveKekCustody,
    ) -> Result<(), String> {
        if meta.key_type != KeyType::KeyEncrypting
            || !matches!(meta.state, KeyState::Active | KeyState::Rotated)
            || meta.parent_id.as_ref().map(KeyId::as_str) != provider.domain(&meta.id)
            || meta.versions.iter().any(|v| {
                !v.secret_key_material.is_destroyed()
                    && (v.wrapping_key_id.as_deref() != meta.parent_id.as_ref().map(KeyId::as_str)
                        || v.wrapping_key_version.is_none())
            })
        {
            return Err("expected a live KEK under the bound domain".into());
        }
        Ok(())
    }

    async fn migration_inner(
        &self,
        key: &KeyId,
        kv: &KeyVersion,
        parent: &KeyId,
        previous: Option<&dyn LiveKekCustody>,
    ) -> Result<Zeroizing<String>, String> {
        match &kv.secret_key_material {
            SecretKeyMaterial::CitadelWrapped(inner) if previous.is_none() => {
                Ok(Zeroizing::new(inner.clone()))
            }
            SecretKeyMaterial::LiveKek(sealed) => {
                let provider = self.live_provider(key).ok_or("missing KEK binding")?;
                let old = if provider.matches_pins(key, sealed) {
                    provider
                } else {
                    previous.ok_or("previous live KEK pins required for change")?
                };
                if old.domain(key) != Some(parent.as_str()) || !old.matches_pins(key, sealed) {
                    return Err("previous live KEK binding mismatch".into());
                }
                old.recover(
                    key,
                    kv.version,
                    parent,
                    kv.wrapping_key_version.ok_or("missing parent version")?,
                    sealed,
                )
                .await
            }
            _ => Err("unexpected KEK material".into()),
        }
    }

    fn validate_live_candidate(
        &self,
        source: &KeyMetadata,
        candidate: &LiveKekCandidate,
        provider: &dyn LiveKekCustody,
    ) -> Result<(), String> {
        if candidate.format != "citadel-live-kek-candidate-v1"
            || candidate.replacement.id != source.id
            || candidate.replacement.versions.len() != source.versions.len()
        {
            return Err("invalid live KEK candidate".into());
        }
        let mut metadata_only = candidate.replacement.clone();
        for (original, prepared) in source.versions.iter().zip(&mut metadata_only.versions) {
            if original.secret_key_material.is_destroyed() {
                if !prepared.secret_key_material.is_destroyed() {
                    return Err("candidate resurrected destroyed material".into());
                }
            } else if !matches!(&prepared.secret_key_material,
                SecretKeyMaterial::LiveKek(sealed) if provider.matches_pins(&source.id, sealed))
            {
                return Err("candidate destination pins mismatch".into());
            }
            prepared.secret_key_material = original.secret_key_material.clone();
        }
        if metadata_fingerprint(&metadata_only)? != metadata_fingerprint(source)? {
            return Err("candidate changed KEK metadata".into());
        }
        Ok(())
    }

    /// Check a persisted preparation without requiring any private provider access.
    pub async fn live_kek_candidate_is_current(
        &self,
        key: &KeyId,
        candidate: &LiveKekCandidate,
    ) -> Result<bool, String> {
        let source = self.get(key).await.map_err(|e| e.to_string())?;
        let provider = self.live_provider(key).ok_or("missing KEK binding")?;
        self.validate_live_kek(&source, provider)?;
        self.validate_live_candidate(&source, candidate, provider)?;
        let digest = metadata_fingerprint(&source)?;
        Ok(digest == candidate.source_sha256
            || digest == metadata_fingerprint(&candidate.replacement)?)
    }

    /// Verify both source and destination before atomically replacing one fenced KEK.
    /// Retrying the exact committed candidate verifies destination access again.
    pub async fn commit_live_kek(
        &self,
        key: &KeyId,
        candidate: &LiveKekCandidate,
        previous: Option<&dyn LiveKekCustody>,
    ) -> Result<(), String> {
        let _lock = self.lock_mutation(key).await;
        let provider = self.live_provider(key).ok_or("missing KEK binding")?;
        let source = self.get(key).await.map_err(|e| e.to_string())?;
        self.validate_live_kek(&source, provider)?;
        self.validate_live_candidate(&source, candidate, provider)?;
        let already_committed =
            metadata_fingerprint(&source)? == metadata_fingerprint(&candidate.replacement)?;
        if !already_committed && metadata_fingerprint(&source)? != candidate.source_sha256 {
            return Err("live KEK source changed after preparation".into());
        }
        let parent = source.parent_id.as_ref().ok_or("missing domain")?;
        for (old, new) in source.versions.iter().zip(&candidate.replacement.versions) {
            if old.secret_key_material.is_destroyed() {
                continue;
            }
            let sealed = match &new.secret_key_material {
                SecretKeyMaterial::LiveKek(sealed) if provider.matches_pins(key, sealed) => sealed,
                _ => return Err("candidate destination pins mismatch".into()),
            };
            let recovered = provider
                .recover(
                    key,
                    new.version,
                    parent,
                    new.wrapping_key_version.ok_or("missing parent version")?,
                    sealed,
                )
                .await?;
            if !already_committed
                && recovered.as_str()
                    != self
                        .migration_inner(key, old, parent, previous)
                        .await?
                        .as_str()
            {
                return Err("KEK conversion readback failed".into());
            }
            self.unwrap_key_version(key, new, 0).await?;
        }
        if !already_committed {
            self.storage
                .put(&candidate.replacement)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    async fn lock_mutation(&self, key: &KeyId) -> tokio::sync::MutexGuard<'_, ()> {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut hash = DefaultHasher::new();
        key.hash(&mut hash);
        let index = hash.finish() as usize % self.mutation_locks.len();
        self.mutation_locks[index].lock().await
    }

    /// Create a new keystore with in-memory replay store (default).
    pub fn new(storage: Arc<dyn StorageBackend>, audit: Arc<dyn AuditSinkSync>) -> Self {
        let master_key = Self::load_master_key_from_env();
        let ks = Self {
            live_custody: None,
            custody_inventory: std::sync::OnceLock::new(),
            mutation_locks: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            storage,
            audit: audit.clone(),
            policies: HashMap::new(),
            envelope: Citadel::new(),
            threat: Mutex::new(ThreatAssessor::new(ThreatConfig::default()).with_audit(audit)),
            master_key,
            device_root: None,
            root_key_provider_name: std::env::var("CITADEL_MASTER_KEY")
                .ok()
                .map(|_| "development-env-v1"),
            replay_cache: Mutex::new(Box::new(MemoryReplayStore::new(
                Duration::from_secs(86400),
                true,
            ))),
            enforcer: None, // P378: set via with_enforcer() after construction
        };
        ks.audit_plaintext_mode_if_active();
        ks
    }

    /// Create with an explicitly provided master key.
    pub fn with_master_key(
        storage: Arc<dyn StorageBackend>,
        audit: Arc<dyn AuditSinkSync>,
        master_key: [u8; 32],
    ) -> Self {
        let mut mk = Zeroizing::new([0u8; 32]);
        mk.copy_from_slice(&master_key);
        Self::with_custody(
            storage,
            audit,
            Some(mk),
            None,
            Some("explicit-development-v1"),
        )
    }

    fn with_custody(
        storage: Arc<dyn StorageBackend>,
        audit: Arc<dyn AuditSinkSync>,
        master_key: Option<Zeroizing<[u8; 32]>>,
        device_root: Option<Arc<crate::device_root::DeviceRootProvider>>,
        provider_name: Option<&'static str>,
    ) -> Self {
        let ks = Self {
            live_custody: None,
            custody_inventory: std::sync::OnceLock::new(),
            mutation_locks: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            storage,
            audit: audit.clone(),
            policies: HashMap::new(),
            envelope: Citadel::new(),
            threat: Mutex::new(ThreatAssessor::new(ThreatConfig::default()).with_audit(audit)),
            master_key,
            device_root,
            root_key_provider_name: provider_name,
            replay_cache: Mutex::new(Box::new(MemoryReplayStore::new(
                Duration::from_secs(86400),
                true,
            ))),
            enforcer: None, // P378: set via with_enforcer() after construction
        };
        ks.audit_plaintext_mode_if_active();
        ks
    }

    /// Create a keystore from an explicit custody provider.
    ///
    /// The provider controls acquisition and capability checks. The resulting
    /// key remains process-resident in zeroizing memory because the existing
    /// `enc:` wrapping format performs AES-GCM locally; this is not an HSM claim.
    pub fn with_root_key_provider(
        storage: Arc<dyn StorageBackend>,
        audit: Arc<dyn AuditSinkSync>,
        provider: &dyn RootKeyProvider,
    ) -> Result<Self, RootKeyError> {
        let master_key = provider.load_root_key()?;
        let mut keystore = Self::with_master_key(storage, audit, *master_key);
        keystore.root_key_provider_name = Some(provider.name());
        Ok(keystore)
    }

    /// Construct from a provider which performs wrapping operations on its token.
    pub fn with_device_root_provider(
        storage: Arc<dyn StorageBackend>,
        audit: Arc<dyn AuditSinkSync>,
        provider: Arc<crate::device_root::DeviceRootProvider>,
    ) -> Result<Self, String> {
        provider.probe()?;
        let store = Self::with_custody(storage, audit, None, Some(provider), Some("pkcs11-v1"));
        store.check_custody_inventory().map_err(|e| e.to_string())?;
        Ok(store)
    }

    fn check_custody_metadata(&self, metadata: &KeyMetadata) -> Result<(), KeystoreError> {
        for version in &metadata.versions {
            let mismatch = match &version.secret_key_material {
                SecretKeyMaterial::DeviceWrapped(_) => {
                    match (&self.device_root, &version.wrapping_mode) {
                        (
                            Some(device),
                            Some(crate::hierarchy::WrappingMode::HsmBacked { provider, key_ref }),
                        ) => provider != "pkcs11-v1" || key_ref != device.identity(),
                        _ => true,
                    }
                }
                SecretKeyMaterial::Encrypted(_) | SecretKeyMaterial::Plaintext(_) => {
                    self.device_root.is_some()
                }
                _ => false,
            };
            if mismatch {
                return Err(KeystoreError::StorageError(
                    "root custody profile does not match stored material".into(),
                ));
            }
        }
        Ok(())
    }

    fn check_custody_inventory(&self) -> Result<(), KeystoreError> {
        self.custody_inventory
            .get_or_init(|| {
                for metadata in self.storage.list().map_err(|e| e.to_string())? {
                    self.check_custody_metadata(&metadata)
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            })
            .clone()
            .map_err(KeystoreError::StorageError)
    }

    fn device_wrapping_mode(
        &self,
        material: &SecretKeyMaterial,
    ) -> Option<crate::hierarchy::WrappingMode> {
        if matches!(material, SecretKeyMaterial::DeviceWrapped(_)) {
            self.device_root
                .as_ref()
                .map(|provider| crate::hierarchy::WrappingMode::HsmBacked {
                    provider: "pkcs11-v1".into(),
                    key_ref: provider.identity().into(),
                })
        } else {
            None
        }
    }

    fn has_root_custody(&self) -> bool {
        self.master_key.is_some() || self.device_root.is_some()
    }

    /// Provider identifier for audit and deployment diagnostics.
    pub fn root_key_provider_name(&self) -> Option<&'static str> {
        self.root_key_provider_name
    }

    /// Create with custom threat configuration.
    pub fn with_threat_config(
        storage: Arc<dyn StorageBackend>,
        audit: Arc<dyn AuditSinkSync>,
        threat_config: ThreatConfig,
    ) -> Self {
        let master_key = Self::load_master_key_from_env();
        Self {
            live_custody: None,
            custody_inventory: std::sync::OnceLock::new(),
            mutation_locks: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            storage,
            audit: audit.clone(),
            policies: HashMap::new(),
            envelope: Citadel::new(),
            threat: Mutex::new(ThreatAssessor::new(threat_config).with_audit(audit)),
            master_key,
            device_root: None,
            root_key_provider_name: std::env::var("CITADEL_MASTER_KEY")
                .ok()
                .map(|_| "development-env-v1"),
            replay_cache: Mutex::new(Box::new(MemoryReplayStore::new(
                Duration::from_secs(86400),
                true,
            ))),
            enforcer: None,
        }
    }

    /// Inject a custom replay store backend (P066 — replaces V2 ReplayCacheBackend).
    ///
    /// Use `FileReplayStore` for single-instance persistence across restarts.
    /// Use `RedisReplayStore` for multi-instance deployments.
    /// Always set `fail_closed = true` in production.
    ///
    /// # Example
    ///
    /// ```
    /// use citadel_keystore::FileReplayStore;
    /// use std::time::Duration;
    /// # use citadel_keystore::{InMemoryAuditSink, InMemoryBackend, Keystore};
    /// # use std::sync::Arc;
    /// # let mut ks = Keystore::with_master_key(Arc::new(InMemoryBackend::new()), Arc::new(InMemoryAuditSink::new()), [0; 32]);
    /// # let directory = tempfile::tempdir().unwrap();
    /// # let data_dir = directory.path();
    ///
    /// let store = FileReplayStore::new(data_dir.join("replay.json"), Duration::from_secs(86400), true)
    ///     .expect("initialize replay store");
    /// ks.set_replay_store(Box::new(store));
    /// assert_eq!(ks.replay_backend_name(), "file");
    /// ```
    pub fn set_replay_store(&mut self, store: Box<dyn ReplayStore>) {
        self.replay_cache = Mutex::new(store);
    }

    /// Legacy alias — calls `set_replay_store`.
    #[deprecated(since = "0.3.0", note = "use set_replay_store instead")]
    pub fn set_replay_cache(&mut self, store: Box<dyn ReplayStore>) {
        self.set_replay_store(store);
    }

    /// P378/P384 — Bind the authoritative `StateEnforcer` into the keystore (builder pattern).
    ///
    /// **Required in production (P384 fail-closed).** Without this call, all authorized
    /// methods (`encrypt_authorized`, `decrypt_authorized`, `sign_authorized`) return `Err`.
    ///
    /// The enforcer MUST be the SAME instance that issues `AuthorizedContext`s — the
    /// `issued_tokens` registry only contains nonces from its own `generate_capability_token()`.
    ///
    /// ```
    /// use citadel_core::StateEnforcer;
    /// use std::sync::Arc;
    /// use tokio::sync::RwLock;
    /// # use citadel_keystore::{InMemoryAuditSink, InMemoryBackend, Keystore};
    /// # let ks = Keystore::with_master_key(Arc::new(InMemoryBackend::new()), Arc::new(InMemoryAuditSink::new()), [0; 32]);
    ///
    /// let enforcer = Arc::new(RwLock::new(StateEnforcer::new()));
    /// let ks = ks.with_enforcer(Arc::clone(&enforcer));
    /// # assert_eq!(Arc::strong_count(&enforcer), 2);
    /// ```
    pub fn with_enforcer(mut self, enforcer: Arc<RwLock<StateEnforcer>>) -> Self {
        self.enforcer = Some(enforcer);
        self
    }

    /// P384 — Bind the authoritative `StateEnforcer` (mutable variant of `with_enforcer`).
    ///
    /// Use when the keystore is already constructed and cannot be re-built with the
    /// builder pattern (e.g., in test helpers or late initialization scenarios).
    pub fn set_enforcer(&mut self, enforcer: Arc<RwLock<StateEnforcer>>) {
        self.enforcer = Some(enforcer);
    }

    // -----------------------------------------------------------------------
    // Master key management
    // -----------------------------------------------------------------------

    fn load_master_key_from_env() -> Option<Zeroizing<[u8; 32]>> {
        match std::env::var("CITADEL_MASTER_KEY") {
            Ok(hex_str) => match hex::decode(hex_str.trim()) {
                Ok(bytes) if bytes.len() == 32 => {
                    let mut key = Zeroizing::new([0u8; 32]);
                    key.copy_from_slice(&bytes);
                    tracing::info!(
                        "CITADEL_MASTER_KEY loaded - Root/Domain keys will be AES-wrapped at rest"
                    );
                    Some(key)
                }
                Ok(bytes) => {
                    tracing::error!(
                        len = bytes.len(),
                        "CITADEL_MASTER_KEY must be exactly 32 bytes (64 hex chars) - ignoring"
                    );
                    None
                }
                Err(e) => {
                    tracing::error!(err = %e, "CITADEL_MASTER_KEY invalid hex - ignoring");
                    None
                }
            },
            Err(_) => {
                tracing::warn!(
                    "CITADEL_MASTER_KEY not set - Root/Domain keys will be stored as plaintext hex."
                );
                None
            }
        }
    }

    // -----------------------------------------------------------------------
    // Key wrapping / unwrapping
    // -----------------------------------------------------------------------

    /// Wrap a key using AES-256-GCM with CITADEL_MASTER_KEY.
    ///
    /// Used for Root and Domain keys (no online parent KEK in hierarchy).
    /// Returns an error string instead of panicking.
    fn wrap_with_master_key(
        &self,
        key_id: &KeyId,
        version: u32,
        sk_bytes: &[u8],
    ) -> Result<SecretKeyMaterial, String> {
        if let Some(device) = &self.device_root {
            return device
                .wrap(key_id, version, sk_bytes)
                .map(SecretKeyMaterial::DeviceWrapped);
        }
        let Some(ref mk) = self.master_key else {
            // Only reachable in dev mode (gate checked in generate/rotate).
            tracing::warn!(key = %key_id, version, "Dev mode: storing key as plaintext");
            return Ok(SecretKeyMaterial::Plaintext(hex::encode(sk_bytes)));
        };

        crate::rekey::encrypt_material(mk, key_id, version, sk_bytes)
    }

    fn seal_for_version(
        &self,
        version: &KeyVersion,
        plaintext: &[u8],
        aad: &Aad,
        context: &Context,
    ) -> Result<Vec<u8>, String> {
        if version.disabled || version.is_destroyed() {
            return Err("key version unavailable".into());
        }
        let pk =
            hex::decode(&version.public_key_hex).map_err(|e| format!("decode public key: {e}"))?;
        match version.record_suite.unwrap_or_default() {
            RecordSuite::X25519 | RecordSuite::DualProvider => self.envelope.seal(
                &PublicKey::from_bytes(&pk).map_err(|_| "invalid public key")?,
                plaintext,
                aad,
                context,
            ),
            RecordSuite::P384 => citadel_envelope::CitadelP384::new().seal(
                &citadel_envelope::P384MlKem1024PublicKey::from_bytes(&pk)
                    .map_err(|_| "invalid public key")?,
                plaintext,
                aad,
                context,
            ),
        }
        .map_err(|e| format!("seal: {e}"))
    }

    fn open_for_version(
        &self,
        version: &KeyVersion,
        sk_bytes: &[u8],
        ciphertext: &[u8],
        aad: &Aad,
        context: &Context,
    ) -> Option<Vec<u8>> {
        if version.disabled || version.is_destroyed() {
            return None;
        }
        match version.record_suite.unwrap_or_default() {
            RecordSuite::X25519 | RecordSuite::DualProvider => SecretKey::from_bytes(sk_bytes)
                .ok()
                .and_then(|sk| self.envelope.open(&sk, ciphertext, aad, context).ok()),
            RecordSuite::P384 => citadel_envelope::P384MlKem1024SecretKey::from_bytes(sk_bytes)
                .ok()
                .and_then(|sk| {
                    citadel_envelope::CitadelP384::new()
                        .open(&sk, ciphertext, aad, context)
                        .ok()
                }),
        }
    }

    /// Wrap a child key using the parent's Citadel public key (V2 KEK hierarchy).
    ///
    /// The child's secret key bytes are sealed inside a Citadel envelope addressed
    /// to the parent KEK. The AAD and context bind the ciphertext to this specific
    /// (child_key_id, child_version, parent_key_id) triple — re-using the wrapped
    /// material under a different key ID fails decryption.
    fn wrap_with_citadel_key(
        &self,
        child_key_id: &KeyId,
        child_version: u32,
        parent_id: &KeyId,
        parent_version: &KeyVersion,
        sk_bytes: &[u8],
    ) -> Result<SecretKeyMaterial, String> {
        let aad = Aad::raw(HIERARCHY_WRAP_AAD);
        // Context binds to child key ID + version + parent key ID.
        // Format: "kek-wrap-v2:{child_id}:{child_version}" / "{parent_id}"
        let ctx = Context::for_secrets(
            &format!("kek-wrap-v2:{}:{}", child_key_id.as_str(), child_version),
            parent_id.as_str(),
        );

        let ciphertext = self
            .seal_for_version(parent_version, sk_bytes, &aad, &ctx)
            .map_err(|e| format!("Citadel seal for hierarchy wrap: {}", e))?;

        tracing::debug!(
            child = %child_key_id, child_ver = child_version,
            parent = %parent_id, parent_ver = parent_version.version,
            "wrapped child key with parent KEK Citadel public key"
        );

        Ok(SecretKeyMaterial::CitadelWrapped(format!(
            "ckw:{}",
            hex::encode(&ciphertext)
        )))
    }

    /// Decide wrapping strategy for a new key and return the wrapped material.
    ///
    /// **Cryptographic wrapping chain (P212):**
    ///
    /// - `Domain → KEK`: parent is `KeyEncrypting` or `Domain` → use parent's Citadel
    ///   public key (hybrid X25519 + ML-KEM-768 envelope, `CitadelWrapped`).
    /// - `Root` and `Domain` themselves → wrapped by `CITADEL_MASTER_KEY` (AES-256-GCM,
    ///   `ExternalMaster`). Root is a **logical authority** (offline), not a runtime unwrap key.
    ///
    /// This means the online cryptographic chain is `Domain → KEK → DEK`.
    /// Root provides structural/access-control hierarchy but is not present at decrypt time.
    /// See `hierarchy.rs::allow_external_master()` which explicitly allows both Root and DomainKek
    /// to be wrapped by ExternalMaster — this is the documented design.
    async fn wrap_secret_key_for(
        &self,
        key_id: &KeyId,
        version: u32,
        parent_id: Option<&KeyId>,
        sk_bytes: &[u8],
    ) -> Result<(SecretKeyMaterial, Option<String>, Option<u32>), String> {
        if let Some(pid) = parent_id {
            // Load parent metadata to determine its type and current public key.
            let parent_meta = self
                .storage
                .get(pid)
                .map_err(|e| format!("load parent {}: {}", pid, e))?
                .ok_or_else(|| format!("parent key {} not found", pid))?;

            match parent_meta.key_type {
                KeyType::KeyEncrypting | KeyType::Domain => {
                    let parent_version = parent_meta
                        .current_key_version()
                        .ok_or_else(|| format!("parent {} has no current version", pid))?;
                    let parent_ver_num = parent_version.version;

                    let material =
                        self.wrap_with_citadel_key(key_id, version, pid, parent_version, sk_bytes)?;

                    let material = if let Some(provider) = self.live_provider(key_id) {
                        if provider.domain(key_id) != Some(pid.as_str()) {
                            return Err("wrong live KEK domain".into());
                        }
                        let SecretKeyMaterial::CitadelWrapped(inner) = &material else {
                            return Err("expected parent envelope".into());
                        };
                        SecretKeyMaterial::LiveKek(
                            provider
                                .protect(key_id, version, pid, parent_ver_num, inner)
                                .await?,
                        )
                    } else {
                        material
                    };
                    return Ok((
                        material,
                        Some(pid.as_str().to_string()),
                        Some(parent_ver_num),
                    ));
                }
                // Root keys and DataEncrypting parents: fall through to master-key wrapping.
                _ => {}
            }
        }

        if self.live_provider(key_id).is_some() {
            return Err("bound KEK requires a wrapping domain".into());
        }
        // No parent or parent is Root/DataEncrypting — use CITADEL_MASTER_KEY.
        let material = self.wrap_with_master_key(key_id, version, sk_bytes)?;
        Ok((material, None, None))
    }

    /// Unwrap a key version's secret material, recursively if needed.
    ///
    /// # Recursion
    ///
    /// If `kv.secret_key_material` is `CitadelWrapped`, loads the wrapping
    /// parent key from storage and recursively unwraps it (up to `MAX_UNWRAP_DEPTH`).
    ///
    /// # Depth limit
    ///
    /// The four-level hierarchy (Root → Domain → KEK → DEK) requires at most 3
    /// levels of indirection. Depth 4 is a safety limit — exceeding it returns
    /// an error rather than looping indefinitely.
    #[allow(clippy::type_complexity)]
    fn unwrap_key_version<'life0, 'life1, 'life2>(
        &'life0 self,
        key_id: &'life1 KeyId,
        kv: &'life2 KeyVersion,
        depth: u8,
    ) -> Pin<
        Box<dyn std::future::Future<Output = Result<Zeroizing<Vec<u8>>, String>> + Send + 'life0>,
    >
    where
        'life1: 'life0,
        'life2: 'life0,
    {
        self.unwrap_key_version_inner(key_id, kv, depth, false)
    }

    /// Like `unwrap_key_version` but skips the parent-state cascade check.
    ///
    /// Used exclusively by `rewrap()` — when we are extracting the raw secret key
    /// bytes so we can re-wrap them under a new parent, we must be able to read
    /// through a revoked parent. The new wrapping will be under a healthy parent.
    #[allow(clippy::type_complexity)]
    fn unwrap_key_version_for_rewrap<'life0, 'life1, 'life2>(
        &'life0 self,
        key_id: &'life1 KeyId,
        kv: &'life2 KeyVersion,
    ) -> Pin<
        Box<dyn std::future::Future<Output = Result<Zeroizing<Vec<u8>>, String>> + Send + 'life0>,
    >
    where
        'life1: 'life0,
        'life2: 'life0,
    {
        self.unwrap_key_version_inner(key_id, kv, 0, true)
    }

    #[allow(clippy::type_complexity)]
    fn unwrap_key_version_inner<'life0, 'life1, 'life2>(
        &'life0 self,
        key_id: &'life1 KeyId,
        kv: &'life2 KeyVersion,
        depth: u8,
        skip_parent_state_check: bool,
    ) -> Pin<
        Box<dyn std::future::Future<Output = Result<Zeroizing<Vec<u8>>, String>> + Send + 'life0>,
    >
    where
        'life1: 'life0,
        'life2: 'life0,
    {
        Box::pin(async move {
            if kv.disabled {
                return Err("key version unavailable".into());
            }
            if depth > MAX_UNWRAP_DEPTH {
                return Err(format!(
                    "key {} hierarchy too deep (>{} levels); possible circular wrapping",
                    key_id, MAX_UNWRAP_DEPTH
                ));
            }

            let recovered;
            let material = match (&kv.secret_key_material, self.live_provider(key_id)) {
                (SecretKeyMaterial::LiveKek(sealed), Some(provider)) => {
                    let parent = KeyId::new(
                        kv.wrapping_key_id
                            .clone()
                            .ok_or("missing KEK wrapping parent")?,
                    );
                    if provider.domain(key_id) != Some(parent.as_str()) {
                        return Err("wrong live KEK domain".into());
                    }
                    let inner = provider
                        .recover(
                            key_id,
                            kv.version,
                            &parent,
                            kv.wrapping_key_version
                                .ok_or("missing KEK parent version")?,
                            sealed,
                        )
                        .await?;
                    if !inner.starts_with("ckw:") {
                        return Err("invalid inner KEK envelope".into());
                    }
                    recovered = SecretKeyMaterial::CitadelWrapped(inner.to_string());
                    &recovered
                }
                (SecretKeyMaterial::LiveKek(_), None) => {
                    return Err("live KEK custody unavailable".into())
                }
                (_, Some(_)) => return Err("bound KEK requires dual protection".into()),
                (plain, None) => plain,
            };
            match material {
                SecretKeyMaterial::LiveKek(_) => Err("invalid nested guard".into()),
                SecretKeyMaterial::Destroyed => {
                    Err("key material has been destroyed and cannot be recovered".into())
                }

                SecretKeyMaterial::DeviceWrapped(packet) => self
                    .device_root
                    .as_ref()
                    .ok_or("device root custody unavailable")?
                    .unwrap(key_id, kv.version, packet),
                SecretKeyMaterial::Plaintext(hex_str) => {
                    if self.device_root.is_some() {
                        return Err("device custody refuses plaintext material".into());
                    }
                    if self.master_key.is_some() {
                        tracing::warn!(
                            key = %key_id,
                            version = kv.version,
                            "plaintext key in use; rotate to re-encrypt under CITADEL_MASTER_KEY"
                        );
                    }
                    hex::decode(hex_str)
                        .map(Zeroizing::new)
                        .map_err(|e| format!("plaintext hex decode: {}", e))
                }

                SecretKeyMaterial::Encrypted(enc) => {
                    // AES-256-GCM path (CITADEL_MASTER_KEY)
                    let mk = self.master_key.as_ref().ok_or_else(|| {
                        "key is AES-wrapped but CITADEL_MASTER_KEY is not set".to_string()
                    })?;

                    crate::rekey::decrypt_material(mk, key_id, kv.version, enc)
                }

                SecretKeyMaterial::CitadelWrapped(ckw) => {
                    // V2 KEK hierarchy path.
                    let parent_key_id_str = kv.wrapping_key_id.as_deref().ok_or_else(|| {
                        format!(
                            "key {} v{} is CitadelWrapped but wrapping_key_id is missing",
                            key_id, kv.version
                        )
                    })?;
                    let parent_key_id = KeyId::new(parent_key_id_str);

                    // Load parent key metadata.
                    let parent_meta = self
                        .storage
                        .get(&parent_key_id)
                        .map_err(|e| format!("load parent {}: {}", parent_key_id_str, e))?
                        .ok_or_else(|| {
                            // P069: descriptive error — parent is gone, use rewrap() to recover.
                            format!(
                                "parent key '{}' not found (needed to unwrap '{}' v{}) — \
                             hierarchy broken; use rewrap() to re-wrap under a present parent",
                                parent_key_id_str, key_id, kv.version
                            )
                        })?;

                    // P061 — KEK revocation cascade: check parent state before unwrapping.
                    // Skipped during rewrap (skip_parent_state_check=true) because rewrap is
                    // an administrative operation that must reach through a revoked parent to
                    // extract the SK bytes and place them under a healthy new parent.
                    if !skip_parent_state_check
                        && !matches!(parent_meta.state, KeyState::Active | KeyState::Rotated)
                    {
                        let reason = format!(
                            "parent key {} is in state {} — hierarchy access denied for {} v{}",
                            parent_key_id_str, parent_meta.state, key_id, kv.version
                        );
                        // In unwrap_key_version(), we don't have full KeyMetadata — use
                        // the parent's type as a proxy for logging. The child id is in key_id.
                        self.audit.record(AuditEvent::key_event(
                            key_id,
                            parent_meta.key_type, // parent's type (closest available)
                            parent_meta.state,
                            crate::audit::AuditAction::HierarchyViolation {
                                parent_id: parent_key_id_str.to_string(),
                                parent_state: format!("{}", parent_meta.state),
                                child_id: key_id.as_str().to_string(),
                            },
                        ));
                        return Err(reason);
                    }

                    // Find the specific parent version that was used to wrap.
                    // `wrapping_key_version` records this at wrap time.
                    let parent_ver_num = kv.wrapping_key_version.ok_or_else(|| {
                        format!(
                            "key {} v{} is CitadelWrapped but wrapping_key_version is missing",
                            key_id, kv.version
                        )
                    })?;

                    let parent_kv = parent_meta
                        .get_version(parent_ver_num)
                        .ok_or_else(|| {
                            format!(
                                "parent key {} v{} not found (needed to unwrap {} v{})",
                                parent_key_id_str, parent_ver_num, key_id, kv.version
                            )
                        })?
                        .clone(); // Clone to avoid borrow across await point.

                    // Recursively unwrap the parent's secret key (same skip flag).
                    let parent_sk_bytes = self
                        .unwrap_key_version_inner(
                            &parent_key_id,
                            &parent_kv,
                            depth + 1,
                            skip_parent_state_check,
                        )
                        .await?;

                    // Decode the Citadel ciphertext.
                    let payload = ckw
                        .strip_prefix("ckw:")
                        .ok_or("malformed CitadelWrapped material: missing 'ckw:' prefix")?;
                    let ciphertext = hex::decode(payload)
                        .map_err(|e| format!("decode CitadelWrapped: {}", e))?;

                    // Reconstruct domain-separated AAD/context (must exactly match wrap time).
                    let aad = Aad::raw(HIERARCHY_WRAP_AAD);
                    let ctx = Context::for_secrets(
                        &format!("kek-wrap-v2:{}:{}", key_id.as_str(), kv.version),
                        parent_key_id_str,
                    );

                    self.open_for_version(&parent_kv, &parent_sk_bytes, &ciphertext, &aad, &ctx)
                    .map(Zeroizing::new)
                    .ok_or_else(|| {
                        format!(
                            "CitadelWrapped decryption failed for key {} v{} (wrong parent key or corruption)",
                            key_id, kv.version
                        )
                    })
                }
            }
        }) // close Box::pin(async move { in unwrap_key_version_inner
    }

    // -----------------------------------------------------------------------
    // Nonce field extraction helper
    // -----------------------------------------------------------------------

    fn extract_wrap_nonce(material: &SecretKeyMaterial) -> Option<String> {
        match material {
            SecretKeyMaterial::Encrypted(enc) if enc.len() > 28 => Some(enc[4..28].to_string()),
            _ => None,
        }
    }

    // -----------------------------------------------------------------------
    // Policy management
    // -----------------------------------------------------------------------

    pub fn register_policy(&mut self, policy: KeyPolicy) {
        self.audit
            .record(AuditEvent::system_event(AuditAction::PolicyRegistered {
                policy_id: policy.id.as_str().to_string(),
            }));
        self.policies.insert(policy.id.as_str().to_string(), policy);
    }

    pub fn get_policy(&self, id: &PolicyId) -> Option<&KeyPolicy> {
        self.policies.get(id.as_str())
    }

    // -----------------------------------------------------------------------
    // P063 + P066: Plaintext mode audit and production preflight
    // -----------------------------------------------------------------------

    /// Emit an audit event (and log) when plaintext key storage is active (P063).
    /// Called from `new()` and `with_master_key()` automatically.
    fn audit_plaintext_mode_if_active(&self) {
        let plaintext_active = std::env::var("CITADEL_ALLOW_PLAINTEXT_KEYS").as_deref() == Ok("1");
        if !plaintext_active {
            return;
        }
        let is_dev = std::env::var("CITADEL_ENV").as_deref() == Ok("development");
        let environment = if is_dev {
            "development"
        } else {
            "PRODUCTION (UNSAFE)"
        };
        // Record in audit trail regardless of environment.
        self.audit.record(AuditEvent::system_event(
            AuditAction::PlaintextModeActivated {
                environment: environment.to_string(),
            },
        ));
        if is_dev {
            tracing::warn!(
                environment,
                "plaintext key storage is active — acceptable for development only"
            );
        } else {
            tracing::error!(
                environment,
                "CRITICAL: plaintext key storage is active outside development mode.                  Set CITADEL_ENV=development or set CITADEL_MASTER_KEY to enable encryption."
            );
        }
    }

    // Production-safe startup is handled by `create_keystore()` in `citadel-api`.
    //
    // P152: `try_new_production()` is removed -- it duplicated the env-var checks
    // that `create_keystore()` already performs with better diagnostic messages.
    // Having two parallel production-safety systems created drift risk.
    //
    // The authoritative production gate is `citadel-api/src/main.rs::create_keystore()`,
    // which checks CITADEL_MASTER_KEY, CITADEL_ENV, and CITADEL_REPLAY_STORE in order,
    // with specific [FATAL] messages and remediation instructions for each failure.
    //
    // `Keystore::new()` remains the standard constructor for both production
    // (via create_keystore) and tests.
    // -----------------------------------------------------------------------
    // Key generation
    // -----------------------------------------------------------------------

    pub async fn generate(
        &self,
        name: impl Into<String>,
        key_type: KeyType,
        policy_id: Option<PolicyId>,
        parent_id: Option<KeyId>,
    ) -> Result<KeyId, GenerateError> {
        self.generate_for_suite(name, key_type, policy_id, parent_id, None)
            .await
    }

    fn encryption_keypair(&self, suite: Option<RecordSuite>) -> (String, Zeroizing<Vec<u8>>) {
        match suite.unwrap_or_default() {
            RecordSuite::X25519 | RecordSuite::DualProvider => {
                let (pk, sk) = self.envelope.generate_keypair();
                (
                    hex::encode(pk.to_bytes()),
                    Zeroizing::new(Zeroizing::new(sk.to_bytes()).to_vec()),
                )
            }
            RecordSuite::P384 => {
                let (pk, sk) = citadel_envelope::CitadelP384::new().generate_keypair();
                (
                    hex::encode(pk.to_bytes()),
                    Zeroizing::new(Zeroizing::new(sk.to_bytes()).to_vec()),
                )
            }
        }
    }

    pub async fn generate_for_suite(
        &self,
        name: impl Into<String>,
        key_type: KeyType,
        policy_id: Option<PolicyId>,
        parent_id: Option<KeyId>,
        record_suite: Option<RecordSuite>,
    ) -> Result<KeyId, GenerateError> {
        self.generate_with_parameters(
            GenerationIdentity {
                id: KeyId::generate(),
                name: name.into(),
            },
            key_type,
            policy_id,
            parent_id,
            record_suite,
            None,
        )
        .await
    }

    /// Generate a MAC key with an immutable digest choice and a native parent KEK.
    pub async fn generate_mac(
        &self,
        name: impl Into<String>,
        policy_id: Option<PolicyId>,
        parent_id: KeyId,
        algorithm: MacAlgorithm,
    ) -> Result<KeyId, GenerateError> {
        self.generate_with_parameters(
            GenerationIdentity {
                id: KeyId::generate(),
                name: name.into(),
            },
            KeyType::Mac,
            policy_id,
            Some(parent_id),
            None,
            Some(algorithm),
        )
        .await
    }

    /// Create or recover the native AES identity reserved by a durable provisioning handle.
    /// Existing material is never replaced. A caller must retain the reservation before
    /// calling this method and must authorize its workload, parent and location separately.
    pub async fn provision_symmetric(
        &self,
        id: KeyId,
        name: &str,
        parent: KeyId,
    ) -> Result<KeyId, GenerateError> {
        if id.as_str().len() != 32
            || !id
                .as_str()
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(GenerateError(KeystoreError::PolicyViolation(
                "invalid reserved key identity".into(),
            )));
        }
        let _guard = self.lock_mutation(&id).await;
        let parent_metadata = self.get(&parent).await.map_err(GenerateError)?;
        if parent_metadata.key_type != KeyType::KeyEncrypting
            || parent_metadata.state != KeyState::Active
        {
            return Err(GenerateError(KeystoreError::PolicyViolation(
                "provisioning requires an active native KEK".into(),
            )));
        }
        if let Some(metadata) = self.storage.get(&id).map_err(GenerateError)? {
            self.check_custody_metadata(&metadata)
                .map_err(GenerateError)?;
            if metadata.name != name
                || metadata.key_type != KeyType::Symmetric
                || metadata.parent_id.as_ref() != Some(&parent)
                || metadata.policy_id != Some(PolicyId::new("default-managed-aes"))
                || metadata.retirement.is_some()
                || !matches!(metadata.state, KeyState::Pending | KeyState::Active)
            {
                return Err(GenerateError(KeystoreError::PolicyViolation(
                    "reserved key identity is unavailable".into(),
                )));
            }
            return Ok(id);
        }
        self.generate_with_parameters(
            GenerationIdentity {
                id,
                name: name.into(),
            },
            KeyType::Symmetric,
            Some(PolicyId::new("default-managed-aes")),
            Some(parent),
            None,
            None,
        )
        .await
    }

    async fn generate_with_parameters(
        &self,
        identity: GenerationIdentity,
        key_type: KeyType,
        policy_id: Option<PolicyId>,
        parent_id: Option<KeyId>,
        record_suite: Option<RecordSuite>,
        mac_algorithm: Option<MacAlgorithm>,
    ) -> Result<KeyId, GenerateError> {
        self.check_custody_inventory().map_err(GenerateError)?;
        if matches!(record_suite, Some(RecordSuite::DualProvider))
            && key_type != KeyType::DataEncrypting
        {
            return Err(GenerateError(KeystoreError::HierarchyViolation(
                "dual-provider policy requires a DEK".into(),
            )));
        }
        if record_suite.is_some()
            && !matches!(
                key_type,
                KeyType::DataEncrypting | KeyType::KeyEncrypting | KeyType::Domain
            )
        {
            return Err(GenerateError(KeystoreError::HierarchyViolation(
                "explicit envelope suites require a DEK, KEK or Domain key".into(),
            )));
        }
        // P364 — ML-DSA-65 signing keys must use generate_signing_key() not generate().
        // generate() calls self.envelope.generate_keypair() which produces X25519+ML-KEM-768
        // (KEM) material. Signing keys need ML-DSA-65 material — completely different bytes.
        // If generate() were allowed to create a Signing key it would silently store wrong material.
        if matches!(key_type, KeyType::Signing) {
            return Err(GenerateError(KeystoreError::HierarchyViolation(
                "KeyType::Signing keys must be created with generate_signing_key(), not generate(). \
                 generate() creates KEM keys; signing keys require ML-DSA-65 keypairs.".into()
            )));
        }

        // Fail-closed master key check (same as V1).
        if !self.has_root_custody() {
            let dev_mode = std::env::var("CITADEL_ALLOW_PLAINTEXT_KEYS").as_deref() == Ok("1")
                && std::env::var("CITADEL_ENV").as_deref() == Ok("development");
            if !dev_mode {
                return Err(GenerateError(KeystoreError::StorageError(
                    "CITADEL_MASTER_KEY is not set. Set CITADEL_MASTER_KEY or \
                     set CITADEL_ALLOW_PLAINTEXT_KEYS=1 and CITADEL_ENV=development."
                        .into(),
                )));
            }
        }

        // P211 — Strict hierarchy enforcement using KeyRole::can_wrap().
        //
        // Replaces P063/P184 partial enforcement (DataEncrypting + HybridIdentity only).
        // Now covers ALL key types at generation time:
        //
        //   Root           — must have NO parent
        //   Domain (DomainKek) — parent must be Root
        //   KeyEncrypting (Kek)  — parent must be Domain
        //   DataEncrypting (Dek) — parent must be KeyEncrypting
        //   HybridIdentity      — parent must be KeyEncrypting
        //
        // can_wrap() in hierarchy.rs encodes these rules exactly. This block
        // is the single enforcement point — any call to generate() with a
        // parent/child pair that violates the hierarchy is rejected here, not
        // silently stored and discovered later by the doctor or audit.
        //
        // Escape hatch: CITADEL_ALLOW_FLAT_DEKS=1 AND CITADEL_ENV=development
        // are BOTH required to bypass parent-type checks (P214). Requiring both
        // matches the pattern established for other dev-only gates and prevents
        // accidental production weakening from a single env var.
        {
            use crate::hierarchy::KeyRole;
            let child_role = KeyRole::from(key_type);
            // P214: require BOTH flags — matches the CITADEL_ALLOW_PLAINTEXT_KEYS pattern.
            let flat_override = std::env::var("CITADEL_ALLOW_FLAT_DEKS").as_deref() == Ok("1")
                && std::env::var("CITADEL_ENV").as_deref() == Ok("development");

            match &parent_id {
                None => {
                    // Without a parent only Root is valid.
                    if !matches!(key_type, KeyType::Root) && !flat_override {
                        return Err(GenerateError(KeystoreError::HierarchyViolation(format!(
                            "{:?} keys require a parent. \
                             Valid hierarchy: Root → Domain → KeyEncrypting → DataEncrypting. \
                             Set CITADEL_ALLOW_FLAT_DEKS=1 with CITADEL_ENV=development to override \
                             for testing only.",
                            key_type
                        ))));
                    }
                    if !matches!(key_type, KeyType::Root) {
                        tracing::warn!(
                            key_type = ?key_type,
                            "P211/P214 override: creating non-Root key with no parent. \
                             CITADEL_ALLOW_FLAT_DEKS=1 + CITADEL_ENV=development are set. \
                             Not for production use."
                        );
                    }
                }
                Some(pid) => {
                    // With a parent: parent_role.can_wrap(child_role) must be true.
                    let parent_meta = self
                        .storage
                        .get(pid)
                        .map_err(|e| {
                            GenerateError(KeystoreError::StorageError(format!(
                                "load parent for hierarchy check {}: {}",
                                pid, e
                            )))
                        })?
                        .ok_or_else(|| {
                            GenerateError(KeystoreError::HierarchyViolation(format!(
                                "parent key {} not found",
                                pid
                            )))
                        })?;
                    let parent_role = KeyRole::from(parent_meta.key_type);
                    if !parent_role.can_wrap(child_role) && !flat_override {
                        return Err(GenerateError(KeystoreError::HierarchyViolation(format!(
                            "{:?} ({:?}) cannot be a child of {:?} ({:?}). \
                             Valid hierarchy: Root → Domain → KeyEncrypting → DataEncrypting/HybridIdentity. \
                             Set CITADEL_ALLOW_FLAT_DEKS=1 with CITADEL_ENV=development to override \
                             for testing only.",
                            key_type, child_role, parent_meta.key_type, parent_role
                        ))));
                    }
                    if !parent_role.can_wrap(child_role) {
                        tracing::warn!(
                            key_type = ?key_type,
                            parent_type = ?parent_meta.key_type,
                            "P211/P214 override: invalid hierarchy relationship allowed by \
                             CITADEL_ALLOW_FLAT_DEKS=1 + CITADEL_ENV=development. \
                             Not for production use."
                        );
                    }
                }
            }
        }

        let id = identity.id;
        let now = Timestamp::now();

        let (public_key_hex, sk_bytes) = if let Some(algorithm) = key_type.ecdsa_algorithm() {
            Self::ecdsa_material(algorithm).map_err(GenerateError)?
        } else if key_type == KeyType::Ed25519 {
            Self::ed25519_material().map_err(GenerateError)?
        } else if key_type == KeyType::Mac {
            (
                String::new(),
                Self::random_secret_bytes(mac_algorithm.unwrap_or_default().bytes())
                    .map_err(GenerateError)?,
            )
        } else if key_type == KeyType::Symmetric {
            (
                String::new(),
                Self::random_secret_bytes(32).map_err(GenerateError)?,
            )
        } else {
            self.encryption_keypair(record_suite)
        };

        // V2: decide wrapping strategy based on parent key type.
        let (material, wrapping_key_id, wrapping_key_version) = self
            .wrap_secret_key_for(&id, 1, parent_id.as_ref(), &sk_bytes)
            .await
            .map_err(|e| GenerateError(KeystoreError::StorageError(e)))?;

        let wrap_nonce_hex = Self::extract_wrap_nonce(&material);
        let wrapping_mode = self.device_wrapping_mode(&material);

        let version = KeyVersion {
            mac_algorithm: (key_type == KeyType::Mac).then_some(mac_algorithm.unwrap_or_default()),
            disabled: false,
            version: 1,
            created_at: now,
            public_key_hex,
            record_suite,
            secret_key_material: material,
            wrapping_key_id,
            wrapping_key_version,
            wrap_nonce_hex,
            wrapping_mode,
        };

        let meta = KeyMetadata {
            id: id.clone(),
            name: identity.name,
            key_type,
            state: KeyState::Pending,
            policy_id,
            parent_id,
            created_at: now,
            updated_at: now,
            activated_at: None,
            rotated_at: None,
            revoked_at: None,
            destroyed_at: None,
            versions: vec![version],
            current_version: 1,
            primary_revision: 0,
            rotation_schedule: None,
            destruction_schedules: Default::default(),
            retirement: None,
            usage_count: 0,
            tags: HashMap::new(),
        };

        self.storage.put(&meta).map_err(GenerateError)?;
        self.audit.record(AuditEvent::key_event(
            &id,
            key_type,
            KeyState::Pending,
            AuditAction::KeyGenerated,
        ));

        Ok(id)
    }

    // -----------------------------------------------------------------------
    // Key retrieval
    // -----------------------------------------------------------------------

    pub async fn get(&self, id: &KeyId) -> Result<KeyMetadata, KeystoreError> {
        let metadata = self
            .storage
            .get(id)?
            .ok_or_else(|| KeystoreError::KeyNotFound(id.clone()))?;
        self.check_custody_metadata(&metadata)?;
        Ok(metadata)
    }

    pub async fn list_keys(&self) -> Result<Vec<KeyMetadata>, KeystoreError> {
        let metadata = self.storage.list()?;
        for key in &metadata {
            self.check_custody_metadata(key)?;
        }
        Ok(metadata)
    }

    pub async fn list_by_state(&self, state: KeyState) -> Result<Vec<KeyMetadata>, KeystoreError> {
        let metadata = self.storage.list_by_state(state)?;
        for key in &metadata {
            self.check_custody_metadata(key)?;
        }
        Ok(metadata)
    }

    /// P220: Resolve the Domain ancestor for any key.
    ///
    /// Walks the parent chain (DEK → KEK → Domain) to find the Domain key ID.
    /// - For Domain keys: returns self
    /// - For KEK/DEK/HybridIdentity: walks parent chain to find Domain
    /// - For Root: returns error (Root has no Domain ancestor)
    /// - For orphaned keys: returns error
    ///
    /// P282: Rewritten as an iterative loop. The original recursive `async fn`
    /// produced an infinitely-sized Future (E0733). Iterative form is cleaner,
    /// avoids Box::pin indirection, and adds a depth guard (max 10 hops) to
    /// fail-closed on corrupted or cyclical parent chains.
    pub async fn resolve_domain_for_key(&self, key_id: &KeyId) -> Result<KeyId, KeystoreError> {
        self.storage
            .resolve_domain(key_id, &|metadata| self.check_custody_metadata(metadata))
    }

    // -----------------------------------------------------------------------
    // State transitions
    // -----------------------------------------------------------------------

    pub async fn activate(&self, id: &KeyId) -> Result<(), LifecycleError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await.map_err(LifecycleError)?;
        self.transition(&mut meta, KeyState::Active)?;
        meta.activated_at = Some(Timestamp::now());
        self.storage.put(&meta).map_err(LifecycleError)?;
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::KeyActivated,
        ));
        Ok(())
    }

    /// Select an existing primary with optimistic concurrency. This is a trusted
    /// control-plane primitive: callers must authorize key management first.
    /// Atomicity is scoped to this Keystore instance and a single-writer backend.
    /// The revision covers selection, version enablement and rotation, not all metadata.
    pub async fn select_primary(
        &self,
        id: &KeyId,
        version: u32,
        expected_revision: u64,
    ) -> Result<u64, KeystoreError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await?;
        if meta.state != KeyState::Active {
            return Err(KeystoreError::NotActive(id.clone()));
        }
        if meta.primary_revision != expected_revision {
            return Err(KeystoreError::PolicyViolation(
                "primary revision conflict".into(),
            ));
        }
        let mut ids = std::collections::HashSet::new();
        if meta
            .versions
            .iter()
            .any(|v| v.version == 0 || !ids.insert(v.version))
            || !ids.contains(&meta.current_version)
        {
            return Err(KeystoreError::StorageError(
                "invalid version history".into(),
            ));
        }
        let selected = meta
            .get_version(version)
            .ok_or_else(|| KeystoreError::PolicyViolation("primary version unavailable".into()))?;
        if selected.disabled
            || selected.secret_key_material.is_destroyed()
            || selected.native_inventory(meta.key_type)
                != meta
                    .current_key_version()
                    .unwrap()
                    .native_inventory(meta.key_type)
        {
            return Err(KeystoreError::PolicyViolation(
                "primary version unavailable".into(),
            ));
        }
        // Matching retries are no-ops only at the current revision. Stale retries
        // conflict even if an intervening change restored the same primary.
        if meta.current_version == version {
            return Ok(meta.primary_revision);
        }
        let revision = meta
            .primary_revision
            .checked_add(1)
            .ok_or_else(|| KeystoreError::StorageError("primary revision exhausted".into()))?;
        let previous_version = meta.current_version;
        meta.current_version = version;
        meta.primary_revision = revision;
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta)?;
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::PrimarySelected {
                previous_version,
                selected_version: version,
                primary_revision: revision,
            },
        ));
        Ok(revision)
    }

    /// Trusted management primitive; caller must authorize management. Shares the
    /// primary revision and single-instance mutation lock with selection/rotation.
    /// Disabling the primary leaves its pointer intact and denies new use.
    pub async fn set_version_disabled(
        &self,
        id: &KeyId,
        version: u32,
        disabled: bool,
        expected_revision: u64,
    ) -> Result<u64, KeystoreError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await?;
        if meta.state != KeyState::Active {
            return Err(KeystoreError::NotActive(id.clone()));
        }
        if meta.primary_revision != expected_revision {
            return Err(KeystoreError::PolicyViolation(
                "primary revision conflict".into(),
            ));
        }
        let mut ids = std::collections::HashSet::new();
        if meta
            .versions
            .iter()
            .any(|v| v.version == 0 || !ids.insert(v.version))
            || !ids.contains(&meta.current_version)
        {
            return Err(KeystoreError::StorageError(
                "invalid version history".into(),
            ));
        }
        if !disabled
            && meta.destruction_schedules.get(&version).is_some_and(|job| {
                matches!(
                    job.status,
                    VersionDestructionStatus::AwaitingApproval | VersionDestructionStatus::Approved
                )
            })
        {
            return Err(KeystoreError::PolicyViolation(
                "version has pending destruction".into(),
            ));
        }
        let selected = meta
            .versions
            .iter_mut()
            .find(|v| v.version == version)
            .ok_or_else(|| KeystoreError::PolicyViolation("version unavailable".into()))?;
        if selected.is_destroyed() {
            return Err(KeystoreError::PolicyViolation("version unavailable".into()));
        }
        if selected.disabled == disabled {
            return Ok(meta.primary_revision);
        }
        let revision = meta
            .primary_revision
            .checked_add(1)
            .ok_or_else(|| KeystoreError::StorageError("primary revision exhausted".into()))?;
        selected.disabled = disabled;
        meta.primary_revision = revision;
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta)?;
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::VersionEnablementChanged {
                version,
                disabled,
                primary_revision: revision,
            },
        ));
        Ok(revision)
    }

    pub async fn rotate(&self, id: &KeyId) -> Result<KeyId, RotateError> {
        self.rotate_at_revision(id, None).await?;
        Ok(id.clone())
    }

    /// Trusted control-plane primitive for revision-bound rotation attempts.
    /// Callers must authorize management. A retry at a consumed revision conflicts,
    /// including after reopen; it never generates a second version. This is not a
    /// durable scheduler or a replayable operation-result ledger.
    pub async fn rotate_if_revision(
        &self,
        id: &KeyId,
        expected_revision: u64,
    ) -> Result<(u32, u64), RotateError> {
        self.rotate_at_revision(id, Some(expected_revision)).await
    }

    async fn rotate_at_revision(
        &self,
        id: &KeyId,
        expected_revision: Option<u64>,
    ) -> Result<(u32, u64), RotateError> {
        let _guard = self.lock_mutation(id).await;
        let meta = self.get(id).await.map_err(RotateError)?;
        self.rotate_metadata(id, meta, expected_revision, None)
            .await
    }

    async fn rotate_metadata(
        &self,
        id: &KeyId,
        mut meta: KeyMetadata,
        expected_revision: Option<u64>,
        schedule: Option<ScheduledRotation>,
    ) -> Result<(u32, u64), RotateError> {
        if meta.state != KeyState::Active {
            return Err(RotateError(KeystoreError::NotActive(id.clone())));
        }
        if expected_revision.is_some_and(|revision| revision != meta.primary_revision) {
            return Err(RotateError(KeystoreError::PolicyViolation(
                "primary revision conflict".into(),
            )));
        }

        // Version identity is independent of the selected primary. Validate the
        // retained history before generating or unwrapping any secret material.
        let mut version_ids = std::collections::HashSet::new();
        for version in &meta.versions {
            if version.version == 0 || !version_ids.insert(version.version) {
                return Err(RotateError(KeystoreError::StorageError(
                    "invalid version history".into(),
                )));
            }
        }
        if !version_ids.contains(&meta.current_version) {
            return Err(RotateError(KeystoreError::StorageError(
                "missing current version".into(),
            )));
        }
        let new_version_num = version_ids
            .iter()
            .max()
            .copied()
            .and_then(|version| version.checked_add(1))
            .ok_or_else(|| {
                RotateError(KeystoreError::StorageError(
                    "version number exhausted".into(),
                ))
            })?;

        // Fail-closed master key check.
        let primary_revision = meta.primary_revision.checked_add(1).ok_or_else(|| {
            RotateError(KeystoreError::StorageError(
                "primary revision exhausted".into(),
            ))
        })?;
        if !self.has_root_custody() {
            let dev_mode = std::env::var("CITADEL_ALLOW_PLAINTEXT_KEYS").as_deref() == Ok("1")
                && std::env::var("CITADEL_ENV").as_deref() == Ok("development");
            if !dev_mode {
                return Err(RotateError(KeystoreError::StorageError(
                    "CITADEL_MASTER_KEY is not set. Set CITADEL_MASTER_KEY or \
                     set CITADEL_ALLOW_PLAINTEXT_KEYS=1 and CITADEL_ENV=development."
                        .into(),
                )));
            }
        }

        if self.live_provider(id).is_some()
            || meta.versions.iter().any(|v| {
                matches!(
                    v.secret_key_material,
                    SecretKeyMaterial::LiveKek(_) | SecretKeyMaterial::DeviceWrapped(_)
                )
            })
        {
            let current = meta.current_key_version().ok_or_else(|| {
                RotateError(KeystoreError::StorageError("missing KEK version".into()))
            })?;
            self.unwrap_key_version(id, current, 0)
                .await
                .map_err(|e| RotateError(KeystoreError::StorageError(e)))?;
        }
        let record_suite = meta
            .current_key_version()
            .ok_or_else(|| {
                RotateError(KeystoreError::StorageError(
                    "missing current version".into(),
                ))
            })?
            .record_suite;
        let (public_key_hex, new_sk_bytes) =
            if let Some(algorithm) = meta.key_type.ecdsa_algorithm() {
                Self::ecdsa_material(algorithm).map_err(RotateError)?
            } else if meta.key_type == KeyType::Ed25519 {
                Self::ed25519_material().map_err(RotateError)?
            } else if meta.key_type == KeyType::Signing {
                let (pk, seed) = citadel_signer::dsa::generate_keypair()
                    .map_err(|e| RotateError(KeystoreError::StorageError(e.to_string())))?;
                (hex::encode(pk), Zeroizing::new(seed.to_vec()))
            } else if meta.key_type == KeyType::Mac {
                let algorithm = Self::mac_algorithm_for(&meta).map_err(RotateError)?;
                (
                    String::new(),
                    Self::random_secret_bytes(algorithm.bytes()).map_err(RotateError)?,
                )
            } else if meta.key_type == KeyType::Symmetric {
                (
                    String::new(),
                    Self::random_secret_bytes(32).map_err(RotateError)?,
                )
            } else {
                self.encryption_keypair(record_suite)
            };
        let now = Timestamp::now();

        // V2: re-use the same parent for rotation (hierarchy is preserved).
        let (new_material, wrapping_key_id, wrapping_key_version) = self
            .wrap_secret_key_for(id, new_version_num, meta.parent_id.as_ref(), &new_sk_bytes)
            .await
            .map_err(|e| RotateError(KeystoreError::StorageError(e)))?;

        let wrap_nonce_hex = Self::extract_wrap_nonce(&new_material);
        let wrapping_mode = self.device_wrapping_mode(&new_material);

        let new_version = KeyVersion {
            mac_algorithm: meta.current_key_version().unwrap().mac_algorithm,
            disabled: false,
            version: new_version_num,
            created_at: now,
            public_key_hex,
            record_suite,
            secret_key_material: new_material,
            wrapping_key_id,
            wrapping_key_version,
            wrap_nonce_hex,
            wrapping_mode,
        };

        // P065 — Atomic rotation: build the final Active state in memory first,
        // then write once. A crash between two puts would leave the key stuck in
        // Rotated state (cannot encrypt). Single put eliminates that window.
        meta.versions.push(new_version);
        meta.current_version = new_version_num;
        meta.primary_revision = primary_revision;
        meta.state = KeyState::Active; // stays Active — new version is live
        meta.activated_at = Some(now);
        meta.rotated_at = Some(now); // records when the rotation occurred
        meta.updated_at = now;
        if let Some(mut completed) = schedule {
            completed.status = ScheduledRotationStatus::Completed;
            completed.result_version = Some(new_version_num);
            completed.result_revision = Some(primary_revision);
            meta.rotation_schedule = Some(completed);
        }
        self.storage.put(&meta).map_err(RotateError)?; // ← single atomic write

        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::KeyRotated {
                new_version: new_version_num,
            },
        ));

        Ok((new_version_num, primary_revision))
    }

    // ── P062: Rewrap ──────────────────────────────────────────────────────────

    /// Re-wrap a key's secret material under a different parent KEK.
    ///
    /// This is the correct operational response to KEK rotation: existing DEKs
    /// wrapped under the old KEK version are re-encrypted under the new KEK version,
    /// so the old version is no longer required for decryption.
    ///
    /// **Important:** Existing ciphertexts encrypted WITH this DEK are unaffected —
    /// rewrap changes only how the DEK's own secret key is stored, not what it encrypts.
    ///
    /// # Errors
    /// - `RewrapError::KeyNotFound` — key or parent not found
    /// - `RewrapError::UnwrapFailed` — cannot unwrap current secret key
    /// - `RewrapError::WrapFailed` — cannot wrap under new parent
    ///
    /// P316: Capability-gated decrypt — requires AuthorizedContext from StateEnforcer.
    pub async fn decrypt_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        blob: &EncryptedBlob,
        aad: &Aad,
        context: &Context,
    ) -> Result<Vec<u8>, DecryptError> {
        self.decrypt_authorized_for(
            authz,
            blob,
            aad,
            context,
            CiphertextPurpose::ReplayProtected,
        )
        .await
    }

    pub async fn decrypt_authorized_for(
        &self,
        authz: &citadel_core::AuthorizedContext,
        blob: &EncryptedBlob,
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
    ) -> Result<Vec<u8>, DecryptError> {
        // P378: Validate capability issuance at keystore boundary.
        self.validate_authz(authz).await.map_err(DecryptError)?;
        // Cross-check: the context must authorize THIS specific key for decrypt.
        authz
            .require_decrypt_for(&blob.key_id)
            .map_err(DecryptError)?;
        // P217: keystore-side cross-domain rejection (defense in depth).
        self.enforce_authorized_domain(authz.domain(), &KeyId::new(&blob.key_id))
            .await
            .map_err(DecryptError)?;
        self.decrypt_with_authorization(blob, aad, context, purpose, Some(authz))
            .await
    }

    /// Offline single-writer operation. Commit all affected versions and the future
    /// rotation parent in one metadata replacement per child. Re-running skips committed children.
    pub async fn migrate_wrapping_parent(
        &self,
        source: &KeyId,
        destination: &KeyId,
        limit: usize,
    ) -> Result<(usize, usize), String> {
        for id in [source, destination] {
            if id.as_str().len() != 32
                || !id
                    .as_str()
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("expected a full canonical KEK ID".into());
            }
            let meta = self.get(id).await.map_err(|e| e.to_string())?;
            if meta.key_type != KeyType::KeyEncrypting || meta.state != KeyState::Active {
                return Err("both parents must be active KEKs".into());
            }
        }
        let domain = self
            .resolve_domain_for_key(source)
            .await
            .map_err(|e| e.to_string())?;
        if source == destination
            || domain
                != self
                    .resolve_domain_for_key(destination)
                    .await
                    .map_err(|e| e.to_string())?
        {
            return Err("parents must be distinct KEKs in the same domain".into());
        }
        let mut keys = self.list_keys().await.map_err(|e| e.to_string())?;
        keys.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
        let mut moved = 0;
        let mut remaining = 0;
        for snapshot in keys {
            let _guard = self.lock_mutation(&snapshot.id).await;
            let mut key = self.get(&snapshot.id).await.map_err(|e| e.to_string())?;
            if matches!(key.state, KeyState::Destroyed | KeyState::Revoked) {
                continue;
            }
            let logical = key.parent_id.as_ref() == Some(source);
            if !logical
                && !key
                    .versions
                    .iter()
                    .any(|v| v.wrapping_key_id.as_deref() == Some(source.as_str()))
            {
                continue;
            }
            if moved >= limit {
                remaining += 1;
                continue;
            }
            if !matches!(
                key.key_type,
                KeyType::DataEncrypting
                    | KeyType::Signing
                    | KeyType::EcdsaP256
                    | KeyType::EcdsaP384
                    | KeyType::Ed25519
                    | KeyType::HybridIdentity
                    | KeyType::Mac
                    | KeyType::Symmetric
            ) || self
                .resolve_domain_for_key(&key.id)
                .await
                .map_err(|e| e.to_string())?
                != domain
            {
                return Err(format!(
                    "unsupported child or domain mismatch for {}",
                    key.id
                ));
            }
            let mut target_version = None;
            for version in &mut key.versions {
                let parent = version.wrapping_key_id.as_deref();
                if parent != Some(source.as_str()) {
                    if logical && parent == Some(destination.as_str()) {
                        self.unwrap_key_version(&key.id, version, 0).await?;
                        target_version = version.wrapping_key_version;
                    } else if logical {
                        return Err(format!(
                            "unexpected wrapping parent for {} v{}",
                            key.id, version.version
                        ));
                    }
                    continue;
                }
                let secret = self.unwrap_key_version(&key.id, version, 0).await?;
                let (material, parent_id, parent_version) = self
                    .wrap_secret_key_for(&key.id, version.version, Some(destination), &secret)
                    .await?;
                version.wrap_nonce_hex = Self::extract_wrap_nonce(&material);
                version.wrapping_mode = self.device_wrapping_mode(&material);
                version.secret_key_material = material;
                version.wrapping_key_id = parent_id;
                version.wrapping_key_version = parent_version;
                let recovered = self.unwrap_key_version(&key.id, version, 0).await?;
                if !bool::from(subtle::ConstantTimeEq::ct_eq(
                    recovered.as_slice(),
                    secret.as_slice(),
                )) {
                    return Err("destination unwrap verification failed".into());
                }
                target_version = parent_version;
            }
            if logical {
                key.parent_id = Some(destination.clone());
            }
            key.updated_at = Timestamp::now();
            self.storage.put(&key).map_err(|e| e.to_string())?;
            self.audit.record(AuditEvent::key_event(
                &key.id,
                key.key_type,
                key.state,
                AuditAction::KeyRewrapped {
                    old_parent_id: Some(source.to_string()),
                    new_parent_id: Some(destination.to_string()),
                    new_parent_version: target_version,
                },
            ));
            moved += 1;
        }
        Ok((moved, remaining))
    }

    pub async fn rewrap(
        &self,
        id: &KeyId,
        new_parent_id: Option<&KeyId>,
    ) -> Result<(), RewrapError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self
            .get(id)
            .await
            .map_err(|_| RewrapError(KeystoreError::KeyNotFound(id.clone())))?;

        // Get the current version's secret key bytes by walking the unwrap chain.
        let kv = meta
            .current_key_version()
            .ok_or_else(|| RewrapError(KeystoreError::KeyNotFound(id.clone())))?
            .clone();

        let old_parent_id = kv.wrapping_key_id.clone();
        // Use the rewrap-specific unwrap path that bypasses parent state checks.
        // We need the raw SK bytes even if the current parent is revoked —
        // the purpose of rewrap is to move the key under a healthy new parent.
        let sk_bytes = self
            .unwrap_key_version_for_rewrap(id, &kv)
            .await
            .map_err(|e| RewrapError(KeystoreError::StorageError(e)))?;

        // Determine new wrapping (either a parent KEK or the master key).
        // wrap_secret_key_for returns (SecretKeyMaterial, parent_key_id_str, parent_version).
        let (new_material, new_wk_id_str, new_wk_ver) = self
            .wrap_secret_key_for(id, kv.version, new_parent_id, &sk_bytes)
            .await
            .map_err(|e| RewrapError(KeystoreError::StorageError(e)))?;

        let new_wrap_nonce_hex = Self::extract_wrap_nonce(&new_material);

        // Update the current version's material in-place.
        let current_ver = meta.current_version;
        let ver_entry = meta
            .versions
            .iter_mut()
            .find(|v| v.version == current_ver)
            .ok_or_else(|| RewrapError(KeystoreError::KeyNotFound(id.clone())))?;

        ver_entry.wrapping_mode = self.device_wrapping_mode(&new_material);
        ver_entry.secret_key_material = new_material;
        ver_entry.wrapping_key_id = new_wk_id_str;
        ver_entry.wrapping_key_version = new_wk_ver;
        ver_entry.wrap_nonce_hex = new_wrap_nonce_hex;

        meta.updated_at = jiff::Timestamp::now();
        self.storage.put(&meta).map_err(RewrapError)?;

        // Audit the rewrap event.
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::KeyRewrapped {
                old_parent_id: old_parent_id.clone(),
                new_parent_id: new_parent_id.map(|k| k.as_str().to_string()),
                new_parent_version: new_wk_ver,
            },
        ));

        tracing::info!(
            key_id = %id.as_str(),
            old_parent = ?old_parent_id,
            new_parent = ?new_parent_id.map(|k| k.as_str()),
            "key rewrapped under new parent"
        );

        Ok(())
    }

    pub async fn revoke(
        &self,
        id: &KeyId,
        reason: impl Into<String>,
    ) -> Result<(), LifecycleError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await.map_err(LifecycleError)?;
        let reason = reason.into();

        if meta.state != KeyState::Active {
            return Err(LifecycleError(KeystoreError::InvalidTransition {
                id: id.clone(),
                from: meta.state,
                to: KeyState::Revoked,
            }));
        }

        meta.state = KeyState::Revoked;
        meta.revoked_at = Some(Timestamp::now());
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta).map_err(LifecycleError)?;
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::KeyRevoked { reason },
        ));
        Ok(())
    }

    /// Revoke a key and cascade `Suspended` state to all descendants.
    ///
    /// P064 — When a KEK is revoked, its children (and their children) are
    /// immediately marked `Suspended`. Suspended keys cannot encrypt or decrypt;
    /// they are operationally blocked until rewrapped under a healthy parent.
    ///
    /// **Why `Suspended` and not `Revoked`?** The children are not individually
    /// compromised — their parent is. `Suspended` is reversible via `rewrap()`:
    /// once the DEK is re-wrapped under a healthy KEK, it can be re-activated.
    ///
    /// Cascade is depth-first and covers all generations of descendants.
    /// If any individual suspend fails, the error is collected but the cascade
    /// continues so that as many children as possible are protected.
    ///
    /// Returns `(revoked_count, suspended_count, Vec<(KeyId, error)>)`.
    pub async fn revoke_cascade(
        &self,
        id: &KeyId,
        reason: impl Into<String>,
    ) -> Result<(usize, usize, Vec<(KeyId, String)>), CascadeError> {
        // Revoke the target key first.
        let reason = reason.into();
        self.revoke(id, reason.clone())
            .await
            .map_err(|e| CascadeError(e.0))?;

        // Walk descendants breadth-first and suspend each.
        let mut suspended = 0usize;
        let mut errors: Vec<(KeyId, String)> = Vec::new();
        let mut queue: Vec<KeyId> = vec![id.clone()];

        while let Some(parent_id) = queue.pop() {
            let children = self
                .storage
                .list_by_parent(&parent_id)
                .map_err(CascadeError)?;

            for entry in children {
                let _guard = self.lock_mutation(&entry.id).await;
                let mut child = match self.get(&entry.id).await {
                    Ok(child) if child.parent_id.as_ref() == Some(&parent_id) => child,
                    Ok(_) => continue,
                    Err(error) => {
                        errors.push((entry.id, error.to_string()));
                        continue;
                    }
                };
                // Skip already-terminal states.
                if matches!(
                    child.state,
                    KeyState::Destroyed | KeyState::Revoked | KeyState::Suspended
                ) {
                    continue;
                }
                // Attempt Active/Rotated → Suspended transition.
                if !child.state.can_transition_to(KeyState::Suspended) {
                    errors.push((
                        child.id.clone(),
                        format!("cannot suspend {} key (state: {})", child.name, child.state),
                    ));
                    continue;
                }
                child.state = KeyState::Suspended;
                child.updated_at = Timestamp::now();
                match self.storage.put(&child) {
                    Ok(_) => {
                        self.audit.record(AuditEvent::key_event(
                            &child.id,
                            child.key_type,
                            child.state,
                            AuditAction::HierarchyViolation {
                                parent_id: parent_id.as_str().to_string(),
                                parent_state: "Revoked".into(),
                                child_id: child.id.as_str().to_string(),
                            },
                        ));
                        suspended += 1;
                        queue.push(child.id.clone()); // cascade to grandchildren
                    }
                    Err(e) => {
                        errors.push((child.id.clone(), e.to_string()));
                    }
                }
            }
        }

        Ok((1, suspended, errors))
    }

    pub async fn expire(&self, id: &KeyId) -> Result<ExpirationSource, ExpireError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await.map_err(ExpireError)?;
        let decision = self.check_expiration(&meta);

        match decision {
            ExpirationDecision::Required { reason, source } => {
                meta.state = KeyState::Expired;
                meta.updated_at = Timestamp::now();
                self.storage.put(&meta).map_err(ExpireError)?;
                self.audit.record(AuditEvent::key_event(
                    id,
                    meta.key_type,
                    meta.state,
                    AuditAction::KeyExpired { reason },
                ));
                Ok(source)
            }
            _ => Err(ExpireError(KeystoreError::InvalidTransition {
                id: id.clone(),
                from: meta.state,
                to: KeyState::Expired,
            })),
        }
    }

    pub async fn destroy(&self, id: &KeyId) -> Result<(), LifecycleError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await.map_err(LifecycleError)?;
        if meta.destruction_schedules.values().any(|job| {
            matches!(
                job.status,
                VersionDestructionStatus::AwaitingApproval | VersionDestructionStatus::Approved
            )
        }) {
            return Err(LifecycleError(KeystoreError::PolicyViolation(
                "version destruction is pending".into(),
            )));
        }

        if !meta.state.can_transition_to(KeyState::Destroyed) {
            return Err(LifecycleError(KeystoreError::InvalidTransition {
                id: id.clone(),
                from: meta.state,
                to: KeyState::Destroyed,
            }));
        }

        for version in &meta.versions {
            if !version.is_destroyed() {
                self.storage
                    .check_version_retention(id, version.version)
                    .map_err(LifecycleError)?;
            }
        }
        for version in &mut meta.versions {
            version.secret_key_material.zeroize_and_destroy();
            version.public_key_hex.zeroize();
            version.public_key_hex = String::from("DESTROYED");
        }

        meta.state = KeyState::Destroyed;
        meta.destroyed_at = Some(Timestamp::now());
        meta.updated_at = Timestamp::now();
        self.storage
            .destroy_key_metadata(&meta)
            .map_err(LifecycleError)?;
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::KeyDestroyed,
        ));
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Expiration checks
    // -----------------------------------------------------------------------

    pub async fn should_expire(&self, id: &KeyId) -> Result<ExpirationDecision, KeystoreError> {
        let meta = self.get(id).await?;
        Ok(self.check_expiration(&meta))
    }

    fn check_expiration(&self, meta: &KeyMetadata) -> ExpirationDecision {
        match meta.state {
            KeyState::Rotated => {
                if let Some(rotated_at) = meta.rotated_at {
                    let grace = self.grace_period_for(meta);
                    let elapsed = Timestamp::now().duration_since(rotated_at);
                    let grace_duration =
                        jiff::SignedDuration::try_from(grace).unwrap_or(jiff::SignedDuration::MAX);

                    if elapsed >= grace_duration {
                        return ExpirationDecision::Required {
                            reason: format!(
                                "rotated {}s ago, grace period {}s",
                                elapsed.as_secs(),
                                grace.as_secs()
                            ),
                            source: ExpirationSource::GracePeriodExpired,
                        };
                    }

                    let warn_secs = (grace.as_secs() as f64 * 0.9) as i64;
                    if elapsed.as_secs() >= warn_secs {
                        let remaining = grace_duration - elapsed;
                        return ExpirationDecision::Warning {
                            reason: "grace period expiring soon".to_string(),
                            remaining: remaining.try_into().unwrap_or(Duration::ZERO),
                            source: ExpirationSource::GracePeriodExpired,
                        };
                    }
                }
                ExpirationDecision::NotNeeded
            }

            KeyState::Active => {
                if let Some(max_lifetime) = self.max_lifetime_for(meta) {
                    if let Some(activated_at) = meta.activated_at {
                        let elapsed = Timestamp::now().duration_since(activated_at);
                        let lifetime = jiff::SignedDuration::try_from(max_lifetime)
                            .unwrap_or(jiff::SignedDuration::MAX);

                        if elapsed >= lifetime {
                            return ExpirationDecision::Required {
                                reason: format!(
                                    "active for {}s, max lifetime {}s",
                                    elapsed.as_secs(),
                                    max_lifetime.as_secs()
                                ),
                                source: ExpirationSource::MaxLifetimeExceeded,
                            };
                        }

                        let warn_secs = (max_lifetime.as_secs() as f64 * 0.9) as i64;
                        if elapsed.as_secs() >= warn_secs {
                            let remaining = lifetime - elapsed;
                            return ExpirationDecision::Warning {
                                reason: "max lifetime expiring soon".to_string(),
                                remaining: remaining.try_into().unwrap_or(Duration::ZERO),
                                source: ExpirationSource::MaxLifetimeExceeded,
                            };
                        }
                    }
                }
                ExpirationDecision::NotNeeded
            }

            _ => ExpirationDecision::NotNeeded,
        }
    }

    pub async fn expire_due_keys(&self) -> Result<ExpirationReport, KeystoreError> {
        let mut report = ExpirationReport::default();

        let rotated = self.storage.list_by_state(KeyState::Rotated)?;
        for meta in &rotated {
            match self.check_expiration(meta) {
                ExpirationDecision::Required { .. } => match self.expire(&meta.id).await {
                    Ok(src) => report.expired.push((meta.id.clone(), src)),
                    Err(e) => report.failed.push((meta.id.clone(), e.to_string())),
                },
                ExpirationDecision::Warning {
                    reason, remaining, ..
                } => {
                    report.warnings.push((meta.id.clone(), reason, remaining));
                }
                ExpirationDecision::NotNeeded => {
                    report.skipped += 1;
                }
            }
        }

        let active = self.storage.list_by_state(KeyState::Active)?;
        for meta in &active {
            match self.check_expiration(meta) {
                ExpirationDecision::Required { .. } => match self.expire(&meta.id).await {
                    Ok(src) => report.expired.push((meta.id.clone(), src)),
                    Err(e) => report.failed.push((meta.id.clone(), e.to_string())),
                },
                ExpirationDecision::Warning {
                    reason, remaining, ..
                } => {
                    report.warnings.push((meta.id.clone(), reason, remaining));
                }
                ExpirationDecision::NotNeeded => {
                    report.skipped += 1;
                }
            }
        }

        self.audit
            .record(AuditEvent::system_event(AuditAction::ExpirationCheckRun {
                expired_count: report.expired.len(),
                warning_count: report.warnings.len(),
            }));

        Ok(report)
    }

    // -----------------------------------------------------------------------
    // Policy evaluation
    // -----------------------------------------------------------------------

    pub async fn evaluate_policy(
        &self,
        id: &KeyId,
    ) -> Result<policy::PolicyVerdict, KeystoreError> {
        let meta = self.get(id).await?;
        let policy = match &meta.policy_id {
            Some(pid) => self
                .policies
                .get(pid.as_str())
                .ok_or_else(|| KeystoreError::PolicyNotFound(pid.as_str().to_string()))?,
            None => return Ok(policy::PolicyVerdict::Compliant),
        };

        let verdict = policy::evaluate(policy, &meta);
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::PolicyEvaluated {
                verdict: format!("{:?}", verdict),
            },
        ));
        Ok(verdict)
    }

    pub async fn check_rotation_due(&self) -> Result<Vec<(KeyId, String)>, KeystoreError> {
        let active = self.storage.list_by_state(KeyState::Active)?;
        let mut due = Vec::new();

        for meta in active {
            if let Some(pid) = &meta.policy_id {
                if let Some(policy) = self.policies.get(pid.as_str()) {
                    let verdict = policy::evaluate(policy, &meta);
                    if let Some(reason) = verdict.rotation_reason() {
                        due.push((meta.id.clone(), reason));
                    }
                }
            }
        }
        Ok(due)
    }

    // -----------------------------------------------------------------------
    // Convenience encrypt/decrypt (uses envelope)
    // -----------------------------------------------------------------------

    #[cfg(test)]
    pub(crate) async fn encrypt(
        &self,
        key_id: &KeyId,
        plaintext: &[u8],
        aad: &Aad,
        context: &Context,
    ) -> Result<EncryptedBlob, EncryptError> {
        self.encrypt_for(
            key_id,
            plaintext,
            aad,
            context,
            CiphertextPurpose::ReplayProtected,
        )
        .await
    }

    #[cfg(test)]
    async fn encrypt_for(
        &self,
        key_id: &KeyId,
        plaintext: &[u8],
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
    ) -> Result<EncryptedBlob, EncryptError> {
        self.encrypt_with_authorization(key_id, plaintext, aad, context, purpose, None)
            .await
    }

    async fn encrypt_with_authorization(
        &self,
        key_id: &KeyId,
        plaintext: &[u8],
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
        authorization: Option<&citadel_core::AuthorizedContext>,
    ) -> Result<EncryptedBlob, EncryptError> {
        let _guard = self.lock_mutation(key_id).await;
        self.check_execution_freshness(authorization)
            .await
            .map_err(EncryptError)?;
        self.audit_health()
            .map_err(|e| EncryptError(e.to_string()))?;
        let mut meta = self
            .get(key_id)
            .await
            .map_err(|e| EncryptError(e.to_string()))?;

        if !meta.state.can_encrypt() {
            return Err(EncryptError(format!(
                "key {} is {}, cannot encrypt",
                key_id, meta.state
            )));
        }

        if meta.key_type != KeyType::DataEncrypting && meta.key_type != KeyType::HybridIdentity {
            return Err(EncryptError(format!(
                "key {} is type {}, only DataEncrypting keys can encrypt user data",
                key_id, meta.key_type
            )));
        }

        // Enforcement gate: evaluate threat-adapted policy.
        if let Some(adapted) = self.effective_policy_for(&meta) {
            let verdict = policy::evaluate(&adapted, &meta);
            match &verdict {
                policy::PolicyVerdict::RotationNeeded { reason } => {
                    self.audit.record(AuditEvent::key_event(
                        key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::PolicyEvaluated {
                            verdict: format!("BLOCKED: {}", reason),
                        },
                    ));
                    return Err(EncryptError(format!(
                        "policy violation: {}. Rotate key before encrypting.",
                        reason
                    )));
                }
                policy::PolicyVerdict::UsageLimitExceeded { count, limit } => {
                    self.audit.record(AuditEvent::key_event(
                        key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::PolicyEvaluated {
                            verdict: format!("BLOCKED: usage {}/{}", count, limit),
                        },
                    ));
                    return Err(EncryptError(format!(
                        "policy violation: usage {}/{} exceeded. Rotate key before encrypting.",
                        count, limit
                    )));
                }
                // P015: Handle cryptoperiod expiration (added by P005)
                policy::PolicyVerdict::Expired {
                    age_days,
                    limit_days,
                } => {
                    self.audit.record(AuditEvent::key_event(
                        key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::PolicyEvaluated {
                            verdict: format!(
                                "BLOCKED: expired age={}d limit={}d",
                                age_days, limit_days
                            ),
                        },
                    ));
                    return Err(EncryptError(format!(
                        "policy violation: key expired after {} days; limit is {} days. Rotate key before encrypting.",
                        age_days, limit_days
                    )));
                }
                policy::PolicyVerdict::Warning { reason } => {
                    self.audit.record(AuditEvent::key_event(
                        key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::PolicyEvaluated {
                            verdict: format!("WARNING: {}", reason),
                        },
                    ));
                }
                policy::PolicyVerdict::Compliant => {}
            }
        }

        let version = meta
            .current_key_version()
            .ok_or_else(|| EncryptError("no current version".into()))?;

        if !purpose.permits(version.record_suite) {
            return Err(EncryptError(
                "record policy requires the matching provider purpose".into(),
            ));
        }
        // P225: Bind domain_id to AAD for cross-domain protection
        // Prepend domain_id to AAD so blob from Domain A cannot be interpreted under Domain B
        let domain_id = self
            .resolve_domain_for_key(key_id)
            .await
            .map_err(|e| EncryptError(format!("domain resolution failed: {}", e)))?;

        let bound_aad = purpose.bound_aad(&domain_id, key_id, version.version, aad);

        self.check_execution_freshness(authorization)
            .await
            .map_err(EncryptError)?;

        let ciphertext = self
            .seal_for_version(version, plaintext, &bound_aad, context)
            .map_err(EncryptError)?;

        meta.usage_count += 1;
        meta.updated_at = Timestamp::now();
        self.storage
            .put(&meta)
            .map_err(|e| EncryptError(e.to_string()))?;

        self.record_required_operation(AuditEvent::key_event(
            key_id,
            meta.key_type,
            meta.state,
            AuditAction::EncryptionPerformed {
                key_version: meta.current_version,
            },
        ))
        .map_err(|e| EncryptError(e.to_string()))?;

        Ok(EncryptedBlob {
            key_id: key_id.as_str().to_string(),
            key_version: meta.current_version,
            ciphertext_hex: hex::encode(&ciphertext),
            encrypted_at: Timestamp::now(),
        })
    }

    /// P316: Capability-gated encrypt — requires AuthorizedContext from StateEnforcer.
    /// This is the enforced-by-construction path. The raw encrypt() is kept for
    /// internal/test use only and will be deprecated once all callers migrate.
    /// P378/P384 — Validate an AuthorizedContext against the bound StateEnforcer.
    ///
    /// **Fail-closed (P384):** If no enforcer is bound, this returns `Err` — not `Ok`.
    /// The previous `if let Some` pattern silently passed when no enforcer was set,
    /// making enforcement optional. This version makes it mandatory:
    ///
    /// - With enforcer (production): proves the token was issued by the live instance
    /// - Without enforcer: returns `Err` — keystore refuses to operate in unenforced mode
    ///
    /// Call `with_enforcer()` at startup before any authorized operation.
    async fn validate_authz(&self, authz: &citadel_core::AuthorizedContext) -> Result<(), String> {
        match &self.enforcer {
            Some(enforcer) => authz
                .validate(&*enforcer.read().await)
                .map_err(|e| format!("capability validation failed at keystore boundary: {}", e)),
            None => {
                // P384: Fail-closed — "cannot be used incorrectly" not "correct if used properly".
                // This prevents authorized methods from executing without a bound StateEnforcer.
                // If you see this error, call Keystore::with_enforcer() before using the keystore.
                Err(
                    "keystore has no bound StateEnforcer — call with_enforcer() before using \
                     encrypt_authorized, decrypt_authorized, or sign_authorized. \
                     Production keystores must always be bound to a live StateEnforcer."
                        .into(),
                )
            }
        }
    }

    async fn check_execution_freshness(
        &self,
        authz: Option<&citadel_core::AuthorizedContext>,
    ) -> Result<(), String> {
        if let Some(authz) = authz {
            let enforcer = self
                .enforcer
                .as_ref()
                .ok_or("keystore has no bound StateEnforcer")?;
            authz.check_freshness(&*enforcer.read().await)?;
        }
        Ok(())
    }

    /// P217 — keystore-side cross-domain rejection (defense in depth).
    ///
    /// If the authorization is domain-scoped, independently resolve the target
    /// key's Domain from the hierarchy and reject if it differs from the
    /// authorized domain. The keystore does NOT trust the authorizer's domain
    /// claim: even if the StateEnforcer's domain map were wrong or bypassed, a
    /// cross-domain operation is refused here. A non-domain-scoped authorization
    /// (domain = None) is unaffected (single-tenant deployments).
    async fn enforce_authorized_domain(
        &self,
        authz_domain: Option<&str>,
        key_id: &KeyId,
    ) -> Result<(), String> {
        let dom = match authz_domain {
            Some(d) => d,
            None => return Ok(()),
        };
        let resolved = self
            .resolve_domain_for_key(key_id)
            .await
            .map_err(|e| format!("domain resolution failed for {}: {}", key_id, e))?;
        if resolved.to_string() != dom {
            return Err(format!(
                "P217 cross-domain operation rejected: key {} is in domain {}, \
                 not authorized domain {}",
                key_id, resolved, dom
            ));
        }
        Ok(())
    }

    pub async fn encrypt_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        plaintext: &[u8],
        aad: &Aad,
        context: &Context,
    ) -> Result<EncryptedBlob, EncryptError> {
        self.encrypt_authorized_for(
            authz,
            plaintext,
            aad,
            context,
            CiphertextPurpose::ReplayProtected,
        )
        .await
    }

    pub async fn encrypt_authorized_for(
        &self,
        authz: &citadel_core::AuthorizedContext,
        plaintext: &[u8],
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
    ) -> Result<EncryptedBlob, EncryptError> {
        // P378: Validate capability issuance at keystore boundary.
        self.validate_authz(authz).await.map_err(EncryptError)?;
        let key_id = KeyId::new(authz.key_id());
        // Cross-check: the context must authorize THIS specific key for encrypt.
        authz
            .require_encrypt_for(authz.key_id())
            .map_err(EncryptError)?;
        // P217: keystore-side cross-domain rejection (defense in depth).
        self.enforce_authorized_domain(authz.domain(), &key_id)
            .await
            .map_err(EncryptError)?;
        self.encrypt_with_authorization(&key_id, plaintext, aad, context, purpose, Some(authz))
            .await
    }

    #[cfg(test)]
    pub(crate) async fn decrypt(
        &self,
        blob: &EncryptedBlob,
        aad: &Aad,
        context: &Context,
    ) -> Result<Vec<u8>, DecryptError> {
        self.decrypt_for(blob, aad, context, CiphertextPurpose::ReplayProtected)
            .await
    }

    #[cfg(test)]
    async fn decrypt_for(
        &self,
        blob: &EncryptedBlob,
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
    ) -> Result<Vec<u8>, DecryptError> {
        self.decrypt_with_authorization(blob, aad, context, purpose, None)
            .await
    }

    async fn decrypt_with_authorization(
        &self,
        blob: &EncryptedBlob,
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
        authorization: Option<&citadel_core::AuthorizedContext>,
    ) -> Result<Vec<u8>, DecryptError> {
        let key_id = KeyId::new(&blob.key_id);
        let _guard = self.lock_mutation(&key_id).await;
        self.check_execution_freshness(authorization)
            .await
            .map_err(DecryptError)?;
        self.audit_health()
            .map_err(|_| DecryptError("operation failed".into()))?;

        // P004: All decrypt errors must be uniform to prevent information leakage
        // Log details internally, return opaque error to caller
        let meta = self.get(&key_id).await.map_err(|e| {
            tracing::warn!(key_id = %key_id, error = %e, "decrypt: key lookup failed");
            DecryptError("operation failed".into())
        })?;

        if !meta.state.can_decrypt() {
            tracing::warn!(
                key_id = %key_id,
                state = ?meta.state,
                "decrypt: key state does not permit decryption"
            );
            return Err(DecryptError("operation failed".into()));
        }

        // Match the encryption purpose gate before decoding, replay claims or
        // unwrapping any secret. Hierarchy and signing keys are not data keys.
        if !matches!(
            meta.key_type,
            KeyType::DataEncrypting | KeyType::HybridIdentity
        ) {
            return Err(DecryptError("operation failed".into()));
        }

        // Enforced cryptoperiods are operation-time security boundaries. The
        // background expiration sweep persists lifecycle state, but decrypt
        // must not remain usable in the interval after max_lifetime elapses and
        // before that sweep runs. Keep the public error opaque, matching every
        // other decrypt rejection path.
        if let Some(adapted) = self.effective_policy_for(&meta) {
            if let policy::PolicyVerdict::Expired {
                age_days,
                limit_days,
            } = policy::evaluate(&adapted, &meta)
            {
                self.audit.record(AuditEvent::key_event(
                    &key_id,
                    meta.key_type,
                    meta.state,
                    AuditAction::PolicyEvaluated {
                        verdict: format!(
                            "BLOCKED DECRYPT: expired age={}d limit={}d",
                            age_days, limit_days
                        ),
                    },
                ));
                tracing::warn!(
                    key_id = %key_id,
                    age_days,
                    limit_days,
                    "decrypt: enforced cryptoperiod expired"
                );
                return Err(DecryptError("operation failed".into()));
            }
        }

        let key_version = meta
            .versions
            .iter()
            .find(|v| v.version == blob.key_version)
            .ok_or_else(|| {
                tracing::warn!(
                    key_id = %key_id,
                    requested_version = blob.key_version,
                    "decrypt: version not found"
                );
                DecryptError("operation failed".into())
            })?
            .clone(); // Clone to avoid holding a reference into `meta` across await.

        if key_version.disabled || !purpose.permits(key_version.record_suite) {
            return Err(DecryptError("operation failed".into()));
        }
        let ciphertext = hex::decode(&blob.ciphertext_hex).map_err(|e| {
            tracing::warn!(key_id = %key_id, error = %e, "decrypt: hex decode failed");
            DecryptError("operation failed".into())
        })?;

        if !matches!(purpose, CiphertextPurpose::ReplayProtected)
            && !ciphertext.starts_with(citadel_envelope::ENVELOPE_V2_MAGIC)
        {
            return Err(DecryptError("operation failed".into()));
        }

        // Replay protection — atomic claim before decrypt, release only on failure.
        // P319: ReplayStore::claim() is atomic (check-and-insert in one lock).
        //   claim() returns Ok(true)=slot claimed, Ok(false)=replay detected, Err=fail-closed.
        //   release() called only on decrypt failure — prevents ciphertext poisoning.
        //   Successful decrypt keeps the claim until TTL.
        // P079: replay key includes AEAD tag to prevent ciphertext poisoning.
        //   SHA-256(domain_id || key_id || version[4BE] || nonce[12] || aead_tag[16])
        //   An attacker cannot forge a replay key without knowing the valid AEAD tag.
        // P083: uses derive_replay_key() — canonical format, not hand-rolled concatenation.
        // P084: uses NONCE_OFFSET and AEAD_TAG_BYTES from wire.rs — no hardcoded offsets.
        // P224: Replay scoped by Domain to prevent cross-domain replay interference.
        use citadel_envelope::wire::{envelope_nonce, AEAD_TAG_BYTES};
        if ciphertext.len() < AEAD_TAG_BYTES {
            tracing::warn!(
                key_id = %key_id,
                ciphertext_len = ciphertext.len(),
                "decrypt: ciphertext too short"
            );
            return Err(DecryptError("operation failed".into()));
        }

        // P224: Resolve domain_id for replay scoping
        let domain_id = self
            .resolve_domain_for_key(&KeyId::new(&blob.key_id))
            .await
            .map_err(|e| {
                tracing::warn!(key_id = %key_id, error = %e, "decrypt: domain resolution failed");
                DecryptError("operation failed".into())
            })?;

        let nonce_bytes = envelope_nonce(&ciphertext).map_err(|_| {
            tracing::warn!(key_id = %key_id, "decrypt: invalid envelope framing");
            DecryptError("operation failed".into())
        })?;
        // AEAD tag is the last 16 bytes of the full AEAD ciphertext+tag block.
        let aead_tag = &ciphertext[ciphertext.len() - AEAD_TAG_BYTES..];
        let cache_key = crate::replay_store::derive_replay_key(
            &domain_id.to_string(), // P224: Domain scoping
            &blob.key_id,
            blob.key_version,
            nonce_bytes,
            aead_tag,
        );
        // Keep the backend's ownership receipt until decryption completes.
        // A failed attempt releases only its own claim on fenced backends.
        let replay_protected = matches!(purpose, CiphertextPurpose::ReplayProtected);
        let replay_claim = if replay_protected {
            let cache = self.replay_cache.lock().unwrap();
            match cache.claim_owned(&cache_key, Duration::from_secs(86400)) {
                Ok(Some(claim)) => Some(claim),
                Ok(None) => {
                    // Slot already exists — this is a replay.
                    tracing::warn!(
                        key_id = %key_id,
                        version = blob.key_version,
                        "decrypt: replay detected"
                    );
                    self.audit.record(AuditEvent::key_event(
                        &key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::ReplayDetected {
                            key_version: blob.key_version,
                        },
                    ));
                    return Err(DecryptError("operation failed".into()));
                }
                Err(e) => {
                    // Store failure — fail closed.
                    tracing::error!(
                        err = %e,
                        key_id = %key_id,
                        "decrypt: replay store claim() failed — failing closed"
                    );
                    self.audit.record(AuditEvent::key_event(
                        &key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::ReplayDetected {
                            key_version: blob.key_version,
                        },
                    ));
                    return Err(DecryptError("operation failed".into()));
                }
            }
        } else {
            None
        };

        let release_claim = || {
            if let Some(claim) = &replay_claim {
                if let Ok(cache) = self.replay_cache.lock() {
                    if let Err(e) = cache.release_owned(&cache_key, claim) {
                        tracing::warn!(err = %e, key_id = %key_id, "failed to release replay claim");
                    }
                }
            }
        };

        // Unwrap the secret key (recursive through KEK hierarchy if needed).
        let sk_bytes = self
            .unwrap_key_version(&key_id, &key_version, 0)
            .await
            .map_err(|e| {
                // P016: Release replay claim on unwrap failure (after claim succeeded)
                release_claim();
                tracing::warn!(key_id = %key_id, error = %e, "decrypt: key unwrap failed");
                DecryptError("operation failed".into())
            })?;

        self.check_execution_freshness(authorization)
            .await
            .map_err(|_| {
                release_claim();
                DecryptError("operation failed".into())
            })?;

        let bound_aad = purpose.bound_aad(&domain_id, &key_id, blob.key_version, aad);
        let mut plaintext = self
            .open_for_version(&key_version, &sk_bytes, &ciphertext, &bound_aad, context)
            .ok_or_else(|| {
                self.record_threat_event(
                    ThreatEvent::new(ThreatEventKind::DecryptionFailure, 3.0)
                        .with_detail(format!("key={}, version={}", blob.key_id, blob.key_version)),
                );
                self.audit.record(AuditEvent::key_event(
                    &key_id,
                    meta.key_type,
                    meta.state,
                    AuditAction::DecryptionFailed {
                        key_version: blob.key_version,
                    },
                ));
                // P319: Release the replay slot on decrypt failure — prevents
                // ciphertext-poisoning attack. A corrupted blob must not block
                // the legitimate ciphertext from being decrypted.
                release_claim();
                // P004: Uniform error message
                DecryptError("operation failed".into())
            })?;

        // P319: Slot was claimed before decrypt. Successful decryption keeps
        // the claim — no release needed. TTL expiry handles slot cleanup.

        self.record_required_operation(AuditEvent::key_event(
            &key_id,
            meta.key_type,
            meta.state,
            AuditAction::DecryptionPerformed {
                key_version: blob.key_version,
            },
        ))
        .map_err(|_| {
            plaintext.zeroize();
            DecryptError("operation failed".into())
        })?;

        Ok(plaintext)
    }

    // -----------------------------------------------------------------------
    // Helper methods
    // -----------------------------------------------------------------------

    fn transition(&self, meta: &mut KeyMetadata, target: KeyState) -> Result<(), LifecycleError> {
        if !meta.state.can_transition_to(target) {
            return Err(LifecycleError(KeystoreError::InvalidTransition {
                id: meta.id.clone(),
                from: meta.state,
                to: target,
            }));
        }
        meta.state = target;
        meta.updated_at = Timestamp::now();
        Ok(())
    }

    fn current_threat_level(&self) -> ThreatLevel {
        self.threat.lock().unwrap().current_level()
    }

    fn effective_policy_for(&self, meta: &KeyMetadata) -> Option<KeyPolicy> {
        let level = self.current_threat_level();
        meta.policy_id
            .as_ref()
            .and_then(|pid| self.policies.get(pid.as_str()))
            .map(|base| PolicyAdapter::adapt(base, level))
    }

    fn grace_period_for(&self, meta: &KeyMetadata) -> Duration {
        self.effective_policy_for(meta)
            .map(|p| p.rotation_grace_period)
            .unwrap_or(Duration::from_secs(7 * 86400))
    }

    fn max_lifetime_for(&self, meta: &KeyMetadata) -> Option<Duration> {
        self.effective_policy_for(meta).and_then(|p| p.max_lifetime)
    }

    // -----------------------------------------------------------------------
    // Threat assessment API
    // -----------------------------------------------------------------------

    pub fn record_threat_event(&self, event: ThreatEvent) {
        self.threat.lock().unwrap().record_event(event);
    }

    pub fn record_threat_events(&self, events: Vec<ThreatEvent>) {
        self.threat.lock().unwrap().record_events(events);
    }

    /// Explicitly reset threat state to Low, discarding all recorded events
    /// and any manual override. See `ThreatAssessor::reset` for why this is
    /// distinct from injecting a `ManualDeescalation` event.
    pub fn reset_threat_state(&self) {
        self.threat.lock().unwrap().reset();
    }

    /// P158 — Record an audit event directly into the tamper-evident audit chain.
    /// Used by the API layer to write auth failures and other security events
    /// that originate outside the keystore's own operations.
    /// Surface audit persistence failures at service boundaries. This does not
    /// roll back key mutations; callers must not report success after a failed audit.
    pub fn audit_health(&self) -> std::io::Result<()> {
        self.audit.check_health()
    }

    fn record_required_operation(&self, event: AuditEvent) -> Result<(), KeystoreError> {
        self.audit
            .try_record(event)
            .and_then(|()| self.audit_health())
            .map_err(|e| KeystoreError::StorageError(format!("audit append failed: {e}")))
    }

    pub fn record_audit_event(&self, action: crate::audit::AuditAction) {
        self.audit
            .record(crate::audit::AuditEvent::system_event(action));
    }

    pub fn threat_level(&self) -> ThreatLevel {
        self.current_threat_level()
    }

    /// P085 — Return the name of the active replay store backend.
    ///
    /// Used by the doctor to verify actual runtime state (not just env hints).
    /// Returns values like `"memory"`, `"file"`, `"redis"`, or `"unknown"`.
    pub fn replay_backend_name(&self) -> &'static str {
        self.replay_cache.lock().unwrap().backend_name()
    }

    pub fn threat_score(&self) -> f64 {
        self.threat.lock().unwrap().raw_score()
    }

    pub async fn security_metrics(&self) -> Result<SecurityMetrics, KeystoreError> {
        let level = self.current_threat_level();
        let all_keys = self.storage.list()?;
        let total = all_keys.len();
        let mut compliant = 0;

        for meta in &all_keys {
            if let Some(pid) = &meta.policy_id {
                if let Some(base_policy) = self.policies.get(pid.as_str()) {
                    let adapted = PolicyAdapter::adapt(base_policy, level);
                    let verdict = policy::evaluate(&adapted, meta);
                    if matches!(
                        verdict,
                        policy::PolicyVerdict::Compliant | policy::PolicyVerdict::Warning { .. }
                    ) {
                        compliant += 1;
                    }
                } else {
                    compliant += 1;
                }
            } else {
                compliant += 1;
            }
        }

        Ok(self
            .threat
            .lock()
            .unwrap()
            .security_metrics(total, compliant))
    }

    pub fn threat_history(&self) -> Vec<(Timestamp, ThreatLevel, String)> {
        self.threat.lock().unwrap().level_history().to_vec()
    }

    pub fn policy_adaptation_summary(
        &self,
        policy_id: &PolicyId,
    ) -> Option<crate::threat::AdaptationSummary> {
        let level = self.current_threat_level();
        self.policies
            .get(policy_id.as_str())
            .map(|base| PolicyAdapter::summarize(base, level))
    }

    pub async fn evaluate_adaptive_policy(
        &self,
        id: &KeyId,
    ) -> Result<policy::PolicyVerdict, KeystoreError> {
        let level = self.current_threat_level();
        let meta = self.get(id).await?;
        let adapted_policy = match &meta.policy_id {
            Some(pid) => {
                let base = self
                    .policies
                    .get(pid.as_str())
                    .ok_or_else(|| KeystoreError::PolicyNotFound(pid.as_str().to_string()))?;
                PolicyAdapter::adapt(base, level)
            }
            None => return Ok(policy::PolicyVerdict::Compliant),
        };

        let verdict = policy::evaluate(&adapted_policy, &meta);
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::PolicyEvaluated {
                verdict: format!("{:?} (threat:{})", verdict, level.label()),
            },
        ));
        Ok(verdict)
    }

    pub async fn check_adaptive_rotation_due(&self) -> Result<Vec<(KeyId, String)>, KeystoreError> {
        let level = self.current_threat_level();
        let active = self.storage.list_by_state(KeyState::Active)?;
        let mut due = Vec::new();

        for meta in active {
            if let Some(pid) = &meta.policy_id {
                if let Some(base_policy) = self.policies.get(pid.as_str()) {
                    let adapted = PolicyAdapter::adapt(base_policy, level);
                    let verdict = policy::evaluate(&adapted, &meta);
                    if let Some(reason) = verdict.rotation_reason() {
                        due.push((
                            meta.id.clone(),
                            format!("{} [threat:{}]", reason, level.label()),
                        ));
                    }
                }
            }
        }
        Ok(due)
    }

    // -----------------------------------------------------------------------
    // P364 — ML-DSA-65 Signing Operations
    // -----------------------------------------------------------------------

    /// Generate an ML-DSA-65 signing keypair under the Citadel key hierarchy.
    ///
    /// # What makes this different from generate()
    ///
    /// `generate()` calls `self.envelope.generate_keypair()` which produces an
    /// X25519 + ML-KEM-768 keypair for encryption. Signing keys produce ML-DSA-65
    /// material (NIST FIPS 204). This method is a separate code path.
    ///
    /// # Storage model
    ///
    /// - `public_key_hex`: hex-encoded ML-DSA-65 verifying key (1952 bytes → 3904 hex chars)
    /// - `secret_key_material`: `CitadelWrapped` hex of the 32-byte ML-DSA-65 seed
    ///
    /// The **seed** (32 bytes) is stored, not the expanded signing key (4032 bytes).
    /// This is the preferred serialization per ml-dsa documentation — the full signing
    /// key is reconstructed on demand via `MlDsa65::from_seed()`.
    ///
    /// # Wrapping
    ///
    /// The seed is wrapped by the parent KEK's Citadel public key using the existing
    /// `wrap_with_citadel_key()` path. That method takes `&[u8]` — algorithm-agnostic.
    /// No changes to the wrapping or unwrapping chain.
    ///
    /// # Parent requirement
    ///
    /// Parent MUST be `KeyType::KeyEncrypting`. The hierarchy enforcer rejects any
    /// other parent type.
    ///
    /// # Returns
    ///
    /// `KeyId` of the new signing key in `KeyState::Pending`. Call `activate()` before use.
    pub async fn generate_signing_key(
        &self,
        name: impl Into<String>,
        policy_id: Option<PolicyId>,
        parent_id: KeyId,
    ) -> Result<KeyId, GenerateError> {
        self.check_custody_inventory().map_err(GenerateError)?;
        // Fail-closed master key check (same gate as generate())
        if !self.has_root_custody() {
            let dev_mode = std::env::var("CITADEL_ALLOW_PLAINTEXT_KEYS").as_deref() == Ok("1")
                && std::env::var("CITADEL_ENV").as_deref() == Ok("development");
            if !dev_mode {
                return Err(GenerateError(KeystoreError::StorageError(
                    "CITADEL_MASTER_KEY is not set. Set CITADEL_MASTER_KEY or \
                     set CITADEL_ALLOW_PLAINTEXT_KEYS=1 and CITADEL_ENV=development."
                        .into(),
                )));
            }
        }

        // Validate parent is KeyEncrypting (enforces Kek → SigningKey hierarchy)
        {
            use crate::hierarchy::KeyRole;
            let parent_meta = self
                .storage
                .get(&parent_id)
                .map_err(|e| {
                    GenerateError(KeystoreError::StorageError(format!(
                        "load parent for signing key: {}",
                        e
                    )))
                })?
                .ok_or_else(|| {
                    GenerateError(KeystoreError::HierarchyViolation(format!(
                        "parent key {} not found",
                        parent_id
                    )))
                })?;
            let parent_role = KeyRole::from(parent_meta.key_type);
            let flat_override = std::env::var("CITADEL_ALLOW_FLAT_DEKS").as_deref() == Ok("1")
                && std::env::var("CITADEL_ENV").as_deref() == Ok("development");
            if !parent_role.can_wrap(KeyRole::SigningKey) && !flat_override {
                return Err(GenerateError(KeystoreError::HierarchyViolation(format!(
                    "Signing key parent must be KeyEncrypting (Kek). Got {:?} ({:?}).",
                    parent_meta.key_type, parent_role
                ))));
            }
        }

        let id = KeyId::generate();
        let now = Timestamp::now();

        // P372: Delegate to citadel-signer — single ML-DSA algorithm surface.
        // generate_keypair() returns (vk_bytes: Vec<u8>, seed: Zeroizing<[u8; 32]>)
        let (vk_bytes, seed_zeroizing) = citadel_signer::dsa::generate_keypair().map_err(|e| {
            GenerateError(KeystoreError::StorageError(format!(
                "ML-DSA keypair generation failed: {}",
                e
            )))
        })?;
        // Wrap the 32-byte seed using the parent KEK's Citadel public key.
        // wrap_with_citadel_key() takes &[u8] — algorithm-agnostic, works unchanged.
        let (material, wrapping_key_id, wrapping_key_version) = self
            .wrap_secret_key_for(&id, 1, Some(&parent_id), &*seed_zeroizing)
            .await
            .map_err(|e| GenerateError(KeystoreError::StorageError(e)))?;

        let wrap_nonce_hex = Self::extract_wrap_nonce(&material);
        let wrapping_mode = self.device_wrapping_mode(&material);
        // `seed_zeroizing` wipes the seed on every return path.

        let version = KeyVersion {
            mac_algorithm: None,
            disabled: false,
            version: 1,
            created_at: now,
            record_suite: None,
            public_key_hex: hex::encode(&vk_bytes), // 1952 bytes → 3904 hex chars
            secret_key_material: material,          // CitadelWrapped 32-byte seed
            wrapping_key_id,
            wrapping_key_version,
            wrap_nonce_hex,
            wrapping_mode,
        };

        let meta = KeyMetadata {
            id: id.clone(),
            name: name.into(),
            key_type: KeyType::Signing,
            state: KeyState::Pending,
            policy_id,
            parent_id: Some(parent_id),
            created_at: now,
            updated_at: now,
            activated_at: None,
            rotated_at: None,
            revoked_at: None,
            destroyed_at: None,
            versions: vec![version],
            current_version: 1,
            primary_revision: 0,
            rotation_schedule: None,
            destruction_schedules: Default::default(),
            retirement: None,
            usage_count: 0,
            tags: HashMap::new(),
        };

        self.storage.put(&meta).map_err(GenerateError)?;
        self.audit.record(AuditEvent::key_event(
            &id,
            KeyType::Signing,
            KeyState::Pending,
            AuditAction::KeyGenerated,
        ));

        Ok(id)
    }

    /// Sign a message using an ML-DSA-65 signing key.
    ///
    /// # Replay protection
    ///
    /// NOT applied. Signatures are not one-time-use. The same signing key legitimately
    /// signs many messages. Replay protection (ReplayStore::claim) applies to decryption
    /// blobs, not to signatures. Applications that want one-time assertion semantics
    /// track assertion IDs themselves.
    ///
    /// # StateEnforcer
    ///
    /// The key must be `KeyType::Signing` and `KeyState::Active`.
    /// StateEnforcer (layer 1) denied this key at authorize_sign(); keystore (layer 2)
    // enforces key type and state. Both layers are required.
    ///
    /// # Returns
    ///
    /// `SignedPayload` containing the ML-DSA-65 signature bytes (3309 bytes) plus
    /// key metadata needed for verification.
    /// P369 — Capability-gated sign — requires AuthorizedContext from StateEnforcer.
    ///
    /// This is the enforced-by-construction path for signing. The raw `sign()`
    /// method is `pub(crate)` and should not be called from outside the keystore.
    ///
    /// Mirrors `encrypt_authorized` and `decrypt_authorized` — signing is as
    /// sensitive as decryption: a signing key can mint trust tokens.
    pub async fn sign_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        message: &[u8],
    ) -> Result<SignedPayload, SignError> {
        // P378: Validate capability issuance at keystore boundary.
        self.validate_authz(authz).await.map_err(SignError)?;
        let key_id = KeyId::new(authz.key_id());
        // P017/P022: Cross-check authorization is bound to THIS specific message hash.
        // Prevents authorization reuse across different messages.
        authz
            .require_sign_for_payload(authz.key_id(), message)
            .map_err(SignError)?;
        self.sign_with_authorization(&key_id, message, Some(authz))
            .await
    }

    #[cfg(test)]
    pub(crate) async fn sign(
        &self,
        key_id: &KeyId,
        message: &[u8],
    ) -> Result<SignedPayload, SignError> {
        self.sign_with_authorization(key_id, message, None).await
    }

    async fn sign_with_authorization(
        &self,
        key_id: &KeyId,
        message: &[u8],
        authorization: Option<&citadel_core::AuthorizedContext>,
    ) -> Result<SignedPayload, SignError> {
        let _guard = self.lock_mutation(key_id).await;
        self.check_execution_freshness(authorization)
            .await
            .map_err(SignError)?;
        self.audit_health().map_err(|e| SignError(e.to_string()))?;
        let meta = self
            .get(key_id)
            .await
            .map_err(|e| SignError(e.to_string()))?;

        // Keystore gate — key type and state (AuthorizedContext-based check was done
        // in sign_authorized; this guard makes the inner path self-defending)
        if meta.key_type != KeyType::Signing {
            let reason = format!(
                "keystore denied: key {} is type {} — sign() requires KeyType::Signing",
                key_id, meta.key_type
            );
            self.audit.record(AuditEvent::key_event(
                key_id,
                meta.key_type,
                meta.state,
                AuditAction::SigningFailed {
                    key_version: meta.current_version,
                    reason: reason.clone(),
                },
            ));
            return Err(SignError(reason));
        }
        if meta.state != KeyState::Active {
            let reason = format!(
                "keystore denied: key {} is {} — signing requires Active state",
                key_id, meta.state
            );
            self.audit.record(AuditEvent::key_event(
                key_id,
                meta.key_type,
                meta.state,
                AuditAction::SigningFailed {
                    key_version: meta.current_version,
                    reason: reason.clone(),
                },
            ));
            return Err(SignError(reason));
        }

        let kv = meta
            .current_key_version()
            .ok_or_else(|| SignError("no current key version".into()))?
            .clone();

        // Unwrap the 32-byte seed using the existing recursive unwrap chain.
        // unwrap_key_version() takes &[u8] — algorithm-agnostic.
        let seed_bytes = self.unwrap_key_version(key_id, &kv, 0).await.map_err(|e| {
            let reason = format!("unwrap signing key: {}", e);
            self.audit.record(AuditEvent::key_event(
                key_id,
                meta.key_type,
                meta.state,
                AuditAction::SigningFailed {
                    key_version: kv.version,
                    reason: reason.clone(),
                },
            ));
            SignError(reason)
        })?;

        self.check_execution_freshness(authorization)
            .await
            .map_err(SignError)?;

        // P372: Delegate to citadel-signer — single ML-DSA algorithm surface.
        let sig_bytes = citadel_signer::dsa::sign_message(&seed_bytes, message)
            .map_err(|e| SignError(format!("ML-DSA sign failed: {}", e)))?;

        self.record_required_operation(AuditEvent::key_event(
            key_id,
            meta.key_type,
            meta.state,
            AuditAction::SigningPerformed {
                key_version: kv.version,
                payload_bytes: message.len(),
            },
        ))
        .map_err(|e| SignError(e.to_string()))?;

        Ok(SignedPayload {
            key_id: key_id.as_str().to_string(),
            key_version: kv.version,
            signature_hex: hex::encode(&sig_bytes),
            signed_at: Timestamp::now(),
        })
    }

    /// Verify an ML-DSA-65 signature against the stored verifying key.
    ///
    /// # Stateless
    ///
    /// Does NOT unwrap or access secret key material. Uses only the
    /// `public_key_hex` field from `KeyVersion` — the ML-DSA-65 verifying key.
    /// A verifier with only the public key bytes can verify offline without Citadel.
    ///
    /// # Version handling
    ///
    /// Verifies against the key version specified in `signed_payload.key_version`.
    /// Allows verification of signatures produced by rotated (superseded) key versions.
    ///
    /// # Returns
    ///
    /// `Ok(true)` if signature is valid, `Ok(false)` if invalid.
    /// `Err(VerifyError)` only for structural problems (key not found, wrong type,
    /// malformed signature bytes, or revoked/destroyed key).
    pub async fn verify_signature(
        &self,
        key_id: &KeyId,
        message: &[u8],
        signed_payload: &SignedPayload,
    ) -> Result<bool, VerifyError> {
        let _guard = self.lock_mutation(key_id).await;
        self.audit_health()
            .map_err(|e| VerifyError(e.to_string()))?;
        let meta = self
            .get(key_id)
            .await
            .map_err(|e| VerifyError(e.to_string()))?;

        if meta.key_type != KeyType::Signing {
            return Err(VerifyError(format!(
                "key {} is type {} — verify_signature() requires KeyType::Signing",
                key_id, meta.key_type
            )));
        }

        // Allow verification against Active or Rotated keys (historical signatures valid)
        if !matches!(meta.state, KeyState::Active | KeyState::Rotated) {
            return Err(VerifyError(format!(
                "key {} is {} — cannot verify (Revoked/Expired/Destroyed keys are terminal)",
                key_id, meta.state
            )));
        }

        // Find the specific key version that produced the signature
        let kv = meta
            .get_version(signed_payload.key_version)
            .ok_or_else(|| {
                VerifyError(format!(
                    "key {} version {} not found",
                    key_id, signed_payload.key_version
                ))
            })?;

        if kv.disabled || kv.is_destroyed() {
            return Err(VerifyError("key version unavailable".into()));
        }
        // Decode verifying key and signature from hex
        let vk_bytes = hex::decode(&kv.public_key_hex)
            .map_err(|e| VerifyError(format!("decode verifying key hex: {}", e)))?;
        let sig_bytes = hex::decode(&signed_payload.signature_hex)
            .map_err(|e| VerifyError(format!("decode signature hex: {}", e)))?;

        // P372: Delegate to citadel-signer — single ML-DSA algorithm surface.
        let valid = citadel_signer::dsa::verify_message(&vk_bytes, message, &sig_bytes)
            .map_err(|e| VerifyError(format!("ML-DSA verify failed: {}", e)))?;

        self.record_required_operation(AuditEvent::key_event(
            key_id,
            meta.key_type,
            meta.state,
            AuditAction::VerificationPerformed {
                key_version: signed_payload.key_version,
                valid,
            },
        ))
        .map_err(|e| VerifyError(e.to_string()))?;

        Ok(valid)
    }
} // impl Keystore

// ---------------------------------------------------------------------------
// P364 — Signing result types
// ---------------------------------------------------------------------------

/// Output of `Keystore::sign()` — ML-DSA-65 signature with key metadata.
///
/// Pass this to `Keystore::verify_signature()` or include it in a
/// Citadel Native Assertion for external verifiers.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SignedPayload {
    /// The signing key used.
    pub key_id: String,
    /// Which version of the signing key produced this signature.
    pub key_version: u32,
    /// Hex-encoded ML-DSA-65 signature (3309 bytes → 6618 hex chars).
    pub signature_hex: String,
    /// When the signing operation was performed.
    pub signed_at: Timestamp,
}

/// Error from `Keystore::sign()`.
#[derive(Debug)]
pub struct SignError(pub String);

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SignError: {}", self.0)
    }
}

/// Error from `Keystore::verify_signature()`.
#[derive(Debug)]
pub struct VerifyError(pub String);

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VerifyError: {}", self.0)
    }
}

#[cfg(test)]
mod record_format_tests {
    use super::*;

    #[test]
    fn version_one_record_aad_and_legacy_message_aad_are_stable() {
        let domain = KeyId::new("d");
        let key = KeyId::new("k");
        let aad = Aad::raw(b"ab");
        let record = CiphertextPurpose::StoredRecordV1("r").bound_aad(&domain, &key, 258, &aad);
        assert_eq!(
            hex::encode(record.as_bytes()),
            concat!(
                "ff6369746164656c2d73746f7265642d7265636f72642d7631",
                "000000000000000164",
                "00000000000000016b",
                "000000000000000172",
                "00000102",
                "6162"
            )
        );
        let message = CiphertextPurpose::ReplayProtected.bound_aad(&domain, &key, 258, &aad);
        assert_eq!(message.as_bytes(), b"d:ab");
    }
}

#[cfg(test)]
#[path = "native_inventory_tests.rs"]
mod native_inventory_tests;

#[path = "scheduled_rotation.rs"]
mod scheduled_rotation;

#[path = "mac.rs"]
mod mac;
pub use mac::MacOutput;
#[path = "version_destruction.rs"]
mod version_destruction;

#[cfg(test)]
#[path = "operation_audit_tests.rs"]
mod operation_audit_tests;

#[cfg(test)]
#[path = "execution_authorization_tests.rs"]
mod execution_authorization_tests;

#[path = "managed_aes.rs"]
mod managed_aes;
pub use managed_aes::{ManagedAesBlob, ManagedAesFormat};
#[path = "ecdsa_keys.rs"]
mod ecdsa_keys;
#[path = "keystore_retirement.rs"]
mod retirement;
