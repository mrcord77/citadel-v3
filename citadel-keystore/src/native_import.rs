//! Trusted control-plane custody adapter, not an HTTP import endpoint.
//!
//! The controller must authorize current scope, hold its single-writer lease,
//! and atomically persist the returned job before releasing a descriptor or
//! acknowledging staging/cancellation. Publication requires a separate durable
//! non-cancellable controller intent and the required audit in `publication`.
//! Persist only in trusted custody state, never caller-editable labels or requests.
use super::*;
use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::key_wrap::{AesKek, KeyWrapPadded, AES_256};
use aws_lc_rs::rsa::{OaepPrivateDecryptingKey, PrivateDecryptingKey, OAEP_SHA256_MGF1SHA256};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[path = "native_import_catalog.rs"]
pub mod catalog;

#[path = "native_import_publication.rs"]
mod publication;

const FORMAT: &str = "citadel-native-aes-import-fixture-v1";
const SUITE: &str = "RSA-OAEP-3072-SHA256-AES-256-KWP";
static RECIPIENT_JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportScope {
    pub job_id: String,
    pub key_id: String,
    pub parent_id: String,
    pub domain_id: String,
    pub issuer_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    format: String,
    suite: String,
    job_id: String,
    key_id: String,
    parent_id: String,
    domain_id: String,
    issuer_id: String,
    algorithm: String,
    protection: String,
    expires_unix: i64,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    format: String,
    job_id: String,
    descriptor_sha256: String,
    wrapped: String,
}

/// Opaque encrypted stage. This is not native key metadata or an activation permit.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportStage {
    packet_sha256: String,
    version: KeyVersion,
}

/// Authenticated-store record; private fields deliberately prevent material access.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRecipient {
    scope: ImportScope,
    descriptor: Vec<u8>,
    expires_unix: i64,
    credential: Option<KeyVersion>,
    staged: Option<ImportStage>,
    cancelled: bool,
    parent_binding: String,
}

fn denied() -> KeystoreError {
    KeystoreError::PolicyViolation("native import unavailable".into())
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn transport_label(descriptor: &[u8]) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(b"Citadel native AES import fixture v1\0");
    hash.update(descriptor);
    hash.finalize().to_vec()
}

impl ImportRecipient {
    /// Parent key version retained by this job's encrypted credential or staged material.
    pub(crate) fn archive_wrapping_reference(&self) -> Option<(&str, u32)> {
        let version = self
            .credential
            .as_ref()
            .or_else(|| self.staged.as_ref().map(|s| &s.version))?;
        Some((
            version.wrapping_key_id.as_deref()?,
            version.wrapping_key_version?,
        ))
    }

    /// Release only after the encrypted record has been durably committed.
    pub fn descriptor(&self) -> &[u8] {
        &self.descriptor
    }

    /// Persist atomically under the controller's lease before acknowledging.
    /// A published job must instead use native lifecycle management.
    pub fn cancel(&mut self, current_scope: &ImportScope) -> Result<(), KeystoreError> {
        if &self.scope != current_scope {
            return Err(denied());
        }
        self.cancelled = true;
        self.credential = None;
        self.staged = None;
        Ok(())
    }
}

impl Keystore {
    async fn import_scope_available(&self, scope: &ImportScope) -> Result<(), KeystoreError> {
        if ![
            &scope.job_id,
            &scope.key_id,
            &scope.parent_id,
            &scope.domain_id,
        ]
        .into_iter()
        .all(|id| valid_id(id))
            || scope.issuer_id.is_empty()
            || scope.issuer_id.len() > 128
            || scope.job_id == scope.key_id
            || !self.has_root_custody()
            || self.device_root.is_some()
        {
            return Err(denied());
        }
        self.check_custody_inventory()?;
        let key = KeyId::new(&scope.key_id);
        let job = KeyId::new(&scope.job_id);
        if self.storage.get(&key)?.is_some()
            || self.storage.get(&job)?.is_some()
            || self.live_provider(&key).is_some()
            || self.live_provider(&job).is_some()
        {
            return Err(denied());
        }
        let parent = KeyId::new(&scope.parent_id);
        if self.live_provider(&parent).is_some()
            || self.live_provider(&KeyId::new(&scope.domain_id)).is_some()
        {
            return Err(denied());
        }
        let meta = self.get(&parent).await?;
        if meta.key_type != KeyType::KeyEncrypting
            || meta.state != KeyState::Active
            || meta.retirement.is_some()
            || self.resolve_domain_for_key(&parent).await?.as_str() != scope.domain_id
        {
            return Err(denied());
        }
        self.audit_health().map_err(|_| denied())?;
        Ok(())
    }

    async fn import_wrapped_version(
        &self,
        id: &KeyId,
        parent: &KeyId,
        bytes: &[u8],
    ) -> Result<KeyVersion, KeystoreError> {
        let (material, wrapping_key_id, wrapping_key_version) = self
            .wrap_secret_key_for(id, 1, Some(parent), bytes)
            .await
            .map_err(|_| denied())?;
        // Never allow development plaintext fallback or external live custody.
        if !matches!(&material, SecretKeyMaterial::CitadelWrapped(_)) {
            return Err(denied());
        }
        Ok(KeyVersion {
            disabled: false,
            record_suite: None,
            mac_algorithm: None,
            version: 1,
            created_at: Timestamp::now(),
            public_key_hex: String::new(),
            wrap_nonce_hex: Self::extract_wrap_nonce(&material),
            wrapping_mode: self.device_wrapping_mode(&material),
            secret_key_material: material,
            wrapping_key_id,
            wrapping_key_version,
        })
    }

    /// Prepare a software recipient. Caller supplies freshly authorized immutable
    /// scope; this does not authenticate a principal or reserve a catalog identity.
    pub async fn prepare_native_aes_import(
        &self,
        scope: ImportScope,
        expires_unix: i64,
    ) -> Result<ImportRecipient, KeystoreError> {
        let now = Timestamp::now().as_second();
        if expires_unix <= now || expires_unix > now.saturating_add(604800) {
            return Err(denied());
        }
        self.import_scope_available(&scope).await?;
        let parent_binding = self.native_import_parent_binding(&scope).await?;
        let (public_hex, private) = Self::rsa_oaep_material().await?;
        self.import_scope_available(&scope).await?;
        if Timestamp::now().as_second() >= expires_unix {
            return Err(denied());
        }
        let credential = self
            .import_wrapped_version(
                &KeyId::new(&scope.job_id),
                &KeyId::new(&scope.parent_id),
                &private,
            )
            .await?;
        if self.native_import_parent_binding(&scope).await? != parent_binding {
            return Err(denied());
        }
        let descriptor = Descriptor {
            format: FORMAT.into(),
            suite: SUITE.into(),
            job_id: scope.job_id.clone(),
            key_id: scope.key_id.clone(),
            parent_id: scope.parent_id.clone(),
            domain_id: scope.domain_id.clone(),
            issuer_id: scope.issuer_id.clone(),
            algorithm: "aes-256-gcm".into(),
            protection: "software".into(),
            expires_unix,
            public_key: STANDARD.encode(hex::decode(public_hex).map_err(|_| denied())?),
        };
        Ok(ImportRecipient {
            scope,
            descriptor: serde_json::to_vec(&descriptor).map_err(|_| denied())?,
            expires_unix,
            credential: Some(credential),
            staged: None,
            cancelled: false,
            parent_binding,
        })
    }

    /// Accept only encrypted customer packets; raw AES bytes never cross this API.
    /// Exact retries return the same stage, including after serialization/reopen.
    /// Persist the mutated record atomically; publication needs a separate audited
    /// transaction with current authorization, cancellation and retirement checks.
    pub async fn stage_native_aes_import(
        &self,
        job: &mut ImportRecipient,
        current_scope: &ImportScope,
        packet: &[u8],
    ) -> Result<ImportStage, KeystoreError> {
        if packet.len() > 2048
            || job.descriptor.len() > 8192
            || &job.scope != current_scope
            || job.cancelled
            || Timestamp::now().as_second() >= job.expires_unix
        {
            return Err(denied());
        }
        let _permit = RECIPIENT_JOBS.acquire().await.map_err(|_| denied())?;
        self.import_scope_available(current_scope).await?;
        self.check_native_import_parent(job).await?;
        let descriptor: Descriptor =
            serde_json::from_slice(&job.descriptor).map_err(|_| denied())?;
        if descriptor.format != FORMAT
            || descriptor.suite != SUITE
            || descriptor.algorithm != "aes-256-gcm"
            || descriptor.protection != "software"
            || descriptor.job_id != job.scope.job_id
            || descriptor.key_id != job.scope.key_id
            || descriptor.parent_id != job.scope.parent_id
            || descriptor.domain_id != job.scope.domain_id
            || descriptor.issuer_id != job.scope.issuer_id
            || descriptor.expires_unix != job.expires_unix
            || Timestamp::now().as_second() >= job.expires_unix
        {
            return Err(denied());
        }
        let parsed: Packet = serde_json::from_slice(packet).map_err(|_| denied())?;
        if parsed.format != FORMAT
            || parsed.job_id != job.scope.job_id
            || parsed.descriptor_sha256 != hex::encode(Sha256::digest(&job.descriptor))
            || parsed.wrapped.len() != 568
        {
            return Err(denied());
        }
        let ciphertext = STANDARD.decode(&parsed.wrapped).map_err(|_| denied())?;
        if ciphertext.len() != 424 {
            return Err(denied());
        }
        let digest = hex::encode(Sha256::digest(&ciphertext));
        if let Some(stage) = &job.staged {
            if stage.packet_sha256 != digest {
                return Err(denied());
            }
            return Ok(stage.clone());
        }
        let credential = job.credential.as_ref().ok_or_else(denied)?;
        let private = self
            .unwrap_key_version(&KeyId::new(&job.scope.job_id), credential, 0)
            .await
            .map_err(|_| denied())?;
        let key = PrivateDecryptingKey::from_pkcs8(&private).map_err(|_| denied())?;
        let public: PublicKeyX509Der = key.public_key().as_der().map_err(|_| denied())?;
        if key.key_size_bits() != 3072 || STANDARD.encode(public.as_ref()) != descriptor.public_key
        {
            return Err(denied());
        }
        let key = OaepPrivateDecryptingKey::new(key).map_err(|_| denied())?;
        let mut wrapping_key = Zeroizing::new(vec![0; key.min_output_size()]);
        let label = transport_label(&job.descriptor);
        let wrapping_key = key
            .decrypt(
                &OAEP_SHA256_MGF1SHA256,
                &ciphertext[..384],
                &mut wrapping_key,
                Some(&label),
            )
            .map_err(|_| denied())?;
        if wrapping_key.len() != 32 {
            return Err(denied());
        }
        let mut material = Zeroizing::new(vec![0; 40]);
        let material = AesKek::new(&AES_256, wrapping_key)
            .map_err(|_| denied())?
            .unwrap_with_padding(&ciphertext[384..], &mut material)
            .map_err(|_| denied())?;
        if material.len() != 32 {
            return Err(denied());
        }
        self.import_scope_available(current_scope).await?;
        if Timestamp::now().as_second() >= job.expires_unix {
            return Err(denied());
        }
        let version = self
            .import_wrapped_version(
                &KeyId::new(&job.scope.key_id),
                &KeyId::new(&job.scope.parent_id),
                material,
            )
            .await?;
        self.import_scope_available(current_scope).await?;
        if Timestamp::now().as_second() >= job.expires_unix {
            return Err(denied());
        }
        let stage = ImportStage {
            packet_sha256: digest,
            version,
        };
        self.check_native_import_parent(job).await?;
        job.staged = Some(stage.clone());
        // Retain only hierarchy-wrapped AES material after acceptance.
        job.credential = None;
        Ok(stage)
    }
}

#[cfg(test)]
#[path = "native_import_tests.rs"]
mod tests;
