//! Standard raw AES-GCM with explicit versions and service-generated IVs.
use super::*;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes128Gcm, Aes256Gcm, Nonce,
};
use citadel_core::RawGcmRequest;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RawGcmAlgorithm {
    #[serde(rename = "aes128-gcm")]
    Aes128,
    #[serde(rename = "aes256-gcm")]
    Aes256,
}

impl RawGcmAlgorithm {
    pub fn key_bytes(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 => 32,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128 => "aes128-gcm",
            Self::Aes256 => "aes256-gcm",
        }
    }
}

impl KeyType {
    pub fn raw_gcm_algorithm(self) -> Option<RawGcmAlgorithm> {
        match self {
            Self::RawAes128Gcm => Some(RawGcmAlgorithm::Aes128),
            Self::RawAes256Gcm => Some(RawGcmAlgorithm::Aes256),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawGcmBlob {
    pub algorithm: RawGcmAlgorithm,
    pub key_id: String,
    pub key_version: u32,
    pub iv_hex: String,
    pub ciphertext_hex: String,
    pub tag_hex: String,
}

impl RawGcmBlob {
    pub const MAX_PLAINTEXT_BYTES: usize = 64 * 1024;
    pub const MAX_AAD_BYTES: usize = 64 * 1024;
    pub const MAX_ENCRYPTIONS: u64 = 1u64 << 32;
}

fn seal(
    algorithm: RawGcmAlgorithm,
    key: &[u8],
    iv: [u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    match algorithm {
        RawGcmAlgorithm::Aes128 => Aes128Gcm::new_from_slice(key)
            .map_err(|_| KeystoreError::StorageError("invalid raw GCM key".into()))?
            .encrypt(&Nonce::from(iv), payload),
        RawGcmAlgorithm::Aes256 => Aes256Gcm::new_from_slice(key)
            .map_err(|_| KeystoreError::StorageError("invalid raw GCM key".into()))?
            .encrypt(&Nonce::from(iv), payload),
    }
    .map_err(|_| KeystoreError::EnvelopeError("raw GCM encryption unavailable".into()))
}

fn open(
    algorithm: RawGcmAlgorithm,
    key: &[u8],
    iv: [u8; 12],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let payload = Payload {
        msg: ciphertext_and_tag,
        aad,
    };
    let plaintext = match algorithm {
        RawGcmAlgorithm::Aes128 => Aes128Gcm::new_from_slice(key)
            .map_err(|_| KeystoreError::StorageError("invalid raw GCM key".into()))?
            .decrypt(&Nonce::from(iv), payload),
        RawGcmAlgorithm::Aes256 => Aes256Gcm::new_from_slice(key)
            .map_err(|_| KeystoreError::StorageError("invalid raw GCM key".into()))?
            .decrypt(&Nonce::from(iv), payload),
    }
    .map_err(|_| KeystoreError::EnvelopeError("raw GCM authentication failed".into()))?;
    Ok(Zeroizing::new(plaintext))
}

impl Keystore {
    async fn raw_gcm_key(
        &self,
        authz: &citadel_core::AuthorizedContext,
        id: &KeyId,
        version: u32,
        encrypting: bool,
    ) -> Result<(KeyMetadata, KeyVersion, Zeroizing<Vec<u8>>, RawGcmAlgorithm), KeystoreError> {
        self.audit_health()
            .map_err(|e| KeystoreError::StorageError(e.to_string()))?;
        self.enforce_authorized_domain(authz.domain(), id)
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        let meta = self.get(id).await?;
        let algorithm = meta
            .key_type
            .raw_gcm_algorithm()
            .ok_or_else(|| KeystoreError::PolicyViolation("raw GCM purpose required".into()))?;
        if meta.state != KeyState::Active || version == 0 {
            return Err(KeystoreError::PolicyViolation(
                "raw GCM key unavailable".into(),
            ));
        }
        let policy = self.effective_policy_for(&meta);
        if meta.policy_id.is_some() && policy.is_none() {
            return Err(KeystoreError::PolicyViolation(
                "raw GCM policy unavailable".into(),
            ));
        }
        if let Some(policy) = policy {
            let verdict = policy::evaluate(&policy, &meta);
            if !policy.applies_to.contains(&meta.key_type)
                || matches!(verdict, policy::PolicyVerdict::Expired { .. })
                || (encrypting && matches!(verdict, policy::PolicyVerdict::RotationNeeded { .. }))
            {
                return Err(KeystoreError::PolicyViolation(
                    "raw GCM policy denied operation".into(),
                ));
            }
        }
        let selected = meta
            .get_version(version)
            .ok_or_else(|| KeystoreError::PolicyViolation("raw GCM version unavailable".into()))?
            .clone();
        if selected.disabled
            || selected.is_destroyed()
            || !selected.public_key_hex.is_empty()
            || selected.record_suite.is_some()
            || selected.mac_algorithm.is_some()
        {
            return Err(KeystoreError::PolicyViolation(
                "raw GCM version unavailable".into(),
            ));
        }
        let secret = self
            .unwrap_key_version(id, &selected, 0)
            .await
            .map_err(|_| KeystoreError::StorageError("raw GCM custody unavailable".into()))?;
        if secret.len() != algorithm.key_bytes() {
            return Err(KeystoreError::StorageError(
                "invalid raw GCM key material".into(),
            ));
        }
        Ok((meta, selected, secret, algorithm))
    }

    async fn raw_gcm_execution_window(
        &self,
        authz: &citadel_core::AuthorizedContext,
    ) -> Result<(), KeystoreError> {
        let enforcer = self
            .enforcer
            .as_ref()
            .ok_or_else(|| KeystoreError::PolicyViolation("raw GCM enforcer unavailable".into()))?;
        authz
            .validate_execution_window(&*enforcer.read().await)
            .map_err(KeystoreError::PolicyViolation)
    }

    pub async fn raw_gcm_encrypt_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        version: u32,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<RawGcmBlob, KeystoreError> {
        self.validate_authz(authz)
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        authz
            .require_raw_gcm_for(
                authz.key_id(),
                RawGcmRequest::Encrypt {
                    version,
                    plaintext,
                    aad,
                },
            )
            .map_err(KeystoreError::PolicyViolation)?;
        if plaintext.len() > RawGcmBlob::MAX_PLAINTEXT_BYTES
            || aad.len() > RawGcmBlob::MAX_AAD_BYTES
        {
            return Err(KeystoreError::PolicyViolation(
                "raw GCM input limit exceeded".into(),
            ));
        }
        let id = KeyId::new(authz.key_id());
        let _guard = self.lock_mutation(&id).await;
        let (mut meta, selected, secret, algorithm) =
            self.raw_gcm_key(authz, &id, version, true).await?;
        self.raw_gcm_execution_window(authz).await?;
        let mut iv = [0u8; 12];
        rand_core::OsRng
            .try_fill_bytes(&mut iv)
            .map_err(|_| KeystoreError::StorageError("raw GCM IV entropy unavailable".into()))?;
        let limit = self
            .effective_policy_for(&meta)
            .and_then(|p| p.max_usage_count)
            .unwrap_or(RawGcmBlob::MAX_ENCRYPTIONS)
            .min(RawGcmBlob::MAX_ENCRYPTIONS);
        meta.usage_count = self
            .storage
            .reserve_managed_aes_usage(&id, meta.usage_count, limit)?
            .ok_or_else(|| KeystoreError::PolicyViolation("raw GCM usage exhausted".into()))?;
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta)?;
        self.raw_gcm_execution_window(authz).await?;
        let mut encrypted = seal(algorithm, &secret, iv, plaintext, aad)?;
        let tag = encrypted.split_off(encrypted.len() - 16);
        self.record_required_operation(AuditEvent::key_event(
            &id,
            meta.key_type,
            meta.state,
            AuditAction::RawGcmPerformed {
                key_version: selected.version,
                decryption: false,
                plaintext_bytes: plaintext.len(),
            },
        ))?;
        Ok(RawGcmBlob {
            algorithm,
            key_id: id.to_string(),
            key_version: selected.version,
            iv_hex: hex::encode(iv),
            ciphertext_hex: hex::encode(encrypted),
            tag_hex: hex::encode(tag),
        })
    }

    pub async fn raw_gcm_decrypt_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        blob: &RawGcmBlob,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
        self.raw_gcm_decrypt(authz, blob, aad)
            .await
            .map_err(|_| DecryptError("operation failed".into()))
    }

    async fn raw_gcm_decrypt(
        &self,
        authz: &citadel_core::AuthorizedContext,
        blob: &RawGcmBlob,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        self.validate_authz(authz)
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        if blob.key_id != authz.key_id()
            || blob.iv_hex.len() != 24
            || blob.tag_hex.len() != 32
            || blob.ciphertext_hex.len() > RawGcmBlob::MAX_PLAINTEXT_BYTES * 2
            || aad.len() > RawGcmBlob::MAX_AAD_BYTES
        {
            return Err(KeystoreError::PolicyViolation(
                "invalid raw GCM request".into(),
            ));
        }
        let iv: [u8; 12] = hex::decode(&blob.iv_hex)
            .map_err(|_| KeystoreError::PolicyViolation("invalid IV".into()))?
            .try_into()
            .map_err(|_| KeystoreError::PolicyViolation("invalid IV".into()))?;
        let mut ciphertext = hex::decode(&blob.ciphertext_hex)
            .map_err(|_| KeystoreError::PolicyViolation("invalid ciphertext".into()))?;
        let tag = hex::decode(&blob.tag_hex)
            .map_err(|_| KeystoreError::PolicyViolation("invalid tag".into()))?;
        authz
            .require_raw_gcm_for(
                authz.key_id(),
                RawGcmRequest::Decrypt {
                    version: blob.key_version,
                    algorithm: blob.algorithm.name(),
                    iv: &iv,
                    ciphertext: &ciphertext,
                    tag: &tag,
                    aad,
                },
            )
            .map_err(KeystoreError::PolicyViolation)?;
        let id = KeyId::new(authz.key_id());
        let _guard = self.lock_mutation(&id).await;
        let (meta, selected, secret, algorithm) = self
            .raw_gcm_key(authz, &id, blob.key_version, false)
            .await?;
        if algorithm != blob.algorithm {
            return Err(KeystoreError::PolicyViolation(
                "raw GCM algorithm mismatch".into(),
            ));
        }
        ciphertext.extend_from_slice(&tag);
        self.raw_gcm_execution_window(authz).await?;
        let plaintext = open(algorithm, &secret, iv, &ciphertext, aad)?;
        self.record_required_operation(AuditEvent::key_event(
            &id,
            meta.key_type,
            meta.state,
            AuditAction::RawGcmPerformed {
                key_version: selected.version,
                decryption: true,
                plaintext_bytes: plaintext.len(),
            },
        ))?;
        Ok(plaintext)
    }
}

#[cfg(test)]
#[path = "raw_gcm_tests.rs"]
mod tests;
