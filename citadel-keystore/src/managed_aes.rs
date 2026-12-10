//! Managed AES-256-GCM with service nonces and authenticated native identity.
use super::*;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use citadel_core::SymmetricRequest;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};

const MAX_PLAINTEXT: usize = 512 * 1024;
const MAX_AAD: usize = 64 * 1024;
const MAX_ENCRYPTIONS: u64 = 1u64 << 32;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum ManagedAesFormat {
    #[serde(rename = "citadel-managed-aes256gcm-v1")]
    V1,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedAesBlob {
    pub format: ManagedAesFormat,
    pub key_id: String,
    pub key_version: u32,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl ManagedAesBlob {
    pub const MAX_PLAINTEXT_BYTES: usize = MAX_PLAINTEXT;
    pub const MAX_AAD_BYTES: usize = MAX_AAD;
    pub const MAX_ENCRYPTIONS: u64 = MAX_ENCRYPTIONS;
}

fn bound_aad(id: &KeyId, domain: &KeyId, version: u32, aad: &[u8]) -> Vec<u8> {
    let mut bound = b"\xffcitadel-managed-aes256gcm-v1".to_vec();
    for value in [id.as_str().as_bytes(), domain.as_str().as_bytes()] {
        bound.extend_from_slice(&(value.len() as u64).to_be_bytes());
        bound.extend_from_slice(value);
    }
    bound.extend_from_slice(&version.to_be_bytes());
    bound.extend_from_slice(&(aad.len() as u64).to_be_bytes());
    bound.extend_from_slice(aad);
    bound
}

fn seal(
    key: &[u8],
    nonce: [u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| KeystoreError::StorageError("invalid AES key".into()))?
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| KeystoreError::EnvelopeError("AES encryption unavailable".into()))
}

impl Keystore {
    async fn managed_aes_key(
        &self,
        authz: &citadel_core::AuthorizedContext,
        id: &KeyId,
        version: Option<u32>,
    ) -> Result<(KeyMetadata, KeyVersion, Zeroizing<Vec<u8>>, KeyId), KeystoreError> {
        self.audit_health()
            .map_err(|e| KeystoreError::StorageError(e.to_string()))?;
        self.enforce_authorized_domain(authz.domain(), id)
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        let meta = self.get(id).await?;
        if meta.key_type != KeyType::Symmetric || meta.state != KeyState::Active {
            return Err(KeystoreError::PolicyViolation("AES key unavailable".into()));
        }
        let policy = self.effective_policy_for(&meta);
        if meta.policy_id.is_some() && policy.is_none() {
            return Err(KeystoreError::PolicyViolation(
                "AES policy unavailable".into(),
            ));
        }
        if let Some(policy) = policy {
            if !policy.applies_to.contains(&KeyType::Symmetric) {
                return Err(KeystoreError::PolicyViolation(
                    "AES policy purpose mismatch".into(),
                ));
            }
            let verdict = policy::evaluate(&policy, &meta);
            if matches!(verdict, policy::PolicyVerdict::Expired { .. })
                || (version.is_none()
                    && matches!(verdict, policy::PolicyVerdict::RotationNeeded { .. }))
            {
                return Err(KeystoreError::PolicyViolation(
                    "AES policy denied operation".into(),
                ));
            }
        }
        let selected = meta
            .get_version(version.unwrap_or(meta.current_version))
            .ok_or_else(|| KeystoreError::PolicyViolation("AES version unavailable".into()))?
            .clone();
        if selected.disabled
            || selected.is_destroyed()
            || !selected.public_key_hex.is_empty()
            || selected.record_suite.is_some()
            || selected.mac_algorithm.is_some()
        {
            return Err(KeystoreError::PolicyViolation(
                "AES version unavailable".into(),
            ));
        }
        let domain = self
            .resolve_domain_for_key(id)
            .await
            .map_err(|_| KeystoreError::StorageError("AES domain unavailable".into()))?;
        let secret = self
            .unwrap_key_version(id, &selected, 0)
            .await
            .map_err(|_| KeystoreError::StorageError("AES custody unavailable".into()))?;
        if secret.len() != 32 {
            return Err(KeystoreError::StorageError(
                "invalid AES key material".into(),
            ));
        }
        Ok((meta, selected, secret, domain))
    }

    pub async fn managed_aes_encrypt_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<ManagedAesBlob, KeystoreError> {
        self.validate_authz(authz)
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        authz
            .require_managed_aes_for(authz.key_id(), SymmetricRequest::Encrypt { plaintext, aad })
            .map_err(KeystoreError::PolicyViolation)?;
        if plaintext.len() > MAX_PLAINTEXT || aad.len() > MAX_AAD {
            return Err(KeystoreError::PolicyViolation(
                "AES input limit exceeded".into(),
            ));
        }
        let id = KeyId::new(authz.key_id());
        let _guard = self.lock_mutation(&id).await;
        self.check_execution_freshness(Some(authz))
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        let (mut meta, version, secret, domain) = self.managed_aes_key(authz, &id, None).await?;
        self.check_execution_freshness(Some(authz))
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        let mut nonce = [0u8; 12];
        rand_core::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| KeystoreError::StorageError("AES nonce entropy unavailable".into()))?;
        // Reserve the invocation durably before AES-GCM executes. A storage
        // error cannot allow uncounted GCM invocations. A later failure may burn
        // a reservation, which is conservative for the random-IV limit.
        let limit = self
            .effective_policy_for(&meta)
            .and_then(|policy| policy.max_usage_count)
            .unwrap_or(MAX_ENCRYPTIONS)
            .min(MAX_ENCRYPTIONS);
        meta.usage_count = self
            .storage
            .reserve_managed_aes_usage(&id, meta.usage_count, limit)?
            .ok_or_else(|| KeystoreError::PolicyViolation("AES usage exhausted".into()))?;
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta)?;
        let ciphertext = seal(
            &secret,
            nonce,
            plaintext,
            &bound_aad(&id, &domain, version.version, aad),
        )?;
        self.record_required_operation(AuditEvent::key_event(
            &id,
            meta.key_type,
            meta.state,
            AuditAction::ManagedAesPerformed {
                key_version: version.version,
                decryption: false,
                plaintext_bytes: plaintext.len(),
            },
        ))?;
        Ok(ManagedAesBlob {
            format: ManagedAesFormat::V1,
            key_id: id.to_string(),
            key_version: version.version,
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ciphertext),
        })
    }

    pub async fn managed_aes_decrypt_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        blob: &ManagedAesBlob,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
        self.managed_aes_decrypt(authz, blob, aad)
            .await
            .map_err(|_| DecryptError("operation failed".into()))
    }

    async fn managed_aes_decrypt(
        &self,
        authz: &citadel_core::AuthorizedContext,
        blob: &ManagedAesBlob,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        self.validate_authz(authz)
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        if blob.key_id != authz.key_id()
            || blob.key_version == 0
            || aad.len() > MAX_AAD
            || blob.nonce_hex.len() != 24
            || blob.ciphertext_hex.len() > (MAX_PLAINTEXT + 16) * 2
        {
            return Err(KeystoreError::PolicyViolation("invalid AES request".into()));
        }
        let nonce: [u8; 12] = hex::decode(&blob.nonce_hex)
            .map_err(|_| KeystoreError::EnvelopeError("invalid nonce".into()))?
            .try_into()
            .map_err(|_| KeystoreError::EnvelopeError("invalid nonce".into()))?;
        let ciphertext = hex::decode(&blob.ciphertext_hex)
            .map_err(|_| KeystoreError::EnvelopeError("invalid ciphertext".into()))?;
        authz
            .require_managed_aes_for(
                authz.key_id(),
                SymmetricRequest::Decrypt {
                    version: blob.key_version,
                    nonce: &nonce,
                    ciphertext: &ciphertext,
                    aad,
                },
            )
            .map_err(KeystoreError::PolicyViolation)?;
        let id = KeyId::new(authz.key_id());
        let _guard = self.lock_mutation(&id).await;
        self.check_execution_freshness(Some(authz))
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        let (meta, version, secret, domain) = self
            .managed_aes_key(authz, &id, Some(blob.key_version))
            .await?;
        self.check_execution_freshness(Some(authz))
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        let plaintext = Zeroizing::new(
            Aes256Gcm::new_from_slice(&secret)
                .map_err(|_| KeystoreError::StorageError("invalid AES key".into()))?
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: &bound_aad(&id, &domain, version.version, aad),
                    },
                )
                .map_err(|_| KeystoreError::EnvelopeError("AES authentication failed".into()))?,
        );
        self.record_required_operation(AuditEvent::key_event(
            &id,
            meta.key_type,
            meta.state,
            AuditAction::ManagedAesPerformed {
                key_version: version.version,
                decryption: true,
                plaintext_bytes: plaintext.len(),
            },
        ))?;
        Ok(plaintext)
    }
}

#[cfg(test)]
#[path = "managed_aes_tests.rs"]
mod tests;
