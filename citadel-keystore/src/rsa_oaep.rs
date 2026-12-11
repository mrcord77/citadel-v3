//! Software RSA3072 OAEP/SHA256 with MGF1-SHA256 and an empty label.
use super::*;
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rsa::{
    KeySize, OaepPrivateDecryptingKey, PrivateDecryptingKey, PublicEncryptingKey,
    OAEP_SHA256_MGF1SHA256,
};

pub const ALGORITHM: &str = "rsa-decrypt-oaep-3072-sha256";
pub const CIPHERTEXT_BYTES: usize = 384;
pub const MAX_PLAINTEXT_BYTES: usize = 318;
static GENERATION_JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
static DECRYPTION_JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

pub fn valid_public_der(der: &[u8]) -> bool {
    der.len() <= 1024
        && PublicEncryptingKey::from_der(der).is_ok_and(|key| key.key_size_bits() == 3072)
}

fn decrypt_oaep(key: PrivateDecryptingKey, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
    let key = OaepPrivateDecryptingKey::new(key).map_err(|_| ())?;
    let mut output = Zeroizing::new(vec![0u8; key.min_output_size()]);
    let length = key
        .decrypt(&OAEP_SHA256_MGF1SHA256, ciphertext, &mut output, None)
        .map_err(|_| ())?
        .len();
    output.truncate(length);
    Ok(output)
}

impl Keystore {
    pub(super) async fn rsa_oaep_material() -> Result<(String, Zeroizing<Vec<u8>>), KeystoreError> {
        let permit = GENERATION_JOBS
            .acquire()
            .await
            .map_err(|_| KeystoreError::StorageError("RSA generation unavailable".into()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let key = PrivateDecryptingKey::generate(KeySize::Rsa3072)
                .map_err(|_| KeystoreError::StorageError("RSA generation failed".into()))?;
            let public: PublicKeyX509Der = key
                .public_key()
                .as_der()
                .map_err(|_| KeystoreError::StorageError("RSA public encoding failed".into()))?;
            let private: Pkcs8V1Der = key
                .as_der()
                .map_err(|_| KeystoreError::StorageError("RSA private encoding failed".into()))?;
            Ok((
                hex::encode(public.as_ref()),
                Zeroizing::new(private.as_ref().to_vec()),
            ))
        })
        .await
        .map_err(|_| KeystoreError::StorageError("RSA generation worker failed".into()))?
    }

    pub async fn rsa_oaep_decrypt_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        version: u32,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
        self.rsa_oaep_decrypt(authz, version, ciphertext)
            .await
            .map_err(|_| DecryptError("operation failed".into()))
    }

    async fn rsa_oaep_decrypt(
        &self,
        authz: &citadel_core::AuthorizedContext,
        version: u32,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        self.validate_authz(authz)
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        authz
            .require_rsa_oaep_for(authz.key_id(), version, ciphertext)
            .map_err(KeystoreError::PolicyViolation)?;
        if version == 0 || ciphertext.len() != CIPHERTEXT_BYTES {
            return Err(KeystoreError::PolicyViolation(
                "invalid RSA-OAEP request".into(),
            ));
        }
        let _permit = DECRYPTION_JOBS
            .acquire()
            .await
            .map_err(|_| KeystoreError::StorageError("RSA decrypt unavailable".into()))?;
        let id = KeyId::new(authz.key_id());
        let _guard = self.lock_mutation(&id).await;
        self.check_execution_freshness(Some(authz))
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        self.enforce_authorized_domain(authz.domain(), &id)
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        self.audit_health()
            .map_err(|e| KeystoreError::StorageError(e.to_string()))?;
        let mut meta = self.get(&id).await?;
        if meta.key_type != KeyType::RsaOaep3072Sha256 || !meta.state.can_decrypt() {
            return Err(KeystoreError::PolicyViolation(
                "RSA decryption key unavailable".into(),
            ));
        }
        let policy = self.effective_policy_for(&meta);
        if meta.policy_id.is_some() && policy.is_none() {
            return Err(KeystoreError::PolicyViolation(
                "RSA policy unavailable".into(),
            ));
        }
        if let Some(policy) = policy {
            if !policy.applies_to.contains(&KeyType::RsaOaep3072Sha256)
                || matches!(
                    policy::evaluate(&policy, &meta),
                    policy::PolicyVerdict::Expired { .. }
                        | policy::PolicyVerdict::UsageLimitExceeded { .. }
                )
            {
                return Err(KeystoreError::PolicyViolation("RSA policy denied".into()));
            }
        }
        let selected = meta
            .get_version(version)
            .ok_or_else(|| KeystoreError::PolicyViolation("RSA version unavailable".into()))?;
        if selected.disabled
            || selected.is_destroyed()
            || !valid_public_der(
                &hex::decode(&selected.public_key_hex)
                    .map_err(|_| KeystoreError::StorageError("invalid RSA public key".into()))?,
            )
        {
            return Err(KeystoreError::PolicyViolation(
                "RSA version unavailable".into(),
            ));
        }
        let private = self
            .unwrap_key_version(&id, selected, 0)
            .await
            .map_err(KeystoreError::StorageError)?;
        if private.len() > 8192 {
            return Err(KeystoreError::StorageError(
                "invalid RSA key material".into(),
            ));
        }
        let key = PrivateDecryptingKey::from_pkcs8(&private)
            .map_err(|_| KeystoreError::StorageError("invalid RSA key material".into()))?;
        if key.key_size_bits() != 3072 {
            return Err(KeystoreError::StorageError(
                "incorrect RSA parameters".into(),
            ));
        }
        let derived_public: PublicKeyX509Der = key
            .public_key()
            .as_der()
            .map_err(|_| KeystoreError::StorageError("invalid RSA public key".into()))?;
        if hex::encode(derived_public.as_ref()) != selected.public_key_hex {
            return Err(KeystoreError::StorageError(
                "RSA key metadata mismatch".into(),
            ));
        }
        self.check_execution_freshness(Some(authz))
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        let plaintext = decrypt_oaep(key, ciphertext)
            .map_err(|_| KeystoreError::EnvelopeError("RSA decryption rejected".into()))?;
        meta.usage_count = meta
            .usage_count
            .checked_add(1)
            .ok_or_else(|| KeystoreError::PolicyViolation("RSA usage exhausted".into()))?;
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta)?;
        self.record_required_operation(AuditEvent::key_event(
            &id,
            meta.key_type,
            meta.state,
            AuditAction::RsaOaepPerformed {
                key_version: version,
                plaintext_bytes: plaintext.len(),
            },
        ))?;
        Ok(plaintext)
    }
}

#[cfg(test)]
#[path = "rsa_oaep_tests.rs"]
mod tests;
