//! HMAC SHA-2 keys use the native wrapping, versioning and authorization boundaries.
use super::*;
use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use rand_core::RngCore;
use sha2::{Sha224, Sha384, Sha512};

/// Only computed tags or verification decisions can leave the MAC boundary.
#[derive(Debug)]
pub enum MacOutput {
    Tag {
        version: u32,
        algorithm: MacAlgorithm,
        tag: Vec<u8>,
    },
    Verification {
        version: u32,
        algorithm: MacAlgorithm,
        valid: bool,
    },
}

fn compute<M: Mac + KeyInit>(
    secret: &[u8],
    message: &[u8],
    version: u32,
    algorithm: MacAlgorithm,
    verification: Option<(u32, &[u8])>,
) -> Result<MacOutput, KeystoreError> {
    let mut mac = <M as Mac>::new_from_slice(secret)
        .map_err(|_| KeystoreError::StorageError("invalid MAC key material".into()))?;
    mac.update(message);
    Ok(match verification {
        None => MacOutput::Tag {
            version,
            algorithm,
            tag: mac.finalize().into_bytes().to_vec(),
        },
        Some((_, tag)) => MacOutput::Verification {
            version,
            algorithm,
            valid: mac.verify_slice(tag).is_ok(),
        },
    })
}

impl Keystore {
    pub(super) fn random_secret_bytes(bytes: usize) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        let mut key = Zeroizing::new(vec![0; bytes]);
        rand_core::OsRng
            .try_fill_bytes(key.as_mut_slice())
            .map_err(|_| KeystoreError::StorageError("key entropy unavailable".into()))?;
        Ok(key)
    }

    pub(super) fn mac_algorithm_for(meta: &KeyMetadata) -> Result<MacAlgorithm, KeystoreError> {
        let algorithm = meta
            .current_key_version()
            .ok_or_else(|| KeystoreError::StorageError("MAC primary unavailable".into()))?
            .mac_algorithm
            .unwrap_or_default();
        if meta.key_type != KeyType::Mac
            || meta.versions.iter().any(|v| {
                v.mac_algorithm.unwrap_or_default() != algorithm
                    || v.record_suite.is_some()
                    || !v.public_key_hex.is_empty()
            })
        {
            return Err(KeystoreError::StorageError(
                "inconsistent MAC algorithm history".into(),
            ));
        }
        Ok(algorithm)
    }

    /// A signing request uses the current primary. Verification names an exact
    /// historical version and candidate tag. Authorization binds every input.
    pub async fn mac_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        message: &[u8],
        verification: Option<(u32, &[u8])>,
    ) -> Result<MacOutput, KeystoreError> {
        self.validate_authz(authz)
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        authz
            .require_mac_for(authz.key_id(), message, verification)
            .map_err(KeystoreError::PolicyViolation)?;
        let id = KeyId::new(authz.key_id());
        let _guard = self.lock_mutation(&id).await;
        self.check_execution_freshness(Some(authz))
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        self.audit_health()
            .map_err(|e| KeystoreError::StorageError(e.to_string()))?;
        self.enforce_authorized_domain(authz.domain(), &id)
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        if message.len() > 512 * 1024
            || verification.is_some_and(|(v, tag)| v == 0 || ![28, 32, 48, 64].contains(&tag.len()))
        {
            return Err(KeystoreError::PolicyViolation("invalid MAC request".into()));
        }
        let mut meta = self.get(&id).await?;
        if meta.key_type != KeyType::Mac
            || !matches!(meta.state, KeyState::Active | KeyState::Rotated)
            || (verification.is_none() && meta.state != KeyState::Active)
        {
            return Err(KeystoreError::PolicyViolation("MAC key unavailable".into()));
        }
        let algorithm = Self::mac_algorithm_for(&meta)?;
        let effective = self.effective_policy_for(&meta);
        if meta.policy_id.is_some() && effective.is_none() {
            return Err(KeystoreError::PolicyViolation(
                "MAC policy unavailable".into(),
            ));
        }
        if let Some(policy) = effective {
            let verdict = policy::evaluate(&policy, &meta);
            if matches!(
                verdict,
                policy::PolicyVerdict::Expired { .. }
                    | policy::PolicyVerdict::UsageLimitExceeded { .. }
            ) || (verification.is_none()
                && matches!(verdict, policy::PolicyVerdict::RotationNeeded { .. }))
            {
                return Err(KeystoreError::PolicyViolation("MAC key unavailable".into()));
            }
        }
        let version = verification.map_or(meta.current_version, |(version, _)| version);
        let key = meta
            .get_version(version)
            .ok_or_else(|| KeystoreError::PolicyViolation("MAC key unavailable".into()))?;
        if key.disabled
            || key.is_destroyed()
            || !key.public_key_hex.is_empty()
            || key.record_suite.is_some()
        {
            return Err(KeystoreError::PolicyViolation("MAC key unavailable".into()));
        }
        let secret = self
            .unwrap_key_version(&id, key, 0)
            .await
            .map_err(|_| KeystoreError::StorageError("MAC custody unavailable".into()))?;
        if secret.len() != algorithm.bytes() {
            return Err(KeystoreError::StorageError(
                "invalid MAC key material".into(),
            ));
        }
        self.check_execution_freshness(Some(authz))
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        let output = match algorithm {
            MacAlgorithm::Sha224 => {
                compute::<Hmac<Sha224>>(&secret, message, version, algorithm, verification)
            }
            MacAlgorithm::Sha256 => {
                compute::<Hmac<Sha256>>(&secret, message, version, algorithm, verification)
            }
            MacAlgorithm::Sha384 => {
                compute::<Hmac<Sha384>>(&secret, message, version, algorithm, verification)
            }
            MacAlgorithm::Sha512 => {
                compute::<Hmac<Sha512>>(&secret, message, version, algorithm, verification)
            }
        }?;
        let valid = match &output {
            MacOutput::Verification { valid, .. } => Some(*valid),
            _ => None,
        };
        meta.usage_count = meta
            .usage_count
            .checked_add(1)
            .ok_or_else(|| KeystoreError::PolicyViolation("MAC usage exhausted".into()))?;
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta)?;
        self.record_required_operation(AuditEvent::key_event(
            &id,
            meta.key_type,
            meta.state,
            AuditAction::MacPerformed {
                key_version: version,
                payload_bytes: message.len(),
                verification: verification.is_some(),
                valid,
            },
        ))?;
        Ok(output)
    }
}

#[cfg(test)]
#[path = "mac_tests.rs"]
mod tests;
