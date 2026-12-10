//! Bind raw GCM authorization to its version and exact operation inputs.
use super::*;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
pub enum RawGcmRequest<'a> {
    Encrypt {
        version: u32,
        plaintext: &'a [u8],
        aad: &'a [u8],
    },
    Decrypt {
        version: u32,
        algorithm: &'a str,
        iv: &'a [u8],
        ciphertext: &'a [u8],
        tag: &'a [u8],
        aad: &'a [u8],
    },
}

impl RawGcmRequest<'_> {
    fn hash(self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"citadel-raw-gcm-authorization-v1");
        let fields: Vec<&[u8]> = match self {
            Self::Encrypt {
                version,
                plaintext,
                aad,
            } => {
                hash.update([0]);
                hash.update(version.to_be_bytes());
                vec![plaintext, aad]
            }
            Self::Decrypt {
                version,
                algorithm,
                iv,
                ciphertext,
                tag,
                aad,
            } => {
                hash.update([1]);
                hash.update(version.to_be_bytes());
                vec![algorithm.as_bytes(), iv, ciphertext, tag, aad]
            }
        };
        for field in fields {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
        hash.finalize().into()
    }
}

impl StateEnforcer {
    pub fn authorize_raw_gcm(
        &self,
        key_id: &str,
        domain: Option<&str>,
        request: RawGcmRequest<'_>,
    ) -> Result<AuthorizedContext, DenialReason> {
        if let Some(denial) = self.validate_key(key_id, domain) {
            return Err(denial);
        }
        Ok(AuthorizedContext::new(
            self.generate_capability_token(),
            OperationType::RawGcm,
            key_id.to_string(),
            domain.map(str::to_string),
            LifecycleState::Active,
            OperationParams::RawGcm {
                request_hash: request.hash(),
            },
        ))
    }
}

impl AuthorizedContext {
    pub fn require_raw_gcm_for(
        &self,
        key_id: &str,
        request: RawGcmRequest<'_>,
    ) -> Result<(), String> {
        if !matches!(self.operation, OperationType::RawGcm)
            || self.key_id != key_id
            || self.lifecycle_state != LifecycleState::Active
        {
            return Err("raw GCM authorization does not match key or operation".into());
        }
        match self.operation_params {
            OperationParams::RawGcm { request_hash } if request_hash == request.hash() => Ok(()),
            _ => Err("raw GCM authorization does not match request".into()),
        }
    }
}
