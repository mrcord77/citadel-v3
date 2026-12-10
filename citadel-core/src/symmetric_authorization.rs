//! Bind managed AES authorization to the complete operation and public inputs.
use super::*;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
pub enum SymmetricRequest<'a> {
    Encrypt {
        plaintext: &'a [u8],
        aad: &'a [u8],
    },
    Decrypt {
        version: u32,
        nonce: &'a [u8],
        ciphertext: &'a [u8],
        aad: &'a [u8],
    },
}

impl SymmetricRequest<'_> {
    fn hash(self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"citadel-managed-aes-authorization-v1");
        match self {
            Self::Encrypt { plaintext, aad } => {
                hash.update([0]);
                for field in [plaintext, aad] {
                    hash.update((field.len() as u64).to_be_bytes());
                    hash.update(field);
                }
            }
            Self::Decrypt {
                version,
                nonce,
                ciphertext,
                aad,
            } => {
                hash.update([1]);
                hash.update(version.to_be_bytes());
                for field in [nonce, ciphertext, aad] {
                    hash.update((field.len() as u64).to_be_bytes());
                    hash.update(field);
                }
            }
        }
        hash.finalize().into()
    }
}

impl StateEnforcer {
    pub fn authorize_managed_aes(
        &self,
        key_id: &str,
        domain: Option<&str>,
        request: SymmetricRequest<'_>,
    ) -> Result<AuthorizedContext, DenialReason> {
        if let Some(denial) = self.validate_key(key_id, domain) {
            return Err(denial);
        }
        Ok(AuthorizedContext::new(
            self.generate_capability_token(),
            OperationType::ManagedAes,
            key_id.to_string(),
            domain.map(str::to_string),
            LifecycleState::Active,
            OperationParams::ManagedAes {
                request_hash: request.hash(),
            },
        ))
    }
}

impl AuthorizedContext {
    pub fn require_managed_aes_for(
        &self,
        key_id: &str,
        request: SymmetricRequest<'_>,
    ) -> Result<(), String> {
        if !matches!(self.operation, OperationType::ManagedAes)
            || self.key_id != key_id
            || self.lifecycle_state != LifecycleState::Active
        {
            return Err("managed AES authorization does not match key or operation".into());
        }
        match self.operation_params {
            OperationParams::ManagedAes { request_hash } if request_hash == request.hash() => {
                Ok(())
            }
            _ => Err("managed AES authorization does not match request".into()),
        }
    }
}
