//! Bind the RSA-OAEP capability to an exact version and ciphertext.
use super::*;
use sha2::{Digest, Sha256};

fn request_hash(version: u32, ciphertext: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"citadel-rsa-oaep-3072-sha256-authorization-v1");
    hash.update(version.to_be_bytes());
    hash.update((ciphertext.len() as u64).to_be_bytes());
    hash.update(ciphertext);
    hash.finalize().into()
}

impl StateEnforcer {
    pub fn authorize_rsa_oaep(
        &self,
        key_id: &str,
        domain: Option<&str>,
        version: u32,
        ciphertext: &[u8],
    ) -> Result<AuthorizedContext, DenialReason> {
        if let Some(denial) = self.validate_key(key_id, domain) {
            return Err(denial);
        }
        if version == 0 || ciphertext.len() != 384 {
            return Err(DenialReason::MissingContext(
                "invalid RSA-OAEP version or ciphertext length".into(),
            ));
        }
        Ok(AuthorizedContext::new(
            self.generate_capability_token(),
            OperationType::RsaOaep,
            key_id.to_string(),
            domain.map(str::to_string),
            LifecycleState::Active,
            OperationParams::RsaOaep {
                request_hash: request_hash(version, ciphertext),
            },
        ))
    }
}

impl AuthorizedContext {
    pub fn require_rsa_oaep_for(
        &self,
        key_id: &str,
        version: u32,
        ciphertext: &[u8],
    ) -> Result<(), String> {
        if !matches!(self.operation, OperationType::RsaOaep)
            || self.key_id != key_id
            || self.lifecycle_state != LifecycleState::Active
        {
            return Err("RSA-OAEP authorization does not match key or operation".into());
        }
        match self.operation_params {
            OperationParams::RsaOaep {
                request_hash: expected,
            } if expected == request_hash(version, ciphertext) => Ok(()),
            _ => Err("RSA-OAEP authorization does not match version or ciphertext".into()),
        }
    }
}
