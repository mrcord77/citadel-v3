//! Native classical signing with capability-bound digest or message inputs.
use super::*;
use citadel_signer::classical::Algorithm;

enum SigningInput<'a> {
    Digest(&'a [u8]),
    Message(&'a [u8]),
}

impl SigningInput<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Digest(bytes) | Self::Message(bytes) => bytes,
        }
    }

    fn valid_for(&self, key_type: KeyType) -> bool {
        match self {
            Self::Digest(bytes) => match key_type {
                KeyType::EcdsaP256 => bytes.len() == 32,
                KeyType::EcdsaP384 => bytes.len() == 48,
                _ => false,
            },
            Self::Message(bytes) => {
                key_type == KeyType::Ed25519
                    && bytes.len() <= citadel_signer::ed25519::MAX_MESSAGE_BYTES
            }
        }
    }

    fn sign(&self, key_type: KeyType, private: &[u8]) -> Result<Vec<u8>, SignError> {
        match self {
            Self::Digest(digest) => key_type
                .ecdsa_algorithm()
                .ok_or_else(|| SignError("ECDSA key required".into()))?
                .sign_digest(private, digest)
                .map_err(|e| SignError(e.to_string())),
            Self::Message(message) => citadel_signer::ed25519::sign_message(private, message)
                .map_err(|e| SignError(e.to_string())),
        }
    }
}

impl KeyType {
    pub fn ecdsa_algorithm(self) -> Option<Algorithm> {
        match self {
            Self::EcdsaP256 => Some(Algorithm::P256Sha256),
            Self::EcdsaP384 => Some(Algorithm::P384Sha384),
            _ => None,
        }
    }
}

impl Keystore {
    pub(super) fn ed25519_material() -> Result<(String, Zeroizing<Vec<u8>>), KeystoreError> {
        let seed = citadel_signer::ed25519::generate_seed()
            .map_err(|e| KeystoreError::StorageError(e.to_string()))?;
        let public = citadel_signer::ed25519::public_key_der(&seed)
            .map_err(|e| KeystoreError::StorageError(e.to_string()))?;
        Ok((hex::encode(public), seed))
    }

    pub(super) fn ecdsa_material(
        algorithm: Algorithm,
    ) -> Result<(String, Zeroizing<Vec<u8>>), KeystoreError> {
        let private = algorithm
            .generate()
            .map_err(|e| KeystoreError::StorageError(e.to_string()))?;
        let public = algorithm
            .public_key_der(&private)
            .map_err(|e| KeystoreError::StorageError(e.to_string()))?;
        Ok((hex::encode(public), private))
    }

    pub async fn sign_digest_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        digest: &[u8],
    ) -> Result<SignedPayload, SignError> {
        self.sign_classical_authorized(authz, SigningInput::Digest(digest))
            .await
    }

    pub async fn sign_message_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        message: &[u8],
    ) -> Result<SignedPayload, SignError> {
        self.sign_classical_authorized(authz, SigningInput::Message(message))
            .await
    }

    async fn sign_classical_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        input: SigningInput<'_>,
    ) -> Result<SignedPayload, SignError> {
        let payload = input.bytes();
        self.validate_authz(authz).await.map_err(SignError)?;
        authz
            .require_sign_for_payload(authz.key_id(), payload)
            .map_err(SignError)?;
        let id = KeyId::new(authz.key_id());
        let _guard = self.lock_mutation(&id).await;
        self.enforce_authorized_domain(authz.domain(), &id)
            .await
            .map_err(SignError)?;
        self.audit_health().map_err(|e| SignError(e.to_string()))?;
        let mut meta = self.get(&id).await.map_err(|e| SignError(e.to_string()))?;
        if !input.valid_for(meta.key_type) {
            return Err(SignError(
                "incorrect signing purpose or input length".into(),
            ));
        }
        if meta.state != KeyState::Active {
            return Err(SignError("active signing key required".into()));
        }
        let effective = self.effective_policy_for(&meta);
        if meta.policy_id.is_some() && effective.is_none() {
            return Err(SignError("signing policy unavailable".into()));
        }
        if let Some(policy) = effective {
            match policy::evaluate(&policy, &meta) {
                policy::PolicyVerdict::Expired { .. }
                | policy::PolicyVerdict::UsageLimitExceeded { .. } => {
                    return Err(SignError("signing policy denied".into()))
                }
                policy::PolicyVerdict::RotationNeeded { .. } => {
                    return Err(SignError("rotation required".into()))
                }
                _ => {}
            }
        }
        let key = meta
            .current_key_version()
            .ok_or_else(|| SignError("missing signing primary".into()))?;
        if key.disabled || key.is_destroyed() {
            return Err(SignError("signing version unavailable".into()));
        }
        let version = key.version;
        let private = self
            .unwrap_key_version(&id, key, 0)
            .await
            .map_err(SignError)?;
        let signature = input.sign(meta.key_type, &private)?;
        meta.usage_count = meta
            .usage_count
            .checked_add(1)
            .ok_or_else(|| SignError("usage counter exhausted".into()))?;
        meta.updated_at = Timestamp::now();
        self.storage
            .put(&meta)
            .map_err(|e| SignError(e.to_string()))?;
        self.audit.record(AuditEvent::key_event(
            &id,
            meta.key_type,
            meta.state,
            AuditAction::SigningPerformed {
                key_version: version,
                payload_bytes: payload.len(),
            },
        ));
        self.audit_health().map_err(|e| SignError(e.to_string()))?;
        Ok(SignedPayload {
            key_id: id.to_string(),
            key_version: version,
            signature_hex: hex::encode(signature),
            signed_at: Timestamp::now(),
        })
    }
}
