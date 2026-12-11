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

    fn validate(&self, key_type: KeyType) -> Result<(), SignError> {
        match self {
            Self::Digest(bytes) => {
                if key_type.rsa_sign_algorithm().is_some() {
                    return if bytes.len() == 32 {
                        Ok(())
                    } else {
                        Err(SignError("incorrect RSA digest length".into()))
                    };
                }
                let alg = key_type
                    .ecdsa_algorithm()
                    .ok_or_else(|| SignError("ECDSA key required".into()))?;
                if bytes.len() != alg.digest_bytes() {
                    return Err(SignError("incorrect ECDSA digest length".into()));
                }
            }
            Self::Message(bytes) => {
                if !(key_type == KeyType::Ed25519
                    || (cfg!(feature = "slh-signing") && key_type == KeyType::SlhDsaSha2128s))
                    || bytes.len() > citadel_signer::ed25519::MAX_MESSAGE_BYTES
                {
                    return Err(SignError(
                        "incorrect signing purpose or input length".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    async fn sign(
        &self,
        key_type: KeyType,
        private: &[u8],
        public_key_hex: &str,
    ) -> Result<Vec<u8>, SignError> {
        match self {
            Self::Digest(digest) => {
                if let Some(algorithm) = key_type.rsa_sign_algorithm() {
                    algorithm.sign_digest(private, digest, public_key_hex).await
                } else {
                    key_type
                        .ecdsa_algorithm()
                        .ok_or_else(|| SignError("ECDSA key required".into()))?
                        .sign_digest(private, digest)
                        .map_err(|e| SignError(e.to_string()))
                }
            }
            Self::Message(message) => {
                if key_type == KeyType::SlhDsaSha2128s {
                    super::slh_sign::sign(private, message, public_key_hex).await
                } else {
                    citadel_signer::ed25519::sign_message(private, message)
                        .map_err(|e| SignError(e.to_string()))
                }
            }
        }
    }
}

impl KeyType {
    pub fn ecdsa_algorithm(self) -> Option<Algorithm> {
        match self {
            Self::EcdsaP256 => Some(Algorithm::P256Sha256),
            Self::EcdsaP384 => Some(Algorithm::P384Sha384),
            Self::EcdsaSecp256k1 => Some(Algorithm::Secp256k1Sha256),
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
        self.check_execution_freshness(Some(authz))
            .await
            .map_err(SignError)?;
        self.enforce_authorized_domain(authz.domain(), &id)
            .await
            .map_err(SignError)?;
        self.audit_health().map_err(|e| SignError(e.to_string()))?;
        let mut meta = self.get(&id).await.map_err(|e| SignError(e.to_string()))?;
        input.validate(meta.key_type)?;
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
        self.check_execution_freshness(Some(authz))
            .await
            .map_err(SignError)?;
        let signature = input
            .sign(meta.key_type, &private, &key.public_key_hex)
            .await?;
        self.check_execution_freshness(Some(authz))
            .await
            .map_err(SignError)?;
        meta.usage_count = meta
            .usage_count
            .checked_add(1)
            .ok_or_else(|| SignError("usage counter exhausted".into()))?;
        meta.updated_at = Timestamp::now();
        self.storage
            .put(&meta)
            .map_err(|e| SignError(e.to_string()))?;
        self.record_required_operation(AuditEvent::key_event(
            &id,
            meta.key_type,
            meta.state,
            AuditAction::SigningPerformed {
                key_version: version,
                payload_bytes: payload.len(),
            },
        ))
        .map_err(|e| SignError(e.to_string()))?;
        Ok(SignedPayload {
            key_id: id.to_string(),
            key_version: version,
            signature_hex: hex::encode(signature),
            signed_at: Timestamp::now(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InMemoryAuditSink, InMemoryBackend};

    #[tokio::test]
    async fn ecdsa_wrong_digest_is_rejected_before_unwrapping() {
        let storage = Arc::new(InMemoryBackend::new());
        let enforcer = Arc::new(RwLock::new(StateEnforcer::new()));
        let ks = Keystore::with_master_key(
            storage.clone(),
            Arc::new(InMemoryAuditSink::new()),
            [0x32; 32],
        )
        .with_enforcer(enforcer.clone());
        let mut parent = None;
        for kind in [KeyType::Root, KeyType::Domain, KeyType::KeyEncrypting] {
            let id = ks
                .generate("test parent", kind, None, parent)
                .await
                .unwrap();
            ks.activate(&id).await.unwrap();
            parent = Some(id);
        }
        for (kind, valid_size, invalid_size) in [
            (KeyType::EcdsaP256, 32, 48),
            (KeyType::EcdsaP384, 48, 32),
            (KeyType::EcdsaSecp256k1, 32, 48),
            (KeyType::RsaPss3072Sha256, 32, 48),
            (KeyType::RsaPkcs13072Sha256, 32, 48),
        ] {
            let id = ks
                .generate("invoice", kind, None, parent.clone())
                .await
                .unwrap();
            ks.activate(&id).await.unwrap();
            enforcer.write().await.register_key(id.to_string(), None);
            let mut meta = ks.get(&id).await.unwrap();
            meta.versions[0].secret_key_material =
                SecretKeyMaterial::CitadelWrapped("ckw:invalid".into());
            storage.put(&meta).unwrap();
            let before = meta.usage_count;
            for (size, wrong_digest) in [(valid_size, false), (invalid_size, true)] {
                let digest = vec![0x53; size];
                let cap = enforcer
                    .read()
                    .await
                    .authorize_sign(id.as_str(), None, &digest)
                    .unwrap();
                let error = ks
                    .sign_digest_authorized(&cap, &digest)
                    .await
                    .expect_err("both controls must fail");
                if wrong_digest {
                    assert_eq!(
                        error.0,
                        if kind.rsa_sign_algorithm().is_some() {
                            "incorrect RSA digest length"
                        } else {
                            "incorrect ECDSA digest length"
                        }
                    );
                } else {
                    assert!(
                        error.0.contains("decode CitadelWrapped"),
                        "expected failed unwrap: {error}"
                    );
                }
            }
            assert_eq!(ks.get(&id).await.unwrap().usage_count, before);
        }
    }
}
