//! Native ML-DSA key generation, signing and verification.
use super::*;

impl Keystore {
    /// Generate an ML-DSA-65 signing keypair under the Citadel key hierarchy.
    ///
    /// # What makes this different from generate()
    ///
    /// `generate()` calls `self.envelope.generate_keypair()` which produces an
    /// X25519 + ML-KEM-768 keypair for encryption. Signing keys produce ML-DSA-65
    /// material (NIST FIPS 204). This method is a separate code path.
    ///
    /// # Storage model
    ///
    /// - `public_key_hex`: hex-encoded ML-DSA-65 verifying key (1952 bytes → 3904 hex chars)
    /// - `secret_key_material`: `CitadelWrapped` hex of the 32-byte ML-DSA-65 seed
    ///
    /// The **seed** (32 bytes) is stored, not the expanded signing key (4032 bytes).
    /// This is the preferred serialization per ml-dsa documentation — the full signing
    /// key is reconstructed on demand via `MlDsa65::from_seed()`.
    ///
    /// # Wrapping
    ///
    /// The seed is wrapped by the parent KEK's Citadel public key using the existing
    /// `wrap_with_citadel_key()` path. That method takes `&[u8]` — algorithm-agnostic.
    /// No changes to the wrapping or unwrapping chain.
    ///
    /// # Parent requirement
    ///
    /// Parent MUST be `KeyType::KeyEncrypting`. The hierarchy enforcer rejects any
    /// other parent type.
    ///
    /// # Returns
    ///
    /// `KeyId` of the new signing key in `KeyState::Pending`. Call `activate()` before use.
    pub async fn generate_signing_key(
        &self,
        name: impl Into<String>,
        policy_id: Option<PolicyId>,
        parent_id: KeyId,
    ) -> Result<KeyId, GenerateError> {
        self.generate_signing_key_with_identity(
            GenerationIdentity {
                id: KeyId::generate(),
                name: name.into(),
            },
            policy_id,
            parent_id,
        )
        .await
    }

    pub(super) async fn generate_signing_key_with_identity(
        &self,
        identity: GenerationIdentity,
        policy_id: Option<PolicyId>,
        parent_id: KeyId,
    ) -> Result<KeyId, GenerateError> {
        self.check_custody_inventory().map_err(GenerateError)?;
        // Fail-closed master key check (same gate as generate())
        if !self.has_root_custody() {
            let dev_mode = std::env::var("CITADEL_ALLOW_PLAINTEXT_KEYS").as_deref() == Ok("1")
                && std::env::var("CITADEL_ENV").as_deref() == Ok("development");
            if !dev_mode {
                return Err(GenerateError(KeystoreError::StorageError(
                    "CITADEL_MASTER_KEY is not set. Set CITADEL_MASTER_KEY or \
                     set CITADEL_ALLOW_PLAINTEXT_KEYS=1 and CITADEL_ENV=development."
                        .into(),
                )));
            }
        }

        // Validate parent is KeyEncrypting (enforces Kek → SigningKey hierarchy)
        {
            use crate::hierarchy::KeyRole;
            let parent_meta = self
                .storage
                .get(&parent_id)
                .map_err(|e| {
                    GenerateError(KeystoreError::StorageError(format!(
                        "load parent for signing key: {}",
                        e
                    )))
                })?
                .ok_or_else(|| {
                    GenerateError(KeystoreError::HierarchyViolation(format!(
                        "parent key {} not found",
                        parent_id
                    )))
                })?;
            let parent_role = KeyRole::from(parent_meta.key_type);
            let flat_override = std::env::var("CITADEL_ALLOW_FLAT_DEKS").as_deref() == Ok("1")
                && std::env::var("CITADEL_ENV").as_deref() == Ok("development");
            if !parent_role.can_wrap(KeyRole::SigningKey) && !flat_override {
                return Err(GenerateError(KeystoreError::HierarchyViolation(format!(
                    "Signing key parent must be KeyEncrypting (Kek). Got {:?} ({:?}).",
                    parent_meta.key_type, parent_role
                ))));
            }
        }

        let id = identity.id;
        let now = Timestamp::now();

        // P372: Delegate to citadel-signer — single ML-DSA algorithm surface.
        // generate_keypair() returns (vk_bytes: Vec<u8>, seed: Zeroizing<[u8; 32]>)
        let (vk_bytes, seed_zeroizing) = citadel_signer::dsa::generate_keypair().map_err(|e| {
            GenerateError(KeystoreError::StorageError(format!(
                "ML-DSA keypair generation failed: {}",
                e
            )))
        })?;
        // Wrap the 32-byte seed using the parent KEK's Citadel public key.
        // wrap_with_citadel_key() takes &[u8] — algorithm-agnostic, works unchanged.
        let (material, wrapping_key_id, wrapping_key_version) = self
            .wrap_secret_key_for(&id, 1, Some(&parent_id), &*seed_zeroizing)
            .await
            .map_err(|e| GenerateError(KeystoreError::StorageError(e)))?;

        let wrap_nonce_hex = Self::extract_wrap_nonce(&material);
        let wrapping_mode = self.device_wrapping_mode(&material);
        // `seed_zeroizing` wipes the seed on every return path.

        let version = KeyVersion {
            mac_algorithm: None,
            disabled: false,
            version: 1,
            created_at: now,
            record_suite: None,
            public_key_hex: hex::encode(&vk_bytes), // 1952 bytes → 3904 hex chars
            secret_key_material: material,          // CitadelWrapped 32-byte seed
            wrapping_key_id,
            wrapping_key_version,
            wrap_nonce_hex,
            wrapping_mode,
        };

        let meta = KeyMetadata {
            id: id.clone(),
            name: identity.name,
            key_type: KeyType::Signing,
            state: KeyState::Pending,
            policy_id,
            parent_id: Some(parent_id),
            created_at: now,
            updated_at: now,
            activated_at: None,
            rotated_at: None,
            revoked_at: None,
            destroyed_at: None,
            versions: vec![version],
            current_version: 1,
            primary_revision: 0,
            rotation_schedule: None,
            destruction_schedules: Default::default(),
            retirement: None,
            usage_count: 0,
            tags: HashMap::new(),
        };

        self.storage.put(&meta).map_err(GenerateError)?;
        self.audit.record(AuditEvent::key_event(
            &id,
            KeyType::Signing,
            KeyState::Pending,
            AuditAction::KeyGenerated,
        ));

        Ok(id)
    }

    /// Sign a message using an ML-DSA-65 signing key.
    ///
    /// # Replay protection
    ///
    /// NOT applied. Signatures are not one-time-use. The same signing key legitimately
    /// signs many messages. Replay protection (ReplayStore::claim) applies to decryption
    /// blobs, not to signatures. Applications that want one-time assertion semantics
    /// track assertion IDs themselves.
    ///
    /// # StateEnforcer
    ///
    /// The key must be `KeyType::Signing` and `KeyState::Active`.
    /// StateEnforcer (layer 1) denied this key at authorize_sign(); keystore (layer 2)
    // enforces key type and state. Both layers are required.
    ///
    /// # Returns
    ///
    /// `SignedPayload` containing the ML-DSA-65 signature bytes (3309 bytes) plus
    /// key metadata needed for verification.
    /// P369 — Capability-gated sign — requires AuthorizedContext from StateEnforcer.
    ///
    /// This is the enforced-by-construction path for signing. The raw `sign()`
    /// method is `pub(crate)` and should not be called from outside the keystore.
    ///
    /// Mirrors `encrypt_authorized` and `decrypt_authorized` — signing is as
    /// sensitive as decryption: a signing key can mint trust tokens.
    pub async fn sign_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        message: &[u8],
    ) -> Result<SignedPayload, SignError> {
        // P378: Validate capability issuance at keystore boundary.
        self.validate_authz(authz).await.map_err(SignError)?;
        let key_id = KeyId::new(authz.key_id());
        // P017/P022: Cross-check authorization is bound to THIS specific message hash.
        // Prevents authorization reuse across different messages.
        authz
            .require_sign_for_payload(authz.key_id(), message)
            .map_err(SignError)?;
        self.sign_with_authorization(&key_id, message, Some(authz), None)
            .await
    }

    /// Sign a document only while the version embedded in that document is current.
    /// A concurrent rotation withholds the result without consuming signing usage.
    pub async fn sign_authorized_for_version(
        &self,
        authz: &citadel_core::AuthorizedContext,
        message: &[u8],
        expected_version: u32,
    ) -> Result<SignedPayload, SignError> {
        self.validate_authz(authz).await.map_err(SignError)?;
        authz
            .require_sign_for_payload(authz.key_id(), message)
            .map_err(SignError)?;
        self.sign_with_authorization(
            &KeyId::new(authz.key_id()),
            message,
            Some(authz),
            Some(expected_version),
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn sign(
        &self,
        key_id: &KeyId,
        message: &[u8],
    ) -> Result<SignedPayload, SignError> {
        self.sign_with_authorization(key_id, message, None, None)
            .await
    }

    async fn sign_with_authorization(
        &self,
        key_id: &KeyId,
        message: &[u8],
        authorization: Option<&citadel_core::AuthorizedContext>,
        expected_version: Option<u32>,
    ) -> Result<SignedPayload, SignError> {
        let _guard = self.lock_mutation(key_id).await;
        self.check_execution_freshness(authorization)
            .await
            .map_err(SignError)?;
        self.audit_health().map_err(|e| SignError(e.to_string()))?;
        let mut meta = self
            .get(key_id)
            .await
            .map_err(|e| SignError(e.to_string()))?;

        // Keystore gate — key type and state (AuthorizedContext-based check was done
        // in sign_authorized; this guard makes the inner path self-defending)
        if meta.key_type.mldsa_algorithm().is_none() {
            let reason = format!(
                "keystore denied: key {} is type {} — sign() requires KeyType::Signing",
                key_id, meta.key_type
            );
            self.audit.record(AuditEvent::key_event(
                key_id,
                meta.key_type,
                meta.state,
                AuditAction::SigningFailed {
                    key_version: meta.current_version,
                    reason: reason.clone(),
                },
            ));
            return Err(SignError(reason));
        }
        if meta.state != KeyState::Active {
            let reason = format!(
                "keystore denied: key {} is {} — signing requires Active state",
                key_id, meta.state
            );
            self.audit.record(AuditEvent::key_event(
                key_id,
                meta.key_type,
                meta.state,
                AuditAction::SigningFailed {
                    key_version: meta.current_version,
                    reason: reason.clone(),
                },
            ));
            return Err(SignError(reason));
        }

        if expected_version.is_some_and(|version| version != meta.current_version) {
            return Err(SignError(
                "signing version changed; reconstruct and retry the document".into(),
            ));
        }
        self.enforce_signing_policy(&meta)?;
        let kv = meta
            .current_key_version()
            .ok_or_else(|| SignError("no current key version".into()))?
            .clone();

        // Unwrap the 32-byte seed using the existing recursive unwrap chain.
        // unwrap_key_version() takes &[u8] — algorithm-agnostic.
        let seed_bytes = self.unwrap_key_version(key_id, &kv, 0).await.map_err(|e| {
            let reason = format!("unwrap signing key: {}", e);
            self.audit.record(AuditEvent::key_event(
                key_id,
                meta.key_type,
                meta.state,
                AuditAction::SigningFailed {
                    key_version: kv.version,
                    reason: reason.clone(),
                },
            ));
            SignError(reason)
        })?;

        self.check_execution_freshness(authorization)
            .await
            .map_err(SignError)?;

        // P372: Delegate to citadel-signer — single ML-DSA algorithm surface.
        let public = hex::decode(&kv.public_key_hex).map_err(|_| {
            SignError("keystore denied: signing public metadata inconsistent".into())
        })?;
        let sig_bytes = meta
            .key_type
            .mldsa_algorithm()
            .expect("validated signing type")
            .sign_message_checked(&seed_bytes, message, &public)
            .map_err(|_| SignError("keystore denied: signing material and public metadata inconsistent or unavailable".into()))?;

        self.check_execution_freshness(authorization)
            .await
            .map_err(SignError)?;
        let limit = self
            .effective_policy_for(&meta)
            .and_then(|p| p.max_usage_count);
        meta.usage_count = self
            .storage
            .reserve_mldsa_usage(key_id, meta.usage_count, limit)
            .map_err(|e| SignError(e.to_string()))?
            .ok_or_else(|| SignError("keystore denied: signing usage exhausted".into()))?;
        meta.updated_at = Timestamp::now();
        self.storage
            .put(&meta)
            .map_err(|error| SignError(error.to_string()))?;

        self.record_required_operation(AuditEvent::key_event(
            key_id,
            meta.key_type,
            meta.state,
            AuditAction::SigningPerformed {
                key_version: kv.version,
                payload_bytes: message.len(),
            },
        ))
        .map_err(|e| SignError(e.to_string()))?;

        Ok(SignedPayload {
            key_id: key_id.as_str().to_string(),
            key_version: kv.version,
            signature_hex: hex::encode(&sig_bytes),
            signed_at: Timestamp::now(),
        })
    }

    /// Verify an ML-DSA-65 signature against the stored verifying key.
    ///
    /// # Stateless
    ///
    /// Does NOT unwrap or access secret key material. Uses only the
    /// `public_key_hex` field from `KeyVersion` — the ML-DSA-65 verifying key.
    /// A verifier with only the public key bytes can verify offline without Citadel.
    ///
    /// # Version handling
    ///
    /// Verifies against the key version specified in `signed_payload.key_version`.
    /// Allows verification of signatures produced by rotated (superseded) key versions.
    ///
    /// # Returns
    ///
    /// `Ok(true)` if signature is valid, `Ok(false)` if invalid.
    /// `Err(VerifyError)` only for structural problems (key not found, wrong type,
    /// malformed signature bytes, or revoked/destroyed key).
    pub async fn verify_signature(
        &self,
        key_id: &KeyId,
        message: &[u8],
        signed_payload: &SignedPayload,
    ) -> Result<bool, VerifyError> {
        let _guard = self.lock_mutation(key_id).await;
        self.audit_health()
            .map_err(|e| VerifyError(e.to_string()))?;
        let meta = self
            .get(key_id)
            .await
            .map_err(|e| VerifyError(e.to_string()))?;

        if meta.key_type.mldsa_algorithm().is_none() {
            return Err(VerifyError(format!(
                "key {} is type {} — verify_signature() requires KeyType::Signing",
                key_id, meta.key_type
            )));
        }

        // Allow verification against Active or Rotated keys (historical signatures valid)
        if !matches!(meta.state, KeyState::Active | KeyState::Rotated) {
            return Err(VerifyError(format!(
                "key {} is {} — cannot verify (Revoked/Expired/Destroyed keys are terminal)",
                key_id, meta.state
            )));
        }

        // Find the specific key version that produced the signature
        let kv = meta
            .get_version(signed_payload.key_version)
            .ok_or_else(|| {
                VerifyError(format!(
                    "key {} version {} not found",
                    key_id, signed_payload.key_version
                ))
            })?;

        if kv.disabled || kv.is_destroyed() {
            return Err(VerifyError("key version unavailable".into()));
        }
        // Decode verifying key and signature from hex
        let vk_bytes = hex::decode(&kv.public_key_hex)
            .map_err(|e| VerifyError(format!("decode verifying key hex: {}", e)))?;
        let sig_bytes = hex::decode(&signed_payload.signature_hex)
            .map_err(|e| VerifyError(format!("decode signature hex: {}", e)))?;

        // P372: Delegate to citadel-signer — single ML-DSA algorithm surface.
        let valid = meta
            .key_type
            .mldsa_algorithm()
            .expect("validated signing type")
            .verify_message(&vk_bytes, message, &sig_bytes)
            .map_err(|e| VerifyError(format!("ML-DSA verify failed: {}", e)))?;

        self.record_required_operation(AuditEvent::key_event(
            key_id,
            meta.key_type,
            meta.state,
            AuditAction::VerificationPerformed {
                key_version: signed_payload.key_version,
                valid,
            },
        ))
        .map_err(|e| VerifyError(e.to_string()))?;

        Ok(valid)
    }
}

#[cfg(test)]
mod retained_budget_tests {
    use super::*;
    use crate::{FileBackend, InMemoryAuditSink};

    #[tokio::test]
    async fn retained_mldsa_budget_survives_stale_native_rows_and_relaxed_policy() {
        let (_root, authority, _) = crate::revocations::credential_tests::authority();
        let keys = tempfile::tempdir().unwrap();
        let source = Arc::new(FileBackend::with_test_authority(
            &keys.path().join("data/keys"),
            authority.clone(),
        ));
        let mut signer =
            Keystore::with_master_key(source.clone(), Arc::new(InMemoryAuditSink::new()), [13; 32]);
        let mut policy = KeyPolicy::default_dek();
        policy.id = PolicyId::new("invoice-signing-budget");
        policy.max_usage_count = Some(2);
        policy.applies_to = vec![KeyType::Signing];
        policy.rotation_triggers.clear();
        signer.register_policy(policy.clone());
        let mut parent = None;
        for kind in [KeyType::Root, KeyType::Domain, KeyType::KeyEncrypting] {
            let next = signer.generate("parent", kind, None, parent).await.unwrap();
            signer.activate(&next).await.unwrap();
            parent = Some(next);
        }
        let id = signer
            .generate_signing_key("invoice", Some(policy.id.clone()), parent.unwrap())
            .await
            .unwrap();
        signer.activate(&id).await.unwrap();
        let old = source.get(&id).unwrap().unwrap();
        let msg = b"invoice 731 for USD 26.40";
        let signed = signer.sign(&id, msg).await.unwrap();
        assert!(signer.verify_signature(&id, msg, &signed).await.unwrap());
        drop(signer);
        // Replace the recoverable row with the exact pre-signing state, as in a stale restore.
        source.put(&old).unwrap();
        let mut restored =
            Keystore::with_master_key(source.clone(), Arc::new(InMemoryAuditSink::new()), [13; 32]);
        policy.max_usage_count = None;
        restored.register_policy(policy);
        let second = restored.sign(&id, msg).await.unwrap();
        assert!(restored.verify_signature(&id, msg, &second).await.unwrap());
        assert_eq!(source.get(&id).unwrap().unwrap().usage_count, 2);
        source.put(&old).unwrap();
        assert!(restored.sign(&id, msg).await.is_err());
        assert!(restored.verify_signature(&id, msg, &signed).await.unwrap());
    }
}
