//! Encryption and decryption of replay-protected messages and stored records.
use super::*;

impl Keystore {
    /// P316: Capability-gated decrypt — requires AuthorizedContext from StateEnforcer.
    pub async fn decrypt_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        blob: &EncryptedBlob,
        aad: &Aad,
        context: &Context,
    ) -> Result<Vec<u8>, DecryptError> {
        self.decrypt_authorized_for(
            authz,
            blob,
            aad,
            context,
            CiphertextPurpose::ReplayProtected,
        )
        .await
    }

    pub async fn decrypt_authorized_for(
        &self,
        authz: &citadel_core::AuthorizedContext,
        blob: &EncryptedBlob,
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
    ) -> Result<Vec<u8>, DecryptError> {
        // P378: Validate capability issuance at keystore boundary.
        self.validate_authz(authz).await.map_err(DecryptError)?;
        // Cross-check: the context must authorize THIS specific key for decrypt.
        authz
            .require_decrypt_for(&blob.key_id)
            .map_err(DecryptError)?;
        // P217: keystore-side cross-domain rejection (defense in depth).
        self.enforce_authorized_domain(authz.domain(), &KeyId::new(&blob.key_id))
            .await
            .map_err(DecryptError)?;
        self.decrypt_with_authorization(blob, aad, context, purpose, Some(authz))
            .await
    }

    // -----------------------------------------------------------------------
    // Convenience encrypt/decrypt (uses envelope)
    // -----------------------------------------------------------------------

    #[cfg(test)]
    pub(crate) async fn encrypt(
        &self,
        key_id: &KeyId,
        plaintext: &[u8],
        aad: &Aad,
        context: &Context,
    ) -> Result<EncryptedBlob, EncryptError> {
        self.encrypt_for(
            key_id,
            plaintext,
            aad,
            context,
            CiphertextPurpose::ReplayProtected,
        )
        .await
    }

    #[cfg(test)]
    pub(super) async fn encrypt_for(
        &self,
        key_id: &KeyId,
        plaintext: &[u8],
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
    ) -> Result<EncryptedBlob, EncryptError> {
        self.encrypt_with_authorization(key_id, plaintext, aad, context, purpose, None)
            .await
    }

    async fn encrypt_with_authorization(
        &self,
        key_id: &KeyId,
        plaintext: &[u8],
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
        authorization: Option<&citadel_core::AuthorizedContext>,
    ) -> Result<EncryptedBlob, EncryptError> {
        let _guard = self.lock_mutation(key_id).await;
        self.check_execution_freshness(authorization)
            .await
            .map_err(EncryptError)?;
        self.audit_health()
            .map_err(|e| EncryptError(e.to_string()))?;
        let mut meta = self
            .get(key_id)
            .await
            .map_err(|e| EncryptError(e.to_string()))?;

        let observed = meta.clone();
        if !meta.state.can_encrypt() {
            return Err(EncryptError(format!(
                "key {} is {}, cannot encrypt",
                key_id, meta.state
            )));
        }

        if meta.key_type != KeyType::DataEncrypting && meta.key_type != KeyType::HybridIdentity {
            return Err(EncryptError(format!(
                "key {} is type {}, only DataEncrypting keys can encrypt user data",
                key_id, meta.key_type
            )));
        }

        // Enforcement gate: evaluate threat-adapted policy.
        if let Some(adapted) = self.effective_policy_for(&meta) {
            let verdict = policy::evaluate(&adapted, &meta);
            match &verdict {
                policy::PolicyVerdict::RotationNeeded { reason } => {
                    self.audit.record(AuditEvent::key_event(
                        key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::PolicyEvaluated {
                            verdict: format!("BLOCKED: {}", reason),
                        },
                    ));
                    return Err(EncryptError(format!(
                        "policy violation: {}. Rotate key before encrypting.",
                        reason
                    )));
                }
                policy::PolicyVerdict::UsageLimitExceeded { count, limit } => {
                    self.audit.record(AuditEvent::key_event(
                        key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::PolicyEvaluated {
                            verdict: format!("BLOCKED: usage {}/{}", count, limit),
                        },
                    ));
                    return Err(EncryptError(format!(
                        "policy violation: usage {}/{} exceeded. Rotate key before encrypting.",
                        count, limit
                    )));
                }
                // P015: Handle cryptoperiod expiration (added by P005)
                policy::PolicyVerdict::Expired {
                    age_days,
                    limit_days,
                } => {
                    self.audit.record(AuditEvent::key_event(
                        key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::PolicyEvaluated {
                            verdict: format!(
                                "BLOCKED: expired age={}d limit={}d",
                                age_days, limit_days
                            ),
                        },
                    ));
                    return Err(EncryptError(format!(
                        "policy violation: key expired after {} days; limit is {} days. Rotate key before encrypting.",
                        age_days, limit_days
                    )));
                }
                policy::PolicyVerdict::Warning { reason } => {
                    self.audit.record(AuditEvent::key_event(
                        key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::PolicyEvaluated {
                            verdict: format!("WARNING: {}", reason),
                        },
                    ));
                }
                policy::PolicyVerdict::Compliant => {}
            }
        }

        let version = meta
            .current_key_version()
            .ok_or_else(|| EncryptError("no current version".into()))?;

        if !purpose.permits(version.record_suite) {
            return Err(EncryptError(
                "record policy requires the matching provider purpose".into(),
            ));
        }
        // P225: Bind domain_id to AAD for cross-domain protection
        // Prepend domain_id to AAD so blob from Domain A cannot be interpreted under Domain B
        let domain_id = self
            .resolve_domain_for_key(key_id)
            .await
            .map_err(|e| EncryptError(format!("domain resolution failed: {}", e)))?;

        let bound_aad = purpose.bound_aad(&domain_id, key_id, version.version, aad);

        self.check_execution_freshness(authorization)
            .await
            .map_err(EncryptError)?;

        let ciphertext = self
            .seal_for_version(version, plaintext, &bound_aad, context)
            .map_err(EncryptError)?;

        meta.usage_count += 1;
        meta.updated_at = Timestamp::now();
        self.storage
            .compare_and_put(&observed, &meta)
            .map_err(|e| EncryptError(e.to_string()))?;

        self.record_required_operation(AuditEvent::key_event(
            key_id,
            meta.key_type,
            meta.state,
            AuditAction::EncryptionPerformed {
                key_version: meta.current_version,
            },
        ))
        .map_err(|e| EncryptError(e.to_string()))?;

        Ok(EncryptedBlob {
            key_id: key_id.as_str().to_string(),
            key_version: meta.current_version,
            ciphertext_hex: hex::encode(&ciphertext),
            encrypted_at: Timestamp::now(),
        })
    }

    /// P316: Capability-gated encrypt — requires AuthorizedContext from StateEnforcer.
    /// This is the enforced-by-construction path. The raw encrypt() is kept for
    /// internal/test use only and will be deprecated once all callers migrate.
    pub async fn encrypt_authorized(
        &self,
        authz: &citadel_core::AuthorizedContext,
        plaintext: &[u8],
        aad: &Aad,
        context: &Context,
    ) -> Result<EncryptedBlob, EncryptError> {
        self.encrypt_authorized_for(
            authz,
            plaintext,
            aad,
            context,
            CiphertextPurpose::ReplayProtected,
        )
        .await
    }

    pub async fn encrypt_authorized_for(
        &self,
        authz: &citadel_core::AuthorizedContext,
        plaintext: &[u8],
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
    ) -> Result<EncryptedBlob, EncryptError> {
        // P378: Validate capability issuance at keystore boundary.
        self.validate_authz(authz).await.map_err(EncryptError)?;
        let key_id = KeyId::new(authz.key_id());
        // Cross-check: the context must authorize THIS specific key for encrypt.
        authz
            .require_encrypt_for(authz.key_id())
            .map_err(EncryptError)?;
        // P217: keystore-side cross-domain rejection (defense in depth).
        self.enforce_authorized_domain(authz.domain(), &key_id)
            .await
            .map_err(EncryptError)?;
        self.encrypt_with_authorization(&key_id, plaintext, aad, context, purpose, Some(authz))
            .await
    }

    #[cfg(test)]
    pub(crate) async fn decrypt(
        &self,
        blob: &EncryptedBlob,
        aad: &Aad,
        context: &Context,
    ) -> Result<Vec<u8>, DecryptError> {
        self.decrypt_for(blob, aad, context, CiphertextPurpose::ReplayProtected)
            .await
    }

    #[cfg(test)]
    pub(super) async fn decrypt_for(
        &self,
        blob: &EncryptedBlob,
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
    ) -> Result<Vec<u8>, DecryptError> {
        self.decrypt_with_authorization(blob, aad, context, purpose, None)
            .await
    }

    async fn decrypt_with_authorization(
        &self,
        blob: &EncryptedBlob,
        aad: &Aad,
        context: &Context,
        purpose: CiphertextPurpose<'_>,
        authorization: Option<&citadel_core::AuthorizedContext>,
    ) -> Result<Vec<u8>, DecryptError> {
        let key_id = KeyId::new(&blob.key_id);
        let _guard = self.lock_mutation(&key_id).await;
        self.check_execution_freshness(authorization)
            .await
            .map_err(DecryptError)?;
        self.audit_health()
            .map_err(|_| DecryptError("operation failed".into()))?;

        // P004: All decrypt errors must be uniform to prevent information leakage
        // Log details internally, return opaque error to caller
        let meta = self.get(&key_id).await.map_err(|e| {
            tracing::warn!(key_id = %key_id, error = %e, "decrypt: key lookup failed");
            DecryptError("operation failed".into())
        })?;

        if !meta.state.can_decrypt() {
            tracing::warn!(
                key_id = %key_id,
                state = ?meta.state,
                "decrypt: key state does not permit decryption"
            );
            return Err(DecryptError("operation failed".into()));
        }

        // Match the encryption purpose gate before decoding, replay claims or
        // unwrapping any secret. Hierarchy and signing keys are not data keys.
        if !matches!(
            meta.key_type,
            KeyType::DataEncrypting | KeyType::HybridIdentity
        ) {
            return Err(DecryptError("operation failed".into()));
        }

        // Enforced cryptoperiods are operation-time security boundaries. The
        // background expiration sweep persists lifecycle state, but decrypt
        // must not remain usable in the interval after max_lifetime elapses and
        // before that sweep runs. Keep the public error opaque, matching every
        // other decrypt rejection path.
        if let Some(adapted) = self.effective_policy_for(&meta) {
            if let policy::PolicyVerdict::Expired {
                age_days,
                limit_days,
            } = policy::evaluate(&adapted, &meta)
            {
                self.audit.record(AuditEvent::key_event(
                    &key_id,
                    meta.key_type,
                    meta.state,
                    AuditAction::PolicyEvaluated {
                        verdict: format!(
                            "BLOCKED DECRYPT: expired age={}d limit={}d",
                            age_days, limit_days
                        ),
                    },
                ));
                tracing::warn!(
                    key_id = %key_id,
                    age_days,
                    limit_days,
                    "decrypt: enforced cryptoperiod expired"
                );
                return Err(DecryptError("operation failed".into()));
            }
        }

        let key_version = meta
            .versions
            .iter()
            .find(|v| v.version == blob.key_version)
            .ok_or_else(|| {
                tracing::warn!(
                    key_id = %key_id,
                    requested_version = blob.key_version,
                    "decrypt: version not found"
                );
                DecryptError("operation failed".into())
            })?
            .clone(); // Clone to avoid holding a reference into `meta` across await.

        if key_version.disabled || !purpose.permits(key_version.record_suite) {
            return Err(DecryptError("operation failed".into()));
        }
        let ciphertext = hex::decode(&blob.ciphertext_hex).map_err(|e| {
            tracing::warn!(key_id = %key_id, error = %e, "decrypt: hex decode failed");
            DecryptError("operation failed".into())
        })?;

        if !matches!(purpose, CiphertextPurpose::ReplayProtected)
            && !ciphertext.starts_with(citadel_envelope::ENVELOPE_V2_MAGIC)
        {
            return Err(DecryptError("operation failed".into()));
        }

        // Replay protection — atomic claim before decrypt, release only on failure.
        // P319: ReplayStore::claim() is atomic (check-and-insert in one lock).
        //   claim() returns Ok(true)=slot claimed, Ok(false)=replay detected, Err=fail-closed.
        //   release() called only on decrypt failure — prevents ciphertext poisoning.
        //   Successful decrypt keeps the claim until TTL.
        // P079: replay key includes AEAD tag to prevent ciphertext poisoning.
        //   SHA-256(domain_id || key_id || version[4BE] || nonce[12] || aead_tag[16])
        //   An attacker cannot forge a replay key without knowing the valid AEAD tag.
        // P083: uses derive_replay_key() — canonical format, not hand-rolled concatenation.
        // P084: uses NONCE_OFFSET and AEAD_TAG_BYTES from wire.rs — no hardcoded offsets.
        // P224: Replay scoped by Domain to prevent cross-domain replay interference.
        use citadel_envelope::wire::{envelope_nonce, AEAD_TAG_BYTES};
        if ciphertext.len() < AEAD_TAG_BYTES {
            tracing::warn!(
                key_id = %key_id,
                ciphertext_len = ciphertext.len(),
                "decrypt: ciphertext too short"
            );
            return Err(DecryptError("operation failed".into()));
        }

        // P224: Resolve domain_id for replay scoping
        let domain_id = self
            .resolve_domain_for_key(&KeyId::new(&blob.key_id))
            .await
            .map_err(|e| {
                tracing::warn!(key_id = %key_id, error = %e, "decrypt: domain resolution failed");
                DecryptError("operation failed".into())
            })?;

        let nonce_bytes = envelope_nonce(&ciphertext).map_err(|_| {
            tracing::warn!(key_id = %key_id, "decrypt: invalid envelope framing");
            DecryptError("operation failed".into())
        })?;
        // AEAD tag is the last 16 bytes of the full AEAD ciphertext+tag block.
        let aead_tag = &ciphertext[ciphertext.len() - AEAD_TAG_BYTES..];
        let cache_key = crate::replay_store::derive_replay_key(
            &domain_id.to_string(), // P224: Domain scoping
            &blob.key_id,
            blob.key_version,
            nonce_bytes,
            aead_tag,
        );
        // Keep the backend's ownership receipt until decryption completes.
        // A failed attempt releases only its own claim on fenced backends.
        let replay_protected = matches!(purpose, CiphertextPurpose::ReplayProtected);
        let replay_claim = if replay_protected {
            let cache = self.replay_cache.lock().unwrap();
            match cache.claim_owned(&cache_key, Duration::from_secs(86400)) {
                Ok(Some(claim)) => Some(claim),
                Ok(None) => {
                    // Slot already exists — this is a replay.
                    tracing::warn!(
                        key_id = %key_id,
                        version = blob.key_version,
                        "decrypt: replay detected"
                    );
                    self.audit.record(AuditEvent::key_event(
                        &key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::ReplayDetected {
                            key_version: blob.key_version,
                        },
                    ));
                    return Err(DecryptError("operation failed".into()));
                }
                Err(e) => {
                    // Store failure — fail closed.
                    tracing::error!(
                        err = %e,
                        key_id = %key_id,
                        "decrypt: replay store claim() failed — failing closed"
                    );
                    self.audit.record(AuditEvent::key_event(
                        &key_id,
                        meta.key_type,
                        meta.state,
                        AuditAction::ReplayDetected {
                            key_version: blob.key_version,
                        },
                    ));
                    return Err(DecryptError("operation failed".into()));
                }
            }
        } else {
            None
        };

        let release_claim = || {
            if let Some(claim) = &replay_claim {
                if let Ok(cache) = self.replay_cache.lock() {
                    if let Err(e) = cache.release_owned(&cache_key, claim) {
                        tracing::warn!(err = %e, key_id = %key_id, "failed to release replay claim");
                    }
                }
            }
        };

        // Unwrap the secret key (recursive through KEK hierarchy if needed).
        let sk_bytes = self
            .unwrap_key_version(&key_id, &key_version, 0)
            .await
            .map_err(|e| {
                // P016: Release replay claim on unwrap failure (after claim succeeded)
                release_claim();
                tracing::warn!(key_id = %key_id, error = %e, "decrypt: key unwrap failed");
                DecryptError("operation failed".into())
            })?;

        self.check_execution_freshness(authorization)
            .await
            .map_err(|_| {
                release_claim();
                DecryptError("operation failed".into())
            })?;

        let bound_aad = purpose.bound_aad(&domain_id, &key_id, blob.key_version, aad);
        let mut plaintext = self
            .open_for_version(&key_version, &sk_bytes, &ciphertext, &bound_aad, context)
            .ok_or_else(|| {
                self.record_threat_event(
                    ThreatEvent::new(ThreatEventKind::DecryptionFailure, 3.0)
                        .with_detail(format!("key={}, version={}", blob.key_id, blob.key_version)),
                );
                self.audit.record(AuditEvent::key_event(
                    &key_id,
                    meta.key_type,
                    meta.state,
                    AuditAction::DecryptionFailed {
                        key_version: blob.key_version,
                    },
                ));
                // P319: Release the replay slot on decrypt failure — prevents
                // ciphertext-poisoning attack. A corrupted blob must not block
                // the legitimate ciphertext from being decrypted.
                release_claim();
                // P004: Uniform error message
                DecryptError("operation failed".into())
            })?;

        // P319: Slot was claimed before decrypt. Successful decryption keeps
        // the claim — no release needed. TTL expiry handles slot cleanup.

        self.record_required_operation(AuditEvent::key_event(
            &key_id,
            meta.key_type,
            meta.state,
            AuditAction::DecryptionPerformed {
                key_version: blob.key_version,
            },
        ))
        .map_err(|_| {
            plaintext.zeroize();
            DecryptError("operation failed".into())
        })?;

        Ok(plaintext)
    }
}
