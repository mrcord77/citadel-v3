//! HMAC-SHA256 keys use the native wrapping, versioning and authorization boundaries.
use super::*;
use hmac::{Hmac, Mac};
use rand_core::RngCore;

/// Only computed tags or verification decisions can leave the MAC boundary.
#[derive(Debug)]
pub enum MacOutput {
    Tag { version: u32, tag: [u8; 32] },
    Verification { version: u32, valid: bool },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InMemoryAuditSink, InMemoryBackend};

    struct Fixture {
        ks: Keystore,
        store: Arc<InMemoryBackend>,
        enforcer: Arc<RwLock<StateEnforcer>>,
        domain: KeyId,
        kek: KeyId,
        id: KeyId,
    }

    impl Fixture {
        async fn new() -> Self {
            let store = Arc::new(InMemoryBackend::new());
            let enforcer = Arc::new(RwLock::new(StateEnforcer::new()));
            let ks = Keystore::with_master_key(
                store.clone(),
                Arc::new(InMemoryAuditSink::new()),
                [0x42; 32],
            )
            .with_enforcer(enforcer.clone());
            let root = ks
                .generate("root", KeyType::Root, None, None)
                .await
                .unwrap();
            ks.activate(&root).await.unwrap();
            let domain = ks
                .generate("domain", KeyType::Domain, None, Some(root))
                .await
                .unwrap();
            ks.activate(&domain).await.unwrap();
            let kek = ks
                .generate("kek", KeyType::KeyEncrypting, None, Some(domain.clone()))
                .await
                .unwrap();
            ks.activate(&kek).await.unwrap();
            let id = ks
                .generate("mac", KeyType::Mac, None, Some(kek.clone()))
                .await
                .unwrap();
            ks.activate(&id).await.unwrap();
            enforcer
                .write()
                .await
                .register_key(id.to_string(), Some(domain.to_string()));
            Self {
                ks,
                store,
                enforcer,
                domain,
                kek,
                id,
            }
        }

        async fn mac(
            &self,
            message: &[u8],
            verify: Option<(u32, &[u8])>,
        ) -> Result<MacOutput, KeystoreError> {
            let cap = self
                .enforcer
                .read()
                .await
                .authorize_mac(
                    self.id.as_str(),
                    Some(self.domain.as_str()),
                    message,
                    verify,
                )
                .unwrap();
            self.ks.mac_authorized(&cap, message, verify).await
        }
    }

    #[tokio::test]
    async fn rfc4231_known_answers_through_wrapped_keystore() {
        let fixture = Fixture::new().await;
        // RFC 4231 cases 1 and 2. Extending these short HMAC keys with zeros to
        // 32 bytes preserves their padded SHA-256 block and therefore their tags.
        for (prefix, message, expected) in [
            (
                vec![0x0b; 20],
                b"Hi There".as_slice(),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?".as_slice(),
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
        ] {
            let mut key = Zeroizing::new(prefix);
            key.resize(32, 0);
            let mut meta = fixture.ks.get(&fixture.id).await.unwrap();
            let (material, parent, parent_version) = fixture
                .ks
                .wrap_secret_key_for(&fixture.id, 1, Some(&fixture.kek), &key)
                .await
                .unwrap();
            meta.versions[0].secret_key_material = material;
            meta.versions[0].wrapping_key_id = parent;
            meta.versions[0].wrapping_key_version = parent_version;
            fixture.store.put(&meta).unwrap();
            assert!(meta.versions[0].public_key_hex.is_empty());
            assert!(meta.versions[0].secret_key_material.is_citadel_wrapped());
            assert!(!serde_json::to_string(&meta)
                .unwrap()
                .contains(&hex::encode(key.as_slice())));
            let MacOutput::Tag { version, tag } = fixture.mac(message, None).await.unwrap() else {
                panic!("tag expected")
            };
            assert_eq!(version, 1);
            assert_eq!(hex::encode(tag), expected);
            assert!(matches!(
                fixture.mac(message, Some((1, &tag))).await.unwrap(),
                MacOutput::Verification { valid: true, .. }
            ));
            assert!(matches!(
                fixture.mac(b"changed", Some((1, &tag))).await.unwrap(),
                MacOutput::Verification { valid: false, .. }
            ));
        }
    }

    #[tokio::test]
    async fn capability_binds_mode_message_version_tag_and_enforcer() {
        let f = Fixture::new().await;
        let message = b"invoice";
        let tag = [3; 32];
        for (actual_message, actual_verification) in [
            (b"changed".as_slice(), Some((1, tag.as_slice()))),
            (message.as_slice(), None),
            (message.as_slice(), Some((2, tag.as_slice()))),
            (message.as_slice(), Some((1, [4; 32].as_slice()))),
        ] {
            let cap = f
                .enforcer
                .read()
                .await
                .authorize_mac(
                    f.id.as_str(),
                    Some(f.domain.as_str()),
                    message,
                    Some((1, &tag)),
                )
                .unwrap();
            assert!(f
                .ks
                .mac_authorized(&cap, actual_message, actual_verification)
                .await
                .is_err());
        }
        let cap = f
            .enforcer
            .read()
            .await
            .authorize_sign(f.id.as_str(), Some(f.domain.as_str()), message)
            .unwrap();
        assert!(f.ks.mac_authorized(&cap, message, None).await.is_err());
        let mut foreign = StateEnforcer::new();
        foreign.register_key(f.id.to_string(), Some(f.domain.to_string()));
        let cap = foreign
            .authorize_mac(f.id.as_str(), Some(f.domain.as_str()), message, None)
            .unwrap();
        assert!(f.ks.mac_authorized(&cap, message, None).await.is_err());
    }

    #[tokio::test]
    async fn rotation_disabled_versions_parent_revocation_and_purpose() {
        let f = Fixture::new().await;
        let MacOutput::Tag { tag: old, .. } = f.mac(b"invoice", None).await.unwrap() else {
            panic!("tag expected")
        };
        f.ks.rotate(&f.id).await.unwrap();
        let MacOutput::Tag { tag: new, version } = f.mac(b"invoice", None).await.unwrap() else {
            panic!("tag expected")
        };
        assert_eq!(version, 2);
        assert_ne!(old, new);
        assert!(matches!(
            f.mac(b"invoice", Some((1, &old))).await.unwrap(),
            MacOutput::Verification { valid: true, .. }
        ));
        f.ks.set_version_disabled(&f.id, 1, true, 1).await.unwrap();
        assert!(f.mac(b"invoice", Some((1, &old))).await.is_err());
        f.ks.set_version_disabled(&f.id, 1, false, 2).await.unwrap();
        assert!(matches!(
            f.mac(b"invoice", Some((1, &old))).await.unwrap(),
            MacOutput::Verification { valid: true, .. }
        ));
        let cap = f
            .enforcer
            .read()
            .await
            .authorize_sign(f.id.as_str(), Some(f.domain.as_str()), b"invoice")
            .unwrap();
        assert!(f.ks.sign_authorized(&cap, b"invoice").await.is_err());
        f.ks.revoke(&f.kek, "compromised").await.unwrap();
        assert!(f.mac(b"invoice", None).await.is_err());
        assert!(f.mac(b"invoice", Some((1, &old))).await.is_err());
    }

    #[tokio::test]
    async fn hierarchy_and_suite_enforced_for_mac_keys() {
        let f = Fixture::new().await;
        assert!(f
            .ks
            .generate("bad", KeyType::Mac, None, Some(f.domain.clone()))
            .await
            .is_err());
        assert!(f
            .ks
            .generate_for_suite(
                "bad",
                KeyType::Mac,
                None,
                Some(f.kek.clone()),
                Some(RecordSuite::X25519)
            )
            .await
            .is_err());
        assert!(f
            .ks
            .generate("bad", KeyType::DataEncrypting, None, Some(f.id.clone()))
            .await
            .is_err());
        let meta = f.ks.get(&f.id).await.unwrap();
        assert_eq!(
            meta.versions[0].native_inventory(meta.key_type).algorithm,
            crate::inventory::NativeAlgorithm::HmacSha256
        );
    }

    #[tokio::test]
    async fn mac_usage_limit_is_persisted_and_missing_policy_denies() {
        let mut f = Fixture::new().await;
        let mut policy = KeyPolicy::default_dek();
        policy.id = PolicyId::new("limited-mac");
        policy.applies_to = vec![KeyType::Mac];
        policy.rotation_triggers.clear();
        policy.max_usage_count = Some(2);
        f.ks.register_policy(policy.clone());
        let mut meta = f.ks.get(&f.id).await.unwrap();
        meta.policy_id = Some(policy.id);
        f.store.put(&meta).unwrap();
        let MacOutput::Tag { tag, .. } = f.mac(b"invoice", None).await.unwrap() else {
            panic!("tag expected")
        };
        assert!(matches!(
            f.mac(b"bad invoice", Some((1, &tag))).await.unwrap(),
            MacOutput::Verification { valid: false, .. }
        ));
        assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, 2);
        assert!(f.mac(b"invoice", None).await.is_err());
        assert!(f.mac(b"invoice", Some((1, &tag))).await.is_err());
        meta.policy_id = Some(PolicyId::new("unavailable-policy"));
        f.store.put(&meta).unwrap();
        assert!(f.mac(b"invoice", None).await.is_err());
    }
}

impl Keystore {
    pub(super) fn mac_key_bytes() -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        let mut key = Zeroizing::new(vec![0; 32]);
        rand_core::OsRng
            .try_fill_bytes(key.as_mut_slice())
            .map_err(|_| KeystoreError::StorageError("MAC entropy unavailable".into()))?;
        Ok(key)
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
        self.enforce_authorized_domain(authz.domain(), &id)
            .await
            .map_err(KeystoreError::PolicyViolation)?;
        if message.len() > 512 * 1024
            || verification.is_some_and(|(v, tag)| v == 0 || tag.len() != 32)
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
        if secret.len() != 32 {
            return Err(KeystoreError::StorageError(
                "invalid MAC key material".into(),
            ));
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(&secret)
            .map_err(|_| KeystoreError::StorageError("invalid MAC key material".into()))?;
        mac.update(message);
        let (output, valid) = match verification {
            None => (
                MacOutput::Tag {
                    version,
                    tag: mac.finalize().into_bytes().into(),
                },
                None,
            ),
            Some((_, tag)) => {
                let valid = mac.verify_slice(tag).is_ok();
                (MacOutput::Verification { version, valid }, Some(valid))
            }
        };
        meta.usage_count = meta
            .usage_count
            .checked_add(1)
            .ok_or_else(|| KeystoreError::PolicyViolation("MAC usage exhausted".into()))?;
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta)?;
        self.audit.record(AuditEvent::key_event(
            &id,
            meta.key_type,
            meta.state,
            AuditAction::MacPerformed {
                key_version: version,
                payload_bytes: message.len(),
                verification: verification.is_some(),
                valid,
            },
        ));
        Ok(output)
    }
}
