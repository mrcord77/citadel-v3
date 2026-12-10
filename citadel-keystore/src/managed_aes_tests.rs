use super::*;
use crate::{InMemoryAuditSink, InMemoryBackend};

struct Fixture {
    ks: Keystore,
    store: Arc<dyn StorageBackend>,
    enforcer: Arc<RwLock<StateEnforcer>>,
    domain: KeyId,
    kek: KeyId,
    id: KeyId,
}

impl Fixture {
    async fn new() -> Self {
        Self::using(Arc::new(InMemoryBackend::new())).await
    }

    async fn using(store: Arc<dyn StorageBackend>) -> Self {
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
            .generate("aes", KeyType::Symmetric, None, Some(kek.clone()))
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

    async fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<ManagedAesBlob, KeystoreError> {
        let capability = self
            .enforcer
            .read()
            .await
            .authorize_managed_aes(
                self.id.as_str(),
                Some(self.domain.as_str()),
                SymmetricRequest::Encrypt { plaintext, aad },
            )
            .unwrap();
        self.ks
            .managed_aes_encrypt_authorized(&capability, plaintext, aad)
            .await
    }

    async fn decrypt(
        &self,
        blob: &ManagedAesBlob,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
        let nonce = hex::decode(&blob.nonce_hex).unwrap();
        let ciphertext = hex::decode(&blob.ciphertext_hex).unwrap();
        let capability = self
            .enforcer
            .read()
            .await
            .authorize_managed_aes(
                self.id.as_str(),
                Some(self.domain.as_str()),
                SymmetricRequest::Decrypt {
                    version: blob.key_version,
                    nonce: &nonce,
                    ciphertext: &ciphertext,
                    aad,
                },
            )
            .unwrap();
        self.ks
            .managed_aes_decrypt_authorized(&capability, blob, aad)
            .await
    }
}

#[test]
fn cavp_vectors_and_independent_binding_case() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/managed-aes256gcm.json")).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let decode = |name: &str| hex::decode(case[name].as_str().unwrap()).unwrap();
        let nonce: [u8; 12] = decode("IV").try_into().unwrap();
        let encrypted = seal(&decode("Key"), nonce, &decode("PT"), &decode("AAD")).unwrap();
        assert_eq!(
            hex::encode(&encrypted),
            case["CT"].as_str().unwrap().to_string() + case["Tag"].as_str().unwrap()
        );
        assert_eq!(
            Aes256Gcm::new_from_slice(&decode("Key"))
                .unwrap()
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &encrypted,
                        aad: &decode("AAD")
                    }
                )
                .unwrap(),
            decode("PT")
        );
    }
    let case = &vectors["binding_case"];
    let aad = hex::decode(case["aad_hex"].as_str().unwrap()).unwrap();
    let bound = bound_aad(&KeyId::new("k"), &KeyId::new("d"), 258, &aad);
    assert_eq!(hex::encode(&bound), case["bound_aad_hex"].as_str().unwrap());
    assert_eq!(
        hex::encode(seal(&[0; 32], [0; 12], &[0; 16], &bound).unwrap()),
        case["ciphertext_hex"].as_str().unwrap()
    );
}

#[tokio::test]
async fn exact_binary_recovery_fresh_nonces_and_historical_versions() {
    let f = Fixture::new().await;
    let plaintext: Vec<u8> = (0u8..=255).collect();
    let aad = b"invoice-483\x00prod";
    let one = f.encrypt(&plaintext, aad).await.unwrap();
    let two = f.encrypt(&plaintext, aad).await.unwrap();
    assert_ne!(one.nonce_hex, two.nonce_hex);
    assert_ne!(one.ciphertext_hex, two.ciphertext_hex);
    assert_eq!(&**f.decrypt(&one, aad).await.unwrap(), plaintext.as_slice());
    assert_eq!(&**f.decrypt(&one, aad).await.unwrap(), plaintext.as_slice());
    assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, 2);
    f.ks.rotate(&f.id).await.unwrap();
    let newer = f.encrypt(&plaintext, aad).await.unwrap();
    assert_eq!(newer.key_version, 2);
    assert_eq!(&**f.decrypt(&one, aad).await.unwrap(), plaintext.as_slice());
    assert_eq!(
        &**f.decrypt(&newer, aad).await.unwrap(),
        plaintext.as_slice()
    );
    f.ks.set_version_disabled(&f.id, 1, true, 1).await.unwrap();
    assert_eq!(
        f.decrypt(&one, aad).await.unwrap_err().0,
        "operation failed"
    );
    f.ks.set_version_disabled(&f.id, 1, false, 2).await.unwrap();
    assert_eq!(&**f.decrypt(&one, aad).await.unwrap(), plaintext.as_slice());
    let meta = f.ks.get(&f.id).await.unwrap();
    assert_eq!(meta.usage_count, 3);
    for version in &meta.versions {
        assert!(version.public_key_hex.is_empty());
        assert!(version.secret_key_material.is_citadel_wrapped());
        assert_eq!(
            version.native_inventory(meta.key_type).algorithm,
            crate::inventory::NativeAlgorithm::Aes256Gcm
        );
    }
}

#[tokio::test]
async fn every_aead_and_identity_input_is_bound() {
    let f = Fixture::new().await;
    let blob = f.encrypt(b"pay 36.19", b"invoice-481").await.unwrap();
    let mut cases = Vec::new();
    let mut nonce = blob.clone();
    nonce.nonce_hex.replace_range(
        0..2,
        if &nonce.nonce_hex[..2] == "00" {
            "01"
        } else {
            "00"
        },
    );
    cases.push(nonce);
    let mut ciphertext = blob.clone();
    ciphertext.ciphertext_hex.replace_range(
        0..2,
        if &ciphertext.ciphertext_hex[..2] == "00" {
            "01"
        } else {
            "00"
        },
    );
    cases.push(ciphertext);
    let mut version = blob.clone();
    version.key_version = 2;
    cases.push(version);
    for changed in cases {
        assert_eq!(
            f.decrypt(&changed, b"invoice-481").await.unwrap_err().0,
            "operation failed"
        );
    }
    assert_eq!(
        f.decrypt(&blob, b"invoice-482").await.unwrap_err().0,
        "operation failed"
    );
    let other =
        f.ks.generate("other", KeyType::Symmetric, None, Some(f.kek.clone()))
            .await
            .unwrap();
    f.ks.activate(&other).await.unwrap();
    f.enforcer
        .write()
        .await
        .register_key(other.to_string(), Some(f.domain.to_string()));
    // Equal raw keys make the identity binding, rather than random key
    // differences, responsible for rejecting a ciphertext relabelled to B.
    let original = f.ks.get(&f.id).await.unwrap();
    let secret =
        f.ks.unwrap_key_version(&f.id, &original.versions[0], 0)
            .await
            .unwrap();
    let mut meta = f.ks.get(&other).await.unwrap();
    let (material, _, _) =
        f.ks.wrap_secret_key_for(&other, 1, Some(&f.kek), &secret)
            .await
            .unwrap();
    meta.versions[0].secret_key_material = material;
    f.store.put(&meta).unwrap();
    let mut relabelled = blob.clone();
    relabelled.key_id = other.to_string();
    let nonce = hex::decode(&relabelled.nonce_hex).unwrap();
    let ciphertext = hex::decode(&relabelled.ciphertext_hex).unwrap();
    let cap = f
        .enforcer
        .read()
        .await
        .authorize_managed_aes(
            other.as_str(),
            Some(f.domain.as_str()),
            SymmetricRequest::Decrypt {
                version: 1,
                nonce: &nonce,
                ciphertext: &ciphertext,
                aad: b"invoice-481",
            },
        )
        .unwrap();
    assert_eq!(
        f.ks.managed_aes_decrypt_authorized(&cap, &relabelled, b"invoice-481")
            .await
            .unwrap_err()
            .0,
        "operation failed"
    );
}

#[tokio::test]
async fn capability_reuse_cannot_change_operation_plaintext_aad_or_ciphertext() {
    let f = Fixture::new().await;
    for (plaintext, aad) in [
        (b"changed".as_slice(), b"record".as_slice()),
        (b"invoice".as_slice(), b"other".as_slice()),
    ] {
        let cap = f
            .enforcer
            .read()
            .await
            .authorize_managed_aes(
                f.id.as_str(),
                Some(f.domain.as_str()),
                SymmetricRequest::Encrypt {
                    plaintext: b"invoice",
                    aad: b"record",
                },
            )
            .unwrap();
        assert!(f
            .ks
            .managed_aes_encrypt_authorized(&cap, plaintext, aad)
            .await
            .is_err());
    }
    let blob = f.encrypt(b"invoice", b"record").await.unwrap();
    let cap = f
        .enforcer
        .read()
        .await
        .authorize_managed_aes(
            f.id.as_str(),
            Some(f.domain.as_str()),
            SymmetricRequest::Encrypt {
                plaintext: b"invoice",
                aad: b"record",
            },
        )
        .unwrap();
    assert!(f
        .ks
        .managed_aes_decrypt_authorized(&cap, &blob, b"record")
        .await
        .is_err());
    let cap = f
        .enforcer
        .read()
        .await
        .authorize_mac(f.id.as_str(), Some(f.domain.as_str()), b"invoice", None)
        .unwrap();
    assert!(f
        .ks
        .managed_aes_encrypt_authorized(&cap, b"invoice", b"record")
        .await
        .is_err());
    let cap = f
        .enforcer
        .read()
        .await
        .authorize_managed_aes(
            f.id.as_str(),
            Some(f.domain.as_str()),
            SymmetricRequest::Encrypt {
                plaintext: b"invoice",
                aad: b"record",
            },
        )
        .unwrap();
    f.ks.revoke(&f.id, "revoked after authorization")
        .await
        .unwrap();
    assert!(f
        .ks
        .managed_aes_encrypt_authorized(&cap, b"invoice", b"record")
        .await
        .is_err());
}

#[tokio::test]
async fn durable_budget_blocks_new_encryption_and_preserves_authorized_recovery() {
    let f = Fixture::new().await;
    let blob = f.encrypt(b"invoice", b"record").await.unwrap();
    let mut meta = f.ks.get(&f.id).await.unwrap();
    meta.usage_count = MAX_ENCRYPTIONS;
    f.store.put(&meta).unwrap();
    assert!(f.encrypt(b"invoice", b"record").await.is_err());
    assert_eq!(&**f.decrypt(&blob, b"record").await.unwrap(), b"invoice");
    assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, MAX_ENCRYPTIONS);
    meta.usage_count = 0;
    f.store.put(&meta).unwrap();
    assert!(f.encrypt(b"invoice", b"record").await.is_err());
    f.ks.revoke(&f.kek, "compromised custody").await.unwrap();
    assert!(f.decrypt(&blob, b"record").await.is_err());
}

#[tokio::test]
async fn symmetric_purpose_and_hierarchy_are_enforced() {
    let f = Fixture::new().await;
    assert!(f
        .ks
        .generate("bad", KeyType::Symmetric, None, Some(f.domain.clone()))
        .await
        .is_err());
    assert!(f
        .ks
        .generate_for_suite(
            "bad",
            KeyType::Symmetric,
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
    let cap = f
        .enforcer
        .read()
        .await
        .authorize_sign(f.id.as_str(), Some(f.domain.as_str()), b"invoice")
        .unwrap();
    assert!(f.ks.sign_authorized(&cap, b"invoice").await.is_err());
    let cap = f
        .enforcer
        .read()
        .await
        .authorize_mac(f.id.as_str(), Some(f.domain.as_str()), b"invoice", None)
        .unwrap();
    assert!(f.ks.mac_authorized(&cap, b"invoice", None).await.is_err());
}

#[tokio::test]
async fn policy_limits_preserve_old_reads_until_strict_expiration() {
    let mut f = Fixture::new().await;
    let mut policy = KeyPolicy::default_dek();
    policy.id = PolicyId::new("aes-limited");
    policy.applies_to = vec![KeyType::Symmetric];
    policy.rotation_triggers.clear();
    policy.max_usage_count = Some(1);
    f.ks.register_policy(policy.clone());
    let mut meta = f.ks.get(&f.id).await.unwrap();
    meta.policy_id = Some(policy.id.clone());
    f.store.put(&meta).unwrap();
    let blob = f.encrypt(b"invoice", b"record").await.unwrap();
    assert!(f.encrypt(b"invoice", b"record").await.is_err());
    assert_eq!(&**f.decrypt(&blob, b"record").await.unwrap(), b"invoice");
    policy.enforce_cryptoperiod = true;
    policy.max_lifetime = Some(Duration::from_secs(1));
    f.ks.register_policy(policy);
    let mut meta = f.ks.get(&f.id).await.unwrap();
    meta.activated_at = Some(Timestamp::from_second(0).unwrap());
    f.store.put(&meta).unwrap();
    assert!(f.decrypt(&blob, b"record").await.is_err());
    meta.policy_id = Some(PolicyId::new("missing-policy"));
    f.store.put(&meta).unwrap();
    assert!(f.encrypt(b"invoice", b"record").await.is_err());
    assert!(f.decrypt(&blob, b"record").await.is_err());
}

#[tokio::test]
async fn invocation_reservation_errors_never_return_a_ciphertext() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct FaultStore {
        inner: InMemoryBackend,
        fault: AtomicUsize,
    }
    impl StorageBackend for FaultStore {
        fn reserve_managed_aes_usage(
            &self,
            id: &KeyId,
            observed: u64,
            limit: u64,
        ) -> Result<Option<u64>, KeystoreError> {
            self.inner.reserve_managed_aes_usage(id, observed, limit)
        }
        fn get(&self, id: &KeyId) -> Result<Option<KeyMetadata>, KeystoreError> {
            self.inner.get(id)
        }
        fn put(&self, meta: &KeyMetadata) -> Result<(), KeystoreError> {
            let fault = self.fault.swap(0, Ordering::SeqCst);
            if fault == 1 {
                return Err(KeystoreError::StorageError(
                    "fixture before reservation".into(),
                ));
            }
            self.inner.put(meta)?;
            if fault == 2 {
                return Err(KeystoreError::StorageError(
                    "fixture after reservation".into(),
                ));
            }
            Ok(())
        }
        fn delete(&self, id: &KeyId) -> Result<(), KeystoreError> {
            self.inner.delete(id)
        }
        fn list(&self) -> Result<Vec<KeyMetadata>, KeystoreError> {
            self.inner.list()
        }
        fn list_by_state(&self, state: KeyState) -> Result<Vec<KeyMetadata>, KeystoreError> {
            self.inner.list_by_state(state)
        }
        fn list_by_parent(&self, id: &KeyId) -> Result<Vec<KeyMetadata>, KeystoreError> {
            self.inner.list_by_parent(id)
        }
    }
    for fault in [1, 2] {
        let store = Arc::new(FaultStore {
            inner: InMemoryBackend::new(),
            fault: AtomicUsize::new(0),
        });
        let f = Fixture::using(store.clone()).await;
        store.fault.store(fault, Ordering::SeqCst);
        assert!(f.encrypt(b"invoice", b"record").await.is_err());
        let reserved = u64::from(fault == 2);
        assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, reserved);
        let blob = f.encrypt(b"invoice", b"record").await.unwrap();
        assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, 2);
        assert_eq!(&**f.decrypt(&blob, b"record").await.unwrap(), b"invoice");
    }
}

#[tokio::test]
async fn failed_audit_append_withholds_aes_result() {
    let mut f = Fixture::new().await;
    let blob = f.encrypt(b"invoice 301", b"billing").await.unwrap();
    assert_eq!(
        &**f.decrypt(&blob, b"billing").await.unwrap(),
        b"invoice 301"
    );
    let directory = tempfile::tempdir().unwrap();
    f.ks.audit = Arc::new(crate::audit::IntegrityChainSink::new(Arc::new(
        crate::audit::FileAuditSink::new(directory.path()),
    )));
    assert!(
        f.decrypt(&blob, b"billing").await.is_err(),
        "audit write failed but plaintext was released"
    );
    assert!(f.ks.audit_health().is_err());
    let count = f.ks.get(&f.id).await.unwrap().usage_count;
    assert!(f.encrypt(b"second invoice", b"billing").await.is_err());
    assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, count);
    f.ks.audit = Arc::new(crate::audit::FileAuditSink::new(
        directory.path().join("recovered.jsonl"),
    ));
    assert_eq!(
        &**f.decrypt(&blob, b"billing").await.unwrap(),
        b"invoice 301"
    );
}

#[tokio::test]
async fn reserved_provisioning_is_concurrent_idempotent_and_preserves_existing_material() {
    let fixture = Fixture::new().await;
    let id = KeyId::generate();
    let (first, retry) = tokio::join!(
        fixture
            .ks
            .provision_symmetric(id.clone(), "invoice-handle", fixture.kek.clone()),
        fixture
            .ks
            .provision_symmetric(id.clone(), "invoice-handle", fixture.kek.clone()),
    );
    assert_eq!(first.unwrap(), id);
    assert_eq!(retry.unwrap(), id);
    let before = serde_json::to_vec(&fixture.ks.get(&id).await.unwrap()).unwrap();
    fixture
        .ks
        .provision_symmetric(id.clone(), "invoice-handle", fixture.kek.clone())
        .await
        .unwrap();
    assert_eq!(
        before,
        serde_json::to_vec(&fixture.ks.get(&id).await.unwrap()).unwrap()
    );
    assert_eq!(fixture.ks.list_keys().await.unwrap().len(), 5);
    assert!(fixture
        .ks
        .provision_symmetric(id.clone(), "different-handle", fixture.kek.clone())
        .await
        .is_err());
    assert_eq!(
        before,
        serde_json::to_vec(&fixture.ks.get(&id).await.unwrap()).unwrap()
    );
    fixture.ks.activate(&id).await.unwrap();
    fixture.ks.revoke(&id, "provisioning test").await.unwrap();
    assert!(fixture
        .ks
        .provision_symmetric(id, "invoice-handle", fixture.kek)
        .await
        .is_err());
}
