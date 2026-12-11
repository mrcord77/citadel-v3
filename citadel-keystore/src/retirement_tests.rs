use super::*;
use crate::retirement::{RetainedReferenceKind, RetentionChange};
use crate::{FileBackend, InMemoryAuditSink, StorageBackend};

struct Fixture {
    root: tempfile::TempDir,
    _authority_root: tempfile::TempDir,
    authority: crate::revocations::Revocations,
    storage: Arc<FileBackend>,
    store: Keystore,
    key: KeyId,
}

impl Fixture {
    async fn new() -> Self {
        Self::new_for(KeyType::DataEncrypting).await
    }

    async fn new_for(leaf_type: KeyType) -> Self {
        let root = tempfile::tempdir().unwrap();
        let (authority_root, authority, _) = crate::revocations::credential_tests::authority();
        let storage = Arc::new(FileBackend::with_test_authority(
            &root.path().join("keys"),
            authority.clone(),
        ));
        let store = Keystore::with_master_key(
            storage.clone(),
            Arc::new(InMemoryAuditSink::new()),
            [0x42; 32],
        );
        let mut parent = None;
        for kind in [
            KeyType::Root,
            KeyType::Domain,
            KeyType::KeyEncrypting,
            leaf_type,
        ] {
            let key = store
                .generate("original metadata", kind, None, parent)
                .await
                .unwrap();
            store.activate(&key).await.unwrap();
            parent = Some(key);
        }
        Self {
            root,
            _authority_root: authority_root,
            authority,
            storage,
            store,
            key: parent.unwrap(),
        }
    }

    async fn enroll(&self) {
        self.store
            .change_retention_inventory(
                &self.key,
                &RetentionChange::Enroll {
                    inventory_id: "inventory-1".into(),
                    declared_complete: true,
                },
                "owner-a",
            )
            .await
            .unwrap();
    }

    async fn destroy(&self) {
        self.store
            .revoke(&self.key, "fixture destruction")
            .await
            .unwrap();
        self.store.destroy(&self.key).await.unwrap();
    }

    fn retain(expected_revision: u64) -> RetentionChange {
        RetentionChange::Retain {
            reference_id: "backup-1".into(),
            kind: RetainedReferenceKind::Backup,
            content_sha256: "01".repeat(32),
            key_versions: vec![1],
            expected_revision,
        }
    }
}

#[tokio::test]
async fn ed25519_retirement_preserves_tombstone_after_stale_metadata_restore() {
    classical_retirement_preserves_tombstone_after_stale_metadata_restore(KeyType::Ed25519).await;
}

#[tokio::test]
async fn p256_retirement_preserves_tombstone_after_stale_metadata_restore() {
    classical_retirement_preserves_tombstone_after_stale_metadata_restore(KeyType::EcdsaP256).await;
}

#[tokio::test]
async fn p384_retirement_preserves_tombstone_after_stale_metadata_restore() {
    classical_retirement_preserves_tombstone_after_stale_metadata_restore(KeyType::EcdsaP384).await;
}

async fn classical_retirement_preserves_tombstone_after_stale_metadata_restore(kind: KeyType) {
    let mut fixture = Fixture::new_for(kind).await;
    let mut rules = citadel_core::StateEnforcer::new();
    rules.register_key(fixture.key.to_string(), None);
    let enforcer = Arc::new(RwLock::new(rules));
    fixture.store.set_enforcer(enforcer.clone());
    let payload = vec![0x35; if kind == KeyType::EcdsaP384 { 48 } else { 32 }];
    let cap = enforcer
        .read()
        .await
        .authorize_sign(fixture.key.as_str(), None, &payload)
        .unwrap();
    let signed = if matches!(kind, KeyType::Ed25519 | KeyType::SlhDsaSha2128s) {
        fixture.store.sign_message_authorized(&cap, &payload).await
    } else {
        fixture.store.sign_digest_authorized(&cap, &payload).await
    };
    assert!(signed.is_ok());
    let file = fixture
        .root
        .path()
        .join("keys")
        .join(format!("{}.json", fixture.key));
    let stale = std::fs::read(&file).unwrap();
    fixture.enroll().await;
    fixture.destroy().await;
    fixture
        .store
        .retire_key_metadata(&fixture.key, "retire-ed25519", 0, 1, "owner-a")
        .await
        .unwrap();
    let compacted: KeyMetadata = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(compacted.name, "retired");
    assert!(compacted.retirement.is_some());
    std::fs::write(&file, stale).unwrap();
    let restored = fixture.store.get(&fixture.key).await.unwrap();
    assert!(restored.retirement.is_some());
    assert_eq!(restored.state, KeyState::Destroyed);
    assert!(fixture.store.activate(&fixture.key).await.is_err());
    let cap = enforcer
        .read()
        .await
        .authorize_sign(fixture.key.as_str(), None, &payload)
        .unwrap();
    let denied = if matches!(kind, KeyType::Ed25519 | KeyType::SlhDsaSha2128s) {
        fixture.store.sign_message_authorized(&cap, &payload).await
    } else {
        fixture.store.sign_digest_authorized(&cap, &payload).await
    };
    assert!(denied.is_err());
}

#[tokio::test]
async fn retirement_requires_prior_destruction_known_inventory_and_released_references() {
    let fixture = Fixture::new().await;
    assert!(fixture
        .store
        .retire_key_metadata(&fixture.key, "retire", 0, 1, "owner-a")
        .await
        .is_err());
    fixture.destroy().await;
    assert!(fixture
        .store
        .retire_key_metadata(&fixture.key, "retire", 0, 1, "owner-a")
        .await
        .is_err());
    assert!(fixture
        .store
        .change_retention_inventory(
            &fixture.key,
            &RetentionChange::Enroll {
                inventory_id: "unknown".into(),
                declared_complete: false
            },
            "owner-a"
        )
        .await
        .is_err());
    fixture.enroll().await;
    let held = fixture
        .store
        .change_retention_inventory(&fixture.key, &Fixture::retain(1), "owner-a")
        .await
        .unwrap();
    assert_eq!(held.revision, 2);
    assert_eq!(
        fixture
            .store
            .change_retention_inventory(&fixture.key, &Fixture::retain(1), "owner-a")
            .await
            .unwrap(),
        held
    );
    assert!(fixture
        .store
        .retire_key_metadata(&fixture.key, "retire", 0, 2, "owner-a")
        .await
        .is_err());
    let released = fixture
        .store
        .change_retention_inventory(
            &fixture.key,
            &RetentionChange::Release {
                reference_id: "backup-1".into(),
                evidence_sha256: "02".repeat(32),
                expected_revision: 2,
            },
            "owner-b",
        )
        .await
        .unwrap();
    assert_eq!(released.revision, 3);
    assert!(!released.references["backup-1"].active);
    assert!(fixture
        .store
        .change_retention_inventory(&fixture.key, &Fixture::retain(1), "owner-a")
        .await
        .is_err());
    assert!(fixture
        .store
        .retire_key_metadata(&fixture.key, "retire", 0, 2, "owner-a")
        .await
        .is_err());
    let receipt = fixture
        .store
        .retire_key_metadata(&fixture.key, "retire", 0, 3, "owner-a")
        .await
        .unwrap();
    assert_eq!(receipt.inventory_revision, 3);
    assert_eq!(
        fixture
            .store
            .retire_key_metadata(&fixture.key, "retire", 0, 3, "owner-a")
            .await
            .unwrap(),
        receipt
    );
    assert!(fixture
        .store
        .retire_key_metadata(&fixture.key, "other", 0, 3, "owner-a")
        .await
        .is_err());
    assert!(fixture
        .store
        .change_retention_inventory(&fixture.key, &Fixture::retain(3), "owner-a")
        .await
        .is_err());
}

#[tokio::test]
async fn denied_destruction_keeps_exact_current_metadata_and_secret_material() {
    let fixture = Fixture::new().await;
    fixture.enroll().await;
    fixture
        .store
        .change_retention_inventory(&fixture.key, &Fixture::retain(1), "owner-a")
        .await
        .unwrap();
    fixture
        .store
        .revoke(&fixture.key, "fixture denial")
        .await
        .unwrap();
    let file = fixture
        .root
        .path()
        .join("keys")
        .join(format!("{}.json", fixture.key));
    let before = std::fs::read(&file).unwrap();
    assert!(fixture.store.destroy(&fixture.key).await.is_err());
    assert_eq!(std::fs::read(&file).unwrap(), before);
    // Exercise the final authority gate directly, after bypassing the native
    // preflight, to model a reference winning the race before publication.
    let mut candidate = fixture.store.get(&fixture.key).await.unwrap();
    candidate.state = KeyState::Destroyed;
    for version in &mut candidate.versions {
        version.secret_key_material.zeroize_and_destroy();
        version.public_key_hex = "DESTROYED".into();
    }
    assert!(fixture.storage.destroy_key_metadata(&candidate).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), before);
    let stored: KeyMetadata = serde_json::from_slice(&before).unwrap();
    assert!(!stored.versions[0].is_destroyed());
}

#[tokio::test]
async fn stale_and_missing_metadata_preserve_tombstone_denial_and_exact_sibling_recovery() {
    let fixture = Fixture::new().await;
    let parent = fixture.store.get(&fixture.key).await.unwrap().parent_id;
    let sibling = fixture
        .store
        .generate("surviving invoice", KeyType::DataEncrypting, None, parent)
        .await
        .unwrap();
    fixture.store.activate(&sibling).await.unwrap();
    let aad = Aad::raw(b"invoice");
    let context = Context::raw(b"retirement");
    let purpose = CiphertextPurpose::StoredRecordV1("invoice");
    let old = fixture
        .store
        .encrypt_for(&fixture.key, b"old invoice", &aad, &context, purpose)
        .await
        .unwrap();
    let good = fixture
        .store
        .encrypt_for(
            &sibling,
            b"surviving exact invoice",
            &aad,
            &context,
            purpose,
        )
        .await
        .unwrap();
    let file = fixture
        .root
        .path()
        .join("keys")
        .join(format!("{}.json", fixture.key));
    let stale = std::fs::read(&file).unwrap();
    fixture.destroy().await;
    fixture.enroll().await;
    let receipt = fixture
        .store
        .retire_key_metadata(&fixture.key, "retire", 0, 1, "owner-a")
        .await
        .unwrap();
    std::fs::write(&file, stale).unwrap();
    assert_eq!(
        fixture.store.get(&fixture.key).await.unwrap().retirement,
        Some(receipt.clone())
    );
    assert!(fixture
        .store
        .decrypt_for(&old, &aad, &context, purpose)
        .await
        .is_err());
    assert_eq!(
        fixture
            .store
            .decrypt_for(&good, &aad, &context, purpose)
            .await
            .unwrap(),
        b"surviving exact invoice"
    );
    assert_eq!(
        fixture
            .store
            .retire_key_metadata(&fixture.key, "retire", 0, 1, "owner-a")
            .await
            .unwrap(),
        receipt
    );
    let compacted: KeyMetadata = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(compacted.name, "retired");
    assert!(compacted
        .versions
        .iter()
        .all(|version| version.is_destroyed() && version.wrapping_key_id.is_none()));
    fixture.storage.delete(&fixture.key).unwrap();
    let reopened = Keystore::with_master_key(
        Arc::new(FileBackend::with_test_authority(
            &fixture.root.path().join("keys"),
            fixture.authority.clone(),
        )),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    assert_eq!(
        reopened.get(&fixture.key).await.unwrap().retirement,
        Some(receipt)
    );
    assert_eq!(
        reopened
            .list_keys()
            .await
            .unwrap()
            .iter()
            .filter(|metadata| metadata.id == fixture.key)
            .count(),
        1
    );
    assert_eq!(
        reopened
            .decrypt_for(&good, &aad, &context, purpose)
            .await
            .unwrap(),
        b"surviving exact invoice"
    );
    assert!(crate::validate_wrapping_graph(&reopened.list_keys().await.unwrap()).is_empty());
    assert!(reopened.activate(&fixture.key).await.is_err());
    assert!(reopened.rotate(&fixture.key).await.is_err());
    assert!(reopened
        .set_version_disabled(&fixture.key, 1, false, 1)
        .await
        .is_err());
}

#[tokio::test]
async fn retirement_rejects_named_bindings_unknown_catalogs_and_foreign_purpose() {
    let fixture = Fixture::new().await;
    fixture.destroy().await;
    fixture.enroll().await;
    let catalog = fixture.root.path().join("resource-collections.json");
    std::fs::write(
        &catalog,
        serde_json::to_vec(&serde_json::json!({"schema_version":2,"resources":{
        "bound":{"id":fixture.key.as_str(),"kind":"keys"}}}))
        .unwrap(),
    )
    .unwrap();
    assert!(fixture
        .store
        .retire_key_metadata(&fixture.key, "retire", 0, 1, "owner-a")
        .await
        .is_err());
    std::fs::write(&catalog, br#"{"schema_version":99,"resources":{}}"#).unwrap();
    assert!(fixture
        .store
        .retire_key_metadata(&fixture.key, "retire", 0, 1, "owner-a")
        .await
        .is_err());
    std::fs::remove_file(catalog).unwrap();
    let mut unsupported = fixture.store.get(&fixture.key).await.unwrap();
    unsupported.versions[0].record_suite = Some(RecordSuite::DualProvider);
    fixture.storage.put(&unsupported).unwrap();
    assert!(fixture
        .store
        .retire_key_metadata(&fixture.key, "retire", 0, 1, "owner-a")
        .await
        .is_err());
}

#[tokio::test]
async fn retained_reference_and_retirement_race_has_one_atomic_winner() {
    let fixture = Fixture::new().await;
    fixture.destroy().await;
    fixture.enroll().await;
    let metadata = fixture.store.get(&fixture.key).await.unwrap();
    let domain = fixture
        .store
        .resolve_domain_for_key(&fixture.key)
        .await
        .unwrap();
    let request = RetirementRequest {
        operation_id: "retire".into(),
        actor_key_id: "owner-a".into(),
        domain_id: domain,
        expected_primary_revision: 0,
        inventory_revision: 1,
    };
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let authority = fixture.authority.clone();
    let start = barrier.clone();
    let retiring = std::thread::spawn(move || {
        start.wait();
        authority.retain_retirement(&metadata, &request, Timestamp::now())
    });
    let authority = fixture.authority.clone();
    let id = fixture.key.clone();
    let retaining = std::thread::spawn(move || {
        barrier.wait();
        authority.change_key_retention(&id, &Fixture::retain(1), "owner-a", Timestamp::now())
    });
    let retired = retiring.join().unwrap();
    let retained = retaining.join().unwrap();
    assert_ne!(retired.is_ok(), retained.is_ok());
    let inventory = fixture
        .store
        .retention_inventory(&fixture.key)
        .await
        .unwrap()
        .unwrap();
    if retired.is_ok() {
        assert!(fixture
            .store
            .get(&fixture.key)
            .await
            .unwrap()
            .retirement
            .is_some());
        assert!(inventory.references.is_empty());
    } else {
        assert!(fixture
            .store
            .get(&fixture.key)
            .await
            .unwrap()
            .retirement
            .is_none());
        assert!(inventory.references["backup-1"].active);
    }
}
#[tokio::test]
async fn rsa_retirement_preserves_tombstone_after_stale_restore() {
    use aws_lc_rs::rsa::{OaepPublicEncryptingKey, PublicEncryptingKey, OAEP_SHA256_MGF1SHA256};
    let mut f = Fixture::new_for(KeyType::RsaOaep3072Sha256).await;
    let mut rules = citadel_core::StateEnforcer::new();
    rules.register_key(f.key.to_string(), None);
    let rules = Arc::new(RwLock::new(rules));
    f.store.set_enforcer(rules.clone());
    let meta = f.store.get(&f.key).await.unwrap();
    let public =
        PublicEncryptingKey::from_der(&hex::decode(&meta.versions[0].public_key_hex).unwrap())
            .unwrap();
    let public = OaepPublicEncryptingKey::new(public).unwrap();
    let mut ct = vec![0; public.ciphertext_size()];
    public
        .encrypt(
            &OAEP_SHA256_MGF1SHA256,
            b"record before retirement",
            &mut ct,
            None,
        )
        .unwrap();
    let cap = rules
        .read()
        .await
        .authorize_rsa_oaep(f.key.as_str(), None, 1, &ct)
        .unwrap();
    assert_eq!(
        &*f.store
            .rsa_oaep_decrypt_authorized(&cap, 1, &ct)
            .await
            .unwrap(),
        b"record before retirement"
    );
    let file = f.root.path().join("keys").join(format!("{}.json", f.key));
    let stale = std::fs::read(&file).unwrap();
    f.enroll().await;
    f.destroy().await;
    f.store
        .retire_key_metadata(&f.key, "retire-rsa", 0, 1, "owner-a")
        .await
        .unwrap();
    let compacted: KeyMetadata = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(compacted.name, "retired");
    assert!(compacted.retirement.is_some());
    std::fs::write(&file, stale).unwrap();
    let restored = f.store.get(&f.key).await.unwrap();
    assert!(restored.retirement.is_some());
    assert_eq!(restored.state, KeyState::Destroyed);
    let cap = rules
        .read()
        .await
        .authorize_rsa_oaep(f.key.as_str(), None, 1, &ct)
        .unwrap();
    assert!(f
        .store
        .rsa_oaep_decrypt_authorized(&cap, 1, &ct)
        .await
        .is_err());
}

#[tokio::test]
async fn secp256k1_retirement_retains_denial() {
    classical_retirement_preserves_tombstone_after_stale_metadata_restore(KeyType::EcdsaSecp256k1)
        .await;
}

#[tokio::test]
async fn rsa_signing_retains_permanent_denials() {
    classical_retirement_preserves_tombstone_after_stale_metadata_restore(
        KeyType::RsaPss3072Sha256,
    )
    .await;
    classical_retirement_preserves_tombstone_after_stale_metadata_restore(
        KeyType::RsaPkcs13072Sha256,
    )
    .await;
}

#[cfg(feature = "slh-signing")]
#[tokio::test]
async fn slh_retained_lifecycle() {
    #[cfg(feature = "slh-signing")]
    let _slh_test_guard = crate::keystore::slh_sign::TEST_LOCK.lock().await;
    classical_retirement_preserves_tombstone_after_stale_metadata_restore(KeyType::SlhDsaSha2128s)
        .await;
}
