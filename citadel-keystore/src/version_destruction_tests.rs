use super::*;
use crate::{FileBackend, InMemoryAuditSink, InMemoryBackend};

fn store(storage: Arc<dyn StorageBackend>) -> Keystore {
    Keystore::with_master_key(storage, Arc::new(InMemoryAuditSink::new()), [0x42; 32])
}

async fn leaf(ks: &Keystore) -> KeyId {
    leaf_of_type(ks, KeyType::DataEncrypting).await
}

async fn leaf_of_type(ks: &Keystore, leaf_type: KeyType) -> KeyId {
    let mut parent = None;
    for kind in [
        KeyType::Root,
        KeyType::Domain,
        KeyType::KeyEncrypting,
        leaf_type,
    ] {
        let id = ks
            .generate("destruction-test", kind, None, parent)
            .await
            .unwrap();
        ks.activate(&id).await.unwrap();
        parent = Some(id);
    }
    parent.unwrap()
}

async fn sign_classical_fixture(
    ks: &Keystore,
    enforcer: &Arc<RwLock<citadel_core::StateEnforcer>>,
    id: &KeyId,
    kind: KeyType,
    payload: &[u8],
) -> Result<SignedPayload, SignError> {
    let cap = enforcer
        .read()
        .await
        .authorize_sign(id.as_str(), None, payload)
        .unwrap();
    if matches!(kind, KeyType::Ed25519 | KeyType::SlhDsaSha2128s) {
        ks.sign_message_authorized(&cap, payload).await
    } else {
        ks.sign_digest_authorized(&cap, payload).await
    }
}

#[tokio::test]
async fn ed25519_destruction_denies_signing_after_stale_metadata_restore() {
    classical_destruction_denies_signing_after_stale_metadata_restore(KeyType::Ed25519).await;
}

#[tokio::test]
async fn p256_destruction_denies_signing_after_stale_metadata_restore() {
    classical_destruction_denies_signing_after_stale_metadata_restore(KeyType::EcdsaP256).await;
}

#[tokio::test]
async fn p384_destruction_denies_signing_after_stale_metadata_restore() {
    classical_destruction_denies_signing_after_stale_metadata_restore(KeyType::EcdsaP384).await;
}

async fn classical_destruction_denies_signing_after_stale_metadata_restore(kind: KeyType) {
    use citadel_core::StateEnforcer;
    let directory = tempfile::tempdir().unwrap();
    let (_authority_dir, authority, _) = crate::revocations::credential_tests::authority();
    let backend = Arc::new(FileBackend::with_test_authority(
        &directory.path().join("keys"),
        authority.clone(),
    ));
    let mut ks = store(backend.clone());
    let id = leaf_of_type(&ks, kind).await;
    let file = directory.path().join("keys").join(format!("{id}.json"));
    let stale = std::fs::read(&file).unwrap();
    let mut rules = StateEnforcer::new();
    rules.register_key(id.to_string(), None);
    let enforcer = Arc::new(RwLock::new(rules));
    ks.set_enforcer(enforcer.clone());
    let payload = vec![0x35; if kind == KeyType::EcdsaP384 { 48 } else { 32 }];
    assert!(sign_classical_fixture(&ks, &enforcer, &id, kind, &payload)
        .await
        .is_ok());
    let now = Timestamp::now();
    ks.schedule_version_destruction(
        &id,
        1,
        "ed-request",
        0,
        due(now),
        "manager-a",
        "clearance",
        now,
    )
    .await
    .unwrap();
    ks.approve_version_destruction(&id, 1, "ed-request", 1, "manager-b", now)
        .await
        .unwrap();
    ks.execute_version_destruction(&id, 1, "ed-request", 1, "manager-b", due(now))
        .await
        .unwrap();
    assert!(sign_classical_fixture(&ks, &enforcer, &id, kind, &payload)
        .await
        .is_err());
    drop(ks);
    // Simulate restoring the stale file without rolling back the denial authority.
    std::fs::write(file, stale).unwrap();
    let mut reopened = store(backend);
    reopened.set_enforcer(enforcer.clone());
    assert!(reopened
        .get(&id)
        .await
        .unwrap()
        .get_version(1)
        .unwrap()
        .is_destroyed());
    assert!(
        sign_classical_fixture(&reopened, &enforcer, &id, kind, &payload)
            .await
            .is_err()
    );
}

fn due(now: Timestamp) -> Timestamp {
    now + jiff::SignedDuration::from_secs(MIN_DESTRUCTION_DELAY_SECONDS + 60)
}

#[tokio::test]
async fn restored_version_stays_disabled_and_recovers_original_message_after_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let (_authority_dir, authority, _) = crate::revocations::credential_tests::authority();
    let ks = store(Arc::new(FileBackend::with_test_authority(
        &directory.path().join("keys"),
        authority.clone(),
    )));
    let id = leaf(&ks).await;
    let aad = Aad::raw(b"invoice");
    let context = Context::raw(b"destruction");
    let purpose = CiphertextPurpose::StoredRecordV1("invoice-1");
    let invoice = ks
        .encrypt_for(&id, b"original invoice", &aad, &context, purpose)
        .await
        .unwrap();
    let now = Timestamp::now();
    let job = ks
        .schedule_version_destruction(
            &id,
            1,
            "request",
            0,
            due(now),
            "manager-a",
            "clearance-1",
            now,
        )
        .await
        .unwrap();
    assert_eq!(job.status, VersionDestructionStatus::AwaitingApproval);
    assert!(ks
        .decrypt_for(&invoice, &aad, &context, purpose)
        .await
        .is_err());
    assert!(ks.set_version_disabled(&id, 1, false, 1).await.is_err());
    assert!(ks
        .approve_version_destruction(&id, 1, "request", 1, "manager-a", now)
        .await
        .is_err());
    assert!(ks
        .execute_version_destruction(&id, 1, "request", 1, "manager-a", due(now))
        .await
        .is_err());
    drop(ks);
    let ks = store(Arc::new(FileBackend::with_test_authority(
        &directory.path().join("keys"),
        authority.clone(),
    )));
    let approved = ks
        .approve_version_destruction(&id, 1, "request", 1, "manager-b", now)
        .await
        .unwrap();
    assert_eq!(approved.approver_key_id.as_deref(), Some("manager-b"));
    assert!(ks
        .execute_version_destruction(&id, 1, "request", 1, "manager-b", now)
        .await
        .is_err());
    let restored = ks
        .restore_version_destruction(&id, 1, "request", 1, "manager-b", now)
        .await
        .unwrap();
    assert_eq!(restored.status, VersionDestructionStatus::Restored);
    assert!(ks.get(&id).await.unwrap().get_version(1).unwrap().disabled);
    assert_eq!(
        ks.restore_version_destruction(&id, 1, "request", 1, "manager-b", now)
            .await
            .unwrap(),
        restored
    );
    ks.set_version_disabled(&id, 1, false, 2).await.unwrap();
    assert_eq!(
        ks.decrypt_for(&invoice, &aad, &context, purpose)
            .await
            .unwrap(),
        b"original invoice"
    );
    assert!(ks
        .execute_version_destruction(&id, 1, "request", 1, "manager-b", due(now))
        .await
        .is_err());
}

#[tokio::test]
async fn approved_destruction_is_durable_idempotent_and_preserves_sibling_material() {
    let directory = tempfile::tempdir().unwrap();
    let (_authority_dir, authority, _) = crate::revocations::credential_tests::authority();
    let ks = store(Arc::new(FileBackend::with_test_authority(
        &directory.path().join("keys"),
        authority.clone(),
    )));
    let id = leaf(&ks).await;
    let aad = Aad::raw(b"invoice");
    let context = Context::raw(b"destruction");
    let purpose = CiphertextPurpose::StoredRecordV1("invoice-1");
    let old = ks
        .encrypt_for(&id, b"original invoice", &aad, &context, purpose)
        .await
        .unwrap();
    ks.rotate(&id).await.unwrap();
    let new = ks
        .encrypt_for(&id, b"new invoice", &aad, &context, purpose)
        .await
        .unwrap();
    let now = Timestamp::now();
    let job = ks
        .schedule_version_destruction(
            &id,
            1,
            "request",
            1,
            due(now),
            "manager-a",
            "clearance-1",
            now,
        )
        .await
        .unwrap();
    assert_eq!(job.scheduled_revision, 2);
    assert_eq!(
        ks.schedule_version_destruction(
            &id,
            1,
            "request",
            1,
            due(now),
            "manager-a",
            "clearance-1",
            now
        )
        .await
        .unwrap(),
        job
    );
    ks.approve_version_destruction(&id, 1, "request", 2, "manager-b", now)
        .await
        .unwrap();
    drop(ks);
    let ks = store(Arc::new(FileBackend::with_test_authority(
        &directory.path().join("keys"),
        authority.clone(),
    )));
    assert!(ks
        .restore_version_destruction(&id, 1, "request", 2, "manager-a", due(now))
        .await
        .is_err());
    let finished = ks
        .execute_version_destruction(&id, 1, "request", 2, "manager-b", due(now))
        .await
        .unwrap();
    assert_eq!(finished.status, VersionDestructionStatus::Destroyed);
    assert_eq!(finished.result_revision, Some(3));
    assert!(ks.decrypt_for(&old, &aad, &context, purpose).await.is_err());
    assert_eq!(
        ks.decrypt_for(&new, &aad, &context, purpose).await.unwrap(),
        b"new invoice"
    );
    let meta = ks.get(&id).await.unwrap();
    assert!(meta.get_version(1).unwrap().is_destroyed());
    assert!(meta.get_version(1).unwrap().validate().is_ok());
    assert!(!meta.get_version(2).unwrap().is_destroyed());
    assert_eq!(meta.current_version, 2);
    drop(ks);
    let ks = store(Arc::new(FileBackend::with_test_authority(
        &directory.path().join("keys"),
        authority.clone(),
    )));
    assert_eq!(
        ks.execute_version_destruction(&id, 1, "request", 2, "manager-b", due(now))
            .await
            .unwrap(),
        finished
    );
    assert!(ks.set_version_disabled(&id, 1, false, 3).await.is_err());
    assert_eq!(
        ks.decrypt_for(&new, &aad, &context, purpose).await.unwrap(),
        b"new invoice"
    );
}

#[tokio::test]
async fn stale_operations_and_invalid_deadlines_cannot_replace_pending_request() {
    let ks = store(Arc::new(InMemoryBackend::new()));
    let id = leaf(&ks).await;
    let now = Timestamp::now();
    assert!(ks
        .schedule_version_destruction(&id, 1, "early", 0, now, "manager-a", "clearance", now)
        .await
        .is_err());
    assert!(ks
        .schedule_version_destruction(&id, 1, "stale", 1, due(now), "manager-a", "clearance", now)
        .await
        .is_err());
    let job = ks
        .schedule_version_destruction(
            &id,
            1,
            "request",
            0,
            due(now),
            "manager-a",
            "clearance",
            now,
        )
        .await
        .unwrap();
    assert!(ks
        .schedule_version_destruction(
            &id,
            1,
            "request",
            0,
            due(now),
            "manager-b",
            "clearance",
            now
        )
        .await
        .is_err());
    assert!(ks
        .schedule_version_destruction(&id, 1, "other", 1, due(now), "manager-a", "clearance", now)
        .await
        .is_err());
    assert!(ks
        .approve_version_destruction(&id, 1, "request", 0, "manager-b", now)
        .await
        .is_err());
    ks.restore_version_destruction(&id, 1, "request", 1, "manager-a", now)
        .await
        .unwrap();
    let newer = ks
        .schedule_version_destruction(&id, 1, "newer", 2, due(now), "manager-a", "clearance", now)
        .await
        .unwrap();
    assert!(ks
        .approve_version_destruction(&id, 1, "request", job.scheduled_revision, "manager-b", now)
        .await
        .is_err());
    assert!(ks
        .restore_version_destruction(&id, 1, "request", job.scheduled_revision, "manager-a", now)
        .await
        .is_err());
    assert_eq!(ks.version_destruction(&id, 1).await.unwrap(), Some(newer));
}

#[tokio::test]
async fn live_dependencies_and_legacy_whole_key_destroy_preserve_material() {
    let storage = Arc::new(InMemoryBackend::new());
    let ks = store(storage.clone());
    let id = leaf(&ks).await;
    let other = leaf(&ks).await;
    let now = Timestamp::now();
    ks.schedule_version_destruction(
        &id,
        1,
        "request",
        0,
        due(now),
        "manager-a",
        "clearance",
        now,
    )
    .await
    .unwrap();
    ks.approve_version_destruction(&id, 1, "request", 1, "manager-b", now)
        .await
        .unwrap();
    let mut dependent = ks.get(&other).await.unwrap();
    dependent.versions[0].wrapping_key_id = Some(id.to_string());
    dependent.versions[0].wrapping_key_version = Some(1);
    storage.put(&dependent).unwrap();
    assert!(ks
        .execute_version_destruction(&id, 1, "request", 1, "manager-b", due(now))
        .await
        .is_err());
    assert!(!ks
        .get(&id)
        .await
        .unwrap()
        .get_version(1)
        .unwrap()
        .is_destroyed());
    dependent.versions[0].wrapping_key_version = None;
    storage.put(&dependent).unwrap();
    assert!(ks
        .execute_version_destruction(&id, 1, "request", 1, "manager-b", due(now))
        .await
        .is_err());
    ks.revoke(&id, "test revocation").await.unwrap();
    assert!(ks.destroy(&id).await.is_err());
    assert!(!ks
        .get(&id)
        .await
        .unwrap()
        .get_version(1)
        .unwrap()
        .is_destroyed());
}

#[tokio::test]
async fn stale_metadata_cannot_resurrect_a_destroyed_version_and_retry_cleans_it() {
    let directory = tempfile::tempdir().unwrap();
    let (_authority_dir, authority, _) = crate::revocations::credential_tests::authority();
    let key_dir = directory.path().join("keys");
    let ks = store(Arc::new(FileBackend::with_test_authority(
        &key_dir,
        authority.clone(),
    )));
    let id = leaf(&ks).await;
    ks.rotate(&id).await.unwrap();
    let now = Timestamp::now();
    ks.schedule_version_destruction(
        &id,
        1,
        "request",
        1,
        due(now),
        "manager-a",
        "clearance",
        now,
    )
    .await
    .unwrap();
    ks.approve_version_destruction(&id, 1, "request", 2, "manager-b", now)
        .await
        .unwrap();
    let metadata = key_dir.join(format!("{id}.json"));
    let stale = std::fs::read(&metadata).unwrap();
    ks.execute_version_destruction(&id, 1, "request", 2, "manager-b", due(now))
        .await
        .unwrap();
    drop(ks);
    std::fs::write(&metadata, &stale).unwrap();
    let ks = store(Arc::new(FileBackend::with_test_authority(
        &key_dir,
        authority.clone(),
    )));
    let denied = ks.get(&id).await.unwrap();
    assert!(denied.get_version(1).unwrap().is_destroyed());
    assert!(!denied.get_version(2).unwrap().is_destroyed());
    assert!(ks.set_version_disabled(&id, 1, false, 2).await.is_err());
    let result = ks
        .execute_version_destruction(&id, 1, "request", 2, "manager-b", due(now))
        .await
        .unwrap();
    assert_eq!(result.status, VersionDestructionStatus::Destroyed);
    assert_eq!(result.result_revision, Some(3));
    let persisted: KeyMetadata =
        serde_json::from_slice(&std::fs::read(&metadata).unwrap()).unwrap();
    assert!(persisted.get_version(1).unwrap().is_destroyed());
    assert!(!persisted.get_version(2).unwrap().is_destroyed());
    assert_ne!(std::fs::read(&metadata).unwrap(), stale);
}

#[tokio::test]
async fn hierarchy_provider_and_missing_authority_requests_are_rejected_without_disabling() {
    let ks = store(Arc::new(InMemoryBackend::new()));
    let root = ks
        .generate("root", KeyType::Root, None, None)
        .await
        .unwrap();
    ks.activate(&root).await.unwrap();
    let now = Timestamp::now();
    assert!(ks
        .schedule_version_destruction(
            &root,
            1,
            "request",
            0,
            due(now),
            "manager-a",
            "clearance",
            now
        )
        .await
        .is_err());
    assert!(!ks.get(&root).await.unwrap().versions[0].disabled);
    let directory = tempfile::tempdir().unwrap();
    let no_authority = store(Arc::new(
        FileBackend::new(directory.path().join("keys")).unwrap(),
    ));
    let id = leaf(&no_authority).await;
    assert!(no_authority
        .schedule_version_destruction(
            &id,
            1,
            "request",
            0,
            due(now),
            "manager-a",
            "clearance",
            now
        )
        .await
        .is_err());
    assert!(!no_authority.get(&id).await.unwrap().versions[0].disabled);
}

#[tokio::test]
async fn signing_is_denied_while_scheduled_and_recovers_exact_signature_after_restore() {
    let ks = store(Arc::new(InMemoryBackend::new()));
    let dek = leaf(&ks).await;
    let kek = ks.get(&dek).await.unwrap().parent_id.unwrap();
    let id = ks.generate_signing_key("signing", None, kek).await.unwrap();
    ks.activate(&id).await.unwrap();
    let message = b"approved invoice";
    let signature = ks.sign(&id, message).await.unwrap();
    let now = Timestamp::now();
    ks.schedule_version_destruction(
        &id,
        1,
        "request",
        0,
        due(now),
        "manager-a",
        "clearance",
        now,
    )
    .await
    .unwrap();
    assert!(ks.sign(&id, message).await.is_err());
    assert!(ks.verify_signature(&id, message, &signature).await.is_err());
    ks.restore_version_destruction(&id, 1, "request", 1, "manager-a", now)
        .await
        .unwrap();
    assert!(ks.sign(&id, message).await.is_err());
    ks.set_version_disabled(&id, 1, false, 2).await.unwrap();
    assert!(ks.verify_signature(&id, message, &signature).await.unwrap());
    assert!(ks.sign(&id, message).await.is_ok());
}
#[tokio::test]
async fn rsa_destruction_denies_after_stale_metadata_restore() {
    use aws_lc_rs::rsa::{OaepPublicEncryptingKey, PublicEncryptingKey, OAEP_SHA256_MGF1SHA256};
    use citadel_core::StateEnforcer;
    let directory = tempfile::tempdir().unwrap();
    let (_authority_dir, authority, _) = crate::revocations::credential_tests::authority();
    let backend = Arc::new(FileBackend::with_test_authority(
        &directory.path().join("keys"),
        authority,
    ));
    let mut ks = store(backend.clone());
    let id = leaf_of_type(&ks, KeyType::RsaOaep3072Sha256).await;
    let file = directory.path().join("keys").join(format!("{id}.json"));
    let stale = std::fs::read(&file).unwrap();
    let meta = ks.get(&id).await.unwrap();
    let public =
        PublicEncryptingKey::from_der(&hex::decode(&meta.versions[0].public_key_hex).unwrap())
            .unwrap();
    let public = OaepPublicEncryptingKey::new(public).unwrap();
    let mut ct = vec![0; public.ciphertext_size()];
    public
        .encrypt(
            &OAEP_SHA256_MGF1SHA256,
            b"historical patient record",
            &mut ct,
            None,
        )
        .unwrap();
    let mut rules = StateEnforcer::new();
    rules.register_key(id.to_string(), None);
    let rules = Arc::new(RwLock::new(rules));
    ks.set_enforcer(rules.clone());
    let cap = rules
        .read()
        .await
        .authorize_rsa_oaep(id.as_str(), None, 1, &ct)
        .unwrap();
    assert_eq!(
        &*ks.rsa_oaep_decrypt_authorized(&cap, 1, &ct).await.unwrap(),
        b"historical patient record"
    );
    let now = Timestamp::now();
    ks.schedule_version_destruction(
        &id,
        1,
        "rsa-request",
        0,
        due(now),
        "manager-a",
        "clearance",
        now,
    )
    .await
    .unwrap();
    ks.approve_version_destruction(&id, 1, "rsa-request", 1, "manager-b", now)
        .await
        .unwrap();
    ks.execute_version_destruction(&id, 1, "rsa-request", 1, "manager-b", due(now))
        .await
        .unwrap();
    let cap = rules
        .read()
        .await
        .authorize_rsa_oaep(id.as_str(), None, 1, &ct)
        .unwrap();
    assert!(ks.rsa_oaep_decrypt_authorized(&cap, 1, &ct).await.is_err());
    drop(ks);
    std::fs::write(file, stale).unwrap();
    let mut reopened = store(backend);
    reopened.set_enforcer(rules.clone());
    assert!(reopened
        .get(&id)
        .await
        .unwrap()
        .get_version(1)
        .unwrap()
        .is_destroyed());
    let cap = rules
        .read()
        .await
        .authorize_rsa_oaep(id.as_str(), None, 1, &ct)
        .unwrap();
    assert!(reopened
        .rsa_oaep_decrypt_authorized(&cap, 1, &ct)
        .await
        .is_err());
}

#[tokio::test]
async fn secp256k1_destruction_retains_denial() {
    classical_destruction_denies_signing_after_stale_metadata_restore(KeyType::EcdsaSecp256k1)
        .await;
}

#[tokio::test]
async fn rsa_signing_retains_permanent_denials() {
    classical_destruction_denies_signing_after_stale_metadata_restore(KeyType::RsaPss3072Sha256)
        .await;
    classical_destruction_denies_signing_after_stale_metadata_restore(KeyType::RsaPkcs13072Sha256)
        .await;
}

#[cfg(feature = "slh-signing")]
#[tokio::test]
async fn slh_retained_lifecycle() {
    #[cfg(feature = "slh-signing")]
    let _slh_test_guard = crate::keystore::slh_sign::TEST_LOCK.lock().await;
    classical_destruction_denies_signing_after_stale_metadata_restore(KeyType::SlhDsaSha2128s)
        .await;
}
