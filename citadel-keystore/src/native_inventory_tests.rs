use super::*;
use crate::{inventory::*, InMemoryAuditSink, InMemoryBackend};

#[tokio::test]
async fn conditional_rotation_storage_error_before_and_after_commit() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct FaultStore {
        inner: InMemoryBackend,
        fault: AtomicUsize,
    }
    impl StorageBackend for FaultStore {
        fn get(&self, id: &KeyId) -> Result<Option<KeyMetadata>, KeystoreError> {
            self.inner.get(id)
        }
        fn put(&self, meta: &KeyMetadata) -> Result<(), KeystoreError> {
            let fault = self.fault.swap(0, Ordering::SeqCst);
            if fault == 1 {
                return Err(KeystoreError::StorageError("fixture before commit".into()));
            }
            self.inner.put(meta)?;
            if fault == 2 {
                return Err(KeystoreError::StorageError("fixture after commit".into()));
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
        let storage = Arc::new(FaultStore {
            inner: InMemoryBackend::new(),
            fault: AtomicUsize::new(0),
        });
        let ks = Keystore::with_master_key(
            storage.clone(),
            Arc::new(InMemoryAuditSink::new()),
            [0x42; 32],
        );
        let id = ks
            .generate("rotation-fault", KeyType::Root, None, None)
            .await
            .unwrap();
        ks.activate(&id).await.unwrap();
        let before = serde_json::to_value(ks.get(&id).await.unwrap()).unwrap();
        storage.fault.store(fault, Ordering::SeqCst);
        assert!(ks.rotate_if_revision(&id, 0).await.is_err());
        if fault == 1 {
            assert_eq!(
                serde_json::to_value(ks.get(&id).await.unwrap()).unwrap(),
                before
            );
        }
        drop(ks);
        let ks = Keystore::with_master_key(storage, Arc::new(InMemoryAuditSink::new()), [0x42; 32]);
        let retry = ks.rotate_if_revision(&id, 0).await;
        if fault == 1 {
            assert_eq!(retry.unwrap(), (2, 1));
        } else {
            assert!(matches!(
                retry.unwrap_err().0,
                KeystoreError::PolicyViolation(_)
            ));
        }
        let meta = ks.get(&id).await.unwrap();
        assert_eq!(
            (
                meta.versions.len(),
                meta.current_version,
                meta.primary_revision
            ),
            (2, 2, 1)
        );
    }
}

#[tokio::test]
async fn conditional_rotation_concurrency_reopen_and_history() {
    let directory = tempfile::tempdir().unwrap();
    let ks = Arc::new(Keystore::with_master_key(
        Arc::new(crate::FileBackend::new(directory.path()).unwrap()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    ));
    let mut parent = None;
    for kind in [
        KeyType::Root,
        KeyType::Domain,
        KeyType::KeyEncrypting,
        KeyType::DataEncrypting,
    ] {
        let id = ks
            .generate("rotation-at-revision", kind, None, parent)
            .await
            .unwrap();
        ks.activate(&id).await.unwrap();
        parent = Some(id);
    }
    let id = parent.unwrap();
    let aad = Aad::raw(b"rotation");
    let ctx = Context::raw(b"rotation");
    let purpose = CiphertextPurpose::StoredRecordV1("rotation");
    let old = ks
        .encrypt_for(&id, b"old rotation canary", &aad, &ctx, purpose)
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let (ks, id) = (ks.clone(), id.clone());
        tasks.push(tokio::spawn(
            async move { ks.rotate_if_revision(&id, 0).await },
        ));
    }
    let mut successes = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(result) => {
                assert_eq!(result, (2, 1));
                successes += 1;
            }
            Err(error) => assert!(matches!(
                error.0,
                crate::error::KeystoreError::PolicyViolation(_)
            )),
        }
    }
    assert_eq!(successes, 1);
    let newer = ks
        .encrypt_for(&id, b"new rotation canary", &aad, &ctx, purpose)
        .await
        .unwrap();
    assert_eq!(newer.key_version, 2);
    drop(ks);
    let ks = Keystore::with_master_key(
        Arc::new(crate::FileBackend::new(directory.path()).unwrap()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    assert!(ks.rotate_if_revision(&id, 0).await.is_err());
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 2);
    assert_eq!(
        ks.decrypt_for(&old, &aad, &ctx, purpose).await.unwrap(),
        b"old rotation canary"
    );
    assert_eq!(
        ks.decrypt_for(&newer, &aad, &ctx, purpose).await.unwrap(),
        b"new rotation canary"
    );
    // Selection and enablement invalidate queued rotations, even across ABA.
    ks.select_primary(&id, 1, 1).await.unwrap();
    ks.select_primary(&id, 2, 2).await.unwrap();
    assert!(ks.rotate_if_revision(&id, 1).await.is_err());
    ks.set_version_disabled(&id, 1, true, 3).await.unwrap();
    assert!(ks.rotate_if_revision(&id, 3).await.is_err());
    assert_eq!(ks.rotate_if_revision(&id, 4).await.unwrap(), (3, 5));
    assert!(ks.get(&id).await.unwrap().versions[0].disabled);
    // Ordinary manual rotation also consumes the revision.
    ks.rotate(&id).await.unwrap();
    assert!(ks.rotate_if_revision(&id, 5).await.is_err());
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 4);
}

#[tokio::test]
async fn conditional_rotation_conflict_precedes_generation_and_is_unchanged() {
    let backend = Arc::new(InMemoryBackend::new());
    let ks = Keystore::with_master_key(
        backend.clone(),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    let id = ks
        .generate("conditional", KeyType::Root, None, None)
        .await
        .unwrap();
    assert!(ks.rotate_if_revision(&id, 0).await.is_err());
    ks.activate(&id).await.unwrap();
    let before = ks.get(&id).await.unwrap();
    assert!(ks.rotate_if_revision(&id, 1).await.is_err());
    assert_eq!(
        serde_json::to_value(ks.get(&id).await.unwrap()).unwrap(),
        serde_json::to_value(&before).unwrap()
    );
    // A stale call must conflict before even validating malformed history.
    let mut malformed = before.clone();
    malformed.versions.clear();
    backend.put(&malformed).unwrap();
    assert!(matches!(
        ks.rotate_if_revision(&id, 1).await.unwrap_err().0,
        crate::error::KeystoreError::PolicyViolation(_)
    ));
    assert_eq!(
        serde_json::to_value(ks.get(&id).await.unwrap()).unwrap(),
        serde_json::to_value(&malformed).unwrap()
    );
    backend.put(&before).unwrap();
    assert_eq!(ks.rotate_if_revision(&id, 0).await.unwrap(), (2, 1));
}

#[tokio::test]
async fn version_disable_rotation_restart_and_exact_recovery() {
    let directory = tempfile::tempdir().unwrap();
    let ks = Keystore::with_master_key(
        Arc::new(crate::FileBackend::new(directory.path()).unwrap()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    let mut parent = None;
    for kind in [
        KeyType::Root,
        KeyType::Domain,
        KeyType::KeyEncrypting,
        KeyType::DataEncrypting,
    ] {
        let id = ks.generate("disable", kind, None, parent).await.unwrap();
        ks.activate(&id).await.unwrap();
        parent = Some(id);
    }
    let id = parent.unwrap();
    let aad = Aad::raw(b"disable");
    let ctx = Context::raw(b"disable");
    let purpose = CiphertextPurpose::StoredRecordV1("disable");
    let old = ks
        .encrypt_for(&id, b"old exact canary", &aad, &ctx, purpose)
        .await
        .unwrap();
    let once = ks.encrypt(&id, b"replay canary", &aad, &ctx).await.unwrap();
    let retained = ks.get(&id).await.unwrap().versions[0].clone();
    assert_eq!(ks.set_version_disabled(&id, 1, true, 0).await.unwrap(), 1);
    assert_eq!(ks.set_version_disabled(&id, 1, true, 1).await.unwrap(), 1);
    assert!(ks.set_version_disabled(&id, 1, false, 0).await.is_err());
    assert!(ks
        .encrypt_for(&id, b"denied", &aad, &ctx, purpose)
        .await
        .is_err());
    assert_eq!(
        ks.decrypt_for(&old, &aad, &ctx, purpose)
            .await
            .unwrap_err()
            .0,
        "operation failed"
    );
    assert!(ks.decrypt(&once, &aad, &ctx).await.is_err());
    assert!(ks.select_primary(&id, 1, 1).await.is_err());
    ks.rotate(&id).await.unwrap();
    let newer = ks
        .encrypt_for(&id, b"new exact canary", &aad, &ctx, purpose)
        .await
        .unwrap();
    assert_eq!(newer.key_version, 2);
    drop(ks);
    let ks = Keystore::with_master_key(
        Arc::new(crate::FileBackend::new(directory.path()).unwrap()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    let meta = ks.get(&id).await.unwrap();
    assert!(meta.versions[0].disabled);
    assert!(!meta.versions[1].disabled);
    assert_eq!(meta.primary_revision, 2);
    assert!(ks.decrypt_for(&old, &aad, &ctx, purpose).await.is_err());
    assert_eq!(
        ks.decrypt_for(&newer, &aad, &ctx, purpose).await.unwrap(),
        b"new exact canary"
    );
    assert_eq!(ks.set_version_disabled(&id, 1, false, 2).await.unwrap(), 3);
    assert_eq!(
        serde_json::to_value(&ks.get(&id).await.unwrap().versions[0]).unwrap(),
        serde_json::to_value(retained).unwrap()
    );
    assert_eq!(
        ks.decrypt_for(&old, &aad, &ctx, purpose).await.unwrap(),
        b"old exact canary"
    );
    assert_eq!(
        ks.decrypt(&once, &aad, &ctx).await.unwrap(),
        b"replay canary"
    );
    assert!(ks.decrypt(&once, &aad, &ctx).await.is_err());
    ks.select_primary(&id, 1, 3).await.unwrap();
    drop(ks);
    let ks = Keystore::with_master_key(
        Arc::new(crate::FileBackend::new(directory.path()).unwrap()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    assert!(!ks.get(&id).await.unwrap().versions[0].disabled);
    assert_eq!(
        ks.decrypt_for(&old, &aad, &ctx, purpose).await.unwrap(),
        b"old exact canary"
    );
}

#[tokio::test]
async fn version_disable_guards_legacy_and_concurrent_revision() {
    let backend = Arc::new(InMemoryBackend::new());
    let ks = Arc::new(Keystore::with_master_key(
        backend.clone(),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    ));
    let id = ks
        .generate("disable", KeyType::Root, None, None)
        .await
        .unwrap();
    ks.activate(&id).await.unwrap();
    let original = ks.get(&id).await.unwrap();
    let mut legacy = serde_json::to_value(&original.versions[0]).unwrap();
    legacy.as_object_mut().unwrap().remove("disabled");
    assert!(
        !serde_json::from_value::<KeyVersion>(legacy)
            .unwrap()
            .disabled
    );
    for case in 0..9 {
        let mut meta = original.clone();
        let (mut target, mut revision) = (1, 0);
        match case {
            0 => target = 0,
            1 => target = 2,
            2 => meta.state = KeyState::Revoked,
            3 => meta.state = KeyState::Destroyed,
            4 => meta.versions[0].secret_key_material = SecretKeyMaterial::Destroyed,
            5 => meta.versions.push(meta.versions[0].clone()),
            6 => meta.current_version = 2,
            7 => {
                meta.primary_revision = u64::MAX;
                revision = u64::MAX;
            }
            _ => revision = 1,
        }
        backend.put(&meta).unwrap();
        assert!(ks
            .set_version_disabled(&id, target, true, revision)
            .await
            .is_err());
        assert!(
            serde_json::to_value(ks.get(&id).await.unwrap()).unwrap()
                == serde_json::to_value(meta).unwrap()
        );
    }
    backend.put(&original).unwrap();
    let mut jobs = Vec::new();
    for _ in 0..12 {
        let ks = ks.clone();
        let id = id.clone();
        jobs.push(tokio::spawn(async move {
            ks.set_version_disabled(&id, 1, true, 0).await.is_ok()
        }));
    }
    let mut successes = 0;
    for job in jobs {
        successes += usize::from(job.await.unwrap());
    }
    assert_eq!(successes, 1);
    assert_eq!(ks.get(&id).await.unwrap().primary_revision, 1);
}

#[tokio::test]
async fn version_disable_signing_and_hierarchy_unwrap() {
    let ks = Keystore::with_master_key(
        Arc::new(InMemoryBackend::new()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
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
        .generate("kek", KeyType::KeyEncrypting, None, Some(domain))
        .await
        .unwrap();
    ks.activate(&kek).await.unwrap();
    let signing = ks
        .generate_signing_key("signing", None, kek.clone())
        .await
        .unwrap();
    ks.activate(&signing).await.unwrap();
    let sig = ks.sign(&signing, b"exact message").await.unwrap();
    ks.set_version_disabled(&signing, 1, true, 0).await.unwrap();
    assert!(ks.sign(&signing, b"exact message").await.is_err());
    assert!(ks
        .verify_signature(&signing, b"exact message", &sig)
        .await
        .is_err());
    ks.set_version_disabled(&signing, 1, false, 1)
        .await
        .unwrap();
    assert!(ks
        .verify_signature(&signing, b"exact message", &sig)
        .await
        .unwrap());
    ks.set_version_disabled(&kek, 1, true, 0).await.unwrap();
    assert!(ks.sign(&signing, b"exact message").await.is_err());
    ks.set_version_disabled(&kek, 1, false, 1).await.unwrap();
    let sig = ks.sign(&signing, b"exact message").await.unwrap();
    assert!(ks
        .verify_signature(&signing, b"exact message", &sig)
        .await
        .unwrap());
}

#[tokio::test]
async fn primary_selection_persists_and_preserves_historical_decrypt() {
    let directory = tempfile::tempdir().unwrap();
    let backend = Arc::new(crate::FileBackend::new(directory.path()).unwrap());
    let ks = Keystore::with_master_key(
        backend.clone(),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    let mut parent = None;
    for kind in [
        KeyType::Root,
        KeyType::Domain,
        KeyType::KeyEncrypting,
        KeyType::DataEncrypting,
    ] {
        let id = ks.generate("primary", kind, None, parent).await.unwrap();
        ks.activate(&id).await.unwrap();
        parent = Some(id);
    }
    let id = parent.unwrap();
    let aad = Aad::raw(b"primary");
    let ctx = Context::raw(b"primary");
    let purpose = CiphertextPurpose::StoredRecordV1("primary");
    let old = ks
        .encrypt_for(&id, b"old invoice", &aad, &ctx, purpose)
        .await
        .unwrap();
    ks.rotate(&id).await.unwrap();
    let newer = ks
        .encrypt_for(&id, b"new invoice", &aad, &ctx, purpose)
        .await
        .unwrap();
    let retained = serde_json::to_value(ks.get(&id).await.unwrap().versions).unwrap();
    assert_eq!(ks.select_primary(&id, 1, 1).await.unwrap(), 2);
    let selected = ks
        .encrypt_for(&id, b"selected invoice", &aad, &ctx, purpose)
        .await
        .unwrap();
    assert_eq!(selected.key_version, 1);
    assert!(serde_json::to_value(ks.get(&id).await.unwrap().versions).unwrap() == retained);
    assert_eq!(ks.select_primary(&id, 1, 2).await.unwrap(), 2);
    assert!(ks.select_primary(&id, 1, 1).await.is_err());
    drop(ks);
    drop(backend);
    let reopened = Keystore::with_master_key(
        Arc::new(crate::FileBackend::new(directory.path()).unwrap()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    let meta = reopened.get(&id).await.unwrap();
    assert_eq!((meta.current_version, meta.primary_revision), (1, 2));
    for (blob, expected) in [
        (&old, b"old invoice".as_slice()),
        (&newer, b"new invoice"),
        (&selected, b"selected invoice"),
    ] {
        assert_eq!(
            reopened
                .decrypt_for(blob, &aad, &ctx, purpose)
                .await
                .unwrap(),
            expected
        );
    }
    reopened.rotate(&id).await.unwrap();
    let meta = reopened.get(&id).await.unwrap();
    assert_eq!((meta.current_version, meta.primary_revision), (3, 3));
}

#[tokio::test]
async fn primary_selection_rejects_invalid_state_history_and_revision() {
    let backend = Arc::new(InMemoryBackend::new());
    let ks = Keystore::with_master_key(
        backend.clone(),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    let id = ks
        .generate("primary", KeyType::Root, None, None)
        .await
        .unwrap();
    ks.activate(&id).await.unwrap();
    ks.rotate(&id).await.unwrap();
    let original = ks.get(&id).await.unwrap();
    // Old serialized records have no revision and deserialize at revision zero.
    let mut legacy = serde_json::to_value(&original).unwrap();
    legacy.as_object_mut().unwrap().remove("primary_revision");
    assert_eq!(
        serde_json::from_value::<KeyMetadata>(legacy)
            .unwrap()
            .primary_revision,
        0
    );
    for case in 0..11 {
        let mut meta = original.clone();
        let (mut target, mut revision) = (1, 1);
        match case {
            0 => revision = 0,
            1 => target = 0,
            2 => target = 3,
            3 => meta.state = KeyState::Revoked,
            4 => meta.state = KeyState::Suspended,
            5 => meta.versions[0].secret_key_material = SecretKeyMaterial::Destroyed,
            6 => meta.versions.push(meta.versions[0].clone()),
            7 => meta.current_version = 3,
            8 => {
                meta.primary_revision = u64::MAX;
                revision = u64::MAX;
            }
            9 => meta.versions[0].record_suite = Some(RecordSuite::P384),
            _ => meta.versions.clear(),
        }
        backend.put(&meta).unwrap();
        let before = serde_json::to_value(&meta).unwrap();
        assert!(ks.select_primary(&id, target, revision).await.is_err());
        assert!(serde_json::to_value(ks.get(&id).await.unwrap()).unwrap() == before);
        if case == 8 {
            assert!(ks.rotate(&id).await.is_err());
            assert!(serde_json::to_value(ks.get(&id).await.unwrap()).unwrap() == before);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn primary_selection_compare_and_set_prevents_lost_updates_and_aba() {
    let ks = Arc::new(Keystore::with_master_key(
        Arc::new(InMemoryBackend::new()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    ));
    let id = ks
        .generate("primary", KeyType::Root, None, None)
        .await
        .unwrap();
    ks.activate(&id).await.unwrap();
    ks.rotate(&id).await.unwrap();
    ks.rotate(&id).await.unwrap();
    let mut jobs = Vec::new();
    for version in [1, 2] {
        let ks = ks.clone();
        let id = id.clone();
        jobs.push(tokio::spawn(async move {
            ks.select_primary(&id, version, 2).await
        }));
    }
    let mut successes = 0;
    for job in jobs {
        successes += usize::from(job.await.unwrap().is_ok());
    }
    assert_eq!(successes, 1);
    assert_eq!(ks.get(&id).await.unwrap().primary_revision, 3);
    assert_eq!(ks.select_primary(&id, 3, 3).await.unwrap(), 4);
    assert!(ks.select_primary(&id, 1, 2).await.is_err());
    ks.rotate(&id).await.unwrap();
    assert!(ks.select_primary(&id, 1, 4).await.is_err());
    assert_eq!(ks.get(&id).await.unwrap().primary_revision, 5);
}

#[tokio::test]
async fn rotation_allocates_above_retained_history() {
    let directory = tempfile::tempdir().unwrap();
    let backend = Arc::new(crate::FileBackend::new(directory.path()).unwrap());
    let ks = Keystore::with_master_key(
        backend.clone(),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    let id = ks
        .generate("version-allocation", KeyType::Root, None, None)
        .await
        .unwrap();
    ks.activate(&id).await.unwrap();
    ks.rotate(&id).await.unwrap();
    let mut meta = ks.get(&id).await.unwrap();
    // Fixture models an older selected primary; this is not a public selector.
    meta.current_version = 1;
    meta.versions.reverse();
    backend.put(&meta).unwrap();
    let retained = serde_json::to_value(&meta.versions).unwrap();
    ks.rotate(&id).await.unwrap();
    let after = ks.get(&id).await.unwrap();
    assert_eq!(after.current_version, 3);
    assert_eq!(after.versions.len(), 3);
    assert!(
        serde_json::to_value(&after.versions[..2]).unwrap() == retained,
        "retained version metadata must be unchanged"
    );
    drop(ks);
    drop(backend);
    let reopened = Keystore::with_master_key(
        Arc::new(crate::FileBackend::new(directory.path()).unwrap()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    assert_eq!(reopened.get(&id).await.unwrap().current_version, 3);
    reopened.rotate(&id).await.unwrap();
    assert_eq!(reopened.get(&id).await.unwrap().current_version, 4);
}

#[tokio::test]
async fn rotation_rejects_invalid_or_exhausted_history_without_mutation() {
    let backend = Arc::new(InMemoryBackend::new());
    let ks = Keystore::with_master_key(
        backend.clone(),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    let id = ks
        .generate("version-validation", KeyType::Root, None, None)
        .await
        .unwrap();
    ks.activate(&id).await.unwrap();
    let original = ks.get(&id).await.unwrap();
    for case in 0..5 {
        let mut meta = original.clone();
        match case {
            0 => meta.versions.push(meta.versions[0].clone()),
            1 => {
                meta.versions[0].version = 0;
                meta.current_version = 0;
            }
            2 => meta.current_version = 2,
            3 => meta.versions.clear(),
            _ => {
                meta.versions[0].version = u32::MAX;
                meta.current_version = u32::MAX;
            }
        }
        backend.put(&meta).unwrap();
        let before = serde_json::to_value(&meta).unwrap();
        assert!(matches!(
            ks.rotate(&id).await,
            Err(RotateError(KeystoreError::StorageError(_)))
        ));
        assert!(
            serde_json::to_value(ks.get(&id).await.unwrap()).unwrap() == before,
            "rejected rotation must not mutate stored metadata"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_primary_concurrent_rotation_and_file_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let ks = Arc::new(Keystore::with_master_key(
        Arc::new(crate::FileBackend::new(directory.path()).unwrap()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    ));
    let mut parent = None;
    for kind in [
        KeyType::Root,
        KeyType::Domain,
        KeyType::KeyEncrypting,
        KeyType::DataEncrypting,
    ] {
        let id = ks
            .generate("primary-test", kind, None, parent)
            .await
            .unwrap();
        ks.activate(&id).await.unwrap();
        parent = Some(id);
    }
    let id = parent.unwrap();
    let aad = Aad::raw(b"primary-test");
    let ctx = Context::raw(b"primary-test");
    let purpose = CiphertextPurpose::StoredRecordV1("primary-test");
    let old = ks
        .encrypt_for(&id, b"historical canary", &aad, &ctx, purpose)
        .await
        .unwrap();
    let mut jobs = Vec::new();
    for _ in 0..16 {
        let ks = ks.clone();
        let id = id.clone();
        jobs.push(tokio::spawn(async move { ks.rotate(&id).await.unwrap() }));
    }
    for job in jobs {
        assert_eq!(job.await.unwrap(), id);
    }
    let meta = ks.get(&id).await.unwrap();
    assert_eq!(meta.current_version, 17);
    assert_eq!(meta.state, KeyState::Active);
    assert_eq!(
        meta.versions.iter().map(|v| v.version).collect::<Vec<_>>(),
        (1..=17).collect::<Vec<_>>()
    );
    let new = ks
        .encrypt_for(&id, b"current canary", &aad, &ctx, purpose)
        .await
        .unwrap();
    assert_eq!(new.key_version, 17);
    drop(ks);
    let reopened = Keystore::with_master_key(
        Arc::new(crate::FileBackend::new(directory.path()).unwrap()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    assert_eq!(reopened.get(&id).await.unwrap().current_version, 17);
    assert_eq!(
        reopened
            .decrypt_for(&old, &aad, &ctx, purpose)
            .await
            .unwrap(),
        b"historical canary"
    );
    assert_eq!(
        reopened
            .decrypt_for(&new, &aad, &ctx, purpose)
            .await
            .unwrap(),
        b"current canary"
    );
}

#[tokio::test]
async fn native_inventory_dispatch_rotation_and_legacy_storage() {
    #[cfg(feature = "slh-signing")]
    let _slh_test_guard = crate::keystore::slh_sign::TEST_LOCK.lock().await;
    let ks = Keystore::with_master_key(
        Arc::new(InMemoryBackend::new()),
        Arc::new(InMemoryAuditSink::new()),
        [0x41; 32],
    );
    let root = ks
        .generate("root", KeyType::Root, None, None)
        .await
        .unwrap();
    ks.activate(&root).await.unwrap();
    let domain = ks
        .generate("domain", KeyType::Domain, None, Some(root.clone()))
        .await
        .unwrap();
    ks.activate(&domain).await.unwrap();
    let kek = ks
        .generate("kek", KeyType::KeyEncrypting, None, Some(domain.clone()))
        .await
        .unwrap();
    ks.activate(&kek).await.unwrap();
    let aad = Aad::raw(b"inventory-test");
    let ctx = Context::raw(b"inventory-test");
    let mut cases = 0;
    for kind in [
        KeyType::Root,
        KeyType::Domain,
        KeyType::KeyEncrypting,
        KeyType::DataEncrypting,
        KeyType::HybridIdentity,
        KeyType::Signing,
        KeyType::MlDsa87,
        KeyType::EcdsaP256,
        KeyType::EcdsaP384,
        KeyType::EcdsaSecp256k1,
        KeyType::RsaPss3072Sha256,
        KeyType::RsaPkcs13072Sha256,
        #[cfg(feature = "slh-signing")]
        KeyType::SlhDsaSha2128s,
        KeyType::Ed25519,
        KeyType::RsaOaep3072Sha256,
        KeyType::Symmetric,
        KeyType::RawAes128Gcm,
        KeyType::RawAes256Gcm,
        KeyType::Mac,
    ] {
        for suite in [
            None,
            Some(RecordSuite::X25519),
            Some(RecordSuite::P384),
            Some(RecordSuite::DualProvider),
        ] {
            let parent = match kind {
                KeyType::Root => None,
                KeyType::Domain => Some(root.clone()),
                KeyType::KeyEncrypting => Some(domain.clone()),
                _ => Some(kek.clone()),
            };
            let allowed = suite.is_none()
                || (matches!(
                    kind,
                    KeyType::Domain | KeyType::KeyEncrypting | KeyType::DataEncrypting
                ) && (!matches!(suite, Some(RecordSuite::DualProvider))
                    || kind == KeyType::DataEncrypting));
            if !allowed {
                assert!(ks
                    .generate_for_suite("invalid", kind, None, parent, suite)
                    .await
                    .is_err());
                continue;
            }
            let id = if kind == KeyType::Signing {
                ks.generate_signing_key("sign", None, kek.clone())
                    .await
                    .unwrap()
            } else {
                ks.generate_for_suite("inventory", kind, None, parent, suite)
                    .await
                    .unwrap()
            };
            ks.activate(&id).await.unwrap();
            let purpose = if matches!(suite, Some(RecordSuite::DualProvider)) {
                CiphertextPurpose::DualProviderRecord("inventory")
            } else {
                CiphertextPurpose::StoredRecordV1("inventory")
            };
            if matches!(kind, KeyType::DataEncrypting | KeyType::HybridIdentity) {
                let blob = ks
                    .encrypt_for(&id, b"inventory", &aad, &ctx, purpose)
                    .await
                    .unwrap();
                assert_eq!(
                    ks.decrypt_for(&blob, &aad, &ctx, purpose).await.unwrap(),
                    b"inventory"
                );
                assert!(ks.sign(&id, b"inventory").await.is_err());
                if matches!(suite, Some(RecordSuite::DualProvider)) {
                    assert!(ks.encrypt(&id, b"inventory", &aad, &ctx).await.is_err());
                    assert!(ks.decrypt(&blob, &aad, &ctx).await.is_err());
                }
            } else {
                assert!(ks
                    .encrypt_for(&id, b"inventory", &aad, &ctx, purpose)
                    .await
                    .is_err());
                let empty = EncryptedBlob {
                    key_id: id.to_string(),
                    key_version: 1,
                    ciphertext_hex: String::new(),
                    encrypted_at: Timestamp::now(),
                };
                assert_eq!(
                    ks.decrypt_for(&empty, &aad, &ctx, purpose)
                        .await
                        .unwrap_err()
                        .0,
                    "operation failed"
                );
                if kind.mldsa_algorithm().is_some() {
                    let signature = ks.sign(&id, b"inventory").await.unwrap();
                    assert!(ks
                        .verify_signature(&id, b"inventory", &signature)
                        .await
                        .unwrap());
                } else {
                    assert!(ks.sign(&id, b"inventory").await.is_err());
                }
            }
            let expected_algorithm = if kind == KeyType::Signing {
                NativeAlgorithm::MlDsa65
            } else if kind == KeyType::MlDsa87 {
                NativeAlgorithm::MlDsa87
            } else if kind == KeyType::EcdsaP256 {
                NativeAlgorithm::EcdsaP256
            } else if kind == KeyType::EcdsaSecp256k1 {
                NativeAlgorithm::EcdsaSecp256k1
            } else if kind == KeyType::EcdsaP384 {
                NativeAlgorithm::EcdsaP384
            } else if kind == KeyType::RsaPss3072Sha256 {
                NativeAlgorithm::RsaPss3072Sha256
            } else if kind == KeyType::RsaPkcs13072Sha256 {
                NativeAlgorithm::RsaPkcs13072Sha256
            } else if kind == KeyType::SlhDsaSha2128s {
                NativeAlgorithm::SlhDsaSha2128s
            } else if kind == KeyType::Ed25519 {
                NativeAlgorithm::Ed25519
            } else if kind == KeyType::RsaOaep3072Sha256 {
                NativeAlgorithm::RsaOaep3072Sha256
            } else if kind == KeyType::RawAes128Gcm {
                NativeAlgorithm::Aes128Gcm
            } else if matches!(kind, KeyType::Symmetric | KeyType::RawAes256Gcm) {
                NativeAlgorithm::Aes256Gcm
            } else if kind == KeyType::Mac {
                NativeAlgorithm::HmacSha256
            } else if matches!(suite, Some(RecordSuite::P384)) {
                NativeAlgorithm::P384MlKem1024
            } else {
                NativeAlgorithm::X25519MlKem768
            };
            let expected_purpose = match kind {
                KeyType::Signing
                | KeyType::MlDsa87
                | KeyType::EcdsaP256
                | KeyType::EcdsaP384
                | KeyType::EcdsaSecp256k1
                | KeyType::RsaPss3072Sha256
                | KeyType::RsaPkcs13072Sha256
                | KeyType::SlhDsaSha2128s
                | KeyType::Ed25519 => NativePurpose::AsymmetricSign,
                KeyType::Symmetric => NativePurpose::ManagedSymmetricEncryption,
                KeyType::RawAes128Gcm | KeyType::RawAes256Gcm => {
                    NativePurpose::RawSymmetricEncryption
                }
                KeyType::RsaOaep3072Sha256 => NativePurpose::AsymmetricDecrypt,
                KeyType::Mac => NativePurpose::Mac,
                KeyType::Root | KeyType::Domain | KeyType::KeyEncrypting => {
                    NativePurpose::HierarchyProtection
                }
                _ if matches!(suite, Some(RecordSuite::DualProvider)) => {
                    NativePurpose::DualProviderRecordOuter
                }
                _ => NativePurpose::EnvelopeEncryption,
            };
            ks.rotate(&id).await.unwrap();
            let meta = ks.get(&id).await.unwrap();
            assert_eq!(meta.versions.len(), 2);
            for version in &meta.versions {
                let before = serde_json::to_value(version).unwrap();
                let inventory = version.native_inventory(kind);
                assert_eq!(
                    inventory,
                    NativeVersionInventory {
                        purpose: expected_purpose,
                        algorithm: expected_algorithm
                    }
                );
                assert_eq!(before, serde_json::to_value(version).unwrap());
                assert!(before.get("inventory").is_none());
                assert!(before.get("purpose").is_none());
                if suite.is_none() {
                    assert!(before.get("record_suite").is_none());
                }
                let restored: KeyVersion = serde_json::from_value(before.clone()).unwrap();
                assert_eq!(serde_json::to_value(&restored).unwrap(), before);
                assert_eq!(restored.native_inventory(kind), inventory);
                let encoded = serde_json::to_string(&inventory).unwrap();
                assert_eq!(
                    serde_json::from_str::<NativeVersionInventory>(&encoded).unwrap(),
                    inventory
                );
                let secret = ks.unwrap_key_version(&id, version, 0).await.unwrap();
                let public = hex::decode(&version.public_key_hex).unwrap();
                match expected_algorithm {
                    NativeAlgorithm::EcdsaP256
                    | NativeAlgorithm::EcdsaP384
                    | NativeAlgorithm::EcdsaSecp256k1 => {
                        let algorithm = kind.ecdsa_algorithm().unwrap();
                        assert!(algorithm.valid_public_der(&public));
                        assert_eq!(algorithm.public_key_der(&secret).unwrap(), public);
                    }
                    NativeAlgorithm::SlhDsaSha2128s => {
                        #[cfg(feature = "slh-signing")]
                        {
                            assert!(citadel_signer::slh::raw_public_key(&public).is_ok());
                            assert_eq!(
                                citadel_signer::slh::public_key_der(&secret).unwrap(),
                                public
                            );
                        }
                        #[cfg(not(feature = "slh-signing"))]
                        panic!("disabled SLH generation unexpectedly succeeded");
                    }
                    NativeAlgorithm::Ed25519 => {
                        assert!(citadel_signer::ed25519::raw_public_key(&public).is_ok());
                        assert_eq!(
                            citadel_signer::ed25519::public_key_der(&secret).unwrap(),
                            public
                        );
                    }
                    NativeAlgorithm::Aes128Gcm => {
                        assert!(public.is_empty());
                        assert_eq!(secret.len(), 16);
                    }
                    NativeAlgorithm::RsaOaep3072Sha256
                    | NativeAlgorithm::RsaPss3072Sha256
                    | NativeAlgorithm::RsaPkcs13072Sha256 => {
                        assert!(super::rsa_oaep::valid_public_der(&public));
                        use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
                        let rsa =
                            aws_lc_rs::rsa::PrivateDecryptingKey::from_pkcs8(&secret).unwrap();
                        assert_eq!(
                            {
                                let der: PublicKeyX509Der = rsa.public_key().as_der().unwrap();
                                der.as_ref().to_vec()
                            },
                            public
                        );
                    }
                    NativeAlgorithm::Aes256Gcm => {
                        assert!(public.is_empty());
                        assert_eq!(secret.len(), 32);
                    }
                    NativeAlgorithm::HmacSha224
                    | NativeAlgorithm::HmacSha256
                    | NativeAlgorithm::HmacSha384
                    | NativeAlgorithm::HmacSha512 => {
                        assert!(public.is_empty());
                        assert_eq!(secret.len(), 32);
                    }
                    NativeAlgorithm::MlDsa65 | NativeAlgorithm::MlDsa87 => {
                        let algorithm = kind.mldsa_algorithm().unwrap();
                        let sig = algorithm.sign_message(&secret, b"inventory").unwrap();
                        assert!(algorithm
                            .verify_message(&public, b"inventory", &sig)
                            .unwrap());
                    }
                    NativeAlgorithm::X25519MlKem768 => {
                        PublicKey::from_bytes(&public).unwrap();
                        let packet = ks
                            .seal_for_version(version, b"inventory", &aad, &ctx)
                            .unwrap();
                        assert_eq!(
                            ks.open_for_version(version, &secret, &packet, &aad, &ctx)
                                .unwrap(),
                            b"inventory"
                        );
                    }
                    NativeAlgorithm::P384MlKem1024 => {
                        citadel_envelope::P384MlKem1024PublicKey::from_bytes(&public).unwrap();
                        let packet = ks
                            .seal_for_version(version, b"inventory", &aad, &ctx)
                            .unwrap();
                        assert_eq!(
                            ks.open_for_version(version, &secret, &packet, &aad, &ctx)
                                .unwrap(),
                            b"inventory"
                        );
                    }
                }
            }
            cases += 1;
        }
    }
    assert_eq!(cases, 25 + usize::from(cfg!(feature = "slh-signing")));
}
