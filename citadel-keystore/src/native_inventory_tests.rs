use super::*;
use crate::{inventory::*, InMemoryAuditSink, InMemoryBackend};

#[tokio::test]
async fn primary_selection_persists_and_preserves_historical_decrypt() {
    let directory = tempfile::tempdir().unwrap();
    let backend = Arc::new(crate::FileBackend::new(directory.path()).unwrap());
    let ks = Keystore::with_master_key(backend.clone(), Arc::new(InMemoryAuditSink::new()), [0x42; 32]);
    let mut parent = None;
    for kind in [KeyType::Root, KeyType::Domain, KeyType::KeyEncrypting, KeyType::DataEncrypting] {
        let id = ks.generate("primary", kind, None, parent).await.unwrap();
        ks.activate(&id).await.unwrap();
        parent = Some(id);
    }
    let id = parent.unwrap();
    let aad = Aad::raw(b"primary");
    let ctx = Context::raw(b"primary");
    let purpose = CiphertextPurpose::StoredRecordV1("primary");
    let old = ks.encrypt_for(&id, b"old invoice", &aad, &ctx, purpose).await.unwrap();
    ks.rotate(&id).await.unwrap();
    let newer = ks.encrypt_for(&id, b"new invoice", &aad, &ctx, purpose).await.unwrap();
    let retained = serde_json::to_value(ks.get(&id).await.unwrap().versions).unwrap();
    assert_eq!(ks.select_primary(&id, 1, 1).await.unwrap(), 2);
    let selected = ks.encrypt_for(&id, b"selected invoice", &aad, &ctx, purpose).await.unwrap();
    assert_eq!(selected.key_version, 1);
    assert!(serde_json::to_value(ks.get(&id).await.unwrap().versions).unwrap() == retained);
    assert_eq!(ks.select_primary(&id, 1, 2).await.unwrap(), 2);
    assert!(ks.select_primary(&id, 1, 1).await.is_err());
    drop(ks);
    drop(backend);
    let reopened = Keystore::with_master_key(Arc::new(crate::FileBackend::new(directory.path()).unwrap()),
        Arc::new(InMemoryAuditSink::new()), [0x42; 32]);
    let meta = reopened.get(&id).await.unwrap();
    assert_eq!((meta.current_version, meta.primary_revision), (1, 2));
    for (blob, expected) in [(&old, b"old invoice".as_slice()), (&newer, b"new invoice"), (&selected, b"selected invoice")] {
        assert_eq!(reopened.decrypt_for(blob, &aad, &ctx, purpose).await.unwrap(), expected);
    }
    reopened.rotate(&id).await.unwrap();
    let meta = reopened.get(&id).await.unwrap();
    assert_eq!((meta.current_version, meta.primary_revision), (3, 3));
}

#[tokio::test]
async fn primary_selection_rejects_invalid_state_history_and_revision() {
    let backend = Arc::new(InMemoryBackend::new());
    let ks = Keystore::with_master_key(backend.clone(), Arc::new(InMemoryAuditSink::new()), [0x42; 32]);
    let id = ks.generate("primary", KeyType::Root, None, None).await.unwrap();
    ks.activate(&id).await.unwrap();
    ks.rotate(&id).await.unwrap();
    let original = ks.get(&id).await.unwrap();
    // Old serialized records have no revision and deserialize at revision zero.
    let mut legacy = serde_json::to_value(&original).unwrap();
    legacy.as_object_mut().unwrap().remove("primary_revision");
    assert_eq!(serde_json::from_value::<KeyMetadata>(legacy).unwrap().primary_revision, 0);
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
            8 => { meta.primary_revision = u64::MAX; revision = u64::MAX; },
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
    let ks = Arc::new(Keystore::with_master_key(Arc::new(InMemoryBackend::new()),
        Arc::new(InMemoryAuditSink::new()), [0x42; 32]));
    let id = ks.generate("primary", KeyType::Root, None, None).await.unwrap();
    ks.activate(&id).await.unwrap();
    ks.rotate(&id).await.unwrap();
    ks.rotate(&id).await.unwrap();
    let mut jobs = Vec::new();
    for version in [1, 2] {
        let ks = ks.clone();
        let id = id.clone();
        jobs.push(tokio::spawn(async move { ks.select_primary(&id, version, 2).await }));
    }
    let mut successes = 0;
    for job in jobs { successes += usize::from(job.await.unwrap().is_ok()); }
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
    let ks = Keystore::with_master_key(backend.clone(), Arc::new(InMemoryAuditSink::new()), [0x42; 32]);
    let id = ks.generate("version-allocation", KeyType::Root, None, None).await.unwrap();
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
    assert!(serde_json::to_value(&after.versions[..2]).unwrap() == retained,
        "retained version metadata must be unchanged");
    drop(ks);
    drop(backend);
    let reopened = Keystore::with_master_key(
        Arc::new(crate::FileBackend::new(directory.path()).unwrap()),
        Arc::new(InMemoryAuditSink::new()), [0x42; 32]);
    assert_eq!(reopened.get(&id).await.unwrap().current_version, 3);
    reopened.rotate(&id).await.unwrap();
    assert_eq!(reopened.get(&id).await.unwrap().current_version, 4);
}

#[tokio::test]
async fn rotation_rejects_invalid_or_exhausted_history_without_mutation() {
    let backend = Arc::new(InMemoryBackend::new());
    let ks = Keystore::with_master_key(backend.clone(), Arc::new(InMemoryAuditSink::new()), [0x42; 32]);
    let id = ks.generate("version-validation", KeyType::Root, None, None).await.unwrap();
    ks.activate(&id).await.unwrap();
    let original = ks.get(&id).await.unwrap();
    for case in 0..5 {
        let mut meta = original.clone();
        match case {
            0 => meta.versions.push(meta.versions[0].clone()),
            1 => { meta.versions[0].version = 0; meta.current_version = 0; },
            2 => meta.current_version = 2,
            3 => meta.versions.clear(),
            _ => { meta.versions[0].version = u32::MAX; meta.current_version = u32::MAX; },
        }
        backend.put(&meta).unwrap();
        let before = serde_json::to_value(&meta).unwrap();
        assert!(matches!(ks.rotate(&id).await, Err(RotateError(KeystoreError::StorageError(_)))));
        assert!(serde_json::to_value(ks.get(&id).await.unwrap()).unwrap() == before,
            "rejected rotation must not mutate stored metadata");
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
                if kind == KeyType::Signing {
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
            } else if matches!(suite, Some(RecordSuite::P384)) {
                NativeAlgorithm::P384MlKem1024
            } else {
                NativeAlgorithm::X25519MlKem768
            };
            let expected_purpose = match kind {
                KeyType::Signing => NativePurpose::AsymmetricSign,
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
                    NativeAlgorithm::MlDsa65 => {
                        let sig = citadel_signer::dsa::sign_message(&secret, b"inventory").unwrap();
                        assert!(
                            citadel_signer::dsa::verify_message(&public, b"inventory", &sig)
                                .unwrap()
                        );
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
    assert_eq!(cases, 13);
}
