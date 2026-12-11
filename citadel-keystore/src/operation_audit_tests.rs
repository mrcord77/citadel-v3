use super::*;
use crate::{FileAuditSink, InMemoryAuditSink, InMemoryBackend};

#[tokio::test]
async fn required_audit_append_covers_native_envelopes_and_signatures() {
    #[cfg(feature = "slh-signing")]
    let _slh_test_guard = crate::keystore::slh_sign::TEST_LOCK.lock().await;
    for kind in [
        #[cfg(feature = "slh-signing")]
        KeyType::SlhDsaSha2128s,
        KeyType::EcdsaP256,
        KeyType::EcdsaP384,
        KeyType::EcdsaSecp256k1,
        KeyType::RsaPss3072Sha256,
        KeyType::RsaPkcs13072Sha256,
    ] {
        required_audit_for_ecdsa_curve(kind).await;
    }
}

async fn required_audit_for_ecdsa_curve(kind: KeyType) {
    let signer = Arc::new(RwLock::new(StateEnforcer::new()));
    let mut ks = Keystore::with_master_key(
        Arc::new(InMemoryBackend::new()),
        Arc::new(InMemoryAuditSink::new()),
        [0x72; 32],
    )
    .with_enforcer(signer.clone());
    let mut parent = None;
    for ty in [KeyType::Root, KeyType::Domain, KeyType::KeyEncrypting] {
        let id = ks.generate("audit-parent", ty, None, parent).await.unwrap();
        ks.activate(&id).await.unwrap();
        parent = Some(id);
    }
    let kek = parent.unwrap();
    let data = &ks
        .generate("data", KeyType::DataEncrypting, None, Some(kek.clone()))
        .await
        .unwrap();
    let signing = &ks
        .generate_signing_key("signing", None, kek.clone())
        .await
        .unwrap();
    let ecdsa = &ks.generate("ecdsa", kind, None, Some(kek)).await.unwrap();
    for id in [data, signing, ecdsa] {
        ks.activate(id).await.unwrap();
    }
    signer.write().await.register_key(ecdsa.to_string(), None);
    let aad = Aad::raw(b"billing");
    let context = Context::raw(b"audit integration");
    let purpose = CiphertextPurpose::StoredRecordV1("invoice-301");
    let bytes = b"invoice 301";
    let blob = ks
        .encrypt_for(data, bytes, &aad, &context, purpose)
        .await
        .unwrap();
    assert_eq!(
        ks.decrypt_for(&blob, &aad, &context, purpose)
            .await
            .unwrap(),
        bytes
    );
    let signed = ks.sign(signing, bytes).await.unwrap();
    assert!(ks.verify_signature(signing, bytes, &signed).await.unwrap());
    let digest = vec![0x33; if kind == KeyType::EcdsaP384 { 48 } else { 32 }];
    let cap = signer
        .read()
        .await
        .authorize_sign(ecdsa.as_str(), None, &digest)
        .unwrap();
    if kind == KeyType::SlhDsaSha2128s {
        ks.sign_message_authorized(&cap, &digest).await.unwrap();
    } else {
        ks.sign_digest_authorized(&cap, &digest).await.unwrap();
    }

    // Opening a directory as an appendable audit file fails at the real file sink.
    let directory = tempfile::tempdir().unwrap();
    ks.audit = Arc::new(FileAuditSink::new(directory.path()));
    let cap = signer
        .read()
        .await
        .authorize_sign(ecdsa.as_str(), None, &digest)
        .unwrap();
    let withheld = [
        ks.encrypt_for(data, bytes, &aad, &context, purpose)
            .await
            .is_err(),
        ks.decrypt_for(&blob, &aad, &context, purpose)
            .await
            .is_err(),
        ks.sign(signing, bytes).await.is_err(),
        ks.verify_signature(signing, bytes, &signed).await.is_err(),
        if kind == KeyType::SlhDsaSha2128s {
            ks.sign_message_authorized(&cap, &digest).await.is_err()
        } else {
            ks.sign_digest_authorized(&cap, &digest).await.is_err()
        },
    ];
    assert_eq!(
        withheld, [true; 5],
        "encrypt, decrypt, ML-DSA sign, verify, ECDSA sign"
    );
    ks.audit = Arc::new(FileAuditSink::new(directory.path().join("events.jsonl")));
    assert_eq!(
        ks.decrypt_for(&blob, &aad, &context, purpose)
            .await
            .unwrap(),
        bytes
    );
    assert!(ks.verify_signature(signing, bytes, &signed).await.unwrap());
}
