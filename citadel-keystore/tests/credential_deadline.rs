//! Prove external credential/token windows reach the native secret-use boundary.
use citadel_core::StateEnforcer;
use citadel_envelope::{Aad, Context};
use citadel_keystore::keystore::CiphertextPurpose;
use citadel_keystore::{InMemoryAuditSink, InMemoryBackend, KeyType, Keystore};
use std::sync::Arc;
use tokio::sync::RwLock;

#[tokio::test]
async fn external_deadline_is_enforced_by_native_keystore_without_api_middleware() {
    let mut ks = Keystore::with_master_key(
        Arc::new(InMemoryBackend::new()),
        Arc::new(InMemoryAuditSink::new()),
        [0x42; 32],
    );
    let mut parent = None;
    let mut domain = None;
    for kind in [
        KeyType::Root,
        KeyType::Domain,
        KeyType::KeyEncrypting,
        KeyType::DataEncrypting,
    ] {
        let id = ks.generate("deadline", kind, None, parent).await.unwrap();
        ks.activate(&id).await.unwrap();
        if kind == KeyType::Domain {
            domain = Some(id.clone());
        }
        parent = Some(id);
    }
    let key = parent.unwrap();
    let domain = domain.unwrap();
    let mut rules = StateEnforcer::new();
    rules.register_key(key.to_string(), Some(domain.to_string()));
    let enforcer = Arc::new(RwLock::new(rules));
    ks.set_enforcer(enforcer.clone());
    let aad = Aad::raw(b"invoice");
    let context = Context::raw(b"deadline");
    let purpose = CiphertextPurpose::StoredRecordV1("invoice");
    let expired = enforcer
        .read()
        .await
        .authorize_encrypt(key.as_str(), Some(domain.as_str()), None)
        .unwrap()
        .restrict_time_window(None, Some(0));
    assert!(ks
        .encrypt_authorized_for(&expired, b"original invoice", &aad, &context, purpose)
        .await
        .is_err());
    assert_eq!(ks.get(&key).await.unwrap().usage_count, 0);
    let valid = enforcer
        .read()
        .await
        .authorize_encrypt(key.as_str(), Some(domain.as_str()), None)
        .unwrap();
    let blob = ks
        .encrypt_authorized_for(&valid, b"original invoice", &aad, &context, purpose)
        .await
        .unwrap();
    let expired = enforcer
        .read()
        .await
        .authorize_decrypt(key.as_str(), Some(domain.as_str()))
        .unwrap()
        .restrict_time_window(None, Some(0));
    assert!(ks
        .decrypt_authorized_for(&expired, &blob, &aad, &context, purpose)
        .await
        .is_err());
    let future = enforcer
        .read()
        .await
        .authorize_decrypt(key.as_str(), Some(domain.as_str()))
        .unwrap()
        .restrict_time_window(Some(u64::MAX), None);
    assert!(ks
        .decrypt_authorized_for(&future, &blob, &aad, &context, purpose)
        .await
        .is_err());
    let valid = enforcer
        .read()
        .await
        .authorize_decrypt(key.as_str(), Some(domain.as_str()))
        .unwrap();
    assert_eq!(
        ks.decrypt_authorized_for(&valid, &blob, &aad, &context, purpose)
            .await
            .unwrap(),
        b"original invoice"
    );
}
