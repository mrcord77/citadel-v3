//! Exercise the native secret-use boundary independently of HTTP middleware.
use citadel_core::StateEnforcer;
use citadel_keystore::{InMemoryAuditSink, InMemoryBackend, KeyType, Keystore};
use std::sync::Arc;
use tokio::sync::RwLock;

#[tokio::test]
async fn ed25519_capabilities_bind_exact_message_and_enforce_lifecycle() {
    let mut ks = Keystore::with_master_key(
        Arc::new(InMemoryBackend::new()),
        Arc::new(InMemoryAuditSink::new()),
        [0x43; 32],
    );
    let mut parent = None;
    let mut domain = None;
    for kind in [KeyType::Root, KeyType::Domain, KeyType::KeyEncrypting] {
        let id = ks.generate("fixture", kind, None, parent).await.unwrap();
        ks.activate(&id).await.unwrap();
        if kind == KeyType::Domain {
            domain = Some(id.clone());
        }
        parent = Some(id);
    }
    let key = ks
        .generate("sign", KeyType::Ed25519, None, parent)
        .await
        .unwrap();
    ks.activate(&key).await.unwrap();
    let mut rules = StateEnforcer::new();
    rules.register_key(key.to_string(), domain.as_ref().map(ToString::to_string));
    let enforcer = Arc::new(RwLock::new(rules));
    ks.set_enforcer(enforcer.clone());
    let message = b"invoice\0\xffUSD";
    let cap = enforcer
        .read()
        .await
        .authorize_sign(key.as_str(), None, message)
        .unwrap();
    assert!(ks
        .sign_message_authorized(&cap, b"different invoice")
        .await
        .is_err());
    assert_eq!(ks.get(&key).await.unwrap().usage_count, 0);

    let cap = enforcer
        .read()
        .await
        .authorize_sign(key.as_str(), None, message)
        .unwrap();
    let signed = ks.sign_message_authorized(&cap, message).await.unwrap();
    assert_eq!(hex::decode(signed.signature_hex).unwrap().len(), 64);
    assert!(ks.sign_message_authorized(&cap, message).await.is_err());
    assert_eq!(ks.get(&key).await.unwrap().usage_count, 1);

    let cap = enforcer
        .read()
        .await
        .authorize_sign(key.as_str(), None, message)
        .unwrap()
        .restrict_time_window(None, Some(0));
    assert!(ks.sign_message_authorized(&cap, message).await.is_err());
    let cap = enforcer
        .read()
        .await
        .authorize_sign(key.as_str(), None, &[0; 32])
        .unwrap();
    assert!(ks.sign_digest_authorized(&cap, &[0; 32]).await.is_err());
    assert_eq!(ks.get(&key).await.unwrap().usage_count, 1);

    ks.set_version_disabled(&key, 1, true, 0).await.unwrap();
    let cap = enforcer
        .read()
        .await
        .authorize_sign(key.as_str(), None, message)
        .unwrap();
    assert!(ks.sign_message_authorized(&cap, message).await.is_err());
    ks.set_version_disabled(&key, 1, false, 1).await.unwrap();
    let cap = enforcer
        .read()
        .await
        .authorize_sign(key.as_str(), None, message)
        .unwrap();
    assert!(ks.sign_message_authorized(&cap, message).await.is_ok());
}
