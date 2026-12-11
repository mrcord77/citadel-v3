use aws_lc_rs::rsa::OaepPublicEncryptingKey;
fn encrypt_test(public: PublicEncryptingKey, message: &[u8]) -> Vec<u8> {
    let public = OaepPublicEncryptingKey::new(public).unwrap();
    let mut out = vec![0; public.ciphertext_size()];
    public
        .encrypt(&OAEP_SHA256_MGF1SHA256, message, &mut out, None)
        .unwrap()
        .to_vec()
}
use super::*;
use crate::{InMemoryAuditSink, InMemoryBackend};
use std::future::{poll_fn, Future};
use std::task::Poll;

#[test]
fn wycheproof_3072_sha256_empty_label_profile() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/rsa_oaep_3072_sha256_mgf1sha256_test.json"
    ))
    .unwrap();
    let mut checked = 0;
    for group in vectors["testGroups"].as_array().unwrap() {
        let key = PrivateDecryptingKey::from_pkcs8(
            &hex::decode(group["privateKeyPkcs8"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(key.key_size_bits(), 3072);
        for test in group["tests"].as_array().unwrap() {
            let ct = hex::decode(test["ct"].as_str().unwrap()).unwrap();
            let result = decrypt_oaep(key.clone(), &ct);
            if test["result"] == "valid" && test["label"] == "" {
                assert_eq!(
                    *result.unwrap(),
                    hex::decode(test["msg"].as_str().unwrap()).unwrap(),
                    "tcId {}",
                    test["tcId"]
                );
            } else {
                assert!(result.is_err(), "tcId {}", test["tcId"]);
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 37);
}

async fn fixture() -> (
    Keystore,
    Arc<RwLock<StateEnforcer>>,
    Arc<InMemoryAuditSink>,
    KeyId,
    Vec<u8>,
) {
    let rules = Arc::new(RwLock::new(StateEnforcer::new()));
    let audit = Arc::new(InMemoryAuditSink::new());
    let ks = Keystore::with_master_key(Arc::new(InMemoryBackend::new()), audit.clone(), [0x53; 32])
        .with_enforcer(rules.clone());
    let mut parent = None;
    for kind in [
        KeyType::Root,
        KeyType::Domain,
        KeyType::KeyEncrypting,
        KeyType::RsaOaep3072Sha256,
    ] {
        let id = ks.generate("rsa-test", kind, None, parent).await.unwrap();
        ks.activate(&id).await.unwrap();
        parent = Some(id);
    }
    let id = parent.unwrap();
    rules.write().await.register_key(id.to_string(), None);
    let meta = ks.get(&id).await.unwrap();
    let public =
        PublicEncryptingKey::from_der(&hex::decode(&meta.versions[0].public_key_hex).unwrap())
            .unwrap();
    let ciphertext = encrypt_test(public, b"patient record\0\xff");
    (ks, rules, audit, id, ciphertext)
}

#[tokio::test]
async fn rsa_authorization_binding_usage_and_one_shot() {
    let (ks, rules, audit, id, ct) = fixture().await;
    let cap = rules
        .read()
        .await
        .authorize_rsa_oaep(id.as_str(), None, 1, &ct)
        .unwrap();
    let before = ks.get(&id).await.unwrap().usage_count;
    assert_eq!(
        &*ks.rsa_oaep_decrypt_authorized(&cap, 1, &ct).await.unwrap(),
        b"patient record\0\xff"
    );
    assert_eq!(ks.get(&id).await.unwrap().usage_count, before + 1);
    assert!(audit.events().await.iter().any(|e| matches!(
        e.action,
        AuditAction::RsaOaepPerformed {
            key_version: 1,
            plaintext_bytes: 16
        }
    )));
    assert!(ks.rsa_oaep_decrypt_authorized(&cap, 1, &ct).await.is_err());
    for version in [1, 2] {
        let cap = rules
            .read()
            .await
            .authorize_rsa_oaep(id.as_str(), None, 1, &ct)
            .unwrap();
        let mut changed = ct.clone();
        if version == 1 {
            changed[0] ^= 1;
        }
        assert!(ks
            .rsa_oaep_decrypt_authorized(&cap, version, &changed)
            .await
            .is_err());
    }
    assert_eq!(ks.get(&id).await.unwrap().usage_count, before + 1);
}

#[tokio::test]
async fn rsa_queued_expiry_no_usage_or_audit() {
    let (ks, rules, audit, id, ct) = fixture().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let cap = rules
        .read()
        .await
        .authorize_rsa_oaep(id.as_str(), None, 1, &ct)
        .unwrap()
        .restrict_time_window(None, Some(now + 500));
    let usage = ks.get(&id).await.unwrap().usage_count;
    let events = audit.len().await;
    let guard = ks.lock_mutation(&id).await;
    let pending = ks.rsa_oaep_decrypt_authorized(&cap, 1, &ct);
    tokio::pin!(pending);
    poll_fn(|cx| match pending.as_mut().poll(cx) {
        Poll::Pending => Poll::Ready(()),
        Poll::Ready(_) => panic!("must wait for mutex"),
    })
    .await;
    tokio::time::sleep(Duration::from_millis(550)).await;
    drop(guard);
    assert!(pending.await.is_err());
    assert_eq!(ks.get(&id).await.unwrap().usage_count, usage);
    assert_eq!(audit.len().await, events);
    let fresh = rules
        .read()
        .await
        .authorize_rsa_oaep(id.as_str(), None, 1, &ct)
        .unwrap();
    assert!(ks.rsa_oaep_decrypt_authorized(&fresh, 1, &ct).await.is_ok());
}

#[tokio::test]
async fn rsa_mismatched_public_metadata_denied() {
    let (ks, rules, _, id, ct) = fixture().await;
    let mut meta = ks.get(&id).await.unwrap();
    let (different, _) = Keystore::rsa_oaep_material().await.unwrap();
    meta.versions[0].public_key_hex = different;
    ks.storage.put(&meta).unwrap();
    let cap = rules
        .read()
        .await
        .authorize_rsa_oaep(id.as_str(), None, 1, &ct)
        .unwrap();
    assert!(ks.rsa_oaep_decrypt_authorized(&cap, 1, &ct).await.is_err());
    assert_eq!(ks.get(&id).await.unwrap().usage_count, 0);
}

#[tokio::test]
async fn rsa_required_audit_failure_withholds_plaintext() {
    use crate::AuditSinkSync;
    struct AppendFails;
    impl AuditSinkSync for AppendFails {
        fn record(&self, _: AuditEvent) {}
        fn try_record(&self, _: AuditEvent) -> std::io::Result<()> {
            Err(std::io::Error::other("injected append failure"))
        }
    }
    let (mut ks, rules, _, id, ct) = fixture().await;
    ks.audit = Arc::new(AppendFails);
    let cap = rules
        .read()
        .await
        .authorize_rsa_oaep(id.as_str(), None, 1, &ct)
        .unwrap();
    assert!(ks.rsa_oaep_decrypt_authorized(&cap, 1, &ct).await.is_err());
    // Successful cryptographic work is counted even when result delivery is withheld.
    assert_eq!(ks.get(&id).await.unwrap().usage_count, 1);
}
