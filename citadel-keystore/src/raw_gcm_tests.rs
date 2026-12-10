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
    async fn new(kind: KeyType, limit: u64) -> Self {
        let store: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let enforcer = Arc::new(RwLock::new(StateEnforcer::new()));
        let mut ks = Keystore::with_master_key(
            store.clone(),
            Arc::new(InMemoryAuditSink::new()),
            [0x43; 32],
        )
        .with_enforcer(enforcer.clone());
        ks.register_policy(KeyPolicy::raw_gcm(limit));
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
            .generate(
                "raw-gcm",
                kind,
                Some(PolicyId::new("default-raw-gcm")),
                Some(kek.clone()),
            )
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
    async fn cap(&self, request: RawGcmRequest<'_>) -> citadel_core::AuthorizedContext {
        self.enforcer
            .read()
            .await
            .authorize_raw_gcm(self.id.as_str(), Some(self.domain.as_str()), request)
            .unwrap()
    }
    async fn encrypt(
        &self,
        version: u32,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<RawGcmBlob, KeystoreError> {
        let cap = self
            .cap(RawGcmRequest::Encrypt {
                version,
                plaintext,
                aad,
            })
            .await;
        self.ks
            .raw_gcm_encrypt_authorized(&cap, version, plaintext, aad)
            .await
    }
    async fn decrypt(
        &self,
        blob: &RawGcmBlob,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
        let iv = hex::decode(&blob.iv_hex).unwrap();
        let ciphertext = hex::decode(&blob.ciphertext_hex).unwrap();
        let tag = hex::decode(&blob.tag_hex).unwrap();
        let cap = self
            .cap(RawGcmRequest::Decrypt {
                version: blob.key_version,
                algorithm: blob.algorithm.name(),
                iv: &iv,
                ciphertext: &ciphertext,
                tag: &tag,
                aad,
            })
            .await;
        self.ks.raw_gcm_decrypt_authorized(&cap, blob, aad).await
    }
}

#[test]
fn eight_published_vectors_match_ciphertext_tag_and_authentication() {
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/raw-gcm-cavp.json")).unwrap();
    assert_eq!(cases.as_array().unwrap().len(), 8);
    for entry in cases.as_array().unwrap() {
        let case = &entry["case"];
        let decode = |field: &str| hex::decode(case[field].as_str().unwrap()).unwrap();
        let algorithm = if entry["key_bits"] == 128 {
            RawGcmAlgorithm::Aes128
        } else {
            RawGcmAlgorithm::Aes256
        };
        let iv: [u8; 12] = decode("IV").try_into().unwrap();
        let aad = decode("AAD");
        let encrypted = seal(algorithm, &decode("Key"), iv, &decode("PT"), &aad).unwrap();
        assert_eq!(
            hex::encode(&encrypted),
            case["CT"].as_str().unwrap().to_string() + case["Tag"].as_str().unwrap()
        );
        assert_eq!(
            &**open(algorithm, &decode("Key"), iv, &encrypted, &aad).unwrap(),
            decode("PT").as_slice()
        );
        let mut wrong_iv = iv;
        wrong_iv[0] ^= 1;
        assert!(open(algorithm, &decode("Key"), wrong_iv, &encrypted, &aad).is_err());
        let mut wrong_tag = encrypted.clone();
        *wrong_tag.last_mut().unwrap() ^= 1;
        assert!(open(algorithm, &decode("Key"), iv, &wrong_tag, &aad).is_err());
        let mut wrong_aad = aad.clone();
        wrong_aad.push(0);
        assert!(open(algorithm, &decode("Key"), iv, &encrypted, &wrong_aad).is_err());
    }
}

#[tokio::test]
async fn raw_versions_arbitrary_bytes_and_native_lifecycle_are_exact() {
    for kind in [KeyType::RawAes128Gcm, KeyType::RawAes256Gcm] {
        let f = Fixture::new(kind, 32).await;
        let plaintext: Vec<u8> = (0..=255).collect();
        let aad = b"billing\x00raw\xff";
        let one = f.encrypt(1, &plaintext, aad).await.unwrap();
        let two = f.encrypt(1, &plaintext, aad).await.unwrap();
        assert_ne!(one.iv_hex, two.iv_hex);
        assert_eq!(one.ciphertext_hex.len(), plaintext.len() * 2);
        assert_eq!(one.tag_hex.len(), 32);
        assert_eq!(&**f.decrypt(&one, aad).await.unwrap(), plaintext.as_slice());
        f.ks.rotate(&f.id).await.unwrap();
        let newest = f.encrypt(2, &plaintext, aad).await.unwrap();
        assert_eq!(newest.key_version, 2);
        assert_eq!(&**f.decrypt(&one, aad).await.unwrap(), plaintext.as_slice());
        assert_eq!(f.encrypt(1, &[], &[]).await.unwrap().key_version, 1);
        f.ks.set_version_disabled(&f.id, 1, true, 1).await.unwrap();
        assert!(f.decrypt(&one, aad).await.is_err());
        assert!(f.encrypt(1, &[], &[]).await.is_err());
        assert_eq!(
            &**f.decrypt(&newest, aad).await.unwrap(),
            plaintext.as_slice()
        );
        f.ks.set_version_disabled(&f.id, 1, false, 2).await.unwrap();
        assert_eq!(&**f.decrypt(&one, aad).await.unwrap(), plaintext.as_slice());
        for version in f.ks.get(&f.id).await.unwrap().versions {
            assert!(version.public_key_hex.is_empty());
            assert_eq!(
                version.native_inventory(kind).purpose,
                crate::inventory::NativePurpose::RawSymmetricEncryption
            );
        }
        f.ks.revoke(&f.kek, "test").await.unwrap();
        assert!(f.decrypt(&one, aad).await.is_err());
    }
}

#[tokio::test]
async fn raw_capabilities_bind_inputs_and_are_one_shot() {
    let f = Fixture::new(KeyType::RawAes128Gcm, 32).await;
    for (version, plaintext, aad) in [
        (2, b"invoice".as_slice(), b"aad".as_slice()),
        (1, b"changed", b"aad"),
        (1, b"invoice", b"changed"),
    ] {
        let cap = f
            .cap(RawGcmRequest::Encrypt {
                version: 1,
                plaintext: b"invoice",
                aad: b"aad",
            })
            .await;
        assert!(f
            .ks
            .raw_gcm_encrypt_authorized(&cap, version, plaintext, aad)
            .await
            .is_err());
    }
    let cap = f
        .cap(RawGcmRequest::Encrypt {
            version: 1,
            plaintext: b"invoice",
            aad: b"aad",
        })
        .await;
    let blob =
        f.ks.raw_gcm_encrypt_authorized(&cap, 1, b"invoice", b"aad")
            .await
            .unwrap();
    assert!(f
        .ks
        .raw_gcm_encrypt_authorized(&cap, 1, b"invoice", b"aad")
        .await
        .is_err());
    let cap = f
        .cap(RawGcmRequest::Encrypt {
            version: 1,
            plaintext: b"invoice",
            aad: b"aad",
        })
        .await;
    assert!(f
        .ks
        .raw_gcm_decrypt_authorized(&cap, &blob, b"aad")
        .await
        .is_err());
    let cap = f
        .enforcer
        .read()
        .await
        .authorize_managed_aes(
            f.id.as_str(),
            Some(f.domain.as_str()),
            citadel_core::SymmetricRequest::Encrypt {
                plaintext: b"invoice",
                aad: b"aad",
            },
        )
        .unwrap();
    assert!(f
        .ks
        .raw_gcm_encrypt_authorized(&cap, 1, b"invoice", b"aad")
        .await
        .is_err());
    assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, 1);
}

#[tokio::test]
async fn capability_expiring_while_waiting_for_key_never_reserves_an_invocation() {
    let f = Fixture::new(KeyType::RawAes256Gcm, 32).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let cap = f
        .cap(RawGcmRequest::Encrypt {
            version: 1,
            plaintext: b"invoice",
            aad: b"aad",
        })
        .await
        .restrict_time_window(None, Some(now + 50));
    let held = f.ks.lock_mutation(&f.id).await;
    let operation = f.ks.raw_gcm_encrypt_authorized(&cap, 1, b"invoice", b"aad");
    let unlock = async {
        tokio::time::sleep(Duration::from_millis(90)).await;
        drop(held);
    };
    let (result, _) = tokio::join!(operation, unlock);
    assert!(result.is_err());
    assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, 0);
}

#[tokio::test]
async fn raw_budget_is_serialized_and_cannot_be_reset_by_stale_metadata() {
    let f = Arc::new(Fixture::new(KeyType::RawAes256Gcm, 3).await);
    let mut jobs = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let f = f.clone();
        jobs.spawn(async move { f.encrypt(1, b"invoice", b"aad").await });
    }
    let mut winners = Vec::new();
    while let Some(result) = jobs.join_next().await {
        if let Ok(blob) = result.unwrap() {
            winners.push(blob);
        }
    }
    assert_eq!(winners.len(), 3);
    let ivs: std::collections::BTreeSet<_> = winners.iter().map(|blob| &blob.iv_hex).collect();
    assert_eq!(ivs.len(), 3);
    let mut meta = f.ks.get(&f.id).await.unwrap();
    assert_eq!(meta.usage_count, 3);
    meta.usage_count = 0;
    f.store.put(&meta).unwrap();
    assert!(f.encrypt(1, b"invoice", b"aad").await.is_err());
    assert_eq!(&**f.decrypt(&winners[0], b"aad").await.unwrap(), b"invoice");
}

struct RejectAppend;
impl AuditSinkSync for RejectAppend {
    fn record(&self, _: AuditEvent) {}
    fn try_record(&self, _: AuditEvent) -> std::io::Result<()> {
        Err(std::io::Error::other("injected audit append failure"))
    }
}

#[tokio::test]
async fn raw_results_are_withheld_when_required_audit_append_fails() {
    let mut f = Fixture::new(KeyType::RawAes128Gcm, 32).await;
    let blob = f.encrypt(1, b"invoice", b"aad").await.unwrap();
    f.ks.audit = Arc::new(RejectAppend);
    assert!(f.encrypt(1, b"invoice", b"aad").await.is_err());
    assert!(f.decrypt(&blob, b"aad").await.is_err());
}
