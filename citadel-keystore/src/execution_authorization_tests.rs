//! A valid request can expire while queued behind the actual key mutation lock.
use super::*;
use crate::{InMemoryAuditSink, InMemoryBackend};
use citadel_core::{AuthorizedContext, SymmetricRequest};
use std::future::{poll_fn, Future};
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

#[derive(Clone, Copy, Debug)]
enum Case {
    P256,
    P384,
    Secp256k1,
    RsaPss,
    RsaPkcs1,
    #[cfg(feature = "slh-signing")]
    Slh,
    Ed25519,
    MlDsa,
    AesEncrypt,
    AesDecrypt,
    MacSign,
    MacVerify,
    EnvelopeEncrypt,
    EnvelopeDecrypt,
}

struct Fixture {
    ks: Keystore,
    enforcer: Arc<RwLock<StateEnforcer>>,
    audit: Arc<InMemoryAuditSink>,
    id: KeyId,
    payload: Vec<u8>,
    aes: Option<ManagedAesBlob>,
    envelope: Option<EncryptedBlob>,
    tag: Vec<u8>,
}

impl Fixture {
    async fn new(case: Case) -> Self {
        let enforcer = Arc::new(RwLock::new(StateEnforcer::new()));
        let audit = Arc::new(InMemoryAuditSink::new());
        let ks =
            Keystore::with_master_key(Arc::new(InMemoryBackend::new()), audit.clone(), [0x53; 32])
                .with_enforcer(enforcer.clone());
        let mut parent = None;
        for kind in [KeyType::Root, KeyType::Domain, KeyType::KeyEncrypting] {
            let id = ks
                .generate("expiry parent", kind, None, parent)
                .await
                .unwrap();
            ks.activate(&id).await.unwrap();
            parent = Some(id);
        }
        let kind = match case {
            Case::P256 => KeyType::EcdsaP256,
            Case::P384 => KeyType::EcdsaP384,
            Case::Secp256k1 => KeyType::EcdsaSecp256k1,
            Case::RsaPss => KeyType::RsaPss3072Sha256,
            Case::RsaPkcs1 => KeyType::RsaPkcs13072Sha256,
            #[cfg(feature = "slh-signing")]
            Case::Slh => KeyType::SlhDsaSha2128s,
            Case::Ed25519 => KeyType::Ed25519,
            Case::MlDsa => KeyType::Signing,
            Case::AesEncrypt | Case::AesDecrypt => KeyType::Symmetric,
            Case::MacSign | Case::MacVerify => KeyType::Mac,
            Case::EnvelopeEncrypt | Case::EnvelopeDecrypt => KeyType::DataEncrypting,
        };
        let id = if kind == KeyType::Signing {
            ks.generate_signing_key("expiry", None, parent.unwrap())
                .await
                .unwrap()
        } else {
            ks.generate("expiry", kind, None, parent).await.unwrap()
        };
        ks.activate(&id).await.unwrap();
        enforcer.write().await.register_key(id.to_string(), None);
        let payload = match case {
            Case::P256 | Case::Secp256k1 | Case::RsaPss | Case::RsaPkcs1 => vec![0x34; 32],
            Case::P384 => vec![0x34; 48],
            _ => b"invoice\0\xffUSD".to_vec(),
        };
        let mut fixture = Self {
            ks,
            enforcer,
            audit,
            id,
            payload,
            aes: None,
            envelope: None,
            tag: vec![],
        };
        if matches!(case, Case::AesDecrypt) {
            let cap = fixture.authorize(Case::AesEncrypt).await;
            fixture.aes = Some(
                fixture
                    .ks
                    .managed_aes_encrypt_authorized(&cap, &fixture.payload, b"billing")
                    .await
                    .unwrap(),
            );
        }
        if matches!(case, Case::MacVerify) {
            let cap = fixture.authorize(Case::MacSign).await;
            let MacOutput::Tag { tag, .. } = fixture
                .ks
                .mac_authorized(&cap, &fixture.payload, None)
                .await
                .unwrap()
            else {
                panic!("tag expected")
            };
            fixture.tag = tag;
        }
        if matches!(case, Case::EnvelopeDecrypt) {
            fixture.envelope = Some(
                fixture
                    .ks
                    .encrypt_for(
                        &fixture.id,
                        &fixture.payload,
                        &Aad::raw(b"billing"),
                        &Context::raw(b"expiry"),
                        CiphertextPurpose::ReplayProtected,
                    )
                    .await
                    .unwrap(),
            );
        }
        fixture
    }

    async fn authorize(&self, case: Case) -> AuthorizedContext {
        let rules = self.enforcer.read().await;
        match case {
            #[cfg(feature = "slh-signing")]
            Case::Slh => rules.authorize_sign(self.id.as_str(), None, &self.payload),
            Case::P256
            | Case::P384
            | Case::Secp256k1
            | Case::RsaPss
            | Case::RsaPkcs1
            | Case::Ed25519
            | Case::MlDsa => rules.authorize_sign(self.id.as_str(), None, &self.payload),
            Case::AesEncrypt => rules.authorize_managed_aes(
                self.id.as_str(),
                None,
                SymmetricRequest::Encrypt {
                    plaintext: &self.payload,
                    aad: b"billing",
                },
            ),
            Case::AesDecrypt => {
                let blob = self.aes.as_ref().unwrap();
                let nonce = hex::decode(&blob.nonce_hex).unwrap();
                let ciphertext = hex::decode(&blob.ciphertext_hex).unwrap();
                rules.authorize_managed_aes(
                    self.id.as_str(),
                    None,
                    SymmetricRequest::Decrypt {
                        version: blob.key_version,
                        nonce: &nonce,
                        ciphertext: &ciphertext,
                        aad: b"billing",
                    },
                )
            }
            Case::MacSign => rules.authorize_mac(self.id.as_str(), None, &self.payload, None),
            Case::MacVerify => {
                rules.authorize_mac(self.id.as_str(), None, &self.payload, Some((1, &self.tag)))
            }
            Case::EnvelopeEncrypt => rules.authorize_encrypt(self.id.as_str(), None, None),
            Case::EnvelopeDecrypt => rules.authorize_decrypt(self.id.as_str(), None),
        }
        .unwrap()
    }

    async fn execute(&self, case: Case, cap: &AuthorizedContext) -> Result<(), String> {
        match case {
            Case::P256 | Case::P384 | Case::Secp256k1 | Case::RsaPss | Case::RsaPkcs1 => self
                .ks
                .sign_digest_authorized(cap, &self.payload)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            #[cfg(feature = "slh-signing")]
            Case::Slh => self
                .ks
                .sign_message_authorized(cap, &self.payload)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Case::Ed25519 => self
                .ks
                .sign_message_authorized(cap, &self.payload)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Case::MlDsa => self
                .ks
                .sign_authorized(cap, &self.payload)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Case::AesEncrypt => self
                .ks
                .managed_aes_encrypt_authorized(cap, &self.payload, b"billing")
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Case::AesDecrypt => {
                let plaintext = self
                    .ks
                    .managed_aes_decrypt_authorized(cap, self.aes.as_ref().unwrap(), b"billing")
                    .await
                    .map_err(|e| e.to_string())?;
                assert_eq!(&**plaintext, &self.payload);
                Ok(())
            }
            Case::MacSign | Case::MacVerify => {
                let verification =
                    matches!(case, Case::MacVerify).then_some((1, self.tag.as_slice()));
                let output = self
                    .ks
                    .mac_authorized(cap, &self.payload, verification)
                    .await
                    .map_err(|e| e.to_string())?;
                if let MacOutput::Verification { valid, .. } = output {
                    assert!(valid);
                }
                Ok(())
            }
            Case::EnvelopeEncrypt => self
                .ks
                .encrypt_authorized(
                    cap,
                    &self.payload,
                    &Aad::raw(b"billing"),
                    &Context::raw(b"expiry"),
                )
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Case::EnvelopeDecrypt => {
                let plaintext = self
                    .ks
                    .decrypt_authorized(
                        cap,
                        self.envelope.as_ref().unwrap(),
                        &Aad::raw(b"billing"),
                        &Context::raw(b"expiry"),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                assert_eq!(plaintext, self.payload);
                Ok(())
            }
        }
    }
}

async fn queued_expiry(case: Case) {
    let f = Fixture::new(case).await;
    let before = f.ks.get(&f.id).await.unwrap().usage_count;
    let audit_before = f.audit.len().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let cap = f
        .authorize(case)
        .await
        .restrict_time_window(None, Some(now + 500));
    let guard = f.ks.lock_mutation(&f.id).await;
    let pending = f.execute(case, &cap);
    tokio::pin!(pending);
    poll_fn(|cx| match pending.as_mut().poll(cx) {
        Poll::Pending => Poll::Ready(()),
        Poll::Ready(value) => {
            panic!("operation should queue behind the held key lock: {case:?}: {value:?}")
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(550)).await;
    drop(guard);
    assert!(
        pending.await.is_err(),
        "expired queued request returned a result: {case:?}"
    );
    assert_eq!(
        f.ks.get(&f.id).await.unwrap().usage_count,
        before,
        "expired use changed quota: {case:?}"
    );
    assert_eq!(
        f.audit.len().await,
        audit_before,
        "expired use emitted an operation event: {case:?}"
    );
    assert!(cap
        .validate(&*f.enforcer.read().await)
        .unwrap_err()
        .contains("invalid or forged"));

    // A new valid capability must work, including the same replay-protected blob.
    let healthy = f.authorize(case).await;
    f.execute(case, &healthy).await.unwrap();
    let after = f.ks.get(&f.id).await.unwrap().usage_count;
    let audit_after = f.audit.len().await;
    assert!(
        f.execute(case, &healthy).await.is_err(),
        "one-shot capability reused: {case:?}"
    );
    assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, after);
    assert_eq!(f.audit.len().await, audit_after);
}

#[tokio::test]
async fn queued_p256_expiry() {
    queued_expiry(Case::P256).await;
}
#[tokio::test]
async fn queued_p384_expiry() {
    queued_expiry(Case::P384).await;
}
#[tokio::test]
async fn queued_ed25519_expiry() {
    queued_expiry(Case::Ed25519).await;
}
#[tokio::test]
async fn queued_ml_dsa_expiry() {
    queued_expiry(Case::MlDsa).await;
}
#[tokio::test]
async fn queued_aes_encrypt_expiry() {
    queued_expiry(Case::AesEncrypt).await;
}
#[tokio::test]
async fn queued_aes_decrypt_expiry() {
    queued_expiry(Case::AesDecrypt).await;
}
#[tokio::test]
async fn queued_mac_sign_expiry() {
    queued_expiry(Case::MacSign).await;
}
#[tokio::test]
async fn queued_mac_verify_expiry() {
    queued_expiry(Case::MacVerify).await;
}
#[tokio::test]
async fn queued_envelope_encrypt_expiry() {
    queued_expiry(Case::EnvelopeEncrypt).await;
}
#[tokio::test]
async fn queued_envelope_decrypt_expiry() {
    queued_expiry(Case::EnvelopeDecrypt).await;
}

// Transport control only: preserve the actual inner encrypted KEK and gate its
// asynchronous recovery. This fixture makes no provider cryptography claim.
struct DelayedRecovery {
    key: KeyId,
    domain: String,
    delay: AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl LiveKekCustody for DelayedRecovery {
    fn domain(&self, key: &KeyId) -> Option<&str> {
        (key == &self.key).then_some(self.domain.as_str())
    }

    fn matches_pins(&self, key: &KeyId, sealed: &LiveKekEnvelope) -> bool {
        key == &self.key
            && sealed.xwing_version == "delay-control"
            && sealed.hqc_version == "delay-control"
    }

    fn protect<'a>(
        &'a self,
        _key: &'a KeyId,
        _version: u32,
        _parent: &'a KeyId,
        _parent_version: u32,
        inner: &'a str,
    ) -> CustodyResult<'a, LiveKekEnvelope> {
        Box::pin(async move {
            Ok(LiveKekEnvelope {
                xwing_version: "delay-control".into(),
                hqc_version: "delay-control".into(),
                packet_hex: String::new(),
                payload_hex: hex::encode(inner.as_bytes()),
            })
        })
    }

    fn recover<'a>(
        &'a self,
        _key: &'a KeyId,
        _version: u32,
        _parent: &'a KeyId,
        _parent_version: u32,
        sealed: &'a LiveKekEnvelope,
    ) -> CustodyResult<'a, Zeroizing<String>> {
        Box::pin(async move {
            if self.delay.load(Ordering::SeqCst) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            let bytes =
                Zeroizing::new(hex::decode(&sealed.payload_hex).map_err(|e| e.to_string())?);
            Ok(Zeroizing::new(
                String::from_utf8(bytes.to_vec()).map_err(|e| e.to_string())?,
            ))
        })
    }
}

async fn custody_wait_expiry(case: Case) {
    let mut f = Fixture::new(case).await;
    let kek = f.ks.get(&f.id).await.unwrap().parent_id.unwrap();
    let domain = f.ks.get(&kek).await.unwrap().parent_id.unwrap();
    let custody = Arc::new(DelayedRecovery {
        key: kek.clone(),
        domain: domain.to_string(),
        delay: AtomicBool::new(false),
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    f.ks.live_custody = Some(custody.clone());
    f.ks.migrate_live_kek(&kek, None).await.unwrap();
    let usage = f.ks.get(&f.id).await.unwrap().usage_count;
    let events = f.audit.len().await;
    custody.delay.store(true, Ordering::SeqCst);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let cap = f
        .authorize(case)
        .await
        .restrict_time_window(None, Some(now + 500));
    let pending = f.execute(case, &cap);
    tokio::pin!(pending);
    tokio::select! {
        _ = custody.entered.notified() => (),
        value = &mut pending => panic!("expected to wait at custody recovery: {case:?}: {value:?}"),
    }
    tokio::time::sleep(Duration::from_millis(550)).await;
    custody.release.notify_one();
    assert!(
        pending.await.is_err(),
        "expired custody wait returned a result: {case:?}"
    );
    assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, usage);
    assert_eq!(f.audit.len().await, events);
    custody.delay.store(false, Ordering::SeqCst);
    let fresh = f.authorize(case).await;
    f.execute(case, &fresh).await.unwrap();
}

#[tokio::test]
async fn custody_expiry_releases_owned_envelope_replay_claim() {
    custody_wait_expiry(Case::EnvelopeDecrypt).await;
}

#[tokio::test]
async fn custody_expiry_withholds_signature_mac_and_aes_results() {
    #[cfg(feature = "slh-signing")]
    let _slh_test_guard = crate::keystore::slh_sign::TEST_LOCK.lock().await;
    for case in [
        Case::P256,
        Case::P384,
        Case::Secp256k1,
        Case::RsaPss,
        Case::RsaPkcs1,
        #[cfg(feature = "slh-signing")]
        Case::Slh,
        Case::Ed25519,
        Case::MlDsa,
        Case::AesEncrypt,
        Case::AesDecrypt,
        Case::MacSign,
        Case::MacVerify,
    ] {
        custody_wait_expiry(case).await;
    }
}

#[tokio::test]
async fn secp256k1_expiration_while_queued_denies_signing() {
    queued_expiry(Case::Secp256k1).await;
}

#[tokio::test]
async fn queued_rsa_signing_expiry_withholds_signatures() {
    queued_expiry(Case::RsaPss).await;
    queued_expiry(Case::RsaPkcs1).await;
}

#[cfg(feature = "slh-signing")]
#[tokio::test]
async fn slh_queued_expiry() {
    #[cfg(feature = "slh-signing")]
    let _slh_test_guard = crate::keystore::slh_sign::TEST_LOCK.lock().await;
    queued_expiry(Case::Slh).await;
}

#[tokio::test]
async fn declared_signing_version_is_checked_under_rotation_lock() {
    let f = Fixture::new(Case::MlDsa).await;
    let cap = f.authorize(Case::MlDsa).await;
    f.ks.rotate(&f.id).await.unwrap();
    let result = f.ks.sign_authorized_for_version(&cap, &f.payload, 1).await;
    assert!(result.is_err());
    assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, 0);
    let cap = f.authorize(Case::MlDsa).await;
    let signed =
        f.ks.sign_authorized_for_version(&cap, &f.payload, 2)
            .await
            .unwrap();
    assert_eq!(signed.key_version, 2);
    assert!(f
        .ks
        .verify_signature(&f.id, &f.payload, &signed)
        .await
        .unwrap());
    assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, 1);
}
