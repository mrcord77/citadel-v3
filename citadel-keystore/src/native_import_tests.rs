use super::*;
use crate::{InMemoryAuditSink, InMemoryBackend};
use aws_lc_rs::rsa::{OaepPublicEncryptingKey, PublicEncryptingKey};

async fn setup() -> (Keystore, ImportScope) {
    let ks = Keystore::with_master_key(
        Arc::new(InMemoryBackend::new()),
        Arc::new(InMemoryAuditSink::new()),
        [0x31; 32],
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
    let parent = ks
        .generate("parent", KeyType::KeyEncrypting, None, Some(domain.clone()))
        .await
        .unwrap();
    ks.activate(&parent).await.unwrap();
    let scope = ImportScope {
        job_id: "11".repeat(16),
        key_id: "22".repeat(16),
        parent_id: parent.as_str().into(),
        domain_id: domain.as_str().into(),
        issuer_id: "ck_bootstrap".into(),
    };
    (ks, scope)
}

fn packet(job: &ImportRecipient, material: &[u8], label: &[u8]) -> Vec<u8> {
    let descriptor: Descriptor = serde_json::from_slice(job.descriptor()).unwrap();
    let public =
        PublicEncryptingKey::from_der(&STANDARD.decode(descriptor.public_key).unwrap()).unwrap();
    let public = OaepPublicEncryptingKey::new(public).unwrap();
    let wrapping = [0x42; 32]; // synthetic test material only
    let mut rsa = vec![0; 384];
    let mut ciphertext = public
        .encrypt(&OAEP_SHA256_MGF1SHA256, &wrapping, &mut rsa, Some(label))
        .unwrap()
        .to_vec();
    let mut kwp = vec![0; material.len() + 15];
    ciphertext.extend_from_slice(
        AesKek::new(&AES_256, &wrapping)
            .unwrap()
            .wrap_with_padding(material, &mut kwp)
            .unwrap(),
    );
    serde_json::to_vec(&serde_json::json!({
        "format": FORMAT, "job_id": job.scope.job_id,
        "descriptor_sha256": hex::encode(Sha256::digest(job.descriptor())),
        "wrapped": STANDARD.encode(ciphertext),
    }))
    .unwrap()
}

#[tokio::test]
async fn native_import_stage_reopen_retry_cancel_and_scope() {
    let (ks, scope) = setup().await;
    let mut job = ks
        .prepare_native_aes_import(scope.clone(), Timestamp::now().as_second() + 3600)
        .await
        .unwrap();
    let request = packet(&job, &[0x65; 32], &transport_label(job.descriptor()));
    // Reopen the encrypted recipient before submit.
    job = serde_json::from_slice(&serde_json::to_vec(&job).unwrap()).unwrap();
    let mut other = scope.clone();
    other.issuer_id = "44".repeat(16);
    assert!(ks
        .stage_native_aes_import(&mut job, &other, &request)
        .await
        .is_err());
    let stage = ks
        .stage_native_aes_import(&mut job, &scope, &request)
        .await
        .unwrap();
    assert!(job.credential.is_none());
    assert!(matches!(
        stage.version.secret_key_material,
        SecretKeyMaterial::CitadelWrapped(_)
    ));
    let raw = ks
        .unwrap_key_version(&KeyId::new(&scope.key_id), &stage.version, 0)
        .await
        .unwrap();
    assert_eq!(&raw[..], &[0x65; 32]);
    assert!(ks
        .storage
        .get(&KeyId::new(&scope.key_id))
        .unwrap()
        .is_none());
    let encoded = serde_json::to_vec(&stage).unwrap();
    job = serde_json::from_slice(&serde_json::to_vec(&job).unwrap()).unwrap();
    assert_eq!(
        encoded,
        serde_json::to_vec(
            &ks.stage_native_aes_import(&mut job, &scope, &request)
                .await
                .unwrap()
        )
        .unwrap()
    );
    let different = packet(&job, &[0x66; 32], &transport_label(job.descriptor()));
    assert!(ks
        .stage_native_aes_import(&mut job, &scope, &different)
        .await
        .is_err());
    assert!(job.cancel(&other).is_err());
    job.cancel(&scope).unwrap();
    job = serde_json::from_slice(&serde_json::to_vec(&job).unwrap()).unwrap();
    assert!(ks
        .stage_native_aes_import(&mut job, &scope, &request)
        .await
        .is_err());
    assert!(job.staged.is_none());
}

#[tokio::test]
async fn native_import_refuses_invalid_material_and_unavailable_parent() {
    let (ks, scope) = setup().await;
    assert!(ks
        .prepare_native_aes_import(scope.clone(), Timestamp::now().as_second())
        .await
        .is_err());
    let mut job = ks
        .prepare_native_aes_import(scope.clone(), Timestamp::now().as_second() + 3600)
        .await
        .unwrap();
    // 25..31 byte keys have the same 40-byte KWP ciphertext size as 32 bytes.
    for size in [16, 25, 31, 33] {
        let request = packet(&job, &vec![0x65; size], &transport_label(job.descriptor()));
        assert!(ks
            .stage_native_aes_import(&mut job, &scope, &request)
            .await
            .is_err());
        assert!(job.staged.is_none());
    }
    let wrong_label = packet(&job, &[0x65; 32], b"other job");
    assert!(ks
        .stage_native_aes_import(&mut job, &scope, &wrong_label)
        .await
        .is_err());
    assert!(ks
        .stage_native_aes_import(&mut job, &scope, &[b' '; 2049])
        .await
        .is_err());
    let request = packet(&job, &[0x65; 32], &transport_label(job.descriptor()));
    let mut malformed: serde_json::Value = serde_json::from_slice(&request).unwrap();
    malformed["unknown"] = true.into();
    assert!(ks
        .stage_native_aes_import(&mut job, &scope, &serde_json::to_vec(&malformed).unwrap())
        .await
        .is_err());
    let mut parent = ks.get(&KeyId::new(&scope.parent_id)).await.unwrap();
    parent.state = KeyState::Destroyed;
    ks.storage.put(&parent).unwrap();
    assert!(ks
        .stage_native_aes_import(&mut job, &scope, &request)
        .await
        .is_err());
}

#[tokio::test]
async fn native_import_presubmit_cancel_wrong_recipient_and_reserved_identity() {
    let (ks, scope) = setup().await;
    let expiry = Timestamp::now().as_second() + 3600;
    let mut first = ks
        .prepare_native_aes_import(scope.clone(), expiry)
        .await
        .unwrap();
    let mut second = ks
        .prepare_native_aes_import(scope.clone(), expiry)
        .await
        .unwrap();
    let request = packet(&first, &[0x65; 32], &transport_label(first.descriptor()));
    let mut wrong_recipient: serde_json::Value = serde_json::from_slice(&request).unwrap();
    wrong_recipient["descriptor_sha256"] = hex::encode(Sha256::digest(second.descriptor())).into();
    assert!(ks
        .stage_native_aes_import(
            &mut second,
            &scope,
            &serde_json::to_vec(&wrong_recipient).unwrap()
        )
        .await
        .is_err());
    assert!(second.staged.is_none());
    first.cancel(&scope).unwrap();
    first = serde_json::from_slice(&serde_json::to_vec(&first).unwrap()).unwrap();
    assert!(ks
        .stage_native_aes_import(&mut first, &scope, &request)
        .await
        .is_err());
    assert!(first.credential.is_none());
    // Occupied identities cannot be replaced, including terminal metadata.
    let mut occupied = ks.get(&KeyId::new(&scope.parent_id)).await.unwrap();
    occupied.id = KeyId::new(&scope.key_id);
    occupied.state = KeyState::Destroyed;
    ks.storage.put(&occupied).unwrap();
    let request = packet(&second, &[0x65; 32], &transport_label(second.descriptor()));
    assert!(ks
        .stage_native_aes_import(&mut second, &scope, &request)
        .await
        .is_err());
    assert!(ks.prepare_native_aes_import(scope, expiry).await.is_err());
}

/// Coordinator replay needs Python with cryptography installed; no private
/// recipient or imported plaintext is sent to the subprocess or written to disk.
#[tokio::test]
#[ignore = "requires customer Python cryptography fixture; run explicitly"]
async fn native_import_customer_python_interop() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let (ks, scope) = setup().await;
    let mut job = ks
        .prepare_native_aes_import(scope.clone(), Timestamp::now().as_second() + 3600)
        .await
        .unwrap();
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../scripts/security/native_aes_import_customer_packet.py");
    let mut child =
        Command::new(std::env::var("CITADEL_TEST_PYTHON").unwrap_or_else(|_| "python3".into()))
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(job.descriptor())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stage = ks
        .stage_native_aes_import(&mut job, &scope, &output.stdout)
        .await
        .unwrap();
    let raw = ks
        .unwrap_key_version(&KeyId::new(&scope.key_id), &stage.version, 0)
        .await
        .unwrap();
    assert_eq!(&raw[..], &[0x65; 32]);
}

#[tokio::test]
async fn native_import_publication_required_audit_retry_and_ordinary_aes() {
    struct Failure;
    impl AuditSinkSync for Failure {
        fn record(&self, _: AuditEvent) {}
        fn try_record(&self, _: AuditEvent) -> std::io::Result<()> {
            Err(std::io::Error::other("injected import audit failure"))
        }
    }
    let (mut ks, mut scope) = setup().await;
    let parent_stripe = ks.mutation_stripe(&KeyId::new(&scope.parent_id));
    scope.key_id = (0..65536)
        .map(|n| format!("{n:032x}"))
        .find(|id| *id != scope.parent_id && ks.mutation_stripe(&KeyId::new(id)) == parent_stripe)
        .expect("fixture needs two distinct IDs sharing one mutation lock");
    ks.register_policy(KeyPolicy::managed_symmetric(100));
    let enforcer = Arc::new(RwLock::new(StateEnforcer::new()));
    ks = ks.with_enforcer(enforcer.clone());
    let mut job = ks
        .prepare_native_aes_import(scope.clone(), Timestamp::now().as_second() + 3600)
        .await
        .unwrap();
    let request = packet(&job, &[0x65; 32], &transport_label(job.descriptor()));
    ks.stage_native_aes_import(&mut job, &scope, &request)
        .await
        .unwrap();
    let retained = serde_json::to_vec(&job).unwrap();
    ks.audit = Arc::new(Failure);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        ks.publish_native_import(&job, &scope, "invoice"),
    )
    .await
    .expect("publication must not deadlock on a shared lock stripe");
    assert!(result.is_err());
    let id = KeyId::new(&scope.key_id);
    assert!(ks.storage.get(&id).unwrap().is_none());
    ks.audit = Arc::new(InMemoryAuditSink::new());
    let reopened: ImportRecipient = serde_json::from_slice(&retained).unwrap();
    let mut wrong = scope.clone();
    wrong.issuer_id = "ck_other".into();
    assert!(ks
        .publish_native_import(&reopened, &wrong, "invoice")
        .await
        .is_err());
    assert_eq!(
        ks.publish_native_import(&reopened, &scope, "invoice")
            .await
            .unwrap(),
        id
    );
    let before = serde_json::to_value(ks.get(&id).await.unwrap().versions).unwrap();
    assert_eq!(
        ks.publish_native_import(&reopened, &scope, "invoice")
            .await
            .unwrap(),
        id
    );
    assert!(ks
        .publish_native_import(&reopened, &scope, "different")
        .await
        .is_err());
    enforcer
        .write()
        .await
        .register_key(id.to_string(), Some(scope.domain_id.clone()));
    let aad = b"invoice-account";
    let plaintext = b"USD 99\0\xff";
    let capability = enforcer
        .read()
        .await
        .authorize_managed_aes(
            id.as_str(),
            Some(&scope.domain_id),
            citadel_core::SymmetricRequest::Encrypt { plaintext, aad },
        )
        .unwrap();
    let blob = ks
        .managed_aes_encrypt_authorized(&capability, plaintext, aad)
        .await
        .unwrap();
    let nonce = hex::decode(&blob.nonce_hex).unwrap();
    let ciphertext = hex::decode(&blob.ciphertext_hex).unwrap();
    let capability = enforcer
        .read()
        .await
        .authorize_managed_aes(
            id.as_str(),
            Some(&scope.domain_id),
            citadel_core::SymmetricRequest::Decrypt {
                version: 1,
                nonce: &nonce,
                ciphertext: &ciphertext,
                aad,
            },
        )
        .unwrap();
    assert_eq!(
        &ks.managed_aes_decrypt_authorized(&capability, &blob, aad)
            .await
            .unwrap()[..],
        plaintext
    );
    assert_eq!(
        serde_json::to_value(ks.get(&id).await.unwrap().versions).unwrap(),
        before
    );
    assert_eq!(
        ks.verify_native_import(&reopened, &scope, "invoice")
            .await
            .unwrap(),
        id
    );
    let mut changed = ks.get(&id).await.unwrap();
    changed.versions[0].disabled = true;
    ks.storage.put(&changed).unwrap();
    assert!(ks
        .verify_native_import(&reopened, &scope, "invoice")
        .await
        .is_err());
    assert!(ks
        .publish_native_import(&reopened, &scope, "invoice")
        .await
        .is_err());
    ks.storage.delete(&id).unwrap();
    assert!(ks
        .verify_native_import(&reopened, &scope, "invoice")
        .await
        .is_err());
}

#[tokio::test]
async fn native_import_publication_expiry_cancellation_and_parent_change() {
    let (mut ks, scope) = setup().await;
    ks.register_policy(KeyPolicy::managed_symmetric(100));
    let mut job = ks
        .prepare_native_aes_import(scope.clone(), Timestamp::now().as_second() + 3600)
        .await
        .unwrap();
    let request = packet(&job, &[0x65; 32], &transport_label(job.descriptor()));
    ks.stage_native_aes_import(&mut job, &scope, &request)
        .await
        .unwrap();
    let saved = serde_json::to_vec(&job).unwrap();
    // Change the test record, never the host clock.
    job.expires_unix = Timestamp::now().as_second();
    assert!(ks
        .publish_native_import(&job, &scope, "invoice")
        .await
        .is_err());
    job = serde_json::from_slice(&saved).unwrap();
    job.cancel(&scope).unwrap();
    assert!(ks
        .publish_native_import(&job, &scope, "invoice")
        .await
        .is_err());
    job = serde_json::from_slice(&saved).unwrap();
    let parent = KeyId::new(&scope.parent_id);
    let mut meta = ks.get(&parent).await.unwrap();
    meta.policy_id = Some(PolicyId::new("changed-policy"));
    ks.storage.put(&meta).unwrap();
    assert!(ks
        .publish_native_import(&job, &scope, "invoice")
        .await
        .is_err());
    assert!(ks
        .storage
        .get(&KeyId::new(&scope.key_id))
        .unwrap()
        .is_none());
}
