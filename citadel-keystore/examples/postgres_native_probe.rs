//! Synthetic functional probe; never use its public test master for real data.
use citadel_core::StateEnforcer;
use citadel_envelope::{Aad, Context};
use citadel_keystore::audit::AuditAction;
use citadel_keystore::keystore::CiphertextPurpose;
use citadel_keystore::{
    postgres_native::PostgresNativeStore, postgres_replay::PostgresReplayStore,
    revocations::Revocations, EncryptedBlob, InMemoryAuditSink, KeyId, KeyMetadata, KeyType,
    Keystore, StorageBackend,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
const MASTER: [u8; 32] = [0x51; 32];
const MESSAGE: &[u8] = b"synthetic invoice\x00 exact native transactional record";
#[derive(Serialize, Deserialize)]
struct Record {
    id: KeyId,
    blob: EncryptedBlob,
}
#[derive(Serialize, Deserialize)]
struct Fixture {
    domain: KeyId,
    primary: Record,
    control: Record,
}
fn directory(root: &Path, which: &str) -> PathBuf {
    root.join(which).join("keys")
}
fn store(root: &Path, which: &str) -> Arc<PostgresNativeStore> {
    PostgresNativeStore::open(&directory(root, which), MASTER)
        .expect("open current native authority")
}
fn context(
    backend: Arc<PostgresNativeStore>,
) -> (Keystore, Arc<RwLock<StateEnforcer>>, Arc<InMemoryAuditSink>) {
    let enforcer = Arc::new(RwLock::new(StateEnforcer::new()));
    let audit = Arc::new(InMemoryAuditSink::new());
    let ks = Keystore::with_master_key(backend.backend(), audit.clone(), MASTER)
        .with_enforcer(enforcer.clone());
    (ks, enforcer, audit)
}
async fn encrypt(
    ks: &Keystore,
    enforcer: &RwLock<StateEnforcer>,
    id: &KeyId,
    domain: &KeyId,
) -> EncryptedBlob {
    let mut issuer = enforcer.write().await;
    issuer.register_key(id.to_string(), Some(domain.to_string()));
    let authorization = issuer
        .authorize_encrypt(id.as_str(), Some(domain.as_str()), None)
        .unwrap();
    drop(issuer);
    ks.encrypt_authorized_for(
        &authorization,
        MESSAGE,
        &Aad::raw(b"invoice"),
        &Context::raw(b"native-admission"),
        CiphertextPurpose::StoredRecordV1("native-invoice"),
    )
    .await
    .unwrap()
}
async fn decrypt(
    ks: &Keystore,
    enforcer: &RwLock<StateEnforcer>,
    record: &Record,
    domain: &KeyId,
) -> Result<Vec<u8>, citadel_keystore::DecryptError> {
    let mut issuer = enforcer.write().await;
    issuer.register_key(record.id.to_string(), Some(domain.to_string()));
    let authorization = issuer
        .authorize_decrypt(record.id.as_str(), Some(domain.as_str()))
        .unwrap();
    drop(issuer);
    ks.decrypt_authorized_for(
        &authorization,
        &record.blob,
        &Aad::raw(b"invoice"),
        &Context::raw(b"native-admission"),
        CiphertextPurpose::StoredRecordV1("native-invoice"),
    )
    .await
}
fn fixture(root: &Path) -> Fixture {
    serde_json::from_slice(&std::fs::read(root.join("fixture.json")).unwrap()).unwrap()
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let action = &args[0];
    let root = Path::new(&args[1]);
    if action == "init" {
        let connection = std::env::var("CITADEL_POSTGRES_URL").unwrap();
        let namespace = std::env::var("CITADEL_POSTGRES_REPLAY_NAMESPACE").unwrap();
        PostgresReplayStore::initialize(&connection, &namespace).unwrap();
        Revocations::configured()
            .unwrap()
            .unwrap()
            .initialize(&[])
            .unwrap();
        for which in ["first", "second"] {
            std::fs::create_dir_all(directory(root, which)).unwrap();
            PostgresNativeStore::initialize(&directory(root, which), MASTER).unwrap();
        }
        let first = store(root, "first");
        let second = store(root, "second");
        let (ks, a, _) = context(first);
        let (other, b, _) = context(second);
        let mut parent = None;
        let mut domain = None;
        for kind in [KeyType::Root, KeyType::Domain, KeyType::KeyEncrypting] {
            let id = ks
                .generate("native-authority", kind, None, parent)
                .await
                .unwrap();
            ks.activate(&id).await.unwrap();
            if kind == KeyType::Domain {
                domain = Some(id.clone());
            }
            parent = Some(id);
        }
        let domain = domain.unwrap();
        let mut records = Vec::new();
        for label in ["primary", "control"] {
            let id = ks
                .generate(label, KeyType::DataEncrypting, None, parent.clone())
                .await
                .unwrap();
            ks.activate(&id).await.unwrap();
            assert_eq!(other.get(&id).await.unwrap().id, id);
            let record = Record {
                blob: encrypt(&ks, &a, &id, &domain).await,
                id,
            };
            assert_eq!(
                decrypt(&other, &b, &record, &domain).await.unwrap(),
                MESSAGE
            );
            records.push(record);
        }
        let result = Fixture {
            domain,
            primary: records.remove(0),
            control: records.remove(0),
        };
        std::fs::write(
            root.join("fixture.json"),
            serde_json::to_vec_pretty(&result).unwrap(),
        )
        .unwrap();
        assert!(citadel_keystore::FileBackend::new(directory(root, "first")).is_err());
        println!(
            "{}",
            serde_json::json!({"result":"PASS","records":2,"file_downgrade_refused":true})
        );
        return;
    }
    if action == "unavailable" {
        let result = PostgresNativeStore::open(&directory(root, "second"), MASTER);
        assert!(result.is_err());
        println!("{}", serde_json::json!({"result":"DENIED"}));
        return;
    }
    if action == "wrong-master" {
        assert!(PostgresNativeStore::open(&directory(root, "second"), [0x52; 32]).is_err());
        println!("{}", serde_json::json!({"result":"DENIED"}));
        return;
    }
    let fixture = fixture(root);
    let backend = store(root, "second");
    let (ks, enforcer, audit) = context(backend.clone());
    match action.as_str() {
        "read" | "control" => {
            let record = if action == "read" {
                &fixture.primary
            } else {
                &fixture.control
            };
            assert_eq!(
                decrypt(&ks, &enforcer, record, &fixture.domain)
                    .await
                    .unwrap(),
                MESSAGE
            );
            println!(
                "{}",
                serde_json::json!({"result":"PASS","exact":true,"versions":ks.get(&record.id).await.unwrap().versions.len()})
            );
        }
        "denied" => {
            assert!(decrypt(&ks, &enforcer, &fixture.primary, &fixture.domain)
                .await
                .is_err());
            println!("{}", serde_json::json!({"result":"DENIED"}));
        }
        "rotate" => {
            let expected: u64 = args[2].parse().unwrap();
            let result = ks.rotate_if_revision(&fixture.primary.id, expected).await;
            let events = audit.events().await;
            let rotations = events
                .iter()
                .filter(|event| matches!(&event.action, AuditAction::KeyRotated { .. }))
                .count();
            if result.is_ok() {
                assert_eq!(rotations, 1);
            } else {
                assert_eq!(rotations, 0);
            }
            println!(
                "{}",
                serde_json::json!({"result":if result.is_ok(){"COMMITTED"}else{"CONFLICT"},"audit_rotations":rotations})
            );
        }
        "revoke" => {
            ks.revoke(&fixture.primary.id, "synthetic withdrawal")
                .await
                .unwrap();
            println!("{}", serde_json::json!({"result":"COMMITTED"}));
        }
        "prepare-cas" => {
            let meta = backend.get(&fixture.control.id).unwrap().unwrap();
            std::fs::write(
                root.join("observed.json"),
                serde_json::to_vec(&meta).unwrap(),
            )
            .unwrap();
            println!("{}", serde_json::json!({"result":"PASS"}));
        }
        "commit-cas" => {
            let expected: KeyMetadata =
                serde_json::from_slice(&std::fs::read(root.join("observed.json")).unwrap())
                    .unwrap();
            let mut replacement = expected.clone();
            replacement
                .tags
                .insert("concurrent-publisher".into(), args[2].clone());
            replacement
                .tags
                .insert("independent-tag".into(), "canonical-order-control".into());
            let result = backend.compare_and_put(&expected, &replacement);
            println!(
                "{}",
                serde_json::json!({"result":if result.is_ok(){"COMMITTED"}else{"CONFLICT"}})
            );
        }
        "unconditional-refused" => {
            let meta = backend.get(&fixture.control.id).unwrap().unwrap();
            assert!(backend.put(&meta).is_err());
            println!("{}", serde_json::json!({"result":"DENIED"}));
        }
        "plaintext-refused" => {
            let mut meta = backend.get(&fixture.control.id).unwrap().unwrap();
            meta.id = KeyId::generate();
            meta.state = citadel_keystore::KeyState::Pending;
            for version in &mut meta.versions {
                version.secret_key_material =
                    citadel_keystore::SecretKeyMaterial::Plaintext("00".repeat(32));
            }
            assert!(backend.put(&meta).is_err());
            println!("{}", serde_json::json!({"result":"DENIED"}));
        }
        _ => panic!("unsupported synthetic probe action"),
    }
}
