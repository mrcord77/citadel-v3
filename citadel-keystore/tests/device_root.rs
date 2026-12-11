#![cfg(target_os = "linux")]
use citadel_keystore::{
    DeviceRootProvider, InMemoryAuditSink, InMemoryBackend, KeyType, Keystore, SecretKeyMaterial,
    StorageBackend,
};
use std::sync::Arc;

#[tokio::test]
async fn file_profile_cannot_rotate_or_extend_device_inventory() {
    let storage = Arc::new(InMemoryBackend::new());
    let software =
        Keystore::with_master_key(storage.clone(), Arc::new(InMemoryAuditSink::new()), [7; 32]);
    let root = software
        .generate("root", KeyType::Root, None, None)
        .await
        .unwrap();
    software.activate(&root).await.unwrap();
    let mut metadata = software.get(&root).await.unwrap();
    metadata.versions[0].secret_key_material =
        SecretKeyMaterial::DeviceWrapped("dkw:001122".into());
    metadata.versions[0].wrap_nonce_hex = None;
    metadata.versions[0].validate().unwrap();
    storage.put(&metadata).unwrap();
    assert!(software.rotate(&root).await.is_err());
    let software =
        Keystore::with_master_key(storage.clone(), Arc::new(InMemoryAuditSink::new()), [7; 32]);
    assert!(software
        .generate("extra", KeyType::Root, None, None)
        .await
        .is_err());
    let retained = storage.get(&root).unwrap().unwrap();
    assert_eq!(retained.current_version, 1);
    assert!(matches!(
        retained.versions[0].secret_key_material,
        SecretKeyMaterial::DeviceWrapped(_)
    ));
    assert!(citadel_keystore::rekey::rewrap_metadata(&retained, &[7; 32], &[8; 32]).is_err());
    let encoded = serde_json::to_vec(&retained).unwrap();
    let decoded: citadel_keystore::KeyMetadata = serde_json::from_slice(&encoded).unwrap();
    assert!(matches!(
        decoded.versions[0].secret_key_material,
        SecretKeyMaterial::DeviceWrapped(_)
    ));
    assert!(format!("{:?}", decoded.versions[0].secret_key_material).contains("[REDACTED]"));
}

#[tokio::test]
#[ignore = "requires a prepared PKCS#11 test token and explicit DEVICE_TEST_HELPER/CONFIG"]
async fn actual_device_wraps_hierarchy_and_rejects_software_inventory() {
    let provider = Arc::new(
        DeviceRootProvider::open(
            std::env::var("DEVICE_TEST_HELPER").unwrap(),
            std::env::var("DEVICE_TEST_CONFIG").unwrap(),
        )
        .unwrap(),
    );
    let audit = Arc::new(InMemoryAuditSink::new());
    let storage = Arc::new(InMemoryBackend::new());
    let store =
        Keystore::with_device_root_provider(storage.clone(), audit.clone(), provider.clone())
            .unwrap();
    let root = store
        .generate("device-root", KeyType::Root, None, None)
        .await
        .unwrap();
    store.activate(&root).await.unwrap();
    store.rotate(&root).await.unwrap();
    let metadata = store.get(&root).await.unwrap();
    assert!(metadata
        .versions
        .iter()
        .all(|v| matches!(v.secret_key_material, SecretKeyMaterial::DeviceWrapped(_))));
    for version in &metadata.versions {
        version.validate().unwrap();
    }
    let plain = b"device custody canary";
    let packet = provider.wrap(&root, 5, plain).unwrap();
    assert_eq!(&*provider.unwrap(&root, 5, &packet).unwrap(), plain);
    assert!(provider.unwrap(&root, 6, &packet).is_err());
    assert!(provider
        .unwrap(&citadel_keystore::KeyId::generate(), 5, &packet)
        .is_err());
    let mut tampered = packet.into_bytes();
    let last = tampered.last_mut().unwrap();
    *last = if *last == b'0' { b'1' } else { b'0' };
    assert!(provider
        .unwrap(&root, 5, std::str::from_utf8(&tampered).unwrap())
        .is_err());
    assert_eq!(
        provider.mac(b"credential").unwrap(),
        provider.mac(b"credential").unwrap()
    );
    assert_ne!(
        provider.mac(b"credential").unwrap(),
        provider.mac(b"different").unwrap()
    );
    drop(store);
    let reopened = DeviceRootProvider::open(
        std::env::var("DEVICE_TEST_HELPER").unwrap(),
        std::env::var("DEVICE_TEST_CONFIG").unwrap(),
    )
    .unwrap();
    assert_eq!(reopened.identity(), provider.identity());
    let software_storage = Arc::new(InMemoryBackend::new());
    let software = Keystore::with_master_key(software_storage.clone(), audit.clone(), [9; 32]);
    software
        .generate("software-root", KeyType::Root, None, None)
        .await
        .unwrap();
    assert!(Keystore::with_device_root_provider(software_storage, audit, provider).is_err());
}

#[test]
fn external_software_inventory_does_not_claim_hardware() {
    use citadel_keystore::hierarchy::WrappingMode;
    let mode = WrappingMode::HsmBacked {
        provider: "openbao-transit-v1".into(),
        key_ref: "a".repeat(64),
    };
    assert!(mode
        .summary()
        .starts_with("external-software:openbao-transit-v1/"));
    let encoded = serde_json::to_value(&mode).unwrap();
    // Preserve the legacy provider-backed storage discriminator.
    assert_eq!(encoded["mode"], "HsmBacked");
    assert_eq!(encoded["provider"], "openbao-transit-v1");
    let restored: WrappingMode = serde_json::from_value(encoded).unwrap();
    assert_eq!(restored, mode);
    assert_eq!(
        WrappingMode::HsmBacked {
            provider: "pkcs11-v1".into(),
            key_ref: "original".into()
        }
        .summary(),
        "hsm:pkcs11-v1/original"
    );
}
