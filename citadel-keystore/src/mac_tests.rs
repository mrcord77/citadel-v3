use super::*;
use crate::{InMemoryAuditSink, InMemoryBackend};

struct Fixture {
    ks: Keystore,
    store: Arc<InMemoryBackend>,
    enforcer: Arc<RwLock<StateEnforcer>>,
    domain: KeyId,
    kek: KeyId,
    id: KeyId,
}

impl Fixture {
    async fn new() -> Self {
        Self::new_for_algorithm(MacAlgorithm::Sha256).await
    }

    async fn new_for_algorithm(algorithm: MacAlgorithm) -> Self {
        let store = Arc::new(InMemoryBackend::new());
        let enforcer = Arc::new(RwLock::new(StateEnforcer::new()));
        let ks = Keystore::with_master_key(
            store.clone(),
            Arc::new(InMemoryAuditSink::new()),
            [0x42; 32],
        )
        .with_enforcer(enforcer.clone());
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
            .generate_mac("mac", None, kek.clone(), algorithm)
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

    async fn mac(
        &self,
        message: &[u8],
        verify: Option<(u32, &[u8])>,
    ) -> Result<MacOutput, KeystoreError> {
        let cap = self
            .enforcer
            .read()
            .await
            .authorize_mac(
                self.id.as_str(),
                Some(self.domain.as_str()),
                message,
                verify,
            )
            .unwrap();
        self.ks.mac_authorized(&cap, message, verify).await
    }
}

#[tokio::test]
async fn rfc4231_known_answers_through_wrapped_keystore() {
    // RFC 4231 cases 1 and 2. Extending these short HMAC keys with zeros to
    // digest width preserves the padded HMAC block and published tags.
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/hmac-rfc4231.json")).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        for (name, expected) in case["expected"].as_object().unwrap() {
            let algorithm: MacAlgorithm = serde_json::from_value(name.clone().into()).unwrap();
            let fixture = Fixture::new_for_algorithm(algorithm).await;
            let message = hex::decode(case["message_hex"].as_str().unwrap()).unwrap();
            let mut key = Zeroizing::new(hex::decode(case["key_hex"].as_str().unwrap()).unwrap());
            key.resize(algorithm.bytes(), 0);
            let mut meta = fixture.ks.get(&fixture.id).await.unwrap();
            let (material, parent, parent_version) = fixture
                .ks
                .wrap_secret_key_for(&fixture.id, 1, Some(&fixture.kek), &key)
                .await
                .unwrap();
            meta.versions[0].secret_key_material = material;
            meta.versions[0].wrapping_key_id = parent;
            meta.versions[0].wrapping_key_version = parent_version;
            fixture.store.put(&meta).unwrap();
            assert!(meta.versions[0].public_key_hex.is_empty());
            assert!(meta.versions[0].secret_key_material.is_citadel_wrapped());
            assert!(!serde_json::to_string(&meta)
                .unwrap()
                .contains(&hex::encode(key.as_slice())));
            let MacOutput::Tag { version, tag, .. } = fixture.mac(&message, None).await.unwrap()
            else {
                panic!("tag expected")
            };
            assert_eq!(version, 1);
            assert_eq!(tag.len(), algorithm.bytes());
            assert_eq!(hex::encode(&tag), expected.as_str().unwrap());
            assert!(matches!(
                fixture.mac(&message, Some((1, &tag))).await.unwrap(),
                MacOutput::Verification { valid: true, .. }
            ));
            assert!(matches!(
                fixture.mac(b"changed", Some((1, &tag))).await.unwrap(),
                MacOutput::Verification { valid: false, .. }
            ));
        }
    }
}

#[tokio::test]
async fn capability_binds_mode_message_version_tag_and_enforcer() {
    let f = Fixture::new().await;
    let message = b"invoice";
    let tag = [3; 32];
    for (actual_message, actual_verification) in [
        (b"changed".as_slice(), Some((1, tag.as_slice()))),
        (message.as_slice(), None),
        (message.as_slice(), Some((2, tag.as_slice()))),
        (message.as_slice(), Some((1, [4; 32].as_slice()))),
    ] {
        let cap = f
            .enforcer
            .read()
            .await
            .authorize_mac(
                f.id.as_str(),
                Some(f.domain.as_str()),
                message,
                Some((1, &tag)),
            )
            .unwrap();
        assert!(f
            .ks
            .mac_authorized(&cap, actual_message, actual_verification)
            .await
            .is_err());
    }
    let cap = f
        .enforcer
        .read()
        .await
        .authorize_sign(f.id.as_str(), Some(f.domain.as_str()), message)
        .unwrap();
    assert!(f.ks.mac_authorized(&cap, message, None).await.is_err());
    let mut foreign = StateEnforcer::new();
    foreign.register_key(f.id.to_string(), Some(f.domain.to_string()));
    let cap = foreign
        .authorize_mac(f.id.as_str(), Some(f.domain.as_str()), message, None)
        .unwrap();
    assert!(f.ks.mac_authorized(&cap, message, None).await.is_err());
}

#[tokio::test]
async fn rotation_disabled_versions_parent_revocation_and_purpose() {
    let f = Fixture::new().await;
    let MacOutput::Tag { tag: old, .. } = f.mac(b"invoice", None).await.unwrap() else {
        panic!("tag expected")
    };
    f.ks.rotate(&f.id).await.unwrap();
    let MacOutput::Tag {
        tag: new, version, ..
    } = f.mac(b"invoice", None).await.unwrap()
    else {
        panic!("tag expected")
    };
    assert_eq!(version, 2);
    assert_ne!(old, new);
    assert!(matches!(
        f.mac(b"invoice", Some((1, &old))).await.unwrap(),
        MacOutput::Verification { valid: true, .. }
    ));
    f.ks.set_version_disabled(&f.id, 1, true, 1).await.unwrap();
    assert!(f.mac(b"invoice", Some((1, &old))).await.is_err());
    f.ks.set_version_disabled(&f.id, 1, false, 2).await.unwrap();
    assert!(matches!(
        f.mac(b"invoice", Some((1, &old))).await.unwrap(),
        MacOutput::Verification { valid: true, .. }
    ));
    let cap = f
        .enforcer
        .read()
        .await
        .authorize_sign(f.id.as_str(), Some(f.domain.as_str()), b"invoice")
        .unwrap();
    assert!(f.ks.sign_authorized(&cap, b"invoice").await.is_err());
    f.ks.revoke(&f.kek, "compromised").await.unwrap();
    assert!(f.mac(b"invoice", None).await.is_err());
    assert!(f.mac(b"invoice", Some((1, &old))).await.is_err());
}

#[tokio::test]
async fn hierarchy_and_suite_enforced_for_mac_keys() {
    assert!(serde_json::from_str::<MacAlgorithm>("\"hmac-sha1\"").is_err());
    assert!(serde_json::from_str::<MacAlgorithm>("\"unknown\"").is_err());
    let f = Fixture::new().await;
    assert!(f
        .ks
        .generate("bad", KeyType::Mac, None, Some(f.domain.clone()))
        .await
        .is_err());
    assert!(f
        .ks
        .generate_for_suite(
            "bad",
            KeyType::Mac,
            None,
            Some(f.kek.clone()),
            Some(RecordSuite::X25519)
        )
        .await
        .is_err());
    assert!(f
        .ks
        .generate("bad", KeyType::DataEncrypting, None, Some(f.id.clone()))
        .await
        .is_err());
    let meta = f.ks.get(&f.id).await.unwrap();
    assert_eq!(
        meta.versions[0].native_inventory(meta.key_type).algorithm,
        crate::inventory::NativeAlgorithm::HmacSha256
    );
}

#[tokio::test]
async fn mac_usage_limit_is_persisted_and_missing_policy_denies() {
    let mut f = Fixture::new().await;
    let mut policy = KeyPolicy::default_dek();
    policy.id = PolicyId::new("limited-mac");
    policy.applies_to = vec![KeyType::Mac];
    policy.rotation_triggers.clear();
    policy.max_usage_count = Some(2);
    f.ks.register_policy(policy.clone());
    let mut meta = f.ks.get(&f.id).await.unwrap();
    meta.policy_id = Some(policy.id);
    f.store.put(&meta).unwrap();
    let MacOutput::Tag { tag, .. } = f.mac(b"invoice", None).await.unwrap() else {
        panic!("tag expected")
    };
    assert!(matches!(
        f.mac(b"bad invoice", Some((1, &tag))).await.unwrap(),
        MacOutput::Verification { valid: false, .. }
    ));
    assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, 2);
    assert!(f.mac(b"invoice", None).await.is_err());
    assert!(f.mac(b"invoice", Some((1, &tag))).await.is_err());
    meta.policy_id = Some(PolicyId::new("unavailable-policy"));
    f.store.put(&meta).unwrap();
    assert!(f.mac(b"invoice", None).await.is_err());
}

#[tokio::test]
async fn sha2_algorithms_remain_immutable_through_rotation_and_primary_selection() {
    for algorithm in [
        MacAlgorithm::Sha224,
        MacAlgorithm::Sha256,
        MacAlgorithm::Sha384,
        MacAlgorithm::Sha512,
    ] {
        let f = Fixture::new_for_algorithm(algorithm).await;
        let MacOutput::Tag {
            tag: old,
            algorithm: selected,
            ..
        } = f.mac(b"invoice", None).await.unwrap()
        else {
            panic!("tag expected")
        };
        assert_eq!(selected, algorithm);
        assert_eq!(old.len(), algorithm.bytes());
        f.ks.rotate(&f.id).await.unwrap();
        let MacOutput::Tag {
            tag: new,
            algorithm: selected,
            version,
        } = f.mac(b"invoice", None).await.unwrap()
        else {
            panic!("tag expected")
        };
        assert_eq!((selected, version), (algorithm, 2));
        assert_ne!(old, new);
        let meta = f.ks.get(&f.id).await.unwrap();
        for key in &meta.versions {
            assert_eq!(key.mac_algorithm, Some(algorithm));
            assert_eq!(
                f.ks.unwrap_key_version(&f.id, key, 0).await.unwrap().len(),
                algorithm.bytes()
            );
        }
        assert!(matches!(
            f.mac(b"invoice", Some((1, &old))).await.unwrap(),
            MacOutput::Verification { valid: true, .. }
        ));
        assert!(matches!(
            f.mac(b"invoice", Some((2, &old))).await.unwrap(),
            MacOutput::Verification { valid: false, .. }
        ));
        f.ks.select_primary(&f.id, 1, 1).await.unwrap();
        let MacOutput::Tag { tag, .. } = f.mac(b"invoice", None).await.unwrap() else {
            panic!("tag expected")
        };
        assert_eq!(tag, old);
        let mut changed = f.ks.get(&f.id).await.unwrap();
        changed.versions[1].mac_algorithm = Some(if algorithm == MacAlgorithm::Sha256 {
            MacAlgorithm::Sha384
        } else {
            MacAlgorithm::Sha256
        });
        f.store.put(&changed).unwrap();
        assert!(f.mac(b"invoice", None).await.is_err());
        assert!(f.ks.rotate(&f.id).await.is_err());
        assert!(f.ks.select_primary(&f.id, 2, 2).await.is_err());
    }
}

#[tokio::test]
async fn legacy_mac_metadata_keeps_sha256_and_wrong_secret_size_denies() {
    let f = Fixture::new().await;
    let MacOutput::Tag { tag: old, .. } = f.mac(b"invoice", None).await.unwrap() else {
        panic!("tag expected")
    };
    let mut meta = f.ks.get(&f.id).await.unwrap();
    meta.versions[0].mac_algorithm = None;
    let json = serde_json::to_value(&meta).unwrap();
    assert!(json["versions"][0].get("mac_algorithm").is_none());
    f.store.put(&serde_json::from_value(json).unwrap()).unwrap();
    let MacOutput::Tag { tag, algorithm, .. } = f.mac(b"invoice", None).await.unwrap() else {
        panic!("tag expected")
    };
    assert_eq!((tag, algorithm), (old, MacAlgorithm::Sha256));
    f.ks.rotate(&f.id).await.unwrap();
    assert_eq!(
        Keystore::mac_algorithm_for(&f.ks.get(&f.id).await.unwrap()).unwrap(),
        MacAlgorithm::Sha256
    );

    let f = Fixture::new_for_algorithm(MacAlgorithm::Sha384).await;
    let mut meta = f.ks.get(&f.id).await.unwrap();
    let (material, _, _) =
        f.ks.wrap_secret_key_for(&f.id, 1, Some(&f.kek), &[3; 32])
            .await
            .unwrap();
    meta.versions[0].secret_key_material = material;
    f.store.put(&meta).unwrap();
    assert!(f.mac(b"invoice", None).await.is_err());
}

#[tokio::test]
async fn failed_audit_append_withholds_mac_result() {
    let mut f = Fixture::new().await;
    let message = b"invoice 301";
    let MacOutput::Tag { version, tag, .. } = f.mac(message, None).await.unwrap() else {
        panic!("expected MAC tag");
    };

    let directory = tempfile::tempdir().unwrap();
    f.ks.audit = Arc::new(crate::audit::IntegrityChainSink::new(Arc::new(
        crate::audit::FileAuditSink::new(directory.path()),
    )));
    assert!(
        f.mac(message, Some((version, &tag))).await.is_err(),
        "audit write failed but verification result was released"
    );
    assert!(f.ks.audit_health().is_err());
    let count = f.ks.get(&f.id).await.unwrap().usage_count;
    assert!(f.mac(message, None).await.is_err());
    assert_eq!(f.ks.get(&f.id).await.unwrap().usage_count, count);
    f.ks.audit = Arc::new(crate::audit::FileAuditSink::new(
        directory.path().join("recovered.jsonl"),
    ));
    assert!(matches!(
        f.mac(message, Some((version, &tag))).await.unwrap(),
        MacOutput::Verification { valid: true, .. }
    ));
}
