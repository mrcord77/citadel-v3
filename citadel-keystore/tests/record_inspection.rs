#![cfg(target_os = "linux")]
use citadel_core::StateEnforcer;
use citadel_envelope::{provider_context::record_aad, Aad, Context};
use citadel_keystore::types::RecordSuite;
use citadel_keystore::{
    keystore::CiphertextPurpose, InMemoryAuditSink, InMemoryBackend, KeyState, KeyType, Keystore,
    LinuxFileRootKeyProvider, StorageBackend,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
    sync::Arc,
};
use tokio::sync::RwLock;

fn invoke(root: &std::path::Path, keys: &std::path::Path, input: &Value) -> std::process::Output {
    invoke_with_authority(root, keys, input, None)
}

fn invoke_with_authority(
    root: &std::path::Path,
    keys: &std::path::Path,
    input: &Value,
    authority: Option<(&std::path::Path, &std::path::Path)>,
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_citadel-inspect-record"));
    command
        .args([root, keys])
        .env_remove("CITADEL_REVOCATION_DIR")
        .env_remove("CITADEL_CHECKPOINT_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some((journal, checkpoint)) = authority {
        command
            .env("CITADEL_REVOCATION_DIR", journal)
            .env("CITADEL_CHECKPOINT_DIR", checkpoint);
    }
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(input).unwrap())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn snapshot_bytes(keys: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<_> = fs::read_dir(keys)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().to_string_lossy().to_string(),
                fs::read(path).unwrap(),
            )
        })
        .collect();
    files.sort();
    files
}

#[tokio::test]
async fn inspector_authenticates_real_packet_and_rejects_changed_context_and_revoked_keys() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let root_path = dir.path().join("root.key");
    let provider = LinuxFileRootKeyProvider::create(&root_path).unwrap();
    let storage = Arc::new(InMemoryBackend::new());
    let enforcer = Arc::new(RwLock::new(StateEnforcer::new()));
    let keystore = Keystore::with_root_key_provider(
        storage.clone(),
        Arc::new(InMemoryAuditSink::new()),
        &provider,
    )
    .unwrap()
    .with_enforcer(enforcer.clone());
    let root = keystore
        .generate("root", KeyType::Root, None, None)
        .await
        .unwrap();
    keystore.activate(&root).await.unwrap();
    let domain = keystore
        .generate("domain", KeyType::Domain, None, Some(root))
        .await
        .unwrap();
    keystore.activate(&domain).await.unwrap();
    let project = keystore
        .generate(
            "project",
            KeyType::KeyEncrypting,
            None,
            Some(domain.clone()),
        )
        .await
        .unwrap();
    keystore.activate(&project).await.unwrap();
    let data = keystore
        .generate_for_suite(
            "data",
            KeyType::DataEncrypting,
            None,
            Some(project),
            Some(RecordSuite::DualProvider),
        )
        .await
        .unwrap();
    keystore.activate(&data).await.unwrap();
    let xwing = format!("xwing-{}", "ab".repeat(32));
    let hqc = format!("hqc-1-v5.1-{}", "cd".repeat(32));
    let associated = record_aad(
        domain.as_str(),
        data.as_str(),
        &xwing,
        &hqc,
        "invoice-17",
        "aad",
        "context",
    );
    let packet: Vec<u8> = (0..=255).cycle().take(1120 + 4433 + 60).collect();
    let authorization = {
        let mut state = enforcer.write().await;
        state.register_key(data.to_string(), Some(domain.to_string()));
        state
            .authorize_encrypt(data.as_str(), Some(domain.as_str()), None)
            .unwrap()
    };
    let protected = keystore
        .encrypt_authorized_for(
            &authorization,
            &packet,
            &Aad::raw(&associated),
            &Context::raw(b"context"),
            CiphertextPurpose::DualProviderRecord("invoice-17"),
        )
        .await
        .unwrap();
    let candidate = json!({"format":"citadel-record-xwing-hqc1-v51-exp01",
        "provider_version":xwing,"hqc_version":hqc,"protected_key":protected,
        "payload_hex":"12".repeat(28)});
    let input = json!({"deployment":"11".repeat(32),"tenant":"customer-a",
        "record_id":"invoice-17","revision":9,"source_sha256":"22".repeat(32),
        "destination_key_id":data.to_string(),"domain":domain.to_string(),
        "aad":"aad","context":"context","candidate":candidate});
    let keys = dir.path().join("keys");
    fs::create_dir(&keys).unwrap();
    for key in storage.list().unwrap() {
        fs::write(
            keys.join(format!("{}.json", key.id)),
            serde_json::to_vec(&key).unwrap(),
        )
        .unwrap();
    }
    let before = snapshot_bytes(&keys);
    let result = invoke(&root_path, &keys, &input);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        report["verification"],
        "authenticated-candidate-components-v1"
    );
    assert_eq!(
        report["targets"][0]["sha256"],
        hex::encode(Sha256::digest(&packet[..1120]))
    );
    assert_eq!(
        report["targets"][1]["sha256"],
        hex::encode(Sha256::digest(&packet[1120..1120 + 4433]))
    );
    assert_eq!(
        report["candidate_sha256"],
        hex::encode(Sha256::digest(
            serde_json::to_vec(&input["candidate"]).unwrap()
        ))
    );
    assert_eq!(before, snapshot_bytes(&keys));
    let input_path = dir.path().join("trusted-input.json");
    let report_path = dir.path().join("inspection-report.json");
    fs::write(&input_path, serde_json::to_vec(&input).unwrap()).unwrap();
    fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    let catalog_trial = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../scripts/security/inspect_release_catalog.py");
    let result = Command::new("python3")
        .arg(catalog_trial)
        .arg(env!("CARGO_BIN_EXE_citadel-inspect-record"))
        .args([&root_path, &keys, &input_path, &report_path])
        .env_remove("CITADEL_REVOCATION_DIR")
        .env_remove("CITADEL_CHECKPOINT_DIR")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    println!("{}", String::from_utf8_lossy(&result.stdout));
    assert_eq!(before, snapshot_bytes(&keys));
    for field in [
        "record_id",
        "aad",
        "context",
        "domain",
        "destination_key_id",
    ] {
        let mut changed = input.clone();
        changed[field] = if field == "domain" || field == "destination_key_id" {
            "ff".repeat(16).into()
        } else {
            "changed".into()
        };
        let result = invoke(&root_path, &keys, &changed);
        assert!(!result.status.success(), "accepted changed {field}");
        assert!(result.stdout.is_empty());
    }
    let mut changed = input.clone();
    changed["candidate"]["hqc_version"] = format!("hqc-1-v5.1-{}", "ef".repeat(32)).into();
    assert!(!invoke(&root_path, &keys, &changed).status.success());
    changed = input.clone();
    changed["candidate"]["protected_key"]["ciphertext_hex"] = "ff".repeat(3000).into();
    assert!(!invoke(&root_path, &keys, &changed).status.success());
    let key_path = keys.join(format!("{}.json", data));
    let active = fs::read(&key_path).unwrap();
    for state in [KeyState::Revoked, KeyState::Destroyed] {
        let mut metadata: citadel_keystore::KeyMetadata = serde_json::from_slice(&active).unwrap();
        metadata.state = state;
        fs::write(&key_path, serde_json::to_vec(&metadata).unwrap()).unwrap();
        assert!(!invoke(&root_path, &keys, &input).status.success());
    }
    fs::write(&key_path, active).unwrap();
    fs::write(keys.join(".revocation-authority"), "history-deployment").unwrap();
    assert!(!invoke(&root_path, &keys, &input).status.success());
    let journal = dir.path().join("revocations");
    let checkpoint = dir.path().join("checkpoint");
    fs::create_dir(&journal).unwrap();
    fs::create_dir(&checkpoint).unwrap();
    // This integration-test process has one test. Only authority construction
    // reads these settings; child invocations receive explicit environments.
    let old_journal = std::env::var_os("CITADEL_REVOCATION_DIR");
    let old_checkpoint = std::env::var_os("CITADEL_CHECKPOINT_DIR");
    std::env::set_var("CITADEL_REVOCATION_DIR", &journal);
    std::env::set_var("CITADEL_CHECKPOINT_DIR", &checkpoint);
    let authority = citadel_keystore::revocations::Revocations::configured()
        .unwrap()
        .unwrap();
    match old_journal {
        Some(value) => std::env::set_var("CITADEL_REVOCATION_DIR", value),
        None => std::env::remove_var("CITADEL_REVOCATION_DIR"),
    }
    match old_checkpoint {
        Some(value) => std::env::set_var("CITADEL_CHECKPOINT_DIR", value),
        None => std::env::remove_var("CITADEL_CHECKPOINT_DIR"),
    }
    authority.initialize(&storage.list().unwrap()).unwrap();
    let deployment = authority.deployment().unwrap();
    fs::write(keys.join(".revocation-authority"), &deployment).unwrap();
    let before = snapshot_bytes(&keys);
    let result = invoke_with_authority(&root_path, &keys, &input, Some((&journal, &checkpoint)));
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(before, snapshot_bytes(&keys));
    // A retained revoke request is authoritative even if the offline metadata
    // still contains the previously active destination key.
    authority.request(&deployment, data.as_str()).unwrap();
    let result = invoke_with_authority(&root_path, &keys, &input, Some((&journal, &checkpoint)));
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert_eq!(before, snapshot_bytes(&keys));
}
