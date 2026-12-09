#![cfg(target_os = "linux")]

use citadel_keystore::{
    InMemoryAuditSink, InMemoryBackend, KeyType, Keystore, LinuxFileRootKeyProvider,
};
use std::{fs, os::unix::fs::PermissionsExt, process::Command, sync::Arc};

#[tokio::test]
async fn artifact_cli_preserves_input_and_refuses_failed_or_overwritten_output() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let old_path = dir.path().join("old.key");
    let new_path = dir.path().join("new.key");
    let wrong_path = dir.path().join("wrong.key");
    let old = LinuxFileRootKeyProvider::create(&old_path).unwrap();
    LinuxFileRootKeyProvider::create(&new_path).unwrap();
    LinuxFileRootKeyProvider::create(&wrong_path).unwrap();
    let ks = Keystore::with_root_key_provider(
        Arc::new(InMemoryBackend::new()),
        Arc::new(InMemoryAuditSink::new()),
        &old,
    )
    .unwrap();
    let id = ks
        .generate("root", KeyType::Root, None, None)
        .await
        .unwrap();
    let original = serde_json::to_vec(&ks.get(&id).await.unwrap()).unwrap();
    let input = dir.path().join("input.json");
    let output = dir.path().join("output.json");
    fs::write(&input, &original).unwrap();
    let invoke = |old: &std::path::Path, new: &std::path::Path, output: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_citadel-rekey-artifact"))
            .arg("key")
            .arg(old)
            .arg(new)
            .arg(&input)
            .arg(output)
            .output()
            .unwrap()
    };
    let result = invoke(&old_path, &new_path, &output);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(&input).unwrap(), original);
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let saved = fs::read(&output).unwrap();
    assert!(!invoke(&old_path, &new_path, &output).status.success());
    assert_eq!(fs::read(&output).unwrap(), saved);
    let failed_output = dir.path().join("failed.json");
    assert!(!invoke(&wrong_path, &new_path, &failed_output)
        .status
        .success());
    assert!(!failed_output.exists());
    assert!(!invoke(&old_path, &old_path, &failed_output)
        .status
        .success());
    assert!(!failed_output.exists());
    assert_eq!(fs::read(&input).unwrap(), original);
}
