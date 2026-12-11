// SPDX-License-Identifier: AGPL-3.0-or-later
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::tempdir;

fn cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_citadel"))
        .env("CITADEL_DATA_DIR", dir)
        .env("CITADEL_MASTER_KEY", "11".repeat(32))
        .args(args)
        .output()
        .unwrap()
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[test]
fn read_only_commands_preserve_storage_and_report_bad_inventory() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let keys = root.join("keys");
    cli(root, &["doctor"]);
    success(cli(root, &["key", "graph"]));
    let plan = success(cli(
        root,
        &["--output", "json", "migrate", "hierarchy", "--dry-run"],
    ));
    serde_json::from_slice::<Value>(&plan).unwrap();
    assert!(!keys.exists());
    fs::create_dir(&keys).unwrap();
    fs::write(keys.join("bad.json"), b"{").unwrap();
    let result = cli(root, &["--output", "json", "doctor"]);
    assert_eq!(result.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "key-inventory" && c["status"] == "Fail"));
    assert!(!cli(root, &["migrate", "hierarchy", "--execute"])
        .status
        .success());
    assert_eq!(keys.read_dir().unwrap().count(), 1);
    assert!(!root.join("citadel-audit.jsonl").exists());
}

#[test]
fn independent_cli_writers_continue_the_chain_and_export_public_metadata() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    for name in ["first", "second"] {
        success(cli(
            root,
            &[
                "key",
                "generate",
                "--key-type",
                "root",
                "--name",
                name,
                "--activate",
            ],
        ));
    }
    success(cli(root, &["audit", "verify-chain"]));
    let inspected = success(cli(root, &["key", "inspect", "first", "--output", "json"]));
    let metadata: Value = serde_json::from_slice(&inspected).unwrap();
    let version = &metadata["versions"][0];
    assert!(version["public_key_hex"].is_string());
    assert!(version.get("secret_key_hex").is_none());
    let stdout = success(cli(
        root,
        &["--output", "json", "audit", "export", "--limit", "1"],
    ));
    let exported: Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(exported.as_array().unwrap().len(), 1);
    let dst = root.join("events.json");
    success(cli(
        root,
        &[
            "audit",
            "export",
            "--format",
            "json",
            "--limit",
            "1",
            "--output",
            dst.to_str().unwrap(),
        ],
    ));
    let events: Value = serde_json::from_slice(&fs::read(dst).unwrap()).unwrap();
    assert_eq!(events.as_array().unwrap().len(), 1);
    let backup = root.join("keys.ctdlbak");
    success(cli(root, &["backup", "create", backup.to_str().unwrap()]));
    success(cli(root, &["backup", "verify", backup.to_str().unwrap()]));
    let log = root.join("citadel-audit.jsonl");
    let mut bytes = fs::read(&log).unwrap();
    bytes.push(0xff);
    fs::write(&log, bytes).unwrap();
    assert!(!cli(root, &["audit", "verify-chain"]).status.success());
    assert!(!cli(root, &["audit", "export", "--format", "json"])
        .status
        .success());
    success(cli(root, &["audit", "export", "--limit", "1"]));
    assert!(!cli(
        root,
        &["key", "generate", "--key-type", "root", "--name", "third"]
    )
    .status
    .success());
}

#[test]
fn replay_status_keeps_redis_credentials_out_of_output() {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_citadel"));
    cmd.env("CITADEL_REPLAY_STORE", "redis")
        .args(["--output", "json", "replay", "status"]);
    let missing = cmd.env_remove("CITADEL_REDIS_URL").output().unwrap();
    assert_eq!(missing.status.code(), Some(1));
    let output = cmd
        .env(
            "CITADEL_REDIS_URL",
            "redis://user:example-password@localhost/",
        )
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("example-password"));
    let status: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["redis_url_configured"], true);
}

#[test]
fn restore_cannot_reverse_known_revocation_or_destruction() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let backup = root.join("before.ctdlbak");
    let backup = backup.to_str().unwrap();
    success(cli(
        root,
        &[
            "key",
            "generate",
            "--key-type",
            "root",
            "--name",
            "original",
            "--activate",
        ],
    ));
    let metadata: Value = serde_json::from_slice(&success(cli(
        root,
        &["--output", "json", "key", "inspect", "original"],
    )))
    .unwrap();
    let id = metadata["id"].as_str().unwrap();
    success(cli(root, &["backup", "create", backup]));
    success(cli(root, &["key", "revoke", id, "--reason", "retired"]));
    let record = root.join("keys").join(format!("{id}.json"));
    for state in ["Revoked", "Destroyed"] {
        let before = fs::read(&record).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&before).unwrap()["state"],
            state
        );
        for preview in [true, false] {
            let mut args = vec!["backup", "restore", backup, "--overwrite"];
            if preview {
                args.push("--dry-run");
            }
            let result = cli(root, &args);
            assert_eq!(result.status.code(), Some(1));
            assert!(String::from_utf8_lossy(&result.stderr).contains("Restore refused"));
            assert_eq!(fs::read(&record).unwrap(), before);
        }
        if state == "Revoked" {
            success(cli(root, &["key", "destroy", id, "--confirm"]));
        }
    }
}
#[test]
fn restores_backup_written_by_d1c07d1() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("legacy.ctdlbak");
    fs::write(&path, include_bytes!("fixtures/pre_jiff.ctdlbak")).unwrap();
    success(
        Command::new(env!("CARGO_BIN_EXE_citadel"))
            .env("CITADEL_DATA_DIR", dir.path())
            .env("CITADEL_MASTER_KEY", format!("{:064x}", 1))
            .args(["backup", "restore"])
            .arg(path)
            .output()
            .unwrap(),
    );
    let metadata = success(cli(
        dir.path(),
        &["key", "inspect", "compat", "--output", "json"],
    ));
    let metadata: Value = serde_json::from_slice(&metadata).unwrap();
    assert_eq!(metadata["name"], "compat");
    assert!(metadata["activated_at"].is_string());
}

#[test]
fn trusted_audit_prefix_survives_growth_and_rejects_stale_or_substituted_logs() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let log = root.join("citadel-audit.jsonl");
    let generate = |name: &str| {
        success(cli(
            root,
            &[
                "key",
                "generate",
                "--key-type",
                "root",
                "--name",
                name,
                "--activate",
            ],
        ));
    };
    generate("first");
    let earlier = fs::read(&log).unwrap();
    generate("second");
    let anchor: Value = serde_json::from_slice(&success(cli(
        root,
        &["--output", "json", "audit", "verify-chain"],
    )))
    .unwrap();
    let count = anchor["record_count"].as_u64().unwrap().to_string();
    let digest = anchor["sha256"].as_str().unwrap();
    let verify = |count: &str, digest: &str| {
        cli(
            root,
            &[
                "audit",
                "verify-chain",
                "--checkpoint-count",
                count,
                "--checkpoint-sha256",
                digest,
            ],
        )
    };
    success(verify(&count, digest));
    generate("third");
    success(verify(&count, digest));
    assert!(!verify(&count, &"00".repeat(32)).status.success());
    assert!(!verify(&count, "z").status.success());
    assert!(!verify("0", digest).status.success());
    assert!(!cli(
        root,
        &["audit", "verify-chain", "--checkpoint-count", &count]
    )
    .status
    .success());

    let current = fs::read(&log).unwrap();
    let mut damaged = current.clone();
    damaged.push(b'{');
    fs::write(&log, damaged).unwrap();
    assert!(!verify(&count, digest).status.success());
    fs::write(&log, earlier).unwrap();
    success(cli(root, &["audit", "verify-chain"]));
    assert!(!verify(&count, digest).status.success());
    fs::write(&log, []).unwrap();
    assert!(!verify(&count, digest).status.success());
    fs::write(&log, current).unwrap();
    success(verify(&count, digest));
}
