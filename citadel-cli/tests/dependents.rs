// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg(target_os = "linux")]
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::tempdir;

fn cli(root: &Path, args: &[&str], master: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_citadel"));
    command
        .env("CITADEL_DATA_DIR", root)
        .env("CITADEL_ENV", "production")
        .env_remove("CITADEL_MASTER_KEY")
        .env_remove("CITADEL_PROFILE")
        .env_remove("CITADEL_ROOT_KEY_PATH")
        .env_remove("CITADEL_ALLOW_PLAINTEXT_KEYS")
        .env_remove("CITADEL_REVOCATION_DIR")
        .env_remove("CITADEL_CHECKPOINT_DIR");
    if master {
        command.env("CITADEL_MASTER_KEY", "0123456789abcdef".repeat(4));
    }
    command.args(args).output().unwrap()
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn failed(output: Output) {
    assert!(!output.status.success());
    assert!(
        output.stdout.is_empty(),
        "an incomplete inventory must not look like a report"
    );
}

fn generate(root: &Path, name: &str, kind: &str, parent: Option<&str>) -> String {
    let mut args = vec![
        "key",
        "generate",
        "--name",
        name,
        "--key-type",
        kind,
        "--activate",
    ];
    if let Some(parent) = parent {
        args.extend(["--parent", parent]);
    }
    let created = cli(root, &args, true);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    success(cli(
        root,
        &["--output", "json", "key", "inspect", name],
        true,
    ))["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn fixture(root: &Path) -> (String, String, String) {
    let top = generate(root, "top", "root", None);
    let domain = generate(root, "tenant", "domain", Some(&top));
    let kek = generate(root, "parent", "kek", Some(&domain));
    let first = generate(root, "first", "dek", Some(&kek));
    assert!(cli(root, &["key", "rotate", &kek], true).status.success());
    assert!(cli(root, &["key", "rotate", &first], true).status.success());
    let second = generate(root, "second", "dek", Some(&kek));
    // A compatible API also retains this inode. The query never provisions it.
    fs::write(root.join("live-kek-migration.lock"), b"").unwrap();
    (kek, first, second)
}

fn query(root: &Path, key: &str, version: &str) -> Output {
    cli(
        root,
        &[
            "--output",
            "json",
            "key",
            "dependents",
            key,
            "--version",
            version,
        ],
        false,
    )
}

fn pairs(report: &Value) -> Vec<(String, u64)> {
    report["dependents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["key_id"].as_str().unwrap().to_owned(),
                entry["key_version"].as_u64().unwrap(),
            )
        })
        .collect()
}

fn files(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut result = BTreeMap::new();
    fn collect(root: &Path, directory: &Path, result: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect(root, &path, result);
            } else {
                result.insert(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    fs::read(path).unwrap(),
                );
            }
        }
    }
    collect(directory, directory, &mut result);
    result
}

#[test]
fn exact_parent_versions_include_history_and_preserve_every_store_file() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let (parent, first, second) = fixture(root);
    let before = files(root);
    let old = success(query(root, &parent, "1"));
    assert_eq!(pairs(&old), vec![(first.clone(), 1)]);
    assert_eq!(old["dependents"][0]["current"], false);
    let new = success(query(root, &parent, "2"));
    let mut expected = vec![(first.clone(), 2), (second, 1)];
    expected.sort();
    assert_eq!(pairs(&new), expected);
    assert_eq!(new["key_id"], parent);
    assert_eq!(new["version"], 2);
    assert_eq!(new["keys_scanned"], 5);
    assert_eq!(new["retirement_decision"], "not_assessed");
    assert_eq!(
        new["scope"],
        "selected_fenced_keystore_direct_native_references"
    );
    for entry in new["dependents"].as_array().unwrap() {
        assert_eq!(entry.as_object().unwrap().len(), 6);
        for private in [
            "secret_key_hex",
            "secret_key_material",
            "public_key_hex",
            "wrap_nonce_hex",
        ] {
            assert!(entry.get(private).is_none());
        }
    }
    let leaf = success(query(root, &first, "2"));
    assert!(pairs(&leaf).is_empty());
    assert_eq!(leaf["retirement_decision"], "not_assessed");
    assert_eq!(files(root), before, "read-only query modified the store");
    let path = root.join("keys").join(format!("{first}.json"));
    let mut disabled: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    disabled["versions"][0]["disabled"] = Value::Bool(true);
    fs::write(path, serde_json::to_vec(&disabled).unwrap()).unwrap();
    let before_disabled_query = files(root);
    let report = success(query(root, &parent, "1"));
    assert_eq!(pairs(&report), vec![(first, 1)]);
    assert_eq!(report["dependents"][0]["disabled"], true);
    assert_eq!(files(root), before_disabled_query);
}

#[test]
fn destroyed_provenance_is_excluded_and_legacy_wrapping_fields_are_supported() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let (parent, first, second) = fixture(root);
    let path = root.join("keys").join(format!("{second}.json"));
    let mut legacy: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    legacy["versions"][0]
        .as_object_mut()
        .unwrap()
        .remove("wrapping_mode");
    fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert!(cli(
        root,
        &["key", "revoke", &first, "--reason", "retired"],
        true
    )
    .status
    .success());
    assert!(cli(root, &["key", "destroy", &first, "--confirm"], true)
        .status
        .success());
    let before = files(root);
    assert!(pairs(&success(query(root, &parent, "1"))).is_empty());
    assert_eq!(
        pairs(&success(query(root, &parent, "2"))),
        vec![(second, 1)]
    );
    assert_eq!(files(root), before);
}

#[test]
fn malformed_inventory_and_missing_metadata_fail_without_bootstrap() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let missing = root.join("missing");
    failed(query(&missing, &"a".repeat(32), "1"));
    assert!(!missing.exists());
    failed(query(root, &"a".repeat(32), "1"));
    assert!(files(root).is_empty());
    fs::write(root.join("live-kek-migration.lock"), b"").unwrap();
    let uninitialized = files(root);
    failed(query(root, &"a".repeat(32), "1"));
    assert!(!root.join("keys").exists());
    assert_eq!(files(root), uninitialized);
    let (parent, _, second) = fixture(root);
    let path = root.join("keys").join(format!("{second}.json"));
    let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut partial = original.clone();
    partial["versions"][0]["wrapping_key_version"] = Value::Null;
    let mut contradictory = original.clone();
    contradictory["versions"][0]["wrapping_mode"] = serde_json::json!({"mode":"WrappedByKey","parent_key_id":"f".repeat(32),"parent_version":2,"algorithm":"CitadelHybridV2"});
    let mut wrong_provider = original.clone();
    wrong_provider["versions"][0]["wrapping_mode"] =
        serde_json::json!({"mode":"HsmBacked","provider":"example","key_ref":"example"});
    for (invalid, reason) in [
        (partial, "inconsistent wrapping metadata"),
        (
            contradictory,
            "typed and legacy wrapping references disagree",
        ),
        (wrong_provider, "typed provider mode disagrees"),
    ] {
        fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        let before = files(root);
        let output = query(root, &parent, "1");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(reason),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        failed(output);
        assert_eq!(files(root), before);
    }
    fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();
    fs::write(root.join("keys/bad.json"), b"{").unwrap();
    let before = files(root);
    failed(query(root, &parent, "1"));
    assert_eq!(files(root), before);
}

#[test]
fn both_existing_writer_fences_and_rekey_marker_prevent_inspection() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let (parent, _, _) = fixture(root);
    let before = files(root);
    let directory = fs::File::open(root).unwrap();
    directory.lock_shared().unwrap();
    failed(query(root, &parent, "1"));
    drop(directory);
    let migration = fs::File::open(root.join("live-kek-migration.lock")).unwrap();
    migration.lock_shared().unwrap();
    failed(query(root, &parent, "1"));
    drop(migration);
    assert_eq!(files(root), before);
    fs::write(root.join(".external-master-rekey"), b"pending").unwrap();
    let marked = files(root);
    failed(query(root, &parent, "1"));
    assert_eq!(files(root), marked);
}
