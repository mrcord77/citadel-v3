// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Read-only direct wrapping-reference inventory for one offline Linux file store.
use crate::CliContext;
#[cfg(target_os = "linux")]
use citadel_keystore::{
    hierarchy::WrappingMode, storage::FileBackend, KeyId, KeyMetadata, KeyState, KeyType,
    SecretKeyMaterial,
};
#[cfg(target_os = "linux")]
use serde::Serialize;
#[cfg(target_os = "linux")]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct DirectReference {
    key_id: String,
    key_version: u32,
    key_type: KeyType,
    state: KeyState,
    current: bool,
    disabled: bool,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct DependencyReport {
    key_id: String,
    version: u32,
    scope: &'static str,
    retirement_decision: &'static str,
    keys_scanned: usize,
    dependents: Vec<DirectReference>,
}

pub(super) fn canonical_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(target_os = "linux")]
pub(super) fn fences(data: &Path) -> Result<(fs::File, fs::File), String> {
    if !fs::symlink_metadata(data)
        .map_err(|_| "selected data directory unavailable")?
        .is_dir()
    {
        return Err("expected a real existing data directory".into());
    }
    let path = data.join("live-kek-migration.lock");
    if !fs::symlink_metadata(&path)
        .map_err(|_| {
            "existing migration fence unavailable; query cannot certify a fenced inventory"
        })?
        .is_file()
    {
        return Err("expected an existing regular migration fence".into());
    }
    // Read-only opens do not create a legacy store, lock file, audit sink or key.
    let migration = fs::File::open(path).map_err(|_| "migration fence unavailable")?;
    migration
        .try_lock()
        .map_err(|_| "store is in use by an API or migration")?;
    let directory = fs::File::open(data).map_err(|_| "data directory unavailable")?;
    directory
        .try_lock()
        .map_err(|_| "store is in use by another CLI or rekey operation")?;
    citadel_keystore::rekey_fence::check(data)
        .map_err(|_| "store is fenced for ExternalMaster recovery")?;
    Ok((migration, directory))
}

#[cfg(target_os = "linux")]
fn inventory(directory: &Path) -> Result<BTreeMap<String, KeyMetadata>, String> {
    if !fs::symlink_metadata(directory)
        .map_err(|_| "native key directory unavailable")?
        .is_dir()
    {
        return Err("expected an existing native key directory".into());
    }
    let mut keys = BTreeMap::new();
    for entry in fs::read_dir(directory).map_err(|_| "native key directory unreadable")? {
        let entry = entry.map_err(|_| "native key inventory entry unreadable")?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("invalid native key filename")?;
        let meta = fs::symlink_metadata(&path).map_err(|_| "native key metadata unavailable")?;
        if !canonical_id(id) || !meta.is_file() {
            return Err("invalid native key inventory file".into());
        }
        let key = FileBackend::inspect_key(directory, &KeyId::new(id))
            .map_err(|_| format!("native key {id} metadata unavailable or malformed"))?
            .ok_or("native metadata disappeared during inspection")?;
        if key.id.as_str() != id {
            return Err("native key filename and identity disagree".into());
        }
        if keys.insert(id.to_owned(), key).is_some() {
            return Err("duplicate native key identity".into());
        }
    }
    Ok(keys)
}

#[cfg(target_os = "linux")]
fn validate(keys: &BTreeMap<String, KeyMetadata>) -> Result<(), String> {
    for key in keys.values() {
        let mut versions = BTreeSet::new();
        for version in &key.versions {
            if version.version == 0 || !versions.insert(version.version) {
                return Err(format!(
                    "key {} has invalid or duplicate version identifiers",
                    key.id
                ));
            }
            // Destroyed payloads can retain their old wrapper fields as provenance.
            // Only populated material creates a native cryptographic dependency.
            if version.is_destroyed() {
                continue;
            }
            version.validate().map_err(|_| {
                format!(
                    "key {} version {} has inconsistent wrapping metadata",
                    key.id, version.version
                )
            })?;
            if let Some(WrappingMode::ExternalMaster) = &version.wrapping_mode {
                if version.wrapping_key_id.is_some()
                    || version.wrapping_key_version.is_some()
                    || version.is_citadel_wrapped()
                {
                    return Err(
                        "typed external-master mode disagrees with native wrapping metadata".into(),
                    );
                }
            }
            if matches!(version.wrapping_mode, Some(WrappingMode::HsmBacked { .. }))
                && !matches!(
                    version.secret_key_material,
                    SecretKeyMaterial::DeviceWrapped(_) | SecretKeyMaterial::LiveKek(_)
                )
            {
                return Err("typed provider mode disagrees with the stored material kind".into());
            }
            match (&version.wrapping_key_id, version.wrapping_key_version) {
                (None, None) => {
                    if version.is_citadel_wrapped()
                        || matches!(
                            version.wrapping_mode,
                            Some(WrappingMode::WrappedByKey { .. })
                        )
                    {
                        return Err(format!(
                            "key {} version {} lacks a complete native wrapping reference",
                            key.id, version.version
                        ));
                    }
                }
                (Some(parent), Some(number)) => {
                    if !canonical_id(parent) || number == 0 {
                        return Err("invalid native wrapping reference".into());
                    }
                    if !version.is_citadel_wrapped() && !version.is_destroyed() {
                        return Err(
                            "native wrapping reference disagrees with the stored material kind"
                                .into(),
                        );
                    }
                    if let Some(WrappingMode::WrappedByKey {
                        parent_key_id,
                        parent_version,
                        ..
                    }) = &version.wrapping_mode
                    {
                        if parent_key_id != parent || *parent_version != number {
                            return Err("typed and legacy wrapping references disagree".into());
                        }
                    }
                    let parent_key = keys
                        .get(parent)
                        .ok_or("native wrapping parent metadata unavailable")?;
                    if !parent_key.versions.iter().any(|v| v.version == number) {
                        return Err("native wrapping parent version unavailable".into());
                    }
                }
                _ => {
                    return Err(format!(
                        "key {} version {} has a partial legacy wrapping reference",
                        key.id, version.version
                    ))
                }
            }
        }
        if !versions.contains(&key.current_version) {
            return Err(format!("key {} has no retained current version", key.id));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn report(
    keys: &BTreeMap<String, KeyMetadata>,
    key_id: &str,
    version: u32,
) -> Result<DependencyReport, String> {
    validate(keys)?;
    let key = keys
        .get(key_id)
        .ok_or("requested native key metadata unavailable")?;
    if !key.versions.iter().any(|v| v.version == version) {
        return Err("requested native key version unavailable".into());
    }
    let mut dependents = Vec::new();
    for child in keys.values() {
        for stored in &child.versions {
            if stored.wrapping_key_id.as_deref() == Some(key_id)
                && stored.wrapping_key_version == Some(version)
                && !stored.is_destroyed()
            {
                dependents.push(DirectReference {
                    key_id: child.id.to_string(),
                    key_version: stored.version,
                    key_type: child.key_type,
                    state: child.state,
                    current: child.current_version == stored.version,
                    disabled: stored.disabled,
                });
            }
        }
    }
    dependents.sort_by(|left, right| {
        (&left.key_id, left.key_version).cmp(&(&right.key_id, right.key_version))
    });
    Ok(DependencyReport {
        key_id: key_id.into(),
        version,
        scope: "selected_fenced_keystore_direct_native_references",
        retirement_decision: "not_assessed",
        keys_scanned: keys.len(),
        dependents,
    })
}

pub fn run(ctx: &CliContext, key_id: &str, version: u32) -> i32 {
    if !canonical_id(key_id) || version == 0 {
        eprintln!("Dependency query requires an exact canonical key ID and a positive version.");
        return 1;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ctx;
        eprintln!("Dependency query requires a fenced Linux file keystore.");
        1
    }
    #[cfg(target_os = "linux")]
    {
        let result = (|| {
            let _guards = fences(&ctx.data_dir)?;
            let keys = inventory(&ctx.keys_dir())?;
            report(&keys, key_id, version)
        })();
        match result {
            Ok(report) => {
                if ctx.output_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .expect("public metadata serialization")
                    );
                } else {
                    println!(
                        "Direct native references to {} version {}",
                        report.key_id, report.version
                    );
                    for child in &report.dependents {
                        println!(
                            "{} version {} ({}, {}, current={}, disabled={})",
                            child.key_id,
                            child.key_version,
                            child.key_type,
                            child.state,
                            child.current,
                            child.disabled
                        );
                    }
                    println!(
                        "{} reference(s) across {} stored keys.",
                        report.dependents.len(),
                        report.keys_scanned
                    );
                    println!("Retirement not assessed. Application ciphertext, backups and external providers were not inspected.");
                }
                0
            }
            Err(error) => {
                eprintln!("Dependency query failed: {error}");
                1
            }
        }
    }
}
