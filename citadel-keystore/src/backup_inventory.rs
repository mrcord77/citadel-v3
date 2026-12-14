//! Operator-readable dependencies of one authenticated archive.
use super::decrypt_backup;
use crate::keystore::native_import::catalog::Job;
use crate::types::SecretKeyMaterial;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Describe references without exporting key material, import packets or credential IDs.
pub fn wrapping_inventory(data: &[u8], master_key: &[u8; 32]) -> Result<Value, String> {
    let payload = decrypt_backup(data, master_key)?;
    let mut versions = Vec::new();
    for key in &payload.keys {
        for v in &key.versions {
            let mode = match &v.secret_key_material {
                SecretKeyMaterial::Encrypted(_) => "external-master",
                SecretKeyMaterial::DeviceWrapped(_) => "device",
                SecretKeyMaterial::CitadelWrapped(_) => "parent",
                SecretKeyMaterial::LiveKek(_) => "dual-parent",
                SecretKeyMaterial::Plaintext(_) => "plaintext",
                SecretKeyMaterial::Destroyed => "destroyed",
            };
            let mut row = json!({"key_id":key.id,"version":v.version,"mode":mode,
                "parent_id":v.wrapping_key_id,"parent_version":v.wrapping_key_version});
            if let SecretKeyMaterial::LiveKek(live) = &v.secret_key_material {
                row["xwing_version"] = json!(live.xwing_version);
                row["hqc_version"] = json!(live.hqc_version);
            }
            versions.push(row);
        }
    }
    let mut imports = Vec::new();
    if let Some(raw) = &payload.native_catalog {
        let catalog: Value = serde_json::from_str(raw).map_err(|_| "invalid native catalog")?;
        if let Some(jobs) = catalog["imports"].as_object() {
            for value in jobs.values() {
                let job: Job =
                    serde_json::from_value(value.clone()).map_err(|_| "invalid import job")?;
                let parent = job
                    .recipient
                    .as_ref()
                    .and_then(|r| r.archive_wrapping_reference());
                imports.push(json!({"job_id":job.scope.job_id,"key_id":job.scope.key_id,
                    "phase":job.phase,"parent_id":job.scope.parent_id,"retained_wrapping_version":parent.map(|p|p.1)}));
            }
        }
    }
    Ok(json!({"format":"citadel-archive-wrapping-inventory-v1",
        "archive_sha256":hex::encode(Sha256::digest(data)),"key_count":payload.keys.len(),
        "versions":versions,"native_imports":imports}))
}
