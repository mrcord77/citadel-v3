// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Encrypted backup and restore for key metadata.
//!
//! Backup format:
//! ```text
//! magic[7]     = b"CTDLBAK"
//! version[1]   = 0x01, 0x02 or 0x03
//! timestamp[8] = u64 BE unix seconds
//! nonce[12]    = random AES-GCM nonce
//! ciphertext   = AES-256-GCM(CITADEL_MASTER_KEY, JSON(backup_payload))
//! tag[16]      = GCM authentication tag (appended by aes-gcm crate)
//! ```
//!
//! Versions 1 and 2 contain key metadata. Version 2 binds the independent
//! deployment authority. Version 3 also authenticates its native resource catalog
//! and is restored through the fenced native recovery workflow. Wrapped key material
//! (AES-encrypted or Citadel-envelope-encrypted) is safe to include — it cannot
//! be decrypted without CITADEL_MASTER_KEY or the parent KEK's secret key.
//!
//! The backup does NOT include:
//! - CITADEL_MASTER_KEY itself
//! - Plaintext secret key bytes (these would only appear in dev mode)

use crate::types::KeyMetadata;
use crate::{RootKeyError, RootKeyProvider};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use jiff::Timestamp;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const BACKUP_MAGIC: &[u8; 7] = b"CTDLBAK";
pub const BACKUP_VERSION: u8 = 0x01;
const BOUND_VERSION: u8 = 2;
const NATIVE_VERSION: u8 = 3;
#[path = "native_backup.rs"]
mod native;
pub use native::{
    create_native_backup, ensure_native_ready, publish_native_backup, restore_native_package,
};

fn key_domain(version: u8) -> &'static [u8] {
    if version == NATIVE_VERSION {
        b"citadel-native-backup-v3:"
    } else if version == BOUND_VERSION {
        b"citadel-backup-v2:"
    } else {
        b"citadel-backup-v1:"
    }
}

fn current_history() -> Result<Option<crate::revocations::History>, String> {
    crate::revocations::Revocations::configured()
        .and_then(|authority| authority.map(|a| a.snapshot()).transpose())
        .map_err(|e| format!("revocation history: {e}"))
}
const HEADER_LEN: usize = 7 + 1 + 8 + 12; // magic + version + timestamp + nonce

// ---------------------------------------------------------------------------
// Backup payload
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct BackupPayload {
    schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deployment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native_catalog: Option<String>,
    created_at: Timestamp,
    keys: Vec<KeyMetadata>,
    key_count: usize,
}

#[path = "backup_inventory.rs"]
mod inventory;
pub use inventory::wrapping_inventory;

// ---------------------------------------------------------------------------
// Create backup
// ---------------------------------------------------------------------------

/// Create an encrypted backup of all key metadata.
///
/// Encrypts with `CITADEL_MASTER_KEY` using AES-256-GCM + HKDF-SHA256.
/// A unique wrapping key is derived: `HKDF(master_key, info="citadel-backup-v1:{timestamp}")`.
pub fn create_backup(keys: &[KeyMetadata], master_key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let history = current_history()?;
    let version = if history.is_some() {
        BOUND_VERSION
    } else {
        BACKUP_VERSION
    };
    let payload = BackupPayload {
        schema_version: u32::from(version),
        deployment: history.map(|h| h.deployment().to_owned()),
        native_catalog: None,
        created_at: Timestamp::now(),
        keys: keys.to_vec(),
        key_count: keys.len(),
    };

    encrypt_payload(&payload, master_key, version, now_unix)
}

fn encrypt_payload(
    payload: &impl Serialize,
    master_key: &[u8; 32],
    version: u8,
    now_unix: u64,
) -> Result<Vec<u8>, String> {
    let json =
        Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| format!("serialize: {}", e))?);

    // Derive a backup-specific wrapping key.
    let hk = Hkdf::<Sha256>::new(None, master_key);
    let mut info = Vec::new();
    info.extend_from_slice(key_domain(version));
    info.extend_from_slice(&now_unix.to_be_bytes());
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, wrap_key.as_mut())
        .map_err(|e| format!("HKDF expand: {}", e))?;

    // Random 12-byte nonce.
    let mut nonce_bytes = [0u8; 12];
    rand_core::OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new((&*wrap_key).into());
    let nonce = Nonce::from(nonce_bytes);
    // AAD binds to the timestamp so the nonce can't be reused across backup files.
    let aad = now_unix.to_be_bytes();
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &json,
                aad: &aad,
            },
        )
        .map_err(|_| "AES-256-GCM encryption failed")?;

    // Assemble backup file.
    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(BACKUP_MAGIC);
    out.push(version);
    out.extend_from_slice(&now_unix.to_be_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);

    Ok(out)
}

// ---------------------------------------------------------------------------
// Verify backup
// ---------------------------------------------------------------------------

/// Verify that a backup file is structurally valid and decryptable.
///
/// Returns `(key_count, created_at)` on success.
pub fn verify_backup(data: &[u8], master_key: &[u8; 32]) -> Result<(usize, Timestamp), String> {
    let payload = decrypt_backup(data, master_key)?;
    Ok((payload.key_count, payload.created_at))
}

/// Re-encrypt a retained backup and every externally wrapped key inside it.
/// The backup's creation time and deployment binding are retained. This does
/// not restore keys or filter independent revocations, so historical inventory
/// and lifecycle state remain available to the normal restore checks.
pub fn rekey_backup(
    data: &[u8],
    old: &[u8; 32],
    new: &[u8; 32],
) -> Result<(Vec<u8>, usize), String> {
    if old == new {
        return Err("old and new master keys must differ".into());
    }
    // Authenticate and validate the supported schema, then retain the raw JSON
    // so a newer caller's metadata extensions survive the migration.
    decrypt_backup(data, old)?;
    let mut payload = decrypt_backup_value(data, old)?;
    let keys = payload
        .get_mut("keys")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("missing backup keys")?;
    let mut count = 0;
    for key in keys {
        let (replacement, changed) = crate::rekey::rewrap_metadata_value(key, old, new)?;
        *key = replacement;
        count += changed;
    }
    let timestamp = u64::from_be_bytes(data[8..16].try_into().map_err(|_| "invalid timestamp")?);
    let output = encrypt_payload(&payload, new, data[7], timestamp)?;
    decrypt_backup(&output, new)?;
    if payload != decrypt_backup_value(&output, new)? {
        return Err("rekeyed backup verification failed".into());
    }
    Ok((output, count))
}

// ---------------------------------------------------------------------------
// Restore backup
// ---------------------------------------------------------------------------

/// Decrypt and return all key metadata from a backup.
pub fn restore_backup(data: &[u8], master_key: &[u8; 32]) -> Result<Vec<KeyMetadata>, String> {
    restore_inventory(data, master_key).map(|(keys, _)| keys)
}

/// Return recoverable keys and the number excluded by independent revocations.
pub fn restore_inventory(
    data: &[u8],
    master_key: &[u8; 32],
) -> Result<(Vec<KeyMetadata>, usize), String> {
    let payload = decrypt_backup(data, master_key)?;
    if payload.native_catalog.is_some() {
        return Err("use backup restore-native for a native recovery package".into());
    }
    let history = current_history()?;
    if payload
        .deployment
        .as_deref()
        .is_some_and(|id| history.as_ref().map(|h| h.deployment()) != Some(id))
    {
        return Err("backup requires its independently retained revocation authority".into());
    }
    let total = payload.keys.len();
    let keys = recover_standalone_keys(payload.keys, history.as_ref());
    let excluded = total - keys.len();
    Ok((keys, excluded))
}

// Whole-key revocation and retirement still exclude stale keys. A retained denial
// for one version strips that version before filtering, preserving healthy siblings.
pub(crate) fn recover_standalone_keys(
    keys: Vec<KeyMetadata>,
    history: Option<&crate::revocations::History>,
) -> Vec<KeyMetadata> {
    keys.into_iter()
        .filter_map(|mut key| {
            if let Some(history) = history {
                history.apply_destroyed_versions(&mut key);
                if history.blocks(&key) {
                    return None;
                }
            }
            Some(key)
        })
        .collect()
}

/// Create a backup using an explicit custody provider without exposing key
/// bytes through the application call site.
pub fn create_backup_with_provider(
    keys: &[KeyMetadata],
    provider: &dyn RootKeyProvider,
) -> Result<Vec<u8>, String> {
    let key = provider.load_root_key().map_err(root_provider_error)?;
    create_backup(keys, &key)
}

/// Verify a backup using the configured custody provider.
pub fn verify_backup_with_provider(
    data: &[u8],
    provider: &dyn RootKeyProvider,
) -> Result<(usize, Timestamp), String> {
    let key = provider.load_root_key().map_err(root_provider_error)?;
    verify_backup(data, &key)
}

/// Restore a backup using the configured custody provider.
pub fn restore_backup_with_provider(
    data: &[u8],
    provider: &dyn RootKeyProvider,
) -> Result<Vec<KeyMetadata>, String> {
    let key = provider.load_root_key().map_err(root_provider_error)?;
    restore_backup(data, &key)
}

fn root_provider_error(error: RootKeyError) -> String {
    format!("root-key provider unavailable: {error}")
}

// ---------------------------------------------------------------------------
// Internal decryption
// ---------------------------------------------------------------------------

fn decrypt_backup(data: &[u8], master_key: &[u8; 32]) -> Result<BackupPayload, String> {
    let payload: BackupPayload = serde_json::from_value(decrypt_backup_value(data, master_key)?)
        .map_err(|e| format!("backup payload parse failed: {e}"))?;
    if payload.schema_version != u32::from(data[7])
        || payload.deployment.is_some() != matches!(data[7], BOUND_VERSION | NATIVE_VERSION)
        || payload.native_catalog.is_some() != (data[7] == NATIVE_VERSION)
        || payload.key_count != payload.keys.len()
    {
        return Err("inconsistent backup schema or key count".into());
    }
    if let Some(catalog) = &payload.native_catalog {
        if catalog.len() > 16 * 1024 * 1024 {
            return Err("native catalog exceeds its byte bound".into());
        }
        let catalog: serde_json::Value =
            serde_json::from_str(catalog).map_err(|_| "invalid native catalog attachment")?;
        native::validate_catalog(&catalog, &payload.keys)?;
        native::validate_material(&payload.keys, master_key)?;
        let history = current_history()?
            .ok_or("native package requires its independently retained authority")?;
        if payload.deployment.as_deref() != Some(history.deployment()) {
            return Err("native package belongs to another revocation authority".into());
        }
    }
    Ok(payload)
}
fn decrypt_backup_value(data: &[u8], master_key: &[u8; 32]) -> Result<serde_json::Value, String> {
    if data.len() < HEADER_LEN + 16 {
        return Err("backup file too short".into());
    }

    // Validate magic.
    if &data[..7] != BACKUP_MAGIC {
        return Err(format!(
            "invalid magic bytes; expected {:?}, got {:?}",
            BACKUP_MAGIC,
            &data[..7]
        ));
    }

    // Version.
    let version = data[7];
    if !matches!(version, BACKUP_VERSION | BOUND_VERSION | NATIVE_VERSION) {
        return Err(format!("unsupported backup version {version}"));
    }

    // Timestamp (used in key derivation).
    let timestamp = u64::from_be_bytes(data[8..16].try_into().unwrap());

    // Nonce.
    let nonce_bytes: &[u8; 12] = data[16..28].try_into().unwrap();
    let ciphertext = &data[28..];

    // Re-derive the wrapping key.
    let hk = Hkdf::<Sha256>::new(None, master_key);
    let mut info = Vec::new();
    info.extend_from_slice(key_domain(version));
    info.extend_from_slice(&timestamp.to_be_bytes());
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, wrap_key.as_mut())
        .map_err(|e| format!("HKDF expand: {}", e))?;

    let cipher = Aes256Gcm::new((&*wrap_key).into());
    let nonce = Nonce::from(*nonce_bytes);
    let aad = timestamp.to_be_bytes();
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| "AES-256-GCM decryption failed — wrong master key or corrupted backup")?,
    );

    serde_json::from_slice(&plaintext).map_err(|e| format!("backup payload parse failed: {e}"))
}
// ---------------------------------------------------------------------------
// P194 -- Backup/restore security boundary tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_schema_refuses_missing_catalog_before_any_restore() {
        let master = [0x42; 32];
        let payload = serde_json::json!({"schema_version":3,"deployment":"example", "created_at":Timestamp::now(),"keys":[],"key_count":0});
        let package = encrypt_payload(&payload, &master, NATIVE_VERSION, 12345).unwrap();
        let error = verify_backup(&package, &master).unwrap_err();
        assert!(error.contains("inconsistent backup schema"));
    }

    #[test]
    fn native_catalog_preflight_rejects_missing_or_unknown_structure() {
        assert!(native::validate_catalog(
            &serde_json::json!({"schema_version":5,"resources":{},"imports":{}}),
            &[]
        )
        .is_ok());
        for invalid in [
            serde_json::json!({"schema_version":3}),
            serde_json::json!({"schema_version":3,"resources":{},"authority":"copied"}),
            serde_json::json!({"schema_version":3,"resources":{},"handles":null}),
            serde_json::json!({"schema_version":6,"resources":{}}),
            serde_json::json!({"schema_version":5,"resources":{},"imports":[]}),
            serde_json::json!({"schema_version":4,"resources":{},"imports":{"op":{}}}),
            serde_json::json!({"schema_version":5,"resources":{},"imports":{"op":{}}}),
        ] {
            assert!(native::validate_catalog(&invalid, &[]).is_err());
        }
        assert!(native::validate_catalog(
            &serde_json::json!({"schema_version":2,"resources":{}}),
            &[]
        )
        .is_ok());
    }

    #[tokio::test]
    async fn rekey_retained_backup_preserves_binding_and_inner_secrets() {
        use crate::{InMemoryAuditSink, InMemoryBackend, KeyType, Keystore};
        use std::sync::Arc;
        let old = [0x42; 32];
        let new = [0x91; 32];
        let ks = Keystore::with_master_key(
            Arc::new(InMemoryBackend::new()),
            Arc::new(InMemoryAuditSink::new()),
            old,
        );
        let id = ks
            .generate("root", KeyType::Root, None, None)
            .await
            .unwrap();
        let key = ks.get(&id).await.unwrap();
        let mut value = serde_json::json!({"schema_version":2,"deployment":"original-deployment","created_at":Timestamp::now(),"key_count":1,"keys":[key],"future_header":"retain"});
        value["keys"][0]["future_key"] = serde_json::json!("retain");
        value["keys"][0]["versions"][0]["future_version"] = serde_json::json!(19);
        let original = encrypt_payload(&value, &old, 2, 12345).unwrap();
        let (updated, count) = rekey_backup(&original, &old, &new).unwrap();
        assert_eq!(count, 1);
        assert_eq!(&original[..16], &updated[..16]);
        assert!(verify_backup(&updated, &old).is_err());
        assert!(
            restore_backup(&updated, &new).is_err(),
            "deployment binding still enforced"
        );
        let mut verified = decrypt_backup_value(&updated, &new).unwrap();
        let migrated: KeyMetadata = serde_json::from_value(verified["keys"][0].clone()).unwrap();
        assert!(
            crate::rekey::rewrap_metadata(&migrated, &new, &old).is_ok(),
            "inner wraps now decrypt with new master"
        );
        verified["keys"][0]["versions"][0]["secret_key_hex"] =
            value["keys"][0]["versions"][0]["secret_key_hex"].clone();
        verified["keys"][0]["versions"][0]["wrap_nonce_hex"] =
            value["keys"][0]["versions"][0]["wrap_nonce_hex"].clone();
        assert_eq!(verified, value);
        assert!(rekey_backup(&original, &new, &old).is_err());
    }

    fn test_master_key() -> [u8; 32] {
        [0x42u8; 32]
    }

    fn wrong_master_key() -> [u8; 32] {
        [0xFFu8; 32]
    }

    fn sample_keys() -> Vec<KeyMetadata> {
        vec![] // empty is valid for backup/restore test
    }

    /// P194 -- Backup created with valid master key can be verified and restored.
    #[test]
    fn backup_roundtrip_succeeds_with_correct_key() {
        let master = test_master_key();
        let keys = sample_keys();

        let backup = create_backup(&keys, &master).expect("create_backup must succeed");
        assert!(!backup.is_empty(), "backup must produce non-empty output");

        let (count, _) = verify_backup(&backup, &master).expect("verify_backup must succeed");
        assert_eq!(count, keys.len(), "verified key count must match");

        let restored = restore_backup(&backup, &master).expect("restore_backup must succeed");
        assert_eq!(restored.len(), keys.len(), "restored key count must match");
    }

    /// P194 -- Restore with wrong master key must fail -- must not silently succeed.
    #[test]
    fn restore_with_wrong_master_key_fails() {
        let master = test_master_key();
        let wrong = wrong_master_key();
        let keys = sample_keys();

        let backup = create_backup(&keys, &master).expect("create_backup must succeed");

        let result = restore_backup(&backup, &wrong);
        assert!(result.is_err(), "restore with wrong master key must fail");

        let verify_result = verify_backup(&backup, &wrong);
        assert!(
            verify_result.is_err(),
            "verify with wrong master key must fail"
        );
    }

    /// P194 -- Restore of corrupted backup must fail cleanly -- no panic.
    #[test]
    fn restore_corrupted_backup_fails_cleanly() {
        let master = test_master_key();
        let backup = create_backup(&sample_keys(), &master).expect("create must succeed");

        // Flip bytes in the ciphertext portion (after the header)
        let mut corrupted = backup.clone();
        let mid = corrupted.len() / 2;
        corrupted[mid] ^= 0xFF;
        corrupted[mid + 1] ^= 0xFF;

        let result = restore_backup(&corrupted, &master);
        assert!(result.is_err(), "corrupted backup must fail to restore");

        // Truncated backup must also fail
        let truncated = &backup[..backup.len() / 2];
        let result2 = restore_backup(truncated, &master);
        assert!(result2.is_err(), "truncated backup must fail to restore");
    }

    /// P194 -- Empty / zero-length backup fails cleanly.
    #[test]
    fn restore_empty_backup_fails_cleanly() {
        let master = test_master_key();
        let result = restore_backup(&[], &master);
        assert!(result.is_err(), "empty backup must fail to restore");
    }
}
