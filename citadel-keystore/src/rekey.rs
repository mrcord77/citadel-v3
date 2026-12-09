// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline transformations for an ExternalMaster migration.
//!
//! These functions never write storage or change lifecycle/revocation decisions.
//! The caller must stop writers and commit all dependent artifacts as one
//! recoverable transaction before changing the service's configured root key.

use crate::{KeyId, KeyMetadata, SecretKeyMaterial};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use rand_core::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

fn wrapping_key(
    master: &[u8; 32],
    id: &KeyId,
    version: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut info = b"citadel-kek-v1:".to_vec();
    info.extend_from_slice(id.as_str().as_bytes());
    info.push(b':');
    info.extend_from_slice(&version.to_be_bytes());
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, master)
        .expand(&info, key.as_mut())
        .map_err(|e| format!("HKDF expand: {e}"))?;
    Ok(key)
}

pub(crate) fn encrypt_material(
    master: &[u8; 32],
    id: &KeyId,
    version: u32,
    secret: &[u8],
) -> Result<SecretKeyMaterial, String> {
    let key = wrapping_key(master, id, version)?;
    let mut nonce = [0; 12];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let ciphertext = Aes256Gcm::new((&*key).into())
        .encrypt(&Nonce::from(nonce), secret)
        .map_err(|_| "AES-256-GCM encrypt failed")?;
    Ok(SecretKeyMaterial::Encrypted(format!(
        "enc:{}{}",
        hex::encode(nonce),
        hex::encode(ciphertext)
    )))
}

pub(crate) fn decrypt_material(
    master: &[u8; 32],
    id: &KeyId,
    version: u32,
    encoded: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let payload = encoded.strip_prefix("enc:").ok_or("missing enc: prefix")?;
    let bytes = hex::decode(payload).map_err(|e| format!("encrypted material hex: {e}"))?;
    if bytes.len() < 28 {
        return Err("encrypted key blob too short".into());
    }
    let key = wrapping_key(master, id, version)?;
    let nonce: [u8; 12] = bytes[..12].try_into().map_err(|_| "invalid nonce")?;
    Aes256Gcm::new((&*key).into())
        .decrypt(&Nonce::from(nonce), &bytes[12..])
        .map(Zeroizing::new)
        .map_err(|_| "AES-256-GCM decryption failed — wrong master key or corruption".into())
}

/// Rewrap every externally encrypted version while preserving key identities,
/// public keys, hierarchy, state, policy and version history. Plaintext material
/// is rejected because it cannot establish that the old custody key is correct.
pub fn rewrap_metadata(
    metadata: &KeyMetadata,
    old: &[u8; 32],
    new: &[u8; 32],
) -> Result<(KeyMetadata, usize), String> {
    if old == new {
        return Err("old and new master keys must differ".into());
    }
    let mut result = metadata.clone();
    let mut count = 0;
    for version in &mut result.versions {
        if matches!(
            &version.secret_key_material,
            SecretKeyMaterial::DeviceWrapped(_)
        ) {
            return Err("file-master migration refuses device-wrapped material".into());
        }
        if version.secret_key_material.is_plaintext() {
            return Err("master-key migration rejects plaintext key material".into());
        }
        if let SecretKeyMaterial::Encrypted(encoded) = &version.secret_key_material {
            let secret = decrypt_material(old, &metadata.id, version.version, encoded)?;
            let replacement = encrypt_material(new, &metadata.id, version.version, &secret)?;
            if let SecretKeyMaterial::Encrypted(ref value) = replacement {
                let verified = decrypt_material(new, &metadata.id, version.version, value)?;
                if *verified != *secret {
                    return Err("rewrapped secret verification failed".into());
                }
                version.wrap_nonce_hex = Some(value[4..28].to_owned());
            }
            version.secret_key_material = replacement;
            count += 1;
        }
    }
    Ok((result, count))
}

/// Apply the typed transformation while retaining fields added by newer callers.
pub fn rewrap_metadata_value(
    value: &serde_json::Value,
    old: &[u8; 32],
    new: &[u8; 32],
) -> Result<(serde_json::Value, usize), String> {
    let metadata: KeyMetadata =
        serde_json::from_value(value.clone()).map_err(|e| format!("key metadata: {e}"))?;
    let (updated, count) = rewrap_metadata(&metadata, old, new)?;
    let mut result = value.clone();
    let versions = result
        .get_mut("versions")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("missing versions array")?;
    for (original, version) in versions.iter_mut().zip(updated.versions.iter()) {
        if version.secret_key_material.is_encrypted() {
            original["secret_key_hex"] =
                serde_json::to_value(&version.secret_key_material).map_err(|e| e.to_string())?;
            original["wrap_nonce_hex"] =
                serde_json::to_value(&version.wrap_nonce_hex).map_err(|e| e.to_string())?;
        }
    }
    Ok((result, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InMemoryAuditSink, InMemoryBackend, KeyState, KeyType, Keystore};
    use std::sync::Arc;

    #[tokio::test]
    async fn rekey_preserves_rotated_secrets_revocation_and_extensions() {
        let old = [0x36; 32];
        let new = [0x79; 32];
        let ks = Keystore::with_master_key(
            Arc::new(InMemoryBackend::new()),
            Arc::new(InMemoryAuditSink::new()),
            old,
        );
        let id = ks
            .generate("root", KeyType::Root, None, None)
            .await
            .unwrap();
        ks.activate(&id).await.unwrap();
        ks.rotate(&id).await.unwrap();
        let mut metadata = ks.get(&id).await.unwrap();
        metadata.state = KeyState::Revoked;
        metadata.revoked_at = Some(jiff::Timestamp::now());
        let mut original = serde_json::to_value(&metadata).unwrap();
        original["future_extension"] = serde_json::json!({"retain":true});
        original["versions"][0]["future_extension"] = serde_json::json!(73);
        let (updated, count) = rewrap_metadata_value(&original, &old, &new).unwrap();
        assert_eq!(count, 2);
        let typed: KeyMetadata = serde_json::from_value(updated.clone()).unwrap();
        let mut normalized = updated;
        for (index, version) in typed.versions.iter().enumerate() {
            let old_encoded = match &metadata.versions[index].secret_key_material {
                SecretKeyMaterial::Encrypted(v) => v,
                _ => panic!("expected encrypted"),
            };
            let encoded = match &version.secret_key_material {
                SecretKeyMaterial::Encrypted(v) => v,
                _ => panic!("expected encrypted"),
            };
            assert_eq!(
                *decrypt_material(&new, &id, version.version, encoded).unwrap(),
                *decrypt_material(&old, &id, version.version, old_encoded).unwrap()
            );
            assert!(decrypt_material(&old, &id, version.version, encoded).is_err());
            normalized["versions"][index]["secret_key_hex"] =
                original["versions"][index]["secret_key_hex"].clone();
            normalized["versions"][index]["wrap_nonce_hex"] =
                original["versions"][index]["wrap_nonce_hex"].clone();
        }
        assert_eq!(normalized, original);
        assert!(rewrap_metadata(&metadata, &[0; 32], &new).is_err());
        assert!(rewrap_metadata(&metadata, &old, &old).is_err());

        // Parent envelopes remain under the same parent key. Destroyed material
        // stays destroyed, including when a historical backup contains it.
        for material in [
            SecretKeyMaterial::CitadelWrapped("ckw:0000".into()),
            SecretKeyMaterial::Destroyed,
        ] {
            let mut unchanged = metadata.clone();
            for version in &mut unchanged.versions {
                version.secret_key_material = material.clone();
                version.wrap_nonce_hex = None;
            }
            let (result, changed) = rewrap_metadata(&unchanged, &old, &new).unwrap();
            assert_eq!(changed, 0);
            assert_eq!(
                serde_json::to_value(result).unwrap(),
                serde_json::to_value(&unchanged).unwrap()
            );
        }
        metadata.versions[0].secret_key_material = SecretKeyMaterial::Plaintext("00".into());
        assert!(rewrap_metadata(&metadata, &old, &new).is_err());
    }

    #[test]
    fn invalid_encrypted_material_is_rejected_without_panicking() {
        for encoded in ["enc:", "enc:é", "enc:zz", "enc:0000"] {
            assert!(decrypt_material(&[0; 32], &KeyId::new("k"), 1, encoded).is_err());
        }
        let wrapped = encrypt_material(&[1; 32], &KeyId::new("k"), 1, b"secret").unwrap();
        if let SecretKeyMaterial::Encrypted(encoded) = &wrapped {
            assert!(decrypt_material(&[1; 32], &KeyId::new("other"), 1, encoded).is_err());
            assert!(decrypt_material(&[1; 32], &KeyId::new("k"), 2, encoded).is_err());
        }
    }
}
