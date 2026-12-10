//! Replace one unused pending raw leaf with a public known-key test fixture.
use citadel_envelope::{Aad, Citadel, Context, PublicKey};
use citadel_keystore::{FileBackend, KeyId, KeyState, KeyType, SecretKeyMaterial, StorageBackend};
use std::path::PathBuf;
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        return Err(
            "usage: raw_gcm_fixture DISPOSABLE_DATA_DIRECTORY PENDING_KEY_ID PUBLIC_TEST_KEY_HEX"
                .into(),
        );
    }
    let directory = PathBuf::from(&args[1]);
    let _lease = citadel_keystore::storage::acquire_store_writer(&directory)?;
    let store = FileBackend::new(directory.join("keys"))?;
    let id = KeyId::new(&args[2]);
    let mut key = store.get(&id)?.ok_or("raw fixture key missing")?;
    let algorithm = key
        .key_type
        .raw_gcm_algorithm()
        .ok_or("raw GCM key required")?;
    let secret = Zeroizing::new(hex::decode(&args[3])?);
    if key.state != KeyState::Pending
        || key.usage_count != 0
        || key.current_version != 1
        || key.versions.len() != 1
        || secret.len() != algorithm.key_bytes()
    {
        return Err("fixture requires an unused pending raw key of the exact AES size".into());
    }
    let parent_id = key.parent_id.as_ref().ok_or("fixture KEK missing")?;
    let parent = store.get(parent_id)?.ok_or("fixture KEK missing")?;
    let version = parent
        .current_key_version()
        .ok_or("fixture KEK version missing")?;
    if parent.key_type != KeyType::KeyEncrypting
        || parent.state != KeyState::Active
        || version.record_suite.is_some()
    {
        return Err("fixture requires an active default-suite native KEK".into());
    }
    let public = PublicKey::from_bytes(&hex::decode(&version.public_key_hex)?)
        .map_err(|e| format!("fixture public key: {e:?}"))?;
    let envelope = Citadel::new()
        .seal(
            &public,
            &secret,
            &Aad::raw(b"citadel-kek-hierarchy-v2"),
            &Context::for_secrets(
                &format!("kek-wrap-v2:{}:1", id.as_str()),
                parent_id.as_str(),
            ),
        )
        .map_err(|e| format!("fixture wrapping: {e:?}"))?;
    key.versions[0].secret_key_material =
        SecretKeyMaterial::CitadelWrapped(format!("ckw:{}", hex::encode(envelope)));
    key.versions[0].wrapping_key_id = Some(parent_id.to_string());
    key.versions[0].wrapping_key_version = Some(version.version);
    store.put(&key)?;
    println!("Prepared pending {} known-key fixture", algorithm.name());
    Ok(())
}
