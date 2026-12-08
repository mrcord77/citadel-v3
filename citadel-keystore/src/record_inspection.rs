//! Read-only inspection of an authenticated dual-provider record packet.
//!
//! The caller supplies an independently trusted catalog snapshot and an existing
//! authorized custody context. Hierarchy recovery uses the supplied keystore's
//! existing custody adapters. The result authenticates component hashes, while
//! the trusted application catalog supplies business meaning.
use crate::{keystore::CiphertextPurpose, EncryptedBlob, KeyId, Keystore};
use crate::{InMemoryBackend, KeyMetadata, StorageBackend};
use citadel_core::AuthorizedContext;
use citadel_envelope::{provider_context::record_aad, Aad, Context};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::Path, sync::Arc};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectionInput {
    pub deployment: String,
    pub tenant: String,
    pub record_id: String,
    pub revision: u64,
    pub source_sha256: String,
    pub destination_key_id: String,
    pub domain: String,
    pub aad: String,
    pub context: String,
    pub candidate: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    format: String,
    provider_version: String,
    hqc_version: String,
    protected_key: EncryptedBlob,
    payload_hex: String,
}

#[derive(Serialize)]
pub struct InspectedTarget {
    pub version: String,
    pub sha256: String,
}

#[derive(Serialize)]
pub struct InspectionReport {
    pub verification: &'static str,
    pub deployment: String,
    pub tenant: String,
    pub object_id: String,
    pub revision: u64,
    pub source_sha256: String,
    pub destination_key_id: String,
    pub candidate_sha256: String,
    pub targets: [InspectedTarget; 2],
}

fn canonical_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Open the actual protected packet using existing authorized decrypt semantics.
/// The output contains only public context and hashes of public KEM ciphertexts.
pub async fn inspect(
    keystore: &Keystore,
    authorization: &AuthorizedContext,
    input: InspectionInput,
) -> Result<InspectionReport, String> {
    if !canonical_hex(&input.deployment, 64)
        || !canonical_hex(&input.source_sha256, 64)
        || !canonical_hex(&input.domain, 32)
        || !canonical_hex(&input.destination_key_id, 32)
        || input.tenant.is_empty()
        || input.record_id.is_empty()
        || input.tenant.len() > 256
        || input.record_id.len() > 256
        || input.tenant.chars().any(char::is_control)
        || input.record_id.chars().any(char::is_control)
    {
        return Err("invalid trusted inspection context".into());
    }
    let candidate: Candidate = serde_json::from_value(input.candidate.clone())
        .map_err(|_| "invalid dual-provider candidate")?;
    if candidate.format != "citadel-record-xwing-hqc1-v51-exp01"
        || candidate.protected_key.key_id != input.destination_key_id
        || !candidate
            .provider_version
            .strip_prefix("xwing-")
            .is_some_and(|version| canonical_hex(version, 64))
        || !candidate
            .hqc_version
            .strip_prefix("hqc-1-v5.1-")
            .is_some_and(|version| canonical_hex(version, 64))
        || candidate.payload_hex.len() < 56
        || !candidate.payload_hex.len().is_multiple_of(2)
        || !canonical_hex(&candidate.payload_hex, candidate.payload_hex.len())
    {
        return Err("candidate identity, provider or payload framing mismatch".into());
    }
    let domain = keystore
        .resolve_domain_for_key(&KeyId::new(&input.destination_key_id))
        .await
        .map_err(|_| "unavailable destination hierarchy")?;
    if domain.as_str() != input.domain {
        return Err("trusted domain differs from destination hierarchy".into());
    }
    let associated = record_aad(
        &input.domain,
        &input.destination_key_id,
        &candidate.provider_version,
        &candidate.hqc_version,
        &input.record_id,
        &input.aad,
        &input.context,
    );
    let packet = Zeroizing::new(
        keystore
            .decrypt_authorized_for(
                authorization,
                &candidate.protected_key,
                &Aad::raw(&associated),
                &Context::raw(input.context.as_bytes()),
                CiphertextPurpose::DualProviderRecord(&input.record_id),
            )
            .await
            .map_err(|_| "candidate packet authentication failed")?,
    );
    if packet.len() != 1120 + 4433 + 60 {
        return Err("invalid authenticated component packet length".into());
    }
    Ok(InspectionReport {
        verification: "authenticated-candidate-components-v1",
        deployment: input.deployment,
        tenant: input.tenant,
        object_id: input.record_id,
        revision: input.revision,
        source_sha256: input.source_sha256,
        destination_key_id: input.destination_key_id,
        candidate_sha256: hex::encode(Sha256::digest(
            serde_json::to_vec(&input.candidate).map_err(|e| e.to_string())?,
        )),
        targets: [
            InspectedTarget {
                version: candidate.provider_version,
                sha256: hex::encode(Sha256::digest(&packet[..1120])),
            },
            InspectedTarget {
                version: candidate.hqc_version,
                sha256: hex::encode(Sha256::digest(&packet[1120..1120 + 4433])),
            },
        ],
    })
}

/// Read a trusted key snapshot into memory without file-backend reconciliation.
/// A history-bound snapshot requires the matching current retained authority.
/// Freshness is supplied by the operator's protected snapshot process.
pub fn load_snapshot(directory: &Path) -> Result<Arc<InMemoryBackend>, Box<dyn std::error::Error>> {
    if !fs::symlink_metadata(directory)?.is_dir() {
        return Err("expected a real trusted key snapshot directory".into());
    }
    let history = match fs::read_to_string(directory.join(".revocation-authority")) {
        Ok(deployment) => {
            let checkpoint = std::env::var_os("CITADEL_CHECKPOINT_DIR")
                .ok_or("history-bound snapshot requires current retained authority")?;
            // Require an existing lock so read-only inspection cannot create it.
            if !fs::symlink_metadata(Path::new(&checkpoint).join("authority.lock"))?.is_file() {
                return Err("expected an existing authority lock".into());
            }
            let authority = crate::revocations::Revocations::configured()?
                .ok_or("history-bound snapshot requires current retained authority")?;
            let history = authority.snapshot()?;
            if history.deployment() != deployment {
                return Err("snapshot belongs to another revocation authority".into());
            }
            Some(history)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let storage = Arc::new(InMemoryBackend::new());
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if path.extension().and_then(|s| s.to_str()) != Some("json")
            || stem.len() != 32
            || !stem
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.len() > 16 * 1024 * 1024 {
            return Err("invalid key snapshot file".into());
        }
        let key: KeyMetadata = serde_json::from_slice(&fs::read(&path)?)?;
        if key.id.as_str() != stem {
            return Err("snapshot key identity mismatch".into());
        }
        if history.as_ref().is_some_and(|history| history.blocks(&key)) {
            return Err("snapshot conflicts with retained revocation authority".into());
        }
        storage.put(&key)?;
    }
    Ok(storage)
}
