//! Declared retention references and native metadata retirement receipts.
use crate::{KeyId, KeyType};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetainedReferenceKind {
    Record,
    Backup,
    Metadata,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedReference {
    pub reference_id: String,
    pub kind: RetainedReferenceKind,
    pub content_sha256: String,
    pub key_versions: Vec<u32>,
    pub active: bool,
    pub created_revision: u64,
    pub created_by: String,
    pub released_revision: Option<u64>,
    pub released_by: Option<String>,
    pub release_evidence_sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionInventory {
    pub inventory_id: String,
    pub scope: String,
    pub declared_complete: bool,
    pub enrolled_by: String,
    pub enrolled_at: Timestamp,
    pub revision: u64,
    pub references: BTreeMap<String, RetainedReference>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RetentionChange {
    Enroll {
        inventory_id: String,
        declared_complete: bool,
    },
    Retain {
        reference_id: String,
        kind: RetainedReferenceKind,
        content_sha256: String,
        #[serde(default)]
        key_versions: Vec<u32>,
        expected_revision: u64,
    },
    Release {
        reference_id: String,
        evidence_sha256: String,
        expected_revision: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRetirement {
    pub key_id: KeyId,
    pub key_type: KeyType,
    pub domain_id: KeyId,
    pub operation_id: String,
    pub actor_key_id: String,
    pub retired_at: Timestamp,
    pub inventory_id: String,
    pub inventory_revision: u64,
    pub expected_primary_revision: u64,
    pub result_primary_revision: u64,
    pub prior_metadata_sha256: String,
}

#[derive(Clone, Debug)]
pub struct RetirementRequest {
    pub operation_id: String,
    pub actor_key_id: String,
    pub domain_id: KeyId,
    pub expected_primary_revision: u64,
    pub inventory_revision: u64,
}

pub(crate) fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

pub(crate) fn canonical_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn metadata_digest(metadata: &crate::KeyMetadata) -> Result<String, serde_json::Error> {
    use sha2::{Digest, Sha256};
    // Value's object maps have stable lexical order, including user labels.
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(
        &serde_json::to_value(metadata)?,
    )?)))
}

pub(crate) fn native_leaf(metadata: &crate::KeyMetadata) -> bool {
    matches!(
        metadata.key_type,
        KeyType::DataEncrypting
            | KeyType::Signing
            | KeyType::MlDsa87
            | KeyType::Mac
            | KeyType::EcdsaP256
            | KeyType::EcdsaP384
            | KeyType::EcdsaSecp256k1
            | KeyType::RsaPss3072Sha256
            | KeyType::RsaPkcs13072Sha256
            | KeyType::SlhDsaSha2128s
            | KeyType::Ed25519
            | KeyType::RsaOaep3072Sha256
    ) && !metadata.versions.iter().any(|version| {
        matches!(
            version.record_suite,
            Some(crate::types::RecordSuite::DualProvider)
        ) || matches!(
            version.wrapping_mode,
            Some(crate::hierarchy::WrappingMode::HsmBacked { .. })
        )
    })
}
