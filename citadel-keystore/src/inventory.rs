//! Native version inventory, derived from persisted dispatch inputs.
//! This is not a provider capability or current authorization claim.
use crate::{types::RecordSuite, KeyType, KeyVersion};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NativePurpose {
    HierarchyProtection,
    EnvelopeEncryption,
    DualProviderRecordOuter,
    AsymmetricSign,
    Mac,
    ManagedSymmetricEncryption,
    RawSymmetricEncryption,
    AsymmetricDecrypt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeAlgorithm {
    #[serde(rename = "citadel-x25519-mlkem768")]
    X25519MlKem768,
    #[serde(rename = "citadel-p384-mlkem1024")]
    P384MlKem1024,
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
    #[serde(rename = "ec-sign-p256-sha256")]
    EcdsaP256,
    #[serde(rename = "ec-sign-p384-sha384")]
    EcdsaP384,
    #[serde(rename = "ec-sign-secp256k1-sha256")]
    EcdsaSecp256k1,
    #[serde(rename = "rsa-sign-pss-3072-sha256")]
    RsaPss3072Sha256,
    #[serde(rename = "rsa-sign-pkcs1-3072-sha256")]
    RsaPkcs13072Sha256,
    #[serde(rename = "ec-sign-ed25519")]
    Ed25519,
    #[serde(rename = "slh-dsa-sha2-128s")]
    SlhDsaSha2128s,
    #[serde(rename = "rsa-decrypt-oaep-3072-sha256")]
    RsaOaep3072Sha256,
    #[serde(rename = "hmac-sha256")]
    HmacSha256,
    #[serde(rename = "hmac-sha384")]
    HmacSha384,
    #[serde(rename = "hmac-sha512")]
    HmacSha512,
    #[serde(rename = "hmac-sha224")]
    HmacSha224,
    #[serde(rename = "aes128-gcm")]
    Aes128Gcm,
    #[serde(rename = "aes256-gcm")]
    Aes256Gcm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeVersionInventory {
    pub purpose: NativePurpose,
    pub algorithm: NativeAlgorithm,
}

impl KeyVersion {
    /// Uses the owning key's immutable type and this version's suite, never
    /// the current version or the wrapping parent's algorithm. Missing suite
    /// means the legacy X25519/ML-KEM-768 envelope. The experimental dual
    /// provider policy also uses that envelope for its native outer key;
    /// X-Wing and HQC material belongs to separate provider records.
    /// Signing dispatch uses ML-DSA-65 independently of envelope suite.
    pub fn native_inventory(&self, key_type: KeyType) -> NativeVersionInventory {
        use NativePurpose::*;
        let purpose = match key_type {
            KeyType::Signing
            | KeyType::MlDsa87
            | KeyType::EcdsaP256
            | KeyType::EcdsaP384
            | KeyType::EcdsaSecp256k1
            | KeyType::RsaPss3072Sha256
            | KeyType::RsaPkcs13072Sha256
            | KeyType::SlhDsaSha2128s
            | KeyType::Ed25519 => AsymmetricSign,
            KeyType::Mac => Mac,
            KeyType::Symmetric => ManagedSymmetricEncryption,
            KeyType::RawAes128Gcm | KeyType::RawAes256Gcm => RawSymmetricEncryption,
            KeyType::RsaOaep3072Sha256 => AsymmetricDecrypt,
            KeyType::Root | KeyType::Domain | KeyType::KeyEncrypting => HierarchyProtection,
            KeyType::DataEncrypting | KeyType::HybridIdentity => {
                if matches!(self.record_suite, Some(RecordSuite::DualProvider)) {
                    DualProviderRecordOuter
                } else {
                    EnvelopeEncryption
                }
            }
        };
        let algorithm = if key_type == KeyType::Signing {
            NativeAlgorithm::MlDsa65
        } else if key_type == KeyType::MlDsa87 {
            NativeAlgorithm::MlDsa87
        } else if key_type == KeyType::EcdsaP256 {
            NativeAlgorithm::EcdsaP256
        } else if key_type == KeyType::EcdsaSecp256k1 {
            NativeAlgorithm::EcdsaSecp256k1
        } else if key_type == KeyType::EcdsaP384 {
            NativeAlgorithm::EcdsaP384
        } else if key_type == KeyType::RsaPss3072Sha256 {
            NativeAlgorithm::RsaPss3072Sha256
        } else if key_type == KeyType::RsaPkcs13072Sha256 {
            NativeAlgorithm::RsaPkcs13072Sha256
        } else if key_type == KeyType::SlhDsaSha2128s {
            NativeAlgorithm::SlhDsaSha2128s
        } else if key_type == KeyType::Ed25519 {
            NativeAlgorithm::Ed25519
        } else if key_type == KeyType::RsaOaep3072Sha256 {
            NativeAlgorithm::RsaOaep3072Sha256
        } else if key_type == KeyType::RawAes128Gcm {
            NativeAlgorithm::Aes128Gcm
        } else if matches!(key_type, KeyType::Symmetric | KeyType::RawAes256Gcm) {
            NativeAlgorithm::Aes256Gcm
        } else if key_type == KeyType::Mac {
            match self.mac_algorithm.unwrap_or_default() {
                crate::types::MacAlgorithm::Sha224 => NativeAlgorithm::HmacSha224,
                crate::types::MacAlgorithm::Sha256 => NativeAlgorithm::HmacSha256,
                crate::types::MacAlgorithm::Sha384 => NativeAlgorithm::HmacSha384,
                crate::types::MacAlgorithm::Sha512 => NativeAlgorithm::HmacSha512,
            }
        } else {
            match self.record_suite.unwrap_or_default() {
                RecordSuite::X25519 | RecordSuite::DualProvider => NativeAlgorithm::X25519MlKem768,
                RecordSuite::P384 => NativeAlgorithm::P384MlKem1024,
            }
        };
        NativeVersionInventory { purpose, algorithm }
    }
}
