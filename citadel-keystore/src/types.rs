// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Core types: KeyId, KeyType, KeyState, KeyMetadata, KeyVersion.
//!
//! V2 changes:
//! - `SecretKeyMaterial::CitadelWrapped` — new variant for KEK-hierarchy wrapping.
//! - `KeyVersion::wrapping_key_version` — records which version of the parent KEK
//!   was used when wrapping, enabling correct unwrap after KEK rotation.
//!
//! V3 additions (P361 — ML-DSA-65 signing):
//! - `KeyType::Signing` — ML-DSA-65 signing keypair. Wrapped by Kek.
//!   Secret material stored as 32-byte seed hex (CitadelWrapped by parent KEK).
//!   Public key stored as 1952-byte verifying key hex in `public_key_hex`.
//!   Signing keys are NOT used with the replay store (signatures are not one-time-use).

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::fmt;

// ---------------------------------------------------------------------------
// Key identifiers
// ---------------------------------------------------------------------------

/// Unique key identifier (hex-encoded random bytes).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyId(String);

impl KeyId {
    /// Create a new random KeyId.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 16];
        rand_core::OsRng.fill_bytes(&mut bytes);
        Self(hex::encode(bytes))
    }

    /// Create from a specific string (for testing/deterministic use).
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

use rand_core::RngCore;

/// Policy identifier.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PolicyId(String);

impl PolicyId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PolicyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ---------------------------------------------------------------------------
// Key classification
// ---------------------------------------------------------------------------

/// Position in the key hierarchy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyType {
    /// Root key — offline, protects the entire hierarchy.
    Root,
    /// Domain key — per-tenant or per-environment (maps to KeyRole::DomainKek).
    Domain,
    /// Key-encrypting key — wraps DEKs (maps to KeyRole::Kek).
    KeyEncrypting,
    /// Data-encrypting key — directly encrypts user data (maps to KeyRole::Dek).
    DataEncrypting,
    /// Hybrid identity key — V3 addition for authenticated key exchange
    /// (maps to KeyRole::HybridIdentityKey). Wrapped by a Kek.
    HybridIdentity,
    /// Signing key — P361 addition. Holds ML-DSA-65 (NIST FIPS 204) keypair.
    ///
    /// # Storage
    /// - `public_key_hex`: hex-encoded ML-DSA-65 verifying key (1952 bytes → 3904 hex chars)
    /// - `secret_key_material`: CitadelWrapped hex of the 32-byte ML-DSA-65 seed
    ///   (compact representation — full expanded signing key reconstructed on demand
    ///   via `MlDsa65::from_seed()`)
    ///
    /// # Hierarchy
    /// Wrapped by Kek (same as DataEncrypting and HybridIdentity).
    /// Must not be a parent (depth 6 in the hierarchy).
    ///
    /// # Replay protection
    /// NOT subject to the replay store. Signatures are not one-time-use.
    /// Applications that need one-time assertion semantics track assertion IDs themselves.
    Signing,
    /// Pure ML-DSA-87 message signing with a wrapped 32-byte seed.
    MlDsa87,
    EcdsaP256,
    EcdsaP384,
    EcdsaSecp256k1,
    /// Software RSA-PSS with SHA256, MGF1-SHA256 and a 32-byte salt.
    RsaPss3072Sha256,
    /// Software RSA PKCS#1 v1.5 with SHA256.
    RsaPkcs13072Sha256,
    /// Pure Ed25519 message-signing key, wrapped under a KEK.
    Ed25519,
    /// Opt-in pure SLH-DSA-SHA2-128s software message signing.
    SlhDsaSha2128s,
    /// Software RSA3072 OAEP decryption with SHA256 and MGF1-SHA256.
    RsaOaep3072Sha256,
    /// HMAC SHA-2 key with an immutable digest, wrapped under a KEK.
    Mac,
    /// Managed AES-256-GCM key, wrapped under a KEK. The service owns nonces.
    Symmetric,
    /// Raw AES-GCM with exact caller AAD, wrapped under a KEK.
    RawAes128Gcm,
    RawAes256Gcm,
}

impl fmt::Display for KeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyType::Root => write!(f, "ROOT"),
            KeyType::Domain => write!(f, "DOMAIN"),
            KeyType::KeyEncrypting => write!(f, "KEK"),
            KeyType::DataEncrypting => write!(f, "DEK"),
            KeyType::HybridIdentity => write!(f, "HYBRID-ID"),
            KeyType::Signing => write!(f, "SIGNING"),
            KeyType::MlDsa87 => write!(f, "ML-DSA-87"),
            KeyType::EcdsaP256 => write!(f, "ECDSA-P256"),
            KeyType::EcdsaP384 => write!(f, "ECDSA-P384"),
            KeyType::EcdsaSecp256k1 => write!(f, "ECDSA-SECP256K1"),
            KeyType::RsaPss3072Sha256 => write!(f, "RSA-PSS-3072-SHA256"),
            KeyType::RsaPkcs13072Sha256 => write!(f, "RSA-PKCS1-3072-SHA256"),
            KeyType::Ed25519 => write!(f, "ED25519"),
            KeyType::SlhDsaSha2128s => write!(f, "SLH-DSA-SHA2-128S"),
            KeyType::RsaOaep3072Sha256 => write!(f, "RSA-OAEP-3072-SHA256"),
            KeyType::Mac => write!(f, "MAC"),
            KeyType::Symmetric => write!(f, "SYMMETRIC"),
            KeyType::RawAes128Gcm => write!(f, "RAW-AES128-GCM"),
            KeyType::RawAes256Gcm => write!(f, "RAW-AES256-GCM"),
        }
    }
}

// ---------------------------------------------------------------------------
// Key lifecycle state machine
// ---------------------------------------------------------------------------

/// Key lifecycle state.
///
/// ```text
/// PENDING → ACTIVE ↔ ROTATED → EXPIRED → DESTROYED
///             │         │
///             └──→ REVOKED  └──→ SUSPENDED (cascade from parent revoke)
///             │
///             └──→ SUSPENDED
/// ```
///
/// `Suspended` is set by `revoke_cascade()` on descendants of a revoked KEK.
/// It signals "parent is compromised — this key is operationally blocked"
/// without marking the key itself as individually compromised (Revoked).
/// Suspended keys can be restored by `rewrap()` under a healthy parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyState {
    /// Generated but not yet activated.
    Pending,
    /// Active — can encrypt and decrypt.
    Active,
    /// Rotated — superseded by a new version. Can still decrypt (grace period).
    Rotated,
    /// Expired — can no longer encrypt or decrypt.
    Expired,
    /// Revoked — emergency deactivation. Cannot be reactivated.
    Revoked,
    /// Suspended — operationally blocked because a parent KEK was revoked.
    ///
    /// Set by `revoke_cascade()`. The key is not individually compromised;
    /// it is blocked because its wrapping chain is broken. Restore by
    /// `rewrap()` under a healthy parent, then re-activate.
    Suspended,
    /// Destroyed — key material has been purged.
    Destroyed,
}

impl KeyState {
    /// Whether this state allows encryption.
    pub fn can_encrypt(&self) -> bool {
        matches!(self, KeyState::Active)
    }

    /// Whether this state allows decryption.
    pub fn can_decrypt(&self) -> bool {
        matches!(self, KeyState::Active | KeyState::Rotated)
    }

    /// Valid transitions from this state.
    pub fn valid_transitions(&self) -> &[KeyState] {
        match self {
            KeyState::Pending => &[KeyState::Active, KeyState::Destroyed],
            KeyState::Active => &[
                KeyState::Rotated,
                KeyState::Revoked,
                KeyState::Expired,
                KeyState::Suspended,
            ],
            KeyState::Rotated => &[KeyState::Expired, KeyState::Suspended],
            KeyState::Suspended => &[KeyState::Active, KeyState::Destroyed],
            KeyState::Expired => &[KeyState::Destroyed],
            KeyState::Revoked => &[KeyState::Destroyed],
            KeyState::Destroyed => &[],
        }
    }

    /// Check if transitioning to `target` is valid.
    pub fn can_transition_to(&self, target: KeyState) -> bool {
        self.valid_transitions().contains(&target)
    }
}

impl fmt::Display for KeyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyState::Pending => write!(f, "PENDING"),
            KeyState::Active => write!(f, "ACTIVE"),
            KeyState::Rotated => write!(f, "ROTATED"),
            KeyState::Expired => write!(f, "EXPIRED"),
            KeyState::Revoked => write!(f, "REVOKED"),
            KeyState::Suspended => write!(f, "SUSPENDED"),
            KeyState::Destroyed => write!(f, "DESTROYED"),
        }
    }
}

// ---------------------------------------------------------------------------
// Secret key material (typed, compile-time safe)
// ---------------------------------------------------------------------------

/// Typed representation of a stored secret key's material.
///
/// # Variants
///
/// - `Encrypted(s)` — AES-256-GCM wrapped using `CITADEL_MASTER_KEY`.
///   Format: `"enc:" + hex(nonce[12]) + hex(aes_gcm_ciphertext)`.
///   Used for Root and Domain keys (top of hierarchy, no parent KEK online).
///
/// - `CitadelWrapped(s)` — **V2 new.** Sealed using the parent KEK's Citadel
///   public key (hybrid X25519 + ML-KEM-768 envelope).
///   Format: `"ckw:" + hex(full_citadel_envelope_ciphertext)`.
///   Used for KEK and DEK keys whose parent is online in the keystore.
///   Unwrapping requires loading and decrypting the parent key first.
///
/// - `Plaintext(s)` — Plain hex-encoded secret key bytes.
///   **Development and test use only.** Never acceptable in production.
///
/// - `Destroyed` — Key material purged by `Keystore::destroy()`.
///
/// # Serialization
///
/// Serializes as a plain JSON string (backward compatible with V1):
/// - `Encrypted(s)`      → `s` (starts with `"enc:"`)
/// - `CitadelWrapped(s)` → `s` (starts with `"ckw:"`)
/// - `Plaintext(s)`      → `s` (hex string)
/// - `Destroyed`         → `"DESTROYED"`
#[derive(Clone, PartialEq)]
pub enum SecretKeyMaterial {
    /// AES-256-GCM encrypted at rest using CITADEL_MASTER_KEY.
    /// Format: `"enc:" + hex(nonce[12]) + hex(aes_gcm_ciphertext)`.
    Encrypted(String),
    /// Device-encrypted root material, bound to key ID and version.
    DeviceWrapped(String),
    /// Sealed using parent KEK's Citadel hybrid public key (V2).
    /// Format: `"ckw:" + hex(full_citadel_ciphertext)`.
    /// Unwrap requires online parent key access and recursive decryption.
    CitadelWrapped(String),
    /// Dual-provider sealed ciphertext of the original parent envelope.
    LiveKek(LiveKekEnvelope),
    /// Plain hex-encoded secret key bytes.
    /// **Development and test use only.**
    Plaintext(String),
    /// Key material has been purged by `Keystore::destroy()`.
    Destroyed,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveKekEnvelope {
    pub xwing_version: String,
    pub hqc_version: String,
    pub packet_hex: String,
    pub payload_hex: String,
}

impl fmt::Debug for SecretKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LiveKek(_) => f.write_str("LiveKek([REDACTED])"),
            Self::Encrypted(_) => f.write_str("Encrypted([REDACTED])"),
            Self::DeviceWrapped(_) => f.write_str("DeviceWrapped([REDACTED])"),
            Self::CitadelWrapped(_) => f.write_str("CitadelWrapped([REDACTED])"),
            Self::Plaintext(_) => f.write_str("Plaintext([REDACTED])"),
            Self::Destroyed => f.write_str("Destroyed"),
        }
    }
}

impl Drop for SecretKeyMaterial {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
            Self::Encrypted(s)
            | Self::DeviceWrapped(s)
            | Self::CitadelWrapped(s)
            | Self::Plaintext(s) => s.zeroize(),
            Self::LiveKek(_) | Self::Destroyed => {}
        }
    }
}

impl SecretKeyMaterial {
    /// Returns `true` if the material is AES-GCM encrypted with master key.
    pub fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted(_))
    }
    /// Returns `true` if the material is wrapped by a Citadel parent key (V2 hierarchy).
    pub fn is_citadel_wrapped(&self) -> bool {
        matches!(self, Self::CitadelWrapped(_) | Self::LiveKek(_))
    }
    /// Returns `true` if the material is wrapped by any method (AES or Citadel).
    pub fn is_wrapped(&self) -> bool {
        self.is_encrypted() || matches!(self, Self::DeviceWrapped(_)) || self.is_citadel_wrapped()
    }
    /// Returns `true` if the material is plaintext (dev/test only).
    pub fn is_plaintext(&self) -> bool {
        matches!(self, Self::Plaintext(_))
    }
    /// Returns `true` if the key has been destroyed.
    pub fn is_destroyed(&self) -> bool {
        matches!(self, Self::Destroyed)
    }

    /// Zeroize the inner key bytes (if any) and transition to `Destroyed`.
    pub fn zeroize_and_destroy(&mut self) {
        use zeroize::Zeroize;
        match self {
            Self::Encrypted(s)
            | Self::DeviceWrapped(s)
            | Self::CitadelWrapped(s)
            | Self::Plaintext(s) => s.zeroize(),
            Self::LiveKek(_) | Self::Destroyed => {}
        }
        *self = Self::Destroyed;
    }
}

impl serde::Serialize for SecretKeyMaterial {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Encrypted(v)
            | Self::DeviceWrapped(v)
            | Self::CitadelWrapped(v)
            | Self::Plaintext(v) => s.serialize_str(v),
            Self::LiveKek(v) => v.serialize(s),
            Self::Destroyed => s.serialize_str("DESTROYED"),
        }
    }
}

impl<'de> serde::Deserialize<'de> for SecretKeyMaterial {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stored {
            Legacy(String),
            Live(LiveKekEnvelope),
        }
        let raw = match Stored::deserialize(d)? {
            Stored::Legacy(raw) => raw,
            Stored::Live(value) => return Ok(Self::LiveKek(value)),
        };
        if raw == "DESTROYED" {
            Ok(Self::Destroyed)
        } else if raw.starts_with("enc:") {
            Ok(Self::Encrypted(raw))
        } else if raw.starts_with("dkw:") {
            Ok(Self::DeviceWrapped(raw))
        } else if raw.starts_with("ckw:") {
            Ok(Self::CitadelWrapped(raw))
        } else {
            // Legacy plaintext hex — treat as Plaintext.
            Ok(Self::Plaintext(raw))
        }
    }
}

#[cfg(test)]
mod secret_material_tests {
    use super::SecretKeyMaterial;

    #[test]
    fn debug_never_exposes_key_material() {
        for material in [
            SecretKeyMaterial::Encrypted("enc:super-secret".into()),
            SecretKeyMaterial::CitadelWrapped("ckw:super-secret".into()),
            SecretKeyMaterial::Plaintext("super-secret".into()),
        ] {
            let rendered = format!("{material:?}");
            assert!(rendered.contains("[REDACTED]"));
            assert!(!rendered.contains("super-secret"));
        }
    }
}

// ---------------------------------------------------------------------------
// Key version (tracks rotation history)
// ---------------------------------------------------------------------------

/// Envelope suite of a managed keypair, used for record encryption or child-key wrapping.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub enum RecordSuite {
    #[default]
    #[serde(rename = "x25519-mlkem768")]
    X25519,
    #[serde(rename = "p384-mlkem1024")]
    P384,
    /// A3 outer key restricted to the authenticated dual-provider record purpose.
    #[serde(rename = "xwing-hqc1-v51-experimental")]
    DualProvider,
}

/// Fixed HMAC parameter set. The selected value is preserved across versions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MacAlgorithm {
    #[serde(rename = "hmac-sha224")]
    Sha224,
    #[default]
    #[serde(rename = "hmac-sha256")]
    Sha256,
    #[serde(rename = "hmac-sha384")]
    Sha384,
    #[serde(rename = "hmac-sha512")]
    Sha512,
}

impl MacAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha224 => "hmac-sha224",
            Self::Sha256 => "hmac-sha256",
            Self::Sha384 => "hmac-sha384",
            Self::Sha512 => "hmac-sha512",
        }
    }

    /// This profile generates one digest-width key and emits full-length tags.
    pub fn bytes(self) -> usize {
        match self {
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// A specific version of a key (created on generation or rotation).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyVersion {
    /// Reversible use denial, independent of key revocation or destroyed material.
    /// Legacy versions are enabled. Older writers must not modify adopted records.
    #[serde(default)]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_suite: Option<RecordSuite>,
    /// Absent on legacy MAC keys means HMAC-SHA256. Other purposes omit this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_algorithm: Option<MacAlgorithm>,
    /// Version number (1, 2, 3, ...).
    pub version: u32,
    /// When this version was created.
    pub created_at: Timestamp,
    /// Serialized public key bytes (hex).
    pub public_key_hex: String,
    /// Secret key material — one of four typed states:
    ///
    /// - `Encrypted(s)` — AES-GCM, uses CITADEL_MASTER_KEY.
    /// - `CitadelWrapped(s)` — Citadel envelope, uses parent KEK (V2 hierarchy).
    /// - `Plaintext(s)` — raw hex. **Dev/test only.**
    /// - `Destroyed` — material has been purged.
    ///
    /// The JSON field name is `"secret_key_hex"` for on-disk backward compatibility.
    #[serde(rename = "secret_key_hex")]
    pub secret_key_material: SecretKeyMaterial,

    /// ID of the key that wrapped this secret key material.
    ///
    /// - `None` = wrapped by CITADEL_MASTER_KEY (AES-256-GCM, external).
    /// - `Some(key_id)` = wrapped by a Citadel KEK in the keystore hierarchy.
    ///   The exact version of the parent key is stored in `wrapping_key_version`.
    #[serde(default)]
    pub wrapping_key_id: Option<String>,

    /// Which version of the wrapping KEK was used (V2 — enables correct unwrap
    /// after the parent KEK is rotated). `None` for AES-wrapped or plaintext keys.
    #[serde(default)]
    pub wrapping_key_version: Option<u32>,

    /// The AES-GCM nonce used when AES-wrapping this key (hex, 24 chars = 12 bytes).
    /// `None` for Citadel-wrapped, plaintext, or destroyed keys.
    #[serde(default)]
    pub wrap_nonce_hex: Option<String>,

    /// V3 formal wrapping mode. When `Some`, this is the authoritative source.
    /// When `None` (V2 key), use `wrapping_mode()` to derive from legacy fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapping_mode: Option<crate::hierarchy::WrappingMode>,
}

impl KeyVersion {
    /// Returns `true` if this version's secret key is wrapped by any method.
    pub fn is_wrapped(&self) -> bool {
        self.secret_key_material.is_wrapped()
    }

    /// Returns `true` if the material is AES-GCM wrapped with CITADEL_MASTER_KEY.
    pub fn is_aes_wrapped(&self) -> bool {
        self.secret_key_material.is_encrypted()
    }

    /// Returns the effective `WrappingMode` for this version (V3).
    ///
    /// If the `wrapping_mode` field is set (V3 key), returns it directly.
    /// Otherwise derives from legacy V2 fields for backward compatibility.
    pub fn effective_wrapping_mode(&self) -> crate::hierarchy::WrappingMode {
        if let Some(ref wm) = self.wrapping_mode {
            return wm.clone();
        }
        crate::hierarchy::WrappingMode::from_legacy(
            &self.wrapping_key_id,
            &self.wrapping_key_version,
            self.secret_key_material.is_citadel_wrapped(),
        )
    }

    /// Returns `true` if the material is Citadel-envelope wrapped by a parent KEK.
    pub fn is_citadel_wrapped(&self) -> bool {
        self.secret_key_material.is_citadel_wrapped()
    }

    /// Returns `true` if the material is plaintext (dev/test only).
    pub fn is_plaintext(&self) -> bool {
        self.secret_key_material.is_plaintext()
    }

    /// Returns `true` if this version's key material has been destroyed.
    pub fn is_destroyed(&self) -> bool {
        self.secret_key_material.is_destroyed()
    }

    /// Validate internal consistency of this key version.
    pub fn validate(&self) -> Result<(), String> {
        match &self.secret_key_material {
            SecretKeyMaterial::Encrypted(_) => {
                if self.wrap_nonce_hex.is_none() {
                    return Err(format!(
                        "key version {} is AES-wrapped but wrap_nonce_hex is missing",
                        self.version
                    ));
                }
                if self.wrapping_key_id.is_some() {
                    return Err(format!(
                        "key version {} is AES-wrapped but has a wrapping_key_id (should be None)",
                        self.version
                    ));
                }
            }
            SecretKeyMaterial::DeviceWrapped(_) => {
                if self.wrap_nonce_hex.is_some()
                    || self.wrapping_key_id.is_some()
                    || self.wrapping_key_version.is_some()
                {
                    return Err("device-wrapped key has incompatible wrapping metadata".into());
                }
            }
            SecretKeyMaterial::CitadelWrapped(_) | SecretKeyMaterial::LiveKek(_) => {
                if self.wrapping_key_id.is_none() {
                    return Err(format!(
                        "key version {} is CitadelWrapped but wrapping_key_id is missing",
                        self.version
                    ));
                }
                if self.wrapping_key_version.is_none() {
                    return Err(format!(
                        "key version {} is CitadelWrapped but wrapping_key_version is missing",
                        self.version
                    ));
                }
                if self.wrap_nonce_hex.is_some() {
                    return Err(format!(
                        "key version {} is CitadelWrapped but wrap_nonce_hex should be None",
                        self.version
                    ));
                }
            }
            SecretKeyMaterial::Plaintext(_) | SecretKeyMaterial::Destroyed => {
                if self.wrap_nonce_hex.is_some() {
                    return Err(format!(
                        "key version {} is not AES-wrapped but wrap_nonce_hex is present",
                        self.version
                    ));
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Key metadata
// ---------------------------------------------------------------------------

/// Persisted cadence for a software single-writer rotation policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationRecurrence {
    pub period_seconds: u64,
    pub next_rotate_at: Timestamp,
    pub expected_revision: u64,
    pub completed_rotations: u64,
}

/// Durable latest rotation request and any continuing cadence for a key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledRotation {
    pub operation_id: String,
    pub issuer_key_id: String,
    pub expected_revision: u64,
    pub scheduled_revision: u64,
    pub rotate_at: Timestamp,
    pub expected_activation: Option<Timestamp>,
    pub status: ScheduledRotationStatus,
    pub result_version: Option<u32>,
    pub result_revision: Option<u64>,
    pub failure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recurrence: Option<RotationRecurrence>,
}

impl ScheduledRotation {
    pub fn due_at(&self) -> Timestamp {
        self.recurrence
            .as_ref()
            .map_or(self.rotate_at, |r| r.next_rotate_at)
    }

    pub fn required_primary_revision(&self) -> u64 {
        self.recurrence
            .as_ref()
            .map_or(self.scheduled_revision, |r| r.expected_revision)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledRotationStatus {
    Pending,
    Completed,
    Blocked,
    Cancelled,
}

/// Persisted destruction request for one native leaf version. Control-plane callers
/// must authorize both identities again before execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionDestruction {
    pub operation_id: String,
    pub requester_key_id: String,
    pub approver_key_id: Option<String>,
    pub retention_clearance_id: String,
    pub requested_at: Timestamp,
    pub destroy_at: Timestamp,
    pub expected_revision: u64,
    pub scheduled_revision: u64,
    pub status: VersionDestructionStatus,
    pub result_revision: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionDestructionStatus {
    AwaitingApproval,
    Approved,
    Restored,
    Destroyed,
}

/// Complete metadata for a managed key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement: Option<crate::retirement::KeyRetirement>,
    /// Unique identifier.
    pub id: KeyId,
    /// Human-readable name.
    pub name: String,
    /// Position in hierarchy.
    pub key_type: KeyType,
    /// Current lifecycle state.
    pub state: KeyState,
    /// Associated policy (if any).
    pub policy_id: Option<PolicyId>,
    /// Parent key in the hierarchy (None for root).
    pub parent_id: Option<KeyId>,
    /// When this key was first created.
    pub created_at: Timestamp,
    /// When the state last changed.
    pub updated_at: Timestamp,
    /// When the key was activated.
    pub activated_at: Option<Timestamp>,
    /// When the key was rotated (entered ROTATED state).
    pub rotated_at: Option<Timestamp>,
    /// When the key was revoked.
    pub revoked_at: Option<Timestamp>,
    /// When the key was destroyed.
    pub destroyed_at: Option<Timestamp>,
    /// All versions (current + historical).
    pub versions: Vec<KeyVersion>,
    /// Selected primary version number (not necessarily the newest).
    pub current_version: u32,
    /// Optimistic revision for primary, version enablement, rotation and schedule registration.
    /// Legacy files start at zero.
    #[serde(default)]
    pub primary_revision: u64,
    /// Only the latest schedule is retained. Registration consumes a primary revision.
    #[serde(default)]
    pub rotation_schedule: Option<ScheduledRotation>,
    /// Latest destruction request per version; absent in legacy metadata.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub destruction_schedules: std::collections::BTreeMap<u32, VersionDestruction>,
    /// Number of times this key has been used for encryption.
    pub usage_count: u64,
    /// Arbitrary metadata tags.
    pub tags: std::collections::HashMap<String, String>,
}

impl KeyMetadata {
    /// Get the selected primary version.
    pub fn current_key_version(&self) -> Option<&KeyVersion> {
        self.versions
            .iter()
            .find(|v| v.version == self.current_version)
    }

    /// Get a specific version by number.
    pub fn get_version(&self, version: u32) -> Option<&KeyVersion> {
        self.versions.iter().find(|v| v.version == version)
    }

    /// Duration since activation (if activated).
    pub fn age(&self) -> Option<jiff::SignedDuration> {
        self.activated_at
            .map(|a| Timestamp::now().duration_since(a))
    }

    /// The formal V3 role of this key in the hierarchy.
    pub fn role(&self) -> crate::hierarchy::KeyRole {
        crate::hierarchy::KeyRole::from(self.key_type)
    }
}

impl KeyType {
    pub fn mldsa_algorithm(self) -> Option<citadel_signer::dsa::Algorithm> {
        match self {
            Self::Signing => Some(citadel_signer::dsa::Algorithm::MlDsa65),
            Self::MlDsa87 => Some(citadel_signer::dsa::Algorithm::MlDsa87),
            _ => None,
        }
    }
}
