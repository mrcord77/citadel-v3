// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! # citadel-signer
//!
//! ML-DSA-65 (NIST FIPS 204) signing primitives and the Citadel Native Assertion
//! format for Citadel V3.
//!
//! ## Modules
//!
//! - [`dsa`] — low-level ML-DSA-65 primitives on raw bytes (generate, sign, verify)
//! - [`assertion`] — Citadel Native Assertion format (JWT replacement)
//! - [`wire`] — ML-DSA-65 wire format constants
//! - [`error`] — error types
//!
//! ## Quick start — Production path (Citadel server)
//!
//! The recommended production path uses `build_unsigned` + Citadel keystore signing.
//! The signing key is Citadel-managed, audited, and never held as raw bytes in the caller:
//!
//! ```rust
//! use citadel_signer::assertion::CitadelAssertion;
//! use serde_json::json;
//!
//! // 1. Build unsigned assertion (no seed required)
//! let assertion = CitadelAssertion::build_unsigned(
//!     "my-signing-key-id", 1, json!({"sub": "user123"}), 3600,
//!     None, None, None,
//! ).unwrap();
//!
//! // 2. Get canonical bytes to sign
//! let canonical = assertion.canonical_signing_input().unwrap();
//!
//! assert!(assertion.signature_hex.is_empty());
//! assert_eq!(canonical, assertion.canonical_signing_input().unwrap());
//! ```
//!
//! Pass these canonical bytes to the authorized keystore signing operation, store its signature
//! in `signature_hex`, then verify the assertion with the public key for that signing version.
//!
//! ## Low-level / offline path (raw seed)
//!
//! `CitadelAssertionIssuer` signs directly from a raw ML-DSA-65 seed byte vector.
//! Use this ONLY for offline tools, test fixtures, and migration utilities where
//! Citadel key management is unavailable. **Do not use in production server code.**
//!
//! ```rust
//! use citadel_signer::{dsa, assertion::CitadelAssertionIssuer};
//! use serde_json::json;
//!
//! let (vk_bytes, seed) = dsa::generate_keypair().unwrap();
//! let issuer = CitadelAssertionIssuer::new("key-id-1", 1, seed.to_vec());
//! let assertion = issuer.issue(json!({"sub": "user123"}), 3600).unwrap();
//! let claims = assertion.verify(&vk_bytes).unwrap();
//! assert_eq!(claims.public_claims["sub"], "user123");
//! assert_eq!(claims.signing_key_id, "key-id-1");
//! ```

pub mod assertion;
#[cfg(feature = "classical-signing")]
pub mod classical;
pub mod dsa;
#[cfg(feature = "classical-signing")]
pub mod ed25519;
pub mod error;
#[cfg(feature = "slh-signing")]
pub mod slh;
pub mod wire;

// Convenient re-exports
pub use assertion::{CitadelAssertion, CitadelAssertionIssuer, VerifiedClaims};
pub use dsa::{generate_keypair, sign_message, verify_message, verifying_key_from_seed};
pub use error::{AssertionError, SignError, VerifyError};
pub use wire::{CNA_VERSION, MLDSA65_SEED_BYTES, MLDSA65_SIG_BYTES, MLDSA65_VK_BYTES};
pub mod custody;
pub mod release_request;
