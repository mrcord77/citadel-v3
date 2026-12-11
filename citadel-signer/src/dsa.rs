// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Pure deterministic ML-DSA with an empty context and compact 32-byte seeds.
//! The original functions retain their ML-DSA-65 behavior.

use crate::error::{SignError, VerifyError};
use crate::wire::{
    MLDSA65_SEED_BYTES, MLDSA65_SIG_BYTES, MLDSA65_VK_BYTES, MLDSA87_SIG_BYTES, MLDSA87_VK_BYTES,
};
use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{KeyGen, MlDsa65, MlDsa87, MlDsaParams, Signature as MlDsaSignature};
use rand_core::RngCore;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    MlDsa65,
    MlDsa87,
}

impl Algorithm {
    pub fn id(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }
    pub fn public_key_bytes(self) -> usize {
        match self {
            Self::MlDsa65 => MLDSA65_VK_BYTES,
            Self::MlDsa87 => MLDSA87_VK_BYTES,
        }
    }
    pub fn signature_bytes(self) -> usize {
        match self {
            Self::MlDsa65 => MLDSA65_SIG_BYTES,
            Self::MlDsa87 => MLDSA87_SIG_BYTES,
        }
    }
    pub fn generate_keypair(self) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), SignError> {
        let mut seed = Zeroizing::new([0; 32]);
        rand_core::OsRng.fill_bytes(seed.as_mut());
        Ok((self.verifying_key_from_seed(seed.as_ref())?, seed))
    }
    pub fn verifying_key_from_seed(self, seed: &[u8]) -> Result<Vec<u8>, SignError> {
        match self {
            Self::MlDsa65 => Ok(signing_key::<MlDsa65>(seed)?
                .verifying_key()
                .encode()
                .as_slice()
                .to_vec()),
            Self::MlDsa87 => Ok(signing_key::<MlDsa87>(seed)?
                .verifying_key()
                .encode()
                .as_slice()
                .to_vec()),
        }
    }
    pub fn sign_message(self, seed: &[u8], message: &[u8]) -> Result<Vec<u8>, SignError> {
        match self {
            Self::MlDsa65 => sign_for::<MlDsa65>(seed, message, None),
            Self::MlDsa87 => sign_for::<MlDsa87>(seed, message, None),
        }
    }
    /// Bind the stored public metadata to the same expanded key used for signing.
    /// The expected public key is public information, not secret key material.
    pub fn sign_message_checked(
        self,
        seed: &[u8],
        message: &[u8],
        expected_public: &[u8],
    ) -> Result<Vec<u8>, SignError> {
        if expected_public.len() != self.public_key_bytes() {
            return Err(SignError("signing public metadata inconsistent".into()));
        }
        match self {
            Self::MlDsa65 => sign_for::<MlDsa65>(seed, message, Some(expected_public)),
            Self::MlDsa87 => sign_for::<MlDsa87>(seed, message, Some(expected_public)),
        }
    }
    pub fn verify_message(
        self,
        public: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, VerifyError> {
        if public.len() != self.public_key_bytes() {
            return Err(VerifyError(format!(
                "verifying key must be {} bytes, got {}",
                self.public_key_bytes(),
                public.len()
            )));
        }
        if signature.len() != self.signature_bytes() {
            return Err(VerifyError(format!(
                "signature must be {} bytes, got {}",
                self.signature_bytes(),
                signature.len()
            )));
        }
        match self {
            Self::MlDsa65 => verify_for::<MlDsa65>(public, message, signature),
            Self::MlDsa87 => verify_for::<MlDsa87>(public, message, signature),
        }
    }
    pub fn public_key_spki_der(self, public: &[u8]) -> Result<Vec<u8>, VerifyError> {
        match self {
            Self::MlDsa65 => public_der_for::<MlDsa65>(public),
            Self::MlDsa87 => public_der_for::<MlDsa87>(public),
        }
    }
}

fn signing_key<P: MlDsaParams>(seed: &[u8]) -> Result<ml_dsa::SigningKey<P>, SignError> {
    if seed.len() != MLDSA65_SEED_BYTES {
        return Err(SignError(format!(
            "seed must be {} bytes, got {}",
            MLDSA65_SEED_BYTES,
            seed.len()
        )));
    }
    let seed = Zeroizing::new(
        ml_dsa::Seed::try_from(seed).map_err(|_| SignError("seed construction failed".into()))?,
    );
    Ok(P::from_seed(&seed))
}
fn decode_public_key<P: MlDsaParams>(bytes: &[u8]) -> Result<ml_dsa::VerifyingKey<P>, VerifyError> {
    let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(bytes)
        .map_err(|_| VerifyError("verifying key decode failed".into()))?;
    Ok(ml_dsa::VerifyingKey::<P>::decode(&encoded))
}
fn public_der_for<P>(bytes: &[u8]) -> Result<Vec<u8>, VerifyError>
where
    P: MlDsaParams
        + ml_dsa::pkcs8::spki::AssociatedAlgorithmIdentifier<
            Params = ml_dsa::pkcs8::der::AnyRef<'static>,
        >,
{
    use ml_dsa::pkcs8::EncodePublicKey;
    decode_public_key::<P>(bytes)?
        .to_public_key_der()
        .map(|document| document.as_bytes().to_vec())
        .map_err(|_| VerifyError("public key DER encoding failed".into()))
}
fn sign_for<P: MlDsaParams>(
    seed: &[u8],
    message: &[u8],
    expected_public: Option<&[u8]>,
) -> Result<Vec<u8>, SignError> {
    let key = signing_key::<P>(seed)?;
    if expected_public.is_some_and(|expected| key.verifying_key().encode().as_slice() != expected) {
        return Err(SignError("signing public metadata inconsistent".into()));
    }
    let signature: MlDsaSignature<P> = key
        .try_sign(message)
        .map_err(|error| SignError(format!("ML-DSA sign: {error}")))?;
    Ok(signature.encode().as_slice().to_vec())
}
fn verify_for<P: MlDsaParams>(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, VerifyError> {
    let key = decode_public_key::<P>(public)?;
    let encoded = ml_dsa::EncodedSignature::<P>::try_from(signature)
        .map_err(|_| VerifyError("signature decode failed".into()))?;
    let signature = MlDsaSignature::<P>::decode(&encoded)
        .ok_or_else(|| VerifyError("signature malformed".into()))?;
    Ok(key.verify(message, &signature).is_ok())
}

/// Encode the default ML-DSA-65 public key using RFC 9881 SPKI.
pub fn public_key_spki_der(bytes: &[u8]) -> Result<Vec<u8>, VerifyError> {
    Algorithm::MlDsa65.public_key_spki_der(bytes)
}
/// Generate the default ML-DSA-65 public key and compact seed.
pub fn generate_keypair() -> Result<(Vec<u8>, Zeroizing<[u8; MLDSA65_SEED_BYTES]>), SignError> {
    Algorithm::MlDsa65.generate_keypair()
}
/// Derive the default ML-DSA-65 public key from a seed.
pub fn verifying_key_from_seed(seed: &[u8]) -> Result<Vec<u8>, SignError> {
    Algorithm::MlDsa65.verifying_key_from_seed(seed)
}
/// Sign exact message bytes using ML-DSA-65 with an empty context.
pub fn sign_message(seed: &[u8], message: &[u8]) -> Result<Vec<u8>, SignError> {
    Algorithm::MlDsa65.sign_message(seed, message)
}
/// Verify the default pure ML-DSA-65 signature.
pub fn verify_message(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, VerifyError> {
    Algorithm::MlDsa65.verify_message(public, message, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_sizes_match_fips204() {
        // ML-DSA-65: vk=1952, sk(seed)=32, sig=3309
        // FIPS 204 §7 confirmed from ml-dsa source test output_sizes
        assert_eq!(MLDSA65_VK_BYTES, 1952);
        assert_eq!(MLDSA65_SEED_BYTES, 32);
        assert_eq!(MLDSA65_SIG_BYTES, 3309);
    }

    #[test]
    fn test_generate_keypair_sizes() {
        let (vk, seed) = generate_keypair().expect("keygen");
        assert_eq!(
            vk.len(),
            MLDSA65_VK_BYTES,
            "verifying key must be 1952 bytes"
        );
        assert_eq!(seed.len(), MLDSA65_SEED_BYTES, "seed must be 32 bytes");
    }

    #[test]
    fn test_sign_verify_roundtrip() {
        let (vk, seed) = generate_keypair().expect("keygen");
        let message = b"citadel-signer test message for ML-DSA-65";

        let sig = sign_message(seed.as_slice(), message).expect("sign");
        assert_eq!(sig.len(), MLDSA65_SIG_BYTES, "signature must be 3309 bytes");

        let valid = verify_message(&vk, message, &sig).expect("verify");
        assert!(valid, "signature must verify");
    }

    #[test]
    fn test_tampered_message_rejected() {
        let (vk, seed) = generate_keypair().expect("keygen");
        let message = b"original message";
        let tampered = b"tampered message";

        let sig = sign_message(seed.as_slice(), message).expect("sign");
        let valid = verify_message(&vk, tampered, &sig).expect("verify");
        assert!(!valid, "tampered message must not verify");
    }

    #[test]
    fn test_wrong_key_rejected() {
        let (_, seed1) = generate_keypair().expect("keygen1");
        let (vk2, _) = generate_keypair().expect("keygen2");
        let message = b"test message";

        let sig = sign_message(seed1.as_slice(), message).expect("sign");
        let valid = verify_message(&vk2, message, &sig).expect("verify");
        assert!(!valid, "wrong key must not verify");
    }

    #[test]
    fn test_tampered_signature_rejected() {
        let (vk, seed) = generate_keypair().expect("keygen");
        let message = b"test message";
        let mut sig = sign_message(seed.as_slice(), message).expect("sign");

        // Flip a byte in the middle of the signature
        sig[1500] ^= 0xFF;

        // May return Ok(false) or Err (malformed) — both are correct rejections
        let result = verify_message(&vk, message, &sig);
        if let Ok(valid) = result {
            assert!(!valid, "tampered signature must not verify");
        }
    }

    #[test]
    fn test_verifying_key_from_seed() {
        let (vk, seed) = generate_keypair().expect("keygen");
        let vk2 = verifying_key_from_seed(seed.as_slice()).expect("reconstruct vk");
        assert_eq!(
            vk, vk2,
            "verifying key must be deterministically derived from seed"
        );
    }

    #[test]
    fn test_wrong_seed_size_rejected() {
        let bad_seed = vec![0u8; 16]; // Wrong size
        assert!(sign_message(&bad_seed, b"test").is_err());
    }

    #[test]
    fn test_wrong_vk_size_rejected() {
        let bad_vk = vec![0u8; 100]; // Wrong size
        let bad_sig = vec![0u8; MLDSA65_SIG_BYTES];
        assert!(verify_message(&bad_vk, b"test", &bad_sig).is_err());
    }
}

#[cfg(test)]
mod public_acvp {
    use super::*;
    #[allow(deprecated)]
    fn keygen<P: MlDsaParams>(case: &serde_json::Value) {
        let seed = hex::decode(case["seed"].as_str().unwrap()).unwrap();
        let key = signing_key::<P>(&seed).unwrap();
        assert_eq!(
            hex::encode(key.verifying_key().encode()),
            case["pk"].as_str().unwrap().to_ascii_lowercase(),
            "tc={}",
            case["tcId"]
        );
        assert_eq!(
            hex::encode(key.signing_key().to_expanded()),
            case["sk"].as_str().unwrap().to_ascii_lowercase(),
            "tc={}",
            case["tcId"]
        );
    }
    #[allow(deprecated)]
    fn exact_signature<P: MlDsaParams>(case: &serde_json::Value) {
        let bytes = hex::decode(case["sk"].as_str().unwrap()).unwrap();
        let encoded = ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(bytes.as_slice()).unwrap();
        let key = ml_dsa::ExpandedSigningKey::<P>::from_expanded(&encoded);
        let message = hex::decode(case["message"].as_str().unwrap()).unwrap();
        assert_eq!(
            hex::encode(key.sign_deterministic(&message, &[]).unwrap().encode()),
            case["signature"].as_str().unwrap().to_ascii_lowercase(),
            "tc={}",
            case["tcId"]
        );
    }
    #[test]
    fn public_nist_acvp_65_and_87_parameters() {
        let data: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/mldsa-public-acvp.json")).unwrap();
        let keys = data["keygen"].as_array().unwrap();
        assert_eq!(keys.len(), 50);
        for case in keys {
            match case["parameter_set"].as_str().unwrap() {
                "ML-DSA-65" => keygen::<MlDsa65>(case),
                "ML-DSA-87" => keygen::<MlDsa87>(case),
                _ => panic!("unsupported fixture"),
            }
        }
        let signatures = data["signatures"].as_array().unwrap();
        assert_eq!(signatures.len(), 4);
        for case in signatures {
            let algorithm = match case["parameter_set"].as_str().unwrap() {
                "ML-DSA-65" => Algorithm::MlDsa65,
                "ML-DSA-87" => Algorithm::MlDsa87,
                _ => panic!("unsupported fixture"),
            };
            let public = hex::decode(case["pk"].as_str().unwrap()).unwrap();
            let message = hex::decode(case["message"].as_str().unwrap()).unwrap();
            let mut signature = hex::decode(case["signature"].as_str().unwrap()).unwrap();
            assert!(
                algorithm
                    .verify_message(&public, &message, &signature)
                    .unwrap(),
                "tc={}",
                case["tcId"]
            );
            signature[0] ^= 1;
            assert!(!algorithm
                .verify_message(&public, &message, &signature)
                .unwrap());
            if case["deterministic"] == true {
                match algorithm {
                    Algorithm::MlDsa65 => exact_signature::<MlDsa65>(case),
                    Algorithm::MlDsa87 => exact_signature::<MlDsa87>(case),
                }
            }
        }
    }
}
