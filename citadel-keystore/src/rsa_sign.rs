//! Software RSA-3072 prehash signing with immutable padding profiles.
use super::*;
use aws_lc_rs::digest::{Digest, SHA256};
use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::signature::{KeyPair, RsaEncoding, RsaKeyPair, RSA_PKCS1_SHA256, RSA_PSS_SHA256};

static SIGNING_JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Pss3072Sha256,
    Pkcs13072Sha256,
}
impl Algorithm {
    pub fn id(self) -> &'static str {
        match self {
            Self::Pss3072Sha256 => "rsa-sign-pss-3072-sha256",
            Self::Pkcs13072Sha256 => "rsa-sign-pkcs1-3072-sha256",
        }
    }

    pub async fn sign_digest(
        self,
        private: &[u8],
        digest: &[u8],
        public_key_hex: &str,
    ) -> Result<Vec<u8>, SignError> {
        if digest.len() != 32 || private.len() > 8192 {
            return Err(SignError("incorrect RSA digest length".into()));
        }
        let permit = SIGNING_JOBS
            .acquire()
            .await
            .map_err(|_| SignError("RSA signing unavailable".into()))?;
        let private = Zeroizing::new(private.to_vec());
        let public_key_hex = public_key_hex.to_owned();
        let digest: [u8; 32] = digest
            .try_into()
            .map_err(|_| SignError("incorrect RSA digest length".into()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let key = RsaKeyPair::from_pkcs8(&private)
                .map_err(|_| SignError("invalid RSA signing key".into()))?;
            if key.public_modulus_len() != 384 {
                return Err(SignError("incorrect RSA signing modulus".into()));
            }
            let public: PublicKeyX509Der = key
                .public_key()
                .as_der()
                .map_err(|_| SignError("RSA public encoding failed".into()))?;
            if !super::rsa_oaep::valid_public_der(public.as_ref())
                || hex::encode(public.as_ref()) != public_key_hex
            {
                return Err(SignError("RSA key metadata mismatch".into()));
            }
            let padding: &'static dyn RsaEncoding = match self {
                Self::Pss3072Sha256 => &RSA_PSS_SHA256,
                Self::Pkcs13072Sha256 => &RSA_PKCS1_SHA256,
            };
            let digest = Digest::import_less_safe(&digest, &SHA256)
                .map_err(|_| SignError("incorrect RSA digest".into()))?;
            let mut signature = vec![0u8; 384];
            key.sign_digest(padding, &digest, &mut signature)
                .map_err(|_| SignError("RSA signing failed".into()))?;
            Ok(signature)
        })
        .await
        .map_err(|_| SignError("RSA signing worker failed".into()))?
    }
}

impl KeyType {
    pub fn rsa_sign_algorithm(self) -> Option<Algorithm> {
        match self {
            Self::RsaPss3072Sha256 => Some(Algorithm::Pss3072Sha256),
            Self::RsaPkcs13072Sha256 => Some(Algorithm::Pkcs13072Sha256),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest as _;

    #[tokio::test]
    async fn cavp_sha256_pkcs1_signatures_match_exactly() {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../tests/fixtures/rsa3072-sha256-cavp.json"))
                .unwrap();
        let mut count = 0;
        for vector in vectors.iter().filter(|v| v["profile"] == "pkcs1") {
            let private = hex::decode(vector["pkcs8_hex"].as_str().unwrap()).unwrap();
            let message = hex::decode(vector["message_hex"].as_str().unwrap()).unwrap();
            let signature = Algorithm::Pkcs13072Sha256
                .sign_digest(
                    &private,
                    &sha2::Sha256::digest(&message),
                    vector["public_der_hex"].as_str().unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                hex::encode(signature),
                vector["signature_hex"].as_str().unwrap()
            );
            count += 1;
        }
        assert_eq!(count, 10);
    }
    #[tokio::test]
    async fn rsa_signature_rejects_mismatched_metadata_and_digest() {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../tests/fixtures/rsa3072-sha256-cavp.json"))
                .unwrap();
        let private = hex::decode(vectors[0]["pkcs8_hex"].as_str().unwrap()).unwrap();
        let public = vectors[0]["public_der_hex"].as_str().unwrap();
        for algorithm in [Algorithm::Pkcs13072Sha256, Algorithm::Pss3072Sha256] {
            assert!(algorithm
                .sign_digest(&private, &[0; 32], "00")
                .await
                .is_err());
            assert!(algorithm
                .sign_digest(&private, &[0; 31], public)
                .await
                .is_err());
            assert!(algorithm
                .sign_digest(&private, &[0; 33], public)
                .await
                .is_err());
        }
    }
}
