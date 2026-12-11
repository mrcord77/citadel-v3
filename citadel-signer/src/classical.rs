//! Classical ECDSA prehash signing for explicitly selected software key purposes.
use crate::SignError;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::pkcs8::EncodePublicKey;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    P256Sha256,
    P384Sha384,
    Secp256k1Sha256,
}

impl Algorithm {
    pub fn id(self) -> &'static str {
        match self {
            Self::P256Sha256 => "ec-sign-p256-sha256",
            Self::P384Sha384 => "ec-sign-p384-sha384",
            Self::Secp256k1Sha256 => "ec-sign-secp256k1-sha256",
        }
    }

    pub fn digest_bytes(self) -> usize {
        match self {
            Self::P256Sha256 | Self::Secp256k1Sha256 => 32,
            Self::P384Sha384 => 48,
        }
    }

    pub fn valid_public_der(self, der: &[u8]) -> bool {
        use p256::pkcs8::DecodePublicKey;
        match self {
            Self::P256Sha256 => p256::PublicKey::from_public_key_der(der).is_ok(),
            Self::P384Sha384 => p384::PublicKey::from_public_key_der(der).is_ok(),
            Self::Secp256k1Sha256 => k256::PublicKey::from_public_key_der(der).is_ok(),
        }
    }

    pub fn generate(self) -> Result<zeroize::Zeroizing<Vec<u8>>, SignError> {
        use p256::elliptic_curve::Generate;
        use zeroize::Zeroizing;
        let bytes = match self {
            Self::P256Sha256 => Zeroizing::new(
                p256::SecretKey::try_generate()
                    .map_err(|_| SignError("key generation failed".into()))?
                    .to_bytes(),
            )
            .to_vec(),
            Self::Secp256k1Sha256 => Zeroizing::new(
                k256::SecretKey::try_generate()
                    .map_err(|_| SignError("key generation failed".into()))?
                    .to_bytes(),
            )
            .to_vec(),
            Self::P384Sha384 => Zeroizing::new(
                p384::SecretKey::try_generate()
                    .map_err(|_| SignError("key generation failed".into()))?
                    .to_bytes(),
            )
            .to_vec(),
        };
        Ok(Zeroizing::new(bytes))
    }

    /// Sign a digest supplied by the caller and return an ASN.1 DER signature.
    pub fn sign_digest(self, private: &[u8], digest: &[u8]) -> Result<Vec<u8>, SignError> {
        let required = self.digest_bytes();
        if digest.len() != required || private.len() != required {
            return Err(SignError("incorrect ECDSA digest or scalar length".into()));
        }
        match self {
            Self::P256Sha256 => {
                let key = p256::ecdsa::SigningKey::from_slice(private)
                    .map_err(|_| SignError("invalid P-256 scalar".into()))?;
                let signature: p256::ecdsa::Signature = key
                    .sign_prehash(digest)
                    .map_err(|_| SignError("P-256 signing failed".into()))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            Self::Secp256k1Sha256 => {
                let key = k256::ecdsa::SigningKey::from_slice(private)
                    .map_err(|_| SignError("invalid secp256k1 scalar".into()))?;
                let signature: k256::ecdsa::Signature = key
                    .sign_prehash(digest)
                    .map_err(|_| SignError("secp256k1 signing failed".into()))?;
                // The profile requires the unique low-S form accepted by Google KMS.
                Ok(signature.normalize_s().to_der().as_bytes().to_vec())
            }
            Self::P384Sha384 => {
                let key = p384::ecdsa::SigningKey::from_slice(private)
                    .map_err(|_| SignError("invalid P-384 scalar".into()))?;
                let signature: p384::ecdsa::Signature = key
                    .sign_prehash(digest)
                    .map_err(|_| SignError("P-384 signing failed".into()))?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
        }
    }

    /// Return a standard SubjectPublicKeyInfo for independent verification.
    pub fn public_key_der(self, private: &[u8]) -> Result<Vec<u8>, SignError> {
        let encoded = match self {
            Self::P256Sha256 => p256::SecretKey::from_slice(private)
                .map_err(|_| SignError("invalid P-256 scalar".into()))?
                .public_key()
                .to_public_key_der(),
            Self::Secp256k1Sha256 => k256::SecretKey::from_slice(private)
                .map_err(|_| SignError("invalid secp256k1 scalar".into()))?
                .public_key()
                .to_public_key_der(),
            Self::P384Sha384 => p384::SecretKey::from_slice(private)
                .map_err(|_| SignError("invalid P-384 scalar".into()))?
                .public_key()
                .to_public_key_der(),
        };
        encoded
            .map(|doc| doc.as_bytes().to_vec())
            .map_err(|_| SignError("ECDSA public key encoding failed".into()))
    }
}
