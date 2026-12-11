//! Opt-in pure SLH-DSA-SHA2-128s, fixed empty context and bounded original messages.
use crate::SignError;
use pkcs8::{DecodePublicKey, EncodePublicKey};
use rand_core::RngCore;
use rand_slh::{rngs::StdRng, SeedableRng};
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

pub const ALGORITHM: &str = "slh-dsa-sha2-128s";
pub const MAX_MESSAGE_BYTES: usize = 65_536;
pub const PRIVATE_BYTES: usize = 64;
pub const PUBLIC_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 7_856;

pub fn generate() -> Result<Zeroizing<Vec<u8>>, SignError> {
    // Fallible OS entropy is acquired before invoking the provider's infallible RNG API.
    let mut seed = Zeroizing::new([0u8; 32]);
    rand_core::OsRng
        .try_fill_bytes(&mut *seed)
        .map_err(|_| SignError("SLH key entropy unavailable".into()))?;
    let mut rng = StdRng::from_seed(*seed);
    let key = SigningKey::<Sha2_128s>::new(&mut rng);
    let encoded = Zeroizing::new(key.to_bytes());
    Ok(Zeroizing::new(encoded.to_vec()))
}

fn private(bytes: &[u8]) -> Result<SigningKey<Sha2_128s>, SignError> {
    SigningKey::try_from(bytes).map_err(|_| SignError("invalid SLH private key".into()))
}

pub fn public_key_der(secret: &[u8]) -> Result<Vec<u8>, SignError> {
    let key = private(secret)?;
    let public: &VerifyingKey<Sha2_128s> = key.as_ref();
    public
        .to_public_key_der()
        .map(|doc| doc.as_bytes().to_vec())
        .map_err(|_| SignError("SLH public encoding failed".into()))
}

pub fn raw_public_key(der: &[u8]) -> Result<[u8; PUBLIC_BYTES], SignError> {
    let key = VerifyingKey::<Sha2_128s>::from_public_key_der(der)
        .map_err(|_| SignError("invalid SLH public key".into()))?;
    key.to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| SignError("incorrect SLH public length".into()))
}

pub fn sign_message(secret: &[u8], message: &[u8]) -> Result<Vec<u8>, SignError> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(SignError("SLH message exceeds limit".into()));
    }
    let key = private(secret)?;
    let mut randomizer = Zeroizing::new([0u8; 16]);
    rand_core::OsRng
        .try_fill_bytes(&mut *randomizer)
        .map_err(|_| SignError("SLH signing entropy unavailable".into()))?;
    let signature = key
        .try_sign_with_context(message, &[], Some(&*randomizer))
        .map_err(|_| SignError("SLH signing failed".into()))?;
    // Verify before publication, including the public root serialized in native key material.
    let public: &VerifyingKey<Sha2_128s> = key.as_ref();
    public
        .try_verify_with_context(message, &[], &signature)
        .map_err(|_| SignError("SLH signature self-check failed".into()))?;
    Ok(signature.to_vec())
}

pub fn verify_message(der: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, SignError> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(SignError("SLH message exceeds limit".into()));
    }
    let key = VerifyingKey::<Sha2_128s>::from_public_key_der(der)
        .map_err(|_| SignError("invalid SLH public key".into()))?;
    let Ok(signature) = Signature::<Sha2_128s>::try_from(signature) else {
        return Ok(false);
    };
    Ok(key
        .try_verify_with_context(message, &[], &signature)
        .is_ok())
}
