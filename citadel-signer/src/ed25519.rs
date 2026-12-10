//! Pure Ed25519 signatures over the original message, with no external prehash.
use crate::SignError;
use ed25519_dalek::pkcs8::{DecodePublicKey, EncodePublicKey};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand_core::RngCore;
use zeroize::Zeroizing;

pub const MAX_MESSAGE_BYTES: usize = 65_536;

pub fn generate_seed() -> Result<Zeroizing<Vec<u8>>, SignError> {
    let mut seed = Zeroizing::new(vec![0u8; 32]);
    rand_core::OsRng
        .try_fill_bytes(&mut seed)
        .map_err(|_| SignError("Ed25519 key generation failed".into()))?;
    Ok(seed)
}

fn signing_key(seed: &[u8]) -> Result<SigningKey, SignError> {
    let seed: &[u8; 32] = seed
        .try_into()
        .map_err(|_| SignError("incorrect Ed25519 seed length".into()))?;
    Ok(SigningKey::from_bytes(seed))
}

pub fn sign_message(seed: &[u8], message: &[u8]) -> Result<Vec<u8>, SignError> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(SignError("Ed25519 message exceeds limit".into()));
    }
    Ok(signing_key(seed)?.sign(message).to_bytes().to_vec())
}

pub fn public_key_der(seed: &[u8]) -> Result<Vec<u8>, SignError> {
    signing_key(seed)?
        .verifying_key()
        .to_public_key_der()
        .map(|doc| doc.as_bytes().to_vec())
        .map_err(|_| SignError("Ed25519 public key encoding failed".into()))
}

pub fn raw_public_key(der: &[u8]) -> Result<[u8; 32], SignError> {
    let key = VerifyingKey::from_public_key_der(der)
        .map_err(|_| SignError("invalid Ed25519 public key".into()))?;
    if key.is_weak() {
        return Err(SignError("weak Ed25519 public key".into()));
    }
    Ok(key.to_bytes())
}
