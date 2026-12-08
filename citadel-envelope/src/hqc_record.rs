//! Experimental X-Wing and HQC-1 v5.1 record-key wrapping.
//! The caller must authorize and pin both provider versions and supply authenticated
//! application context. This module exposes no provider selection or wire parser.
use crate::{
    error::{DecryptionError, EncodingError},
    record_aead,
};
use alloc::vec::Vec;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

const LABEL: &[u8] = b"citadel-lab/X-Wing+HQC-1-v5.1/SHA3-256/01";

/// Public values for the two authorized component versions, in fixed suite order.
pub struct Transcript<'a> {
    pub xwing_ciphertext: &'a [u8; 1120],
    pub hqc_ciphertext: &'a [u8; 4433],
    pub xwing_public_key: &'a [u8; 1216],
    pub hqc_public_key: &'a [u8; 2241],
}

impl Transcript<'_> {
    fn wrapping_key(&self, xwing: &[u8; 32], hqc: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        // Fixed lengths make the seven fields unambiguous (SP 800-227, eq. 15).
        let mut hash = Sha3_256::new();
        hash.update(xwing);
        hash.update(hqc);
        hash.update(self.xwing_ciphertext);
        hash.update(self.hqc_ciphertext);
        hash.update(self.xwing_public_key);
        hash.update(self.hqc_public_key);
        hash.update(LABEL);
        Zeroizing::new(hash.finalize().into())
    }

    pub fn wrap(
        &self,
        xwing: &[u8; 32],
        hqc: &[u8; 32],
        data_key: &[u8; 32],
        context: &[u8],
    ) -> Result<Vec<u8>, EncodingError> {
        record_aead::seal(&self.wrapping_key(xwing, hqc), data_key, context)
    }

    pub fn unwrap(
        &self,
        xwing: &[u8; 32],
        hqc: &[u8; 32],
        wrapped: &[u8],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, DecryptionError> {
        // 12-byte nonce, 32-byte data key, 16-byte tag.
        if wrapped.len() != 60 {
            return Err(DecryptionError);
        }
        let bytes = Zeroizing::new(record_aead::open(
            &self.wrapping_key(xwing, hqc),
            wrapped,
            context,
        )?);
        Ok(Zeroizing::new(
            bytes[..].try_into().map_err(|_| DecryptionError)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn python_fixture_and_native_round_trip() {
        let mut t = Transcript {
            xwing_ciphertext: &[3; 1120],
            hqc_ciphertext: &[4; 4433],
            xwing_public_key: &[5; 1216],
            hqc_public_key: &[6; 2241],
        };
        let fixture = hex::decode("000102030405060708090a0b0140fbec62de5feac550db6d1414842861c4f10561f47a2681fa534d2a761ec5ab568cdd7ed71c73b28de28ce98361ca").unwrap();
        let aad = b"invoice-12";
        assert_eq!(
            *t.unwrap(&[1; 32], &[2; 32], &fixture, aad).unwrap(),
            [7; 32]
        );
        let fresh = t.wrap(&[1; 32], &[2; 32], &[8; 32], aad).unwrap();
        assert_eq!(*t.unwrap(&[1; 32], &[2; 32], &fresh, aad).unwrap(), [8; 32]);
        assert!(t.unwrap(&[0; 32], &[2; 32], &fixture, aad).is_err());
        assert!(t.unwrap(&[1; 32], &[0; 32], &fixture, aad).is_err());
        assert!(t
            .unwrap(&[1; 32], &[2; 32], &fixture, b"invoice-13")
            .is_err());
        assert!(t.unwrap(&[1; 32], &[2; 32], &fixture[..59], aad).is_err());
        t.hqc_public_key = &[5; 2241];
        assert!(t.unwrap(&[1; 32], &[2; 32], &fixture, aad).is_err());
    }
}
