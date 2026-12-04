//! Fixed-size bindings to the pinned portable mlkem-native C implementation.
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

#[derive(Debug)]
pub struct ProviderError;

macro_rules! parameter_set {
    ($module:ident, $prefix:literal, $pk:literal, $sk:literal, $ct:literal) => {
        pub mod $module {
            use super::*;

            extern "C" {
                #[link_name = concat!($prefix, "_keypair_derand")]
                fn keypair_derand(pk: *mut u8, sk: *mut u8, seed: *const u8) -> i32;
                #[link_name = concat!($prefix, "_enc_derand")]
                fn enc_derand(ct: *mut u8, ss: *mut u8, pk: *const u8, coins: *const u8) -> i32;
                #[link_name = concat!($prefix, "_dec")]
                fn dec(ss: *mut u8, ct: *const u8, sk: *const u8) -> i32;
            }

            pub fn keypair(
                seed: &[u8; 64],
            ) -> Result<([u8; $pk], Zeroizing<[u8; $sk]>), ProviderError> {
                let mut pk = [0; $pk];
                let mut sk = Zeroizing::new([0; $sk]);
                // SAFETY: distinct buffers match the parameter set and live through the call.
                let rc = unsafe { keypair_derand(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
                if rc != 0 {
                    return Err(ProviderError);
                }
                Ok((pk, sk))
            }

            pub fn encapsulate(
                pk: &[u8; $pk],
            ) -> Result<([u8; $ct], Zeroizing<[u8; 32]>), ProviderError> {
                let mut coins = Zeroizing::new([0; 32]);
                OsRng
                    .try_fill_bytes(&mut coins[..])
                    .map_err(|_| ProviderError)?;
                let mut ct = [0; $ct];
                let mut ss = Zeroizing::new([0; 32]);
                // SAFETY: all four buffers are distinct and have their required lengths.
                let rc = unsafe {
                    enc_derand(
                        ct.as_mut_ptr(),
                        ss.as_mut_ptr(),
                        pk.as_ptr(),
                        coins.as_ptr(),
                    )
                };
                if rc != 0 {
                    return Err(ProviderError);
                }
                Ok((ct, ss))
            }

            /// Deterministic encapsulation for public conformance vectors.
            #[cfg(feature = "kat")]
            pub fn kat_encapsulate(
                pk: &[u8; $pk],
                coins: &[u8; 32],
            ) -> Result<([u8; $ct], [u8; 32]), ProviderError> {
                let mut ct = [0; $ct];
                let mut ss = [0; 32];
                // SAFETY: the vector inputs and outputs have the same fixed sizes as encapsulate.
                let rc = unsafe {
                    enc_derand(
                        ct.as_mut_ptr(),
                        ss.as_mut_ptr(),
                        pk.as_ptr(),
                        coins.as_ptr(),
                    )
                };
                if rc != 0 {
                    return Err(ProviderError);
                }
                Ok((ct, ss))
            }

            pub fn decapsulate(
                sk: &[u8; $sk],
                ct: &[u8; $ct],
            ) -> Result<Zeroizing<[u8; 32]>, ProviderError> {
                let mut ss = Zeroizing::new([0; 32]);
                // SAFETY: the secret output is disjoint from both fixed-size inputs.
                let rc = unsafe { dec(ss.as_mut_ptr(), ct.as_ptr(), sk.as_ptr()) };
                if rc != 0 {
                    return Err(ProviderError);
                }
                Ok(ss)
            }
        }
    };
}

parameter_set!(mlkem768, "PQCP_MLKEM_NATIVE_MLKEM768", 1184, 2400, 1088);
parameter_set!(mlkem1024, "PQCP_MLKEM_NATIVE_MLKEM1024", 1568, 3168, 1568);
