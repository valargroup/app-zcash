//! The Zcash app's own bonsai.rs, as what the app's bonsai.c has to match. The names it takes from
//! Ledger's SDK are here, on the calls in sdk.rs.

use crate::sdk::{cx_blake2b_final, cx_blake2b_init2_no_throw, cx_blake2b_update, Blake2b};

#[path = "../../../ledger_zcash_crypto/src/bonsai.rs"]
#[allow(dead_code)]
mod bonsai;

/// The crate's error. The calls in sdk.rs do not fail.
#[derive(Debug)]
pub struct Error;

pub mod sys {
    #![allow(non_camel_case_types)]
    pub type cx_blake2b_t = super::Blake2b;
    pub type cx_hash_t = super::Blake2b;
}

pub mod hash {
    use super::{cx_blake2b_final, cx_blake2b_update, Blake2b, Error};

    pub trait HashInit: Sized {
        fn new() -> Self;
        fn as_ctx_mut(&mut self) -> &mut Blake2b;

        /// Adds `input` to what is hashed.
        fn update(&mut self, input: &[u8]) -> Result<(), Error> {
            // SAFETY: the pointers are to a state and `input.len()` bytes.
            unsafe { cx_blake2b_update(self.as_ctx_mut(), input.as_ptr(), input.len()) };
            Ok(())
        }

        /// Writes the digest of what was added.
        fn finalize(&mut self, output: &mut [u8]) -> Result<(), Error> {
            assert_eq!(output.len(), 64);
            // SAFETY: the pointers are to a state and 64 bytes.
            unsafe { cx_blake2b_final(self.as_ctx_mut(), output.as_mut_ptr()) };
            Ok(())
        }

        /// Writes the digest of what was added and `input`.
        fn hash(&mut self, input: &[u8], output: &mut [u8]) -> Result<(), Error> {
            self.update(input)?;
            self.finalize(output)
        }
    }

    pub mod blake2 {
        use std::{mem::MaybeUninit, ptr::null};

        use super::{super::cx_blake2b_init2_no_throw, Blake2b, Error, HashInit};

        #[allow(non_camel_case_types)]
        pub struct Blake2b_512(Blake2b);

        pub trait Blake2bWithPerso: Sized {
            fn new_with_salt_and_perso(
                salt: Option<&mut [u8]>,
                perso: Option<&mut [u8]>,
            ) -> Result<Self, Error>;
        }

        impl Blake2bWithPerso for Blake2b_512 {
            fn new_with_salt_and_perso(
                salt: Option<&mut [u8]>,
                perso: Option<&mut [u8]>,
            ) -> Result<Self, Error> {
                assert!(salt.is_none());
                let perso: &[u8] = perso.map_or(&[], |perso| perso);
                let mut state = MaybeUninit::<Blake2b>::zeroed();
                // SAFETY: the state is plain numbers, for which zero is a value.
                unsafe {
                    let to = state.as_mut_ptr();
                    cx_blake2b_init2_no_throw(to, 512, null(), 0, perso.as_ptr(), perso.len());
                    Ok(Self(state.assume_init()))
                }
            }
        }

        impl HashInit for Blake2b_512 {
            fn new() -> Self {
                Self::new_with_salt_and_perso(None, None).expect("it does not fail")
            }

            fn as_ctx_mut(&mut self) -> &mut Blake2b {
                &mut self.0
            }
        }
    }
}

/// The Bonsai public key that the Zcash app's code gives for a key's secret and public seed.
pub fn bonsai_public_key(secret: &[u8; 36], seed: &[u8; 18]) -> [u8; 36] {
    bonsai::bonsai_public_key(secret, seed, |_| ()).expect("the calls do not fail")
}
