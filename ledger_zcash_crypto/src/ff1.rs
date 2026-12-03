//! FF1-AES256 (NIST SP 800-38G) over radix 2, restricted to the 88-bit numeral strings of
//! Orchard diversifiers and to an empty tweak.
//!
//! With n = 88 the two halves are u = v = 44 bits, so b = 6 and d = 12: every round fits in
//! one CBC-MAC of two AES blocks, of which the first, AES(P), is the same for all ten rounds.
//! The numeral string reads the bytes least-significant bit first, and each half is a
//! big-endian number over those numerals, as `fpe::ff1::BinaryNumeralString` defines it.

use ledger_device_sdk::sys::{CX_OK, cx_aes_enc_block, cx_aes_init_key_no_throw, cx_aes_key_t};
use zeroize::Zeroize;

use crate::Error;

pub const KEY_BYTES: usize = 32;
pub const NUMERAL_STRING_BYTES: usize = 11;

const BLOCK_BYTES: usize = 16;
const HALF_BITS: usize = NUMERAL_STRING_BYTES * 8 / 2;
const HALF_MASK: u64 = (1 << HALF_BITS) - 1;
/// `b`: bytes of NUM(B) fed into each round.
const NUM_B_BYTES: usize = HALF_BITS.div_ceil(8);
/// `d`: bytes of the round output whose low HALF_BITS bits reach the addition.
const S_BYTES: usize = 4 * NUM_B_BYTES.div_ceil(4) + 4;
const ROUNDS: u8 = 10;

/// P = [1, 2, 1] || radix (3 bytes) || 10 || u mod 256 || n (4 bytes) || tweak length (4 bytes).
const P: [u8; BLOCK_BYTES] = [
    1,
    2,
    1,
    0,
    0,
    2,
    ROUNDS,
    HALF_BITS as u8,
    0,
    0,
    0,
    (2 * HALF_BITS) as u8,
    0,
    0,
    0,
    0,
];

/// Wipes the expanded AES key on every exit path.
struct AesKey(cx_aes_key_t);

impl Drop for AesKey {
    fn drop(&mut self) {
        self.0.keys.zeroize();
        self.0.size.zeroize();
    }
}

impl AesKey {
    fn new(key: &[u8; KEY_BYTES]) -> Result<Self, Error> {
        let mut aes_key = AesKey(cx_aes_key_t::default());
        // SAFETY: `key` covers KEY_BYTES bytes and `aes_key.0` is a valid, writable key struct.
        let err = unsafe { cx_aes_init_key_no_throw(key.as_ptr(), key.len(), &mut aes_key.0) };
        if err != CX_OK {
            return Err(Error::Cx(err.into()));
        }
        Ok(aes_key)
    }

    fn encrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> Result<[u8; BLOCK_BYTES], Error> {
        let mut out = [0u8; BLOCK_BYTES];
        // SAFETY: the key was initialized by `new`, and both buffers hold one AES block.
        let err = unsafe { cx_aes_enc_block(&self.0, block.as_ptr(), out.as_mut_ptr()) };
        if err != CX_OK {
            return Err(Error::Cx(err.into()));
        }
        Ok(out)
    }
}

fn numeral(bytes: &[u8; NUMERAL_STRING_BYTES], index: usize) -> u64 {
    u64::from((bytes[index / 8] >> (index % 8)) & 1)
}

fn half_value(bytes: &[u8; NUMERAL_STRING_BYTES], start: usize) -> u64 {
    (start..start + HALF_BITS).fold(0, |acc, index| (acc << 1) | numeral(bytes, index))
}

fn write_half(out: &mut [u8; NUMERAL_STRING_BYTES], start: usize, value: u64) {
    for offset in 0..HALF_BITS {
        if (value >> (HALF_BITS - 1 - offset)) & 1 == 1 {
            let index = start + offset;
            out[index / 8] |= 1 << (index % 8);
        }
    }
}

/// FF1-AES256 encryption of `input` under `key` with an empty tweak.
///
/// # Errors
///
/// Returns `Error::Cx` when the SDK refuses the key or a block encryption.
pub fn ff1_aes256_encrypt_88(
    key: &[u8; KEY_BYTES],
    input: &[u8; NUMERAL_STRING_BYTES],
) -> Result<[u8; NUMERAL_STRING_BYTES], Error> {
    let aes_key = AesKey::new(key)?;
    let mac_p = aes_key.encrypt_block(&P)?;

    let mut a = half_value(input, 0);
    let mut b = half_value(input, HALF_BITS);
    for round in 0..ROUNDS {
        // Q = [0]^9 || round || NUM(B) on b bytes, chained onto AES(P) as CBC-MAC.
        let mut block = mac_p;
        block[BLOCK_BYTES - NUM_B_BYTES - 1] ^= round;
        for (byte, num_b) in block[BLOCK_BYTES - NUM_B_BYTES..]
            .iter_mut()
            .zip(&b.to_be_bytes()[8 - NUM_B_BYTES..])
        {
            *byte ^= num_b;
        }
        let r = aes_key.encrypt_block(&block)?;

        let mut y = [0u8; 8];
        y[8 - NUM_B_BYTES..].copy_from_slice(&r[S_BYTES - NUM_B_BYTES..S_BYTES]);
        let c = a.wrapping_add(u64::from_be_bytes(y)) & HALF_MASK;
        a = b;
        b = c;
    }

    let mut out = [0u8; NUMERAL_STRING_BYTES];
    write_half(&mut out, 0, a);
    write_half(&mut out, HALF_BITS, b);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ledger_device_sdk::testing::TestType;

    // `dk` of the first Orchard key-components test vector (zcash-test-vectors, key_components.py).
    const DK: [u8; KEY_BYTES] = [
        0x31, 0xd6, 0xa6, 0x85, 0xbe, 0x57, 0x0f, 0x9f, 0xaf, 0x3c, 0xa8, 0xb0, 0x52, 0xe8, 0x87,
        0x84, 0x0b, 0x2c, 0x9f, 0x8d, 0x67, 0x22, 0x4c, 0xa8, 0x2a, 0xef, 0xb9, 0xe2, 0xee, 0x5b,
        0xed, 0xaf,
    ];

    // (index, diversifier) pairs from `fpe::ff1::FF1::<Aes256>` 0.7.0 under DK; index 0 is that
    // test vector's `default_d`.
    const VECTORS: [([u8; NUMERAL_STRING_BYTES], [u8; NUMERAL_STRING_BYTES]); 4] = [
        (
            [0; 11],
            [
                0x8f, 0xf3, 0x38, 0x69, 0x71, 0xcb, 0x64, 0xb8, 0xe7, 0x78, 0x99,
            ],
        ),
        (
            [0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [
                0x58, 0xd2, 0x91, 0xe1, 0x78, 0x0d, 0x7f, 0xe4, 0xeb, 0x94, 0x64,
            ],
        ),
        (
            [0xff; 11],
            [
                0xe9, 0x47, 0x39, 0xfb, 0x37, 0x73, 0x3e, 0xea, 0x7e, 0xc6, 0x00,
            ],
        ),
        (
            [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54,
            ],
            [
                0x5f, 0x1b, 0x0b, 0x57, 0x5e, 0xa4, 0xfd, 0x77, 0xb3, 0xe4, 0xdd,
            ],
        ),
    ];

    /// Every bit of both halves takes part, so a convention slip on either side shows up.
    #[test_case]
    const MATCHES_FPE_REFERENCE: TestType = TestType {
        modname: module_path!(),
        name: "ff1_aes256_encrypt_88_matches_fpe_reference",
        f: || {
            for (index, expected) in VECTORS {
                if ff1_aes256_encrypt_88(&DK, &index).map_err(|_| ())? != expected {
                    return Err(());
                }
            }
            Ok(())
        },
    };
}
