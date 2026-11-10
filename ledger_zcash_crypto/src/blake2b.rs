use ledger_device_sdk::hash::HashError;
use ledger_device_sdk::sys::{
    CX_LAST, CX_OK, cx_blake2b_init2_no_throw, cx_blake2b_t, cx_hash_no_throw,
};

use crate::Error;

pub const PERSONALIZATION_BYTES: usize = 16;
pub const MAX_OUTPUT_BYTES: usize = 64;

/// BLAKE2b of `input` under `personalization`, with an output length of `out.len()` bytes.
///
/// The output length is a BLAKE2b parameter, so a short output is a different hash from a
/// truncated 64-byte one; the SDK's fixed-size `Blake2b_*` types cannot produce it.
///
/// # Errors
///
/// Returns `Error::Hash` when `out` is empty or longer than 64 bytes, or when the SDK refuses
/// the operation.
pub fn blake2b_personal(
    personalization: &[u8; PERSONALIZATION_BYTES],
    input: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    if out.is_empty() || out.len() > MAX_OUTPUT_BYTES {
        return Err(Error::Hash(HashError::InvalidOutputLength));
    }

    let mut ctx = cx_blake2b_t::default();
    let mut personalization = *personalization;
    // SAFETY: `ctx` is a zeroed `cx_blake2b_t` living for the whole call, the personalization
    // pointer covers its 16 bytes, and the output size is given in bits as the SDK expects.
    let err = unsafe {
        cx_blake2b_init2_no_throw(
            &mut ctx,
            out.len() * 8,
            core::ptr::null_mut(),
            0,
            personalization.as_mut_ptr(),
            personalization.len(),
        )
    };
    if err != CX_OK {
        return Err(Error::Hash(HashError::from(err)));
    }

    // SAFETY: `ctx` was initialized above, `input` and `out` are valid for their lengths, and
    // `out` holds exactly the output size the context was initialized with.
    let err = unsafe {
        cx_hash_no_throw(
            &mut ctx.header,
            CX_LAST,
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    };
    if err != CX_OK {
        return Err(Error::Hash(HashError::from(err)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ledger_device_sdk::testing::TestType;

    const INPUT: &[u8] = b"Not your keys, not your coins";
    const PERSONALIZATION: &[u8; PERSONALIZATION_BYTES] = b"UA_F4Jumble_H\x00\x00\x00";

    // hashlib.blake2b(INPUT, digest_size=41, person=PERSONALIZATION)
    const EXPECTED_41: [u8; 41] = [
        0x45, 0xaa, 0x2c, 0x6a, 0x9e, 0xb6, 0x73, 0xa1, 0xb9, 0xcf, 0xa0, 0x12, 0xd7, 0x8b, 0x1f,
        0x6c, 0x37, 0xdf, 0x7d, 0x27, 0x53, 0xd3, 0x2c, 0xf8, 0x0e, 0xda, 0x83, 0xa4, 0x91, 0x44,
        0xab, 0xd7, 0x6b, 0xd7, 0x77, 0xd9, 0xca, 0xb1, 0x82, 0x60, 0x3c,
    ];

    /// The output length is a hash parameter: a 41-byte output must match the reference, not a
    /// truncated 64-byte digest.
    #[test_case]
    const MATCHES_REFERENCE_AT_ODD_LENGTH: TestType = TestType {
        modname: module_path!(),
        name: "blake2b_personal_matches_reference_at_odd_length",
        f: || {
            let mut out = [0u8; 41];
            blake2b_personal(PERSONALIZATION, INPUT, &mut out).map_err(|_| ())?;
            if out != EXPECTED_41 {
                return Err(());
            }
            Ok(())
        },
    };

    #[test_case]
    const REJECTS_EMPTY_OUTPUT: TestType = TestType {
        modname: module_path!(),
        name: "blake2b_personal_rejects_empty_output",
        f: || {
            let mut out = [0u8; 0];
            match blake2b_personal(PERSONALIZATION, INPUT, &mut out) {
                Err(_) => Ok(()),
                Ok(()) => Err(()),
            }
        },
    };

    #[test_case]
    const REJECTS_OUTPUT_PAST_64_BYTES: TestType = TestType {
        modname: module_path!(),
        name: "blake2b_personal_rejects_output_past_64_bytes",
        f: || {
            let mut out = [0u8; MAX_OUTPUT_BYTES + 1];
            match blake2b_personal(PERSONALIZATION, INPUT, &mut out) {
                Err(_) => Ok(()),
                Ok(()) => Err(()),
            }
        },
    };
}
