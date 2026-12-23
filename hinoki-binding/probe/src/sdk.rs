//! The app's witness.c, with the SDK calls it makes done by other libraries. See sdk/cx.h.

use std::{cell::RefCell, slice};

use ff::{Field, PrimeField};
use pasta_curves::{
    arithmetic::CurveAffine,
    group::Curve,
    pallas::{Affine, Base, Scalar},
};

/// witness.c's `witness_input_t`.
#[repr(C)]
struct Input {
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
}

/// witness.c's `device_keys_t`.
#[repr(C)]
pub struct DeviceKeys {
    pub viewing_key: [u8; 96],
    pub trapdoor: [u8; 32],
    pub bonsai_secret: [u8; 36],
    pub bonsai_seed: [u8; 18],
}

extern "C" {
    fn device_keys(key: *const [u8; 32], keys: *mut DeviceKeys) -> i32;
    fn witness_write(input: *const Input, put: extern "C" fn(i32, *const u8, u32)) -> i32;
}

thread_local! {
    /// The parts of the witness as they are written.
    static PARTS: RefCell<[Vec<u8>; 3]> = const { RefCell::new([const { Vec::new() }; 3]) };
}

/// Takes the next bytes of a part of the witness.
extern "C" fn put(part: i32, bytes: *const u8, length: u32) {
    // SAFETY: witness.c passes a buffer of `length` bytes.
    let bytes = unsafe { slice::from_raw_parts(bytes, length as usize) };
    PARTS.with_borrow_mut(|parts| parts[part as usize].extend_from_slice(bytes));
}

/// The three parts of the witness the app works out.
pub fn app_witness(key: [u8; 32], extra: [u8; 36], signed_message: [u8; 32]) -> [Vec<u8>; 3] {
    // SAFETY: the input is laid out as witness.c's, and `put` is valid for the call.
    let failed = unsafe { witness_write(&Input { key, extra, signed_message }, put) };
    assert_eq!(failed, 0, "the calls below do not fail");
    PARTS.take()
}

/// The keys the app derives from a spending key for the wallet module.
pub fn app_keys(key: [u8; 32]) -> DeviceKeys {
    let mut keys = DeviceKeys {
        viewing_key: [0; 96],
        trapdoor: [0; 32],
        bonsai_secret: [0; 36],
        bonsai_seed: [0; 18],
    };
    // SAFETY: both are laid out as witness.c's.
    assert_eq!(unsafe { device_keys(&key, &mut keys) }, 0, "the calls below do not fail");
    keys
}

/// The SDK's hash state, which here only gathers what is hashed.
#[repr(C)]
struct Blake2b {
    bytes: [u8; 256],
    length: usize,
}

#[no_mangle]
unsafe extern "C" fn cx_blake2b_init2_no_throw(
    hash: *mut Blake2b,
    out_bits: usize,
    _salt: *const u8,
    salt_len: usize,
    personal: *const u8,
    personal_len: usize,
) -> u32 {
    assert_eq!((out_bits, salt_len), (512, 0));
    assert_eq!(slice::from_raw_parts(personal, personal_len), PERSONAL);
    (*hash).length = 0;
    0
}

/// The only personalization witness.c hashes under.
const PERSONAL: &[u8] = b"Zcash_ExpandSeed";

#[no_mangle]
unsafe extern "C" fn cx_blake2b_update(hash: *mut Blake2b, data: *const u8, len: usize) -> u32 {
    let hash = &mut *hash;
    if len > 0 {
        let end = hash.length + len;
        hash.bytes[hash.length..end].copy_from_slice(slice::from_raw_parts(data, len));
        hash.length = end;
    }
    0
}

#[no_mangle]
unsafe extern "C" fn cx_blake2b_final(hash: *const Blake2b, digest: *mut u8) -> u32 {
    let hash = &*hash;
    let out = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(PERSONAL)
        .hash(&hash.bytes[..hash.length]);
    slice::from_raw_parts_mut(digest, 64).copy_from_slice(out.as_bytes());
    0
}

/// Reads a field element from big-endian bytes, as the SDK has them.
unsafe fn read<F: PrimeField<Repr = [u8; 32]>>(bytes: *const u8) -> F {
    let mut repr = *bytes.cast::<[u8; 32]>();
    repr.reverse();
    F::from_repr(repr).expect("a reduced value")
}

/// Writes a field element as big-endian bytes.
unsafe fn write(bytes: *mut u8, value: Base) {
    let mut repr = value.to_repr();
    repr.reverse();
    *bytes.cast::<[u8; 32]>() = repr;
}

#[no_mangle]
unsafe extern "C" fn cx_ecfp_scalar_mult_no_throw(
    _curve: i32,
    point: *mut u8,
    scalar: *const u8,
    scalar_len: usize,
) -> u32 {
    assert_eq!((*point, scalar_len), (4, 32));
    let base = Affine::from_xy(read(point.add(1)), read(point.add(33))).expect("a point");
    let product = (base * read::<Scalar>(scalar)).to_affine();
    let product = product.coordinates().expect("not the identity");
    write(point.add(1), *product.x());
    write(point.add(33), *product.y());
    0
}

#[no_mangle]
unsafe extern "C" fn cx_math_invprimem_no_throw(
    r: *mut u8,
    a: *const u8,
    _m: *const u8,
    _len: usize,
) -> u32 {
    write(r, read::<Base>(a).invert().expect("not zero"));
    0
}
