//! The SDK calls that the app's C makes, done by other libraries. See sdk/cx.h.

use std::{
    slice,
    sync::atomic::{AtomicU64, Ordering},
};

use ff::{Field, PrimeField};
use pasta_curves::{
    arithmetic::CurveAffine,
    group::Curve,
    pallas::{Affine, Base, Scalar},
};

/// The SDK's hash state, which here only gathers what is hashed.
#[repr(C)]
pub struct Blake2b {
    personal: [u8; 16],
    bytes: [u8; 2816],
    length: usize,
}

#[no_mangle]
pub unsafe extern "C" fn cx_blake2b_init2_no_throw(
    hash: *mut Blake2b,
    out_bits: usize,
    _salt: *const u8,
    salt_len: usize,
    personal: *const u8,
    personal_len: usize,
) -> u32 {
    assert_eq!((out_bits, salt_len), (512, 0));
    (*hash).personal = [0; 16];
    if personal_len > 0 {
        (*hash).personal = *personal.cast();
        assert_eq!(personal_len, 16);
    }
    (*hash).length = 0;
    0
}

#[no_mangle]
pub unsafe extern "C" fn cx_blake2b_update(hash: *mut Blake2b, data: *const u8, len: usize) -> u32 {
    let hash = &mut *hash;
    if len > 0 {
        let end = hash.length + len;
        hash.bytes[hash.length..end].copy_from_slice(slice::from_raw_parts(data, len));
        hash.length = end;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn cx_blake2b_final(hash: *const Blake2b, digest: *mut u8) -> u32 {
    let hash = &*hash;
    let made = blake2b_simd::Params::new().hash_length(64).personal(&hash.personal).hash(&hash.bytes[..hash.length]);
    slice::from_raw_parts_mut(digest, 64).copy_from_slice(made.as_bytes());
    0
}

/// The only personalization witness.c hashes under.
const PERSONAL: &[u8] = b"Zcash_ExpandSeed";

/// The hash witness.c takes of `input`.
pub fn prf_hash(input: &[u8]) -> [u8; 64] {
    let hash = blake2b_simd::Params::new().hash_length(64).personal(PERSONAL).hash(input);
    *hash.as_array()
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
pub unsafe extern "C" fn cx_ecfp_scalar_mult_no_throw(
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

/// Bytes that differ from call to call. What the stages make of them cancels out.
#[no_mangle]
pub unsafe extern "C" fn cx_trng_get_random_data(buffer: *mut u8, len: usize) {
    static CALLS: AtomicU64 = AtomicU64::new(0);
    let bytes = prf_hash(&CALLS.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    slice::from_raw_parts_mut(buffer, len).copy_from_slice(&bytes[..len]);
}

#[no_mangle]
pub unsafe extern "C" fn cx_math_invprimem_no_throw(r: *mut u8, a: *const u8, _m: *const u8, _len: usize) -> u32 {
    write(r, read::<Base>(a).invert().expect("not zero"));
    0
}
