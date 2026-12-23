//! The app's witness.c, its bit generators and its commit stage, with the SDK calls they make
//! done by other libraries.
//! See sdk/cx.h.

use std::{cell::RefCell, ffi::c_void, slice};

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
    extra: [u8; 32],
    signed_message: [u8; 32],
}

extern "C" {
    fn witness_write(input: *const Input, put: extern "C" fn(i32, *const u8, u32)) -> i32;
    /// witness.c built with `WITNESS_TABLE`.
    fn witness_write_table(input: *const Input, put: extern "C" fn(i32, *const u8, u32)) -> i32;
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

/// The witness the app works out, its three parts one after the other. `table` takes the build
/// of witness.c with its curve points from the table.
pub fn app_witness(
    key: [u8; 32],
    extra: [u8; 32],
    signed_message: [u8; 32],
    table: bool,
) -> Vec<u8> {
    let write = if table { witness_write_table } else { witness_write };
    // SAFETY: the input is laid out as witness.c's, and `put` is valid for the call.
    let failed = unsafe { write(&Input { key, extra, signed_message }, put) };
    assert_eq!(failed, 0, "the calls below do not fail");
    PARTS.take().concat()
}

/// hash_bits.h's `hash_sites_t`.
#[repr(C)]
pub struct HashSites {
    pub start: [u32; 2],
    pub masks: *const u64,
    pub kinds: *const [u8; 10],
    pub mixes: *const u8,
}

extern "C" {
    /// The statement's sites, from the app's hash_sites.h.
    pub static HASH_SITES: HashSites;
    fn hash_bits_write(
        sites: *const HashSites,
        input: *const u8,
        put: extern "C" fn(*mut c_void, u32, u64, u32),
        to: *mut c_void,
    );
}

/// Takes the next bits of the hashes, each with its address.
extern "C" fn put_bits(to: *mut c_void, address: u32, bits: u64, count: u32) {
    // SAFETY: `app_hash_bits` passes its own list.
    let to = unsafe { &mut *to.cast::<Vec<(usize, bool)>>() };
    to.extend((0..count).map(|i| ((address + i) as usize, bits >> i & 1 != 0)));
}

/// The bits the app works out for the four hash inputs, each with its address in the witness,
/// in the order it writes them.
pub fn app_hash_bits(sites: &HashSites, input: &[u8; 260]) -> Vec<(usize, bool)> {
    let mut bits = Vec::new();
    // SAFETY: the sites are laid out as hash_bits.h's, and `put_bits` gets the list it expects.
    unsafe { hash_bits_write(sites, input.as_ptr(), put_bits, (&raw mut bits).cast()) };
    bits
}

extern "C" {
    fn cell_bits_start(
        state: *mut c_void,
        public_values: *const [u8; 32],
        put: extern "C" fn(*mut c_void, u32, u64, u32),
        to: *mut c_void,
    );
    fn cell_bits_cell(state: *mut c_void, cell: *const u8);
    fn cell_bits_end(state: *mut c_void) -> i32;
}

/// Sets the next bits of the witness in its words.
extern "C" fn put_words(to: *mut c_void, address: u32, bits: u64, count: u32) {
    // SAFETY: `app_packed_witness` passes its own words.
    let words = unsafe { &mut *to.cast::<Vec<u64>>() };
    let (word, shift) = (address as usize / 64, address % 64);
    words[word] |= bits << shift;
    if shift + count > 64 {
        words[word + 1] |= bits >> (64 - shift);
    }
}

/// The packed witness, in `words` words, that the app's hash_bits.c and cell_bits.c make from a
/// witness of `app_witness`: 10 public values, 2,080 bits and the cells.
pub fn app_packed_witness(witness: &[u8], words: usize) -> Vec<u64> {
    let (public_values, rest) = witness.split_at(10 * 32);
    let (bits, cells) = rest.split_at(2080);
    let mut input = [0u8; 260];
    for (i, bit) in bits.iter().enumerate() {
        input[i / 8] |= bit << (i % 8);
    }
    let mut packed = vec![0u64; words];
    let to = (&raw mut packed).cast();
    // More room than the 560 bytes of cell_bits.h's `cell_bits_t`, aligned as its words are.
    let mut state = [0u64; 256];
    // SAFETY: the hash table is laid out as the header's, the state has room, `put_words` gets the
    // words it expects, and the buffers hold what the calls read.
    unsafe {
        hash_bits_write(&raw const HASH_SITES, input.as_ptr(), put_words, to);
        cell_bits_start(
            state.as_mut_ptr().cast(),
            public_values.as_ptr().cast(),
            put_words,
            to,
        );
        for cell in cells.chunks_exact(32) {
            cell_bits_cell(state.as_mut_ptr().cast(), cell.as_ptr());
        }
        assert_eq!(cell_bits_end(state.as_mut_ptr().cast()), 0, "the cells are the program's");
    }
    packed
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

/// rt/gf.h's `gf_t`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Gf {
    lo: u64,
    hi: u64,
}

extern "C" {
    fn commit_basis_start(basis: *mut c_void);
    fn commit_rows_start(rows: *mut c_void, basis: *const c_void, first: u32);
    fn commit_rows_add(rows: *mut c_void, at: u32, word: Gf);
    fn commit_rows_end(rows: *mut c_void) -> *const Gf;
    fn commit_stage_start(stage: *mut c_void, seeds: *const [[u8; 32]; 6]);
    /// Returns a `commit_stage_result_t`.
    fn commit_stage_pass(
        stage: *mut c_void,
        input: *const Input,
        seeds: *const [[u8; 32]; 6],
    ) -> i32;
    fn commit_stage_end(stage: *mut c_void, root: *mut u8, values: *mut u8);
}

/// commit_rows.h's COMMIT_ROWS and COMMIT_LANES.
const COMMIT_ROWS: usize = 32;
const COMMIT_LANES: usize = 16;

/// The `positions` rows of the code that the app's commit_rows.c makes from `message`, with the
/// words added in `order`, each row as its words' bytes.
pub fn app_code_rows(message: &[[u8; 16]], order: &[usize], positions: usize) -> Vec<[u8; 16]> {
    // More room than commit_rows.h's `commit_basis_t` and `commit_rows_t`, aligned as they are.
    let mut basis = [0u64; 64];
    // The rows, the multipliers (512 blocks over the rows a pass) and two words before them.
    let mut state = [0u64; 2 * COMMIT_ROWS * COMMIT_LANES + 2 * (512 / COMMIT_ROWS) + 8];
    let mut rows = Vec::with_capacity(positions * COMMIT_LANES);
    // SAFETY: the buffers have room, and `commit_rows_end` returns COMMIT_ROWS rows of
    // COMMIT_LANES words that live until the next start.
    unsafe {
        commit_basis_start(basis.as_mut_ptr().cast());
        for first in (0..positions).step_by(COMMIT_ROWS) {
            commit_rows_start(state.as_mut_ptr().cast(), basis.as_ptr().cast(), first as u32);
            for &at in order {
                let bits = u128::from_le_bytes(message[at]);
                let word = Gf { lo: bits as u64, hi: (bits >> 64) as u64 };
                commit_rows_add(state.as_mut_ptr().cast(), at as u32, word);
            }
            let made = commit_rows_end(state.as_mut_ptr().cast());
            for word in slice::from_raw_parts(made, COMMIT_ROWS * COMMIT_LANES) {
                rows.push((u128::from(word.lo) | u128::from(word.hi) << 64).to_le_bytes());
            }
        }
    }
    rows
}

/// The root and the binding values that the app's commit stage makes for a key, from
/// commit_message.h's six seeds in their order. None when it asks for other seeds.
pub fn app_commit_stage(
    key: [u8; 32],
    extra: [u8; 32],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 6],
) -> Option<([u8; 32], [u8; 32])> {
    let input = Input { key, extra, signed_message };
    // More room than commit_stage.h's `commit_stage_t`, aligned as it is.
    let mut stage = vec![0u64; 2048];
    let (mut root, mut values) = ([0; 32], [0; 32]);
    // SAFETY: the state has room, and the input and the seeds are laid out as the app's.
    unsafe {
        commit_stage_start(stage.as_mut_ptr().cast(), seeds);
        let result = loop {
            match commit_stage_pass(stage.as_mut_ptr().cast(), &input, seeds) {
                0 => {}
                result => break result,
            }
        };
        assert!(result < 3, "the calls below do not fail");
        commit_stage_end(stage.as_mut_ptr().cast(), root.as_mut_ptr(), values.as_mut_ptr());
        (result == 1).then_some((root, values))
    }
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
