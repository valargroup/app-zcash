//! The app's witness.c, its bit generators and its commit stage, with the SDK calls they make
//! done by other libraries.
//! See sdk/cx.h.

use std::{
    cell::RefCell,
    ffi::{c_char, c_void, CStr},
    slice,
    sync::atomic::{AtomicU64, Ordering},
};

use ff::{Field, PrimeField};
use pasta_curves::{
    arithmetic::CurveAffine,
    group::Curve,
    pallas::{Affine, Base, Scalar},
};

/// witness.h's `witness_input_t`.
#[repr(C)]
struct Input {
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    ak: [[u8; 32]; 2],
}

impl Input {
    /// An input as the app has it when a run starts.
    fn new(key: [u8; 32], extra: [u8; 36], signed_message: [u8; 32]) -> Self {
        let mut input = Self { key, extra, signed_message, ak: [[0; 32]; 2] };
        // SAFETY: the input is laid out as witness.h's.
        assert_eq!(unsafe { witness_start(&mut input) }, 0, "the calls below do not fail");
        input
    }
}

extern "C" {
    fn witness_start(input: *mut Input) -> i32;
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
    let failed = unsafe { witness_write(&Input::new(key, extra, signed_message), put) };
    assert_eq!(failed, 0, "the calls below do not fail");
    PARTS.take()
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
pub fn app_hash_bits(sites: &HashSites, input: &[u8; 264]) -> Vec<(usize, bool)> {
    let mut bits = Vec::new();
    // SAFETY: the sites are laid out as hash_bits.h's, and `put_bits` gets the list it expects.
    unsafe { hash_bits_write(sites, input.as_ptr(), put_bits, (&raw mut bits).cast()) };
    bits
}

extern "C" {
    fn hash_products_write(
        sites: *const HashSites,
        input: *const u8,
        put: extern "C" fn(*mut c_void, u32, u64, u64, u64),
        to: *mut c_void,
    );
}

/// Takes the product gates of one addition.
extern "C" fn put_products(to: *mut c_void, gate: u32, left: u64, right: u64, mask: u64) {
    // SAFETY: `app_hash_products` passes its own list.
    let to = unsafe { &mut *to.cast::<Vec<(u32, u64, u64, u64)>>() };
    to.push((gate, left, right, mask));
}

/// The product gates the app works out for the four hash inputs, an addition at a time: its
/// first gate's number, the words of its gates' two operands, and the bits that have a gate.
pub fn app_hash_products(input: &[u8; 264]) -> Vec<(u32, u64, u64, u64)> {
    let mut additions = Vec::new();
    // SAFETY: the sites are the app's own, and `put_products` gets the list it expects.
    unsafe { hash_products_write(&raw const HASH_SITES, input.as_ptr(), put_products, (&raw mut additions).cast()) };
    additions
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
/// witness of `app_witness`: 10 public values, 2,112 bits and the cells.
pub fn app_packed_witness(witness: &[u8], words: usize) -> Vec<u64> {
    let (public_values, rest) = witness.split_at(10 * 32);
    let (bits, cells) = rest.split_at(2112);
    let mut input = [0u8; 264];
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
        cell_bits_start(state.as_mut_ptr().cast(), public_values.as_ptr().cast(), put_words, to);
        for cell in cells.chunks_exact(32) {
            cell_bits_cell(state.as_mut_ptr().cast(), cell.as_ptr());
        }
        assert_eq!(cell_bits_end(state.as_mut_ptr().cast()), 0, "the cells are the program's");
    }
    packed
}

/// The SDK's hash state, which here only gathers what is hashed.
#[repr(C)]
pub struct Blake2b {
    pub ctx: State,
    personal: [u8; 16],
    bytes: [u8; 2816],
    length: usize,
}

/// The part of the SDK's hash state that callers reach into, to give a key's length.
#[repr(C)]
pub struct State {
    pub h: [u64; 8],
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
    (*hash).ctx.h = [0; 8];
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
    let mut params = blake2b_simd::Params::new();
    params.hash_length(64).personal(&hash.personal);
    let mut input = &hash.bytes[..hash.length];
    // A key's length is in the second byte of the parameters. The key, padded to a block, comes
    // first in the input.
    let key_length = (hash.ctx.h[0] >> 8) as usize;
    assert_eq!(hash.ctx.h, [(key_length as u64) << 8, 0, 0, 0, 0, 0, 0, 0]);
    if key_length > 0 {
        let (block, rest) = input.split_at(128);
        assert!(block[key_length..].iter().all(|&byte| byte == 0), "padded with zeros");
        params.key(&block[..key_length]);
        input = rest;
    }
    slice::from_raw_parts_mut(digest, 64).copy_from_slice(params.hash(input).as_bytes());
    0
}

extern "C" {
    fn bonsai_public_key(key: *const [u8; 32], progress: extern "C" fn() -> i32, out: *mut [u8; 36]) -> i32;
}

/// The Bonsai public key the app works out for a spending key.
pub fn app_bonsai_public_key(key: [u8; 32]) -> [u8; 36] {
    /// Never stops the app.
    extern "C" fn progress() -> i32 {
        0
    }
    let mut out = [0; 36];
    // SAFETY: the buffers have the sizes that bonsai.h gives.
    let failed = unsafe { bonsai_public_key(&key, progress, &mut out) };
    assert_eq!(failed, 0, "the calls above do not fail");
    out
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

/// gf.h's `gf_t`.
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
    fn commit_stage_pass(stage: *mut c_void, input: *const Input, seeds: *const [[u8; 32]; 6]) -> i32;
    fn commit_stage_end(stage: *mut c_void, root: *mut u8, values: *mut u8);
    fn gate_stage_start(stage: *mut c_void, root: *const u8, values: *const u8);
    /// Returns a `gate_stage_result_t`.
    fn gate_stage_pass(stage: *mut c_void, input: *const Input, seeds: *const [[u8; 32]; 6]) -> i32;
    fn gate_stage_end(stage: *mut c_void, transcript: *mut c_void, nonce: *mut u64, proof: *mut u8, claim: *mut c_void);
    fn bit_stage_start(stage: *mut c_void, transcript: *const c_void, gates: *const c_void);
    /// Returns a `bit_stage_result_t`.
    fn bit_stage_pass(
        stage: *mut c_void,
        input: *const Input,
        seeds: *const [[u8; 32]; 6],
        out: *mut u8,
        length: *mut u32,
    ) -> i32;
    fn bit_stage_end(stage: *mut c_void, transcript: *mut c_void, claim: *mut c_void);
    fn transcript_sample(transcript: *mut c_void, out: *mut u8, length: u32);
    fn bitz_stage_start(
        stage: *mut c_void,
        context: *const u8,
        root: *const u8,
        mixer: *const u8,
        values: *const u8,
        gates: *const c_void,
        bits: *const c_void,
        key: *const u8,
    );
    /// Returns a `bitz_stage_result_t`.
    fn bitz_stage_pass(
        stage: *mut c_void,
        input: *const Input,
        seeds: *const [[u8; 32]; 6],
        host: *const HostData,
        out: *mut u8,
        length: *mut u32,
    ) -> i32;
    fn bitz_stage_end(stage: *mut c_void, claim: *mut c_void, opening: *mut c_void);
    fn binary_stage_start(stage: *mut c_void, opening: *const c_void, input: *const Input) -> i32;
    /// Returns a `binary_stage_result_t`.
    fn binary_stage_pass(stage: *mut c_void, seeds: *const [[u8; 32]; 6], out: *mut u8, length: *mut u32) -> i32;
    fn binary_stage_end(stage: *mut c_void, claim: *mut c_void, opening: *mut c_void);
}

/// commit_rows.h's COMMIT_ROWS and COMMIT_LANES.
const COMMIT_ROWS: usize = 32;
const COMMIT_LANES: usize = 16;

/// The `positions` rows of the code that the app's commit_rows.c makes from `message`, with the
/// words added in `order`, each row as its words' bytes.
pub fn app_code_rows(message: &[[u8; 16]], order: &[usize], positions: usize) -> Vec<[u8; 16]> {
    // More room than commit_rows.h's `commit_basis_t` and `commit_rows_t`, aligned as they are.
    let mut basis = [0u64; 64];
    // The rows, the multipliers (512 blocks over the rows a pass) and as many of the mask's
    // products, and a few words before them.
    let mut state = [0u64; 2 * COMMIT_ROWS * COMMIT_LANES + 4 * (512 / COMMIT_ROWS) + 8];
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
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 6],
) -> Option<([u8; 32], [u8; 32])> {
    let input = Input::new(key, extra, signed_message);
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

/// gate_stage.h's GATE_STAGE_PROOF.
pub const GATE_STAGE_PROOF: usize = 1032;

/// What the app's stages hand on: the transcript, and the claim the gate stage leaves, each
/// as the app lays it out.
pub struct Handed {
    pub transcript: Vec<u64>,
    pub claim: Vec<u64>,
}

/// The proof's first nonce and the bytes that the app's gate stage writes for a key, from
/// commit_message.h's six seeds and the commit stage's root and binding values.
pub fn app_gate_stage(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 6],
    root: &[u8; 32],
    values: &[u8; 32],
) -> Option<(u64, Vec<u8>, Handed)> {
    let input = Input::new(key, extra, signed_message);
    // More room than gate_stage.h's `gate_stage_t`, `transcript_t` and `gate_claim_t`, aligned
    // as they are.
    let mut stage = vec![0u64; 4096];
    let mut handed = Handed { transcript: vec![0; 256], claim: vec![0; 512] };
    let (mut nonce, mut proof) = (0, vec![0; GATE_STAGE_PROOF]);
    // SAFETY: each state has room, and the input and the seeds are laid out as the app's.
    unsafe {
        gate_stage_start(stage.as_mut_ptr().cast(), root.as_ptr(), values.as_ptr());
        let result = loop {
            match gate_stage_pass(stage.as_mut_ptr().cast(), &input, seeds) {
                0 => {}
                result => break result,
            }
        };
        gate_stage_end(
            stage.as_mut_ptr().cast(),
            handed.transcript.as_mut_ptr().cast(),
            &mut nonce,
            proof.as_mut_ptr(),
            handed.claim.as_mut_ptr().cast(),
        );
        (result == 1).then_some((nonce, proof, handed))
    }
}

/// The bytes that the app's bit stage writes for a key after its gate stage, whose transcript
/// it takes and leaves moved on, and the claim it leaves, as the app lays it out.
pub fn app_bit_stage(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 6],
    handed: &mut Handed,
) -> Option<(Vec<u8>, Vec<u64>)> {
    let input = Input::new(key, extra, signed_message);
    // More room than bit_stage.h's `bit_stage_t` and `bit_claim_t`, aligned as they are, and
    // than a pass's BIT_STAGE_OUT bytes.
    let mut stage = vec![0u64; 8192];
    let (mut proof, mut claim) = (Vec::new(), vec![0u64; 256]);
    let (mut out, mut length) = ([0; 256], 0);
    // SAFETY: each state has room, and the input and the seeds are laid out as the app's.
    unsafe {
        bit_stage_start(stage.as_mut_ptr().cast(), handed.transcript.as_ptr().cast(), handed.claim.as_ptr().cast());
        let result = loop {
            let result = bit_stage_pass(stage.as_mut_ptr().cast(), &input, seeds, out.as_mut_ptr(), &mut length);
            proof.extend(&out[..length as usize]);
            if result != 0 {
                break result;
            }
        };
        bit_stage_end(stage.as_mut_ptr().cast(), handed.transcript.as_mut_ptr().cast(), claim.as_mut_ptr().cast());
        (result == 1).then_some((proof, claim))
    }
}

/// The bytes of the opening's first stream that the app's BitZ stage writes for a key after
/// its bit stage, whose claim it takes with the gate stage's, and the claim it leaves, as the
/// app lays it out. It draws the opening's context from the transcript, which moves on, and
/// leaves the transcript of the opening's second stream in `opening`.
pub fn app_bitz_stage(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 6],
    root: &[u8; 32],
    values: &[u8; 32],
    handed: &mut Handed,
    bits: &[u64],
    opening: &mut [u64; 128],
    host: &mut Host,
    tags: &[u8; 32],
) -> Option<(Vec<u8>, Vec<u64>)> {
    let input = Input::new(key, extra, signed_message);
    let data = HostData::new(host);
    // More room than bitz_stage.h's `bitz_stage_t` and `bitz_claim_t`, aligned as they are,
    // and than a pass's BITZ_STAGE_OUT bytes. `opening` has more than a `transcript_t`.
    let mut stage = vec![0u64; 8192];
    let (mut proof, mut claim) = (Vec::new(), vec![0u64; 512]);
    let (mut context, mut out, mut length) = ([0; 32], [0; 1024], 0);
    // SAFETY: each state has room, and the input and the seeds are laid out as the app's.
    unsafe {
        transcript_sample(handed.transcript.as_mut_ptr().cast(), context.as_mut_ptr(), 32);
        bitz_stage_start(
            stage.as_mut_ptr().cast(),
            context.as_ptr(),
            root.as_ptr(),
            seeds[3].as_ptr(),
            values.as_ptr(),
            handed.claim.as_ptr().cast(),
            bits.as_ptr().cast(),
            tags.as_ptr(),
        );
        let result = loop {
            let result =
                bitz_stage_pass(stage.as_mut_ptr().cast(), &input, seeds, &data, out.as_mut_ptr(), &mut length);
            proof.extend(&out[..length as usize]);
            if result != 0 {
                break result;
            }
        };
        bitz_stage_end(stage.as_mut_ptr().cast(), claim.as_mut_ptr().cast(), opening.as_mut_ptr().cast());
        (result == 1).then_some((proof, claim))
    }
}

/// The bytes of the opening's second stream that the app's binary stage writes for a key
/// after its BitZ stage, whose transcript of that stream it takes and leaves moved on, and
/// the claim it leaves, as the app lays it out.
pub fn app_binary_stage(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 6],
    opening: &mut [u64; 128],
) -> Option<(Vec<u8>, Vec<u64>)> {
    let input = Input::new(key, extra, signed_message);
    // More room than binary_stage.h's `binary_stage_t` and `binary_claim_t`, aligned as they
    // are, and than a pass's BINARY_STAGE_OUT bytes.
    let mut stage = vec![0u64; 2048];
    let (mut proof, mut claim) = (Vec::new(), vec![0u64; 512]);
    let (mut out, mut length) = ([0; 256], 0);
    // SAFETY: each state has room, and the input and the seeds are laid out as the app's.
    unsafe {
        if binary_stage_start(stage.as_mut_ptr().cast(), opening.as_ptr().cast(), &input) != 0 {
            return None;
        }
        let result = loop {
            let result = binary_stage_pass(stage.as_mut_ptr().cast(), seeds, out.as_mut_ptr(), &mut length);
            proof.extend(&out[..length as usize]);
            if result != 0 {
                break result;
            }
        };
        binary_stage_end(stage.as_mut_ptr().cast(), claim.as_mut_ptr().cast(), opening.as_mut_ptr().cast());
        (result == 1).then_some((proof, claim))
    }
}

/// The app's `host_data_t`: what the app asks its host for.
#[repr(C)]
struct HostData {
    ask: extern "C" fn(*mut c_void, *const u8, u32) -> i32,
    read: extern "C" fn(*mut c_void, u32, u32, *mut u8, u32) -> i32,
    write: extern "C" fn(*mut c_void, u32, u32, *const u8, u32) -> i32,
    to: *mut c_void,
}

/// The first of host_data.h's streams that the app writes.
const RECORDS: u32 = 3;

impl HostData {
    fn new(host: &mut Host) -> Self {
        Self { ask: host_ask, read: host_read, write: host_write, to: (host as *mut Host).cast() }
    }
}

/// A host: the schedule, each slot's address, the weights it worked out when asked, and a
/// byte of a stream to spoil, which a check must catch.
#[derive(Clone)]
pub struct Host<'a> {
    pub steps: &'a [u8],
    addresses: &'a [u32],
    /// The slots' weights in the order of their addresses, then the derived wires'.
    weights: Vec<u8>,
    /// What the app handed over to read back, a stream after the other.
    records: Vec<Vec<u8>>,
    pub spoil: Option<(u32, usize)>,
}

impl<'a> Host<'a> {
    pub fn new(steps: &'a [u8], addresses: &'a [u32]) -> Self {
        Self { steps, addresses, weights: Vec::new(), records: vec![Vec::new(); 8], spoil: None }
    }
}

/// Works out the weights for the app's request, and puts the slots' in the order of their
/// addresses: the word additions' slots follow each other, and so do the rest.
pub extern "C" fn host_ask(to: *mut c_void, request: *const u8, length: u32) -> i32 {
    // SAFETY: the app passes the host it was given and a request of `length` bytes.
    let (host, request) = unsafe { (&mut *to.cast::<Host>(), slice::from_raw_parts(request, length as usize)) };
    let weights = host_weights(host.steps, request);
    let first = *host.addresses.iter().min().expect("slots");
    let rest = *host.addresses.iter().filter(|&&address| address >= 1 << 18).min().expect("slots");
    let words = host.addresses.iter().filter(|&&address| address < rest).count();
    host.weights = weights.clone();
    for (slot, &address) in host.addresses.iter().enumerate() {
        let place = if address < rest { address - first } else { words as u32 + address - rest };
        host.weights[16 * place as usize..][..16].copy_from_slice(&weights[16 * slot..][..16]);
    }
    0
}

/// Reads from the schedule, the derived wires' weights or the slots'.
pub extern "C" fn host_read(to: *mut c_void, stream: u32, offset: u32, out: *mut u8, length: u32) -> i32 {
    // SAFETY: the app passes the host it was given and room for `length` bytes.
    let (host, out) = unsafe { (&*to.cast::<Host>(), slice::from_raw_parts_mut(out, length as usize)) };
    let offset = offset as usize;
    let (from, start) = match stream {
        0 => (host.steps, offset),
        1 => (host.weights.as_slice(), 16 * host.addresses.len() + offset),
        2 => (host.weights.as_slice(), offset),
        _ => match host.records.get(stream.wrapping_sub(RECORDS) as usize) {
            Some(records) => (records.as_slice(), offset),
            None => return 1,
        },
    };
    let Some(bytes) = from.get(start..start + out.len()) else {
        return 1;
    };
    out.copy_from_slice(bytes);
    if let Some((spoiled, at)) = host.spoil {
        if spoiled == stream && (offset..offset + out.len()).contains(&at) {
            out[at - offset] ^= 1;
        }
    }
    0
}

/// Keeps bytes the app hands over.
pub extern "C" fn host_write(to: *mut c_void, stream: u32, offset: u32, data: *const u8, length: u32) -> i32 {
    // SAFETY: the app passes the host it was given and `length` bytes.
    let (host, data) = unsafe { (&mut *to.cast::<Host>(), slice::from_raw_parts(data, length as usize)) };
    let Some(records) = stream.checked_sub(RECORDS).and_then(|i| host.records.get_mut(i as usize)) else {
        return 1;
    };
    let end = offset as usize + data.len();
    if records.len() < end {
        records.resize(end, 0);
    }
    records[offset as usize..end].copy_from_slice(data);
    0
}

extern "C" {
    fn project_stage_run(
        stage: *mut c_void,
        claim: *mut c_void,
        opening: *mut c_void,
        binary: *const c_void,
        host: *const HostData,
        random: *const u8,
    ) -> i32;
    fn steps_start(reader: *mut c_void, host: *const HostData);
    fn steps_next(reader: *mut c_void, step: *mut *const c_void) -> u32;
    fn steps_hash(reader: *mut c_void, hash: *mut u8);
}

/// The hash the app's steps.c takes of the schedule.
pub fn app_steps_hash(steps: &[u8]) -> [u8; 32] {
    let mut host = Host::new(steps, &[]);
    let data = HostData::new(&mut host);
    // More room than steps.h's `steps_t`.
    let (mut reader, mut step, mut hash) = (vec![0u64; 512], std::ptr::null(), [0; 32]);
    // SAFETY: the reader has room, and the host is the one its calls expect.
    unsafe {
        steps_start(reader.as_mut_ptr().cast(), &data);
        while steps_next(reader.as_mut_ptr().cast(), &mut step) != 0 {}
        steps_hash(reader.as_mut_ptr().cast(), hash.as_mut_ptr());
    }
    hash
}

/// The claim the app's projection stage leaves from its binary stage's, as the app lays it
/// out, or `None` when the stage stops. It takes the second stream's transcript and leaves
/// it moved on.
pub fn app_project_stage(
    binary: &[u64],
    opening: &mut [u64; 128],
    host: &mut Host,
    random: [u8; 32],
) -> Option<Vec<u64>> {
    let data = HostData::new(host);
    // More room than project_stage.h's `project_stage_t` and `project_claim_t`.
    let (mut stage, mut claim) = (vec![0u64; 4096], vec![0u64; 64]);
    // SAFETY: each state has room, and the host is the one the stage's calls expect.
    let failed = unsafe {
        project_stage_run(
            stage.as_mut_ptr().cast(),
            claim.as_mut_ptr().cast(),
            opening.as_mut_ptr().cast(),
            binary.as_ptr().cast(),
            &data,
            random.as_ptr(),
        )
    };
    (failed == 0).then_some(claim)
}

extern "C" {
    fn ring_stage_start(
        stage: *mut c_void,
        opening: *const c_void,
        gates: *const c_void,
        bits: *const c_void,
        bitz: *const c_void,
        project: *const c_void,
    );
    fn ring_stage_pass(
        stage: *mut c_void,
        input: *const Input,
        seeds: *const [[u8; 32]; 6],
        host: *const HostData,
        out: *mut u8,
        length: *mut u32,
    ) -> u32;
    fn ring_stage_end(stage: *mut c_void, claim: *mut c_void, opening: *mut c_void);
}

/// The bytes of the opening's second stream that the app's ring switch stage writes after its
/// projection stage, from the claims the stages before it left, and the claim it leaves, as
/// the app lays it out. `opening` moves on.
pub fn app_ring_stage(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 6],
    opening: &mut [u64; 128],
    claims: [&[u64]; 4],
    host: &mut Host,
) -> Option<(Vec<u8>, Vec<u64>)> {
    let input = Input::new(key, extra, signed_message);
    let data = HostData::new(host);
    // More room than ring_stage.h's `ring_stage_t` and `ring_claim_t`, aligned as they are,
    // and than a pass's RING_STAGE_OUT bytes.
    let mut stage = vec![0u64; 4096];
    let (mut proof, mut claim) = (Vec::new(), vec![0u64; 64]);
    let (mut out, mut length) = ([0; 512], 0);
    let [gates, bits, bitz, project] = claims.map(|claim| claim.as_ptr().cast());
    // SAFETY: each state has room, the claims are the app's, and the host is the one the
    // stage's calls expect.
    unsafe {
        ring_stage_start(stage.as_mut_ptr().cast(), opening.as_ptr().cast(), gates, bits, bitz, project);
        let result = loop {
            let result =
                ring_stage_pass(stage.as_mut_ptr().cast(), &input, seeds, &data, out.as_mut_ptr(), &mut length);
            proof.extend(&out[..length as usize]);
            if result != 0 {
                break result;
            }
        };
        ring_stage_end(stage.as_mut_ptr().cast(), claim.as_mut_ptr().cast(), opening.as_mut_ptr().cast());
        (result == 1).then_some((proof, claim))
    }
}

extern "C" {
    fn trace_stage_run(
        stage: *mut c_void,
        claim: *mut c_void,
        opening: *const c_void,
        ring: *const c_void,
        binary: *const c_void,
        input: *const Input,
        seeds: *const [[u8; 32]; 6],
        host: *const HostData,
        key: *const u8,
        out: *mut u8,
    ) -> i32;
}

/// The bytes the app's trace stage writes at the end of the opening's second stream for a key,
/// after its ring switch stage, whose transcript and claim it takes with the binary stage's
/// claim, and the claim it leaves, as the app lays it out. `tags` is the key of the host's
/// tags.
pub fn app_trace_stage(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 6],
    opening: &[u64; 128],
    ring: &[u64],
    binary: &[u64],
    host: &mut Host,
    tags: &[u8; 32],
) -> Option<(Vec<u8>, Vec<u64>)> {
    let input = Input::new(key, extra, signed_message);
    let data = HostData::new(host);
    // More room than trace_stage.h's `trace_stage_t`, `trace_claim_t` and TRACE_STAGE_PROOF.
    let (mut stage, mut claim, mut out) = (vec![0u64; 2048], vec![0u64; 512], vec![0u8; 4096]);
    // SAFETY: each state has room, the claims are the app's, and the host is the one the
    // stage's calls expect.
    let failed = unsafe {
        trace_stage_run(
            stage.as_mut_ptr().cast(),
            claim.as_mut_ptr().cast(),
            opening.as_ptr().cast(),
            ring.as_ptr().cast(),
            binary.as_ptr().cast(),
            &input,
            seeds,
            &data,
            tags.as_ptr(),
            out.as_mut_ptr(),
        )
    };
    out.truncate(2080);
    (failed == 0).then_some((out, claim))
}

extern "C" {
    fn open_stage_start(
        stage: *mut c_void,
        claim: *const c_void,
        root: *const u8,
        mixer: *const u8,
        values: *const u8,
        salts: *const u8,
        host: *const HostData,
        key: *const u8,
    );
    /// Returns an `open_stage_result_t`.
    fn open_stage_pass(
        stage: *mut c_void,
        input: *const Input,
        seeds: *const [[u8; 32]; 6],
        out: *mut u8,
        length: *mut u32,
    ) -> i32;
}

/// The bytes the app's opening stage writes for a key, after its trace stage, whose claim it
/// takes with the commitment's root and binding values. `salts` is the seed of its second
/// tree's salts, and `tags` the key of the host's tags.
pub fn app_open_stage(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 6],
    trace: &[u64],
    root: &[u8; 32],
    values: &[u8; 32],
    salts: &[u8; 32],
    host: &mut Host,
    tags: &[u8; 32],
) -> Option<Vec<u8>> {
    let input = Input::new(key, extra, signed_message);
    let data = HostData::new(host);
    // More room than open_stage.h's `open_stage_t`, aligned as it is, and than a pass's
    // OPEN_STAGE_OUT bytes.
    let mut stage = vec![0u64; 8192];
    let (mut proof, mut out, mut length) = (Vec::new(), [0; 1024], 0);
    // SAFETY: the state has room, the claim is the app's, and the host is the one the stage's
    // calls expect.
    unsafe {
        open_stage_start(
            stage.as_mut_ptr().cast(),
            trace.as_ptr().cast(),
            root.as_ptr(),
            seeds[3].as_ptr(),
            values.as_ptr(),
            salts.as_ptr(),
            &data,
            tags.as_ptr(),
        );
        loop {
            let result = open_stage_pass(stage.as_mut_ptr().cast(), &input, seeds, out.as_mut_ptr(), &mut length);
            proof.extend(&out[..length as usize]);
            if result != 0 {
                break (result == 1).then_some(proof);
            }
        }
    }
}

/// prove.h's `prove_link_t`.
#[repr(C)]
struct Link {
    host: HostData,
    proof: extern "C" fn(*mut c_void, i32, *const u8, u32) -> i32,
    pass: extern "C" fn(*mut c_void, u32) -> i32,
    to: *mut c_void,
}

/// What a run of prove.c hands over: the proof's bytes before the opening's second stream,
/// that stream's, and the passes each stage took.
#[derive(Default)]
pub struct Run {
    pub head: Vec<u8>,
    pub second: Vec<u8>,
    pub passes: [u32; 9],
    /// What `prove_run` returned.
    pub stopped: i32,
    /// The bytes handed over before the run's glitch, once it has come.
    pub glitched: Option<usize>,
    /// ../glitch.c's step of the opening and the bytes handed over, before the last pass.
    pub last: (u32, usize),
    /// Which of ../glitch.c's glitches to do, and the run's memory.
    glitch: Option<(u32, *mut c_void)>,
}

/// Keeps the proof's next bytes.
extern "C" fn run_proof(to: *mut c_void, second: i32, bytes: *const u8, length: u32) -> i32 {
    // SAFETY: the app passes the run it was given and `length` bytes.
    let (run, bytes) = unsafe { (&mut *to.cast::<Run>(), slice::from_raw_parts(bytes, length as usize)) };
    if second == 0 { &mut run.head } else { &mut run.second }.extend(bytes);
    0
}

/// Counts a stage's pass, and does the run's glitch if this is its place.
extern "C" fn run_pass(to: *mut c_void, stage: u32) -> i32 {
    // SAFETY: the app passes the run it was given, whose memory is the app's.
    unsafe {
        let run = &mut *to.cast::<Run>();
        run.passes[stage as usize] += 1;
        if run.glitched.is_none() && run.glitch.is_some_and(|(which, memory)| glitch(memory, stage, which) != 0) {
            run.glitched = Some(run.head.len() + run.second.len());
        }
        if let Some((_, memory)) = run.glitch {
            run.last = (glitch_step(memory, stage), run.head.len() + run.second.len());
        }
    }
    0
}

extern "C" {
    /// ../glitch.c's.
    fn glitch(memory: *mut c_void, stage: u32, which: u32) -> i32;
    fn glitch_step(memory: *const c_void, stage: u32) -> u32;
    /// Returns 0, or one more than the stage that stopped.
    fn prove_run(memory: *mut c_void, input: *const Input, seeds: *const [[u8; 32]; 9], link: *const Link) -> i32;
    /// Makes a run's seeds of what was drawn for them, in place.
    fn prove_seeds(input: *const Input, seeds: *mut [[u8; 32]; 9]);
}

/// The seeds that prove.c's `prove_seeds` makes of `drawn` for a key: prove.h's nine.
pub fn app_seeds(key: [u8; 32], extra: [u8; 36], signed_message: [u8; 32], drawn: &[[u8; 32]; 9]) -> [[u8; 32]; 9] {
    let input = Input { key, extra, signed_message, ak: [[0; 32]; 2] };
    let mut seeds = *drawn;
    // SAFETY: the input and the seeds are laid out as the app's.
    unsafe { prove_seeds(&input, &mut seeds) };
    seeds
}

/// A run of the app's prove.c for a key, with one of ../glitch.c's glitches or none. `seeds`
/// are prove.h's `prove_seeds_t`: commit_message.h's six, the seed of the second tree's salts,
/// the point of the weights' check and the key of the tags.
pub fn app_run(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 9],
    host: &mut Host,
    glitch: Option<u32>,
) -> Run {
    let input = Input::new(key, extra, signed_message);
    // More room than prove.h's `prove_t`, aligned as it is.
    let mut memory = vec![0u64; 8192];
    let memory = memory.as_mut_ptr().cast();
    let mut run = Run { glitch: glitch.map(|which| (which, memory)), ..Run::default() };
    let link = Link { host: HostData::new(host), proof: run_proof, pass: run_pass, to: (&mut run as *mut Run).cast() };
    // SAFETY: the memory has room, and the input, the seeds and the link are laid out as the
    // app's.
    run.stopped = unsafe { prove_run(memory, &input, seeds, &link) };
    run
}

/// The proof the app's prove.c writes for a key, and the passes each of its stages took, or
/// `None` when it stops. The arguments are `app_run`'s.
pub fn app_prove(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 9],
    host: &mut Host,
) -> Option<(Vec<u8>, [u32; 9])> {
    let Run { mut head, second, passes, stopped, .. } = app_run(key, extra, signed_message, seeds, host, None);
    head.extend((second.len() as u32).to_le_bytes());
    head.extend(second);
    (stopped == 0).then_some((head, passes))
}

/// What prove.c sends its host in one call.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Sent {
    /// What the weights follow from.
    Ask(Vec<u8>),
    /// A read of a stream: the stream, the offset and the length.
    Read(u32, u32, u32),
    /// Bytes to keep: the stream, the offset and the bytes.
    Write(u32, u32, Vec<u8>),
    /// The proof's next bytes, and whether they are its second stream's.
    Proof(bool, Vec<u8>),
    /// A pass of a stage.
    Pass(u32),
}

/// What a hostile host does with one call.
#[derive(Clone, Debug)]
pub enum Twist {
    /// Answers a read with these bytes.
    Bytes(Vec<u8>),
    /// Writes this many bytes of a read's answer and fails, as a link that drops part way.
    Short(usize),
    /// Fails the call.
    Refuse,
}

/// A run of prove.c as its host saw it: each call, the answer to each (empty but for a
/// read), and what `prove_run` returned.
pub struct Told {
    pub sent: Vec<Sent>,
    pub answers: Vec<Vec<u8>>,
    pub stopped: i32,
}

/// A host that keeps every call and twists the ones it was told to, each by its place among
/// the run's calls.
struct Hostile<'a> {
    host: Host<'a>,
    twists: &'a [(usize, Twist)],
    sent: Vec<Sent>,
    answers: Vec<Vec<u8>>,
}

impl Hostile<'_> {
    /// Keeps a call, and returns the twist for it.
    fn take(&mut self, sent: Sent) -> Option<Twist> {
        let at = self.sent.len();
        self.sent.push(sent);
        self.answers.push(Vec::new());
        self.twists.iter().find(|(place, _)| *place == at).map(|(_, twist)| twist.clone())
    }
}

/// The hostile host a call was given.
fn hostile<'a>(to: *mut c_void) -> &'a mut Hostile<'a> {
    // SAFETY: the app passes the host it was given.
    unsafe { &mut *to.cast() }
}

/// host_data.h's `ask` on a hostile host.
extern "C" fn hostile_ask(to: *mut c_void, request: *const u8, length: u32) -> i32 {
    let hostile = hostile(to);
    // SAFETY: the app passes a request of `length` bytes.
    let bytes = unsafe { slice::from_raw_parts(request, length as usize) };
    if hostile.take(Sent::Ask(bytes.to_vec())).is_some() {
        return 1;
    }
    host_ask((&mut hostile.host as *mut Host).cast(), request, length)
}

/// host_data.h's `read` on a hostile host. A failed read leaves the rest of `out` as it was,
/// as the device's own read does when a later part of a long answer fails.
extern "C" fn hostile_read(to: *mut c_void, stream: u32, offset: u32, out: *mut u8, length: u32) -> i32 {
    let hostile = hostile(to);
    let twist = hostile.take(Sent::Read(stream, offset, length));
    let mut answer = vec![0; length as usize];
    let failed = host_read((&mut hostile.host as *mut Host).cast(), stream, offset, answer.as_mut_ptr(), length);
    let (kept, failed) = match twist {
        None => (if failed == 0 { answer.len() } else { 0 }, failed),
        Some(Twist::Bytes(bytes)) => {
            answer = bytes;
            assert_eq!(answer.len(), length as usize, "an answer of the length asked for");
            (answer.len(), 0)
        }
        Some(Twist::Short(kept)) => (kept.min(answer.len()), 1),
        Some(Twist::Refuse) => (0, 1),
    };
    // SAFETY: the app passes room for `length` bytes.
    unsafe { slice::from_raw_parts_mut(out, kept) }.copy_from_slice(&answer[..kept]);
    *hostile.answers.last_mut().expect("the call was kept") = answer;
    failed
}

/// host_data.h's `write` on a hostile host.
extern "C" fn hostile_write(to: *mut c_void, stream: u32, offset: u32, data: *const u8, length: u32) -> i32 {
    let hostile = hostile(to);
    // SAFETY: the app passes `length` bytes.
    let bytes = unsafe { slice::from_raw_parts(data, length as usize) };
    if hostile.take(Sent::Write(stream, offset, bytes.to_vec())).is_some() {
        return 1;
    }
    host_write((&mut hostile.host as *mut Host).cast(), stream, offset, data, length)
}

/// prove.h's `proof` on a hostile host.
extern "C" fn hostile_proof(to: *mut c_void, second: i32, bytes: *const u8, length: u32) -> i32 {
    // SAFETY: the app passes `length` bytes.
    let bytes = unsafe { slice::from_raw_parts(bytes, length as usize) };
    i32::from(hostile(to).take(Sent::Proof(second != 0, bytes.to_vec())).is_some())
}

/// prove.h's `pass` on a hostile host.
extern "C" fn hostile_pass(to: *mut c_void, stage: u32) -> i32 {
    i32::from(hostile(to).take(Sent::Pass(stage)).is_some())
}

/// A run of prove.c on a host that twists the calls `twists` names, each by its place among
/// the run's calls, and is honest with the rest. The other arguments are `app_view`'s.
pub fn app_hostile(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 9],
    steps: &[u8],
    addresses: &[u32],
    twists: &[(usize, Twist)],
) -> Told {
    let input = Input::new(key, extra, signed_message);
    let mut hostile = Hostile { host: Host::new(steps, addresses), twists, sent: Vec::new(), answers: Vec::new() };
    let to: *mut c_void = (&mut hostile as *mut Hostile).cast();
    let link = Link {
        host: HostData { ask: hostile_ask, read: hostile_read, write: hostile_write, to },
        proof: hostile_proof,
        pass: hostile_pass,
        to,
    };
    // More room than prove.h's `prove_t`, aligned as it is.
    let mut memory = vec![0u64; 8192];
    // SAFETY: the memory has room, and the input, the seeds and the link are laid out as the
    // app's.
    let stopped = unsafe { prove_run(memory.as_mut_ptr().cast(), &input, seeds, &link) };
    // However the run ended, prove.c left nothing in the memory it worked in.
    assert!(memory.iter().all(|word| *word == 0), "the prover's memory is wiped");
    Told { sent: hostile.sent, answers: hostile.answers, stopped }
}

extern "C" {
    /// `prove_run` in the view build (build.rs): its transcript ignores its messages, and it
    /// calls view/edges.c at each branch.
    fn view_prove_run(memory: *mut c_void, input: *const Input, seeds: *const [[u8; 32]; 9], link: *const Link) -> i32;
    fn view_branches() -> u32;
    fn view_branches_count(taken: *mut u64);
    fn view_branches_take(out: *mut [u64; 2]);
    fn view_branch_function(branch: u32, start: *mut usize, place: *mut usize) -> *const c_char;
}

/// The bytes of a record's tag, as host_data.h's `HOST_TAG`.
const TAG: usize = 16;

/// What a stage of a run showed its host.
#[derive(Clone, Default)]
pub struct StageView {
    /// A hash of every call of the stage as the host sees it, but for the bytes that may
    /// follow the secrets: the proof's, and the records' with their tags.
    pub requests: [u8; 32],
    /// The same, with the branches the stages' code took before each call.
    pub work: [u8; 32],
    /// How often the stage took each branch.
    pub taken: Vec<u64>,
}

/// A run of prove.c in the view build, as its host sees it.
#[derive(Clone)]
pub struct View {
    pub stages: Vec<StageView>,
    pub proof: Vec<u8>,
    /// The records handed over, in order: each one's stream and bytes without the tag. And how
    /// many had a tag that is not the keyed hash of the record under the run's key.
    pub records: Vec<(u32, Vec<u8>)>,
    pub bad_tags: usize,
    /// A line for each call, for finding where two runs part: the stage, the branches taken
    /// before the call and their hash, then the call's parts.
    pub calls: Vec<String>,
}

/// A run being watched.
struct Watch<'a> {
    host: Host<'a>,
    run: Run,
    tags: [u8; 32],
    requests: blake3::Hasher,
    work: blake3::Hasher,
    taken: Vec<u64>,
    view: View,
}

impl Watch<'_> {
    /// Takes a call's parts, and the branches taken since the call before.
    fn call(&mut self, parts: &[&[u8]]) {
        let mut branches = [0; 2];
        // SAFETY: the two numbers have room.
        unsafe { view_branches_take(&mut branches) };
        self.work.update(&branches[0].to_le_bytes()).update(&branches[1].to_le_bytes());
        if let [name, numbers @ ..] = parts {
            let hex = |part: &&[u8]| part.iter().map(|byte| format!("{byte:02x}")).collect();
            let numbers: Vec<String> = numbers.iter().map(hex).collect();
            self.view.calls.push(format!(
                "{} {} {:016x} {} {}",
                self.view.stages.len(),
                branches[0],
                branches[1],
                String::from_utf8_lossy(name),
                numbers.join(" ")
            ));
        }
        for part in parts {
            let length = (part.len() as u32).to_le_bytes();
            self.requests.update(&length).update(part);
            self.work.update(&length).update(part);
        }
    }

    /// Ends the stage: keeps what it showed, and starts the next with nothing.
    fn stage_end(&mut self) {
        self.call(&[]);
        self.view.stages.push(StageView {
            requests: *self.requests.finalize().as_bytes(),
            work: *self.work.finalize().as_bytes(),
            taken: self.taken.clone(),
        });
        self.requests.reset();
        self.work.reset();
        self.taken.fill(0);
    }
}

/// The watch a call was given.
fn watch<'a>(to: *mut c_void) -> &'a mut Watch<'a> {
    // SAFETY: the app passes the watch it was given.
    unsafe { &mut *to.cast() }
}

/// host_data.h's `ask`, watched.
extern "C" fn view_ask(to: *mut c_void, request: *const u8, length: u32) -> i32 {
    let watch = watch(to);
    // SAFETY: the app passes a request of `length` bytes.
    watch.call(&[b"ask", unsafe { slice::from_raw_parts(request, length as usize) }]);
    host_ask((&mut watch.host as *mut Host).cast(), request, length)
}

/// host_data.h's `read`, watched. What the host answers is its own.
extern "C" fn view_read(to: *mut c_void, stream: u32, offset: u32, out: *mut u8, length: u32) -> i32 {
    let watch = watch(to);
    watch.call(&[b"read", &stream.to_le_bytes(), &offset.to_le_bytes(), &length.to_le_bytes()]);
    host_read((&mut watch.host as *mut Host).cast(), stream, offset, out, length)
}

/// host_data.h's `write`, watched: checks the record's tag, and sets the record aside for the
/// caller to compare with other runs' and with the proof.
extern "C" fn view_write(to: *mut c_void, stream: u32, offset: u32, data: *const u8, length: u32) -> i32 {
    let watch = watch(to);
    // SAFETY: the app passes `length` bytes.
    let bytes = unsafe { slice::from_raw_parts(data, length as usize) };
    let Some(end) = bytes.len().checked_sub(TAG) else {
        return 1;
    };
    let (record, tag) = bytes.split_at(end);
    // host_data.c's tag: the keyed hash of the stream, the record's index and its bytes.
    let mut tagged = stream.to_le_bytes().to_vec();
    tagged.extend((offset / length).to_le_bytes());
    tagged.extend(record);
    watch.view.records.push((stream, record.to_vec()));
    watch.view.bad_tags += usize::from(blake3::keyed_hash(&watch.tags, &tagged).as_bytes()[..TAG] != *tag);
    watch.call(&[b"write", &stream.to_le_bytes(), &offset.to_le_bytes(), &length.to_le_bytes()]);
    host_write((&mut watch.host as *mut Host).cast(), stream, offset, data, length)
}

/// prove.h's `proof`, watched: the host sees how many bytes come, and the bytes are the proof.
extern "C" fn view_proof(to: *mut c_void, second: i32, bytes: *const u8, length: u32) -> i32 {
    let watch = watch(to);
    watch.call(&[b"proof", &second.to_le_bytes(), &length.to_le_bytes()]);
    run_proof((&mut watch.run as *mut Run).cast(), second, bytes, length)
}

/// prove.h's `pass`, watched. A stage ends at the first pass of the next.
extern "C" fn view_pass(to: *mut c_void, stage: u32) -> i32 {
    let watch = watch(to);
    while watch.view.stages.len() < stage as usize {
        watch.stage_end();
    }
    watch.call(&[b"pass", &stage.to_le_bytes()]);
    0
}

/// What a run of prove.c in the view build shows its host, or what `prove_run` returned when
/// it stops. The arguments are `app_prove`'s, with the schedule and the slots' addresses for
/// the host.
pub fn app_view(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 9],
    steps: &[u8],
    addresses: &[u32],
) -> Result<View, i32> {
    let input = Input::new(key, extra, signed_message);
    // SAFETY: the call reads a number.
    let branches = unsafe { view_branches() } as usize;
    let mut watch = Watch {
        host: Host::new(steps, addresses),
        run: Run::default(),
        tags: seeds[8],
        requests: blake3::Hasher::new(),
        work: blake3::Hasher::new(),
        taken: vec![0; branches + 1],
        view: View { stages: Vec::new(), proof: Vec::new(), records: Vec::new(), bad_tags: 0, calls: Vec::new() },
    };
    let to: *mut c_void = (&mut watch as *mut Watch).cast();
    let link = Link {
        host: HostData { ask: view_ask, read: view_read, write: view_write, to },
        proof: view_proof,
        pass: view_pass,
        to,
    };
    let mut memory = vec![0u64; 8192];
    let mut branches = [0; 2];
    // SAFETY: the counts have room for every branch until the last call takes them away, and
    // the rest is as in `app_prove`.
    let stopped = unsafe {
        view_branches_count(watch.taken.as_mut_ptr());
        view_branches_take(&mut branches);
        let stopped = view_prove_run(memory.as_mut_ptr().cast(), &input, seeds, &link);
        watch.stage_end();
        view_branches_count(core::ptr::null_mut());
        stopped
    };
    let Watch { run: Run { mut head, second, .. }, mut view, .. } = watch;
    head.extend((second.len() as u32).to_le_bytes());
    head.extend(second);
    view.proof = head;
    if stopped == 0 {
        Ok(view)
    } else {
        Err(stopped)
    }
}

extern "C" {
    fn commit_mask(seeds: *const [[u8; 32]; 9], index: u32) -> Gf;
    fn commit_pallas_pad(seeds: *const [[u8; 32]; 9], index: u32, value: *mut u64);
    fn commit_tail(seeds: *const [[u8; 32]; 9], offset: u32, out: *mut u8, length: u32);
}

/// The masks the C draws from a run's seeds: commit_layout.h's 751, its 31 Pallas pads, and
/// the 150 words of the bridge's pads.
pub fn app_masks(seeds: &[[u8; 32]; 9]) -> (Vec<u128>, Vec<[u64; 4]>, Vec<u64>) {
    // SAFETY: a commit_seeds_t is the first six of the seeds, and each buffer is as long as
    // what is written.
    unsafe {
        let masks = (0..751).map(|i| commit_mask(seeds, i)).map(|mask| u128::from(mask.hi) << 64 | u128::from(mask.lo));
        let pad = |i| {
            let mut pad = [0; 4];
            commit_pallas_pad(seeds, i, pad.as_mut_ptr());
            pad
        };
        let mut tail = vec![0; 300];
        commit_tail(seeds, 0, tail.as_mut_ptr().cast(), 2400);
        (masks.collect(), (0..31).map(pad).collect(), tail)
    }
}

/// The C's transcript_grind on the transcript at `at` in a copy of the device's memory. Returns
/// `None` if what is there cannot be one.
pub fn app_grind(ram: &mut [u8], at: usize, bits: u32) -> Option<u64> {
    /// transcript.h's `transcript_t`, which has the same layout there.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Transcript {
        mode: [u32; 9],
        chain: [u32; 8],
        block: [u8; 64],
        filled: u32,
        blocks: u32,
        chunks: u32,
        height: u32,
        subtrees: [[u32; 8]; 12],
    }
    extern "C" {
        fn transcript_grind(transcript: *mut Transcript, bits: u32) -> u64;
    }
    let bytes = ram.get_mut(at..at.checked_add(size_of::<Transcript>())?)?;
    // SAFETY: any bytes are a `Transcript`, and these are as many.
    let mut transcript: Transcript = unsafe { bytes.as_ptr().cast::<Transcript>().read_unaligned() };
    let Transcript { filled, blocks, height, .. } = transcript;
    if filled > 64 || blocks > 15 || height > 11 || !(1..=20).contains(&bits) {
        return None;
    }
    // SAFETY: the counts are in range, so the C stays inside the transcript.
    let nonce = unsafe { transcript_grind(&mut transcript, bits) };
    // SAFETY: as above.
    unsafe { bytes.as_mut_ptr().cast::<Transcript>().write_unaligned(transcript) };
    Some(nonce)
}

/// The product of two values of the binary field, each as its 16 bytes read lowest first.
pub fn field_product(a: u128, b: u128) -> u128 {
    let value = |x: u128| Gf { lo: x as u64, hi: (x >> 64) as u64 };
    // SAFETY: gf_mul takes and returns values.
    let product = unsafe { gf_mul(value(a), value(b)) };
    u128::from(product.lo) | u128::from(product.hi) << 64
}

/// The function of the view build that holds a branch, where the function starts, and how
/// far into it the branch is, if a run took the branch.
pub fn view_function(branch: usize) -> Option<(String, usize, usize)> {
    let (mut start, mut place) = (0, 0);
    // SAFETY: the branch is one of the build's, and a name is a C string that stays.
    let name = unsafe { view_branch_function(branch as u32, &mut start, &mut place) };
    (!name.is_null()).then(|| (unsafe { CStr::from_ptr(name) }.to_string_lossy().into_owned(), start, place - start))
}

#[no_mangle]
pub unsafe extern "C" fn cx_math_invprimem_no_throw(r: *mut u8, a: *const u8, _m: *const u8, _len: usize) -> u32 {
    write(r, read::<Base>(a).invert().expect("not zero"));
    0
}

extern "C" {
    /// gf.c's product in the binary field.
    fn gf_mul(a: Gf, b: Gf) -> Gf;
    /// host/weights.c's weights for a request, in a buffer of `out_len` bytes that malloc gave.
    fn weights_compute(
        steps: *const u8,
        steps_len: usize,
        request: *const u8,
        request_len: usize,
        out_len: *mut usize,
    ) -> *mut u8;
    fn free(buffer: *mut c_void);
}

/// The weights a device's host works out for the prover's `request` over the step stream.
pub fn host_weights(steps: &[u8], request: &[u8]) -> Vec<u8> {
    let mut length = 0;
    // SAFETY: the buffers are valid for their lengths, and the result is copied and freed.
    unsafe {
        let weights = weights_compute(steps.as_ptr(), steps.len(), request.as_ptr(), request.len(), &mut length);
        assert!(!weights.is_null(), "the request fits the stream");
        let copy = slice::from_raw_parts(weights, length).to_vec();
        free(weights.cast());
        copy
    }
}
