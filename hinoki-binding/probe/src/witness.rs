//! The app's witness.c and its two bit generators, and the check of what they make against orchard
//! and halo2.

use std::{cell::RefCell, ffi::c_void, slice};

use ff::PrimeField;
use pasta_curves::pallas::Base;
use prover::DeviceKey;

use crate::{commitment, core_key, made_up, EXTRA};

/// witness.h's `witness_input_t`.
#[repr(C)]
pub struct Input {
    pub key: [u8; 32],
    pub extra: [u8; 36],
    pub signed_message: [u8; 32],
    pub trapdoor: [u8; 32],
    pub ak: [[u8; 32]; 2],
    pub slopes: [[u64; 4]; 63],
}

impl Input {
    /// An input as the app has it when a run starts.
    pub fn new(key: [u8; 32], extra: [u8; 36], signed_message: [u8; 32]) -> Self {
        let mut input = Self { key, extra, signed_message, trapdoor: [0; 32], ak: [[0; 32]; 2], slopes: [[0; 4]; 63] };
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
    // More room than the 568 bytes of cell_bits.h's `cell_bits_t`, aligned as its words are.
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

/// The app's witness as the prover takes it: the public values' two columns, the hashes' input
/// bits and the cells.
pub fn tape([public, bits, cells]: &[Vec<u8>; 3]) -> (Vec<Vec<Base>>, Vec<bool>, Vec<Base>) {
    let values = |bytes: &[u8]| -> Vec<Base> {
        let encodings = bytes.chunks(32).map(|bytes| bytes.try_into().expect("whole elements"));
        encodings.map(|bytes| Base::from_repr(bytes).expect("a field element")).collect()
    };
    let instance = values(public);
    let (committed, signed) = instance.split_at(8);
    let bits = bits.iter().map(|&bit| bit == 1).collect();
    (vec![committed.to_vec(), signed.to_vec()], bits, values(cells))
}

/// Whether the app's witness has orchard's public values and satisfies the statement. No equation
/// covers the message, which only the transcript binds.
fn check_witness(
    device: &DeviceKey,
    key: [u8; 32],
    extra: [u8; EXTRA],
    message: [u8; 32],
    witness: &[Vec<u8>; 3],
) -> bool {
    let mut expected: Vec<u8> =
        commitment(key, extra).to_bytes().chunks(8).flat_map(|word| [word, &[0; 24]].concat()).collect();
    for half in message.chunks(16) {
        expected.extend([half, &[0; 16]].concat());
    }
    let (instance, bits, cells) = tape(witness);
    let instance: Vec<&[_]> = instance.iter().map(Vec::as_slice).collect();
    witness[0] == expected && device.satisfied(&instance, &bits, &cells)
}

/// Checks the app's witness for `count` spending keys made from a counter: that it satisfies
/// the statement, and that the packed witness the app's hash_bits.c and cell_bits.c make from
/// it is the prover's.
pub fn check_witnesses(count: u32) -> bool {
    let core = core_key();
    let (mut good, mut packed) = (0, 0);
    for (key, extra, message) in made_up().take(count as usize) {
        let made = app_witness(key, extra, message);
        good += u32::from(check_witness(&core, key, extra, message, &made));
        let (instance, bits, tape) = tape(&made);
        let instance: Vec<&[_]> = instance.iter().map(Vec::as_slice).collect();
        let expected = core.packed_witness(&instance, &bits, &tape).expect("the witness packs");
        packed += u32::from(app_packed_witness(&made.concat(), expected.len()) == expected);
    }
    println!("witness.c: {good} of {count} witnesses match orchard's values and satisfy its statement");
    println!("hash_bits.c and cell_bits.c: {packed} of {count} the same packed witness as the prover's");
    good == count && packed == count
}
