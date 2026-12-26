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
    trapdoor: [u8; 32],
    ak: [[u8; 32]; 2],
    slopes: [[u64; 4]; 63],
}

impl Input {
    /// An input as the app has it when a run starts.
    fn new(key: [u8; 32], extra: [u8; 36], signed_message: [u8; 32]) -> Self {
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

/// gf.h's `gf_t`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Gf {
    lo: u64,
    hi: u64,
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

/// A host: the schedule, each slot's address, and the weights it worked out when asked.
#[derive(Clone)]
pub struct Host<'a> {
    pub steps: &'a [u8],
    addresses: &'a [u32],
    /// The slots' weights in the order of their addresses, folded as often as the app asked,
    /// and the first place and the end of the word additions' weights and of the rest's.
    slots: Vec<u8>,
    runs: [(u32, u32); 2],
    /// The derived wires' weights.
    derived: Vec<u8>,
    /// What the app handed over to read back, a stream after the other.
    records: Vec<Vec<u8>>,
}

impl<'a> Host<'a> {
    pub fn new(steps: &'a [u8], addresses: &'a [u32]) -> Self {
        Self {
            steps,
            addresses,
            slots: Vec::new(),
            runs: [(0, 0); 2],
            derived: Vec::new(),
            records: vec![Vec::new(); 8],
        }
    }
}

/// Works out the weights for the app's request, and puts the slots' in the order of their
/// addresses: the word additions' slots follow each other, and so do the rest. A request that
/// starts with a zero has the slots' weights folded at its four challenges instead.
pub extern "C" fn host_ask(to: *mut c_void, request: *const u8, length: u32) -> i32 {
    // SAFETY: the app passes the host it was given and a request of `length` bytes.
    let (host, request) = unsafe { (&mut *to.cast::<Host>(), slice::from_raw_parts(request, length as usize)) };
    if request.first() == Some(&0) {
        // Only weights this host has worked out are folded, and at four challenges. Anything else
        // is refused: weights_fold takes its count on trust.
        if request.len() != 2 + 64 || host.runs.iter().any(|(first, end)| first >= end) {
            return 1;
        }
        let (mut folded, mut from) = (Vec::new(), 0);
        for (first, end) in &mut host.runs {
            let count = 16 * (*end - *first) as usize;
            folded.extend(host_fold(&host.slots[from..from + count], *first, *end, &request[2..]));
            from += count;
            (*first, *end) = (*first >> 4, ((*end - 1) >> 4) + 1);
        }
        host.slots = folded;
        return 0;
    }
    let weights = host_weights(host.steps, request);
    let first = *host.addresses.iter().min().expect("slots");
    let rest = *host.addresses.iter().filter(|&&address| address >= 1 << 18).min().expect("slots");
    let words = host.addresses.iter().filter(|&&address| address < rest).count() as u32;
    let slots = 16 * host.addresses.len();
    host.slots = weights[..slots].to_vec();
    host.derived = weights[slots..].to_vec();
    host.runs = [(first, first + words), (rest, rest + host.addresses.len() as u32 - words)];
    for (slot, &address) in host.addresses.iter().enumerate() {
        let place = if address < rest { address - first } else { words + address - rest };
        host.slots[16 * place as usize..][..16].copy_from_slice(&weights[16 * slot..][..16]);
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
        1 => (host.derived.as_slice(), offset),
        2 => (host.slots.as_slice(), offset),
        _ => match host.records.get(stream.wrapping_sub(RECORDS) as usize) {
            Some(records) => (records.as_slice(), offset),
            None => return 1,
        },
    };
    let Some(bytes) = from.get(start..start + out.len()) else {
        return 1;
    };
    out.copy_from_slice(bytes);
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

/// prove.h's `prove_link_t`.
#[repr(C)]
struct Link {
    host: HostData,
    proof: extern "C" fn(*mut c_void, i32, *const u8, u32) -> i32,
    pass: extern "C" fn(*mut c_void, u32) -> i32,
    to: *mut c_void,
}

/// What a run of prove.c hands over: the proof's bytes before the opening's second stream, and
/// that stream's.
#[derive(Default)]
pub struct Run {
    pub head: Vec<u8>,
    pub second: Vec<u8>,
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

/// Does the run's glitch if this pass is its place.
extern "C" fn run_pass(to: *mut c_void, stage: u32) -> i32 {
    // SAFETY: the app passes the run it was given, whose memory is the app's.
    unsafe {
        let run = &mut *to.cast::<Run>();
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
    fn prove_run(memory: *mut c_void, input: *const Input, seeds: *mut [[u8; 32]; 9], link: *const Link) -> i32;
    /// Makes a run's seeds of what was drawn for them, in place.
    fn prove_seeds(input: *const Input, seeds: *mut [[u8; 32]; 9]);
}

/// The seeds that prove.c's `prove_seeds` makes of `drawn` for a key: prove.h's nine.
pub fn app_seeds(key: [u8; 32], extra: [u8; 36], signed_message: [u8; 32], drawn: &[[u8; 32]; 9]) -> [[u8; 32]; 9] {
    let input = Input { key, extra, signed_message, trapdoor: [0; 32], ak: [[0; 32]; 2], slopes: [[0; 4]; 63] };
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
    run.stopped = unsafe { prove_run(memory, &input, &mut seeds.clone(), &link) };
    run
}

/// The proof the app's prove.c writes for a key, or `None` when it stops. The arguments are
/// `app_run`'s.
pub fn app_prove(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 9],
    host: &mut Host,
) -> Option<Vec<u8>> {
    let Run { mut head, second, stopped, .. } = app_run(key, extra, signed_message, seeds, host, None);
    head.extend((second.len() as u32).to_le_bytes());
    head.extend(second);
    (stopped == 0).then_some(head)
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
    let stopped = unsafe { prove_run(memory.as_mut_ptr().cast(), &input, &mut seeds.clone(), &link) };
    // However the run ended, prove.c left nothing in the memory it worked in.
    assert!(memory.iter().all(|word| *word == 0), "the prover's memory is wiped");
    Told { sent: hostile.sent, answers: hostile.answers, stopped }
}

extern "C" {
    /// `prove_run` in the view build (build.rs): its transcript ignores its messages, and it
    /// calls view/edges.c at each branch.
    fn view_prove_run(memory: *mut c_void, input: *const Input, seeds: *mut [[u8; 32]; 9], link: *const Link) -> i32;
    fn view_branches() -> u32;
    fn view_branches_count(taken: *mut u64);
    fn view_branches_take(out: *mut [u64; 2]);
    fn view_branch_function(branch: u32, start: *mut usize, place: *mut usize) -> *const c_char;
}

/// The bytes of a record's tag, as host_data.h's `HOST_TAG`.
const TAG: usize = 16;

/// BLAKE2s of `bytes` under `key`, as host_data.c hashes a record.
fn keyed_hash(key: &[u8; 32], bytes: &[u8]) -> [u8; 32] {
    *blake2s_simd::Params::new().key(key).hash(bytes).as_array()
}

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
    requests: blake2s_simd::State,
    work: blake2s_simd::State,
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
            requests: *self.requests.finalize().as_array(),
            work: *self.work.finalize().as_array(),
            taken: self.taken.clone(),
        });
        self.requests = blake2s_simd::State::new();
        self.work = blake2s_simd::State::new();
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
    watch.view.bad_tags += usize::from(keyed_hash(&watch.tags, &tagged)[..TAG] != *tag);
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
        requests: blake2s_simd::State::new(),
        work: blake2s_simd::State::new(),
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
        let stopped = view_prove_run(memory.as_mut_ptr().cast(), &input, &mut seeds.clone(), &link);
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
    fn blake2x_open(seed: *mut [u8; 32], label: *const c_char);
    fn commit_seeds_open(seeds: *mut [[u8; 32]; 9]);
    fn commit_mask(seeds: *const [[u8; 32]; 9], index: u32) -> Gf;
    fn commit_pallas_pad(seeds: *const [[u8; 32]; 9], index: u32, value: *mut u64);
    fn commit_tail(seeds: *const [[u8; 32]; 9], offset: u32, out: *mut u8, length: u32);
}

/// The masks the C draws from a run's seeds: commit_layout.h's 751, its 31 Pallas pads, and
/// the 150 words of the bridge's pads. Then the streams that prove.c turns the seeds into.
#[allow(clippy::type_complexity)]
pub fn app_masks(seeds: &[[u8; 32]; 9]) -> (Vec<u128>, Vec<[u64; 4]>, Vec<u64>, [[u8; 32]; 9]) {
    let mut seeds = *seeds;
    // SAFETY: a commit_seeds_t is the first six of the seeds, and each buffer is as long as
    // what is written.
    unsafe {
        commit_seeds_open(&mut seeds);
        blake2x_open(&mut seeds[6], c"Hinoki/S1/row-salts".as_ptr());
        let masks = (0..751).map(|i| commit_mask(&seeds, i)).map(|mask| u128::from(mask.hi) << 64 | u128::from(mask.lo));
        let pad = |i| {
            let mut pad = [0; 4];
            commit_pallas_pad(&seeds, i, pad.as_mut_ptr());
            pad
        };
        let mut tail = vec![0; 300];
        commit_tail(&seeds, 0, tail.as_mut_ptr().cast(), 2400);
        (masks.collect(), (0..31).map(pad).collect(), tail, seeds)
    }
}

/// The C's transcript_grind on the transcript at `at` in a copy of the device's memory. Returns
/// `None` if what is there cannot be one.
pub fn app_grind(ram: &mut [u8], at: usize, bits: u32) -> Option<u64> {
    /// blake2s.h's `blake2s_t`, which has the same layout there.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Transcript {
        chain: [u32; 8],
        block: [u8; 64],
        filled: u32,
        before: u32,
    }
    extern "C" {
        fn transcript_grind(transcript: *mut Transcript, bits: u32) -> u64;
    }
    let bytes = ram.get_mut(at..at.checked_add(size_of::<Transcript>())?)?;
    // SAFETY: any bytes are a `Transcript`, and these are as many.
    let mut transcript: Transcript = unsafe { bytes.as_ptr().cast::<Transcript>().read_unaligned() };
    if transcript.filled > 64 || !(1..=20).contains(&bits) {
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
    /// host/weights.c's fold of the weights of the places `first` to `end`, in a buffer of
    /// `out_len` bytes that malloc gave.
    fn weights_fold(weights: *const u8, first: u32, end: u32, challenges: *const u8, out_len: *mut usize) -> *mut u8;
    fn free(buffer: *mut c_void);
}

/// The weights of the places `first` to `end` as a device's host folds them at four challenges.
fn host_fold(weights: &[u8], first: u32, end: u32, challenges: &[u8]) -> Vec<u8> {
    assert!(weights.len() == 16 * (end - first) as usize && challenges.len() == 64, "a fold's request");
    let mut length = 0;
    // SAFETY: the buffers are valid for their lengths, and the result is copied and freed.
    unsafe {
        let folded = weights_fold(weights.as_ptr(), first, end, challenges.as_ptr(), &mut length);
        let copy = slice::from_raw_parts(folded, length).to_vec();
        free(folded.cast());
        copy
    }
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
