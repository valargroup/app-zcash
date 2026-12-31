//! Whole runs of the app's prove.c: on an honest host, on one that lies, and in the view build, which
//! keeps what a host sees.

use std::{ffi::c_void, slice};

use crate::{
    host::{host_ask, host_read, host_write, record, Host, HostData, MOST},
    witness::Input,
};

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
    fn prove_run(memory: *mut c_void, input: *const Input, seeds: *mut [[u8; 32]; 8], link: *const Link) -> i32;
    /// Makes a run's seeds of what was drawn for them, in place.
    fn prove_seeds(input: *const Input, seeds: *mut [[u8; 32]; 8]);
}

/// The seeds that prove.c's `prove_seeds` makes of `drawn` for a key: prove.h's eight.
pub fn app_seeds(key: [u8; 32], extra: [u8; 36], signed_message: [u8; 32], drawn: &[[u8; 32]; 8]) -> [[u8; 32]; 8] {
    let input = Input { key, extra, signed_message, trapdoor: [0; 32], ak: [[0; 32]; 2], slopes: [[0; 4]; 63] };
    let mut seeds = *drawn;
    // SAFETY: the input and the seeds are laid out as the app's.
    unsafe { prove_seeds(&input, &mut seeds) };
    seeds
}

/// A run of the app's prove.c for a key, with one of ../glitch.c's glitches or none. `seeds`
/// are prove.h's `prove_seeds_t`: commit_message.h's five, the seed of the second tree's salts,
/// the point of the weights' check and the key of the tags.
pub fn app_run(
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 8],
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
    seeds: &[[u8; 32]; 8],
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
extern "C" fn hostile_write(to: *mut c_void, stream: u32, offset: u32, data: *const u8, end: *const u8) -> i32 {
    let hostile = hostile(to);
    if hostile.take(Sent::Write(stream, offset, record(data, end).to_vec())).is_some() {
        return 1;
    }
    host_write((&mut hostile.host as *mut Host).cast(), stream, offset, data, end)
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
    seeds: &[[u8; 32]; 8],
    steps: &[u8],
    addresses: &[u32],
    twists: &[(usize, Twist)],
) -> Told {
    let input = Input::new(key, extra, signed_message);
    let mut hostile = Hostile { host: Host::new(steps, addresses), twists, sent: Vec::new(), answers: Vec::new() };
    let to: *mut c_void = (&mut hostile as *mut Hostile).cast();
    let link = Link {
        host: HostData { ask: hostile_ask, read: hostile_read, write: hostile_write, to, most: MOST },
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
    fn view_prove_run(memory: *mut c_void, input: *const Input, seeds: *mut [[u8; 32]; 8], link: *const Link) -> i32;
    fn view_branches_take(out: *mut [u64; 2]);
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
}

/// A run being watched.
struct Watch<'a> {
    host: Host<'a>,
    run: Run,
    tags: [u8; 32],
    requests: blake2s_simd::State,
    work: blake2s_simd::State,
    view: View,
}

impl Watch<'_> {
    /// Takes a call's parts, and the branches taken since the call before.
    fn call(&mut self, parts: &[&[u8]]) {
        let mut branches = [0; 2];
        // SAFETY: the two numbers have room.
        unsafe { view_branches_take(&mut branches) };
        self.work.update(&branches[0].to_le_bytes()).update(&branches[1].to_le_bytes());
        for part in parts {
            let length = (part.len() as u32).to_le_bytes();
            self.requests.update(&length).update(part);
            self.work.update(&length).update(part);
        }
    }

    /// Ends the stage: keeps what it showed, and starts the next with nothing.
    fn stage_end(&mut self) {
        self.call(&[]);
        let [requests, work] = [&self.requests, &self.work].map(|hash| *hash.finalize().as_array());
        self.view.stages.push(StageView { requests, work });
        self.requests = blake2s_simd::State::new();
        self.work = blake2s_simd::State::new();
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
extern "C" fn view_write(to: *mut c_void, stream: u32, offset: u32, data: *const u8, end: *const u8) -> i32 {
    let watch = watch(to);
    let bytes = record(data, end);
    let length = bytes.len() as u32;
    let Some(tag) = bytes.len().checked_sub(TAG) else {
        return 1;
    };
    let (record, tag) = bytes.split_at(tag);
    // host_data.c's tag: the keyed hash of the stream, the record's index and its bytes.
    let mut tagged = stream.to_le_bytes().to_vec();
    tagged.extend((offset / length).to_le_bytes());
    tagged.extend(record);
    watch.view.records.push((stream, record.to_vec()));
    watch.view.bad_tags += usize::from(keyed_hash(&watch.tags, &tagged)[..TAG] != *tag);
    watch.call(&[b"write", &stream.to_le_bytes(), &offset.to_le_bytes(), &length.to_le_bytes()]);
    host_write((&mut watch.host as *mut Host).cast(), stream, offset, data, end)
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
    seeds: &[[u8; 32]; 8],
    steps: &[u8],
    addresses: &[u32],
) -> Result<View, i32> {
    let input = Input::new(key, extra, signed_message);
    let mut watch = Watch {
        host: Host::new(steps, addresses),
        run: Run::default(),
        tags: seeds[7],
        requests: blake2s_simd::State::new(),
        work: blake2s_simd::State::new(),
        view: View { stages: Vec::new(), proof: Vec::new(), records: Vec::new(), bad_tags: 0 },
    };
    let to: *mut c_void = (&mut watch as *mut Watch).cast();
    let link = Link {
        host: HostData { ask: view_ask, read: view_read, write: view_write, to, most: MOST },
        proof: view_proof,
        pass: view_pass,
        to,
    };
    let mut memory = vec![0u64; 8192];
    let mut branches = [0; 2];
    // SAFETY: the two numbers have room, and the rest is as in `app_prove`.
    let stopped = unsafe {
        view_branches_take(&mut branches);
        view_prove_run(memory.as_mut_ptr().cast(), &input, &mut seeds.clone(), &link)
    };
    watch.stage_end();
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
