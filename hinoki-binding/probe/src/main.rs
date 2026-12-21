//! Runs the Keystone firmware's low-memory Hinoki binding prover on the host and reports, per
//! prover stage, what it holds in memory: the peak, and each large allocation with the call
//! site that made it. This is the inventory a Ledger port has to fit into about 40 KB of RAM.

extern crate alloc;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicUsize, Ordering};

use pasta_curves::pallas::Base as Fp;

#[macro_use]
#[path = "../../core/src/hinoki_shim.rs"]
mod hinoki_shim;
#[allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]
#[rustfmt::skip]
#[path = "../../core/src/hinoki_prover/mod.rs"]
mod hinoki_prover;

use hinoki_prover::{self as prover, DeviceKey};

/// What the prover port takes from the firmware's `hinoki` module.
mod hinoki {
    use std::cell::RefCell;

    #[inline(always)]
    fn bmul32(x: u32, y: u32) -> u64 {
        let lanes = |v: u32| -> [u32; 4] { core::array::from_fn(|i| v & (0x1111_1111 << i)) };
        let [x0, x1, x2, x3] = lanes(x);
        let [y0, y1, y2, y3] = lanes(y);
        let mul = |a: u32, b: u32| u64::from(a) * u64::from(b);
        const LANE: u64 = 0x1111_1111_1111_1111;
        ((mul(x0, y0) ^ mul(x1, y3) ^ mul(x2, y2) ^ mul(x3, y1)) & LANE)
            | ((mul(x0, y1) ^ mul(x1, y0) ^ mul(x2, y3) ^ mul(x3, y2)) & (LANE << 1))
            | ((mul(x0, y2) ^ mul(x1, y1) ^ mul(x2, y0) ^ mul(x3, y3)) & (LANE << 2))
            | ((mul(x0, y3) ^ mul(x1, y2) ^ mul(x2, y1) ^ mul(x3, y0)) & (LANE << 3))
    }

    /// The firmware's constant-time 64-bit carry-less multiply, in Rust.
    #[inline(never)]
    pub(crate) fn clmul64(a: u64, b: u64) -> u128 {
        let (a0, a1) = (a as u32, (a >> 32) as u32);
        let (b0, b1) = (b as u32, (b >> 32) as u32);
        let low = bmul32(a0, b0);
        let high = bmul32(a1, b1);
        let middle = bmul32(a0 ^ a1, b0 ^ b1) ^ low ^ high;
        u128::from(low) ^ (u128::from(middle) << 32) ^ (u128::from(high) << 64)
    }

    /// The firmware's constant-time field multiply, in Rust.
    #[inline(always)]
    pub(crate) fn f128_mul(left: u128, right: u128) -> u128 {
        let (a, b) = (left as u64, (left >> 64) as u64);
        let (c, d) = (right as u64, (right >> 64) as u64);
        let (low, middle, high) = (clmul64(a, c), clmul64(a ^ b, c ^ d), clmul64(b, d));
        let cross = middle ^ low ^ high;
        let (low, high) = (low ^ (cross << 64), high ^ (cross >> 64));
        let spill = (high >> 127) ^ (high >> 126) ^ (high >> 121);
        low ^ high
            ^ (high << 1)
            ^ (high << 2)
            ^ (high << 7)
            ^ spill
            ^ (spill << 1)
            ^ (spill << 2)
            ^ (spill << 7)
    }

    /// The field's generator raised to `exponent`, by squaring.
    pub(crate) fn power(exponent: u128) -> u128 {
        let (mut result, mut power) = (1u128, 2u128);
        for bit in 0..128 {
            if exponent >> bit & 1 == 1 {
                result = f128_mul(result, power);
            }
            power = f128_mul(power, power);
        }
        result
    }

    std::thread_local! {
        /// The schedule frames file and where each frame ends.
        pub(crate) static FRAMES: RefCell<(Vec<u8>, Vec<usize>, usize)> = const { RefCell::new((Vec::new(), Vec::new(), 0)) };
    }

    /// No row-image cache: the probe measures the prover's least memory.
    pub(crate) fn image_cache_buffers(_bytes: usize) -> Vec<Vec<u128>> {
        Vec::new()
    }

    std::thread_local! {
        /// The schedule's step stream and where its file is.
        pub(crate) static STEPS: RefCell<(Vec<u8>, String)> = const { RefCell::new((Vec::new(), String::new())) };
        /// The binary projection's weights, the slots' and then the derived wires'.
        static WEIGHTS: RefCell<[Vec<u8>; 2]> = const { RefCell::new([Vec::new(), Vec::new()]) };
    }

    /// The length of the step stream.
    pub(crate) fn steps_len() -> usize {
        STEPS.with(|steps| steps.borrow().0.len())
    }

    /// Fills `bytes` from the step stream, starting at `offset`.
    pub(crate) fn read_steps(offset: usize, bytes: &mut [u8]) {
        STEPS.with(|steps| bytes.copy_from_slice(&steps.borrow().0[offset..][..bytes.len()]));
    }

    /// Works out the binary projection's weights with the host's helper, `build/weights` from
    /// host/weights.c, as a device's page server does.
    pub(crate) fn request_weights(request: &[u8]) {
        use std::io::Write;
        let path = STEPS.with(|steps| steps.borrow().1.clone());
        let mut helper = std::process::Command::new("build/weights")
            .arg(path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("build/weights runs");
        helper.stdin.take().unwrap().write_all(request).unwrap();
        let mut weights = helper.wait_with_output().expect("build/weights answers").stdout;
        let slots = 16 * u32::from_le_bytes(request[2..6].try_into().unwrap()) as usize;
        let derived = weights.split_off(slots);
        WEIGHTS.with(|files| *files.borrow_mut() = [weights, derived]);
    }

    /// Fills `bytes` from the weights of the slots or of the derived wires, starting at
    /// `offset`.
    pub(crate) fn read_weights(derived: bool, offset: usize, bytes: &mut [u8]) {
        WEIGHTS.with(|files| {
            bytes.copy_from_slice(&files.borrow()[usize::from(derived)][offset..][..bytes.len()])
        });
    }

    pub(crate) fn with_schedule_frame<R>(index: usize, visit: impl FnOnce(&[u8]) -> R) -> R {
        FRAMES.with(|frames| {
            let (bytes, ends, start) = &*frames.borrow();
            let begin = index.checked_sub(1).map_or(0, |previous| ends[previous]);
            super::FRAME_READS.with(|reads| reads.borrow_mut().push((index, ends[index] - begin)));
            visit(&bytes[start + begin..start + ends[index]])
        })
    }
}

std::thread_local! {
    /// Each schedule frame read: its index and compressed size.
    static FRAME_READS: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
    static IN_ALLOC: Cell<bool> = const { Cell::new(false) };
    /// Live large allocations: address, size, the stage that made them, and their call site.
    static LARGE: RefCell<Vec<(usize, usize, usize, String)>> = const { RefCell::new(Vec::new()) };
    static STAGE_NAMES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static STAGE: AtomicUsize = AtomicUsize::new(0);
static TRACK: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Allocations at least this large are listed by call site.
const LARGE_BYTES: usize = 8 << 10;

struct Tracing;

/// The first frames of the caller's backtrace that are in the prover.
fn call_site() -> String {
    let trace = std::backtrace::Backtrace::force_capture().to_string();
    let mut sites = Vec::new();
    for line in trace.lines() {
        let line = line.trim();
        if let Some(at) = line.find("hinoki_prover::") {
            let name = &line[at + "hinoki_prover::".len()..];
            if sites.last().map(String::as_str) != Some(name) {
                sites.push(name.to_string());
            }
            if sites.len() == 3 {
                break;
            }
        }
    }
    sites.join(" < ")
}

unsafe impl GlobalAlloc for Tracing {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if TRACK.load(Ordering::Relaxed) == 1 && !IN_ALLOC.with(Cell::get) {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
            ALLOCS.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
            if layout.size() >= LARGE_BYTES {
                IN_ALLOC.with(|flag| flag.set(true));
                let site = call_site();
                LARGE.with(|large| {
                    large.borrow_mut().push((
                        ptr as usize,
                        layout.size(),
                        STAGE.load(Ordering::Relaxed),
                        site,
                    ))
                });
                IN_ALLOC.with(|flag| flag.set(false));
            }
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if TRACK.load(Ordering::Relaxed) == 1 && !IN_ALLOC.with(Cell::get) {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
            if layout.size() >= LARGE_BYTES {
                IN_ALLOC.with(|flag| flag.set(true));
                LARGE.with(|large| {
                    let mut large = large.borrow_mut();
                    if let Some(at) = large.iter().position(|entry| entry.0 == ptr as usize) {
                        large.swap_remove(at);
                    }
                });
                IN_ALLOC.with(|flag| flag.set(false));
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new = unsafe { self.alloc(Layout::from_size_align_unchecked(new_size, layout.align())) };
        unsafe {
            core::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
            self.dealloc(ptr, layout);
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: Tracing = Tracing;

/// At the end of a prover stage: prints the stage's peak and what is still held.
fn mark(name: &str) {
    IN_ALLOC.with(|flag| flag.set(true));
    let stage = STAGE.fetch_add(1, Ordering::Relaxed);
    let peak = PEAK.swap(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
    std::println!(
        "\n== stage {stage} ends: {name}\n   peak {} KB, live after {} KB, allocations {} ({} KB), field products {}, frames read {}",
        peak >> 10,
        LIVE.load(Ordering::Relaxed) >> 10,
        ALLOCS.swap(0, Ordering::Relaxed),
        ALLOC_BYTES.swap(0, Ordering::Relaxed) >> 10,
        prover::F128_PRODUCTS.swap(0, core::sync::atomic::Ordering::Relaxed),
        FRAME_READS.with(|reads| std::mem::take(&mut *reads.borrow_mut()).len()),
    );
    LARGE.with(|large| {
        let mut live: Vec<_> = large.borrow().iter().cloned().collect();
        live.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        for (_, size, made, site) in live.iter().take(14) {
            std::println!("   held {:>7} KB  from stage {made:>2}  {site}", size >> 10);
        }
    });
    STAGE_NAMES.with(|names| names.borrow_mut().push(name.to_string()));
    IN_ALLOC.with(|flag| flag.set(false));
}

type WitnessFile = (
    Vec<u8>,
    Vec<Vec<Fp>>,
    Vec<bool>,
    Vec<Fp>,
    [u8; 32],
    u32,
    [u8; 32],
);

fn main() {
    let data = std::env::args().nth(1).expect("data directory");
    let read = |name: &str| std::fs::read(format!("{data}/{name}")).expect(name);
    let (domain, instances, inputs, tape, seed, len, digest): WitnessFile =
        postcard::from_bytes(&read("binding_witness.bin")).expect("the witness file decodes");

    let file = read("binding_frames.bin");
    let word = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap()) as usize;
    let count = word(0);
    let mut ends = Vec::new();
    let mut end = 0;
    for i in 0..count {
        end += word(4 + 4 * i);
        ends.push(end);
    }
    std::println!(
        "schedule frames: {count}, {} bytes, largest {} bytes",
        end,
        (0..count).map(|i| word(4 + 4 * i)).max().unwrap()
    );
    hinoki::FRAMES.with(|frames| *frames.borrow_mut() = (file, ends, 4 + 4 * count));

    let key = read("binding_key_split.zst");
    let mut decoder = ruzstd::decoding::FrameDecoder::new();
    decoder.init(&key[..]).expect("the key is one zstd frame");
    let mut raw = vec![0; decoder.content_size() as usize];
    decoder.decode_all(&key, &mut raw).expect("the key decodes");
    std::println!(
        "key: {} bytes zstd, {} bytes raw; tape {} values; instance {:?}; inputs {} bits",
        key.len(),
        raw.len(),
        tape.len(),
        instances.iter().map(Vec::len).collect::<Vec<_>>(),
        inputs.len()
    );
    let domain: &'static [u8] = Box::leak(domain.into_boxed_slice());

    TRACK.store(1, Ordering::Relaxed);
    let key = DeviceKey::from_bytes(&raw, domain).expect("the key decodes");
    drop(raw);
    // The step stream a device reads in place of the frames. `--expand` writes it.
    let steps = format!("{data}/binding_steps.bin");
    if std::env::args().nth(2).as_deref() == Some("--expand") {
        TRACK.store(0, Ordering::Relaxed);
        let stream = key.expand_schedule();
        std::println!("{steps}: {} bytes", stream.len());
        std::fs::write(&steps, stream).expect("the step stream is written");
        return;
    }
    hinoki::STEPS.with(|held| *held.borrow_mut() = (read("binding_steps.bin"), steps));
    mark("key decoded");

    *prover::FIXED_RANDOMNESS.lock().unwrap() = Some((seed, 0));
    let _ = prover::STAGE_HOOK.set(mark);
    let instance: Vec<&[Fp]> = instances.iter().map(Vec::as_slice).collect();
    let start = std::time::Instant::now();
    let proof = key
        .prove_with_tape(&instance, &inputs, tape)
        .expect("the tape satisfies the statement");
    let proof = proof.to_bytes();
    mark("proof encoded");
    TRACK.store(0, Ordering::Relaxed);
    std::println!(
        "\nproof {} bytes in {:?}, expected {} bytes, matches {}",
        proof.len(),
        start.elapsed(),
        len,
        proof.len() == len as usize && *blake3::hash(&proof).as_bytes() == digest
    );
}
