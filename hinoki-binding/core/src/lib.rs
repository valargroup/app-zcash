//! The low-memory Hinoki binding prover as a WebAssembly module.
//!
//! The prover is the Keystone firmware's port (`hinoki_prover`, generated from valargroup/halo2
//! `adam/hinoki-lowmem` at `78cd0f60`). It is built for wasm32 so that every access to
//! its memory goes through one small runtime, which on a Ledger keeps a few kilobytes in RAM and
//! pages the rest out to the host, encrypted. The module imports only what it cannot do in its
//! own memory: reading the public key files, the field arithmetic and reporting.
//!
//! The port differs from the firmware's in the places marked `Ledger:`, none of which changes the
//! proof.

#![no_std]

extern crate alloc;

use alloc::{boxed::Box, vec, vec::Vec};
use core::alloc::{GlobalAlloc, Layout};

use pasta_curves::pallas::Base as Fp;

#[macro_use]
mod hinoki_shim;
#[allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]
#[rustfmt::skip]
mod hinoki_prover;

use hinoki_prover::{self as prover, DeviceKey};

/// Ledger: the allocator, which also tells the page cache what it has freed. A freed buffer's
/// pages would otherwise be written out as they leave the cache, and fetched back when the
/// memory is used again, though nothing reads what they hold.
struct Allocator;

#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

/// The bytes dlmalloc keeps in a free block: its links at the start and its size at the end.
const FREE_LINKS: usize = 32;
const FREE_FOOT: usize = 8;

/// No page cache this prover is built with has pages larger than this.
const LARGEST_PAGE: usize = 512;

/// Tells the page cache that the block of `size` bytes at `ptr` is free.
fn discard(ptr: *mut u8, size: usize) {
    if size > FREE_LINKS + FREE_FOOT {
        // SAFETY: an import that reads none of the prover's memory.
        unsafe { host_discard(ptr as u32 + FREE_LINKS as u32, (size - FREE_LINKS - FREE_FOOT) as u32) };
    }
}

// SAFETY: every call goes to dlmalloc, and `discard` is told only of blocks it has freed.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        dlmalloc::GlobalDlmalloc.alloc(layout)
    }

    /// Zeroed memory that costs the page cache nothing until it is written. Clearing a table
    /// byte by byte marks every page of it as written, so each would go to the host as zeros
    /// and come back to be filled. A discarded page reads as zeros, so only the ends of the
    /// block, which share their pages with other blocks, are cleared here.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let size = layout.size();
        if size < 4 * LARGEST_PAGE {
            return dlmalloc::GlobalDlmalloc.alloc_zeroed(layout);
        }
        let ptr = dlmalloc::GlobalDlmalloc.alloc(layout);
        if !ptr.is_null() {
            let head = ptr.align_offset(LARGEST_PAGE);
            let tail = (ptr as usize + size) % LARGEST_PAGE;
            ptr.write_bytes(0, head);
            ptr.add(size - tail).write_bytes(0, tail);
            host_discard(ptr as u32 + head as u32, (size - head - tail) as u32);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        dlmalloc::GlobalDlmalloc.dealloc(ptr, layout);
        discard(ptr, layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new = dlmalloc::GlobalDlmalloc.realloc(ptr, layout, new_size);
        if !new.is_null() && new != ptr {
            discard(ptr, layout.size());
        }
        new
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

/// The public files the host serves.
#[repr(u32)]
#[derive(Clone, Copy)]
enum File {
    /// The device key without its schedule frames, postcard.
    Key = 0,
    /// The key's schedule as a stream of steps in evaluation order. The host expands the
    /// key's frames into it.
    Steps = 1,
    /// The statement, the advice tape, the seed, and the expected proof's length and BLAKE3.
    Witness = 2,
    /// The binary projection's weight for each slot, which the host works out when asked. See
    /// `hinoki::request_weights`.
    WeightSlots = 3,
    /// The same for each derived wire.
    WeightDerived = 4,
}

#[link(wasm_import_module = "env")]
extern "C" {
    /// The size of a file.
    fn host_size(file: u32) -> u32;
    /// Copies `len` bytes of a file, from `offset`, to `ptr`.
    fn host_read(file: u32, offset: u32, ptr: *mut u8, len: u32);
    /// Reports the end of a prover stage.
    fn host_stage(name: *const u8, len: u32);
    /// Takes the finished proof.
    fn host_proof(ptr: *const u8, len: u32);
    /// A field multiply in GF(2^128), constant time. Like the four imports after it, it returns
    /// the lower half of its result and keeps the upper half for `host_high`: a result written
    /// to memory would go through the page cache and be read straight back.
    fn host_f128_mul(a_lo: u64, a_hi: u64, b_lo: u64, b_hi: u64) -> u64;
    /// A 64-by-64-bit carry-less multiply, constant time.
    fn host_clmul64(a: u64, b: u64) -> u64;
    /// The field's generator raised to the exponent `lo + 2^64 * hi`, which is public.
    fn host_power(lo: u64, hi: u64) -> u64;
    /// Entry `index` of 16, read without `index` choosing which entries are touched.
    fn host_select16(table: *const u128, index: u32) -> u64;
    /// A product in the quadratic extension of the 64-bit field, constant time.
    fn host_fq2_mul(a0: u64, a1: u64, b0: u64, b1: u64) -> u64;
    /// The upper half of the last result of the five imports above.
    fn host_high() -> u64;
    /// Tells the page cache that `len` bytes at `ptr` hold nothing anyone will read.
    fn host_discard(ptr: u32, len: u32);
    /// Asks the host to work out the two weight files for the request at `ptr`.
    fn host_weights(ptr: *const u8, len: u32);
}

fn read(file: File, offset: usize, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    // SAFETY: `bytes` holds `len` bytes.
    unsafe { host_read(file as u32, offset as u32, bytes.as_mut_ptr(), len as u32) };
    bytes
}

fn read_all(file: File) -> Vec<u8> {
    // SAFETY: the import takes no pointers.
    let len = unsafe { host_size(file as u32) } as usize;
    read(file, 0, len)
}

/// What the prover port takes from the firmware's `hinoki` module.
mod hinoki {
    use alloc::vec::Vec;

    /// Joins the lower half an arithmetic import returned with the upper half it kept.
    #[inline(always)]
    fn with_high(low: u64) -> u128 {
        // SAFETY: the import takes no pointers.
        u128::from(low) | (u128::from(unsafe { super::host_high() }) << 64)
    }

    #[inline(always)]
    pub(crate) fn clmul64(a: u64, b: u64) -> u128 {
        // SAFETY: the import takes no pointers.
        with_high(unsafe { super::host_clmul64(a, b) })
    }

    #[inline(always)]
    pub(crate) fn f128_mul(a: u128, b: u128) -> u128 {
        // SAFETY: the import takes no pointers.
        with_high(unsafe {
            super::host_f128_mul(a as u64, (a >> 64) as u64, b as u64, (b >> 64) as u64)
        })
    }

    /// Entry `index` of `table`, read without `index` choosing which entries are touched.
    #[inline(always)]
    pub(crate) fn select16(table: *const u128, index: usize) -> u128 {
        // SAFETY: callers pass a table of 16.
        with_high(unsafe { super::host_select16(table, index as u32) })
    }

    /// A product in the quadratic extension of the 64-bit field.
    #[inline(always)]
    pub(crate) fn fq2_mul(a: [u64; 2], b: [u64; 2]) -> [u64; 2] {
        // SAFETY: the import takes no pointers.
        let value = with_high(unsafe { super::host_fq2_mul(a[0], a[1], b[0], b[1]) });
        [value as u64, (value >> 64) as u64]
    }

    /// The generator raised to a public exponent, from a table in the device's flash. The
    /// prover's own tables are 260 KB of paged memory, read at scattered places for each power.
    #[inline(always)]
    pub(crate) fn power(exponent: u128) -> u128 {
        // SAFETY: the import takes no pointers.
        with_high(unsafe { super::host_power(exponent as u64, (exponent >> 64) as u64) })
    }

    /// No row-image cache: it trades memory for time, and this build has no memory to trade.
    pub(crate) fn image_cache_buffers(_bytes: usize) -> Vec<Vec<u128>> {
        Vec::new()
    }

    /// The length of the step stream.
    pub(crate) fn steps_len() -> usize {
        // SAFETY: the import takes no pointers.
        unsafe { super::host_size(super::File::Steps as u32) as usize }
    }

    /// Fills `bytes` from the step stream, starting at `offset`.
    pub(crate) fn read_steps(offset: usize, bytes: &mut [u8]) {
        // SAFETY: `bytes` is valid for its length.
        unsafe {
            super::host_read(
                super::File::Steps as u32,
                offset as u32,
                bytes.as_mut_ptr(),
                bytes.len() as u32,
            )
        };
    }

    /// Asks the host for the binary projection's weights. The request is the challenges they
    /// depend on: see `StreamedProjection::for_each`, which also checks the host's answer.
    pub(crate) fn request_weights(request: &[u8]) {
        // SAFETY: `request` is valid for its length.
        unsafe { super::host_weights(request.as_ptr(), request.len() as u32) };
    }

    /// Fills `bytes` from the weights of the slots or of the derived wires, starting at
    /// `offset`.
    pub(crate) fn read_weights(derived: bool, offset: usize, bytes: &mut [u8]) {
        let file = if derived {
            super::File::WeightDerived
        } else {
            super::File::WeightSlots
        };
        // SAFETY: `bytes` is valid for its length.
        unsafe { super::host_read(file as u32, offset as u32, bytes.as_mut_ptr(), bytes.len() as u32) };
    }
}

fn mark(name: &str) {
    // SAFETY: `name` is valid for its length.
    unsafe { host_stage(name.as_ptr(), name.len() as u32) };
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

/// Proves the binding statement and hands the proof to the host. Returns 1 when the proof is the
/// expected one byte for byte, 0 when it differs, and a negative number when proving failed.
#[no_mangle]
pub extern "C" fn prove() -> i32 {
    let witness = read_all(File::Witness);
    let Ok((domain, instances, inputs, tape, seed, len, digest)) =
        postcard::from_bytes::<WitnessFile>(&witness)
    else {
        return -1;
    };
    drop(witness);

    let raw = read_all(File::Key);
    let domain: &'static [u8] = Box::leak(domain.into_boxed_slice());
    let Some(key) = DeviceKey::from_bytes(&raw, domain) else {
        return -2;
    };
    drop(raw);
    mark("key decoded");

    let Ok(mut fixed) = prover::FIXED_RANDOMNESS.lock() else {
        return -3;
    };
    *fixed = Some((seed, 0));
    drop(fixed);
    let _ = prover::STAGE_HOOK.set(mark);
    let instance: Vec<&[Fp]> = instances.iter().map(Vec::as_slice).collect();
    let Ok(proof) = key.prove_with_tape(&instance, &inputs, tape) else {
        return -4;
    };
    let proof = proof.to_bytes();
    mark("proof encoded");
    // SAFETY: `proof` is valid for its length.
    unsafe { host_proof(proof.as_ptr(), proof.len() as u32) };
    i32::from(proof.len() == len as usize && *blake3::hash(&proof).as_bytes() == digest)
}
