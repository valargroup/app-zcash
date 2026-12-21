//! The low-memory Hinoki prover as a WebAssembly module.
//!
//! The prover is `halo2_proofs`'s device prover, the one a Keystone's firmware depends on,
//! in its build for a device that pages its memory (`--cfg hinoki_paged`, which
//! rt/prover_wasm.sh passes). It is built for wasm32 so that every access to its memory goes
//! through one small runtime, which on a Ledger keeps a few kilobytes in RAM and pages the rest
//! out to the host, encrypted. The module imports only what it cannot do in its own memory:
//! reading the public key files, random bytes and reporting. The prover imports the field
//! arithmetic itself, as `halo2_hinoki_paged_*`.

#![no_std]

extern crate alloc;

use alloc::{boxed::Box, vec, vec::Vec};
use core::alloc::{GlobalAlloc, Layout};

use halo2_proofs::plonk::hinoki::{Device, DeviceKey, PagedDevice};
use pasta_curves::pallas::Base as Fp;

/// The allocator, which also tells the page cache what it has freed. A freed buffer's pages
/// would otherwise be written out as they leave the cache, and fetched back when the memory is
/// used again, though nothing reads what they hold.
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
    /// The transcript domain, the statement and the advice tape.
    Witness = 2,
    /// The binary projection's weight for each slot, which the host works out when asked. See
    /// `request_weights`.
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
    /// Tells the page cache that `len` bytes at `ptr` hold nothing anyone will read.
    fn host_discard(ptr: u32, len: u32);
    /// Asks the host to work out the two weight files for the request at `ptr`.
    fn host_weights(ptr: *const u8, len: u32);
    /// Fills `len` bytes at `ptr` from the device's random number generator. Returns 0 when
    /// it has none to give.
    fn host_random(ptr: *mut u8, len: u32) -> u32;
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

/// Fills `seed` from the device's random number generator.
fn fill_random(seed: &mut [u8]) -> bool {
    // SAFETY: `seed` is valid for its length.
    unsafe { host_random(seed.as_mut_ptr(), seed.len() as u32) != 0 }
}

/// No row-image cache: it trades memory for time, and this build has no memory to trade.
fn image_cache_buffers(_bytes: usize) -> Vec<Vec<u128>> {
    Vec::new()
}

/// Never called: a paged build reads the schedule as the step stream, not as frames.
fn schedule_frame(_index: usize, _visit: &mut dyn FnMut(&[u8])) {}

/// The length of the step stream.
fn steps_len() -> usize {
    // SAFETY: the import takes no pointers.
    unsafe { host_size(File::Steps as u32) as usize }
}

/// Fills `bytes` from the step stream, starting at `offset`.
fn read_steps(offset: usize, bytes: &mut [u8]) {
    // SAFETY: `bytes` is valid for its length.
    unsafe { host_read(File::Steps as u32, offset as u32, bytes.as_mut_ptr(), bytes.len() as u32) };
}

/// Asks the host for the binary projection's weights. The request is the challenges they
/// depend on, and the prover checks the host's answer.
fn request_weights(request: &[u8]) {
    // SAFETY: `request` is valid for its length.
    unsafe { host_weights(request.as_ptr(), request.len() as u32) };
}

/// Fills `bytes` from the weights of the slots or of the derived wires, starting at `offset`.
fn read_weights(derived: bool, offset: usize, bytes: &mut [u8]) {
    let file = if derived { File::WeightDerived } else { File::WeightSlots };
    // SAFETY: `bytes` is valid for its length.
    unsafe { host_read(file as u32, offset as u32, bytes.as_mut_ptr(), bytes.len() as u32) };
}

/// Reports the end of a prover stage to the host.
fn mark(name: &str) {
    // SAFETY: `name` is valid for its length.
    unsafe { host_stage(name.as_ptr(), name.len() as u32) };
}

type WitnessFile = (Vec<u8>, Vec<Vec<Fp>>, Vec<bool>, Vec<Fp>);

/// Proves the statement in the witness file and hands the proof to the host, which checks it.
/// Returns 1, or a negative number when proving failed.
#[no_mangle]
pub extern "C" fn prove() -> i32 {
    let witness = read_all(File::Witness);
    let Ok((domain, instances, inputs, tape)) = postcard::from_bytes::<WitnessFile>(&witness)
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

    let device = Device {
        fill_random,
        image_cache_buffers,
        schedule_frame,
        paged: PagedDevice { steps_len, read_steps, request_weights, read_weights, stage: mark },
    };
    let instance: Vec<&[Fp]> = instances.iter().map(Vec::as_slice).collect();
    let Ok(proof) = key.prove_tape_with_device(&instance, &inputs, tape, device) else {
        return -4;
    };
    let proof = proof.to_bytes();
    mark("proof encoded");
    // SAFETY: `proof` is valid for its length.
    unsafe { host_proof(proof.as_ptr(), proof.len() as u32) };
    1
}
