//! The allocator of the modules the app runs behind its page cache.

use core::alloc::{GlobalAlloc, Layout};

#[link(wasm_import_module = "env")]
extern "C" {
    /// Tells the page cache that `len` bytes at `ptr` hold nothing anyone will read.
    fn host_discard(ptr: u32, len: u32);
}

/// The allocator, which also tells the page cache what it has freed. A freed buffer's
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
