//! Zeroed tables for a prover whose memory is paged out.

/// A type whose zero is all zero bytes, with no padding.
///
/// # Safety
/// Memory of the type's size that holds only zero bytes must be a value of it, and the type
/// must have a size.
pub unsafe trait ZeroBytes: Copy {}

// SAFETY: four u64 limbs, all zero for the field's zero.
unsafe impl ZeroBytes for pasta_curves::pallas::Base {}

/// `len` zeros, as `vec![zero; len]` gives, from memory the allocator hands out cleared.
///
/// A device that pages its memory out counts a page as changed once the zeros are written to
/// it. Each page of a large table then goes to the host as zeros and comes back when the table
/// is filled. The device's allocator clears a large block without writing to it.
pub fn zeros<T: ZeroBytes>(len: usize) -> alloc::vec::Vec<T> {
    let layout = core::alloc::Layout::array::<T>(len).expect("a table fits in memory");
    if layout.size() == 0 {
        return alloc::vec::Vec::new();
    }
    // SAFETY: the block is laid out as `len` values of `T`, and zero bytes are a `T`.
    unsafe {
        let ptr = alloc::alloc::alloc_zeroed(layout);
        if ptr.is_null() {
            alloc::alloc::handle_alloc_error(layout);
        }
        alloc::vec::Vec::from_raw_parts(ptr.cast(), len, len)
    }
}
