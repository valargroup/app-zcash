//! The module's export and what it takes from the app.

use alloc::vec;
use core::mem::MaybeUninit;

use crate::{answer, Answer, Derived, Question};

/// The number of the request among the host's files. See `File` in the prover.
const REQUEST: u32 = 4;
/// No request a wallet makes is longer.
const REQUEST_MOST: usize = 16 * 1024;

#[link(wasm_import_module = "env")]
extern "C" {
    /// The size of a host's file.
    fn host_size(file: u32) -> u32;
    /// Copies `len` bytes of a host's file, from `offset`, to `ptr`.
    fn host_read(file: u32, offset: u32, ptr: *mut u8, len: u32);
    /// Writes what the app derives from the device's seed to `keys`.
    fn host_keys(keys: *mut Derived);
    /// Asks the user whether to share the viewing key. Returns 1 if they approve.
    fn host_approve_pairing() -> u32;
    /// Asks the user whether to make the key switch these lines describe (see
    /// [`Question::Switch`]). Returns 1 if they approve.
    fn host_approve_switch(lines: *const u8, len: u32) -> u32;
    /// Sends the wallet its response.
    fn host_respond(ptr: *const u8, len: u32);
    /// Keeps what the prover is to prove.
    fn host_statement(public_key: *const u8, sighash: *const u8);
    /// Tells the wallet why the device refused.
    fn host_refuse(ptr: *const u8, len: u32);
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

/// Has the app derive the account's keys.
fn keys() -> Derived {
    let mut keys = MaybeUninit::uninit();
    // SAFETY: the app writes every byte of it, and any bytes are a `Derived`.
    unsafe {
        host_keys(keys.as_mut_ptr());
        keys.assume_init()
    }
}

/// Asks the user a question.
fn approve(question: &Question) -> bool {
    // SAFETY: the lines are valid for their length.
    1 == unsafe {
        match question {
            Question::Pair => host_approve_pairing(),
            Question::Switch(lines) => host_approve_switch(lines.as_ptr(), lines.len() as u32),
        }
    }
}

/// Answers the wallet's request. Returns 1 when the prover is to run next, 2 when the wallet has
/// its response and 0 when the device refused.
#[no_mangle]
pub extern "C" fn answer_request() -> u32 {
    // SAFETY: the import takes no pointers.
    let len = unsafe { host_size(REQUEST) } as usize;
    let mut request = vec![0; len.min(REQUEST_MOST)];
    // SAFETY: `request` holds as many bytes.
    unsafe { host_read(REQUEST, 0, request.as_mut_ptr(), request.len() as u32) };
    let answer = answer(&request, keys, approve);
    // SAFETY: each pointer is valid for its length.
    unsafe {
        match answer {
            Ok(Answer::Prove { public_key, sighash }) => {
                host_statement(public_key.as_ptr(), sighash.as_ptr());
                1
            }
            Ok(Answer::Respond(response)) => {
                host_respond(response.as_ptr(), response.len() as u32);
                2
            }
            Err(why) => {
                host_refuse(why.as_ptr(), why.len() as u32);
                0
            }
        }
    }
}
