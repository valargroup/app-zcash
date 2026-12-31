//! An honest host for the app's C: the schedule, and the weights that host/weights.c works out.

use std::{ffi::c_void, slice};

/// The app's `host_data_t`: what the app asks its host for.
#[repr(C)]
pub struct HostData {
    pub ask: extern "C" fn(*mut c_void, *const u8, u32) -> i32,
    pub read: extern "C" fn(*mut c_void, u32, u32, *mut u8, u32) -> i32,
    pub write: extern "C" fn(*mut c_void, u32, u32, *const u8, *const u8) -> i32,
    pub to: *mut c_void,
    pub most: u32,
}

/// The bytes of one read, as over Bluetooth.
pub const MOST: u32 = 240;

/// The bytes that host/weights.c's table starts with, which the app does not read.
const TABLE_HEAD: usize = 16;

/// The first of host_data.h's streams that the app writes.
const RECORDS: u32 = 3;

impl HostData {
    pub fn new(host: &mut Host) -> Self {
        Self { ask: host_ask, read: host_read, write: host_write, to: (host as *mut Host).cast(), most: MOST }
    }
}

/// A host: the schedule, each slot's address, and the weights it worked out when asked.
#[derive(Clone)]
pub struct Host<'a> {
    pub steps: &'a [u8],
    addresses: &'a [u32],
    /// host/weights.c's table of the slots' weights, folded as often as the app asked.
    table: Vec<u8>,
    /// The derived wires' weights.
    derived: Vec<u8>,
    /// What the app handed over to read back, a stream after the other.
    records: Vec<Vec<u8>>,
}

impl<'a> Host<'a> {
    pub fn new(steps: &'a [u8], addresses: &'a [u32]) -> Self {
        Self { steps, addresses, table: Vec::new(), derived: Vec::new(), records: vec![Vec::new(); 8] }
    }
}

/// Has host/weights.c work out the weights for the app's request or, when it starts with a zero, fold
/// the slots' weights that this host has.
pub extern "C" fn host_ask(to: *mut c_void, request: *const u8, length: u32) -> i32 {
    // SAFETY: the app passes the host it was given and a request of `length` bytes.
    let (host, request) = unsafe { (&mut *to.cast::<Host>(), slice::from_raw_parts(request, length as usize)) };
    let (steps, addresses, table) = (host.steps, host.addresses, &host.table);
    let (fold, asked, mut answer_len) = (request.first() == Some(&0), request.as_ptr(), 0);
    // SAFETY: the buffers are valid for their lengths, and the answer is copied and freed.
    let mut answer = unsafe {
        let answer = if fold {
            weights_fold(asked, request.len(), table.as_ptr(), table.len(), &mut answer_len)
        } else {
            let (steps, steps_len) = (steps.as_ptr(), steps.len());
            let (slots, slot_count) = (addresses.as_ptr(), addresses.len());
            weights_compute(steps, steps_len, slots, slot_count, asked, request.len(), &mut answer_len)
        };
        if answer.is_null() {
            return 1;
        }
        let copy = slice::from_raw_parts(answer, answer_len).to_vec();
        free(answer.cast());
        copy
    };
    if !fold {
        host.derived = answer.split_off(TABLE_HEAD + 16 * addresses.len());
    }
    host.table = answer;
    0
}

/// Reads from the schedule, the derived wires' weights or the slots'.
pub extern "C" fn host_read(to: *mut c_void, stream: u32, offset: u32, out: *mut u8, length: u32) -> i32 {
    // SAFETY: the app passes the host it was given and room for `length` bytes.
    let (host, out) = unsafe { (&*to.cast::<Host>(), slice::from_raw_parts_mut(out, length as usize)) };
    let offset = offset as usize;
    let from = match stream {
        0 => host.steps,
        1 => host.derived.as_slice(),
        2 => host.table.get(TABLE_HEAD..).unwrap_or_default(),
        _ => match host.records.get(stream.wrapping_sub(RECORDS) as usize) {
            Some(records) => records.as_slice(),
            None => return 1,
        },
    };
    let Some(bytes) = from.get(offset..offset + out.len()) else {
        return 1;
    };
    out.copy_from_slice(bytes);
    0
}

/// The bytes of a record that the app hands over.
pub fn record<'a>(data: *const u8, end: *const u8) -> &'a [u8] {
    // SAFETY: the app passes a record's start and end.
    unsafe { slice::from_raw_parts(data, end.offset_from(data) as usize) }
}

/// Keeps bytes the app hands over.
pub extern "C" fn host_write(to: *mut c_void, stream: u32, offset: u32, data: *const u8, end: *const u8) -> i32 {
    // SAFETY: the app passes the host it was given.
    let (host, data) = (unsafe { &mut *to.cast::<Host>() }, record(data, end));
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

extern "C" {
    /// host/weights.c's answer to a request for the weights, and to one to fold them, each in a buffer
    /// of `out_len` bytes that malloc gave.
    fn weights_compute(
        steps: *const u8,
        steps_len: usize,
        addresses: *const u32,
        address_count: usize,
        request: *const u8,
        request_len: usize,
        out_len: *mut usize,
    ) -> *mut u8;
    fn weights_fold(
        request: *const u8,
        request_len: usize,
        table: *const u8,
        table_len: usize,
        out_len: *mut usize,
    ) -> *mut u8;
    fn free(buffer: *mut c_void);
}
