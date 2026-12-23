// One request from a wallet, answered with the host's help: pairing, or a key switch to prove.
//
// The host starts a run with SESSION_INS_START. Each reply from the device is a request: its
// first byte says what the device needs, and the host answers with SESSION_INS_CONTINUE, in
// the extended form (a zero byte, then a u16 length) when the answer is over 255 bytes.
//
//   REQUEST_PAGE   the incoming page (u32) and the outgoing one (u32), each a page number with
//                  its kind in the top byte, then the outgoing page sealed (if its kind isn't
//                  0). The host keeps the outgoing page and answers with the sealed page it
//                  holds for the incoming one (if its kind isn't 0).
//   REQUEST_SIZE   file. The host answers with the file's size (u32).
//   REQUEST_READ   file, offset (u32), length (u16). The host answers with the bytes. Files 0 and
//                  1 are the prover's key and its steps, which the app checks (digests.py), and
//                  file 4 is the wallet's request, in the key switch demo's HWKS encoding.
//   REQUEST_STAGE  a stage name, for the host's log. The host answers with nothing.
//   REQUEST_RESPONSE  the next bytes of the response for the wallet, in the same encoding. The
//                  host answers with nothing.
//   REQUEST_REFUSED  why the device refuses the wallet's request. The host answers with nothing.
//   REQUEST_DONE   the result (i32): 1 for a key switch proved, 2 for a pairing and 0 for a
//                  refusal. Then the run's counters. The run is over.
//   REQUEST_WEIGHTS  a byte that is 1 when more follows, then the next bytes of a request for
//                  the binary projection's weights (see host/weights.c). The host answers with
//                  nothing, and after the last piece serves the weights as files 2 and 3.
//
// Numbers are little-endian. A failed run answers with status 0x6f00 plus the reason.
//
// A host that lost the link sends SESSION_INS_REPEAT in place of its answer. The device sends the
// request it is waiting on again, byte for byte, with status SESSION_SW_REPEATED, which tells it
// from a late copy of the first one. The run itself does not go back. With no run to carry on
// with, the app answers 0x6d00.
//
// The commands come over HID or the SDK's WebUSB interface, whichever the host uses.

#ifndef SESSION_H
#define SESSION_H

#include <stdint.h>

#define SESSION_CLA 0xe0
#define SESSION_INS_START 0x10
#define SESSION_INS_CONTINUE 0x11
#define SESSION_INS_REPEAT 0x12
#define SESSION_SW_REPEATED 0x9001

enum {
  REQUEST_PAGE = 1,
  REQUEST_SIZE = 2,
  REQUEST_READ = 3,
  REQUEST_STAGE = 4,
  REQUEST_RESPONSE = 5,
  REQUEST_DONE = 6,
  REQUEST_WEIGHTS = 7,
  REQUEST_REFUSED = 8,
};

// Answers the wallet's request, replying to the START command and every command after it.
void session_run(void);

// Sends the host `length` bytes at `ptr` of the module's memory, in requests of `kind`.
void session_send(uint8_t kind, uint32_t ptr, uint32_t length);

// Tells the host that the run stopped with `status`.
void session_failed(uint16_t status);

// Clears the store (PG_STORE_SLOTS), whose pages are the prover's memory as it is, not sealed.
// A run does this when it ends or fails, and the app when it starts, for a run that was cut
// off. Does nothing in a build with no store.
void session_wipe(void);

#endif
