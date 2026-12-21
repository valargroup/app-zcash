// One run of the binding prover, driven by the host.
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
//   REQUEST_READ   file, offset (u32), length (u16). The host answers with the bytes.
//   REQUEST_STAGE  a stage name, for the host's log. The host answers with nothing.
//   REQUEST_PROOF  the next bytes of the proof. The host answers with nothing.
//   REQUEST_DONE   the result (i32), then the run's counters. The run is over.
//   REQUEST_WEIGHTS  a byte that is 1 when more follows, then the next bytes of a request for
//                  the binary projection's weights (see host/weights.c). The host answers with
//                  nothing, and after the last piece serves the weights as files 3 and 4.
//
// Numbers are little-endian. A failed run answers with status 0x6f00 plus the reason.
//
// A START whose P1 is not zero moves the run to the app's second USB interface (link.h): P1 and
// P2 are the sizes for link_sizes. HID answers that START with an empty success, and from then
// on each request is a message on the link and each answer a message back, with no command
// around it. An answer of nothing is not sent. A failed run then sends its status as a message
// with LINK_FAILED set in its length.

#ifndef SESSION_H
#define SESSION_H

#include <stdint.h>

#define SESSION_CLA 0xe0
#define SESSION_INS_START 0x10
#define SESSION_INS_CONTINUE 0x11

enum {
  REQUEST_PAGE = 1,
  REQUEST_SIZE = 2,
  REQUEST_READ = 3,
  REQUEST_STAGE = 4,
  REQUEST_PROOF = 5,
  REQUEST_DONE = 6,
  REQUEST_WEIGHTS = 7,
};

// Runs the prover to its end, answering the START command and every command after it.
void session_run(void);

// Tells the host that the run stopped with `status`, on whichever of HID and the link the run
// was using.
void session_failed(uint16_t status);

// Clears the store (PG_STORE_SLOTS), whose pages are the prover's memory as it is, not sealed.
// A run does this when it ends or fails, and the app when it starts, for a run that was cut
// off. Does nothing in a build with no store.
void session_wipe(void);

#endif
