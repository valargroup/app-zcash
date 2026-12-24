// The proof of a key switch, made with the host's help.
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
//                  1 are the prover's key and its steps, which the app checks (digests.py).
//   REQUEST_STAGE  a stage name, for the host's log. The host answers with nothing.
//   REQUEST_RESPONSE  the next bytes of the response for the wallet, in the key switch demo's
//                  HWKS encoding. The host answers with nothing.
//   REQUEST_DONE   the result (i32): 1 for a key switch proved. Then the run's counters. The run is
//                  over.
//   REQUEST_WEIGHTS  a byte that is 1 when more follows, then the next bytes of a request for
//                  the binary projection's weights (see host/weights.c). The host answers with
//                  nothing, and after the last piece serves the weights as files 2 and 3.
//
// Numbers are little-endian. A failed run answers with status 0x6f00 plus the reason, and one the
// user stopped with 0x6985. The start command is answered with REFUSED_CALLER when the call's tag
// is wrong (call.h). With the right one the run starts at once: the user approved the key switch
// in the Zcash app, and the tag shows that.
//
// A host that lost the link sends SESSION_INS_REPEAT in place of its answer. The device sends the
// request it is waiting on again, byte for byte, with status SESSION_SW_REPEATED, which tells it
// from a late copy of the first one. The run itself does not go back. With no run to carry on
// with, the app answers 0x6d00.
//
// The commands come over HID or the SDK's WebUSB interface, whichever the host uses.
//
// A build with STAGES is another prover behind the same commands: prove.c's, which keeps every
// secret on the device (prove_session.c). Its class byte is its own, so that neither build takes
// a command from the other's host. Its requests:
//
//   REQUEST_READ    as above, of one of host_data.h's streams.
//   REQUEST_KEEP    a stream, an offset (u32) and bytes, which the host keeps at that offset of
//                   the stream for a later REQUEST_READ. The host answers with nothing.
//   REQUEST_WEIGHTS as above. The host then serves the derived wires' weights as the stream
//                   HOST_DERIVED, and the slots' as HOST_SLOTS in the order of the slots'
//                   addresses.
//   REQUEST_STAGE   the name of the stage that starts, or no name for one more pass of the
//                   stage the run is in. The host answers with nothing. The first stage works
//                   out the Bonsai public key, and a run for another one ends after it with
//                   REFUSED_KEY.
//   REQUEST_RESPONSE  the proof's next bytes, up to the opening's second stream.
//   REQUEST_SECOND  the next bytes of that stream, which the proof holds after their length
//                   (u32). The host writes that length when the run is done, and the response's
//                   header and the proof's length before the proof: the app learns neither
//                   length until the end.
//   REQUEST_DONE    the result (i32), which is 1 or minus one more than the stage that
//                   stopped (prove.h), then the stack used and the requests made.

#ifndef SESSION_H
#define SESSION_H

#include <stdbool.h>
#include <stdint.h>

#include "call.h"

#ifdef STAGES
#define SESSION_CLA 0xd8
#else
#define SESSION_CLA 0xe0
#endif
#define SESSION_INS_START 0x10
#define SESSION_INS_CONTINUE 0x11
#define SESSION_INS_REPEAT 0x12
#define SESSION_SW_REPEATED 0x9001

// The account's keys could not be worked out: the operating system refused, a cryptographic call
// failed, or the host answered out of turn.
#define FAILED_KEY 0x6f06
// The caller's tag is not the one the account's key makes.
#define REFUSED_CALLER 0x6f08
// The call's Bonsai public key is not the account's.
#define REFUSED_KEY 0x6f09

enum {
  REQUEST_PAGE = 1,
  REQUEST_SIZE = 2,
  REQUEST_READ = 3,
  REQUEST_STAGE = 4,
  REQUEST_RESPONSE = 5,
  REQUEST_DONE = 6,
  REQUEST_WEIGHTS = 7,
  REQUEST_KEEP = 8,
  REQUEST_SECOND = 9,
};

// Proves `key_switch` for the device's own key, replying to the START command and every command
// after it. Returns whether there is a proof.
bool session_run(const key_switch_t* key_switch);

// Overwrites the stack below the caller's.
void stack_paint(void);

// Tells the host that the run stopped with `status`.
void session_failed(uint16_t status);

// Clears the store (PG_STORE_SLOTS), whose pages are the prover's memory as it is, not sealed.
// A run does this when it ends or fails, and the app when it starts, for a run that was cut
// off. Does nothing in a build with no store.
void session_wipe(void);

#endif
