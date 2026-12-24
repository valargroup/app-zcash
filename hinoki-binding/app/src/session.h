// The proof of a key switch, made with the host's help.
//
// The host starts a run with SESSION_INS_START. Each reply from the device is a request: its
// first byte says what the device needs, and the host answers with SESSION_INS_CONTINUE, in
// the extended form (a zero byte, then a u16 length) when the answer is over 255 bytes.
//
//   REQUEST_READ    a stream of host_data.h's, an offset (u32) and a length (u16). The host
//                   answers with the bytes.
//   REQUEST_KEEP    a stream, an offset (u32) and bytes, which the host keeps at that offset of
//                   the stream for a later REQUEST_READ. The host answers with nothing.
//   REQUEST_WEIGHTS  a byte that is 1 when more follows, then the next bytes of a request for
//                   the hash circuit's weights (see host/weights.c). The host answers with nothing,
//                   and after the last piece serves the derived wires' weights as the stream
//                   HOST_DERIVED, and the slots' as HOST_SLOTS in the order of the slots'
//                   addresses.
//   REQUEST_STAGE   the name of the stage that starts, for the host's log, or no name for one
//                   more pass of the stage the run is in. The host answers with nothing. The first
//                   stage works out the Bonsai public key, and a run for another one ends after it
//                   with REFUSED_KEY.
//   REQUEST_RESPONSE  the proof's next bytes, up to the opening's second stream.
//   REQUEST_SECOND  the next bytes of that stream, which the proof holds after their length
//                   (u32). The host writes that length when the run is done, and the response's
//                   header and the proof's length before the proof: the app learns neither
//                   length until the end.
//   REQUEST_DONE    the result (i32), which is 1 or minus one more than the stage that
//                   stopped (prove.h), then the stack used and the requests made. The run is over.
//
// The host holds public data alone. The stages check what they read back.
//
// Numbers are little-endian. A failed run answers with status 0x6f00 plus the reason, or with the
// operating system's own error, and one the user stopped with 0x6985. That needs a command to
// answer. When the user stops the run while the host works, the app only closes, and the host's
// answer finds no run. The start command is answered with REFUSED_CALLER when the call's tag
// is wrong (call.h). With the right one the run starts at once: the user approved the key switch
// in the Zcash app, and the tag shows that.
//
// The app also answers the commands of class 0xb0 that every Ledger app takes. The one that asks
// which app is open leaves the run as it is. The one to quit is answered and then ends the run as
// the user's stop does.
//
// A host that lost the link sends SESSION_INS_REPEAT in place of its answer. The device sends the
// request it is waiting on again, byte for byte, with status SESSION_SW_REPEATED, which tells it
// from a late copy of the first one. The run itself does not go back. With no run to carry on
// with, the app answers 0x6d00.

#ifndef SESSION_H
#define SESSION_H

#include <stdbool.h>
#include <stdint.h>

#include "call.h"
#include "status_words.h"

#define SESSION_CLA 0xd8
#define SESSION_INS_START 0x10
#define SESSION_INS_CONTINUE 0x11
#define SESSION_INS_REPEAT 0x12
#define SESSION_SW_REPEATED 0x9001

// The account's keys could not be worked out: the operating system refused, a cryptographic call
// failed, or the host answered out of turn.
#define FAILED_KEY 0x6f06
// The user stopped the run.
#define STOPPED SWO_CONDITIONS_NOT_SATISFIED
// The caller's tag is not the one the account's key makes.
#define REFUSED_CALLER 0x6f08
// The call's Bonsai public key is not the account's.
#define REFUSED_KEY 0x6f09

enum {
  REQUEST_READ = 3,
  REQUEST_STAGE = 4,
  REQUEST_RESPONSE = 5,
  REQUEST_DONE = 6,
  REQUEST_WEIGHTS = 7,
  REQUEST_KEEP = 8,
  REQUEST_SECOND = 9,
};

// Proves `key_switch` for the device's own key, replying to the START command and every command
// after it. Sets `proved` when there is a proof. Returns 0 when it has told the host how the run
// ended, or the status to tell it with (session_failed).
uint16_t session_run(const key_switch_t* key_switch, bool* proved);

// Overwrites the stack below the caller's.
void stack_paint(void);

// Tells the host that the run stopped with `status`.
void session_failed(uint16_t status);

// Clears what the run holds: its memory, its seeds and the account's key.
void session_wipe(void);

#endif
