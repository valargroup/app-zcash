// A stream of the opening's proof, as halo2's `Exchange`: every message written goes to
// the stream's transcript, and every challenge follows a proof of work whose nonce is written.
// Nothing here is secret but the values that exchange_masked and exchange_checked mask, and what
// exchange_confirm compares.

#ifndef EXCHANGE_H
#define EXCHANGE_H

#include "commit_message.h"
#include "gf_ops.h"
#include "transcript.h"

typedef struct {
  transcript_t transcript;
  uint8_t* out;      // Where the stream's next byte goes. A caller sets it before it writes.
  uint32_t length;   // The bytes written since a caller last cleared it.
  transcript_t* next;  // A transcript that takes the stream's bytes as it writes them, or none.
  uint32_t mask;     // The mask exchange_masked takes next. A stage sets its first.
  uint32_t bare;     // Not zero once exchange_confirm found a difference. The pass then has to fail.
} exchange_t;

// Starts a stream under `domain`, bound to the proof so far: the 32 bytes drawn from its
// transcript, the commitment's root, the mixer's seed and the binding values.
void exchange_start(exchange_t* e, const char* domain, const uint8_t context[32],
                    const uint8_t root[32], const uint8_t mixer[32], const uint8_t values[32]);

// Starts `next`, the transcript of the stream that follows one of `length` bytes: bound as
// exchange_start binds one, and about to take that stream as its first message. A caller sets
// the first stream's `next` to it before each write.
void exchange_follow(transcript_t* next, const char* domain, const uint8_t context[32],
                     const uint8_t root[32], const uint8_t mixer[32], const uint8_t values[32],
                     uint32_t length);

// Carries on a stream from its transcript.
void exchange_resume(exchange_t* e, const transcript_t* transcript);

// Writes a message.
void exchange_write(exchange_t* e, const void* message, uint32_t length);

// Writes a value of the binary field.
void exchange_field(exchange_t* e, gf_t value);

// Compares the last `length` bytes written, a secret under its mask, with `again`: the same made a
// second time, from the mask's index on. One skipped instruction can leave a value without its
// mask, or under one that hides another value. If the two differ, clears the bytes and sets `bare`.
void exchange_confirm(exchange_t* e, const void* again, uint32_t length);

// Writes a secret value under `mask`, confirms it with `again`, the same mask made a second time,
// and returns what it wrote. One skipped instruction can also clear both masks, or a challenge
// that scales them, and the two then agree. So a mask with a half of zero sets `bare` as well,
// which chance does about once in 2^53 runs.
gf_t exchange_checked(exchange_t* e, gf_t value, gf_t mask, gf_t again);

// Writes a value under the commitment's mask `index`, as exchange_checked. The second mask is the
// one the stream's own count has next, so that a wrong index shows too.
gf_t exchange_masked(exchange_t* e, const commit_seeds_t* seeds, uint32_t index, gf_t value);

// Sets `message` to gf_table_message's, worked out twice. One skipped instruction can add what the
// stack has to it, such as an earlier mask. If the two differ, sets `bare`.
void exchange_table_message(exchange_t* e, const gf_t table[16][16], uint32_t size,
                            gf_t message[2]);

// Does `bits` bits of work, and writes the nonce.
void exchange_grind(exchange_t* e, uint32_t bits);

// Does the work that a challenge outside the opening follows, and writes the nonce.
void exchange_nonce(exchange_t* e);

// Does the work halo2's `challenge` asks for a block of `count` challenges, and writes
// the nonce. The block is then that many calls of exchange_draw.
void exchange_work(exchange_t* e, uint32_t count);

// Draws one challenge of a block.
gf_t exchange_draw(exchange_t* e);

// Draws a block of one challenge.
gf_t exchange_scalar(exchange_t* e);

#endif
