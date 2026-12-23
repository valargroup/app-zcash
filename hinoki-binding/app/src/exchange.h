// A stream of the opening's proof, as the prover's `Exchange`: every message written goes to
// the stream's transcript, and every challenge follows a proof of work whose nonce is written.
// Nothing here is secret.

#ifndef EXCHANGE_H
#define EXCHANGE_H

#include "commit_layout.h"
#include "gf_ops.h"
#include "transcript.h"

typedef struct {
  transcript_t transcript;
  uint8_t* out;      // Where the stream's next byte goes. A caller sets it before it writes.
  uint32_t length;   // The bytes written since a caller last cleared it.
  transcript_t* next;  // A transcript that takes the stream's bytes as it writes them, or none.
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

// Does `bits` bits of work, and writes the nonce.
void exchange_grind(exchange_t* e, uint32_t bits);

// Does the work the prover's `challenge` asks for a block of `count` challenges, and writes
// the nonce. The block is then that many calls of exchange_draw.
void exchange_work(exchange_t* e, uint32_t count);

// Draws one challenge of a block.
gf_t exchange_draw(exchange_t* e);

// Draws a block of one challenge.
gf_t exchange_scalar(exchange_t* e);

#endif
