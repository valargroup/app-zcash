// The proof's transcript: one running BLAKE3 hash that takes every message and gives every
// challenge, as the prover's `Blake3Transcript`.
//
// blake3_chunk.c hashes an input of one chunk. A transcript runs to hundreds of chunks and is
// read between them, so this keeps BLAKE3's tree as it grows: the chunk being filled, and a
// chaining value for each subtree that is whole. Everything a transcript takes is in the proof,
// so nothing here is secret.

#ifndef TRANSCRIPT_H
#define TRANSCRIPT_H

#include <stdint.h>

#include "blake3_chunk.h"

enum { TRANSCRIPT_LEVELS = 12 };  // Room for 2^12 chunks, 4 MB.

typedef struct {
  blake3_chunk_t mode;
  uint32_t chain[8];   // The chaining value of the chunk being filled.
  uint32_t block[16];  // The chunk's last block, with zeros after its bytes.
  uint32_t filled;     // The bytes in the block.
  uint32_t blocks;     // The chunk's blocks before it.
  uint32_t chunks;     // The chunks before this one.
  uint32_t height;     // The subtrees kept, one for each one bit of `chunks`.
  uint32_t subtrees[TRANSCRIPT_LEVELS][8];
} transcript_t;

// Starts a transcript under the key that `domain` gives.
void transcript_start(transcript_t* t, const char* domain);

// Takes a message, as the prover's `absorb_slice`.
void transcript_absorb(transcript_t* t, const void* message, uint32_t length);

// Starts a message of `length` bytes that comes in parts, and takes the next part of it. The
// parts together are one transcript_absorb.
void transcript_absorb_open(transcript_t* t, uint32_t length);
void transcript_absorb_part(transcript_t* t, const void* part, uint32_t length);

// Draws `length` bytes, as the prover's `fill_sampling_bytes`.
void transcript_sample(transcript_t* t, void* out, uint32_t length);

// Draws a value of Pallas's base field, as the prover's `sample`.
void transcript_field(transcript_t* t, uint64_t out[4]);

// Draws a value of the 64-bit field's extension, as the prover's `Fq2::sample`.
void transcript_small(transcript_t* t, uint64_t out[2]);

// Finds and takes the nonce of a round's proof of work, as the prover's `sumcheck::grind`.
uint64_t transcript_work(transcript_t* t);

// Finds and takes the nonce of the opening's proof of work, the hash that starts with `bits`
// zero bits, as the prover's `Blake3Transcript::grind`.
uint64_t transcript_grind(transcript_t* t, uint32_t bits);

#endif
