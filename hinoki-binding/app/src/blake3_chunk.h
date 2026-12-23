// BLAKE3 for an input of one chunk, 1,024 bytes or less, with its output read from any byte on.
//
// A prover that keeps nothing on its host makes each pad and salt again from its place in a keyed
// stream. The SDK's BLAKE3 writes a stream only from its start. The prover's inputs are all short:
// a seed, a row with its salt, two hashes.

#ifndef BLAKE3_CHUNK_H
#define BLAKE3_CHUNK_H

#include <stdint.h>

// A way of hashing: a key, and the flag that says what kind it is.
typedef struct {
  uint32_t key[8];
  uint32_t flags;
} blake3_chunk_t;

// Hashes under `key`, as BLAKE3's keyed mode.
void blake3_chunk_keyed(blake3_chunk_t* mode, const uint8_t key[32]);

// Hashes under the key that `context` gives, as BLAKE3's key derivation. The context is one
// chunk too.
void blake3_chunk_derived(blake3_chunk_t* mode, const char* context);

// Writes `length` bytes of the output for `input`, from byte `at` of it on.
void blake3_chunk_output(const blake3_chunk_t* mode, const uint8_t* input, uint32_t input_length,
                         uint64_t at, uint8_t* out, uint32_t length);

#endif
