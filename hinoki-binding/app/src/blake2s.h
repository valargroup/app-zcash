// The proof's hashes, as Hinoki's BLAKE2s suite defines them: BLAKE2s with 32 bytes of output,
// and streams of BLAKE2Xs that can be read from any byte on.
//
// A prover that keeps nothing on its host makes each pad and salt again from its place in a
// stream, and hashes public and secret bytes a few at a time. The SDK has neither hash.

#ifndef BLAKE2S_H
#define BLAKE2S_H

#include <stdint.h>

// The order in which each round of BLAKE2s and BLAKE2b takes the block's words. BLAKE2b's last two
// rounds are the first two again.
extern const uint8_t BLAKE2_ORDER[10][16];

// A hash that is running.
typedef struct {
  uint32_t chain[8];
  uint32_t block[16];  // The last block, with zeros after its bytes.
  uint32_t filled;     // The bytes in it,
  uint32_t before;     // and those hashed before it.
} blake2s_t;

// Starts a hash under the eight characters of `personal`.
void blake2s_start(blake2s_t* h, const char* personal);

// Starts a hash under the suite's own personalization that takes `label` after its length, as
// halo2's `suite::domain`.
void blake2s_domain(blake2s_t* h, const char* label);

// Starts a hash under a secret key.
void blake2s_keyed(blake2s_t* h, const uint8_t key[32]);

// Hashes more bytes.
void blake2s_update(blake2s_t* h, const void* bytes, uint32_t length);

// Writes the hash of what has come so far, and leaves the hash running.
void blake2s_end(const blake2s_t* h, void* hash);

// Keeps a hash as its chain alone, 32 bytes, after a whole number of blocks, at least one, when
// more bytes follow. blake2s_resume goes on from the chain and the count of those bytes.
void blake2s_pause(blake2s_t* h, void* chain);
void blake2s_resume(blake2s_t* h, const void* chain, uint32_t before);

// A stream: the hash that every block of it is made from, or, before blake2x_open, the seed. As
// secret as the seed.
typedef struct {
  uint32_t root[8];
} blake2x_t;

// The labels of the streams that are made from a seed.
#define BLAKE2X_SALTS "Hinoki/S1/row-salts"
#define BLAKE2X_MASKS "Hinoki/S1/field-masks"
#define BLAKE2X_WEIGHTS "Hinoki/S1/binary-weights"

// Turns the seed that `s` holds into its stream under `label`.
void blake2x_open(blake2x_t* s, const char* label);

// Starts the stream of a hash that is running, as halo2's `suite::expand`.
void blake2x_expand(blake2x_t* s, const blake2s_t* h);

// Reads `length` bytes of the stream from byte `at` on.
void blake2x_read(const blake2x_t* s, uint32_t at, void* out, uint32_t length);

#endif
