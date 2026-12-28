// The key switch statement's witness, worked out on the device from the spending key.
//
// halo2's prover takes the statement's public values, the bits of the four BLAKE2b inputs, and the
// values of the 6,994 witness cells in the order it reads them. No branch or address here depends
// on a secret, and the hashes are the SDK's. `hinoki-probe witness` checks what this makes against
// orchard's statement.
//
// The app makes the witness again for each pass, and its 127 curve multiplications would take
// 20 seconds on a Flex. So all but one are an addition to a point from curve_table.h, 64 KB that
// ../curve_table.py writes, and that one is made once, by witness_start. So are the additions'
// slopes: a slope takes an inversion of the SDK's, 6 ms on a Flex, and 63 of them were half of a
// witness's time.

#ifndef WITNESS_H
#define WITNESS_H

#include <stdint.h>

#define WITNESS_EXTRA 36
#define WITNESS_SLOPES 63

typedef struct {
  uint8_t key[32];               // The spending key.
  uint8_t extra[WITNESS_EXTRA];  // What is committed beside the keys: the first nullifier and zeros.
  uint8_t signed_message[32];    // The message the proof signs.
  // From witness_start, and as secret as the key.
  uint8_t trapdoor[32];  // The commitment's.
  uint8_t ak[2][32];     // The x of ak = ask G and 1 / its y, as the SDK has them.
  uint64_t slopes[WITNESS_SLOPES][4];  // Of the additions that make ak, each times 2^256.
} witness_input_t;

typedef enum {
  WITNESS_PUBLIC,  // 10 field elements, each its 32-byte encoding.
  WITNESS_BITS,    // 2,112 bits, each a byte.
  WITNESS_CELLS,   // 6,994 field elements.
  WITNESS_PARTS,
} witness_part_t;

// Sets the input's `trapdoor` from its key and `extra`, and its `ak` and `slopes` from its key,
// before the first witness_write. So the key's own scalar goes through the SDK's multiplication
// once in a run and not once in a pass. Returns 0, or 1 when a cryptographic call failed or the
// slopes do not lead to `ak`.
int witness_start(witness_input_t* input);

// Hands each part of the witness to `put`, front to back. Returns 0, or 1 when a cryptographic
// call failed.
int witness_write(const witness_input_t* input,
                  void (*put)(witness_part_t part, const uint8_t* bytes, uint32_t length));

#endif
