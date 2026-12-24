// The key switch statement's witness, worked out on the device from the spending key.
//
// The prover takes the statement's public values, the bits of the four BLAKE2b inputs, and the
// values of the 6,994 witness cells in the order it reads them. No branch or address here depends
// on a secret, and the curve and hash calls are the SDK's. `hinoki-probe witness` checks what this
// makes against orchard's statement.
//
// The 127 curve multiplications take 20 seconds on a Flex. Built with WITNESS_TABLE, all but one
// are an addition to a point from curve_table.h, 64 KB that ../curve_table.py writes, and that one
// is made once, by witness_start. That is for a prover that makes the witness again for each pass.

#ifndef WITNESS_H
#define WITNESS_H

#include <stdint.h>

#include "call.h"

#define WITNESS_EXTRA BONSAI_PUBLIC_KEY

typedef struct {
  uint8_t key[32];               // The spending key.
  uint8_t extra[WITNESS_EXTRA];  // The Bonsai public key committed beside the keys.
  uint8_t signed_message[32];    // The message the proof signs.
#ifdef WITNESS_TABLE
  uint8_t ak[2][32];  // From witness_start: the x of ak = ask G and 1 / its y, as the SDK has them.
#endif
} witness_input_t;

typedef enum {
  WITNESS_PUBLIC,  // 10 field elements, each its 32-byte encoding.
  WITNESS_BITS,    // 2,112 bits, each a byte.
  WITNESS_CELLS,   // 6,994 field elements.
  WITNESS_PARTS,
} witness_part_t;

#ifdef WITNESS_TABLE
// Sets the input's `ak` from its key, before the first witness_write. So the key's own scalar goes
// through the SDK's multiplication once in a run and not once in a pass. Returns 0, or 1 when a
// cryptographic call failed.
int witness_start(witness_input_t* input);
#endif

// Hands each part of the witness to `put`, front to back. Returns 0, or 1 when a cryptographic
// call failed.
int witness_write(const witness_input_t* input,
                  void (*put)(witness_part_t part, const uint8_t* bytes, uint32_t length));

#endif
