// The key switch statement's witness, worked out on the device from the spending key.
//
// The prover takes the statement's public values, the bits of the four BLAKE2b inputs, and the
// values of the 6,994 witness cells in the order it reads them. No branch or address here depends
// on a secret, and the curve and hash calls are the SDK's. `hinoki-probe witness` checks what this
// makes against orchard's statement.

#ifndef WITNESS_H
#define WITNESS_H

#include <stdint.h>

// A W375 Bonsai public key: the public seed and the root.
#define WITNESS_EXTRA 36

typedef struct {
  uint8_t key[32];               // The spending key.
  uint8_t extra[WITNESS_EXTRA];  // The Bonsai public key committed beside the keys.
  uint8_t signed_message[32];    // The message the proof signs.
} witness_input_t;

typedef enum {
  WITNESS_PUBLIC,  // 10 field elements, each its 32-byte encoding.
  WITNESS_BITS,    // 2,112 bits, each a byte.
  WITNESS_CELLS,   // 6,994 field elements.
  WITNESS_PARTS,
} witness_part_t;

// What the wallet module (wallet/) takes of a spending key's keys. It never has the key itself.
typedef struct {
  uint8_t viewing_key[96];    // Orchard's: ak, nk and rivk.
  uint8_t trapdoor[32];       // The key commitment's.
  uint8_t bonsai_secret[36];  // What the Bonsai key is built from,
  uint8_t bonsai_seed[18];    // and its public seed.
} device_keys_t;

// Derives the keys of the spending key `key`. Returns 0, or 1 when a cryptographic call failed.
int device_keys(const uint8_t key[32], device_keys_t* keys);

// Hands each part of the witness to `put`, front to back. Returns 0, or 1 when a cryptographic
// call failed.
int witness_write(const witness_input_t* input,
                  void (*put)(witness_part_t part, const uint8_t* bytes, uint32_t length));

#endif
