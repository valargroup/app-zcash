// The account's Bonsai public key, worked out on the device from the spending key, so that a call
// with another key is refused.
//
// It is what the Zcash app derives (ledger_zcash_crypto/src/bonsai.rs, which says how the tree is
// built): the root of a tree of 1,024 one-time keys, made a leaf at a time. No branch or address
// here depends on a secret. `hinoki-probe bonsai` checks this against that file.

#ifndef BONSAI_H
#define BONSAI_H

#include <stdint.h>

#include "call.h"

// The calls to `progress` as a key is worked out.
#define BONSAI_STEPS 64

// Writes the Bonsai public key of the account with spending key `key` to `out`. Calls `progress`
// every 16 leaves, which returns 0, or 1 to stop. Returns 0, or 1 when it was stopped or a
// cryptographic call failed.
int bonsai_public_key(const uint8_t key[32], int (*progress)(void),
                      uint8_t out[BONSAI_PUBLIC_KEY]);

#endif
