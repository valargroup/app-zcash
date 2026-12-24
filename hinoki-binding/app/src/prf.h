// PRF^expand of the protocol specification: BLAKE2b-512 of a key, a domain byte and more, under
// "Zcash_ExpandSeed".

#ifndef PRF_H
#define PRF_H

#include <stdint.h>

// Writes PRF^expand of `key`, `domain` and `rest` to `out`. Returns 0, or something else when a
// cryptographic call failed.
int prf_expand(const uint8_t key[32], uint8_t domain, const uint8_t* rest, uint32_t length,
               uint8_t out[64]);

#endif
