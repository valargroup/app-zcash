// The mixing step that BLAKE2s and BLAKE3 share.

#ifndef BLAKE_MIX_H
#define BLAKE_MIX_H

#include <stdint.h>

// `x` turned right by `by` bits.
static inline uint32_t rotate(uint32_t x, uint32_t by) {
  return x >> by | x << (32 - by);
}

// Mixes two words of the block into four of the state.
static inline void mix(uint32_t v[16], int a, int b, int c, int d, uint32_t x, uint32_t y) {
  v[a] += v[b] + x;
  v[d] = rotate(v[d] ^ v[a], 16);
  v[c] += v[d];
  v[b] = rotate(v[b] ^ v[c], 12);
  v[a] += v[b] + y;
  v[d] = rotate(v[d] ^ v[a], 8);
  v[c] += v[d];
  v[b] = rotate(v[b] ^ v[c], 7);
}

#endif
