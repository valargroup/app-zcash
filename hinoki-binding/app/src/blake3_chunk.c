#include "blake3_chunk.h"

#include <string.h>

#include "os_utils.h"

enum {
  CHUNK_START = 1,
  CHUNK_END = 2,
  ROOT = 8,
  KEYED_HASH = 16,
  DERIVE_KEY_CONTEXT = 32,
  DERIVE_KEY_MATERIAL = 64,
};

static const uint32_t IV[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                               0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
// Where each word of a block goes for the next round.
static const uint8_t PERMUTATION[16] = {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8};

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

// BLAKE3's compression: 16 words from a chaining value, a block of `length` bytes padded with
// zeros, a counter and the flags.
static void compress(uint32_t out[16], const uint32_t chain[8], const uint8_t block[64],
                     uint32_t length, uint64_t counter, uint32_t flags) {
  uint32_t m[16], next[16], v[16];
  memcpy(m, block, sizeof(m));
  memcpy(v, chain, 8 * sizeof(uint32_t));
  memcpy(v + 8, IV, 4 * sizeof(uint32_t));
  v[12] = (uint32_t)counter;
  v[13] = (uint32_t)(counter >> 32);
  v[14] = length;
  v[15] = flags;
  for (int round = 0; round < 7; round++) {
    mix(v, 0, 4, 8, 12, m[0], m[1]);
    mix(v, 1, 5, 9, 13, m[2], m[3]);
    mix(v, 2, 6, 10, 14, m[4], m[5]);
    mix(v, 3, 7, 11, 15, m[6], m[7]);
    mix(v, 0, 5, 10, 15, m[8], m[9]);
    mix(v, 1, 6, 11, 12, m[10], m[11]);
    mix(v, 2, 7, 8, 13, m[12], m[13]);
    mix(v, 3, 4, 9, 14, m[14], m[15]);
    for (int i = 0; i < 16; i++) {
      next[i] = m[PERMUTATION[i]];
    }
    memcpy(m, next, sizeof(m));
  }
  for (int i = 0; i < 8; i++) {
    out[i] = v[i] ^ v[i + 8];
    out[i + 8] = v[i + 8] ^ chain[i];
  }
  explicit_bzero(m, sizeof(m));
  explicit_bzero(next, sizeof(next));
  explicit_bzero(v, sizeof(v));
}

void blake3_chunk_keyed(blake3_chunk_t* mode, const uint8_t key[32]) {
  memcpy(mode->key, key, sizeof(mode->key));
  mode->flags = KEYED_HASH;
}

void blake3_chunk_derived(blake3_chunk_t* mode, const char* context) {
  blake3_chunk_t of_context;
  memcpy(of_context.key, IV, sizeof(IV));
  of_context.flags = DERIVE_KEY_CONTEXT;
  blake3_chunk_output(&of_context, (const uint8_t*)context, (uint32_t)strlen(context), 0,
                      (uint8_t*)mode->key, sizeof(mode->key));
  mode->flags = DERIVE_KEY_MATERIAL;
}

void blake3_chunk_output(const blake3_chunk_t* mode, const uint8_t* input, uint32_t input_length,
                         uint64_t at, uint8_t* out, uint32_t length) {
  uint32_t chain[8], words[16];
  uint8_t block[64] = {0};
  uint32_t flags = mode->flags | CHUNK_START;
  memcpy(chain, mode->key, sizeof(chain));
  // Every block but the last goes into the chaining value.
  for (; input_length > 64; input += 64, input_length -= 64) {
    compress(words, chain, input, 64, 0, flags);
    memcpy(chain, words, sizeof(chain));
    flags = mode->flags;
  }
  if (input_length > 0) {
    memcpy(block, input, input_length);
  }
  // The last is compressed again for each 64 bytes of output, with their number as the counter.
  while (length > 0) {
    uint32_t skip = (uint32_t)(at % 64);
    uint32_t take = 64 - skip < length ? 64 - skip : length;
    compress(words, chain, block, input_length, at / 64, flags | CHUNK_END | ROOT);
    memcpy(out, (const uint8_t*)words + skip, take);
    out += take;
    at += take;
    length -= take;
  }
  explicit_bzero(chain, sizeof(chain));
  explicit_bzero(words, sizeof(words));
  explicit_bzero(block, sizeof(block));
}
