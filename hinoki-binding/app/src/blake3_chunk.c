#include "blake3_chunk.h"

#include <string.h>

#include "blake_mix.h"
#include "os_utils.h"
#include "wipe.h"

enum {
  CHUNK_START = BLAKE3_CHUNK_START,
  CHUNK_END = BLAKE3_CHUNK_END,
  ROOT = BLAKE3_ROOT,
  KEYED_HASH = 16,
  DERIVE_KEY_CONTEXT = 32,
  DERIVE_KEY_MATERIAL = 64,
};

static const uint32_t IV[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                               0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
// The block's words in the order each round takes them: a row is BLAKE3's permutation of the one
// before.
static const uint8_t SCHEDULE[7][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8},
    {3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1},
    {10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6},
    {12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4},
    {9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7},
    {11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13},
};

void blake3_compress(uint32_t out[16], const uint32_t chain[8], const uint32_t block[16],
                     uint32_t length, uint64_t counter, uint32_t flags) {
  uint32_t v[16];
  memcpy(v, chain, 8 * sizeof(uint32_t));
  memcpy(v + 8, IV, 4 * sizeof(uint32_t));
  v[12] = (uint32_t)counter;
  v[13] = (uint32_t)(counter >> 32);
  v[14] = length;
  v[15] = flags;
  for (int round = 0; round < 7; round++) {
    const uint8_t* at = SCHEDULE[round];
    mix(v, 0, 4, 8, 12, block[at[0]], block[at[1]]);
    mix(v, 1, 5, 9, 13, block[at[2]], block[at[3]]);
    mix(v, 2, 6, 10, 14, block[at[4]], block[at[5]]);
    mix(v, 3, 7, 11, 15, block[at[6]], block[at[7]]);
    mix(v, 0, 5, 10, 15, block[at[8]], block[at[9]]);
    mix(v, 1, 6, 11, 12, block[at[10]], block[at[11]]);
    mix(v, 2, 7, 8, 13, block[at[12]], block[at[13]]);
    mix(v, 3, 4, 9, 14, block[at[14]], block[at[15]]);
  }
  for (int i = 0; i < 8; i++) {
    out[i] = v[i] ^ v[i + 8];
    out[i + 8] = v[i + 8] ^ chain[i];
  }
  wipe_words(v, sizeof(v));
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
  uint32_t chain[8], words[16], block[16];
  uint32_t flags = mode->flags | CHUNK_START;
  memcpy(chain, mode->key, sizeof(chain));
  // Every block but the last goes into the chaining value.
  for (; input_length > 64; input += 64, input_length -= 64) {
    copy_words(block, input, sizeof(block));
    blake3_compress(words, chain, block, 64, 0, flags);
    memcpy(chain, words, sizeof(chain));
    flags = mode->flags;
  }
  wipe_words(block, sizeof(block));
  if (input_length > 0) {
    memcpy(block, input, input_length);
  }
  // The last is compressed again for each 64 bytes of output, with their number as the counter.
  // One count says where to write and when to stop, so that losing a step writes the same bytes
  // again, and none of the stream's next ones after `out`.
  for (uint32_t done = 0, take; done != length; done += take) {
    uint32_t skip = (uint32_t)((at + done) % 64);
    take = 64 - skip < length - done ? 64 - skip : length - done;
    blake3_compress(words, chain, block, input_length, (at + done) / 64, flags | CHUNK_END | ROOT);
    if (take % 4 == 0) {
      copy_words(out + done, (const uint8_t*)words + skip, take);
    } else {
      memcpy(out + done, (const uint8_t*)words + skip, take);
    }
  }
  wipe_words(chain, sizeof(chain));
  wipe_words(words, sizeof(words));
  wipe_words(block, sizeof(block));
}
