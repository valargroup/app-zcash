#include "blake2s.h"

#include <string.h>

#include "wipe.h"

// The words of BLAKE2's parameter block that are not zero, less a personalization's.
enum {
  // Its first: 32 bytes of output, and one leaf at a depth of one or none for a stream's block.
  HASH = 0x01010020,
  KEYED = 32 << 8,
  STREAM_BLOCK = 0x00000020,
  // Its second for a stream's block, the most bytes of a leaf.
  STREAM_LEAF = 32,
  // Its fourth: a stream without a length set, and for its blocks the length of what is inside.
  STREAM = 0x0000ffff,
  STREAM_INNER = 32 << 24,
};

static const uint32_t IV[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                               0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
const uint8_t BLAKE2_ORDER[10][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
};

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

// BLAKE2s's compression of a block that ends the hash's first `count` bytes. `last` is all ones
// for the hash's last block and zero for another.
static void compress(uint32_t chain[8], const uint32_t block[16], uint32_t count, uint32_t last) {
  uint32_t v[16];
  copy_words(v, chain, 8 * sizeof(uint32_t));
  copy_words(v + 8, IV, sizeof(IV));
  v[12] ^= count;
  v[14] ^= last;
  for (int round = 0; round < 10; round++) {
    const uint8_t* at = BLAKE2_ORDER[round];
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
    chain[i] ^= v[i] ^ v[i + 8];
  }
  wipe_words(v, sizeof(v));
}

// Starts a hash whose parameters are `first` and zeros.
static void start(blake2s_t* h, uint32_t first) {
  copy_words(h->chain, IV, sizeof(IV));
  h->chain[0] ^= first;
  wipe_words(h->block, sizeof(h->block));
  h->filled = h->before = 0;
}

void blake2s_start(blake2s_t* h, const char* personal) {
  uint32_t words[2];
  start(h, HASH);
  copy_words(words, personal, sizeof(words));
  h->chain[6] ^= words[0];
  h->chain[7] ^= words[1];
}

void blake2s_domain(blake2s_t* h, const char* label) {
  const uint32_t length[2] = {(uint32_t)strlen(label)};
  blake2s_start(h, "HinokiS1");
  blake2s_update(h, length, sizeof(length));
  blake2s_update(h, label, length[0]);
}

void blake2s_keyed(blake2s_t* h, const uint8_t key[32]) {
  start(h, HASH | KEYED);
  // The key is a block of its own.
  copy_words(h->block, key, 32);
  h->filled = sizeof(h->block);
}

void blake2s_update(blake2s_t* h, const void* bytes, uint32_t length) {
  const uint8_t* from = bytes;
  while (length > 0) {
    // A full block waits for the next byte, since the last block is hashed another way.
    if (h->filled == sizeof(h->block)) {
      h->before += sizeof(h->block);
      compress(h->chain, h->block, h->before, 0);
      wipe_words(h->block, sizeof(h->block));
      h->filled = 0;
    }
    uint32_t space = sizeof(h->block) - h->filled;
    uint32_t take = space < length ? space : length;
    if (take % 4 == 0) {
      copy_words((uint8_t*)h->block + h->filled, from, take);
    } else {
      memcpy((uint8_t*)h->block + h->filled, from, take);
    }
    h->filled += take;
    from += take;
    length -= take;
  }
}

void blake2s_pause(blake2s_t* h, void* chain) {
  compress(h->chain, h->block, h->before + sizeof(h->block), 0);
  copy_words(chain, h->chain, sizeof(h->chain));
  wipe_words(h, sizeof(*h));
}

void blake2s_resume(blake2s_t* h, const void* chain, uint32_t before) {
  copy_words(h->chain, chain, sizeof(h->chain));
  wipe_words(h->block, sizeof(h->block));
  h->filled = 0;
  h->before = before;
}

void blake2s_end(const blake2s_t* h, void* hash) {
  uint32_t chain[8];
  copy_words(chain, h->chain, sizeof(chain));
  compress(chain, h->block, h->before + h->filled, UINT32_MAX);
  copy_words(hash, chain, sizeof(chain));
  wipe_words(chain, sizeof(chain));
}

void blake2x_open(blake2x_t* s, const char* label) {
  blake2s_t h;
  blake2s_keyed(&h, (const uint8_t*)s->root);
  h.chain[3] ^= STREAM;
  blake2s_update(&h, label, (uint32_t)strlen(label));
  blake2s_end(&h, s->root);
  wipe_words(&h, sizeof(h));
}

void blake2x_expand(blake2x_t* s, const blake2s_t* h) {
  blake2s_t root;
  blake2s_end(h, s->root);
  start(&root, HASH);
  root.chain[3] ^= STREAM;
  blake2s_update(&root, s->root, sizeof(s->root));
  blake2s_end(&root, s->root);
  wipe_words(&root, sizeof(root));
}

void blake2x_read(const blake2x_t* s, uint32_t at, void* out, uint32_t length) {
  uint8_t* to = out;
  uint32_t chain[8], block[16];
  copy_words(block, s->root, sizeof(s->root));
  wipe_words(block + 8, sizeof(block) - sizeof(s->root));
  // Each 32 bytes are the root's hash with their number among the parameters. One count says
  // where to write and when to stop, so that losing a step writes the same bytes again, and none
  // of the stream's next ones after `out`.
  for (uint32_t done = 0, take; done != length; done += take) {
    uint32_t skip = (at + done) % sizeof(chain);
    take = sizeof(chain) - skip < length - done ? sizeof(chain) - skip : length - done;
    copy_words(chain, IV, sizeof(IV));
    chain[0] ^= STREAM_BLOCK;
    chain[1] ^= STREAM_LEAF;
    chain[2] ^= (at + done) / sizeof(chain);
    chain[3] ^= STREAM | STREAM_INNER;
    compress(chain, block, sizeof(s->root), UINT32_MAX);
    if (take % 4 == 0) {
      copy_words(to + done, (const uint8_t*)chain + skip, take);
    } else {
      memcpy(to + done, (const uint8_t*)chain + skip, take);
    }
  }
  wipe_words(chain, sizeof(chain));
  wipe_words(block, sizeof(block));
}
