#include "bonsai.h"

#include <stdbool.h>
#include <string.h>

#include "blake_mix.h"
#include "cx.h"
#include "os_utils.h"
#include "prf.h"

enum {
  NODE = BONSAI_PUBLIC_KEY / 2,  // Bytes of a tree node, and of the public and secret seeds.
  LAYER = 1,                     // The top tree's.
  LIVE_HEIGHT = 10,
  LEAVES = 1 << LIVE_HEIGHT,
  CHAINS = 144,  // A one-time key's.
  BATCH = 16,    // Chain ends hashed at a time.
  ADDRESS = 22,
  BLAKE2S_BLOCK = 64,
  BLAKE2B_BLOCK = 128,
  // PRF^expand's domains for the account's Bonsai secret and public seed (src/key_switch.rs).
  SECRET_DOMAIN = 0xf0,
  SEED_DOMAIN = 0xf1,
};
_Static_assert(LEAVES == 16 * BONSAI_STEPS, "a step is 16 leaves");

// What a tree hash computes, as its address says.
enum { CHAIN_STEP = 0, ONE_TIME_KEY = 1, TREE = 2, CHAIN_SECRET = 5 };

// The parameters of W375 version 2, which the secret seeds are bound to.
static const uint8_t PARAMETERS[] =
    "\0\0\0\x12\0\0\0\x12\0\0\0\x0a\0\0\0\x06\0\0\0\x02\0\0\0\x09\0\0\0\x07\0\0\0\x0b"
    "\0\0\0\x0a\0\0\0\x01\0\0\0\x90\0\0\0\x5b\0\0\0\0\0\0\0\x04"
    "\0\0\0\x10ZPQMSGv1\0\0\0\0\0\0\0\0"
    "\0\0\0\x10ZPQDGSv1\0\0\0\0\0\0\0\0"
    "\0\0\0\x10ZPQRNDv1\0\0\0\0\0\0\0\0"
    "\0\0\0\x08ZPQWOTv1"
    "\0\0\0\x10ZPQPRNv1\0\0\0\0\0\0\0\0"
    "\0\0\0\x0b"
    "BLAKE2s-256";

static const uint32_t IV[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                               0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
static const uint8_t SIGMA[10][16] = {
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

// All that is secret here, in one place that is wiped at the end.
typedef struct {
  // BLAKE2s: its state after the seed padded to a block, its state, its work and its block.
  uint32_t start[8];
  uint32_t h[8];
  uint32_t v[16];
  union {
    uint8_t bytes[BLAKE2S_BLOCK];
    uint32_t words[16];
  } block;
  // BLAKE2b, with a block for a key or the seed, and a digest.
  cx_blake2b_t hash;
  uint8_t wide_block[BLAKE2B_BLOCK];
  uint8_t digest[64];
  uint8_t seed[NODE];
  uint8_t chain_seed[NODE];
  uint8_t sibling[NODE];
  uint8_t ends[BATCH][NODE];
  // The left siblings of the leaf at hand. The one at a height is in use when the leaf's number
  // has that bit set.
  uint8_t left[LIVE_HEIGHT][NODE];
  uint8_t node[NODE];
  int failed;
} bonsai_t;

// BLAKE2s's compression of the block, `length` bytes into the input. The SDK has no BLAKE2s.
static void compress(bonsai_t* b, uint32_t length, bool last) {
  uint32_t* v = b->v;
  const uint32_t* m = b->block.words;
  memcpy(v, b->h, sizeof(b->h));
  memcpy(v + 8, IV, sizeof(IV));
  v[12] ^= length;
  v[14] = last ? ~v[14] : v[14];
  for (int round = 0; round < 10; round++) {
    const uint8_t* s = SIGMA[round];
    mix(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    mix(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    mix(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    mix(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    mix(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    mix(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    mix(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    mix(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (int i = 0; i < 8; i++) {
    b->h[i] ^= v[i] ^ v[i + 8];
  }
}

// Writes the address of a hash of `kind` in the top tree's first and only tree.
static void address(uint8_t out[ADDRESS], uint8_t kind, uint32_t x, uint32_t y, uint32_t z) {
  const uint32_t words[3] = {x, y, z};
  memset(out, 0, ADDRESS);
  out[0] = LAYER;
  out[9] = kind;
  for (int i = 0; i < 12; i++) {
    out[10 + i] = (uint8_t)(words[i / 4] >> (24 - 8 * (i % 4)));
  }
}

// Sets `out` to the hash of the seed, an address and one or two nodes, by BLAKE2s-256.
static void tree_hash(bonsai_t* b, uint8_t kind, uint32_t x, uint32_t y, uint32_t z,
                      const uint8_t* first, const uint8_t* second, uint8_t out[NODE]) {
  uint8_t* at = b->block.bytes;
  memset(at, 0, BLAKE2S_BLOCK);
  address(at, kind, x, y, z);
  at += ADDRESS;
  memcpy(at, first, NODE);
  at += NODE;
  if (second != NULL) {
    memcpy(at, second, NODE);
    at += NODE;
  }
  memcpy(b->h, b->start, sizeof(b->h));
  compress(b, BLAKE2S_BLOCK + (uint32_t)(at - b->block.bytes), true);
  memcpy(out, b->h, NODE);
}

// Starts BLAKE2b-512 with `length` bytes padded to a block. As a `key` they make it keyed, which
// the SDK's is not: the key's length goes in the second byte of the parameters, which are XORed
// into the state.
static void start(bonsai_t* b, const char* personalization, const uint8_t* bytes, uint32_t length,
                  bool key) {
  b->failed |= cx_blake2b_init2_no_throw(&b->hash, 512, NULL, 0, (uint8_t*)personalization,
                                         personalization == NULL ? 0 : 16);
  b->hash.ctx.h[0] ^= key ? length << 8 : 0;
  memset(b->wide_block, 0, BLAKE2B_BLOCK);
  memcpy(b->wide_block, bytes, length);
  b->failed |= cx_blake2b_update(&b->hash, b->wide_block, BLAKE2B_BLOCK);
}

// Adds bytes to BLAKE2b's input.
static void add(bonsai_t* b, const uint8_t* bytes, uint32_t length) {
  b->failed |= cx_blake2b_update(&b->hash, bytes, length);
}

// Sets `out` to the node that BLAKE2b's digest starts with.
static void finish(bonsai_t* b, uint8_t out[NODE]) {
  b->failed |= cx_blake2b_final(&b->hash, b->digest);
  memcpy(out, b->digest, NODE);
}

// Sets the node to leaf `leaf`: the hash of the ends of a one-time key's chains.
static void one_time_key(bonsai_t* b, uint32_t leaf) {
  uint8_t place[ADDRESS];
  start(b, NULL, b->seed, NODE, false);
  address(place, ONE_TIME_KEY, leaf, 0, 0);
  add(b, place, ADDRESS);
  for (uint32_t chain = 0; chain < CHAINS; chain++) {
    uint8_t* end = b->ends[chain % BATCH];
    tree_hash(b, CHAIN_SECRET, leaf, chain, 0, b->chain_seed, NULL, end);
    tree_hash(b, CHAIN_STEP, leaf, chain, 0, end, NULL, end);
    if (chain % BATCH == BATCH - 1) {
      add(b, b->ends[0], sizeof(b->ends));
    }
  }
  finish(b, b->node);
}

// Sets the seeds, the hashes' start and the sibling of the half the key does not use.
static void prepare(bonsai_t* b, const uint8_t key[32]) {
  uint8_t secret[64], parameters[64], place[ADDRESS];
  b->failed |= prf_expand(key, SEED_DOMAIN, NULL, 0, secret);
  memcpy(b->seed, secret, NODE);
  b->failed |= prf_expand(key, SECRET_DOMAIN, NULL, 0, secret);
  b->failed |= cx_blake2b_init2_no_throw(&b->hash, 512, NULL, 0, NULL, 0);
  add(b, PARAMETERS, sizeof(PARAMETERS) - 1);
  b->failed |= cx_blake2b_final(&b->hash, parameters);
  // A zero byte for a regular key, then which of the two secret seeds it is.
  start(b, NULL, secret, 2 * NODE, true);
  add(b, (const uint8_t*)"\0\0", 2);
  add(b, parameters, sizeof(parameters));
  finish(b, b->chain_seed);
  start(b, NULL, secret, 2 * NODE, true);
  add(b, (const uint8_t*)"\0\1", 2);
  add(b, parameters, sizeof(parameters));
  finish(b, b->sibling);
  explicit_bzero(secret, sizeof(secret));

  start(b, "ZPQPRNv1\0\0\0\0\0\0\0", b->sibling, NODE, true);
  add(b, b->seed, NODE);
  address(place, TREE, 0, LIVE_HEIGHT, 1);
  add(b, place, ADDRESS);
  finish(b, b->sibling);

  memcpy(b->h, IV, sizeof(IV));
  b->h[0] ^= 0x01010020;  // A 32-byte digest, no key, and no tree.
  memcpy(b->block.bytes, b->seed, NODE);
  compress(b, BLAKE2S_BLOCK, false);
  memcpy(b->start, b->h, sizeof(b->start));
}

int bonsai_public_key(const uint8_t key[32], int (*progress)(void),
                      uint8_t out[BONSAI_PUBLIC_KEY]) {
  bonsai_t b;
  memset(&b, 0, sizeof(b));
  prepare(&b, key);
  for (uint32_t leaf = 0; leaf < LEAVES && !b.failed; leaf++) {
    if (leaf % (LEAVES / BONSAI_STEPS) == 0) {
      b.failed |= progress();
    }
    one_time_key(&b, leaf);
    uint32_t height = 0;
    for (; leaf >> height & 1; height++) {
      tree_hash(&b, TREE, 0, height + 1, leaf >> (height + 1), b.left[height], b.node, b.node);
    }
    if (height < LIVE_HEIGHT) {
      memcpy(b.left[height], b.node, NODE);
    }
  }
  memcpy(out, b.seed, NODE);
  tree_hash(&b, TREE, 0, LIVE_HEIGHT + 1, 0, b.node, b.sibling, out + NODE);
  int failed = b.failed != 0;
  explicit_bzero(&b, sizeof(b));
  return failed;
}
