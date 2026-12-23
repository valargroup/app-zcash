#include "transcript.h"

#include <string.h>

#include "field.h"

enum {
  CHUNK_BLOCKS = 16,
  WORK_BITS = 10,  // The zero bits a round's proof of work starts with.
};

// The 64-bit field's modulus, 2^64 - 59.
static const uint64_t SMALL_MODULUS = 0xffffffffffffffc5;

// The flag of a chunk's first block.
static uint32_t start_flag(const transcript_t* t) {
  return t->blocks == 0 ? BLAKE3_CHUNK_START : 0;
}

// Adds a finished chunk's chaining value to the tree: joins it to each whole subtree beside
// it, as BLAKE3 does when the count of chunks gains a trailing zero bit.
static void join(transcript_t* t, const uint32_t chunk[8]) {
  uint32_t pair[16], words[16];
  memcpy(pair + 8, chunk, 8 * sizeof(uint32_t));
  for (uint32_t total = t->chunks + 1; (total & 1) == 0; total >>= 1) {
    memcpy(pair, t->subtrees[--t->height], 8 * sizeof(uint32_t));
    blake3_compress(words, t->mode.key, (const uint8_t*)pair, 64, 0,
                    t->mode.flags | BLAKE3_PARENT);
    memcpy(pair + 8, words, 8 * sizeof(uint32_t));
  }
  memcpy(t->subtrees[t->height++], pair + 8, 8 * sizeof(uint32_t));
}

// Hashes more bytes. A full block waits for the next byte, since the last block is hashed
// another way.
static void update(transcript_t* t, const uint8_t* bytes, uint32_t length) {
  while (length > 0) {
    if (t->filled == 64) {
      uint32_t words[16];
      uint32_t flags = t->mode.flags | start_flag(t);
      if (t->blocks == CHUNK_BLOCKS - 1) {
        blake3_compress(words, t->chain, t->block, 64, t->chunks, flags | BLAKE3_CHUNK_END);
        join(t, words);
        memcpy(t->chain, t->mode.key, sizeof(t->chain));
        t->blocks = 0;
        t->chunks++;
      } else {
        blake3_compress(words, t->chain, t->block, 64, t->chunks, flags);
        memcpy(t->chain, words, sizeof(t->chain));
        t->blocks++;
      }
      memset(t->block, 0, sizeof(t->block));
      t->filled = 0;
    }
    uint32_t take = 64 - t->filled < length ? 64 - t->filled : length;
    memcpy(t->block + t->filled, bytes, take);
    t->filled += take;
    bytes += take;
    length -= take;
  }
}

// Writes `length` bytes of the hash of what has come so far, and leaves the hash running.
static void output(const transcript_t* t, uint8_t* out, uint32_t length) {
  uint32_t chain[8], pair[16], words[16];
  uint32_t block_length = t->filled;
  uint32_t flags = t->mode.flags | start_flag(t) | BLAKE3_CHUNK_END;
  uint64_t counter = t->chunks;
  memcpy(chain, t->chain, sizeof(chain));
  memcpy(pair, t->block, sizeof(pair));
  // The chunk being filled is the tree's right edge: join it to each subtree up to the root.
  for (uint32_t height = t->height; height > 0; height--) {
    blake3_compress(words, chain, (const uint8_t*)pair, block_length, counter, flags);
    memcpy(pair, t->subtrees[height - 1], 8 * sizeof(uint32_t));
    memcpy(pair + 8, words, 8 * sizeof(uint32_t));
    memcpy(chain, t->mode.key, sizeof(chain));
    block_length = 64;
    flags = t->mode.flags | BLAKE3_PARENT;
    counter = 0;
  }
  for (uint64_t at = 0; length > 0; at++) {
    uint32_t take = length < 64 ? length : 64;
    blake3_compress(words, chain, (const uint8_t*)pair, block_length, at, flags | BLAKE3_ROOT);
    memcpy(out, words, take);
    out += take;
    length -= take;
  }
}

// Hashes the byte and the length that come before a message or a draw.
static void frame(transcript_t* t, uint8_t kind, uint32_t length) {
  const uint8_t head[9] = {kind, (uint8_t)length, (uint8_t)(length >> 8), (uint8_t)(length >> 16),
                           (uint8_t)(length >> 24)};
  update(t, head, sizeof(head));
}

void transcript_start(transcript_t* t, const char* domain) {
  memset(t, 0, sizeof(*t));
  blake3_chunk_derived(&t->mode, domain);
  memcpy(t->chain, t->mode.key, sizeof(t->chain));
}

void transcript_absorb(transcript_t* t, const void* message, uint32_t length) {
  frame(t, 0, length);
  update(t, message, length);
}

void transcript_absorb_open(transcript_t* t, uint32_t length) {
  frame(t, 0, length);
}

void transcript_absorb_part(transcript_t* t, const void* part, uint32_t length) {
  update(t, part, length);
}

void transcript_sample(transcript_t* t, void* out, uint32_t length) {
  frame(t, 1, length);
  output(t, out, length);
  update(t, out, length);
}

void transcript_field(transcript_t* t, uint64_t out[4]) {
  uint8_t bytes[64];
  transcript_sample(t, bytes, sizeof(bytes));
  field_from_wide(out, bytes);
}

void transcript_small(transcript_t* t, uint64_t out[2]) {
  do {
    transcript_sample(t, out, 2 * sizeof(uint64_t));
  } while (out[0] >= SMALL_MODULUS || out[1] >= SMALL_MODULUS);
}

uint64_t transcript_work(transcript_t* t) {
  blake3_chunk_t mode;
  // The seed and the nonce after it.
  uint8_t input[32 + sizeof(uint64_t)];
  uint64_t nonce = 0;
  uint32_t digest;
  blake3_chunk_derived(&mode, "zcash/halo2-blake3-bitz/work/v1");
  transcript_sample(t, input, 32);
  for (;; nonce++) {
    memcpy(input + 32, &nonce, sizeof(nonce));
    blake3_chunk_output(&mode, input, sizeof(input), 0, (uint8_t*)&digest, sizeof(digest));
    if (digest >> (32 - WORK_BITS) == 0) {
      break;
    }
  }
  transcript_absorb(t, &nonce, sizeof(nonce));
  return nonce;
}

uint64_t transcript_grind(transcript_t* t, uint32_t bits) {
  blake3_chunk_t mode;
  // The transcript's hash, the count of bits and the nonce after them.
  uint8_t input[32 + sizeof(uint32_t) + sizeof(uint64_t)];
  uint64_t nonce = 0;
  uint64_t digest;
  blake3_chunk_derived(&mode, "Halo2 BitZ opening proof of work v1");
  output(t, input, 32);
  memcpy(input + 32, &bits, sizeof(bits));
  for (;; nonce++) {
    memcpy(input + 36, &nonce, sizeof(nonce));
    blake3_chunk_output(&mode, input, sizeof(input), 0, (uint8_t*)&digest, sizeof(digest));
    if (digest >> (64 - bits) == 0) {
      break;
    }
  }
  transcript_absorb(t, &nonce, sizeof(nonce));
  return nonce;
}
