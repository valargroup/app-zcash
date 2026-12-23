#include "commit_root.h"

#include <string.h>

#include "os_utils.h"

void commit_root_start(commit_root_t* r, const uint8_t seed[32]) {
  memset(r, 0, sizeof(*r));
  blake3_chunk_keyed(&r->salts, seed);
  blake3_chunk_derived(&r->leaf, "Halo2 BitZ salted codeword Merkle leaf v1");
  blake3_chunk_derived(&r->node, "Halo2 BitZ codeword Merkle node v1");
}

void commit_root_row(commit_root_t* r, const gf_t row[COMMIT_LANES]) {
  // A leaf is the hash of the row's salt and its words. A node is the hash of its two children.
  uint8_t input[32 + COMMIT_LANES * sizeof(gf_t)];
  uint8_t hash[32];
  blake3_chunk_output(&r->salts, NULL, 0, (uint64_t)r->rows * 32, input, 32);
  memcpy(input + 32, row, COMMIT_LANES * sizeof(gf_t));
  blake3_chunk_output(&r->leaf, input, sizeof(input), 0, hash, sizeof(hash));
  uint32_t level = 0;
  for (; r->rows >> level & 1; level++) {
    memcpy(input, r->waiting[level], 32);
    memcpy(input + 32, hash, 32);
    blake3_chunk_output(&r->node, input, 64, 0, hash, sizeof(hash));
  }
  memcpy(r->waiting[level], hash, 32);
  r->rows++;
  explicit_bzero(input, sizeof(input));
}

const uint8_t* commit_root_end(const commit_root_t* r) {
  return r->waiting[COMMIT_ROOT_LEVELS];
}
