#include "commit_root.h"

#include <string.h>

#include "os_utils.h"

void commit_root_start(commit_root_t* r, const uint8_t seed[32], uint32_t lanes) {
  memset(r, 0, sizeof(*r));
  r->lanes = lanes;
  blake3_chunk_keyed(&r->salts, seed);
  blake3_chunk_derived(&r->leaf, "Halo2 BitZ salted codeword Merkle leaf v1");
  blake3_chunk_derived(&r->node, "Halo2 BitZ codeword Merkle node v1");
}

void commit_root_open(commit_root_t* r, const uint16_t* opened, uint32_t count,
                      const host_data_t* host, const uint8_t key[32], uint32_t first) {
  r->opened = opened;
  r->opened_count = count;
  r->host = host;
  r->key = key;
  r->first = first;
}

// Of the nodes at `level` that hold an opened row and come before node `below`, how many
// stand alone: their sibling holds none, so the proof lists its hash. The proof lists a
// level's in the order of the nodes, as the prover's `walk` visits them.
static uint32_t alone(const uint16_t* opened, uint32_t count, uint32_t level, uint32_t below) {
  uint32_t found = 0;
  for (uint32_t i = 0; i < count;) {
    uint32_t node = (uint32_t)opened[i] >> level;
    if (node >= below) {
      break;
    }
    for (i++; i < count && (uint32_t)opened[i] >> level == node; i++) {
    }
    if ((node & 1) == 0 && i < count && (uint32_t)opened[i] >> level == node + 1) {
      // The two are a pair. Pass the sibling too.
      for (i++; i < count && (uint32_t)opened[i] >> level == node + 1; i++) {
      }
    } else {
      found++;
    }
  }
  return found;
}

uint32_t commit_root_siblings(const uint16_t* opened, uint32_t count) {
  uint32_t total = 0;
  for (uint32_t level = 0; level < COMMIT_ROOT_LEVELS; level++) {
    total += alone(opened, count, level, ~(uint32_t)0);
  }
  return total;
}

// Whether a node holds an opened row.
static int holds(const commit_root_t* r, uint32_t level, uint32_t node) {
  for (uint32_t i = 0; i < r->opened_count; i++) {
    if ((uint32_t)r->opened[i] >> level == node) {
      return 1;
    }
  }
  return 0;
}

// Hands the host the hash of one of two siblings at `level` if the other alone holds an opened
// row. `right` is the right one's number.
static void beside(commit_root_t* r, uint32_t level, uint32_t right, const uint8_t* left_hash,
                   const uint8_t* right_hash) {
  int left = holds(r, level, right - 1);
  if (left == holds(r, level, right)) {
    return;
  }
  uint32_t place = alone(r->opened, r->opened_count, level, left ? right - 1 : right);
  for (uint32_t lower = 0; lower < level; lower++) {
    place += alone(r->opened, r->opened_count, lower, ~(uint32_t)0);
  }
  r->lost |= host_record_put(r->host, r->key, HOST_SIBLINGS, r->first + place,
                             left ? right_hash : left_hash, 32);
}

void commit_root_salt(const commit_root_t* r, uint32_t row, uint8_t salt[32]) {
  blake3_chunk_output(&r->salts, NULL, 0, (uint64_t)row * 32, salt, 32);
}

void commit_root_row(commit_root_t* r, const gf_t* row) {
  // A leaf is the hash of the row's salt and its words. A node is the hash of its two children.
  uint8_t input[32 + COMMIT_LANES * sizeof(gf_t)];
  uint8_t hash[32];
  commit_root_salt(r, r->rows, input);
  memcpy(input + 32, row, r->lanes * sizeof(gf_t));
  blake3_chunk_output(&r->leaf, input, 32 + r->lanes * sizeof(gf_t), 0, hash, sizeof(hash));
  uint32_t level = 0;
  for (; r->rows >> level & 1; level++) {
    if (r->opened != NULL) {
      beside(r, level, r->rows >> level, r->waiting[level], hash);
    }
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
