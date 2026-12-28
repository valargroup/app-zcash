#include "commit_root.h"

#include <string.h>

#include "os_utils.h"

void commit_root_start(commit_root_t* r, const blake2x_t* salts, uint32_t lanes) {
  memset(r, 0, sizeof(*r));
  r->salts = salts;
  r->lanes = lanes;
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
// level's in the order of the nodes, as halo2's `walk` visits them.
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
  blake2x_read(r->salts, row * 32, salt, 32);
}

// Ends the next row's leaf and takes it into the tree. A node is the hash of its two children.
static void leaf_end(commit_root_t* r, blake2s_t* leaf) {
  blake2s_t h;
  uint8_t hash[32];
  uint32_t level = 0;
  blake2s_end(leaf, hash);
  for (; r->rows >> level & 1; level++) {
    if (r->opened != NULL) {
      beside(r, level, r->rows >> level, r->waiting[level], hash);
    }
    blake2s_start(&h, "HinokiN1");
    blake2s_update(&h, r->waiting[level], 32);
    blake2s_update(&h, hash, sizeof(hash));
    blake2s_end(&h, hash);
  }
  memcpy(r->waiting[level], hash, 32);
  r->rows++;
  explicit_bzero(leaf, sizeof(*leaf));
}

void commit_root_row(commit_root_t* r, const gf_t* row) {
  // A leaf is the hash of the row's salt and its words.
  blake2s_t leaf;
  uint8_t salt[32];
  commit_root_salt(r, r->rows, salt);
  blake2s_start(&leaf, "HinokiA1");
  blake2s_update(&leaf, salt, sizeof(salt));
  blake2s_update(&leaf, row, r->lanes * sizeof(gf_t));
  leaf_end(r, &leaf);
  explicit_bzero(salt, sizeof(salt));
}

// Where each pass's lanes start. A block of a leaf's hash has four, so each pass ends with one.
static const uint8_t LANES[COMMIT_LEAVES_PARTS + 1] = {0, COMMIT_ROWS_LANES, 12, COMMIT_LANES};
// The words of a row's hash, and the first of all the rows'.
enum { CHAIN = 2, CHAINS = (COMMIT_ROWS_LANES - CHAIN) << COMMIT_ROWS_LOG };
_Static_assert(CHAINS >= (COMMIT_LANES - 12) << COMMIT_ROWS_LOG && COMMIT_ROWS_LANES % 4 == 0,
               "the later passes' lanes come before the hashes");

uint32_t commit_leaves_lanes(uint32_t part) {
  return LANES[part + 1] - LANES[part];
}

void commit_leaves_start(commit_rows_t* code, const commit_basis_t* basis, uint32_t pass) {
  uint32_t part = pass % COMMIT_LEAVES_PARTS;
  commit_rows_start(code, basis, pass / COMMIT_LEAVES_PARTS << COMMIT_ROWS_LOG, LANES[part],
                    commit_leaves_lanes(part));
}

void commit_leaves_end(commit_rows_t* code, commit_root_t* r) {
  const commit_part_t* part = &code->part;
  for (uint32_t i = 0; i < 1 << COMMIT_ROWS_LOG; i++) {
    // The first pass's hashes go over its rows, from the last, whose lanes are done with first.
    uint32_t row = part->lane == 0 ? (1 << COMMIT_ROWS_LOG) - 1 - i : i;
    gf_t* chain = &code->rows[CHAINS + row * CHAIN];
    blake2s_t leaf;
    if (part->lane == 0) {
      blake2s_start(&leaf, "HinokiL1");
    } else {
      blake2s_resume(&leaf, chain, part->lane * sizeof(gf_t));
    }
    blake2s_update(&leaf, &code->rows[row * part->lanes], part->lanes * sizeof(gf_t));
    if (part->lane + part->lanes < COMMIT_LANES) {
      blake2s_pause(&leaf, chain);
    } else {
      leaf_end(r, &leaf);
    }
  }
}

const uint8_t* commit_root_end(const commit_root_t* r) {
  return r->waiting[COMMIT_ROOT_LEVELS];
}
