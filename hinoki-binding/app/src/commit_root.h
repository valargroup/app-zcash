// The root of the commitment's tree, from the code's rows in order.
//
// The prover hashes each row with a salt into a leaf and keeps every level of the tree over the
// 8,192 leaves, 512 KB. Taken in order, the leaves need one hash kept for each level: a new one
// joins the hash before it at its level for as long as there is one. The salts come from their
// place in a keyed stream, as the prover's do.

#ifndef COMMIT_ROOT_H
#define COMMIT_ROOT_H

#include "blake3_chunk.h"
#include "commit_rows.h"

enum { COMMIT_ROOT_LEVELS = 13 };  // The tree's height over the code's 8,192 rows.

typedef struct {
  blake3_chunk_t salts, leaf, node;
  uint32_t rows;  // The rows taken.
  // The hash waiting at each level, where bit `level` of `rows` is set.
  uint8_t waiting[COMMIT_ROOT_LEVELS + 1][32];
} commit_root_t;

// Starts a tree whose salts come from `seed`.
void commit_root_start(commit_root_t* r, const uint8_t seed[32]);

// Takes the next row.
void commit_root_row(commit_root_t* r, const gf_t row[COMMIT_LANES]);

// The root, once every row is taken.
const uint8_t* commit_root_end(const commit_root_t* r);

#endif
