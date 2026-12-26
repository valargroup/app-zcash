// The root of the commitment's tree, from the code's rows in order.
//
// The prover hashes each row with a salt into a leaf and keeps every level of the tree over the
// 8,192 leaves, 512 KB. Taken in order, the leaves need one hash kept for each level: a new one
// joins the hash before it at its level for as long as there is one. The salts come from their
// place in a keyed stream, as the prover's do.

#ifndef COMMIT_ROOT_H
#define COMMIT_ROOT_H

#include "blake2s.h"
#include "commit_rows.h"
#include "host_data.h"

enum { COMMIT_ROOT_LEVELS = 13 };  // The tree's height over the code's 8,192 rows.

typedef struct {
  const blake2x_t* salts;
  uint32_t rows;   // The rows taken.
  uint32_t lanes;  // The words of a row.
  // For an opening: the rows whose paths are opened, in order, and where the hashes beside
  // the paths go. See `commit_root_open`.
  const uint16_t* opened;
  uint32_t opened_count;
  const host_data_t* host;
  const uint8_t* key;
  uint32_t first;
  uint32_t lost;  // Whether the host failed.
  // The hash waiting at each level, where bit `level` of `rows` is set.
  uint8_t waiting[COMMIT_ROOT_LEVELS + 1][32];
} commit_root_t;

// Starts a tree over rows of `lanes` words, COMMIT_LANES at most, whose salts are `salts`, which
// is read until the root is taken.
void commit_root_start(commit_root_t* r, const blake2x_t* salts, uint32_t lanes);

// Has the tree hand the host the hashes that a verifier needs beside the paths of the rows
// `opened`, which are in order and read until the root is taken. A tree meets them in another
// order than the proof lists them, so each goes out as the record of HOST_SIBLINGS that
// `first` and its place in the proof give, under a tag made with `key`.
void commit_root_open(commit_root_t* r, const uint16_t* opened, uint32_t count,
                      const host_data_t* host, const uint8_t key[32], uint32_t first);

// How many hashes the paths of `count` rows in order need, as the prover's `sibling_count`.
uint32_t commit_root_siblings(const uint16_t* opened, uint32_t count);

// Takes the next row.
void commit_root_row(commit_root_t* r, const gf_t* row);

// The salt of row `row`.
void commit_root_salt(const commit_root_t* r, uint32_t row, uint8_t salt[32]);

// The root, once every row is taken.
const uint8_t* commit_root_end(const commit_root_t* r);

#endif
