// The root of the commitment's tree, from the code's rows in order.
//
// halo2's prover hashes each row into a leaf and keeps every level of the tree over the 8,192
// leaves, 512 KB. Taken in order, the leaves need one hash kept for each level: a new one joins
// the hash before it at its level for as long as there is one. The leaves of the opening's second
// tree have a salt each, from its place in a keyed stream, as halo2's do.

#ifndef COMMIT_ROOT_H
#define COMMIT_ROOT_H

#include "blake2s.h"
#include "commit_rows.h"
#include "host_data.h"

enum { COMMIT_ROOT_LEVELS = 13 };  // The tree's height over the code's 8,192 rows.

typedef struct {
  uint32_t rows;  // The rows taken.
  // For the second tree: the salts of its leaves, and the words of a row.
  const blake2x_t* salts;
  uint32_t lanes;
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

// Starts a tree. For the second one, `salts` is the salts of its leaves, which is read until the
// root is taken, and `lanes` the words of a row. The first has neither: its rows come through
// commit_leaves_end.
void commit_root_start(commit_root_t* r, const blake2x_t* salts, uint32_t lanes);

// Has the tree hand the host the hashes that a verifier needs beside the paths of the rows
// `opened`, which are in order and read until the root is taken. A tree meets them in another
// order than the proof lists them, so each goes out as the record of HOST_SIBLINGS that
// `first` and its place in the proof give, under a tag made with `key`.
void commit_root_open(commit_root_t* r, const uint16_t* opened, uint32_t count,
                      const host_data_t* host, const uint8_t key[32], uint32_t first);

// How many hashes the paths of `count` rows in order need, as halo2's `sibling_count`.
uint32_t commit_root_siblings(const uint16_t* opened, uint32_t count);

// Takes the second tree's next row.
void commit_root_row(commit_root_t* r, const gf_t* row);

enum {
  COMMIT_LEAVES_PARTS = 3,  // The passes over the message that a run of rows takes.
  COMMIT_LEAVES_PASSES = COMMIT_LEAVES_PARTS << (COMMIT_ROOT_LEVELS - COMMIT_ROWS_LOG),
};

// How many lanes of its rows the first tree's pass `part` over a run of them makes.
uint32_t commit_leaves_lanes(uint32_t part);

// Starts pass `pass` of COMMIT_LEAVES_PASSES over the first tree's rows. They run in order.
//
// A pass makes only some lanes of its rows. Between the passes a row is the hash of its lanes so
// far, 32 bytes where the row is 256. So there is room for more rows at a time and the message is
// made fewer times. A run's first pass makes the most lanes, since it has no hashes to keep. They
// then take the end of its rows' place, which the later passes don't need.
void commit_leaves_start(commit_rows_t* code, const commit_basis_t* basis, uint32_t pass);

// Ends the pass after commit_rows_end: hashes the lanes, and overwrites a first pass's. The last
// pass of a run of rows takes the rows into the tree.
void commit_leaves_end(commit_rows_t* code, commit_root_t* r);

// The salt of the second tree's row `row`.
void commit_root_salt(const commit_root_t* r, uint32_t row, uint8_t salt[32]);

// The root, once every row is taken.
const uint8_t* commit_root_end(const commit_root_t* r);

#endif
