// Rows of the code the prover commits its message under, from the message's words in any order.
//
// The prover encodes the whole message at once, 2 MB of rows from 128 KB of words. This makes
// COMMIT_ROWS neighbouring rows from one pass over the words and keeps only those rows. For
// neighbouring rows, the weight of a word is the weight of a word in the first COMMIT_ROWS
// blocks times a multiplier its block's place alone picks, so each word is multiplied once and
// added to its row, and a transform over the rows finishes them.

#ifndef COMMIT_ROWS_H
#define COMMIT_ROWS_H

#include <stdint.h>

#include "rt/gf.h"

// Rows a pass, as a power of two: 8 KB of sums.
#define COMMIT_ROWS_LOG 5
#define COMMIT_ROWS (1u << COMMIT_ROWS_LOG)
// The message is COMMIT_LANES words a block and 2^COMMIT_BLOCKS_LOG blocks.
#define COMMIT_LANES 16
#define COMMIT_BLOCKS_LOG 9

// The code's basis: what each factor is at its own basis element, and the inverse.
typedef struct {
  gf_t normalizers[COMMIT_BLOCKS_LOG];
  gf_t inverses[COMMIT_BLOCKS_LOG];
} commit_basis_t;

typedef struct {
  const commit_basis_t* basis;
  uint32_t first;  // The first row's position.
  gf_t multipliers[1u << (COMMIT_BLOCKS_LOG - COMMIT_ROWS_LOG)];
  gf_t rows[COMMIT_ROWS][COMMIT_LANES];
} commit_rows_t;

// Works out the basis. Once a run: it is 9 inversions.
void commit_basis_start(commit_basis_t* basis);

// Starts the rows at positions `first` to `first + COMMIT_ROWS - 1`, where `first` is a
// multiple of COMMIT_ROWS.
void commit_rows_start(commit_rows_t* g, const commit_basis_t* basis, uint32_t first);

// Adds the message's word `at` to the rows, a `commit_rows_t`. Words may come in any order and
// in parts: parts of a word add up. The time does not depend on the word.
void commit_rows_add(void* rows, uint32_t at, gf_t word);

// Finishes the rows once every word is added and returns them, COMMIT_LANES words a row.
const gf_t* commit_rows_end(commit_rows_t* g);

#endif
