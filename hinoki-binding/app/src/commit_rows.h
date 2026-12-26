// Rows of the code the prover commits its message under, from the message's words in any order.
//
// The prover encodes the whole message at once, 2 MB of rows from 128 KB of words. This makes
// 2^n neighbouring rows from one pass over the words and keeps only those rows. For neighbouring
// rows, the weight of a word is the weight of a word in the first 2^n blocks times a multiplier
// its block's place alone picks, so each word is multiplied once and added to its row, and a
// transform over the rows finishes them.

#ifndef COMMIT_ROWS_H
#define COMMIT_ROWS_H

#include <stdint.h>

#include "gf.h"

// The fewest rows a pass may make, as a power of two.
#define COMMIT_ROWS_LEAST_LOG 5
// The message is COMMIT_LANES words a block and 2^COMMIT_BLOCKS_LOG blocks.
#define COMMIT_LANES_LOG 4
#define COMMIT_LANES (1 << COMMIT_LANES_LOG)
#define COMMIT_BLOCKS_LOG 9

// The factors the basis has: the code needs COMMIT_BLOCKS_LOG, and the opening's rows these.
#define COMMIT_BASIS_LOG 12

// The code's basis: what each factor is at its own basis element, and the inverse.
typedef struct {
  gf_t normalizers[COMMIT_BASIS_LOG];
  gf_t inverses[COMMIT_BASIS_LOG];
} commit_basis_t;

typedef struct {
  const commit_basis_t* basis;
  gf_t (*rows)[COMMIT_LANES];
  uint32_t rows_log;
  uint32_t first;  // The first row's position.
  gf_t multipliers[1u << (COMMIT_BLOCKS_LOG - COMMIT_ROWS_LEAST_LOG)];
  // What these rows' words are multiplied under, see commit_rows_add: a random word, and its
  // product with each multiplier.
  gf_t mask;
  gf_t masked[1u << (COMMIT_BLOCKS_LOG - COMMIT_ROWS_LEAST_LOG)];
} commit_rows_t;

// Works out the basis. Once a run: it is 12 inversions.
void commit_basis_start(commit_basis_t* basis);

// The two steps of a code of 2^blocks_log blocks for 2^rows_log neighbouring rows from
// position `first`, a multiple of that. First the multipliers, one for each run of 2^rows_log
// blocks: a word times its block's run's multiplier is added to row `block mod 2^rows_log` at
// its lane. Then, once every word is in, the transform over the rows, `lanes` words each.
void commit_code_start(gf_t* multipliers, const commit_basis_t* basis, uint32_t first,
                       uint32_t rows_log, uint32_t blocks_log);
void commit_code_end(gf_t* rows, const commit_basis_t* basis, uint32_t first, uint32_t rows_log,
                     uint32_t lanes);

// Starts the 2^rows_log rows from position `first`, a multiple of that, in `rows`.
void commit_rows_start(commit_rows_t* g, const commit_basis_t* basis, gf_t (*rows)[COMMIT_LANES],
                       uint32_t rows_log, uint32_t first);

// Adds the message's word `at` to the rows, a `commit_rows_t`. Words may come in any order and
// in parts: parts of a word add up. The time does not depend on the word.
//
// The multipliers are public and new for every pass, and the spending key's bits are in the
// words. So that no multiplication takes a word as it is, each takes the word plus the rows'
// random one, whose own product then comes off.
void commit_rows_add(void* rows, uint32_t at, gf_t word);

// Finishes the rows once every word is added.
void commit_rows_end(commit_rows_t* g);

#endif
