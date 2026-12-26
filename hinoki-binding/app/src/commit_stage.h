// The commit stage of a prover that keeps nothing on its host: the root of the commitment to
// the witness and the binding values, from the spending key and six seeds.
//
// The prover holds the message, 128 KB, its code's rows, 2 MB, and their tree, and pages them
// out to its host. Here each pass makes the message again from the key and the seeds and keeps
// about 18 KB: 64 of the code's rows at a time until the root is known, and then 512 of the
// message's words at a time for the binding values, whose weights the root picks.

#ifndef COMMIT_STAGE_H
#define COMMIT_STAGE_H

#include "commit_bind.h"
#include "commit_root.h"
#include "witness.h"

enum {
  COMMIT_STAGE_ROWS_LOG = 6,  // Rows a pass, as a power of two.
  COMMIT_STAGE_ROW_PASSES = 1 << (COMMIT_ROOT_LEVELS - COMMIT_STAGE_ROWS_LOG),
  // A pass for each run of rows and for each window of words.
  COMMIT_STAGE_PASSES = COMMIT_STAGE_ROW_PASSES + COMMIT_WORDS / COMMIT_BIND_WORDS,
};

typedef enum {
  COMMIT_STAGE_MORE,    // Passes remain.
  COMMIT_STAGE_DONE,    // The root and the values are ready.
  COMMIT_STAGE_SEEDS,   // A pad was out of range: start over from new seeds.
  COMMIT_STAGE_FAILED,  // A cryptographic call failed.
} commit_stage_result_t;

typedef struct {
  commit_basis_t basis;
  commit_root_t root;
  uint32_t pass;  // The passes done.
  // The rows of a pass until the root is known, and then a window of words.
  union {
    struct {
      commit_rows_t code;
      gf_t rows[1 << COMMIT_STAGE_ROWS_LOG][COMMIT_LANES];
    } made;
    commit_bind_t bind;
  } held;
} commit_stage_t;

// Starts the stage.
void commit_stage_start(commit_stage_t* s, const commit_seeds_t* seeds);

// Runs the next pass, with the key and the seeds the stage started with.
commit_stage_result_t commit_stage_pass(commit_stage_t* s, const witness_input_t* input,
                                        const commit_seeds_t* seeds);

// Writes the root and the binding values once the stage is done, and forgets the rest.
void commit_stage_end(commit_stage_t* s, uint8_t root[32],
                      uint8_t values[COMMIT_BIND_SAMPLES * sizeof(gf_t)]);

#endif
