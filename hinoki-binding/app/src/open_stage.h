// The opening of the commitment for a prover that keeps nothing on its host: the proof that
// the committed message, under the weights the trace packing leaves, comes to its target.
//
// The prover holds the message and the weights, 128 KB each, folds both in place, and keeps
// the code's rows and their tree for the rows it opens. Here a fold is a few passes over the
// message, made again from the key and the seeds a window of 512 folded words at a time. The
// weights are never held: the ones that come from the claim are read as they are needed, and
// each row of weights that a fold adds is a product over the bits of a word's place, kept as
// its factors.
//
// `hinoki-probe stages` checks the bytes against the prover's proof.

#ifndef OPEN_STAGE_H
#define OPEN_STAGE_H

#include "commit_bind.h"
#include "commit_root.h"
#include "open_weights.h"

enum {
  OPEN_LOG = COMMIT_ROOT_LEVELS,  // The message is 2^13 words.
  OPEN_WINDOW = 512,
  OPEN_FOLDS = 4,  // The first level's folds: a row of its code is 2^4 words.
  OPEN_DEEP = 5,   // The points a fold samples.
  // The rows of weights the first level adds: the two that bind the message, and each fold's.
  OPEN_ROWS = COMMIT_BIND_SAMPLES + OPEN_FOLDS * OPEN_DEEP,
  // Their factors: a row has one for each bit of a place, and the folds leave 12 to 9 bits.
  OPEN_FACTORS = COMMIT_BIND_SAMPLES * OPEN_LOG + OPEN_DEEP * (12 + 11 + 10 + 9),
  OPEN_STAGE_OUT = 256,  // The most bytes a pass writes.
};

typedef enum {
  OPEN_STAGE_MORE,    // Passes remain.
  OPEN_STAGE_DONE,
  OPEN_STAGE_FAILED,  // A cryptographic call or the host failed.
} open_stage_result_t;

typedef struct {
  exchange_t stream;
  commit_basis_t basis;
  open_weights_t weights;
  gf_t pins[COMMIT_BIND_SAMPLES];  // The binding values.
  gf_t claim;
  gf_t scale;              // What the claim's weights are multiplied by so far.
  gf_t point[OPEN_FOLDS];  // The folds' challenges.
  gf_t eq[1 << OPEN_FOLDS];  // The weights of a word's place in its fold.
  uint32_t phase, fold, window;
  uint32_t first;  // The first of the message's words in the window.
  int failed;
  // The rows: what each is multiplied by, where its factors start, and its sums over the
  // message in this fold.
  gf_t scalars[OPEN_ROWS];
  uint16_t starts[OPEN_ROWS];
  gf_t sums[OPEN_ROWS][2];
  gf_t products[2];  // The message with the claim's weights, as the fold's polynomial has it.
  gf_t factors[OPEN_FACTORS];
  // A window of the folded message, which is secret, or of the weights of the pads.
  gf_t held[OPEN_WINDOW];
} open_stage_t;

// Starts the opening for the trace packing's claim, the commitment's root, the mixer's seed
// and the binding values. `key` is the key of the host's tags.
void open_stage_start(open_stage_t* s, const trace_claim_t* claim, const uint8_t root[32],
                      const uint8_t mixer[32], const uint8_t values[32],
                      const host_data_t* host, const uint8_t key[32]);

// Runs the next pass, with the key and the seeds the commit stage had. Sets `out` and `length`
// to the bytes of the opening's proof that the pass made, which follow the earlier passes'.
open_stage_result_t open_stage_pass(open_stage_t* s, const witness_input_t* input,
                                    const commit_seeds_t* seeds, uint8_t out[OPEN_STAGE_OUT],
                                    uint32_t* length);

#endif
