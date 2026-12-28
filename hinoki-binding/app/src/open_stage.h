// The opening of the commitment for a prover that keeps nothing on its host: the proof that
// the committed message, under the weights the trace packing leaves, comes to its target.
//
// halo2's prover holds the message and the weights, 128 KB each, folds both in place, and keeps
// the code's rows and their tree for the rows it opens. Here a fold of the first level is a
// few passes over the message, made again from the key and the seeds a window of 512 folded
// words at a time. The weights are not held: the ones that come from the claim are read as
// they are needed, and each row of weights that a fold adds is a product over the bits of a
// word's place, kept as its factors. After four folds the message and the weights are 8 KB
// each, and the second level folds them where they are.
//
// A level opens rows of its code at places its folds' transcript picks, with the hashes
// beside their paths. So the level's tree is made a second time. The tree meets those hashes
// in another order than the proof lists them, and there are too many to hold, so the host
// keeps them under tags until the proof takes them. They are part of the proof. The first
// level's opened rows go the same way, since a pass makes only some of their lanes.

#ifndef OPEN_STAGE_H
#define OPEN_STAGE_H

#include "commit_bind.h"
#include "commit_root.h"
#include "open_weights.h"
#include "opening_layout.h"
#include "stage.h"

enum {
  OPEN_LOG = COMMIT_ROOT_LEVELS,  // The message is 2^13 words.
  OPEN_WINDOW = 512,
  OPEN_FOLDS = COMMIT_LANES_LOG,  // The first level's folds: a row of its code is 2^4 words.
  OPEN_DEEP = OPENING_FOLD_SAMPLES,
  // The rows of weights the first level adds: the two that bind the message, and each fold's.
  OPEN_ROWS = COMMIT_BIND_SAMPLES + OPEN_FOLDS * OPEN_DEEP,
  // Their factors: a row has one for each bit of a place, and the folds leave 12 to 9 bits.
  OPEN_FACTORS = COMMIT_BIND_SAMPLES * OPEN_LOG + OPEN_DEEP * (12 + 11 + 10 + 9),
  // The second level's code: the folded message is 2^6 blocks of 2^3 words, and a pass makes
  // 2^6 of its 2^13 rows.
  OPEN_SECOND_LANES = 8,
  OPEN_SECOND_BLOCKS_LOG = 6,
  OPEN_SECOND_FOLDS = 3,
  OPEN_QUERIES = OPENING_QUERIES_MOST,
  OPEN_STAGE_OUT = 256,  // The most bytes a pass writes.
};

typedef struct {
  exchange_t stream;
  commit_basis_t basis;
  const host_data_t* host;
  const uint8_t* key;  // Of the host's tags.
  const trace_claim_t* from;  // The claim it started from.
  // The roots of the two levels' trees, which a second run of each tree must give again.
  uint8_t root[2][32];
  blake2x_t salts;     // The second tree's salts. Secret.
  // The values that bind the level's message, and for the second level their points.
  gf_t pins[COMMIT_BIND_SAMPLES];
  gf_t pin_points[COMMIT_BIND_SAMPLES];
  gf_t claim;
  gf_t scale;                      // What the claim's weights are multiplied by so far.
  gf_t point[OPEN_FOLDS];          // The first level's challenges,
  gf_t eq[1 << OPEN_FOLDS];        // the weights they give a word's place in its fold,
  gf_t second[OPEN_SECOND_FOLDS];  // and the second level's challenges.
  // The rows of weights the first level adds: the point each is made from, and what it is
  // multiplied by.
  gf_t points[OPEN_ROWS];
  gf_t scalars[OPEN_ROWS];
  uint32_t phase;
  uint32_t fold;     // The first level's folds done.
  uint32_t window;   // The phase's passes or steps done.
  uint32_t first;    // The first of the message's words in the window.
  uint32_t level;    // The level whose rows are being opened.
  uint32_t emitted;  // The opened rows written.
  uint32_t pending;  // Whether the rows in hand may hold more to write.
  uint32_t count;    // The hashes beside the opened paths.
  int failed;
  gf_t* into;  // Where the folded message goes.
  union {
    struct {
      // A window of the folded message, which is secret. From the first level's end, the weights.
      // While the second tree is made, a pass's rows of its code, secret too.
      gf_t held[OPEN_WINDOW];
      union {
        // The first level's folds.
        struct {
          open_weights_t weights;
          // The rows: where each one's factors start, and its sums over the message in this fold.
          uint16_t starts[OPEN_ROWS];
          gf_t sums[OPEN_ROWS][2];
          // The message with the claim's weights, as the fold's polynomial has it.
          gf_t products[2];
          gf_t factors[OPEN_FACTORS];
        } folds;
        // The second level: the message the first level's folds leave, and its code's tree.
        struct {
          gf_t message[OPEN_WINDOW];
          commit_root_t tree;
          uint16_t opened[OPEN_QUERIES];
        } second;
      } work;
    };
    // The first tree again, for the rows the level opens. What the second level's weights take
    // from it comes after `held`, where they go.
    struct {
      commit_rows_t code;
      commit_root_t tree;
      uint16_t opened[OPEN_QUERIES];
      gf_t folded[OPEN_QUERIES];  // The opened rows under the folds' weights.
    } rows;
  };
} open_stage_t;

// Starts the opening for the trace packing's claim, the commitment's root, the mixer's seed
// and the binding values. `salts` is the salts of the second level's tree.
// `key` is the key of the host's tags.
void open_stage_start(open_stage_t* s, const trace_claim_t* claim, const uint8_t root[32],
                      const uint8_t mixer[32], const uint8_t values[32],
                      const blake2x_t* salts, const host_data_t* host, const uint8_t key[32]);

// Runs the next pass, with the key and the seeds the commit stage had. Sets `out` and `length`
// to the bytes of the opening's proof that the pass made, which follow the earlier passes'. Fails
// when a cryptographic call or the host does.
stage_result_t open_stage_pass(open_stage_t* s, const witness_input_t* input,
                               const commit_seeds_t* seeds, uint8_t out[OPEN_STAGE_OUT],
                               uint32_t* length);

// Where the stage's own state is, which each pass takes further on: its phase and fold, and in
// the bits of OPEN_STAGE_STEPS what it has done of them, 0 at the start of each.
enum { OPEN_STAGE_STEPS = (1 << 22) - 1 };
uint32_t open_stage_at(const open_stage_t* s);

#endif
