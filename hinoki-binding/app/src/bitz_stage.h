// The opening's first reduction, BitZ, for a prover that keeps nothing on its host: the
// integer checks of bitz_checks.h, and the products that prove them.
//
// Each of 69 lanes is a column of 16,384 leaves whose product the prover claims: a witness
// column's bits, each choosing between one and its row's power of the generator, or the
// leaves of a check's tree. A sumcheck for each layer of the product trees, from the roots
// down, reduces the claim to one about the leaves, which is linear in the witness's bits and
// the pads'. The prover's messages are masked with words the commitment holds.
//
// The prover builds every layer of every tree, megabytes. Here nothing is kept: a sweep makes
// the leaves again, the witness a window at a time and the trees' from the pads' seed, and
// leaves what a round or two of a layer's sumcheck send. Once a layer's rounds have bound all
// but its last rows, a sweep leaves a table of eight rows, and the rest runs in memory.
//
// `hinoki-probe stages` checks the bytes this writes against the prover's proof.

#ifndef BITZ_STAGE_H
#define BITZ_STAGE_H

#include "bitz_checks.h"
#include "host_data.h"
#include "witness_window.h"

enum {
  BITZ_LANE_LOG = 8,                 // A block of lanes is 64 columns in each of four folds.
  BITZ_ROWS_LOG = 14,
  BITZ_LAYERS = 1 + BITZ_ROWS_LOG,   // The roots' layer, then one for each of a row's bits.
  BITZ_DATA_LANES = BITZ_FOLDS,      // A witness column under each coordinate's row weights.
  BITZ_LANES = BITZ_DATA_LANES + BITZ_TREES,
  // A round for each of the lanes' coordinates in the first layer. In a later one, a round
  // for each row coordinate it has, for the lanes' and for the blocks'.
  BITZ_ROUNDS = BITZ_LANE_LOG + BITZ_ROWS_LOG * (BITZ_LANE_LOG + 1) +
                BITZ_ROWS_LOG * (BITZ_ROWS_LOG - 1) / 2,
  // The masks: two for each round, then six for each layer's product.
  BITZ_MASK_PRODUCTS = 2 * BITZ_ROUNDS,
  BITZ_MASKS = BITZ_MASK_PRODUCTS + 6 * BITZ_LAYERS,
  // A sweep's passes: the witness's windows, the folds' trees, and each check's tree.
  BITZ_SWEEP_PASSES = WITNESS_ROWS_STEP + 1 + BITZ_CHECKS,
  // The sweeps: one for the folds, then 51 over the layers.
  BITZ_STAGE_PASSES = WITNESS_ROWS_STEP + 51 * BITZ_SWEEP_PASSES,
  // The most bytes of the proof that a pass writes: two rounds of rows and nine of lanes,
  // each two values and a nonce, a layer's four values and two nonces, and the last nonce.
  BITZ_STAGE_OUT = 11 * (32 + COMMIT_WORK_BYTES) + 64 + 3 * COMMIT_WORK_BYTES,
  // The folds, the quotients and the first nonce, then the rounds and the layers.
  BITZ_STAGE_PROOF = BITZ_FOLDS * 10 + BITZ_CHECKS_OUT + COMMIT_WORK_BYTES +
                     BITZ_ROUNDS * (32 + COMMIT_WORK_BYTES) +
                     BITZ_LAYERS * (64 + 2 * COMMIT_WORK_BYTES) + COMMIT_WORK_BYTES,
};

typedef enum {
  BITZ_STAGE_MORE,    // Passes remain.
  BITZ_STAGE_DONE,    // The claim is ready.
  BITZ_STAGE_FAILED,  // A cryptographic call failed, or a check that fails once in 2^57 runs.
} bitz_stage_result_t;

// What the verifier is left with, which the opening's next stage proves: a sum over the
// witness's bits, the pads' and the masks, under weights that the point, what the checks
// announced and the stream's challenges give. All public.
typedef struct {
  gf_t point[BITZ_LANE_LOG + BITZ_ROWS_LOG];  // The lanes' coordinates, then the rows'.
  gf_t branch;                                // The blocks' coordinate.
  gf_t target;
  bitz_checks_t checks;
} bitz_claim_t;

typedef struct {
  exchange_t stream;
  transcript_t opening;  // The next stream's transcript, which takes this one's bytes.
  const gate_claim_t* gates;
  const bit_claim_t* bits;
  bitz_checks_t checks;
  uint64_t rows[BITZ_ROW_TABLES][2];
  gf_t lanes[BITZ_LANE_LOG];
  gf_t branch;
  gf_t point[BITZ_ROWS_LOG];
  gf_t weights[BITZ_LANES];  // Each lane's weight at the lanes' point.
  gf_t unit;                 // The weight of the lanes that hold only ones.
  gf_t claim;                // What the rounds so far leave of the claim, but for the masks.
  // Of each layer's product: the check of the product itself, and the two masked sums.
  gf_t products[BITZ_LAYERS][3];
  // The weights of row coordinates four at a time: first those a sweep's rounds leave free,
  // then those the layer's earlier rounds bound.
  gf_t eq[4][16];
  uint32_t tails;
  uint32_t bounds;
  gf_t sums[9];  // What a sweep leaves for its rounds.
  union {
    // A value for each of eight places, four a side, and each witness lane: a stride's, or
    // the table.
    gf_t places[8][BITZ_DATA_LANES];
    gf_t sides[2][4 * BITZ_DATA_LANES];  // The two sides' lanes, for the lanes' rounds.
  } table;
  union {
    witness_rows_t window;
    struct {
      bitz_pads_t pads;
      gf_t table[8][BITZ_TREES];  // The trees' lanes of the table.
    } trees;
    // As the stage ends, the masks' weights on their way to the host: the rounds' next
    // record and the layers', and a layer's that wait for the next layer.
    struct {
      gf_t records[2][HOST_MASKS_RECORD];
      uint32_t filled[2];
      gf_t held[6], joined[2];
    } masks;
  } work;
  uint32_t folded;  // Whether the folds are announced.
  uint32_t layer;
  uint32_t bound;  // The row coordinates the layer's rounds have bound.
  uint32_t pass;   // The passes done of the sweep.
  uint32_t round;  // The rounds done.
  // For the masks' weights, which the stage hands to the host: see `bitz_stage_start`.
  const host_data_t* host;
  uint8_t key[32];
  gf_t prefix;                         // The product of the claim's weights in the layer so far.
  uint8_t firsts[BITZ_LAYERS + 1];     // Each layer's first round.
  uint32_t lost;                       // Whether the host failed.
} bitz_stage_t;

// Starts the stage from the bit stage's claim and the gate stage's, which are read until the
// stage ends. `context` is 32 bytes drawn from the proof's transcript after the bit stage.
//
// The claim the stage leaves has a weight for each of its BITZ_MASKS masks. They are public
// and follow from the stream's challenges, but a round's are not known until its layer ends
// and the stage has no room to keep them. So it hands the host what each round and layer
// leaves of them, and at its end reads that back and hands over the weights themselves, as
// HOST_MASKS. Every record is under a tag made with `key`, a secret of this run alone.
void bitz_stage_start(bitz_stage_t* s, const uint8_t context[32], const uint8_t root[32],
                      const uint8_t mixer[32], const uint8_t values[32],
                      const gate_claim_t* gates, const bit_claim_t* bits,
                      const uint8_t key[32]);

// Runs the next pass. Sets `out` and `length` to the bytes of the reduction's stream that the
// pass made, which follow the earlier passes'.
bitz_stage_result_t bitz_stage_pass(bitz_stage_t* s, const witness_input_t* input,
                                    const commit_seeds_t* seeds, const host_data_t* host,
                                    uint8_t out[BITZ_STAGE_OUT], uint32_t* length);

// The passes done, by where the stage's own state is, or UINT32_MAX when the rounds, which pick
// the masks, are not at the same place.
uint32_t bitz_stage_at(const bitz_stage_t* s);

// Writes the claim once the stage is done, and the transcript of the opening's second stream,
// which has taken all of this one. Forgets the rest.
void bitz_stage_end(bitz_stage_t* s, bitz_claim_t* claim, transcript_t* opening);

#endif
