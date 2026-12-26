// The ring switch's sumcheck over the witness's bits, as the prover's `batch` and
// `bit_sumcheck`, for a prover that keeps nothing secret on its host.
//
// The two reductions before it leave one claim: a sum over the 2^20 bits of the padded witness,
// each bit times a public weight. Twenty rounds bind the bits' address, the 14 coordinates of a
// row first and then the six of a column, and leave the witness's value at one point.
//
// The prover folds tables of the weights and of the bits. Here a round's message is taken as
// what it is, a sum of products of a weight and a bit, so a sweep over the witness leaves a
// table of 16 by 16 sums that gives four rounds: the sums, over every block of 16 runs of
// rows, of the weights of one run times the bits of another, each folded at the rounds
// before. The last sweep keeps each column's four quarters instead, and the rounds after it
// run in memory.
//
// The weights have four sources. The rows' weights of the first reduction come from its point.
// The pads' come from its trees' leaves. The hash circuit's come from the host. The equalities'
// come from their seed.
//
// The first sweep reads the hash circuit's weights, and its digest of them ends the projection
// stage's check. A later sweep needs them folded at the rounds before it, one for each run of
// 16, 256 or 4,096 addresses. The host folds them: each sweep starts by sending it the last
// four challenges, which the proof's bytes already gave it. The device knows what the folded
// table's digest must be from its own read of the table before, and checks that before it
// sends a round.

#ifndef RING_STAGE_H
#define RING_STAGE_H

#include "bitz_stage.h"
#include "host_data.h"
#include "project_stage.h"

enum {
  RING_ROWS_LOG = 14,
  RING_ROUNDS = RING_ROWS_LOG + 6,  // A column has six coordinates.
  RING_SWEEPS = 4,
  // A window holds whole quarters of columns, which are the largest blocks a sweep sums by: a
  // quarter of each of the 16 columns that hold the cells' bits and the word additions', or a
  // run of quarters of the columns after them.
  RING_QUARTER_LOG = 12,
  RING_BANDS = 4,
  RING_TAILS = 3,
  RING_WINDOWS = RING_BANDS + RING_TAILS,
  RING_WINDOW_BITS = BITZ_COLUMNS << RING_QUARTER_LOG,
  RING_SPLIT = 327680,  // Where the second run of quarters starts,
  RING_LAST = 356352,   // and the last, which holds the pads,
  RING_PADS = 357248,   // from here on.
  RING_LAST_BITS = 5 << RING_QUARTER_LOG,
  RING_HELD = 24,  // The columns that hold bits, and one more.
  RING_STAGE_PASSES = RING_SWEEPS * RING_WINDOWS,
  // The stage's masks follow the first reduction's and the hash circuit's.
  RING_MASKS = 581,
  // The most bytes of the proof that a pass writes: the last sweep's two rounds of rows and
  // the six of columns, each two values and a nonce.
  RING_STAGE_OUT = 8 * (32 + COMMIT_WORK_BYTES),
};

typedef enum {
  RING_STAGE_MORE,    // Passes remain.
  RING_STAGE_DONE,    // The claim is ready.
  RING_STAGE_FAILED,  // A cryptographic call failed, or the host's weights fail the projection
                      // stage's check or are not those folded. Nothing of the sweep was sent.
} ring_stage_result_t;

// What the verifier is left with: the padded witness's value at `point`, times `weight`, is
// `target` but for the masks. All public.
typedef struct {
  gf_t point[RING_ROUNDS];
  gf_t target;
  gf_t weight;
  gf_t beta;  // What the hash circuit's claim was multiplied by.
} ring_claim_t;

// The weights of one source as a sweep takes them, summed by their place in a block of rows
// until the block changes.
typedef struct {
  uint32_t last;    // The last address taken,
  uint32_t live;    // if any was.
  uint32_t rows;    // Whether a weight is a row's, for all of the band's columns.
  uint32_t scaled;  // Whether the weights are the hash circuit's, and so times beta.
  gf_t parts[RING_SWEEPS - 1];  // The sums of the groups of 16, 256 and 4,096 rows not yet ended.
  gf_t sums[16];
} ring_run_t;

typedef struct {
  exchange_t stream;
  const gate_claim_t* gates;
  const bit_claim_t* bits;
  const bitz_claim_t* bitz;
  const project_claim_t* project;
  ring_claim_t claim;
  // The weights of the rounds bound by the sweeps so far, four rounds to a table.
  gf_t eq[RING_SWEEPS - 1][16];
  slot_digest_t digest;  // Of the hash circuit's weights read in this sweep,
  gf_t expected;         // and what it must be: the projection's, then the sweep before's folded.
  union {
    gf_t sums[16][16];  // A weight's place in its block, then a bit's.
    struct {
      // For each column, its four quarters folded at the rounds so far.
      gf_t weights[RING_HELD][4];
      gf_t values[RING_HELD][4];
    } held;
  } table;
  // The window's bits. The last window is short, and holds the pads after its bits.
  union {
    uint64_t window[RING_WINDOW_BITS / 64];
    struct {
      uint64_t bits[RING_LAST_BITS / 64];
      bitz_pads_t pads;
    } last;
  } area;
  // What the first reduction's weights take: the bit sumcheck's rows, and the weights of
  // its own point's rows, columns and folds.
  uint64_t rows[BITZ_ROW_TABLES][2];
  gf_t tails[4][16];
  gf_t columns[BITZ_COLUMNS];
  gf_t folds[4];
  host_weights_t weights;
  ring_run_t runs[2];
  uint32_t band;        // Whether the window is a quarter of the first columns: then `start`
  uint32_t start, end;  // is which. Else they are the window's first address and its end.
  uint32_t sweep;
  uint32_t pass;
  int failed;
} ring_stage_t;

// Starts the stage from the claims the stages before it left, which are read until it ends,
// and the second stream's transcript after the projection stage.
void ring_stage_start(ring_stage_t* s, const transcript_t* opening, const gate_claim_t* gates,
                      const bit_claim_t* bits, const bitz_claim_t* bitz,
                      const project_claim_t* project);

// Runs the next pass, with the key and the seeds the commit stage had. Sets `out` and `length`
// to the bytes of the stream that the pass made, which follow the earlier passes'.
ring_stage_result_t ring_stage_pass(ring_stage_t* s, const witness_input_t* input,
                                    const commit_seeds_t* seeds, const host_data_t* host,
                                    uint8_t out[RING_STAGE_OUT], uint32_t* length);

// The passes done, or UINT32_MAX when the sweeps, which pick the masks, are not at the same
// place.
uint32_t ring_stage_at(const ring_stage_t* s);

// Writes the claim once the stage is done, and the stream's transcript. Forgets the rest.
void ring_stage_end(ring_stage_t* s, ring_claim_t* claim, transcript_t* opening);

#endif
