// The end of the opening's second stream for a prover that keeps nothing on its host: the trace
// packing, which turns the ring switch's claim about the witness's bits into one sum over the
// words of the committed message.
//
// The prover holds the witness's words and adds them up by the bits of public weights. Here
// one pass over the witness does that, and the rest is arithmetic on 128 sums. The masks'
// weights are public: the BitZ stage's come from the host under tags, the rest from the
// claims.
//
// `hinoki-probe stages` checks the bytes against the prover's proof.

#ifndef TRACE_STAGE_H
#define TRACE_STAGE_H

#include "binary_stage.h"
#include "ring_stage.h"

enum {
  TRACE_LANE_LOG = 7,  // A word is 128 bits.
  TRACE_LANES = 1 << TRACE_LANE_LOG,
  TRACE_WORD_LOG = RING_ROUNDS - TRACE_LANE_LOG,
  // The masks the stages before this one left weights for: the BitZ stage's, the binary
  // stage's and the ring switch's rounds'.
  TRACE_MASKS = BITZ_MASKS + BINARY_MASKS + 2 * RING_ROUNDS,
  TRACE_WORDS = COMMIT_MASKS,  // The words that hold the witness's bits and the bridge's pads.
  // 128 values, a nonce, one value and a nonce.
  TRACE_STAGE_PROOF = (TRACE_LANES + 1) * 16 + 2 * COMMIT_WORK_BYTES,
};

// What the verifier is left with, which the commitment's opening proves: the sum of the
// message's data words under weights that these give comes to `target`. All public.
typedef struct {
  gf_t point[RING_ROUNDS];      // The ring switch's point: a bit's place, then a word's.
  gf_t weight;                  // The ring switch's weight of the witness at the point.
  gf_t target;
  gf_t eta;
  gf_t multiplier;              // What the earlier stages' masks' weights are multiplied by.
  gf_t binary[BINARY_MASKS];    // The binary stage's masks' weights, as the opening takes them.
  gf_t tail;                    // The product of the point's coordinates.
  transcript_t challenges;      // The stream where it draws the 128 challenges of the packing.
  uint8_t context[32];          // Drawn from the stream at its end.
} trace_claim_t;

// The weights of the opening's masks, COMMIT_MASK_COUNT of them, read in order.
typedef struct {
  const trace_claim_t* claim;
  const host_data_t* host;
  const uint8_t* key;
  uint32_t at;
  uint32_t held;  // One more than the host's record in `record`, or zero.
  gf_t scale;     // What the first TRACE_MASKS weights are multiplied by.
  gf_t record[HOST_MASKS_RECORD];
  transcript_t challenges;
} trace_masks_t;

// Starts at mask `first`. `key` is the key of the host's tags.
void trace_masks_start(trace_masks_t* m, const trace_claim_t* claim, const host_data_t* host,
                       const uint8_t key[32], uint32_t first, gf_t scale);

// The next mask's weight. Sets `failed` and returns zero when the host fails or hands back
// what the BitZ stage did not give it.
gf_t trace_masks_next(trace_masks_t* m, int* failed);

// Word `index` of the dual of the basis of bits under the trace: see opening_layout.h.
gf_t trace_dual(uint32_t index);

typedef struct {
  exchange_t stream;
  gf_t tables[4][16];  // The weights of a word's place, four coordinates to a table.
  // The witness's words added up by the bits of their weights. Secret.
  gf_t slices[TRACE_LANES];
  gf_t values[TRACE_LANES];
  gf_t lanes[TRACE_LANES];  // The weights of a bit's place in its word.
  trace_masks_t masks;
} trace_stage_t;

// Runs the stage on the opening's second stream, whose transcript the ring switch stage left
// in `opening`, and writes its TRACE_STAGE_PROOF bytes. Leaves the claim. Returns 0, or 1 when
// a cryptographic call or the host failed.
int trace_stage_run(trace_stage_t* s, trace_claim_t* claim, const transcript_t* opening,
                    const ring_claim_t* ring, const binary_claim_t* binary,
                    const witness_input_t* input, const commit_seeds_t* seeds,
                    const host_data_t* host, const uint8_t key[32],
                    uint8_t out[TRACE_STAGE_PROOF]);

#endif
