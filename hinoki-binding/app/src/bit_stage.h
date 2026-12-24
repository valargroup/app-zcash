// The sumcheck over the witness's bits of a prover that keeps nothing on its host: the masked
// column sums that carry the gate stage's claim from Pallas's field to the 64-bit field, and
// the 20 rounds that reduce them to the witness's value at one point.
//
// The prover holds the witness, a weight for each of its slots' 20,524 limbs, and from the
// seventh round on two tables of 12,288 values, which it folds in place. Here a sweep makes
// the witness again a window at a time and reads it by address. The first sweep sums the
// columns. A sweep for each of the next eleven rounds works out each bit's weight from
// gate_key.c's slots and folds the weights and the bits as they come. After one more sweep the
// 128 pairs left are held, and a pass for each later round folds them as the prover does. The
// masks are the bridge's pads, from their seed.
//
// `hinoki-probe stages` checks the bytes this writes against the prover's proof.

#ifndef BIT_STAGE_H
#define BIT_STAGE_H

#include "gate_stage.h"

enum {
  BIT_LIMB = 20,     // The bits of a limb of a slot, and of a digit of its weight.
  BIT_LIMBS = 13,    // The limbs of a value of Pallas's field.
  BIT_COLUMNS = 25,  // The columns of the product of two such values.
  // The column sums, and for each round two values and a nonce.
  BIT_STAGE_PROOF = BIT_COLUMNS * 8 + GATE_CUBE_LOG * (2 * 16 + 8),
  BIT_STAGE_OUT = BIT_COLUMNS * 8,  // The most bytes of the proof that a pass writes.
  BIT_STAGE_HELD_LOG = 7,           // The tables are held once folded down to this many pairs.
  BIT_STAGE_STREAMED = GATE_BITS_LOG - BIT_STAGE_HELD_LOG,
  // A sweep of the windows for the columns, for each round before the tables are held, and to
  // hold them. Then a pass for each round left.
  BIT_STAGE_PASSES =
      GATE_STAGE_WINDOWS * (BIT_STAGE_STREAMED + 2) + GATE_CUBE_LOG - BIT_STAGE_STREAMED,
};

typedef enum {
  BIT_STAGE_MORE,    // Passes remain.
  BIT_STAGE_DONE,    // The claim is ready.
  BIT_STAGE_FAILED,  // A cryptographic call failed, or a value nearly left without its mask.
} bit_stage_result_t;

// What the verifier is left with, which the opening proves: the masked column sums, the
// challenges that mix them, the rounds' point, the weights' value at that point, and the value
// the masked rounds leave. All public.
typedef struct {
  uint64_t columns[BIT_COLUMNS];
  uint64_t mixes[BIT_COLUMNS][2];
  uint64_t point[GATE_CUBE_LOG][2];
  uint64_t weight[2];
  uint64_t value[2];
} bit_claim_t;

typedef struct {
  transcript_t transcript;
  const gate_claim_t* gates;
  bit_claim_t claim;
  gate_corners_t equations;
  gate_corners_t products;
  gate_slots_t slots;
  witness_window_t window;
  uint32_t pass;    // The passes done.
  uint32_t cursor;  // The next bit to fold.
  uint32_t masks;   // The word of the bridge's pads that the next message's masks start at.
  // The weights so far of the bits from the cursor on, bit `i` at `i % GATE_AHEAD_MAX`.
  uint64_t ahead[GATE_AHEAD_MAX][2];
  // The first of a pair at each fold, waiting for the second: a weight and a value.
  uint64_t waiting[BIT_STAGE_STREAMED][2][2];
  uint64_t sums[2][2];  // The round's message so far.
  uint64_t held[2][1 << BIT_STAGE_HELD_LOG][2];
} bit_stage_t;

// Starts the stage from what the gate stage left. `gates` is read until the stage ends.
void bit_stage_start(bit_stage_t* s, const transcript_t* transcript, const gate_claim_t* gates);

// Runs the next pass, with the key and the seeds the commit stage had. Sets `out` and `length`
// to the bytes of the proof that the pass made, which follow the earlier passes'.
bit_stage_result_t bit_stage_pass(bit_stage_t* s, const witness_input_t* input,
                                  const commit_seeds_t* seeds, uint8_t out[BIT_STAGE_OUT],
                                  uint32_t* length);

// Writes what the stage made once it is done, and forgets the rest: the transcript for the
// next stage, and the claim.
void bit_stage_end(bit_stage_t* s, transcript_t* transcript, bit_claim_t* claim);

#endif
