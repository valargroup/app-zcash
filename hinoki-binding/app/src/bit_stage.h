// The sumcheck over the witness's bits of a prover that keeps nothing on its host: the masked
// column sums that carry the gate stage's claim from Pallas's field to the 64-bit field, and
// the 20 rounds that reduce them to the witness's value at one point.
//
// halo2's prover holds the witness, a weight for each of its slots' 20,524 limbs, and from the
// seventh round on two tables of 12,288 values, which it folds in place. Here a sweep makes
// the witness again a window at a time and reads it by address. The first sweep sums the
// columns. Each of the next three works out each bit's weight from gate_key.c's slots, folds
// the weights and the bits as they come, and adds every 16 of them to a table of sums that
// gives four rounds, as gf_table_message says but in the 64-bit field. After one more sweep the
// 64 pairs left are held, and a pass for each later round folds them as halo2's prover does. The
// masks are the bridge's pads, from their seed.

#ifndef BIT_STAGE_H
#define BIT_STAGE_H

#include "gate_stage.h"

enum {
  BIT_LIMB = 20,     // The bits of a limb of a slot, and of a digit of its weight.
  BIT_LIMBS = 13,    // The limbs of a value of Pallas's field.
  BIT_COLUMNS = 25,  // The columns of the product of two such values.
  BIT_STAGE_OUT = BIT_COLUMNS * 8,  // The most bytes of the proof that a pass writes.
  BIT_STAGE_HELD_LOG = 6,           // The tables are held once folded down to this many pairs.
  BIT_STAGE_STREAMED = GATE_BITS_LOG - BIT_STAGE_HELD_LOG,
  // A sweep of the windows for the columns, for each four rounds before the tables are held, and
  // to hold them. Then a pass for each round left.
  BIT_STAGE_SWEEPS = BIT_STAGE_STREAMED / 4 + 2,
  BIT_STAGE_PASSES = GATE_STAGE_WINDOWS * BIT_STAGE_SWEEPS + GATE_CUBE_LOG - BIT_STAGE_STREAMED,
};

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
  exchange_t stream;  // Its mask is the word of the bridge's pads that the next masks start at.
  const gate_claim_t* gates;
  bit_claim_t claim;
  gate_corners_t equations;
  gate_corners_t products;
  gate_slots_t slots;
  witness_window_t window;
  uint32_t pass;    // The passes done.
  uint32_t cursor;  // The next bit to fold.
  // The weights so far of the bits from the cursor on, bit `i` at `i % GATE_AHEAD_MAX`.
  uint64_t ahead[GATE_AHEAD_MAX][2];
  // The first of a pair at each fold, waiting for the second: a weight and a value.
  uint64_t waiting[BIT_STAGE_STREAMED][2][2];
  // The block of 16 being filled: its folded weights and its folded bits.
  uint64_t block[2][16][2];
  union {
    uint64_t sums[16][16][2];  // Over the blocks, a weight times a bit by their places.
    uint64_t held[2][1 << BIT_STAGE_HELD_LOG][2];
  } table;
} bit_stage_t;

_Static_assert(BIT_STAGE_STREAMED % 4 == 0, "a sweep gives four rounds");
_Static_assert(4 * (32 + 8) <= BIT_STAGE_OUT, "a sweep's rounds, each two values and a nonce");

// Starts the stage from what the gate stage left. `gates` is read until the stage ends.
void bit_stage_start(bit_stage_t* s, const transcript_t* transcript, const gate_claim_t* gates);

// Runs the next pass, with the key and the seeds the commit stage had. Sets `out` and `length`
// to the bytes of the proof that the pass made, which follow the earlier passes'. Fails when a
// cryptographic call does, or when a value nearly left without its mask.
stage_result_t bit_stage_pass(bit_stage_t* s, const witness_input_t* input,
                              const commit_seeds_t* seeds, uint8_t out[BIT_STAGE_OUT],
                              uint32_t* length);

// Writes what the stage made once it is done, and forgets the rest: the transcript for the
// next stage, and the claim.
void bit_stage_end(bit_stage_t* s, transcript_t* transcript, bit_claim_t* claim);

#endif
