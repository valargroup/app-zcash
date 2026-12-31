// The opening's second stream starts with the hashes' circuit, for a prover that keeps nothing
// on its host: a masked sumcheck that every product gate's output is the product of its two
// operands, which leaves a claim that is linear in the circuit's bits.
//
// halo2's prover holds the 92,947 gates' operands and folds tables of them. Here a sweep runs the
// four hashes again, which hash_bits.c turns into the gates' operands in order. A round binds
// the gates' lowest free coordinate, so after some rounds an entry of halo2's table is a
// run of gates next to each other. A sweep fills 16 entries at a time and adds them to a table
// of sums that gives four rounds (gf_table_message). The last sweep keeps the entries, and the
// rounds after it run in memory.

#ifndef BINARY_STAGE_H
#define BINARY_STAGE_H

#include "commit_message.h"
#include "exchange.h"
#include "hash_bits.h"
#include "schedule.h"
#include "stage.h"
#include "witness.h"

enum {
  BINARY_GATE_LOG = 18,              // The circuit's gates have a point of this many coordinates.
  BINARY_PRODUCTS = STEPS_PRODUCTS,  // Its product gates,
  BINARY_ROUNDS = 17,                // and the coordinates that number them, a round each.
  // The masks: the sum's, two for each round, and six for the product of the last two values.
  BINARY_MASKS = 1 + 2 * BINARY_ROUNDS + 6,
  BINARY_SWEPT = 12,  // The rounds that sweeps give, four each. Then one sweep keeps the entries,
  BINARY_HELD = 1 << (BINARY_ROUNDS - BINARY_SWEPT),  // this many at most.
  BINARY_STAGE_PASSES = BINARY_SWEPT / 4 + 1,
  // The most bytes of the proof that a pass writes: the last one's five rounds, each two values
  // and a nonce, and the end's four values and three nonces.
  BINARY_STAGE_OUT =
      (BINARY_ROUNDS - BINARY_SWEPT) * (32 + COMMIT_WORK_BYTES) + 64 + 3 * COMMIT_WORK_BYTES,
};

// What the verifier is left with: a sum over the circuit's bits and this stage's masks that
// comes to `target`. The bits' weights follow from the two points and `eta`. All public.
typedef struct {
  gf_t gates[BINARY_GATE_LOG];  // The point that weighs the gates.
  gf_t products[BINARY_ROUNDS]; // The rounds' challenges, which weigh the product gates.
  gf_t eta;
  gf_t target;                  // But for the constants of the gates' forms.
  gf_t masks[BINARY_MASKS];     // The masks' weights.
} binary_claim_t;

typedef struct {
  exchange_t stream;
  uint8_t hashed[HASH_BITS_INPUT];  // The hashes' inputs. Secret.
  // The weights of the gates' point over a gate number's bits 0 to 5, 6 to 11 and 12 to 17,
  // and of the rounds' challenges so far over a product's low bits, in the same parts.
  gf_t weights[3][64];
  gf_t bound[BINARY_SWEPT / 6][64];
  // Of halo2's two tables, folded at the challenges so far, the entries of a block: the left
  // operands' and the right values'. And the table of sums over the blocks. Secret.
  gf_t entries[2][BINARY_HELD];
  gf_t sums[16][16];
  binary_claim_t claim;
  gf_t sum;      // The sum as announced.
  gf_t reduced;  // What the rounds so far leave of it, as announced.
  uint32_t round;
} binary_stage_t;

_Static_assert(BINARY_SWEPT % 4 == 0 && BINARY_SWEPT % 6 == 0 && BINARY_HELD >= 16,
               "sweeps of four rounds, tables of six coordinates and blocks of 16 entries");

// Starts the stage on the opening's second stream, whose transcript the BitZ stage left.
// Returns 0, or 1 when a cryptographic call failed.
int binary_stage_start(binary_stage_t* s, const transcript_t* opening,
                       const witness_input_t* input);

// Runs the next pass. Sets `out` and `length` to the bytes of the stream that the pass made,
// which follow the earlier passes'. Fails when the hashes' circuit was not the statement's, or
// when a value nearly left without its mask.
stage_result_t binary_stage_pass(binary_stage_t* s, const commit_seeds_t* seeds,
                                 uint8_t out[BINARY_STAGE_OUT], uint32_t* length);

// The passes done, or UINT32_MAX when the rounds, which pick the masks, are not at a pass's end.
uint32_t binary_stage_at(const binary_stage_t* s);

// Writes the claim once the stage is done, and the stream's transcript for the stage after.
// Forgets the rest.
void binary_stage_end(binary_stage_t* s, binary_claim_t* claim, transcript_t* opening);

#endif
