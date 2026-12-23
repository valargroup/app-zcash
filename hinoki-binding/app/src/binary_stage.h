// The opening's second stream starts with the hashes' circuit, for a prover that keeps nothing
// on its host: a masked sumcheck that every product gate's output is the product of its two
// operands, which leaves a claim that is linear in the circuit's bits.
//
// The prover holds the 92,947 gates' operands and folds tables of them. Here a sweep runs the
// four hashes again, which hash_bits.c turns into the gates' operands in order, and leaves
// what one round sends. A round binds the gates' lowest free coordinate, so after some rounds
// an entry of the prover's table is a run of gates next to each other, and a sweep needs only
// the entry it is filling and the one before it.
//
// `hinoki-probe stages` checks the bytes this writes against the prover's proof.

#ifndef BINARY_STAGE_H
#define BINARY_STAGE_H

#include "commit_message.h"
#include "exchange.h"
#include "hash_bits.h"
#include "schedule.h"
#include "witness.h"

enum {
  BINARY_GATE_LOG = 18,              // The circuit's gates have a point of this many coordinates.
  BINARY_PRODUCTS = STEPS_PRODUCTS,  // Its product gates,
  BINARY_ROUNDS = 17,                // and the coordinates that number them, a round each.
  // The masks: the sum's, two for each round, and six for the product of the last two values.
  BINARY_MASKS = 1 + 2 * BINARY_ROUNDS + 6,
  BINARY_STAGE_PASSES = BINARY_ROUNDS + 1,  // A sweep for each round, and one for the end.
  // The most bytes of the proof that a pass writes: the last one's four values and three
  // nonces.
  BINARY_STAGE_OUT = 64 + 3 * COMMIT_WORK_BYTES,
  // The point's nonce and the sum, the rounds, and the end.
  BINARY_STAGE_PROOF = COMMIT_WORK_BYTES + 16 + BINARY_ROUNDS * (32 + COMMIT_WORK_BYTES) +
                       BINARY_STAGE_OUT,
};

typedef enum {
  BINARY_STAGE_MORE,    // Passes remain.
  BINARY_STAGE_DONE,    // The claim is ready.
  BINARY_STAGE_FAILED,  // The hashes' circuit was not the statement's.
} binary_stage_result_t;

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
  gf_t bound[3][64];
  binary_claim_t claim;
  gf_t sum;      // The sum as announced.
  gf_t reduced;  // What the rounds so far leave of it, as announced.
  uint32_t round;
} binary_stage_t;

// Starts the stage on the opening's second stream, whose transcript the BitZ stage left.
// Returns 0, or 1 when a cryptographic call failed.
int binary_stage_start(binary_stage_t* s, const transcript_t* opening,
                       const witness_input_t* input);

// Runs the next pass. Sets `out` and `length` to the bytes of the stream that the pass made,
// which follow the earlier passes'.
binary_stage_result_t binary_stage_pass(binary_stage_t* s, const commit_seeds_t* seeds,
                                        uint8_t out[BINARY_STAGE_OUT], uint32_t* length);

// Writes the claim once the stage is done, and the stream's transcript for the stage after.
// Forgets the rest.
void binary_stage_end(binary_stage_t* s, binary_claim_t* claim, transcript_t* opening);

#endif
