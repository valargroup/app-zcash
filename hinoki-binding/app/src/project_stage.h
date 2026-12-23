// The hash circuit's claim projected onto the witness's bits, as the prover's `project`, for a
// prover that keeps nothing secret on its host.
//
// The binary stage leaves a claim about the circuit's gates. The ring switch needs it as a sum
// over the witness's bits: a weight for each of the circuit's slots, a constant, and weights
// for the equalities that tie the circuit's bits to the rest of the witness. The slots'
// weights are public and the host works them out (weight_check.h). This stage checks them in
// one read of the schedule and of the weights, takes the constant from the same read, and
// keeps a digest of the slots' weights that every later read of them must match.
//
// Nothing here reads the witness. `hinoki-probe stages` checks the claim through the bytes
// the next stage writes.

#ifndef PROJECT_STAGE_H
#define PROJECT_STAGE_H

#include "binary_stage.h"
#include "bindings.h"
#include "steps.h"
#include "weight_check.h"

enum {
  // The slots' addresses: the word additions' follow each other, and so do the rest.
  PROJECT_FIRST = 189052,
  PROJECT_WORDS_END = 257382,
  PROJECT_REST = 262144,
  PROJECT_END = 357139,
  PROJECT_WORDS = PROJECT_WORDS_END - PROJECT_FIRST,
};

// What the stage leaves. The target and the seed are public.
typedef struct {
  gf_t target;       // The binary stage's target with the forms' constants and the bindings'.
  uint8_t seed[32];  // The key of the bindings' weights.
  // A secret number, and for the word additions' slots and for the rest the sum of each
  // slot's weight times the number to the power of the slots after it. Every later read of
  // the weights must sum to the same: see project_digest.
  gf_t key;
  gf_t digests[2];
} project_claim_t;

typedef struct {
  steps_t steps;
  weight_point_t point;
  weight_sum_t sum;
  const host_data_t* host;
  // The weights of the gates' point and of the products', six coordinates a table.
  gf_t gates[3][64];
  gf_t products[3][64];
  // The derived wires' weights, then the slots': the word additions' and the rest.
  host_weights_t weights[2];
  uint32_t slot;     // The next slot,
  uint32_t next[2];  // and the next address of the word additions' and of the rest.
  // The block of 64 gates, and of 64 products, that the last weight was in, and the part of
  // their weights the block shares.
  uint32_t blocks[2];
  gf_t shared[2];
  project_claim_t* claim;
  int failed;
} project_stage_t;

// Runs the stage from the binary stage's claim and the transcript it left, which then holds
// what the prover's does after `project`. `random` is 32 bytes nothing else learns. Returns
// 0, or 1 when the host failed or what it sent is not the schedule and the weights: a caller
// then stops, and tells the host no more than that.
int project_stage_run(project_stage_t* s, project_claim_t* claim, transcript_t* opening,
                      const binary_claim_t* binary, const host_data_t* host,
                      const uint8_t random[32]);

// The weight of bit `index` of the equalities, counted through bindings.h's runs.
gf_t project_binding(const project_claim_t* claim, uint32_t index);

// `key` to the power `exponent`.
gf_t project_power(gf_t key, uint32_t exponent);

// Adds to `digest` the weights a run of `count` slots summed to, taken in the order of their
// addresses as `sum = sum * key + weight`. `after` is how many slots of the run's kind
// follow it.
static inline void project_digest(gf_t* digest, gf_t key, gf_t sum, uint32_t after) {
  *digest = gf_add(*digest, gf_mul(sum, project_power(key, after)));
}

#endif
