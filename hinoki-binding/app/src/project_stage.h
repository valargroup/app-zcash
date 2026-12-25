// The hash circuit's claim projected onto the witness's bits, as the prover's `project`, for a
// prover that keeps nothing secret on its host.
//
// The binary stage leaves a claim about the circuit's gates. The ring switch needs it as a sum
// over the witness's bits: a weight for each of the circuit's slots, a constant, and weights
// for the equalities that tie the circuit's bits to the rest of the witness. The slots'
// weights are public and the host works them out (weight_check.h). This stage sums their
// equations in one read of the schedule and of the derived wires' weights, and takes the
// constant from the same read. It does not read the slots' weights: it leaves what they must
// sum to, each times its number, and the ring switch ends the check with the read it makes
// of them anyway. Until then nothing that follows from the host's weights leaves the device.
//
// Nothing here reads the witness.

#ifndef PROJECT_STAGE_H
#define PROJECT_STAGE_H

#include "binary_stage.h"
#include "bindings.h"
#include "steps.h"
#include "weight_check.h"

// The slots' addresses are schedule.h's. hash_bits.c writes the slots in spans: a run of the
// word additions' addresses and then a run of the rest's.
enum { PROJECT_WORDS = PROJECT_WORDS_END - PROJECT_FIRST, PROJECT_SPANS = 432 };

// What the stage leaves. The target and the seed are public.
typedef struct {
  gf_t target;       // The binary stage's target with the forms' constants and the bindings'.
  uint8_t seed[32];  // The key of the bindings' weights.
  // The check's secret key, and what the slots' weights must sum to, each times the key to
  // the power of the slot's address, for the equations to hold. The ring switch's first read
  // of the weights must sum to it: see slot_digest_t.
  gf_t key;
  gf_t digest;
} project_claim_t;

// A digest of the hash circuit's weights as they are read, in any order. Each weight has a
// place: its address, or once the host has folded the weights at `level` blocks of four of the
// ring switch's rounds, its address over 16^level. The digest is the sum of each weight times
// `base`, a secret number, to the power of its place.
//
// It is kept as 16 sums, by the place's low four bits, so that it also tells what the digest of
// the next level must be before the host has folded anything: a weight there is the 16 of a
// group here, each times a public number, and its place is the group's. A table that differs
// from the one the checked weights fold to has that digest for at most 2^19 secret numbers in
// 2^128, the places being less than 2^19.
typedef struct {
  gf_t base;       // The secret number to the power of 16^level,
  gf_t step;       // that to the power of 16,
  gf_t power;      // and that to the power of `group`:
  uint32_t group;  // the last place taken, over 16.
  gf_t sums[16];   // By a place's low bits, its weight times `power`.
} slot_digest_t;

void slot_digest_start(slot_digest_t* d, gf_t key, uint32_t level);

// Takes the weight at `place`. Cheapest when the places follow each other.
void slot_digest_add(slot_digest_t* d, uint32_t place, gf_t weight);

// The digest.
gf_t slot_digest_value(const slot_digest_t* d);

// The digest of the next level's weights: each the sum of a group's, times `eq` by place.
gf_t slot_digest_folded(const slot_digest_t* d, const gf_t eq[16]);

// Where a span's slots are.
typedef struct {
  uint32_t slot;   // The span's first slot,
  uint32_t words;  // and how many of the slots before it are word additions'.
} project_span_t;

typedef struct {
  steps_t steps;
  weight_point_t point;
  weight_sum_t sum;
  const host_data_t* host;
  // The weights of the gates' point and of the products', six coordinates a table.
  gf_t gates[3][64];
  gf_t products[3][64];
  host_weights_t weights;  // The derived wires' weights.
  // The spans, and after them where the slots end.
  project_span_t spans[PROJECT_SPANS + 1];
  uint32_t span;     // The spans so far,
  uint32_t rest;     // whether the last slots were the rest's,
  uint32_t slot;     // the next slot,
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

#endif
