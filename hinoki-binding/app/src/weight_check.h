// The check of the weights a host works out for the hash circuit's projection. halo2's prover
// works them out itself, so it has no such check.
//
// The ring switch needs a public weight for each of the circuit's 163,357 slots. A slot's
// weight is its gate's, if a gate writes it, plus that of every form it is a wire of, and a
// derived wire's form weighs what the wire does. So the weights are the one solution of a
// linear equation for each slot and each derived wire. The host solves them by walking the
// schedule backwards. The device checks every equation at once, in one forward read of the
// schedule: it multiplies each by a secret random number and sums them.
//
// The number of wire `n` is a secret key to the power of `n`, the derived wires numbered
// after the slots. Wrong weights pass for at most 2^19 keys in 2^128, a wire's number being
// below 2^19. The host never sees the key: a caller stops if the check fails. Powers
// of a key let the ring switch end the check as it reads the slots' weights: see
// project_stage.h.

#ifndef WEIGHT_CHECK_H
#define WEIGHT_CHECK_H

#include "gf_ops.h"

enum {
  WEIGHT_WIRES_LOG = 18,  // Enough bits for a slot's number, and for a derived wire's.
  WEIGHT_DERIVED = 1u << WEIGHT_WIRES_LOG,  // What a derived wire's number is added to.
};

// The key's powers: to a wire's low six bits, to its next six and to the rest.
typedef struct {
  gf_t low[64];
  gf_t middle[64];
  gf_t high[1u << (WEIGHT_WIRES_LOG + 1 - 12)];
} weight_point_t;

// The wires whose coefficients a sum holds back, each at a place its number gives.
enum { WEIGHT_RECENT = 16 };

// A sum of coefficients times their wires' numbers. A number is a product of an entry of each
// table. The sum is kept by the wire's upper bits in a small table, an entry multiplied by its
// other two factors when it leaves, since a schedule returns to the same wires many times. It
// often returns to the same wire within a few steps, so a wire's coefficients are first added up,
// and multiplied by the wire's first factor when another wire takes its place.
typedef struct {
  const weight_point_t* point;
  uint32_t keys[64];
  gf_t sums[64];
  uint32_t wires[WEIGHT_RECENT];
  gf_t recent[WEIGHT_RECENT];
  gf_t total;
} weight_sum_t;

// Makes the powers of `key`, a random number that nothing else learns.
void weight_point_fill(weight_point_t* point, gf_t key);

// Starts an empty sum at `point`.
void weight_sum_start(weight_sum_t* s, const weight_point_t* point);

// Adds `coefficient` times the number of `wire`: a slot, or a derived wire's number more than
// WEIGHT_DERIVED.
void weight_sum_add(weight_sum_t* s, uint32_t wire, gf_t coefficient);

// The sum.
gf_t weight_sum_end(weight_sum_t* s);

#endif
