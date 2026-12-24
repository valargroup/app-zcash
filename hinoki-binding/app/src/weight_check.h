// The check of the weights a host works out for the hash circuit's projection, as the
// prover's `WeightCheck` and `RandomSum`.
//
// The ring switch needs a public weight for each of the circuit's 163,357 slots. A slot's
// weight is its gate's, if a gate writes it, plus that of every form it is a wire of, and a
// derived wire's form weighs what the wire does. So the weights are the one solution of a
// linear equation for each slot and each derived wire. The host solves them by walking the
// schedule backwards. The device checks every equation at once, in one forward read of the
// schedule: it multiplies each by a secret random number and sums them.
//
// The number of wire `n` is entry `n` of the weights of a secret point, the derived wires
// numbered after the slots. Wrong weights pass for at most one point in 2^128 over the
// point's 19 coordinates. The host never sees the point: a caller stops if the check fails.

#ifndef WEIGHT_CHECK_H
#define WEIGHT_CHECK_H

#include "gf_ops.h"

enum {
  WEIGHT_WIRES_LOG = 18,  // Enough bits for a slot's number, and for a derived wire's.
  WEIGHT_DERIVED = 1u << WEIGHT_WIRES_LOG,  // What a derived wire's number is added to.
};

// The secret point's weights: of its low six coordinates, the next six and the rest.
typedef struct {
  gf_t low[64];
  gf_t middle[64];
  gf_t high[1u << (WEIGHT_WIRES_LOG + 1 - 12)];
} weight_point_t;

// A sum of coefficients times their wires' numbers. A number is a product of an entry of each
// table. The sum is kept by the wire's upper bits in a small table, an entry multiplied by its
// other two factors when it leaves, since a schedule returns to the same wires many times.
typedef struct {
  const weight_point_t* point;
  uint32_t keys[64];
  gf_t sums[64];
  gf_t total;
} weight_sum_t;

// Makes the point from 32 random bytes that nothing else learns.
void weight_point_fill(weight_point_t* point, const uint8_t random[32]);

void weight_sum_start(weight_sum_t* s, const weight_point_t* point);

// Adds `coefficient` times the number of `wire`: a slot, or a derived wire's number more than
// WEIGHT_DERIVED.
void weight_sum_add(weight_sum_t* s, uint32_t wire, gf_t coefficient);

// The sum.
gf_t weight_sum_end(weight_sum_t* s);

#endif
