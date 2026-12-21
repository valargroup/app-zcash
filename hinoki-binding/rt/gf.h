// The prover's binary field, GF(2^128): polynomials over GF(2) modulo x^128 + x^7 + x^2 + x + 1.
//
// These run natively, outside the prover's paged memory, so the prover's hot arithmetic costs
// no page faults.

#ifndef GF_H
#define GF_H

#include <stdint.h>

typedef struct {
  uint64_t lo;
  uint64_t hi;
} gf_t;

// The 128-bit carry-less product of `a` and `b`, low half first. Its running time does not
// depend on the operands, given a multiplier whose time doesn't.
void gf_clmul64(uint64_t a, uint64_t b, uint64_t out[2]);

// The field product, with gf_clmul64's timing.
gf_t gf_mul(gf_t a, gf_t b);

// x^exponent, for the exponent `lo + 2^64 * hi`. Not constant time: the prover only raises to
// public exponents.
gf_t gf_power(uint64_t lo, uint64_t hi);

#endif
