// The prover's binary field, GF(2^128): polynomials over GF(2) modulo x^128 + x^7 + x^2 + x + 1.
// And products in the extension of its 64-bit prime field.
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

// (a[0] + a[1] u)(b[0] + b[1] u) with u^2 = 2, over the integers modulo 2^64 - 59, for reduced
// coordinates. No branch or address depends on the operands.
void fq2_mul(const uint64_t a[2], const uint64_t b[2], uint64_t out[2]);

#endif
