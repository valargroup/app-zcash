// The prover's binary field, GF(2^128): polynomials over GF(2) modulo x^128 + x^7 + x^2 + x + 1.
// And products in the extension of its 64-bit prime field.

#ifndef GF_H
#define GF_H

#include <stdint.h>

typedef struct {
  uint64_t lo;
  uint64_t hi;
} gf_t;

// The field product. Its running time does not depend on the operands, given a multiplier whose
// time doesn't.
gf_t gf_mul(gf_t a, gf_t b);

// x^exponent. It looks the exponent's windows up in a table, and the prover only raises to public
// exponents.
gf_t gf_power(uint64_t exponent);

// x^(lo + 2^64 hi) for an exponent below 2^bits, 79 bits at most, that may be secret. Its steps
// and the addresses it reads follow `bits` alone. It takes about three times as long as gf_power.
gf_t gf_power_secret(uint64_t lo, uint64_t hi, uint32_t bits);

// (a[0] + a[1] u)(b[0] + b[1] u) with u^2 = 2, over the integers modulo 2^64 - 59, for reduced
// coordinates. No branch or address depends on the operands.
void fq2_mul(const uint64_t a[2], const uint64_t b[2], uint64_t out[2]);

#endif
