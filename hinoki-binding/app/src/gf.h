// The proof's binary field, GF(2^128): polynomials over GF(2) modulo x^128 + x^7 + x^2 + x + 1.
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

// a * a, in about a fifth of the time: a square only spreads the bits apart.
gf_t gf_square(gf_t a);

// x^exponent. It looks the exponent's windows up in a table, and the app only raises to public
// exponents.
gf_t gf_power(uint64_t exponent);

// The exponents gf_power_batch takes at once.
enum { GF_BATCH = 32 };

// Replaces each of GF_BATCH exponents by x to it. An exponent is a number below 2^bits, its low
// word first, with `bits` 128 at most, and is left as the power's two words, `lo` then `hi`. The
// exponents may be secret: the steps follow `bits` alone, and nothing is looked up. For 64 bits
// it takes about as long as 15 calls of gf_power.
void gf_power_batch(uint64_t values[GF_BATCH][2], uint32_t bits);

// (a[0] + a[1] u)(b[0] + b[1] u) with u^2 = 2, over the integers modulo 2^64 - 59, for reduced
// coordinates. No branch or address depends on the operands.
void fq2_mul(const uint64_t a[2], const uint64_t b[2], uint64_t out[2]);

#endif
