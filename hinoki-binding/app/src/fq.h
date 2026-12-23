// The prover's 64-bit prime field, the integers modulo 2^64 - 59, and its extension by a
// square root of two, whose values are two coordinates. Products are rt/gf.h's fq2_mul.
// Nothing here branches on a value.

#ifndef FQ_H
#define FQ_H

#include <stdint.h>

#include "rt/gf.h"

static const uint64_t FQ_MODULUS = 0xffffffffffffffc5;

// a + b, for reduced values.
static inline uint64_t fq_add(uint64_t a, uint64_t b) {
  uint64_t sum = a + b;
  uint64_t over = (sum < a) | (sum >= FQ_MODULUS);
  return sum + (59 & (0 - over));
}

// a - b, for reduced values.
static inline uint64_t fq_sub(uint64_t a, uint64_t b) {
  return a - b - (59 & (0 - (uint64_t)(a < b)));
}

// Sets `a` to a + b.
static inline void fq2_add(uint64_t a[2], const uint64_t b[2]) {
  a[0] = fq_add(a[0], b[0]);
  a[1] = fq_add(a[1], b[1]);
}

// Sets `a` to a - b.
static inline void fq2_sub(uint64_t a[2], const uint64_t b[2]) {
  a[0] = fq_sub(a[0], b[0]);
  a[1] = fq_sub(a[1], b[1]);
}

// Sets `a` to a + b if `bit` is one, with no branch on it.
static inline void fq2_add_masked(uint64_t a[2], const uint64_t b[2], uint64_t bit) {
  a[0] = fq_add(a[0], b[0] & (0 - bit));
  a[1] = fq_add(a[1], b[1] & (0 - bit));
}

// Sets `a` to a * b.
static inline void fq2_product(uint64_t a[2], const uint64_t b[2]) {
  fq2_mul(a, b, a);
}

#endif
