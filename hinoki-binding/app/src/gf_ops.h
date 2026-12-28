// More of the binary field, for the opening's stages: sums, values kept under a mask, the
// weights of a point, and inverses. Products are gf.h's.

#ifndef GF_OPS_H
#define GF_OPS_H

#include "gf.h"

static const gf_t GF_ONE = {1, 0};

// a + b.
static inline gf_t gf_add(gf_t a, gf_t b) {
  gf_t r = {a.lo ^ b.lo, a.hi ^ b.hi};
  return r;
}

// `a` if `bit` is one and zero if it is zero, with no branch on it.
static inline gf_t gf_keep(gf_t a, uint64_t bit) {
  gf_t r = {a.lo & (0 - bit), a.hi & (0 - bit)};
  return r;
}

// a * x: the bits move up one place, and x^128 is x^7 + x^2 + x + 1.
static inline gf_t gf_times_x(gf_t a) {
  gf_t r = {a.lo << 1 ^ (0x87 & (0 - (a.hi >> 63))), a.hi << 1 | a.lo >> 63};
  return r;
}

// Whether `a` is zero.
static inline int gf_is_zero(gf_t a) {
  return (a.lo | a.hi) == 0;
}

// The value at `x` of the line that is `low` at zero and `high` at one, as halo2's
// `interpolate`.
static inline gf_t gf_join(gf_t low, gf_t high, gf_t x) {
  return gf_add(low, gf_mul(x, gf_add(low, high)));
}

// Entry `index` of a table of `count` values, a power of two. It reads every entry, so no
// address follows the index.
gf_t gf_select(const gf_t* table, uint32_t count, uint32_t index);

// Fills `table` with the weights of a point of `count` coordinates, as halo2's
// `equality_table`: entry `i` is the product, over the coordinates, of the coordinate where
// `i` has a one bit and of one plus it where `i` has a zero.
void gf_equality(gf_t* table, const gf_t* point, uint32_t count);

// Fills tables with the weights of a point's coordinates, four to a table, and returns how
// many it filled.
uint32_t gf_chunks_fill(gf_t (*tables)[16], const gf_t* point, uint32_t count);

// The weight of `index` from `count` such tables.
gf_t gf_chunks_weight(const gf_t (*tables)[16], uint32_t count, uint32_t index);

// A sumcheck over products of two values can take four rounds from one table of sums: over every
// block of 16 pairs, the first value of one pair times the second of another, by their places.
// Sets `message` to a round's two sums from the table's first `size` rows and columns: over each
// two pairs next to each other, the product of the first pair, and that of the two pairs' sums.
void gf_table_message(const gf_t table[16][16], uint32_t size, gf_t message[2]);

// Folds the table's first `size` rows and columns at the round's challenge, to half as many.
void gf_table_fold(gf_t table[16][16], uint32_t size, gf_t x);

// 1 / a, for a value that is not zero, by the same steps for every value.
gf_t gf_inverse(gf_t a);

// The generator to the power `lo + 2^64 hi`, a public exponent, by the same steps for each.
gf_t gf_power_steady(uint64_t lo, uint64_t hi);

#endif
