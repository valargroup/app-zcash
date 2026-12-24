// Values of 256 bits as four 64-bit words, lowest first, for witness.c and cell_bits.c. Nothing
// here branches on a value.

#ifndef WORDS_H
#define WORDS_H

#include <stdint.h>

// The modulus of Pallas's base field, which the witness's values are in.
static const uint64_t BASE_MODULUS[4] = {0x992d30ed00000001, 0x224698fc094cf91b, 0,
                                         0x4000000000000000};

// Sets `out` to a - b and returns the borrow.
static inline uint64_t subtract(uint64_t out[4], const uint64_t a[4], const uint64_t b[4]) {
  uint64_t borrow = 0;
  for (int i = 0; i < 4; i++) {
    uint64_t less = a[i] - b[i];
    uint64_t next = (a[i] < b[i]) | (less < borrow);
    out[i] = less - borrow;
    borrow = next;
  }
  return borrow;
}

// Adds `b` under `mask` to `a`.
static inline void add_masked(uint64_t a[4], const uint64_t b[4], uint64_t mask) {
  uint64_t carry = 0;
  for (int i = 0; i < 4; i++) {
    uint64_t sum = a[i] + carry;
    carry = sum < carry;
    a[i] = sum + (b[i] & mask);
    carry |= a[i] < sum;
  }
}

// Copies 32 bytes the other way round.
static inline void reverse(uint8_t out[32], const uint8_t in[32]) {
  for (int i = 0; i < 32; i++) {
    out[i] = in[31 - i];
  }
}

#endif
