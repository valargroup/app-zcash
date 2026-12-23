#include "field.h"

#include <string.h>

#include "os_utils.h"
#include "words.h"

// The modulus in 32-bit words. Its lowest is 1, so the word that clears a sum's lowest word is
// that word's negation.
static const uint32_t MODULUS[8] = {0x00000001, 0x992d30ed, 0x094cf91b, 0x224698fc,
                                    0,          0,          0,          0x40000000};
// 2^512 in the field.
static const uint64_t SQUARE[4] = {0x8c78ecb30000000f, 0xd7d30dbd8b0de0e7, 0x7797a99bc3c95d18,
                                   0x096d41af7b9cb714};

// Sets `a` to `a` less the modulus unless that borrows.
static void reduce(uint64_t a[4]) {
  uint64_t less[4];
  uint64_t keep = subtract(less, a, BASE_MODULUS) - 1;
  for (int i = 0; i < 4; i++) {
    a[i] = (less[i] & keep) | (a[i] & ~keep);
  }
}

void field_add(uint64_t a[4], const uint64_t b[4]) {
  add_masked(a, b, ~(uint64_t)0);
  reduce(a);
}

void field_sub(uint64_t a[4], const uint64_t b[4]) {
  uint64_t borrow = subtract(a, a, b);
  add_masked(a, BASE_MODULUS, 0 - borrow);
}

// Sets `a` to a * b / 2^256, Montgomery's product. `b` may be any 256 bits.
static void product(uint64_t a[4], const uint64_t b[4]) {
  uint32_t x[8], y[8];
  // The sum so far. It is below twice the modulus after each word of `b`, and so in eight words.
  uint32_t sum[8] = {0};
  memcpy(x, a, sizeof(x));
  memcpy(y, b, sizeof(y));
  for (int i = 0; i < 8; i++) {
    uint64_t carry = 0;
    for (int j = 0; j < 8; j++) {
      carry += (uint64_t)x[j] * y[i] + sum[j];
      sum[j] = (uint32_t)carry;
      carry >>= 32;
    }
    // Adds the multiple of the modulus that clears the lowest word, and drops that word.
    uint32_t clear = 0 - sum[0];
    uint64_t next = ((uint64_t)clear + sum[0]) >> 32;
    for (int j = 1; j < 8; j++) {
      next += (uint64_t)clear * MODULUS[j] + sum[j];
      sum[j - 1] = (uint32_t)next;
      next >>= 32;
    }
    sum[7] = (uint32_t)(next + carry);
  }
  memcpy(a, sum, sizeof(sum));
  reduce(a);
  explicit_bzero(x, sizeof(x));
  explicit_bzero(y, sizeof(y));
  explicit_bzero(sum, sizeof(sum));
}

void field_mul(uint64_t a[4], const uint64_t b[4]) {
  product(a, b);
  product(a, SQUARE);
}

void field_from_wide(uint64_t a[4], const uint8_t bytes[64]) {
  uint64_t halves[2][4];
  uint64_t low[4] = {1};
  memcpy(halves, bytes, sizeof(halves));
  // The upper half times 2^256, and the lower half as it is.
  memcpy(a, SQUARE, sizeof(SQUARE));
  product(a, halves[1]);
  field_mul(low, halves[0]);
  field_add(a, low);
  explicit_bzero(halves, sizeof(halves));
  explicit_bzero(low, sizeof(low));
}
