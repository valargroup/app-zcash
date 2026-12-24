#include "witness.h"

#include <string.h>

#include "cx.h"
#include "order.h"
#include "os_utils.h"
#include "prf.h"
#include "words.h"

#ifdef WITNESS_TABLE
#include "curve_table.h"
#include "field.h"
#endif

// The table of 64-bit words that the cells are read from. For each of the three reductions, of
// the hashes for ask, nk and rivk, there are the hash, its quotient by the modulus, the
// remainder, the modulus less one less the remainder, and the carries that check the first two
// and the last two. Then the same check for ak. ../order.py uses the same numbers.
enum {
  HASH = 0,
  QUOTIENT = 8,
  REMAINDER = 13,
  COMPLEMENT = 17,
  CARRIES = 21,
  CHECK = 29,
  STEP = 33,
  AK = 3 * STEP,
  AK_COMPLEMENT = AK + 4,
  AK_CHECK = AK + 8,
  WORDS = AK + 12,
};

// The steps of order.h: an operation in the top three bits and a count in the rest, then for all
// but CURVE the first word it takes.
enum { BITS, WORD, NIBBLES, LOW, CURVE, BYTES, TOP, CARRY };

static const uint64_t SCALAR_MODULUS[4] = {0x8c46eb2100000001, 0x224698fc0994a8dd, 0,
                                           0x4000000000000000};
// Orchard's spend authorization generator, as the SDK takes a point.
static const uint8_t GENERATOR[65] = {
    0x04, 0x37, 0x55, 0x23, 0xb3, 0x28, 0xf1, 0xd6, 0x06, 0x3b, 0x8d, 0x18, 0x7c, 0x3e, 0x5f, 0x44, 0x5f,
    0x0c, 0x7f, 0x0c, 0xe3, 0x7b, 0x70, 0xa1, 0x0c, 0x8d, 0x1a, 0x72, 0x84, 0xb8, 0x75, 0xc9, 0x63,
    0x1a, 0xd0, 0x35, 0x7f, 0xdf, 0x1a, 0x66, 0xdb, 0x7b, 0x10, 0xbc, 0xfc, 0xfe, 0xd6, 0x24, 0xfb,
    0xdf, 0xc9, 0x14, 0xfe, 0xc0, 0x05, 0xbd, 0xd8, 0x4c, 0xe3, 0x3e, 0x81, 0x7b, 0x0c, 0x3b, 0xc9};

typedef struct {
  void (*put)(witness_part_t part, const uint8_t* bytes, uint32_t length);
  witness_part_t part;  // The part being written.
  uint64_t word[WORDS];
  // Bits 64 to 66 of each word, which only the carries have.
  uint8_t top[WORDS];
  // The inputs of the three byte steps, spending key, trapdoor and extra, and 1 / ak's y.
  uint8_t bytes[4][WITNESS_EXTRA];
  // The multiplication ak = ask G, 4 bits of ask at a time: the window, the cell within it, the
  // scalar of the sum so far, and the point last worked out, as the SDK gives it.
  uint32_t window;
  uint32_t cell;
#ifdef WITNESS_TABLE
  // In place of the scalar, the window's multiple and the sum so far, each x then y.
  uint64_t multiple[8];
  uint64_t total[8];
#else
  uint64_t sum[4];
#endif
  uint8_t point[65];
  int failed;
} witness_t;

// Adds a * b to the three words of `sum`.
static void add_product(uint64_t sum[3], uint64_t a, uint64_t b) {
  uint32_t a0 = (uint32_t)a, a1 = (uint32_t)(a >> 32);
  uint32_t b0 = (uint32_t)b, b1 = (uint32_t)(b >> 32);
  uint64_t low = (uint64_t)a0 * b0;
  uint64_t x = (uint64_t)a1 * b0 + (low >> 32);
  uint64_t y = (uint64_t)a0 * b1 + (uint32_t)x;
  uint64_t high = (uint64_t)a1 * b1 + (x >> 32) + (y >> 32);
  low = y << 32 | (uint32_t)low;
  sum[0] += low;
  high += sum[0] < low;  // The upper half of a product is below 2^64 - 1.
  sum[1] += high;
  sum[2] += sum[1] < high;
}

// Sets `complement` to modulus - 1 - value, and `check` to the carries of adding it to `value`.
static void complement_of(const uint64_t value[4], const uint64_t modulus[4],
                          uint64_t complement[4], uint64_t check[4]) {
  uint64_t most[4];
  memcpy(most, modulus, sizeof(most));
  most[0]--;
  subtract(complement, most, value);
  uint64_t carry = 0;
  for (int i = 0; i < 4; i++) {
    uint64_t sum = value[i] + carry;
    carry = sum < carry;
    carry |= (uint64_t)(sum + complement[i]) < sum;
    check[i] = carry;
  }
}

// Fills the words of one reduction from its hash.
static void reduce(uint64_t* word, uint8_t* top, const uint64_t modulus[4]) {
  uint64_t* remainder = word + REMAINDER;
  for (int bit = 511; bit >= 0; bit--) {
    uint64_t next = word[HASH + bit / 64] >> (bit % 64) & 1;
    for (int i = 0; i < 4; i++) {
      uint64_t out = remainder[i] >> 63;
      remainder[i] = remainder[i] << 1 | next;
      next = out;
    }
    uint64_t borrow = subtract(remainder, remainder, modulus);
    add_masked(remainder, modulus, 0 - borrow);
    if (bit < 5 * 64) {  // The quotient is below 2^258.
      word[QUOTIENT + bit / 64] |= (borrow ^ 1) << (bit % 64);
    }
  }
  // The column sums of quotient * modulus + remainder, whose low words are the hash's.
  uint64_t sum[3] = {0};
  for (int i = 0; i < 8; i++) {
    for (int j = 0; j < 4; j++) {
      if (i - j >= 0 && i - j < 5) {
        add_product(sum, modulus[j], word[QUOTIENT + i - j]);
      }
    }
    uint64_t last = i < 4 ? remainder[i] : 0;
    sum[0] += last;
    uint64_t carry = sum[0] < last;
    sum[1] += carry;
    sum[2] += sum[1] < carry;
    word[CARRIES + i] = sum[0] = sum[1];
    top[CARRIES + i] = (uint8_t)(sum[1] = sum[2]);
    sum[2] = 0;
  }
  complement_of(remainder, modulus, word + COMPLEMENT, word + CHECK);
}

// Sets `point` to `scalar` times the generator.
static void multiply(witness_t* w, const uint64_t scalar[4]) {
  uint8_t bytes[32];
  reverse(bytes, (const uint8_t*)scalar);
  memcpy(w->point, GENERATOR, sizeof(GENERATOR));
  w->failed |= cx_ecfp_scalar_mult_no_throw(CX_CURVE_PALLAS, w->point, bytes, sizeof(bytes));
  explicit_bzero(bytes, sizeof(bytes));
}

// Writes a cell whose value is `low` with bits 64 and up in `high`.
static void put_word(witness_t* w, uint64_t low, uint8_t high) {
  uint64_t cell[4] = {low, high};
  w->put(w->part, (const uint8_t*)cell, sizeof(cell));
}

// Writes a cell from a coordinate the SDK gave.
static void put_coordinate(witness_t* w, const uint8_t* big_endian) {
  uint8_t cell[32];
  reverse(cell, big_endian);
  w->put(w->part, cell, sizeof(cell));
}

// Writes the bits of `bytes`, a byte for each, as the hash inputs are listed.
static void put_bits(witness_t* w, const uint8_t* bytes, uint32_t length) {
  for (uint32_t i = 0; i < length; i++) {
    uint8_t bits[8];
    for (int j = 0; j < 8; j++) {
      bits[j] = bytes[i] >> j & 1;
    }
    w->put(w->part, bits, sizeof(bits));
  }
}

#ifdef WITNESS_TABLE

// Leaves `from`, x then y, as the point last worked out.
static void show(witness_t* w, const uint64_t from[8]) {
  reverse(w->point + 1, (const uint8_t*)from);
  reverse(w->point + 33, (const uint8_t*)(from + 4));
}

// Takes a window's own multiple of the generator from curve_table.h. It reads all 16 the window
// has, so that no address depends on the digit.
static void curve_multiple(witness_t* w, uint32_t digit) {
  memset(w->multiple, 0, sizeof(w->multiple));
  for (uint32_t i = 0; i < 16; i++) {
    uint64_t mask = 0 - (((uint64_t)(i ^ digit) - 1) >> 63);
    for (uint32_t j = 0; j < 8; j++) {
      w->multiple[j] |= CURVE_TABLE[w->window][i][j] & mask;
    }
  }
  if (w->window == 0) {
    memcpy(w->total, w->multiple, sizeof(w->total));
  }
  show(w, w->multiple);
}

// Adds the window's multiple to the sum so far. The two have different x for every ask the
// statement's own addition takes, so one division gives the slope of the line through them.
static void curve_sum(witness_t* w) {
  uint64_t slope[4], run[4], x[4];
  uint8_t divisor[32], inverse[32], modulus[32];
  memcpy(run, w->multiple, sizeof(run));
  field_sub(run, w->total);
  reverse(divisor, (const uint8_t*)run);
  reverse(modulus, (const uint8_t*)BASE_MODULUS);
  w->failed |= cx_math_invprimem_no_throw(inverse, divisor, modulus, sizeof(inverse));
  reverse((uint8_t*)run, inverse);
  memcpy(slope, w->multiple + 4, sizeof(slope));
  field_sub(slope, w->total + 4);
  field_mul(slope, run);
  // x = slope^2 - x1 - x2, and y = slope (x1 - x) - y1.
  memcpy(x, slope, sizeof(x));
  field_mul(x, slope);
  field_sub(x, w->total);
  field_sub(x, w->multiple);
  memcpy(run, w->total, sizeof(run));
  field_sub(run, x);
  field_mul(run, slope);
  field_sub(run, w->total + 4);
  memcpy(w->total, x, sizeof(x));
  memcpy(w->total + 4, run, sizeof(run));
  show(w, w->total);
  explicit_bzero(slope, sizeof(slope));
  explicit_bzero(run, sizeof(run));
  explicit_bzero(x, sizeof(x));
  explicit_bzero(divisor, sizeof(divisor));
  explicit_bzero(inverse, sizeof(inverse));
}

#else

// Works out a window's own multiple of the generator. Below the last window it is 16^window
// times the digit plus two, so that no sum meets a special case, and the last makes up for it.
static void curve_multiple(witness_t* w, uint32_t digit) {
  uint64_t scalar[4] = {0};
  uint32_t at = w->window / 16, shift = w->window % 16 * 4;
  if (w->window < 63) {
    scalar[at] = (uint64_t)(digit + 2) << shift;
    if (shift == 60) {
      scalar[at + 1] = (digit + 2) >> 4;
    }
  } else {
    uint64_t borrow = subtract(scalar, w->word + REMAINDER, w->sum);
    add_masked(scalar, SCALAR_MODULUS, 0 - borrow);
  }
  multiply(w, scalar);
  if (w->window < 63) {
    add_masked(w->sum, scalar, ~0ull);
  } else {
    memcpy(w->sum, w->word + REMAINDER, sizeof(w->sum));
  }
  explicit_bzero(scalar, sizeof(scalar));
}

// Works out the sum of the multiples so far.
static void curve_sum(witness_t* w) {
  multiply(w, w->sum);
}

#endif

// Writes the multiplication's next cell. A window has its multiple's x, the digit's four bits and
// the multiple's y, then the sum's x and y. The first window has no sum, and the last has three
// zeros before it.
static void put_curve(witness_t* w) {
  uint32_t digit = w->word[REMAINDER + w->window / 16] >> (w->window % 16 * 4) & 15;
  uint32_t cell = w->cell++;
  if (cell == 0) {
    curve_multiple(w, digit);
    put_coordinate(w, w->point + 1);
  } else if (cell < 5) {
    put_word(w, digit >> (cell - 1) & 1, 0);
  } else if (cell == 5) {
    put_coordinate(w, w->point + 33);
  } else if (w->window == 63 && cell < 9) {
    put_word(w, 0, 0);
  } else if (cell == (w->window == 63 ? 9 : 6)) {
    curve_sum(w);
    put_coordinate(w, w->point + 1);
  } else {
    put_coordinate(w, w->point + 33);
  }
  if (w->cell == (w->window == 0 ? 6 : w->window == 63 ? 11 : 8)) {
    w->cell = 0;
    w->window++;
  }
}

// Writes the cells of one step on one word.
static void put_step(witness_t* w, uint32_t step, uint32_t at) {
  uint64_t word = w->word[at];
  bool carry = at >= AK_CHECK || (at < AK && at % STEP >= CARRIES);
  switch (step) {
    case BITS:
      for (uint32_t i = 0; i < 64; i++) {
        put_word(w, word >> i & 1, 0);
      }
      for (uint32_t i = 0; carry && i < 3; i++) {
        put_word(w, w->top[at] >> i & 1, 0);
      }
      break;
    case LOW:
      put_word(w, word & 15, 0);
      break;
    case TOP:
      put_word(w, word >> 4, 0);
      break;
    default:
      put_word(w, word, w->top[at]);
      break;
  }
}

// Writes every cell, in the order of order.h.
static void put_cells(witness_t* w) {
  for (uint32_t i = 0; i < sizeof(ORDER);) {
    uint32_t step = ORDER[i] >> 5, count = ORDER[i] & 31;
    i++;
    if (step == CURVE) {
      while (count-- > 0) {
        put_curve(w);
      }
      continue;
    }
    uint32_t at = ORDER[i++];
    if (step == BYTES && at == 3) {
      put_coordinate(w, w->bytes[3]);
    } else if (step == BYTES) {
      for (uint32_t j = 0; j < (at == 2 ? 2 * WITNESS_EXTRA : 64); j++) {
        put_word(w, w->bytes[at][j / 2] >> (j % 2 * 4) & 15, 0);
      }
    } else if (step == NIBBLES) {
      // Three nibbles of a word from the top down, then the word from there up. The last three
      // of the word come without it.
      uint64_t word = w->word[at & 127];
      for (uint32_t k = at & 128 ? ORDER[i++] : 0; k < count; k++) {
        for (uint32_t j = 0; j < 3; j++) {
          put_word(w, word >> (60 - 12 * k - 4 * j) & 15, 0);
        }
        if (k < 4) {
          put_word(w, word >> (52 - 12 * k), 0);
        }
      }
    } else {
      for (uint32_t j = 0; j < count; j++) {
        put_step(w, step, at + j);
      }
    }
  }
}

#ifdef WITNESS_TABLE
int witness_start(witness_input_t* input) {
  witness_t w;
  uint8_t modulus[32];
  memset(&w, 0, sizeof(w));
  w.failed |= prf_expand(input->key, 6, NULL, 0, (uint8_t*)(w.word + HASH));
  reduce(w.word, w.top, SCALAR_MODULUS);
  multiply(&w, w.word + REMAINDER);
  memcpy(input->ak[0], w.point + 1, 32);
  reverse(modulus, (const uint8_t*)BASE_MODULUS);
  w.failed |= cx_math_invprimem_no_throw(input->ak[1], w.point + 33, modulus, 32);
  int failed = w.failed != CX_OK;
  explicit_bzero(&w, sizeof(w));
  return failed;
}
#endif

int witness_write(const witness_input_t* input,
                  void (*put)(witness_part_t part, const uint8_t* bytes, uint32_t length)) {
  witness_t w;
  uint8_t committed[3 * 32 + WITNESS_EXTRA];
  uint8_t hash[64];
  memset(&w, 0, sizeof(w));
  w.put = put;
  memcpy(w.bytes[0], input->key, 32);
  memcpy(w.bytes[2], input->extra, WITNESS_EXTRA);
  w.failed |= prf_expand(input->key, 0xfd, NULL, 0, hash);
  memcpy(w.bytes[1], hash, 32);
  for (uint32_t i = 0; i < 3; i++) {
    w.failed |= prf_expand(input->key, 6 + i, NULL, 0, (uint8_t*)(w.word + i * STEP + HASH));
    reduce(w.word + i * STEP, w.top + i * STEP, i == 1 ? BASE_MODULUS : SCALAR_MODULUS);
    memcpy(committed + 32 * i, w.word + i * STEP + REMAINDER, 32);
  }
#ifdef WITNESS_TABLE
  memcpy(w.point + 1, input->ak[0], 32);
  memcpy(w.bytes[3], input->ak[1], 32);
#else
  multiply(&w, w.word + REMAINDER);
#endif
  reverse((uint8_t*)(w.word + AK), w.point + 1);
  complement_of(w.word + AK, BASE_MODULUS, w.word + AK_COMPLEMENT, w.word + AK_CHECK);
#ifndef WITNESS_TABLE
  uint8_t modulus[32];
  reverse(modulus, (const uint8_t*)BASE_MODULUS);
  w.failed |= cx_math_invprimem_no_throw(w.bytes[3], w.point + 33, modulus, 32);
#endif
  memcpy(committed, w.word + AK, 32);
  memcpy(committed + 96, input->extra, WITNESS_EXTRA);
  w.failed |= prf_expand(w.bytes[1], 0xfe, committed, sizeof(committed), hash);

  // The public columns: the commitment's words, then the message's two halves.
  for (uint32_t i = 0; i < 8; i++) {
    uint64_t word;
    memcpy(&word, hash + 8 * i, 8);
    put_word(&w, word, 0);
  }
  for (uint32_t i = 0; i < 2; i++) {
    uint8_t cell[32] = {0};
    memcpy(cell, input->signed_message + 16 * i, 16);
    put(WITNESS_PUBLIC, cell, sizeof(cell));
  }
  // The hashes' inputs.
  w.part = WITNESS_BITS;
  for (uint8_t domain = 6; domain < 9; domain++) {
    put_bits(&w, input->key, 32);
    put_bits(&w, &domain, 1);
  }
  put_bits(&w, w.bytes[1], 32);
  put_bits(&w, (const uint8_t*)"\xfe", 1);
  put_bits(&w, committed, sizeof(committed));
  w.part = WITNESS_CELLS;
  put_cells(&w);
  int failed = w.failed != CX_OK;
  explicit_bzero(&w, sizeof(w));
  explicit_bzero(committed, sizeof(committed));
  explicit_bzero(hash, sizeof(hash));
  return failed;
}
