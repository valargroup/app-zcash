#include "gf.h"

#include "gf_ops.h"
#include "wipe.h"
#include "words.h"

// The powers of x that gf_power multiplies, a row for each GF_WINDOW bits of the exponent from bit
// GF_SHIFTED up. The last row takes the bits that are left. Written by gf_tables.py.
#include "gf_powers.h"

// Nine carry-less products of 32-bit words: each pair of words in `pairs` becomes its product, the
// low word first. A word splits into four classes, each with every fourth bit, and integer
// multiplies of classes keep their carries off the next kept bit: at most eight ones meet in a bit
// of a product. Two products whose fullest bits differ can even be added first, for at most
// fifteen. The rest join by exclusive or.
#if defined(__thumb2__)
// In assembly for the device: 65 instructions a pair against the compiler's 107, and the registers
// are saved once for all nine. The classes of x are r2 to r5. Those of y are r6 to r8 and, because
// r9 is the app's data pointer and stays as it is, a word on the stack between the place in `pairs`
// and its end. Each class of result bits is gathered in r11:r10. It has to stay a loop: written out
// nine times it has fewer instructions, but a Flex took 1.6 times as long as before it.
#define FIRST(x, y) "umull r10, r11, " x ", " y "\n"
#define FIRST_TOP(x) "ldr r11, [sp, #4]\n umull r10, r11, " x ", r11\n"
#define FIRST_ADD(x, y) "umlal r10, r11, " x ", " y "\n"
#define NEXT(x, y) "umull r12, lr, " x ", " y "\n"
#define NEXT_ADD(x, y) "umlal r12, lr, " x ", " y "\n"
#define JOIN "eor r10, r10, r12\n eor r11, r11, lr\n"
#define KEEP(mask) \
  "and r10, r10, #" mask "\n and r11, r11, #" mask "\n orr r0, r0, r10\n orr r1, r1, r11\n"
__attribute__((naked, noinline)) static void nine_products(
    __attribute__((unused)) uint32_t pairs[18]) {
  __asm__("push {r4-r8, r10, r11, lr}\n"
          "mov r12, r0\n add r2, r0, #72\n push {r0-r3}\n"
          "1:\n ldm r12, {r0, r1}\n"
          "and r2, r0, #0x11111111\n and r3, r0, #0x22222222\n"
          "and r4, r0, #0x44444444\n and r5, r0, #0x88888888\n"
          "and r6, r1, #0x11111111\n and r7, r1, #0x22222222\n"
          "and r8, r1, #0x44444444\n and r1, r1, #0x88888888\n str r1, [sp, #4]\n"
          FIRST("r3", "r1") FIRST_ADD("r2", "r6") NEXT("r4", "r8") JOIN NEXT("r5", "r7") JOIN
          "and r0, r10, #0x11111111\n and r1, r11, #0x11111111\n"
          FIRST_TOP("r4") FIRST_ADD("r2", "r7") NEXT("r3", "r6") NEXT_ADD("r5", "r8") JOIN
          KEEP("0x22222222")
          FIRST_TOP("r5") FIRST_ADD("r2", "r8") NEXT("r3", "r7") JOIN NEXT("r4", "r6") JOIN
          KEEP("0x44444444")
          FIRST_TOP("r2") NEXT("r3", "r8") JOIN NEXT("r4", "r7") JOIN NEXT("r5", "r6") JOIN
          KEEP("0x88888888")
          "ldr r12, [sp]\n ldr lr, [sp, #8]\n stm r12!, {r0, r1}\n str r12, [sp]\n"
          "cmp r12, lr\n bne 1b\n"
          "add sp, sp, #16\n pop {r4-r8, r10, r11, pc}\n");
}
#undef FIRST
#undef FIRST_TOP
#undef FIRST_ADD
#undef NEXT
#undef NEXT_ADD
#undef JOIN
#undef KEEP
#else
// The same products in C, for the checks on a computer.
static void nine_products(uint32_t pairs[18]) {
#define MUL(a, b) ((uint64_t)(a) * (b))
  for (uint32_t* pair = pairs; pair < pairs + 18; pair += 2) {
    uint32_t x = pair[0], y = pair[1];
    uint32_t x0 = x & 0x11111111u, x1 = x & 0x22222222u, x2 = x & 0x44444444u,
             x3 = x & 0x88888888u;
    uint32_t y0 = y & 0x11111111u, y1 = y & 0x22222222u, y2 = y & 0x44444444u,
             y3 = y & 0x88888888u;
    uint64_t z0 = (MUL(x0, y0) + MUL(x1, y3)) ^ MUL(x2, y2) ^ MUL(x3, y1);
    uint64_t z1 = (MUL(x0, y1) + MUL(x2, y3)) ^ (MUL(x1, y0) + MUL(x3, y2));
    uint64_t z2 = (MUL(x0, y2) + MUL(x3, y3)) ^ MUL(x1, y1) ^ MUL(x2, y0);
    uint64_t z3 = MUL(x0, y3) ^ MUL(x1, y2) ^ MUL(x2, y1) ^ MUL(x3, y0);
    uint64_t z = (z0 & 0x1111111111111111ull) | (z1 & 0x2222222222222222ull) |
                 (z2 & 0x4444444444444444ull) | (z3 & 0x8888888888888888ull);
    pair[0] = (uint32_t)z;
    pair[1] = (uint32_t)(z >> 32);
  }
#undef MUL
}
#endif

// Writes the three pairs whose products make the carry-less product of `a` and `b`: their low
// words, their high words, and the sums of the two.
static inline void split(uint32_t pairs[6], uint64_t a, uint64_t b) {
  pairs[0] = (uint32_t)a;
  pairs[1] = (uint32_t)b;
  pairs[2] = (uint32_t)(a >> 32);
  pairs[3] = (uint32_t)(b >> 32);
  pairs[4] = pairs[0] ^ pairs[2];
  pairs[5] = pairs[1] ^ pairs[3];
}

// The four words of the product that the three products of split's pairs make, low word first.
static inline void join(const uint32_t products[6], uint32_t out[4]) {
  uint32_t shared = products[1] ^ products[2];
  out[0] = products[0];
  out[1] = shared ^ products[4] ^ products[0];
  out[2] = shared ^ products[5] ^ products[3];
  out[3] = products[3];
}

// The element that eight words are, low word first: the upper four folded down by
// x^128 = x^7 + x^2 + x + 1. The top word goes first, because its overflow lands in word 4.
static inline gf_t reduce(uint32_t words[8]) {
  for (uint32_t i = 7; i >= 4; i--) {
    uint32_t word = words[i];
    words[i - 4] ^= word ^ word << 1 ^ word << 2 ^ word << 7;
    words[i - 3] ^= word >> 31 ^ word >> 30 ^ word >> 25;
  }
  gf_t r = {(uint64_t)words[1] << 32 | words[0], (uint64_t)words[3] << 32 | words[2]};
  return r;
}

gf_t gf_mul(gf_t a, gf_t b) {
  uint32_t pairs[18], low[4], middle[4], high[4];
  // Karatsuba's three products of halves: with L of the low halves, H of the high ones and M of
  // the halves' sums, the product is L + (M + L + H) x^64 + H x^128.
  split(pairs, a.lo, b.lo);
  split(pairs + 6, a.hi, b.hi);
  split(pairs + 12, a.lo ^ a.hi, b.lo ^ b.hi);
  nine_products(pairs);
  join(pairs, low);
  join(pairs + 6, high);
  join(pairs + 12, middle);
  // The middle product's share of the words that two of the three reach.
  uint32_t shared[2] = {low[2] ^ high[0], low[3] ^ high[1]};
  uint32_t words[8] = {low[0],
                       low[1],
                       shared[0] ^ middle[0] ^ low[0],
                       shared[1] ^ middle[1] ^ low[1],
                       shared[0] ^ middle[2] ^ high[2],
                       shared[1] ^ middle[3] ^ high[3],
                       high[2],
                       high[3]};
  return reduce(words);
}

// The lower 16 bits of `half`, each with a zero above it.
static inline uint32_t spread(uint32_t half) {
  half = (half | half << 8) & 0x00ff00ff;
  half = (half | half << 4) & 0x0f0f0f0f;
  half = (half | half << 2) & 0x33333333;
  return (half | half << 1) & 0x55555555;
}

gf_t gf_square(gf_t a) {
  uint32_t words[8];
  for (uint32_t i = 0; i < 4; i++) {
    uint32_t word = (uint32_t)((i < 2 ? a.lo : a.hi) >> (i % 2 * 32));
    words[2 * i] = spread(word & 0xffff);
    words[2 * i + 1] = spread(word >> 16);
  }
  return reduce(words);
}

gf_t gf_power(uint64_t exponent) {
  uint64_t rest = exponent >> GF_SHIFTED;
  gf_t r = GF_POWERS[((GF_ROWS - 1) << GF_WINDOW) + (rest >> ((GF_ROWS - 1) * GF_WINDOW))];
  for (uint32_t i = 0; i < GF_ROWS - 1; i++, rest >>= GF_WINDOW) {
    r = gf_mul(r, GF_POWERS[(i << GF_WINDOW) + (rest & ((1u << GF_WINDOW) - 1))]);
  }
  // Times x to the exponent's low bits, which moves the element's bits up.
  uint32_t at = exponent >> 5 & 3, bits = exponent & 31, carry = 0;
  uint32_t from[4] = {(uint32_t)r.lo, (uint32_t)(r.lo >> 32), (uint32_t)r.hi,
                      (uint32_t)(r.hi >> 32)};
  uint32_t words[8] = {0};
  for (uint32_t i = 0; i < 4; i++) {
    words[at + i] = from[i] << bits | carry;
    carry = from[i] >> 1 >> (31 - bits);
  }
  words[at + 4] = carry;
  return reduce(words);
}

// Transposes two 32 by 32 matrices of bits at once, the low and the high halves of the 32 words
// of a column of `values`: in each, bit j of word i changes places with bit i of word j. Built for
// size, as gf_power_batch is: a batch's time goes to `step`.
static __attribute__((noinline, minsize)) void transpose(uint64_t values[GF_BATCH][2],
                                                         uint32_t column) {
  uint32_t mask = 0x0000ffff;
  // Words `size` apart swap blocks of `size` bits: `i` is each word with no `size` in its number,
  // and the mask has the lower `size` of every 2 * size bits, 0x00ff00ff after 0x0000ffff. Each
  // half is shifted on its own, because a shift of 64 bits by a count is a call to the compiler's
  // library on this processor.
  for (uint32_t size = 16; size != 0; size >>= 1, mask ^= mask << size) {
    for (uint32_t i = 0; i < 32; i = (i + size + 1) & ~size) {
      uint64_t *low = &values[i][column], *high = &values[i + size][column];
      uint32_t swap = (((uint32_t)*low >> size) ^ (uint32_t)*high) & mask;
      uint32_t upper = (((uint32_t)(*low >> 32) >> size) ^ (uint32_t)(*high >> 32)) & mask;
      *low ^= (uint64_t)(upper << size) << 32 | swap << size;
      *high ^= (uint64_t)upper << 32 | swap;
    }
  }
}

// One step of gf_power_batch, on 32 elements held as 128 words: bit j of word i is bit i of
// element j. Sets `out` to each element squared, times x where its bit of `mask` is set. A square
// moves bit i to bit 2i, and x^128 is x^7 + x^2 + x + 1, so bit 64 + k lands on bits 2k, 2k + 1,
// 2k + 2 and 2k + 7. Changes `in`. Kept out of gf_power_batch, which is built for size.
static __attribute__((noinline)) void step(uint32_t out[128], uint32_t in[128], uint32_t mask) {
  // Bits 125, 126 and 127, here a, b and c, land past bit 127 that way: on 129, on 131, and on 128
  // and 133. From there they land a second time: c on bit 0, a + c on 1 and 2, a + b on 3, b on 4,
  // b + c on 5, c on 6, a on 8, b on 10 and c on 12. An even bit takes its share with the word of
  // the lower half that lands on it. Bits 0, 1, 3 and 5 take theirs, or a part, as the three
  // words that the loop reads from below the upper half.
  uint32_t a = in[125], b = in[126], c = in[127];
  in[0] ^= b;
  in[1] ^= c ^ a;
  in[2] ^= b;
  in[3] ^= c;
  in[4] ^= a;
  in[5] ^= b;
  in[6] ^= c;
  uint32_t below = b ^ c, second = a ^ b, third = c ^ a, last = 0;
  for (uint32_t k = 0; k < 64; k++) {
    uint32_t upper = in[64 + k];
    uint32_t even = in[k] ^ upper ^ below, odd = upper ^ third;
    // Times x is the bit below, taken where the mask is set.
    out[2 * k] = even ^ ((even ^ last) & mask);
    out[2 * k + 1] = odd ^ ((odd ^ even) & mask);
    last = odd;
    third = second;
    second = below;
    below = upper;
  }
  // Bit 127 times x lands on x^128.
  uint32_t over = last & mask;
  out[0] ^= over;
  out[1] ^= over;
  out[2] ^= over;
  out[7] ^= over;
}

_Static_assert(GF_BATCH == 32, "a word of the state has a bit for each element");

__attribute__((minsize)) void gf_power_batch(uint64_t values[GF_BATCH][2], uint32_t bits) {
  uint32_t state[2][128];
  uint32_t from = 0;
  // Bit j of half-word i is then bit i of that half of exponent j.
  transpose(values, 0);
  transpose(values, 1);
  // Every element starts as one, and takes the exponent's bits from the top.
  wipe_words(state[0], sizeof(state[0]));
  state[0][0] = UINT32_MAX;
  for (uint32_t bit = bits; bit-- > 0; from ^= 1) {
    // The half of a word that has the exponents' bit `bit`, picked without a shift by a count.
    const uint64_t word = values[bit % GF_BATCH][bit / 64];
    step(state[from ^ 1], state[from], bit & 32 ? (uint32_t)(word >> 32) : (uint32_t)word);
  }
  // The words of bits i, 32 + i, 64 + i and 96 + i, which the transposes below turn into element
  // i's four words.
  for (uint32_t i = 0; i < GF_BATCH; i++) {
    const uint32_t* word = &state[from][i];
    values[i][0] = (uint64_t)word[32] << 32 | word[0];
    values[i][1] = (uint64_t)word[96] << 32 | word[64];
  }
  transpose(values, 0);
  transpose(values, 1);
  wipe_words(state, sizeof(state));
}

// a * b + times * c * d modulo 2^64 - 59, reduced. 2^64 is 59 there.
static inline uint64_t fq_sum(uint64_t a, uint64_t b, uint64_t c, uint64_t d, int times) {
  uint64_t up, d_up, folded_up;
  uint64_t low = wide_mul(a, b, &up), d_low = wide_mul(c, d, &d_up);
  uint64_t low_carry = 0, up_carry = 0;
  for (int i = 0; i < times; i++) {
    low += d_low;
    low_carry += low < d_low;
    up += d_up;
    up_carry += up < d_up;
  }
  uint64_t folded = wide_mul(up, 59, &folded_up);
  low += folded;
  low_carry += (low < folded) + folded_up + up_carry * 59;
  uint64_t last = low_carry * 59;
  low += last;
  uint64_t over = (low < last) | (low >= 0 - (uint64_t)59);
  return low + (59 & (0 - over));
}

void fq2_mul(const uint64_t a[2], const uint64_t b[2], uint64_t out[2]) {
  uint64_t real = fq_sum(a[0], b[0], a[1], b[1], 2);
  out[1] = fq_sum(a[0], b[1], a[1], b[0], 1);
  out[0] = real;
}
