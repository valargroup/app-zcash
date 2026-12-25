#include "gf.h"

#include "gf_ops.h"
#include "wipe.h"

// The powers of x that gf_power multiplies, a row for each GF_WINDOW bits of the exponent from bit
// GF_SHIFTED up. The last row takes the bits that are left. Written by gf_tables.py.
#include "gf_powers.h"

#if defined(__thumb2__)
// The carry-less product of two 32-bit words, by integer multiplies of words with every fourth
// bit kept, so carries never reach the next kept bit. In assembly for the device: the four
// classes of x are r2 to r5 and those of y are r6 to r9, each class of result bits is gathered
// in r11:r10, and nothing is kept on the stack. The compiler's version is 107 instructions.
#define FIRST(x, y) "umull r10, r11, " x ", " y "\n"
#define NEXT(x, y) "umull r12, lr, " x ", " y "\n eor r10, r10, r12\n eor r11, r11, lr\n"
#define KEEP(mask) \
  "and r10, r10, #" mask "\n and r11, r11, #" mask "\n orr r0, r0, r10\n orr r1, r1, r11\n"
__attribute__((naked, noinline)) static uint64_t bmul32(__attribute__((unused)) uint32_t x,
                                                        __attribute__((unused)) uint32_t y) {
  __asm__("push {r4-r11, lr}\n"
          "and r2, r0, #0x11111111\n and r3, r0, #0x22222222\n"
          "and r4, r0, #0x44444444\n and r5, r0, #0x88888888\n"
          "and r6, r1, #0x11111111\n and r7, r1, #0x22222222\n"
          "and r8, r1, #0x44444444\n and r9, r1, #0x88888888\n"
          FIRST("r2", "r6") NEXT("r3", "r9") NEXT("r4", "r8") NEXT("r5", "r7")
          "and r0, r10, #0x11111111\n and r1, r11, #0x11111111\n"
          FIRST("r2", "r7") NEXT("r3", "r6") NEXT("r4", "r9") NEXT("r5", "r8") KEEP("0x22222222")
          FIRST("r2", "r8") NEXT("r3", "r7") NEXT("r4", "r6") NEXT("r5", "r9") KEEP("0x44444444")
          FIRST("r2", "r9") NEXT("r3", "r8") NEXT("r4", "r7") NEXT("r5", "r6") KEEP("0x88888888")
          "pop {r4-r11, pc}\n");
}
#undef FIRST
#undef NEXT
#undef KEEP
#else
// The same product in C, for the checks on a computer.
static uint64_t bmul32(uint32_t x, uint32_t y) {
  uint32_t x0 = x & 0x11111111u, x1 = x & 0x22222222u, x2 = x & 0x44444444u,
           x3 = x & 0x88888888u;
  uint32_t y0 = y & 0x11111111u, y1 = y & 0x22222222u, y2 = y & 0x44444444u,
           y3 = y & 0x88888888u;
#define MUL(a, b) ((uint64_t)(a) * (b))
  uint64_t z0 = MUL(x0, y0) ^ MUL(x1, y3) ^ MUL(x2, y2) ^ MUL(x3, y1);
  uint64_t z1 = MUL(x0, y1) ^ MUL(x1, y0) ^ MUL(x2, y3) ^ MUL(x3, y2);
  uint64_t z2 = MUL(x0, y2) ^ MUL(x1, y1) ^ MUL(x2, y0) ^ MUL(x3, y3);
  uint64_t z3 = MUL(x0, y3) ^ MUL(x1, y2) ^ MUL(x2, y1) ^ MUL(x3, y0);
#undef MUL
  return (z0 & 0x1111111111111111ull) | (z1 & 0x2222222222222222ull) |
         (z2 & 0x4444444444444444ull) | (z3 & 0x8888888888888888ull);
}
#endif

// The 128-bit carry-less product of `a` and `b`, low half first. Its running time does not
// depend on the operands, given a multiplier whose time doesn't.
static void clmul64(uint64_t a, uint64_t b, uint64_t out[2]) {
  uint32_t a0 = (uint32_t)a, a1 = (uint32_t)(a >> 32);
  uint32_t b0 = (uint32_t)b, b1 = (uint32_t)(b >> 32);
  uint64_t low = bmul32(a0, b0);
  uint64_t high = bmul32(a1, b1);
  uint64_t middle = bmul32(a0 ^ a1, b0 ^ b1) ^ low ^ high;
  out[0] = low ^ (middle << 32);
  out[1] = high ^ (middle >> 32);
}

// The element that the 256 bits p3:p2:p1:p0 are, p3:p2 folded down by x^128 = x^7 + x^2 + x + 1.
static inline gf_t reduce(uint64_t p0, uint64_t p1, uint64_t p2, uint64_t p3) {
  uint64_t spill = (p3 >> 63) ^ (p3 >> 62) ^ (p3 >> 57);
  gf_t r;
  r.lo = p0 ^ p2 ^ (p2 << 1) ^ (p2 << 2) ^ (p2 << 7) ^ spill ^ (spill << 1) ^ (spill << 2) ^
         (spill << 7);
  r.hi = p1 ^ p3 ^ (p3 << 1 | p2 >> 63) ^ (p3 << 2 | p2 >> 62) ^ (p3 << 7 | p2 >> 57);
  return r;
}

gf_t gf_mul(gf_t a, gf_t b) {
  uint64_t low[2], middle[2], high[2];
  clmul64(a.lo, b.lo, low);
  clmul64(a.hi, b.hi, high);
  clmul64(a.lo ^ a.hi, b.lo ^ b.hi, middle);
  middle[0] ^= low[0] ^ high[0];
  middle[1] ^= low[1] ^ high[1];
  return reduce(low[0], low[1] ^ middle[0], high[0] ^ middle[1], high[1]);
}

gf_t gf_power(uint64_t exponent) {
  uint64_t rest = exponent >> GF_SHIFTED;
  gf_t r = GF_POWERS[((GF_ROWS - 1) << GF_WINDOW) + (rest >> ((GF_ROWS - 1) * GF_WINDOW))];
  for (uint32_t i = 0; i < GF_ROWS - 1; i++, rest >>= GF_WINDOW) {
    r = gf_mul(r, GF_POWERS[(i << GF_WINDOW) + (rest & ((1u << GF_WINDOW) - 1))]);
  }
  // Times x to the exponent's low bits, which moves the element's bits up.
  uint32_t words = exponent >> 6 & 1, bits = exponent & 63;
  uint64_t p[4] = {0};
  p[words] = r.lo << bits;
  p[words + 1] = r.hi << bits | r.lo >> 1 >> (63 - bits);
  p[words + 2] = r.hi >> 1 >> (63 - bits);
  return reduce(p[0], p[1], p[2], p[3]);
}

gf_t gf_power_secret(uint64_t lo, uint64_t hi, uint32_t bits) {
  // x to the exponent's low 7 bits is an element of one bit.
  uint32_t words[4];
  for (uint32_t i = 0; i < 4; i++) {
    words[i] = (uint32_t)1 << (lo & 31) & (0 - (((i ^ (uint32_t)(lo >> 5 & 3)) - 1) >> 31));
  }
  gf_t r = {(uint64_t)words[1] << 32 | words[0], (uint64_t)words[3] << 32 | words[2]};
  lo = lo >> GF_SHIFTED | hi << (64 - GF_SHIFTED);
  hi >>= GF_SHIFTED;
  for (uint32_t bit = GF_SHIFTED; bit < bits; bit += 4) {
    uint32_t row = (bit - GF_SHIFTED) / GF_WINDOW, stride = 1u << (bit - GF_SHIFTED) % GF_WINDOW;
    const gf_t* table = &GF_POWERS[row << GF_WINDOW];
    if (bit >= GF_HIGH) {
      table = &GF_POWERS_HIGH[4 * (bit - GF_HIGH)];
      stride = 1;
    }
    r = gf_mul(r, gf_select(table, stride, 16, lo & 15));
    lo = lo >> 4 | hi << 60;
    hi >>= 4;
  }
  wipe_words(words, sizeof(words));
  return r;
}

// The 128-bit product of two words. Returns the lower half and writes the upper to `top`.
static inline uint64_t wide_mul(uint64_t a, uint64_t b, uint64_t* top) {
  uint32_t a0 = (uint32_t)a, a1 = (uint32_t)(a >> 32);
  uint32_t b0 = (uint32_t)b, b1 = (uint32_t)(b >> 32);
  uint64_t low = (uint64_t)a0 * b0;
  uint64_t x = (uint64_t)a1 * b0 + (low >> 32);
  uint64_t y = (uint64_t)a0 * b1 + (uint32_t)x;
  *top = (uint64_t)a1 * b1 + (x >> 32) + (y >> 32);
  return y << 32 | (uint32_t)low;
}

// a * b + times * c * d modulo 2^64 - 59, reduced. 2^64 is 59 there.
static uint64_t fq_sum(uint64_t a, uint64_t b, uint64_t c, uint64_t d, int times) {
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
