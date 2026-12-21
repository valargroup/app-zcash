#include "chapoly.h"

#include <string.h>

#define ROTL(v, n) ((v) << (n) | (v) >> (32 - (n)))
#define QUARTER(a, b, c, d) \
  (a += b, d ^= a, d = ROTL(d, 16), c += d, b ^= c, b = ROTL(b, 12), \
   a += b, d ^= a, d = ROTL(d, 8), c += d, b ^= c, b = ROTL(b, 7))

// Writes the ChaCha20 block numbered `counter` under `key` and `nonce`. The state is in locals
// and the rounds are written out: a run seals or opens 380,000 pages at five blocks each, and
// the loops this replaced took several times as long.
static void chacha_block(const uint32_t key[8], const uint32_t nonce[3], uint32_t counter,
                         uint32_t out[16]) {
  uint32_t x0 = 0x61707865, x1 = 0x3320646e, x2 = 0x79622d32, x3 = 0x6b206574;
  uint32_t x4 = key[0], x5 = key[1], x6 = key[2], x7 = key[3];
  uint32_t x8 = key[4], x9 = key[5], x10 = key[6], x11 = key[7];
  uint32_t x12 = counter, x13 = nonce[0], x14 = nonce[1], x15 = nonce[2];
  // A double round: the columns, then the diagonals.
  for (int i = 0; i < 10; i++) {
    QUARTER(x0, x4, x8, x12);
    QUARTER(x1, x5, x9, x13);
    QUARTER(x2, x6, x10, x14);
    QUARTER(x3, x7, x11, x15);
    QUARTER(x0, x5, x10, x15);
    QUARTER(x1, x6, x11, x12);
    QUARTER(x2, x7, x8, x13);
    QUARTER(x3, x4, x9, x14);
  }
  out[0] = x0 + 0x61707865;
  out[1] = x1 + 0x3320646e;
  out[2] = x2 + 0x79622d32;
  out[3] = x3 + 0x6b206574;
  out[4] = x4 + key[0];
  out[5] = x5 + key[1];
  out[6] = x6 + key[2];
  out[7] = x7 + key[3];
  out[8] = x8 + key[4];
  out[9] = x9 + key[5];
  out[10] = x10 + key[6];
  out[11] = x11 + key[7];
  out[12] = x12 + counter;
  out[13] = x13 + nonce[0];
  out[14] = x14 + nonce[1];
  out[15] = x15 + nonce[2];
}

// XORs `length` bytes, a whole number of 64-byte blocks, with the key stream, which starts at
// block 1.
static void crypt(const uint32_t key[8], const uint32_t nonce[3], const uint8_t* in, uint8_t* out,
                  uint32_t length) {
  uint32_t block[16];
  for (uint32_t at = 0; at < length; at += 64) {
    chacha_block(key, nonce, 1 + at / 64, block);
    const uint8_t* stream = (const uint8_t*)block;
    for (uint32_t i = 0; i < 64; i++) {
      out[at + i] = in[at + i] ^ stream[i];
    }
  }
}

// A Poly1305 sum in 26-bit limbs, the multiplier it runs under, and five times the multiplier's
// upper limbs, which is what a product that wraps past 2^130 is multiplied by.
typedef struct {
  uint32_t r[5];
  uint32_t s[5];
  uint32_t h[5];
} poly_t;

// Folds one 16-byte block into the sum, given as four words.
static void poly_block(poly_t* poly, const uint32_t t[4]) {
  const uint32_t r0 = poly->r[0], r1 = poly->r[1], r2 = poly->r[2], r3 = poly->r[3],
                 r4 = poly->r[4];
  const uint32_t s1 = poly->s[1], s2 = poly->s[2], s3 = poly->s[3], s4 = poly->s[4];
  uint32_t* h = poly->h;
  uint32_t h0 = h[0] + (t[0] & 0x3ffffff);
  uint32_t h1 = h[1] + ((t[0] >> 26 | t[1] << 6) & 0x3ffffff);
  uint32_t h2 = h[2] + ((t[1] >> 20 | t[2] << 12) & 0x3ffffff);
  uint32_t h3 = h[3] + ((t[2] >> 14 | t[3] << 18) & 0x3ffffff);
  uint32_t h4 = h[4] + (t[3] >> 8 | 1 << 24);
#define MUL(a, b) ((uint64_t)(a) * (b))
  uint64_t d0 = MUL(h0, r0) + MUL(h1, s4) + MUL(h2, s3) + MUL(h3, s2) + MUL(h4, s1);
  uint64_t d1 = MUL(h0, r1) + MUL(h1, r0) + MUL(h2, s4) + MUL(h3, s3) + MUL(h4, s2);
  uint64_t d2 = MUL(h0, r2) + MUL(h1, r1) + MUL(h2, r0) + MUL(h3, s4) + MUL(h4, s3);
  uint64_t d3 = MUL(h0, r3) + MUL(h1, r2) + MUL(h2, r1) + MUL(h3, r0) + MUL(h4, s4);
  uint64_t d4 = MUL(h0, r4) + MUL(h1, r3) + MUL(h2, r2) + MUL(h3, r1) + MUL(h4, r0);
#undef MUL
  d1 += d0 >> 26;
  d2 += d1 >> 26;
  d3 += d2 >> 26;
  d4 += d3 >> 26;
  h0 = ((uint32_t)d0 & 0x3ffffff) + (uint32_t)(d4 >> 26) * 5;
  h[1] = ((uint32_t)d1 & 0x3ffffff) + (h0 >> 26);
  h[0] = h0 & 0x3ffffff;
  h[2] = (uint32_t)d2 & 0x3ffffff;
  h[3] = (uint32_t)d3 & 0x3ffffff;
  h[4] = (uint32_t)d4 & 0x3ffffff;
}

// Writes the tag of `length` sealed bytes: Poly1305 under the nonce's one-time key, which is the
// start of block 0, over the bytes and then their length, as RFC 8439 lays them out.
static void tag_of(const uint32_t key[8], const uint32_t nonce[3], const uint8_t* sealed,
                   uint32_t length, uint8_t tag[16]) {
  uint32_t once[16];
  uint32_t t[4];
  poly_t poly = {{0}, {0}, {0}};
  chacha_block(key, nonce, 0, once);
  poly.r[0] = once[0] & 0x3ffffff;
  poly.r[1] = (once[0] >> 26 | once[1] << 6) & 0x3ffff03;
  poly.r[2] = (once[1] >> 20 | once[2] << 12) & 0x3ffc0ff;
  poly.r[3] = (once[2] >> 14 | once[3] << 18) & 0x3f03fff;
  poly.r[4] = once[3] >> 8 & 0x00fffff;
  for (int i = 1; i < 5; i++) {
    poly.s[i] = poly.r[i] * 5;
  }
  for (uint32_t at = 0; at < length; at += 16) {
    memcpy(t, sealed + at, 16);
    poly_block(&poly, t);
  }
  t[0] = t[1] = t[3] = 0;
  t[2] = length;
  poly_block(&poly, t);

  // Carry the sum through, then take it modulo 2^130 - 5 without a branch on it.
  uint32_t* h = poly.h;
  uint32_t g[5];
  uint32_t carry = h[1] >> 26;
  h[1] &= 0x3ffffff;
  for (int i = 2; i < 5; i++) {
    h[i] += carry;
    carry = h[i] >> 26;
    h[i] &= 0x3ffffff;
  }
  h[0] += carry * 5;
  h[1] += h[0] >> 26;
  h[0] &= 0x3ffffff;
  carry = 5;
  for (int i = 0; i < 5; i++) {
    g[i] = h[i] + carry;
    carry = g[i] >> 26;
    g[i] &= 0x3ffffff;
  }
  // All ones when the sum was at least the modulus, and then the reduced limbs are the answer.
  uint32_t reduced = 0 - carry;
  for (int i = 0; i < 5; i++) {
    h[i] = (h[i] & ~reduced) | (g[i] & reduced);
  }
  uint32_t words[4] = {h[0] | h[1] << 26, h[1] >> 6 | h[2] << 20, h[2] >> 12 | h[3] << 14,
                       h[3] >> 18 | h[4] << 8};
  uint64_t sum = 0;
  for (int i = 0; i < 4; i++) {
    sum += (uint64_t)words[i] + once[4 + i];
    words[i] = (uint32_t)sum;
    sum >>= 32;
  }
  memcpy(tag, words, 16);
}

void chapoly_seal(const uint32_t key[8], const uint32_t nonce[3], const uint8_t* in, uint8_t* out,
                  uint32_t length, uint8_t tag[16]) {
  crypt(key, nonce, in, out, length);
  tag_of(key, nonce, out, length, tag);
}

bool chapoly_open(const uint32_t key[8], const uint32_t nonce[3], const uint8_t* in,
                  const uint8_t tag[16], uint8_t* out, uint32_t length) {
  uint8_t expected[16];
  uint8_t differ = 0;
  tag_of(key, nonce, in, length, expected);
  for (int i = 0; i < 16; i++) {
    differ |= expected[i] ^ tag[i];
  }
  if (differ != 0) {
    return false;
  }
  crypt(key, nonce, in, out, length);
  return true;
}
