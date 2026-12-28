#include "bitz_checks.h"

#include <string.h>

#include "bitz_powers.h"
#include "field.h"
#include "fq.h"
#include "os_utils.h"
#include "words.h"

_Static_assert(BITZ_PAD_ROUNDS == (BITZ_PAD_COLUMNS + BIT_COLUMNS * 64 + 127) / 128 * 128,
               "the rounds' pads follow the columns'");
_Static_assert(BITZ_PAD_PALLAS == BITZ_PAD_ROUNDS + COMMIT_ROUND_COUNT * 128,
               "the Pallas pads follow the rounds'");
_Static_assert(BITZ_PAD_QUOTIENTS + (1 + BITZ_CHECKS) * 64 == BITZ_PAD_BITS,
               "the quotients' pads are the last");
_Static_assert(COMMIT_ROUND_COUNT == 2 * GATE_CUBE_LOG, "two pads a round");
_Static_assert(BITZ_SPAN == GF_BATCH, "a span's sums are a batch of powers");

// A number of 128 bits.
typedef struct {
  uint64_t lo;
  uint64_t hi;
} wide_t;

// The 128-bit product of two words.
static wide_t mul_wide(uint64_t a, uint64_t b) {
  wide_t r;
  r.lo = wide_mul(a, b, &r.hi);
  return r;
}

// a - b, and whether it borrowed.
static wide_t sub_wide(wide_t a, wide_t b, uint64_t* borrow) {
  wide_t r = {a.lo - b.lo, a.hi - b.hi - (a.lo < b.lo)};
  *borrow = (a.hi < b.hi) | ((a.hi == b.hi) & (a.lo < b.lo));
  return r;
}

// The `bits` low bits of the pad at `at`, for 24 bits or fewer.
static uint32_t pad_bits(const bitz_pads_t* p, uint32_t at, uint32_t bits) {
  return (uint32_t)(p->pads[at / 64] >> (at % 64)) & ((1u << bits) - 1);
}

// The product of two values of the 64-bit field.
static uint64_t fq_mul(uint64_t a, uint64_t b) {
  uint64_t x[2] = {a, 0}, y[2] = {b, 0};
  fq2_mul(x, y, x);
  return x[0];
}

// Sets `a` to a times the square root of two.
static void fq2_root(uint64_t a[2]) {
  uint64_t first = fq_add(a[1], a[1]);
  a[1] = a[0];
  a[0] = first;
}

// Sets `a` to a * 2^shift, for a shift below 128.
static void fq2_shift(uint64_t a[2], uint32_t shift) {
  // 2^64 is 59 in the field.
  uint64_t by[2] = {shift < 64 ? (uint64_t)1 << shift : (uint64_t)59 << (shift - 64), 0};
  fq2_mul(a, by, a);
}

void bitz_pads_fill(bitz_pads_t* p, const commit_seeds_t* seeds, const gate_claim_t* gates,
                    const bit_claim_t* bits) {
  commit_tail(seeds, 0, p->pads, sizeof(p->pads));
  for (uint32_t i = 0; i < COMMIT_PALLAS_COUNT; i++) {
    commit_pallas_pad(seeds, i, &p->pads[BITZ_PAD_PALLAS / 64 + 4 * i]);
    memset(p->pallas[i], 0, sizeof(p->pallas[i]));
    field_sub(p->pallas[i], gates->weights[i]);
    field_product(p->pallas[i], FIELD_SQUARE);
  }
  // The columns' part of the point, at each of the first columns, times the weight.
  const uint64_t (*at)[2] = &bits->point[GATE_CUBE_LOG - 6];
  for (uint32_t column = 0; column < BITZ_COLUMNS; column++) {
    uint64_t* weight = p->columns[column];
    memcpy(weight, bits->weight, 2 * sizeof(uint64_t));
    for (uint32_t i = 0; i < 6; i++) {
      uint64_t factor[2] = {fq_sub(1, at[i][0]), fq_sub(0, at[i][1])};
      fq2_mul(weight, column >> i & 1 ? at[i] : factor, weight);
    }
  }
  uint64_t* tail = p->tails[GATE_CUBE_LOG - 1];
  tail[0] = 1;
  tail[1] = 0;
  for (uint32_t i = GATE_CUBE_LOG - 1; i > 0; i--) {
    fq2_mul(p->tails[i], bits->point[i], p->tails[i - 1]);
  }
  fq2_mul(p->tails[0], bits->point[0], p->tails[GATE_CUBE_LOG]);
}

// `value` less `modulus` where `over` is one or `value` is `modulus` or more, with no branch
// on them: the residues follow what the proof announces (see prove.h).
static uint64_t prime_reduce(uint64_t value, uint64_t over, uint64_t modulus) {
  return value - (modulus & (0 - (over | (value >= modulus))));
}

// Montgomery's product modulo a prime: a * b / 2^64.
static uint64_t prime_multiply(const bitz_prime_t* q, uint64_t a, uint64_t b) {
  wide_t value = mul_wide(a, b);
  wide_t correction = mul_wide(value.lo * q->inverse, q->modulus);
  // The low words add up to zero or to 2^64.
  uint64_t carry = value.lo != 0;
  uint64_t sum = value.hi + correction.hi;
  uint64_t over = sum < value.hi;
  sum += carry;
  over |= sum < carry;
  return prime_reduce(sum, over, q->modulus);
}

// Twice `a` modulo `modulus`, which is 2^63 or more.
static uint64_t prime_double(uint64_t a, uint64_t modulus) {
  return prime_reduce(a << 1, a >> 63, modulus);
}

// a + b modulo `modulus`, for reduced values.
static uint64_t prime_add(uint64_t a, uint64_t b, uint64_t modulus) {
  uint64_t sum = a + b;
  return prime_reduce(sum, sum < a, modulus);
}

// A value of four words modulo a prime.
static uint64_t prime_residue(const bitz_prime_t* q, const uint64_t value[4]) {
  uint64_t remainder = prime_reduce(value[0], 0, q->modulus);
  for (uint32_t i = 1; i < 4; i++) {
    uint64_t word = prime_reduce(value[i], 0, q->modulus);
    remainder = prime_add(remainder, prime_multiply(q, word, q->powers[i - 1]), q->modulus);
  }
  return remainder;
}

// Sets `q` for an odd modulus of 2^63 or more.
static void prime_start(bitz_prime_t* q, uint64_t modulus) {
  uint64_t inverse = 1;
  for (uint32_t i = 0; i < 6; i++) {
    inverse *= 2 - modulus * inverse;
  }
  q->modulus = modulus;
  q->inverse = 0 - inverse;
  // 2^64 modulo it, then 2^128.
  uint64_t square = 0 - modulus;
  for (uint32_t i = 0; i < 64; i++) {
    square = prime_double(square, modulus);
  }
  q->powers[0] = square;
  q->powers[1] = prime_multiply(q, square, square);
  q->powers[2] = prime_multiply(q, q->powers[1], square);
  q->pallas = prime_residue(q, BASE_MODULUS);
}

// Whether `n`, odd and 2^63 or more, is prime, by Miller and Rabin's test to the bases that
// decide every 64-bit number. Sets `q` for it.
static int prime_test(bitz_prime_t* q, uint64_t n) {
  static const uint8_t SMALL[] = {3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37};
  static const uint32_t BASES[] = {2, 325, 9375, 28178, 450775, 9780504, 1795265022};
  for (uint32_t i = 0; i < sizeof(SMALL); i++) {
    if (n % SMALL[i] == 0) {
      return 0;
    }
  }
  prime_start(q, n);
  uint32_t twos = (uint32_t)__builtin_ctzll(n - 1);
  uint64_t one = 0 - n, minus_one = n - one;
  for (uint32_t i = 0; i < sizeof(BASES) / sizeof(BASES[0]); i++) {
    // The base and the power so far, each times 2^64.
    uint64_t base = prime_multiply(q, BASES[i], q->powers[0]);
    uint64_t x = one;
    for (uint64_t exponent = (n - 1) >> twos; exponent != 0; exponent >>= 1) {
      if (exponent & 1) {
        x = prime_multiply(q, x, base);
      }
      base = prime_multiply(q, base, base);
    }
    int passed = x == one || x == minus_one;
    for (uint32_t j = 1; j < twos && !passed; j++) {
      x = prime_multiply(q, x, x);
      passed = x == minus_one;
    }
    if (!passed) {
      return 0;
    }
  }
  return 1;
}

// Term `index` of the Pallas bridge: sets `coefficient` to its coefficient, a value of
// Pallas's field, and returns its pad bit.
static uint32_t bridge_term(const bitz_pads_t* p, const bit_claim_t* bits, uint32_t index,
                            uint64_t coefficient[4]) {
  if (index < BIT_COLUMNS * GATE_COLUMN_BITS_MAX) {
    // A bit of a column's pad: the column's weight, a power of the limbs' radix, times the
    // bit's, with the sign that the announced column's bit gives.
    uint32_t column = index / GATE_COLUMN_BITS_MAX, bit = index % GATE_COLUMN_BITS_MAX;
    const uint64_t weight[4] = {(uint64_t)1 << bit};
    memcpy(coefficient, BITZ_RADIX[column], sizeof(weight));
    field_product(coefficient, weight);
    uint64_t negative[4] = {0};
    field_sub(negative, coefficient);
    uint64_t take = 0 - (bits->columns[column] >> bit & 1);
    for (uint32_t i = 0; i < 4; i++) {
      coefficient[i] ^= (coefficient[i] ^ negative[i]) & take;
    }
    return BITZ_PAD_COLUMNS + 64 * column + bit;
  }
  index -= BIT_COLUMNS * GATE_COLUMN_BITS_MAX;
  uint64_t power[4] = {0};
  power[index % 256 / 64] = (uint64_t)1 << (index % 64);
  memcpy(coefficient, p->pallas[index / 256], 4 * sizeof(uint64_t));
  field_product(coefficient, power);
  return BITZ_PAD_PALLAS + index;
}

// The terms of check `check` but for the bits of its own quotient.
static uint32_t check_terms(uint32_t check) {
  return check < BITZ_PRIMES ? BITZ_BRIDGE_TERMS + BITZ_QUOTIENT_BITS : BITZ_SMALL_TERMS;
}

// Term `index` of check `check`: sets `at` to its pad bit and returns its coefficient, the
// power of the generator that the bit's leaf holds. For a term of the Pallas bridge, sets
// `coefficient` to it in Pallas's field.
static uint64_t check_term(const bitz_checks_t* c, const bitz_pads_t* p, const bit_claim_t* bits,
                           uint32_t check, uint32_t index, uint64_t coefficient[4], uint32_t* at) {
  if (check < BITZ_PRIMES) {
    const bitz_prime_t* q = &c->primes[check];
    if (index < BITZ_BRIDGE_TERMS) {
      *at = bridge_term(p, bits, index, coefficient);
      return prime_residue(q, coefficient);
    }
    // A bit of the bridge's quotient: Pallas's modulus times the bit's weight, with the sign
    // that the announced quotient's bit gives.
    uint32_t bit = index - BITZ_BRIDGE_TERMS;
    uint64_t residue = q->pallas;
    for (uint32_t i = 0; i < bit; i++) {
      residue = prime_double(residue, q->modulus);
    }
    *at = BITZ_PAD_QUOTIENTS + bit;
    uint64_t keep = 0 - (uint64_t)((c->bridge >> bit & 1) | (residue == 0));
    return (residue & keep) | ((q->modulus - residue) & ~keep);
  }
  // The 64-bit field's equation: a weight, the bit's own, and a sign.
  uint32_t coordinate = check - BITZ_PRIMES;
  uint64_t weight[2];
  uint32_t shift;
  uint64_t negative;
  if (index < BITZ_FOLDS * BITZ_FOLD_BITS) {
    uint32_t fold = index / BITZ_FOLD_BITS;
    shift = index % BITZ_FOLD_BITS;
    memcpy(weight, p->columns[fold % BITZ_COLUMNS], sizeof(weight));
    if (fold >= BITZ_COLUMNS) {
      fq2_root(weight);
    }
    negative = c->folds[fold][shift / 64] >> (shift % 64) & 1;
    *at = 128 * fold + shift;
  } else if (index < BITZ_FOLDS * BITZ_FOLD_BITS + COMMIT_ROUND_COUNT * 128) {
    // A round's two pads, each two values of the field.
    uint32_t pad = (index - BITZ_FOLDS * BITZ_FOLD_BITS) / 128;
    uint32_t bit = (index - BITZ_FOLDS * BITZ_FOLD_BITS) % 128;
    const uint64_t* point = bits->point[pad / 2];
    if (pad % 2 == 0) {
      weight[0] = fq_sub(1, fq_add(point[0], point[0]));
      weight[1] = fq_sub(0, fq_add(point[1], point[1]));
    } else {
      uint64_t less[2] = {fq_sub(point[0], 1), point[1]};
      fq2_mul(point, less, weight);
    }
    fq2_mul(weight, p->tails[pad / 2], weight);
    if (bit >= 64) {
      fq2_root(weight);
    }
    shift = bit % 64;
    negative = 0;
    *at = BITZ_PAD_ROUNDS + 128 * pad + bit;
  } else {
    uint32_t term = index - BITZ_FOLDS * BITZ_FOLD_BITS - COMMIT_ROUND_COUNT * 128;
    uint32_t column = term / GATE_COLUMN_BITS_MAX;
    shift = term % GATE_COLUMN_BITS_MAX;
    // The weight is minus the product, so the sign turns.
    fq2_mul(p->tails[GATE_CUBE_LOG], bits->mixes[column], weight);
    negative = 1 ^ (bits->columns[column] >> shift & 1);
    *at = BITZ_PAD_COLUMNS + 64 * column + shift;
  }
  fq2_shift(weight, shift);
  uint64_t value = weight[coordinate];
  return value ^ ((value ^ fq_sub(0, value)) & (0 - negative));
}

// Sets `masked` to a quotient under pad `index` of the quotients', and writes that. Confirms it
// with the pad that the stream's count is at, made again from the seeds.
static void write_quotient(const bitz_pads_t* p, const commit_seeds_t* seeds, uint32_t index,
                           uint64_t quotient, uint32_t* masked, exchange_t* stream) {
  *masked = (uint32_t)quotient ^ pad_bits(p, BITZ_PAD_QUOTIENTS + 64 * index, BITZ_QUOTIENT_BITS);
  exchange_write(stream, masked, BITZ_QUOTIENT_BYTES);
  uint32_t again = 0;
  commit_tail(seeds, BITZ_PAD_QUOTIENTS / 8 + 8 * stream->mask++, &again, BITZ_QUOTIENT_BYTES);
  again ^= (uint32_t)quotient;
  exchange_confirm(stream, &again, BITZ_QUOTIENT_BYTES);
}

// Sums a check's terms under the pads' bits, finds the quotient that the equation
// `sum = target + quotient * modulus` gives, writes it under its pad, and sets the check's
// first leaf. Returns 1 when the equation does not hold, or `strict` is set and a coefficient
// is zero. The sum and the quotient are secret, so no branch here follows them.
static int congruence(bitz_checks_t* c, const bitz_pads_t* p, const commit_seeds_t* seeds,
                      const bit_claim_t* bits, uint32_t check, uint64_t target,
                      uint64_t modulus, int strict, exchange_t* stream) {
  uint64_t total[2] = {0, 0}, bridge[4];
  int failed = 0;
  for (uint32_t i = 0; i < check_terms(check); i++) {
    uint32_t at;
    uint64_t coefficient = check_term(c, p, bits, check, i, bridge, &at);
    failed |= strict && coefficient == 0;
    bitz_sum_add(total, coefficient, bitz_pad_bit(p, at));
  }
  wide_t sum = {total[0], total[1]};
  // The sum is below 2^78 and the modulus 2^63 or more: the quotient has 16 bits.
  uint64_t quotient = 0, borrow;
  for (uint32_t bit = 16; bit-- > 0;) {
    uint64_t candidate = quotient | (uint64_t)1 << bit;
    sub_wide(sum, mul_wide(candidate, modulus), &borrow);
    quotient |= ((uint64_t)1 << bit) & (borrow - 1);
  }
  wide_t rest = sub_wide(sum, mul_wide(quotient, modulus), &borrow);
  failed |= rest.hi != 0 || rest.lo != target;
  write_quotient(p, seeds, 1 + check, quotient, &c->quotients[check], stream);
  // The generator to minus the right side, with the quotient as announced.
  wide_t right = mul_wide(c->quotients[check], modulus);
  right.lo += target;
  right.hi += right.lo < target;
  c->constants[check] = gf_power_steady(~right.lo, ~right.hi);
  return failed;
}

// The bridge's sum of five words: adds `value` if `bit` is set, with no branch on it.
static void bridge_add(uint64_t sum[5], const uint64_t value[4], uint64_t bit) {
  uint64_t carry = 0;
  for (uint32_t i = 0; i < 4; i++) {
    uint64_t word = value[i] & (0 - bit);
    uint64_t next = sum[i] + word;
    uint64_t over = next < word;
    next += carry;
    over |= next < carry;
    sum[i] = next;
    carry = over;
  }
  sum[4] += carry;
}

// Whether a < b, for numbers of five words, with no branch on them.
static uint64_t bridge_below(const uint64_t a[5], const uint64_t b[5]) {
  uint64_t borrow = 0;
  for (uint32_t i = 0; i < 5; i++) {
    uint64_t difference = a[i] - b[i];
    uint64_t first = a[i] < b[i];
    uint64_t second = difference < borrow;
    borrow = first | second;
  }
  return borrow;
}

// Sets `out` to Pallas's modulus times `quotient`, plus `target`.
static void bridge_at(uint64_t out[5], uint64_t quotient, const uint64_t target[4]) {
  uint64_t carry = 0;
  for (uint32_t i = 0; i < 4; i++) {
    wide_t product = mul_wide(BASE_MODULUS[i], quotient);
    product.lo += carry;
    product.hi += product.lo < carry;
    product.lo += target[i];
    product.hi += product.lo < target[i];
    out[i] = product.lo;
    carry = product.hi;
  }
  out[4] = carry;
}

int bitz_checks_run(bitz_checks_t* c, const bitz_pads_t* p, const commit_seeds_t* seeds,
                    const gate_claim_t* gates, const bit_claim_t* bits, exchange_t* stream) {
  transcript_t* transcript = &stream->transcript;
  static const uint64_t RADIX[4] = {1 << BIT_LIMB};
  int failed = 0;
  // The bridge's target: what the gate stage announced, less the announced columns.
  uint64_t target[4], columns[4] = {0}, sum[5] = {0}, product[5];
  for (uint32_t i = BIT_COLUMNS; i-- > 0;) {
    uint64_t column[4] = {bits->columns[i]};
    field_mul(columns, RADIX);
    field_add(columns, column);
  }
  memcpy(target, gates->announced, sizeof(target));
  field_sub(target, columns);
  for (uint32_t i = 0; i < COMMIT_PALLAS_COUNT; i++) {
    // halo2's prover leaves out a pad whose weight is zero, which moves every later leaf.
    failed |= (p->pallas[i][0] | p->pallas[i][1] | p->pallas[i][2] | p->pallas[i][3]) == 0;
  }
  for (uint32_t i = 0; i < BITZ_BRIDGE_TERMS; i++) {
    uint64_t coefficient[4];
    uint32_t at = bridge_term(p, bits, i, coefficient);
    bridge_add(sum, coefficient, bitz_pad_bit(p, at));
  }
  // The largest quotient, of as many bits as the count of terms, whose product does not pass
  // the sum.
  uint64_t quotient = 0;
  for (uint32_t bit = 32 - (uint32_t)__builtin_clz(BITZ_BRIDGE_TERMS); bit-- > 0;) {
    uint64_t candidate = quotient | (uint64_t)1 << bit;
    bridge_at(product, candidate, target);
    uint64_t within = (candidate <= BITZ_BRIDGE_TERMS) & (1 ^ bridge_below(sum, product));
    quotient |= ((uint64_t)1 << bit) & (0 - within);
  }
  bridge_at(product, quotient, target);
  failed |= os_secure_memcmp(product, sum, sizeof(sum)) != 0;
  write_quotient(p, seeds, 0, quotient, &c->bridge, stream);

  // The primes: 64-bit draws with the top and the low bit set, the first three that are prime
  // and differ.
  for (uint32_t i = 0; i < BITZ_PRIMES; i++) {
    for (;;) {
      uint64_t candidate;
      transcript_sample(transcript, &candidate, sizeof(candidate));
      candidate |= (uint64_t)1 << 63 | 1;
      int drawn = 0;
      for (uint32_t j = 0; j < i; j++) {
        drawn |= c->primes[j].modulus == candidate;
      }
      if (!drawn && prime_test(&c->primes[i], candidate)) {
        transcript_absorb(transcript, &candidate, sizeof(candidate));
        break;
      }
    }
  }
  for (uint32_t i = 0; i < BITZ_PRIMES; i++) {
    const bitz_prime_t* q = &c->primes[i];
    // The target and the announced quotient's multiple of Pallas's modulus, modulo the prime.
    uint64_t multiple = prime_multiply(q, prime_multiply(q, q->pallas, c->bridge), q->powers[0]);
    uint64_t right = prime_add(prime_residue(q, target), multiple, q->modulus);
    failed |= congruence(c, p, seeds, bits, i, right, q->modulus, 0, stream);
  }

  // The 64-bit field's equation: the bit sumcheck's value, less the announced folds.
  uint64_t small[2] = {bits->value[0], bits->value[1]};
  for (uint32_t fold = 0; fold < BITZ_FOLDS; fold++) {
    uint64_t low = c->folds[fold][0];
    low -= FQ_MODULUS & (0 - (uint64_t)(low >= FQ_MODULUS));
    uint64_t by[2] = {fq_add(low, fq_mul(c->folds[fold][1], 59)), 0};
    uint64_t weight[2] = {p->columns[fold % BITZ_COLUMNS][0], p->columns[fold % BITZ_COLUMNS][1]};
    if (fold >= BITZ_COLUMNS) {
      fq2_root(weight);
    }
    fq2_mul(weight, by, weight);
    fq2_sub(small, weight);
  }
  for (uint32_t i = 0; i < 2; i++) {
    failed |= congruence(c, p, seeds, bits, BITZ_PRIMES + i, small[i], FQ_MODULUS, 1, stream);
  }
  explicit_bzero(sum, sizeof(sum));
  explicit_bzero(product, sizeof(product));
  return failed;
}

void bitz_walk_start(bitz_walk_t* w, const bitz_checks_t* c, uint32_t tree, int powers) {
  memset(w, 0, sizeof(*w));
  w->tree = tree;
  w->powers = powers;
  w->next = UINT32_MAX;
  if (!powers || tree >= BITZ_CHECKS) {
    return;
  }
  uint64_t modulus = tree < BITZ_PRIMES ? c->primes[tree].modulus : FQ_MODULUS;
  w->less[0][0] = GF_ONE;
  w->less[0][1] = gf_power_steady(~modulus, ~(uint64_t)0);
  if (tree < BITZ_PRIMES) {
    w->less[1][0] = gf_power(modulus - c->primes[tree].pallas);
    w->less[1][1] = gf_mul(w->less[1][0], w->less[0][1]);
    w->less[1][2] = gf_mul(w->less[1][1], w->less[0][1]);
  }
}

// The bit under pad bit `at` as the proof announces it, for a fold's pad or a column's. It is
// public, so it may pick an address.
static uint32_t announced_bit(const bitz_checks_t* c, const bit_claim_t* bits, uint32_t at) {
  if (at < BITZ_PAD_COLUMNS) {
    return (uint32_t)(c->folds[at / 128][at / 64 % 2] >> (at % 64)) & 1;
  }
  return (uint32_t)(bits->columns[(at - BITZ_PAD_COLUMNS) / 64] >> (at % 64)) & 1;
}

// Doubles term `i` of the walk's two, and squares its power if the walk keeps it, with no
// branch on either.
static void walk_double(bitz_walk_t* w, const bitz_checks_t* c, uint32_t i) {
  // How often each modulus is taken off. They are odd, so a double that one was taken off is odd.
  uint64_t pallas = 0, own;
  if (w->tree < BITZ_PRIMES) {
    const bitz_prime_t* q = &c->primes[w->tree];
    field_add(w->pallas[i], w->pallas[i]);
    pallas = w->pallas[i][0] & 1;
    w->term[i] = prime_double(w->term[i], q->modulus);
    own = w->term[i] & 1;
    // Taking Pallas's modulus off is adding what it lacks to the check's.
    uint64_t lacks = (q->modulus - q->pallas) & (0 - pallas);
    uint64_t sum = prime_add(w->term[i], lacks, q->modulus);
    own += (w->term[i] ^ lacks ^ sum) & 1;
    w->term[i] = sum;
  } else {
    w->term[i] = fq_add(w->term[i], w->term[i]);
    own = w->term[i] & 1;
  }
  if (w->powers) {
    w->power[i] = gf_mul(gf_square(w->power[i]), w->less[pallas][own]);
  }
}

// Takes the walk to term `index` of its check: sets `at` as check_term, and returns which of
// the walk's two the term is: there `w->term` is what check_term returns, and if the walk keeps
// it `w->power` the generator to that. No branch here follows a coefficient or an announced bit.
static uint32_t walk_to(bitz_walk_t* w, const bitz_checks_t* c, const bitz_pads_t* p,
                        const bit_claim_t* bits, uint32_t index, uint32_t* at) {
  int prime = w->tree < BITZ_PRIMES;
  // The terms with no sign, and how many in a row double.
  uint32_t first = prime ? BIT_COLUMNS * GATE_COLUMN_BITS_MAX : BITZ_FOLDS * BITZ_FOLD_BITS;
  uint32_t count = prime ? COMMIT_PALLAS_COUNT * 256 : COMMIT_ROUND_COUNT * 128;
  uint32_t run = prime ? 256 : 64;
  if (index < first) {
    // Before them, the bits of a column's pad or of a fold's.
    first = 0;
    run = prime ? GATE_COLUMN_BITS_MAX : BITZ_FOLD_BITS;
  } else if (index - first >= count) {
    // After them, a coordinate's bits of a column's pad. The bits of the bridge's quotient
    // don't double.
    first += count;
    run = prime ? 1 : GATE_COLUMN_BITS_MAX;
  }
  int doubles = index == w->next && (index - first) % run != 0;
  w->next = index + 1;
  if (!doubles) {
    w->term[0] = check_term(c, p, bits, w->tree, index, w->pallas[0], at);
    w->at = *at;
    if (w->powers) {
      w->power[0] = gf_power(w->term[0]);
    }
    if (*at < BITZ_PAD_ROUNDS) {
      // A fold's pad or a column's, whose bits' terms have a sign: minus this term too. A prime's
      // is negated in Pallas's field and then reduced, because Pallas's modulus is not zero in the
      // check's.
      w->sign = announced_bit(c, bits, *at);
      if (prime) {
        memset(w->pallas[1], 0, sizeof(w->pallas[1]));
        field_sub(w->pallas[1], w->pallas[0]);
        w->term[1] = prime_residue(&c->primes[w->tree], w->pallas[1]);
      } else {
        w->term[1] = fq_sub(0, w->term[0]);
      }
      if (w->powers) {
        w->power[1] = gf_power(w->term[1]);
      }
    }
    return 0;
  }
  *at = ++w->at;
  walk_double(w, c, 0);
  if (*at >= BITZ_PAD_ROUNDS) {
    return 0;
  }
  walk_double(w, c, 1);
  // The term is the first of the two where its bit is announced as the bit the doubling started
  // at, and the second where it is not. That holds whichever value of a bit stands for minus.
  return announced_bit(c, bits, *at) ^ w->sign;
}

gf_t bitz_leaf_image(bitz_walk_t* w, const bitz_checks_t* c, const bitz_pads_t* p,
                     const bit_claim_t* bits, uint32_t index, uint32_t* at) {
  uint32_t tree = w->tree;
  if (tree >= BITZ_CHECKS) {
    // A bit of a fold's pad: the generator to the bit's weight, or to minus it.
    uint32_t fold = tree - BITZ_CHECKS;
    *at = 128 * fold + index;
    return BITZ_POWERS[1 ^ (c->folds[fold][index / 64] >> (index % 64) & 1)][index];
  }
  if (index == 0) {
    *at = BITZ_PAD_BITS;
    return c->constants[tree];
  }
  if (index - 1 < check_terms(tree)) {
    return w->power[walk_to(w, c, p, bits, index - 1, at)];
  }
  // A bit of the check's own quotient: the generator to the modulus times the bit's weight,
  // or to minus that.
  uint32_t bit = index - 1 - check_terms(tree);
  uint64_t modulus = tree < BITZ_PRIMES ? c->primes[tree].modulus : FQ_MODULUS;
  wide_t exponent = {modulus << bit, bit == 0 ? 0 : modulus >> (64 - bit)};
  *at = BITZ_PAD_QUOTIENTS + 64 * (1 + tree) + bit;
  uint64_t flip = (uint64_t)(c->quotients[tree] >> bit & 1) - 1;
  return gf_power_steady(exponent.lo ^ flip, exponent.hi ^ flip);
}

// Leaf `index` of the walk's tree. No branch or address follows a pad's bit.
static gf_t leaf_value(bitz_walk_t* w, const bitz_checks_t* c, const bitz_pads_t* p,
                       const bit_claim_t* bits, uint32_t index) {
  uint32_t at;
  gf_t image = bitz_leaf_image(w, c, p, bits, index, &at);
  if (at >= BITZ_PAD_BITS) {
    return image;
  }
  // One, or the image where the pad's bit is set.
  uint64_t mask = 0 - bitz_pad_bit(p, at);
  gf_t leaf = {1 ^ ((image.lo ^ 1) & mask), image.hi & mask};
  return leaf;
}

void bitz_nodes(bitz_walk_t* w, const bitz_checks_t* c, const bitz_pads_t* p,
                const bit_claim_t* bits, uint32_t first, uint32_t nodes, uint32_t step,
                gf_t products[BITZ_SPAN]) {
  uint32_t count = bitz_leaves(w->tree);
  uint32_t terms = w->tree < BITZ_CHECKS && !w->powers ? check_terms(w->tree) : 0;
  uint64_t sums[BITZ_SPAN][2] = {{0}};
  for (uint32_t i = 0; i < nodes; i++) {
    products[i] = GF_ONE;
  }
  for (uint32_t from = first; from < count; from += step) {
    for (uint32_t i = 0; i < nodes && from + i < count; i++) {
      uint32_t index = from + i;
      if (index != 0 && index - 1 < terms) {
        uint32_t at;
        uint64_t term = w->term[walk_to(w, c, p, bits, index - 1, &at)];
        bitz_sum_add(sums[i], term, bitz_pad_bit(p, at));
      } else {
        gf_t leaf = leaf_value(w, c, p, bits, index);
        products[i] = from == first ? leaf : gf_mul(products[i], leaf);
      }
    }
  }
  if (terms != 0) {
    // The sum of up to 2^n words has n bits more than one.
    uint32_t bits_more = 32 - (uint32_t)__builtin_clz(count / step);
    gf_power_batch(sums, 64 + bits_more);
    for (uint32_t i = 0; i < nodes; i++) {
      products[i] = gf_mul(products[i], (gf_t){sums[i][0], sums[i][1]});
    }
    explicit_bzero(sums, sizeof(sums));
  }
}

// Fills `table` with the weights of a point of the 64-bit field, as halo2's `eq_table`.
static void small_equality(uint64_t (*table)[2], const uint64_t (*point)[2], uint32_t count) {
  table[0][0] = 1;
  table[0][1] = 0;
  for (uint32_t i = 0; i < count; i++) {
    for (uint32_t j = 0; j < 1u << i; j++) {
      uint64_t* high = table[j + (1u << i)];
      fq2_mul(table[j], point[i], high);
      fq2_sub(table[j], high);
    }
  }
}

void bitz_rows_fill(uint64_t rows[BITZ_ROW_TABLES][2], const bit_claim_t* bits) {
  small_equality(rows, bits->point, 5);
  small_equality(rows + 32, bits->point + 5, 5);
  small_equality(rows + 64, bits->point + 10, 4);
}

void bitz_row_weight(const uint64_t rows[BITZ_ROW_TABLES][2], uint32_t row, uint64_t weight[2]) {
  fq2_mul(rows[row & 31], rows[32 + (row >> 5 & 31)], weight);
  fq2_mul(weight, rows[64 + (row >> 10)], weight);
}
