#include "binary_stage.h"

#include <string.h>

#include "os_utils.h"
#include "witness_bits.h"

// What a sweep holds besides the stage.
typedef struct {
  binary_stage_t* s;
  uint32_t product;     // The next product gate.
  // Of the prover's two tables, folded at the challenges so far: the entry being filled and
  // the one before it, each the left operands' and the right values'.
  gf_t entry[2];
  gf_t even[2];
  gf_t sums[3];         // Over the pairs of entries: a0 b0, (a0 + a1)(b0 + b1) and a1 b1.
  // The entry's gates since the block of 64 gates or of 64 places last changed, summed without the
  // part of their weights that they share. That part, and the two blocks:
  gf_t run[2];
  gf_t shared[2];
  uint32_t gates;
  uint32_t places;
} sweep_t;

// The stage's first mask. Its masks end with the six of a product, which are the commitment's
// second run of threes.
static uint32_t first_mask(void) {
  return COMMIT_MASK_TRIPLES[1][0] - (1 + 2 * BINARY_ROUNDS);
}

// The mask of the stage's value `index`.
static gf_t mask(const commit_seeds_t* seeds, uint32_t index) {
  return commit_mask(seeds, first_mask() + index);
}

// Sends `value` under the stage's mask `index`, and returns what it sent.
static gf_t send(binary_stage_t* s, const commit_seeds_t* seeds, uint32_t index, gf_t value) {
  return exchange_masked(&s->stream, seeds, first_mask() + index, value);
}

// Adds the run of gates to the entry, times the weights they share.
static void settle(sweep_t* w) {
  // Six rounds or fewer leave a place no weight to share.
  gf_t left = w->s->round > 6 ? gf_mul(w->run[0], w->shared[0]) : w->run[0];
  w->entry[0] = gf_add(w->entry[0], left);
  w->entry[1] = gf_add(w->entry[1], gf_mul(w->run[1], w->shared[1]));
  memset(w->run, 0, sizeof(w->run));
}

// Takes a whole entry: the second of a pair goes into the sums with the first.
static void close(sweep_t* w) {
  settle(w);
  uint32_t entries = (w->product - 1) >> w->s->round;
  if (entries & 1) {
    w->sums[0] = gf_add(w->sums[0], gf_mul(w->even[0], w->even[1]));
    w->sums[1] = gf_add(w->sums[1], gf_mul(gf_add(w->even[0], w->entry[0]),
                                           gf_add(w->even[1], w->entry[1])));
    w->sums[2] = gf_add(w->sums[2], gf_mul(w->entry[0], w->entry[1]));
  } else {
    memcpy(w->even, w->entry, sizeof(w->even));
  }
  memset(w->entry, 0, sizeof(w->entry));
}

// Takes the product gates of one addition, as a `hash_products_put_t`. A gate's right value
// is its weight if its right operand is one. Which gates there are is public. Their operands
// are not, and every gate costs the same.
static void gates(void* to, uint32_t gate, uint64_t left, uint64_t right, uint64_t named) {
  sweep_t* w = to;
  binary_stage_t* s = w->s;
  for (; named != 0; named &= named - 1, gate++) {
    uint32_t bit = (uint32_t)__builtin_ctzll(named);
    uint32_t place = w->product++ & ((1u << s->round) - 1);
    if (gate >> 6 != w->gates || place >> 6 != w->places) {
      settle(w);
      w->gates = gate >> 6;
      w->places = place >> 6;
      w->shared[1] = gf_mul(s->weights[1][gate >> 6 & 63], s->weights[2][gate >> 12]);
      if (s->round > 6) {
        w->shared[0] = s->round > 12
                           ? gf_mul(s->bound[1][place >> 6 & 63], s->bound[2][place >> 12])
                           : s->bound[1][place >> 6];
        w->shared[1] = gf_mul(w->shared[1], w->shared[0]);
      }
    }
    // The weight of the gate's place in its entry, and its own.
    gf_t at = s->bound[0][place & 63];
    gf_t value = s->weights[0][gate & 63];
    if (s->round > 0) {
      value = gf_mul(value, at);
    }
    w->run[0] = gf_add(w->run[0], gf_keep(at, left >> bit & 1));
    w->run[1] = gf_add(w->run[1], gf_keep(value, right >> bit & 1));
    if (place + 1 == 1u << s->round) {
      close(w);
    }
  }
}

// Runs the hashes for the round after the challenges so far. Leaves the sums, and in `even`
// an entry that has no pair. Returns whether the circuit had the gates it should.
static int sweep(binary_stage_t* s, sweep_t* w) {
  memset(w, 0, sizeof(*w));
  w->s = s;
  w->gates = UINT32_MAX;
  hash_products_write(&HASH_SITES, s->hashed, gates, w);
  uint32_t count = w->product;
  // An entry the gates stop in is whole, and a last entry with no pair has zeros for one.
  if (count & ((1u << s->round) - 1)) {
    w->product = (count | ((1u << s->round) - 1)) + 1;
    close(w);
  }
  if (((count + (1u << s->round) - 1) >> s->round) & 1) {
    gf_t last = gf_mul(w->even[0], w->even[1]);
    w->sums[0] = gf_add(w->sums[0], last);
    w->sums[1] = gf_add(w->sums[1], last);
  }
  return count == BINARY_PRODUCTS;
}

// Sends a round: its two values under their masks, for a challenge that reduces the claim.
static void round_send(binary_stage_t* s, const commit_seeds_t* seeds, const gf_t sums[2]) {
  uint32_t first = 1 + 2 * s->round;
  gf_t constant = send(s, seeds, first, sums[0]);
  gf_t quadratic = send(s, seeds, first + 1, sums[1]);
  gf_t x = exchange_scalar(&s->stream);
  gf_t square = gf_mul(x, gf_add(x, GF_ONE));
  s->reduced = gf_add(gf_add(gf_mul(s->reduced, x), constant), gf_mul(quadratic, square));
  for (uint32_t i = 0; i < first; i++) {
    s->claim.masks[i] = gf_mul(s->claim.masks[i], x);
  }
  s->claim.masks[first] = GF_ONE;
  s->claim.masks[first + 1] = square;
  s->claim.products[s->round++] = x;
  // The weights of a product's place in an entry, which is now twice as long.
  uint32_t part = (s->round - 1) / 6;
  gf_equality(s->bound[part], s->claim.products + 6 * part, s->round - 6 * part);
}

// The stage's end: the last two values, the check that their product is what the rounds
// left, and the challenges that join all of it into one sum over the masks.
static void finish(binary_stage_t* s, const commit_seeds_t* seeds, const gf_t clear[2]) {
  enum { A = 1 + 2 * BINARY_ROUNDS, B, C, A_ALT, B_ALT, C_ALT };
  gf_t* masks = s->claim.masks;
  gf_t a = mask(seeds, A), b = mask(seeds, B);
  gf_t left = exchange_checked(&s->stream, clear[0], a, commit_mask(seeds, s->stream.mask++));
  gf_t right = exchange_checked(&s->stream, clear[1], b, commit_mask(seeds, s->stream.mask++));
  gf_t tau = exchange_scalar(&s->stream);
  gf_t other = gf_mul(tau, mask(seeds, A_ALT));
  gf_t d = exchange_checked(&s->stream, a, other, gf_mul(tau, mask(seeds, A_ALT)));
  other = mask(seeds, B_ALT);
  gf_t e = exchange_checked(&s->stream, b, other, mask(seeds, B_ALT));
  gf_t eta = exchange_scalar(&s->stream);
  exchange_work(&s->stream, 4);
  gf_t batch[4];
  for (uint32_t i = 0; i < 4; i++) {
    batch[i] = exchange_draw(&s->stream);
  }
  // The sum, with the two values under eta and its square, and each check under its challenge:
  // the product against what the rounds left, the two sums of masks, and their product.
  gf_t square = gf_mul(eta, eta);
  gf_t target = gf_add(s->sum, gf_add(gf_mul(eta, left), gf_mul(square, right)));
  target = gf_add(target, gf_mul(batch[0], gf_add(gf_mul(left, right), s->reduced)));
  target = gf_add(target, gf_add(gf_mul(batch[1], d), gf_mul(batch[2], e)));
  target = gf_add(target, gf_mul(batch[3], gf_mul(d, e)));
  for (uint32_t i = 0; i < A; i++) {
    masks[i] = gf_mul(masks[i], batch[0]);
  }
  masks[0] = gf_add(masks[0], GF_ONE);
  masks[A] = gf_add(eta, gf_add(gf_mul(batch[0], right), batch[1]));
  masks[B] = gf_add(square, gf_add(gf_mul(batch[0], left), batch[2]));
  masks[C] = gf_add(batch[0], batch[3]);
  masks[A_ALT] = gf_mul(tau, gf_add(batch[1], gf_mul(batch[3], e)));
  masks[B_ALT] = gf_add(batch[2], gf_mul(batch[3], d));
  masks[C_ALT] = gf_mul(batch[3], tau);
  s->claim.eta = eta;
  s->claim.target = target;
}

int binary_stage_start(binary_stage_t* s, const transcript_t* opening,
                       const witness_input_t* input) {
  memset(s, 0, sizeof(*s));
  exchange_resume(&s->stream, opening);
  s->stream.mask = first_mask();
  s->bound[0][0] = GF_ONE;
  return witness_bits_hashed(input, s->hashed);
}

binary_stage_result_t binary_stage_pass(binary_stage_t* s, const commit_seeds_t* seeds,
                                        uint8_t out[BINARY_STAGE_OUT], uint32_t* length) {
  static const char DOMAIN[] = "masked binary gate sumcheck v1";
  sweep_t w;
  s->stream.out = out;
  s->stream.length = 0;
  if (s->round == 0) {
    transcript_absorb(&s->stream.transcript, DOMAIN, sizeof(DOMAIN) - 1);
    exchange_work(&s->stream, BINARY_GATE_LOG);
    for (uint32_t i = 0; i < BINARY_GATE_LOG; i++) {
      s->claim.gates[i] = exchange_draw(&s->stream);
    }
    for (uint32_t part = 0; part < 3; part++) {
      gf_equality(s->weights[part], s->claim.gates + 6 * part, 6);
    }
  }
  int good = sweep(s, &w);
  if (good && s->round == 0) {
    // The sum over the gates of each one's two operands' product under its weight.
    s->sum = send(s, seeds, 0, gf_add(w.sums[0], w.sums[2]));
    s->reduced = s->sum;
    s->claim.masks[0] = GF_ONE;
  }
  if (good && s->round < BINARY_ROUNDS) {
    round_send(s, seeds, w.sums);
  } else if (good) {
    finish(s, seeds, w.even);
    s->round++;
  }
  *length = s->stream.length;
  explicit_bzero(&w, sizeof(w));
  return !good || s->stream.bare ? BINARY_STAGE_FAILED
               : s->round > BINARY_ROUNDS ? BINARY_STAGE_DONE : BINARY_STAGE_MORE;
}

void binary_stage_end(binary_stage_t* s, binary_claim_t* claim, transcript_t* opening) {
  *claim = s->claim;
  *opening = s->stream.transcript;
  explicit_bzero(s, sizeof(*s));
}
