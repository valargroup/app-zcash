#include "binary_stage.h"

#include <string.h>

#include "os_utils.h"
#include "witness_bits.h"

// What a sweep holds besides the stage.
typedef struct {
  binary_stage_t* s;
  uint32_t product;     // The next product gate.
  gf_t entry[2];        // The entry being filled: the left operands' and the right values'.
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

// Adds the block's entries to the table of sums, and clears them.
static void sum_block(binary_stage_t* s) {
  for (uint32_t b = 0; b < 16; b++) {
    for (uint32_t c = 0; c < 16; c++) {
      gf_t left = s->entries[0][b], right = s->entries[1][c];
      // Before the first round a left entry is a gate's operand, which is a bit.
      gf_t term = s->round == 0 ? gf_keep(right, left.lo) : gf_mul(left, right);
      s->sums[b][c] = gf_add(s->sums[b][c], term);
    }
  }
  memset(s->entries, 0, sizeof(s->entries));
}

// Takes a whole entry. The last of a block sends the block to the sums, but in the last sweep.
static void close(sweep_t* w) {
  binary_stage_t* s = w->s;
  uint32_t entry = ((w->product - 1) >> s->round) % (s->round < BINARY_SWEPT ? 16 : BINARY_HELD);
  settle(w);
  s->entries[0][entry] = w->entry[0];
  s->entries[1][entry] = w->entry[1];
  memset(w->entry, 0, sizeof(w->entry));
  if (s->round < BINARY_SWEPT && entry == 15) {
    sum_block(s);
  }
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
        w->shared[0] = s->bound[1][place >> 6];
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

// Runs the hashes with the gates folded at the challenges so far. Leaves the table of sums, or
// after the last sweep the entries. Returns whether the circuit had the gates it should.
static int sweep(binary_stage_t* s, sweep_t* w) {
  memset(w, 0, sizeof(*w));
  w->s = s;
  w->gates = UINT32_MAX;
  memset(s->sums, 0, sizeof(s->sums));
  gf_equality(s->bound[0], s->claim.products, s->round < 6 ? s->round : 6);
  gf_equality(s->bound[1], s->claim.products + 6, s->round < 6 ? 0 : s->round - 6);
  hash_products_write(&HASH_SITES, s->hashed, gates, w);
  uint32_t count = w->product;
  // An entry the gates stop in is whole, and the places after it in its block are zeros.
  if (count & ((1u << s->round) - 1)) {
    w->product = (count | ((1u << s->round) - 1)) + 1;
    close(w);
  }
  if (s->round < BINARY_SWEPT) {
    sum_block(s);
  }
  return count == BINARY_PRODUCTS;
}

// Sends a round: its two values under their masks, for a challenge that reduces the claim, which
// it returns.
static gf_t round_send(binary_stage_t* s, const commit_seeds_t* seeds, const gf_t sums[2]) {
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
  return x;
}

// The four rounds that a sweep's table gives.
static void table_rounds(binary_stage_t* s, const commit_seeds_t* seeds) {
  for (uint32_t size = 16; size > 1; size /= 2) {
    gf_t message[2];
    exchange_table_message(&s->stream, s->sums, size, message);
    gf_table_fold(s->sums, size, round_send(s, seeds, message));
  }
}

// The rounds after the last sweep, on the entries it left. Those past the last are zero.
static void held_rounds(binary_stage_t* s, const commit_seeds_t* seeds) {
  gf_t *left = s->entries[0], *right = s->entries[1];
  for (uint32_t size = BINARY_HELD; size > 1; size /= 2) {
    gf_t message[2] = {{0, 0}, {0, 0}};
    for (uint32_t i = 0; i < size; i += 2) {
      message[0] = gf_add(message[0], gf_mul(left[i], right[i]));
      message[1] = gf_add(message[1], gf_mul(gf_add(left[i], left[i + 1]),
                                             gf_add(right[i], right[i + 1])));
    }
    gf_t x = round_send(s, seeds, message);
    for (uint32_t i = 0; i < size / 2; i++) {
      left[i] = gf_join(left[2 * i], left[2 * i + 1], x);
      right[i] = gf_join(right[2 * i], right[2 * i + 1], x);
    }
  }
}

// The stage's end: the last two values, the check that their product is what the rounds
// left, and the challenges that join all of it into one sum over the masks.
static void finish(binary_stage_t* s, const commit_seeds_t* seeds) {
  enum { A = 1 + 2 * BINARY_ROUNDS, B, C, A_ALT, B_ALT, C_ALT };
  gf_t* masks = s->claim.masks;
  gf_t left = s->entries[0][0], right = s->entries[1][0];
  gf_t a = mask(seeds, A), b = mask(seeds, B);
  left = exchange_checked(&s->stream, left, a, commit_mask(seeds, s->stream.mask++));
  right = exchange_checked(&s->stream, right, b, commit_mask(seeds, s->stream.mask++));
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
  return witness_bits_hashed(input, s->hashed);
}

stage_result_t binary_stage_pass(binary_stage_t* s, const commit_seeds_t* seeds,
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
    gf_t sum = {0, 0};
    for (uint32_t i = 0; i < 16; i++) {
      sum = gf_add(sum, s->sums[i][i]);
    }
    s->sum = send(s, seeds, 0, sum);
    s->reduced = s->sum;
    s->claim.masks[0] = GF_ONE;
  }
  if (good && s->round < BINARY_SWEPT) {
    table_rounds(s, seeds);
  } else if (good) {
    held_rounds(s, seeds);
    finish(s, seeds);
    s->round++;
  }
  *length = s->stream.length;
  explicit_bzero(&w, sizeof(w));
  return !good || s->stream.bare ? STAGE_FAILED
               : s->round > BINARY_ROUNDS ? STAGE_DONE : STAGE_MORE;
}

uint32_t binary_stage_at(const binary_stage_t* s) {
  if (s->round <= BINARY_SWEPT && s->round % 4 == 0) {
    return s->round / 4;
  }
  return s->round == BINARY_ROUNDS + 1 ? BINARY_STAGE_PASSES : UINT32_MAX;
}

void binary_stage_end(binary_stage_t* s, binary_claim_t* claim, transcript_t* opening) {
  *claim = s->claim;
  *opening = s->stream.transcript;
  explicit_bzero(s, sizeof(*s));
}
