#include "open_stage.h"

#include <string.h>

#include "commit_message.h"
#include "opening_layout.h"
#include "os_utils.h"
#include "witness_bits.h"

enum {
  PHASE_ABSORB,  // The transcript takes the claim's weights.
  PHASE_FOLD,    // The first level's folds.
  PHASE_DONE,
};

enum {
  PAD_WINDOWS = COMMIT_PADS / OPEN_WINDOW,
  MIXED = COMMIT_WORDS - COMMIT_MIXED,  // The words from the first that takes a pad.
};

// Fills the factors of a row of weights over places of `count` bits: the weight of a place is
// the product of the factors at its one bits. As the prover's `Row::interleaved` for a point
// `z`, the lowest `lanes_log` bits pick a power of the point and the rest pick the basis's
// weight at the point's power 2^lanes_log. With no such bits it is the prover's `Row::basis`.
static void row_factors(const commit_basis_t* basis, gf_t* factors, uint32_t count,
                        uint32_t lanes_log, gf_t z) {
  for (uint32_t i = 0; i < lanes_log; i++) {
    factors[i] = z;
    z = gf_mul(z, z);
  }
  for (uint32_t i = 0; i < count - lanes_log; i++) {
    factors[lanes_log + i] = gf_mul(z, basis->inverses[i]);
    z = gf_mul(z, gf_add(z, basis->normalizers[i]));
  }
}

// Adds to `sums` what the window's pairs come to under a row of weights over the pairs, given
// by its factors for a pair's number of `bits` bits: the sum of the pairs' first values and
// that of their second. The window starts at pair `first`.
static void row_sums(gf_t sums[2], const gf_t* factors, uint32_t bits, const gf_t* window,
                     uint32_t first, uint32_t pairs) {
  // The product of the factors at the one bits of the pair's number from each bit up.
  gf_t above[OPEN_LOG + 1];
  above[bits] = GF_ONE;
  for (uint32_t bit = bits; bit-- > 0;) {
    above[bit] = first >> bit & 1 ? gf_mul(above[bit + 1], factors[bit]) : above[bit + 1];
  }
  for (uint32_t i = 0; i < pairs; i++) {
    sums[0] = gf_add(sums[0], gf_mul(window[2 * i], above[0]));
    sums[1] = gf_add(sums[1], gf_mul(window[2 * i + 1], above[0]));
    // The next number sets its lowest one bit and clears the bits below.
    uint32_t bit = (uint32_t)__builtin_ctz(first + i + 1);
    if (bit >= bits) {
      break;
    }
    above[bit] = gf_mul(above[bit + 1], factors[bit]);
    for (uint32_t below = 0; below < bit; below++) {
      above[below] = above[bit];
    }
  }
}

// The claim's weight of the message's word `at`, for a reader that goes word by word.
static gf_t data_weight(open_stage_t* s, uint32_t at) {
  if (at < COMMIT_DATA || at >= COMMIT_WORDS) {
    return (gf_t){0, 0};
  }
  return open_weights_at(&s->weights, at - COMMIT_DATA, 0);
}

// A `commit_mix_t` for a stage: adds to the window of the pads' weights what a word that
// takes a pad gives the pad, its own weight times its scale.
static void pad_weight(void* stage, uint32_t at, uint32_t pad, gf_t scale) {
  open_stage_t* s = stage;
  if (at >= COMMIT_DATA && pad - s->first < OPEN_WINDOW) {
    gf_t weight = open_weights_at(&s->weights, at - COMMIT_DATA, open_weights_run(at));
    gf_t* entry = &s->held[pad - s->first];
    *entry = gf_add(*entry, gf_mul(scale, weight));
  }
}

// A `commit_mix_t` for a stage whose window holds the folded pads: adds to the fold's
// products what a pad comes to under the weight a word gives it, as `pad_weight`.
static void pad_product(void* stage, uint32_t at, uint32_t pad, gf_t scale) {
  open_stage_t* s = stage;
  uint32_t offset = pad - s->first;
  if (at >= COMMIT_DATA && offset < (uint32_t)OPEN_WINDOW << s->fold) {
    gf_t weight = open_weights_at(&s->weights, at - COMMIT_DATA, open_weights_run(at));
    weight = gf_mul(scale, weight);
    if (s->fold != 0) {
      weight = gf_mul(weight, s->eq[offset & ((1u << s->fold) - 1)]);
    }
    uint32_t entry = offset >> s->fold;
    if ((entry & 1) == 0) {
      s->products[0] = gf_add(s->products[0], gf_mul(weight, s->held[entry]));
    }
    gf_t pair = gf_add(s->held[entry], s->held[entry ^ 1]);
    s->products[1] = gf_add(s->products[1], gf_mul(weight, pair));
  }
}

// A `commit_put_t` for a stage: adds a part of a word of the message to the window of the
// folded message.
static void window_add(void* stage, uint32_t at, gf_t word) {
  open_stage_t* s = stage;
  uint32_t offset = at - s->first;
  if (offset < (uint32_t)OPEN_WINDOW << s->fold) {
    if (s->fold != 0) {
      word = gf_mul(word, s->eq[offset & ((1u << s->fold) - 1)]);
    }
    gf_t* entry = &s->held[offset >> s->fold];
    *entry = gf_add(*entry, word);
  }
}

// Takes a value the proof does not carry.
static void absorb(open_stage_t* s, gf_t value) {
  transcript_absorb(&s->stream.transcript, &value, sizeof(value));
}

void open_stage_start(open_stage_t* s, const trace_claim_t* claim, const uint8_t root[32],
                      const uint8_t mixer[32], const uint8_t values[32],
                      const host_data_t* host, const uint8_t key[32]) {
  const uint8_t data_words[8] = {(uint8_t)COMMIT_DATA_WORDS, COMMIT_DATA_WORDS >> 8};
  gf_t points[COMMIT_BIND_SAMPLES];
  transcript_t* t = &s->stream.transcript;
  memset(s, 0, sizeof(*s));
  commit_basis_start(&s->basis);
  open_weights_start(&s->weights, claim, host, key);
  transcript_start(t, "Halo2 BEEP opening v1");
  transcript_absorb(t, root, 32);
  transcript_absorb(t, COMMIT_FRAME, sizeof(COMMIT_FRAME));
  transcript_absorb(t, data_words, sizeof(data_words));
  transcript_absorb(t, mixer, 32);
  transcript_absorb(t, values, 32);
  transcript_absorb(t, claim->context, 32);
  memcpy(s->pins, values, sizeof(s->pins));
  // The rows that bind the message come first.
  commit_bind_points(points, root, mixer);
  for (uint32_t i = 0; i < COMMIT_BIND_SAMPLES; i++) {
    s->starts[i] = (uint16_t)(i * OPEN_LOG);
    row_factors(&s->basis, s->factors + s->starts[i], OPEN_LOG, COMMIT_LANES_LOG, points[i]);
  }
  s->eq[0] = GF_ONE;
}

// A pass of the first phase: the transcript takes a window of the pads' weights, or the rest
// of the weights and the target, after which the claim is the one the folds start from.
static void absorb_pass(open_stage_t* s, const commit_seeds_t* seeds) {
  const trace_claim_t* c = s->weights.claim;
  if (s->window < PAD_WINDOWS) {
    s->first = s->window * OPEN_WINDOW;
    memset(s->held, 0, sizeof(s->held));
    commit_mixer(seeds->mixer, pad_weight, s);
    for (uint32_t i = 0; i < OPEN_WINDOW; i++) {
      absorb(s, s->held[i]);
    }
    s->window++;
    return;
  }
  for (uint32_t at = COMMIT_PADS; at < COMMIT_WORDS; at++) {
    absorb(s, data_weight(s, at));
  }
  absorb(s, c->target);
  exchange_grind(&s->stream, OPENING_BATCH_WORK[0]);
  s->scale = exchange_draw(&s->stream);
  s->claim = gf_mul(s->scale, c->target);
  for (uint32_t i = 0; i < COMMIT_BIND_SAMPLES; i++) {
    s->scalars[i] = exchange_draw(&s->stream);
    s->claim = gf_add(s->claim, gf_mul(s->scalars[i], s->pins[i]));
  }
  s->phase = PHASE_FOLD;
  s->window = 0;
}

// The rows of weights before this fold's.
static uint32_t rows_before(const open_stage_t* s) {
  return COMMIT_BIND_SAMPLES + s->fold * OPEN_DEEP;
}

// Ends a fold of the first level: writes what the fold's points and its polynomial come to,
// draws the fold's challenge, and folds the claim and the rows of weights.
static void fold_end(open_stage_t* s) {
  uint32_t before = rows_before(s);
  gf_t polynomial[2] = {gf_mul(s->scale, s->products[0]), gf_mul(s->scale, s->products[1])};
  for (uint32_t d = 0; d < OPEN_DEEP; d++) {
    exchange_field(&s->stream, s->sums[before + d][0]);
    exchange_field(&s->stream, s->sums[before + d][1]);
  }
  // A row's weight of a pair's first word is its weight of the pair, and of the second that
  // times the factor of the lowest bit.
  for (uint32_t row = 0; row < before; row++) {
    gf_t low = gf_add(s->factors[s->starts[row]], GF_ONE);
    gf_t both = gf_add(s->sums[row][0], s->sums[row][1]);
    polynomial[0] = gf_add(polynomial[0], gf_mul(s->scalars[row], s->sums[row][0]));
    polynomial[1] = gf_add(polynomial[1], gf_mul(s->scalars[row], gf_mul(low, both)));
  }
  exchange_field(&s->stream, polynomial[0]);
  exchange_field(&s->stream, polynomial[1]);
  exchange_grind(&s->stream, OPENING_FOLD_WORK[0]);
  gf_t x = exchange_draw(&s->stream);
  s->failed |= gf_is_zero(x);
  // The constant and the square's coefficient give the rest of the polynomial.
  gf_t rest = gf_add(s->claim, gf_mul(gf_add(x, GF_ONE), polynomial[1]));
  s->claim = gf_add(polynomial[0], gf_mul(x, rest));
  // A row folds to itself without its lowest factor, times what that factor's line is at x.
  for (uint32_t row = 0; row < before; row++) {
    gf_t low = gf_add(s->factors[s->starts[row]], GF_ONE);
    s->scalars[row] = gf_mul(s->scalars[row], gf_add(GF_ONE, gf_mul(x, low)));
    s->starts[row]++;
  }
  s->point[s->fold] = x;
  gf_equality(s->eq, s->point, s->fold + 1);

  // The fold's rows join the weights, each under a challenge.
  exchange_grind(&s->stream, OPENING_BATCH_WORK[0]);
  gf_t gamma = exchange_draw(&s->stream);
  s->claim = gf_mul(s->claim, gamma);
  s->scale = gf_mul(s->scale, gamma);
  for (uint32_t row = 0; row < before; row++) {
    s->scalars[row] = gf_mul(s->scalars[row], gamma);
  }
  for (uint32_t d = 0; d < OPEN_DEEP; d++) {
    const gf_t* sums = s->sums[before + d];
    s->scalars[before + d] = exchange_draw(&s->stream);
    s->claim = gf_add(s->claim, gf_mul(s->scalars[before + d], gf_join(sums[0], sums[1], x)));
  }
  s->fold++;
  s->window = 0;
}

// A pass of a fold of the first level: a window of the folded message, with the sums each row
// of weights and the claim's weights take over it.
static void fold_pass(open_stage_t* s, const witness_input_t* input,
                      const commit_seeds_t* seeds) {
  uint32_t before = rows_before(s);
  uint32_t bits = OPEN_LOG - 1 - s->fold;  // Of a pair's number.
  uint32_t span = (uint32_t)OPEN_WINDOW << s->fold;
  uint32_t pad_windows = (COMMIT_PADS + span - 1) / span;
  uint32_t windows = pad_windows + (MIXED + span - 1) / span;
  if (s->window == 0) {
    // The fold's points, and the rows of weights they give.
    // Each row's factors follow the rows' before it: the earlier folds' rows had a bit more
    // each.
    uint32_t start = COMMIT_BIND_SAMPLES * OPEN_LOG +
                     OPEN_DEEP * (s->fold * (OPEN_LOG - 1) - s->fold * (s->fold - 1) / 2);
    for (uint32_t d = 0; d < OPEN_DEEP; d++) {
      s->starts[before + d] = (uint16_t)(start + d * bits);
      row_factors(&s->basis, s->factors + s->starts[before + d], bits,
                  s->fold == 0 ? COMMIT_LANES_LOG - 1 : 0, exchange_draw(&s->stream));
    }
    memset(s->sums, 0, sizeof(s->sums));
    memset(s->products, 0, sizeof(s->products));
  }

  int pads = s->window < pad_windows;
  uint32_t end = pads ? COMMIT_PADS : COMMIT_WORDS;
  s->first = pads ? s->window * span : COMMIT_MIXED + (s->window - pad_windows) * span;
  uint32_t entries = (end - s->first) >> s->fold;
  if (entries > OPEN_WINDOW) {
    entries = OPEN_WINDOW;
  }
  memset(s->held, 0, sizeof(s->held));
  if (pads) {
    for (uint32_t i = 0; i < entries << s->fold; i++) {
      window_add(s, s->first + i, commit_pad(seeds, s->first + i));
    }
  } else {
    s->failed |= commit_message_write(seeds, window_add, s);
    if (s->first < COMMIT_DATA + COMMIT_TAIL) {
      commit_bits_t witness;
      commit_message_bits_start(&witness, window_add, s);
      s->failed |= witness_bits_write(input, commit_message_bits, &witness);
      commit_message_bits_end(&witness);
    }
  }

  // An earlier row's weight of a pair leaves out its lowest factor, which `fold_end` adds.
  for (uint32_t row = 0; row < before + OPEN_DEEP; row++) {
    const gf_t* factors = s->factors + s->starts[row] + (row < before);
    row_sums(s->sums[row], factors, bits, s->held, s->first >> (s->fold + 1), entries / 2);
  }
  if (pads) {
    commit_mixer(seeds->mixer, pad_product, s);
  } else {
    for (uint32_t pair = 0; pair < entries / 2; pair++) {
      gf_t weights[2] = {{0, 0}, {0, 0}};
      for (uint32_t i = 0; i < 2u << s->fold; i++) {
        gf_t weight = data_weight(s, s->first + (pair << (s->fold + 1)) + i);
        if (s->fold != 0) {
          weight = gf_mul(weight, s->eq[i & ((1u << s->fold) - 1)]);
        }
        weights[i >> s->fold] = gf_add(weights[i >> s->fold], weight);
      }
      const gf_t* words = s->held + 2 * pair;
      s->products[0] = gf_add(s->products[0], gf_mul(words[0], weights[0]));
      s->products[1] = gf_add(s->products[1], gf_mul(gf_add(words[0], words[1]),
                                                     gf_add(weights[0], weights[1])));
    }
  }
  if (++s->window == windows) {
    fold_end(s);
    if (s->fold == OPEN_FOLDS) {
      s->phase = PHASE_DONE;
    }
  }
}

open_stage_result_t open_stage_pass(open_stage_t* s, const witness_input_t* input,
                                    const commit_seeds_t* seeds, uint8_t out[OPEN_STAGE_OUT],
                                    uint32_t* length) {
  s->stream.out = out;
  s->stream.length = 0;
  switch (s->phase) {
    case PHASE_ABSORB:
      absorb_pass(s, seeds);
      break;
    case PHASE_FOLD:
      fold_pass(s, input, seeds);
      break;
    default:
      break;
  }
  *length = s->stream.length;
  if (s->failed || s->weights.lost) {
    explicit_bzero(s, sizeof(*s));
    return OPEN_STAGE_FAILED;
  }
  if (s->phase == PHASE_DONE) {
    explicit_bzero(s, sizeof(*s));
    return OPEN_STAGE_DONE;
  }
  return OPEN_STAGE_MORE;
}
