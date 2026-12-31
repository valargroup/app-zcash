#include "open_stage.h"

#include <stddef.h>
#include <string.h>

#include "commit_message.h"
#include "os_utils.h"

// In the order they run.
enum {
  PHASE_ABSORB = 1,  // The transcript takes what the claim's weights follow from.
  PHASE_FOLD,      // The first level's folds.
  PHASE_MESSAGE,   // The message the folds leave.
  PHASE_TREE,      // The second level's tree.
  PHASE_ROWS,      // The first tree again, for the rows the level opens.
  PHASE_OPENED,    // Those rows, back from the host.
  PHASE_SIBLINGS,  // The hashes beside the opened rows' paths, back from the host.
  PHASE_BATCH,    // The opened rows' part of the second level's weights.
  PHASE_WEIGHTS,  // The rest, which the first level's folds leave.
  PHASE_BATCH_MESSAGE,
  PHASE_SECOND,  // The second level's folds.
  PHASE_FINAL,   // The message they leave.
  PHASE_FINAL_MESSAGE,
  PHASE_SECOND_ROWS,  // The second tree again.
  PHASE_SECOND_SIBLINGS,
  PHASE_SECOND_SALTS,
  PHASE_DONE,
};

enum {
  SECOND_LOG = OPEN_LOG - OPEN_FOLDS,   // The second level's message is 2^9 words.
  SECOND_ROWS = 1 << OPEN_SECOND_BLOCKS_LOG,
  SECOND_PASSES = 1 << (OPEN_LOG - OPEN_SECOND_BLOCKS_LOG),
  TREE_STEP = 16,  // The passes of the second tree to a call.
  // Where the host keeps the hashes beside the second level's paths.
  SECOND_SIBLINGS = OPEN_QUERIES * OPEN_LOG,
  STEP = 8,  // The hashes a call writes.
};
_Static_assert(offsetof(open_stage_t, rows.tree) >= offsetof(open_stage_t, held[OPEN_WINDOW]),
               "the opened rows' places and folds are there while the weights are made");
_Static_assert(SECOND_ROWS * OPEN_SECOND_LANES == OPEN_WINDOW,
               "a pass's rows of the second level's code fill the window");

// Fills the factors of a row of weights over places of `count` bits: the weight of a place is
// the product of the factors at its one bits. As halo2's `interleaved_factors` for a point
// `z`, the lowest `lanes_log` bits pick a power of the point and the rest pick the basis's
// weight at the point's power 2^lanes_log. With no such bits it is halo2's `NovelBasis::at`.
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

// A row of weights read place by place.
typedef struct {
  // The row's scale times the factors at the one bits of the place from each bit up.
  gf_t above[OPEN_LOG + 1];
  const gf_t* factors;
  uint32_t bits, at;
} walk_t;

// Starts at place `first` of a row with `bits` factors, times `scale`.
static void walk_start(walk_t* w, const gf_t* factors, uint32_t bits, uint32_t first,
                       gf_t scale) {
  w->factors = factors;
  w->bits = bits;
  w->at = first;
  w->above[bits] = scale;
  for (uint32_t bit = bits; bit-- > 0;) {
    w->above[bit] = first >> bit & 1 ? gf_mul(w->above[bit + 1], factors[bit]) : w->above[bit + 1];
  }
}

// The weight of the place the walk is at, which it leaves for the next.
static gf_t walk_next(walk_t* w) {
  gf_t weight = w->above[0];
  // The next place sets its lowest one bit and clears the bits below.
  uint32_t bit = (uint32_t)__builtin_ctz(++w->at);
  if (bit < w->bits) {
    w->above[bit] = gf_mul(w->above[bit + 1], w->factors[bit]);
    for (uint32_t below = 0; below < bit; below++) {
      w->above[below] = w->above[bit];
    }
  }
  return weight;
}

// Adds to `sums` what pairs of values come to under a row of weights over the pairs: the sum
// of the pairs' first values and that of their second. The values start at pair `first`.
static void row_sums(gf_t sums[2], const gf_t* factors, uint32_t bits, const gf_t* values,
                     uint32_t first, uint32_t pairs) {
  walk_t walk;
  walk_start(&walk, factors, bits, first, GF_ONE);
  for (uint32_t i = 0; i < pairs; i++) {
    gf_t weight = walk_next(&walk);
    sums[0] = gf_add(sums[0], gf_mul(values[2 * i], weight));
    sums[1] = gf_add(sums[1], gf_mul(values[2 * i + 1], weight));
  }
}

// Adds a row times `scale` to weights.
static void row_add(gf_t* weights, const gf_t* factors, uint32_t bits, gf_t scale) {
  walk_t walk;
  walk_start(&walk, factors, bits, 0, scale);
  for (uint32_t i = 0; i < 1u << bits; i++) {
    weights[i] = gf_add(weights[i], walk_next(&walk));
  }
}

// The claim's weight of the message's word `at`, for a reader that goes word by word.
static gf_t data_weight(open_stage_t* s, uint32_t at) {
  if (at < COMMIT_DATA || at >= COMMIT_END) {
    return (gf_t){0, 0};
  }
  return open_weights_at(&s->work.folds.weights, at - COMMIT_DATA, 0);
}

// The weight of a word's place in its fold.
static gf_t fold_weight(const open_stage_t* s, uint32_t at) {
  return s->eq[at & ((1u << s->fold) - 1)];
}

// A `commit_mix_t` for a stage: adds to the window of the pads' folded weights what a word
// that takes a pad gives the pad, its own weight times its scale.
static void pad_weight(void* stage, uint32_t at, uint32_t pad, gf_t scale) {
  open_stage_t* s = stage;
  uint32_t offset = pad - s->first;
  if (at >= COMMIT_DATA && offset < (uint32_t)OPEN_WINDOW << s->fold) {
    gf_t weight = open_weights_at(&s->work.folds.weights, at - COMMIT_DATA, open_weights_run(at));
    weight = gf_mul(gf_mul(scale, weight), fold_weight(s, offset));
    gf_t* entry = &s->held[offset >> s->fold];
    *entry = gf_add(*entry, weight);
  }
}

// A `commit_mix_t` for a stage whose window holds the folded pads: adds to the fold's
// products what a pad comes to under the weight a word gives it, as `pad_weight`.
static void pad_product(void* stage, uint32_t at, uint32_t pad, gf_t scale) {
  open_stage_t* s = stage;
  uint32_t offset = pad - s->first;
  if (at >= COMMIT_DATA && offset < (uint32_t)OPEN_WINDOW << s->fold) {
    gf_t weight = open_weights_at(&s->work.folds.weights, at - COMMIT_DATA, open_weights_run(at));
    weight = gf_mul(gf_mul(scale, weight), fold_weight(s, offset));
    uint32_t entry = offset >> s->fold;
    gf_t* products = s->work.folds.products;
    if ((entry & 1) == 0) {
      products[0] = gf_add(products[0], gf_mul(weight, s->held[entry]));
    }
    gf_t pair = gf_add(s->held[entry], s->held[entry ^ 1]);
    products[1] = gf_add(products[1], gf_mul(weight, pair));
  }
}

// A `commit_put_t` for a stage: adds a part of a word of the message to the window of the
// folded message.
static void window_add(void* stage, uint32_t at, gf_t word) {
  open_stage_t* s = stage;
  uint32_t offset = at - s->first;
  if (offset < (uint32_t)OPEN_WINDOW << s->fold) {
    if (s->fold != 0) {
      word = gf_mul(word, fold_weight(s, offset));
    }
    gf_t* entry = &s->into[offset >> s->fold];
    *entry = gf_add(*entry, word);
  }
}

// Hands `put` the words of a part of the message, and maybe others.
static void write_message(open_stage_t* s, const witness_input_t* input,
                          const commit_seeds_t* seeds, const commit_part_t* part, commit_put_t put,
                          void* to) {
  s->failed |= commit_message_write(seeds, part, put, to);
  // The witness's bits are the data's first words.
  if (part->end > COMMIT_DATA && part->first < COMMIT_DATA + COMMIT_TAIL) {
    s->failed |= commit_message_witness(input, part, put, to);
  }
}

// Takes a value the proof does not carry.
static void absorb(open_stage_t* s, gf_t value) {
  transcript_absorb(&s->stream.transcript, &value, sizeof(value));
}

// Takes a count, in eight bytes.
static void absorb_count(open_stage_t* s, uint32_t count) {
  const uint32_t words[2] = {count};
  transcript_absorb(&s->stream.transcript, words, sizeof(words));
}

void open_stage_start(open_stage_t* s, const trace_claim_t* claim, const uint8_t root[32],
                      const uint8_t mixer[32], const uint8_t values[32],
                      const blake2x_t* salts, const host_data_t* host, const uint8_t key[32]) {
  transcript_t* t = &s->stream.transcript;
  memset(s, 0, sizeof(*s));
  s->host = host;
  s->key = key;
  memcpy(s->root[0], root, 32);
  s->salts = *salts;
  commit_basis_start(&s->basis);
  s->from = claim;
  open_weights_start(&s->work.folds.weights, claim, host, key);
  transcript_start(t, "Halo2 BEEP opening v1");
  transcript_absorb(t, root, 32);
  transcript_absorb(t, COMMIT_FRAME, sizeof(COMMIT_FRAME));
  absorb_count(s, COMMIT_DATA_WORDS);
  transcript_absorb(t, mixer, 32);
  transcript_absorb(t, values, 32);
  transcript_absorb(t, claim->context, 32);
  memcpy(s->pins, values, sizeof(s->pins));
  // The rows that bind the message come first.
  commit_bind_points(s->points, root, mixer);
  for (uint32_t i = 0; i < COMMIT_BIND_SAMPLES; i++) {
    s->work.folds.starts[i] = (uint16_t)(i * OPEN_LOG);
    row_factors(&s->basis, s->work.folds.factors + i * OPEN_LOG, OPEN_LOG, COMMIT_LANES_LOG,
                s->points[i]);
  }
  s->eq[0] = GF_ONE;
  s->phase = PHASE_ABSORB;
}

// The first pass: the transcript takes what the claim's weights follow from and the target, after
// which the claim is the one the folds start from.
static void absorb_pass(open_stage_t* s) {
  open_weights_t* w = &s->work.folds.weights;
  const trace_claim_t* c = w->claim;
  // As halo2's `PackedWeights::absorb`: how many words the witness has, then the point that gives
  // each its weight, the sums that its bits pick, and the masks' weights, each after its length.
  absorb_count(s, COMMIT_MASKS);
  absorb_count(s, TRACE_WORD_LOG);
  for (uint32_t i = 0; i < TRACE_WORD_LOG; i++) {
    absorb(s, c->point[TRACE_LANE_LOG + i]);
  }
  absorb_count(s, TRACE_LANES);
  for (uint32_t i = 0; i < TRACE_LANES; i++) {
    absorb(s, w->map[i]);
  }
  absorb_count(s, COMMIT_MASK_COUNT);
  for (uint32_t i = COMMIT_MASKS; i < COMMIT_DATA_WORDS; i++) {
    absorb(s, open_weights_at(w, i, 0));
  }
  // Nothing made from the weights is sent once one did not come back as it was handed over.
  if (w->lost) {
    s->failed = 1;
    return;
  }
  absorb(s, c->target);
  exchange_grind(&s->stream, OPENING_BATCH_WORK[0]);
  s->scale = exchange_draw(&s->stream);
  s->claim = gf_mul(s->scale, c->target);
  for (uint32_t i = 0; i < COMMIT_BIND_SAMPLES; i++) {
    s->scalars[i] = exchange_draw(&s->stream);
    s->claim = gf_add(s->claim, gf_mul(s->scalars[i], s->pins[i]));
  }
  s->phase++;
}

// The rows of weights before this fold's.
static uint32_t rows_before(const open_stage_t* s) {
  return COMMIT_BIND_SAMPLES + s->fold * OPEN_DEEP;
}

// The claim after a fold whose polynomial has this constant and this coefficient of the
// square, at the fold's challenge: the two give the rest of the polynomial.
static gf_t fold_claim(gf_t claim, const gf_t polynomial[2], gf_t x) {
  gf_t rest = gf_add(claim, gf_mul(gf_add(x, GF_ONE), polynomial[1]));
  return gf_add(polynomial[0], gf_mul(x, rest));
}

// Ends a fold of the first level: writes what the fold's points and its polynomial come to,
// draws the fold's challenge, and folds the claim and the rows of weights.
static void fold_end(open_stage_t* s) {
  uint32_t before = rows_before(s);
  gf_t* scalars = s->scalars;
  gf_t (*sums)[2] = s->work.folds.sums;
  const gf_t* products = s->work.folds.products;
  gf_t polynomial[2] = {gf_mul(s->scale, products[0]), gf_mul(s->scale, products[1])};
  for (uint32_t d = 0; d < OPEN_DEEP; d++) {
    exchange_field(&s->stream, sums[before + d][0]);
    exchange_field(&s->stream, sums[before + d][1]);
  }
  // A row's weight of a pair's first word is its weight of the pair, and of the second that
  // times the factor of the lowest bit.
  for (uint32_t row = 0; row < before; row++) {
    gf_t low = gf_add(s->work.folds.factors[s->work.folds.starts[row]], GF_ONE);
    gf_t both = gf_add(sums[row][0], sums[row][1]);
    polynomial[0] = gf_add(polynomial[0], gf_mul(scalars[row], sums[row][0]));
    polynomial[1] = gf_add(polynomial[1], gf_mul(scalars[row], gf_mul(low, both)));
  }
  exchange_field(&s->stream, polynomial[0]);
  exchange_field(&s->stream, polynomial[1]);
  exchange_grind(&s->stream, OPENING_FOLD_WORK[0]);
  gf_t x = exchange_draw(&s->stream);
  s->failed |= gf_is_zero(x);
  s->claim = fold_claim(s->claim, polynomial, x);
  // A row folds to itself without its lowest factor, times what that factor's line is at x.
  for (uint32_t row = 0; row < before; row++) {
    gf_t low = gf_add(s->work.folds.factors[s->work.folds.starts[row]], GF_ONE);
    scalars[row] = gf_mul(scalars[row], gf_add(GF_ONE, gf_mul(x, low)));
    s->work.folds.starts[row]++;
  }
  s->point[s->fold] = x;
  gf_equality(s->eq, s->point, s->fold + 1);

  // The fold's rows join the weights, each under a challenge.
  exchange_grind(&s->stream, OPENING_BATCH_WORK[0]);
  gf_t gamma = exchange_draw(&s->stream);
  s->claim = gf_mul(s->claim, gamma);
  s->scale = gf_mul(s->scale, gamma);
  for (uint32_t row = 0; row < before; row++) {
    scalars[row] = gf_mul(scalars[row], gamma);
  }
  for (uint32_t d = 0; d < OPEN_DEEP; d++) {
    scalars[before + d] = exchange_draw(&s->stream);
    gf_t value = gf_join(sums[before + d][0], sums[before + d][1], x);
    s->claim = gf_add(s->claim, gf_mul(scalars[before + d], value));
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
  uint32_t windows = pad_windows + (COMMIT_MIXED_WORDS + span - 1) / span;
  gf_t* products = s->work.folds.products;
  if (s->window == 0) {
    // The fold's points, and the rows of weights they give. Each row's factors follow the
    // rows' before it: the earlier folds' rows had a bit more each.
    uint32_t start = COMMIT_BIND_SAMPLES * OPEN_LOG +
                     OPEN_DEEP * (s->fold * (OPEN_LOG - 1) - s->fold * (s->fold - 1) / 2);
    for (uint32_t d = 0; d < OPEN_DEEP; d++) {
      s->work.folds.starts[before + d] = (uint16_t)(start + d * bits);
      s->points[before + d] = exchange_draw(&s->stream);
      row_factors(&s->basis, s->work.folds.factors + start + d * bits, bits,
                  s->fold == 0 ? COMMIT_LANES_LOG - 1 : 0, s->points[before + d]);
    }
    memset(s->work.folds.sums, 0, sizeof(s->work.folds.sums));
    memset(products, 0, sizeof(s->work.folds.products));
  }

  int pads = s->window < pad_windows;
  uint32_t end = pads ? COMMIT_PADS : COMMIT_END;
  s->first = pads ? s->window * span : COMMIT_PADS + (s->window - pad_windows) * span;
  uint32_t entries = (end - s->first) >> s->fold;
  if (entries > OPEN_WINDOW) {
    entries = OPEN_WINDOW;
  }
  memset(s->held, 0, sizeof(s->held));
  s->into = s->held;
  const commit_part_t part = {0, COMMIT_LANES, s->first, s->first + (entries << s->fold)};
  write_message(s, input, seeds, &part, window_add, s);

  // An earlier row's weight of a pair leaves out its lowest factor, which `fold_end` adds.
  for (uint32_t row = 0; row < before + OPEN_DEEP; row++) {
    const gf_t* factors = s->work.folds.factors + s->work.folds.starts[row] + (row < before);
    row_sums(s->work.folds.sums[row], factors, bits, s->held, s->first >> (s->fold + 1),
             entries / 2);
  }
  if (pads) {
    commit_mixer(seeds->mixer, &COMMIT_WHOLE, pad_product, s);
  } else {
    for (uint32_t pair = 0; pair < entries / 2; pair++) {
      gf_t weights[2] = {{0, 0}, {0, 0}};
      for (uint32_t i = 0; i < 2u << s->fold; i++) {
        gf_t weight = data_weight(s, s->first + (pair << (s->fold + 1)) + i);
        if (s->fold != 0) {
          weight = gf_mul(weight, fold_weight(s, i));
        }
        weights[i >> s->fold] = gf_add(weights[i >> s->fold], weight);
      }
      const gf_t* words = s->held + 2 * pair;
      products[0] = gf_add(products[0], gf_mul(words[0], weights[0]));
      products[1] = gf_add(products[1], gf_mul(gf_add(words[0], words[1]),
                                               gf_add(weights[0], weights[1])));
    }
  }
  if (++s->window == windows) {
    // As in `absorb_pass`: a fold's values are not sent over a weight that was lost.
    if (s->work.folds.weights.lost) {
      s->failed = 1;
      return;
    }
    fold_end(s);
    if (s->fold == OPEN_FOLDS) {
      s->phase++;
    }
  }
}

// Makes the message the first level's folds leave, 2^9 words, in place of what the phase
// before held.
static void message_pass(open_stage_t* s, const witness_input_t* input,
                         const commit_seeds_t* seeds) {
  explicit_bzero(&s->work, sizeof(s->work));
  s->first = 0;
  s->into = s->work.second.message;
  write_message(s, input, seeds, &COMMIT_WHOLE, window_add, s);
  s->phase++;
}

// Makes the rows of the second level's code from position `first`, SECOND_ROWS of them, in
// `held`. There is a row for each block of the message, so the one multiplier is one and the
// rows start as the message.
static void second_rows(open_stage_t* s, uint32_t first) {
  memcpy(s->held, s->work.second.message, sizeof(s->held));
  commit_code_end(s->held, &s->basis, first, OPEN_SECOND_BLOCKS_LOG, OPEN_SECOND_LANES);
}

// A pass of the second level's tree. The last writes the root and the values that bind the
// level's message, and does the work that comes before the first level's rows are picked.
static void tree_pass(open_stage_t* s) {
  commit_root_t* tree = &s->work.second.tree;
  if (s->window == 0) {
    commit_root_start(tree, &s->salts, OPEN_SECOND_LANES);
  }
  for (uint32_t i = 0; i < TREE_STEP; i++, s->window++) {
    second_rows(s, s->window * SECOND_ROWS);
    for (uint32_t row = 0; row < SECOND_ROWS; row++) {
      commit_root_row(tree, s->held + row * OPEN_SECOND_LANES);
    }
  }
  if (s->window < SECOND_PASSES) {
    return;
  }
  memcpy(s->root[1], commit_root_end(tree), 32);
  exchange_write(&s->stream, s->root[1], 32);
  for (uint32_t i = 0; i < COMMIT_BIND_SAMPLES; i++) {
    s->pin_points[i] = exchange_draw(&s->stream);
  }
  for (uint32_t i = 0; i < COMMIT_BIND_SAMPLES; i++) {
    gf_t factors[SECOND_LOG];
    gf_t sums[2] = {{0, 0}, {0, 0}};
    row_factors(&s->basis, factors, SECOND_LOG, 0, s->pin_points[i]);
    // The pairs' weights leave out the lowest factor.
    row_sums(sums, factors + 1, SECOND_LOG - 1, s->work.second.message, 0, OPEN_WINDOW / 2);
    s->pins[i] = gf_add(sums[0], gf_mul(sums[1], factors[0]));
    exchange_field(&s->stream, s->pins[i]);
  }
  exchange_grind(&s->stream, OPENING_QUERY_WORK);
  s->phase++;
  s->window = 0;
  s->level = 0;
}

// Draws the rows a level opens: `count` distinct ones, in order, as halo2's `positions`.
static void positions(open_stage_t* s, uint16_t* opened, uint32_t count) {
  for (uint32_t found = 0; found < count;) {
    uint16_t position = (uint16_t)(exchange_draw(&s->stream).lo & ((1u << OPEN_LOG) - 1));
    uint32_t at = 0;
    while (at < found && opened[at] < position) {
      at++;
    }
    if (at < found && opened[at] == position) {
      continue;
    }
    memmove(opened + at + 1, opened + at, (found - at) * sizeof(*opened));
    opened[at] = position;
    found++;
  }
}

// The tree of the level whose rows are being opened, and the rows.
static commit_root_t* level_tree(open_stage_t* s) {
  return s->level == 0 ? &s->rows.tree : &s->work.second.tree;
}
static const uint16_t* level_opened(const open_stage_t* s) {
  return s->level == 0 ? s->rows.opened : s->work.second.opened;
}

// Whether the next row to write is among the `rows` from position `first`.
static int row_due(const open_stage_t* s, uint32_t first, uint32_t rows) {
  return s->emitted < OPENING_QUERIES[s->level] && level_opened(s)[s->emitted] < first + rows;
}

// Ends a second run of a level's tree: the root must be the one the proof has.
static void rows_end(open_stage_t* s) {
  commit_root_t* tree = level_tree(s);
  s->failed |= os_secure_memcmp(commit_root_end(tree), s->root[s->level], 32) != 0;
  s->failed |= tree->lost;
  s->count = commit_root_siblings(level_opened(s), OPENING_QUERIES[s->level]);
  s->phase++;
  s->window = 0;
}

// A pass of the first tree's second run: some lanes of a run of the code's rows, as the commit
// stage makes them. The host takes those of the rows that the level opens, and the hashes beside
// the paths.
static void rows_pass(open_stage_t* s, const witness_input_t* input,
                      const commit_seeds_t* seeds) {
  commit_rows_t* code = &s->rows.code;
  commit_root_t* tree = &s->rows.tree;
  if (s->window == 0) {
    explicit_bzero(&s->rows, sizeof(s->rows));
    positions(s, s->rows.opened, OPENING_QUERIES[0]);
    commit_root_start(tree, NULL, 0);
    commit_root_open(tree, s->rows.opened, OPENING_QUERIES[0], s->host, s->key, 0);
  }
  commit_leaves_start(code, &s->basis, s->window);
  write_message(s, input, seeds, &code->part, commit_rows_add, code);
  // The host is handed rows below, which only the message's pads hide: none after a writer that
  // failed. In the compiled app that covers a skipped call of the writer too: its result is then
  // its first argument, which is not zero. `hinoki-probe skips` checks that in the machine code.
  if (s->failed) {
    return;
  }
  commit_rows_end(code);
  for (uint32_t i = 0; i < OPENING_QUERIES[0]; i++) {
    uint32_t row = s->rows.opened[i] - code->first, lanes = code->part.lanes;
    if (row < 1 << COMMIT_ROWS_LOG) {
      gf_t record[COMMIT_ROWS_LANES] = {{0, 0}};
      memcpy(record, code->rows + row * lanes, lanes * sizeof(gf_t));
      s->failed |= host_record_put(s->host, s->key, HOST_OPENED,
                                   i * COMMIT_LEAVES_PARTS + s->window % COMMIT_LEAVES_PARTS,
                                   record, sizeof(record));
    }
  }
  commit_leaves_end(code, tree);
  if (++s->window == COMMIT_LEAVES_PASSES) {
    rows_end(s);
  }
}

// Writes the next row that the first level opens, which the host has kept.
static void opened_pass(open_stage_t* s) {
  gf_t folded = {0, 0};
  for (uint32_t part = 0, lane = 0; part < COMMIT_LEAVES_PARTS; part++) {
    gf_t record[COMMIT_ROWS_LANES];
    if (host_record_get(s->host, s->key, HOST_OPENED, s->window * COMMIT_LEAVES_PARTS + part,
                        record, sizeof(record)) != 0) {
      s->failed = 1;
      return;
    }
    for (uint32_t i = 0; i < commit_leaves_lanes(part); i++, lane++) {
      exchange_field(&s->stream, record[i]);
      folded = gf_add(folded, gf_mul(record[i], s->eq[lane]));
    }
  }
  s->rows.folded[s->window] = folded;
  if (++s->window == OPENING_QUERIES[0]) {
    s->phase++;
    s->window = 0;
  }
}

// Writes the next hashes beside the opened rows' paths, which the host has kept.
static void siblings_pass(open_stage_t* s) {
  uint32_t first = s->level == 0 ? 0 : SECOND_SIBLINGS;
  for (uint32_t i = 0; i < STEP && s->window < s->count; i++, s->window++) {
    uint8_t hash[32];
    if (host_record_get(s->host, s->key, HOST_SIBLINGS, first + s->window, hash, 32) != 0) {
      s->failed = 1;
      return;
    }
    exchange_write(&s->stream, hash, 32);
  }
  if (s->window == s->count) {
    s->phase++;
    s->window = 0;
  }
}

// Writes the next salts of the second tree's opened rows.
static void salts_pass(open_stage_t* s) {
  uint32_t count = OPENING_QUERIES[1];
  for (uint32_t i = 0; i < STEP && s->window < count; i++, s->window++) {
    uint8_t salt[32];
    commit_root_salt(&s->work.second.tree, s->work.second.opened[s->window], salt);
    exchange_write(&s->stream, salt, 32);
  }
  if (s->window == count) {
    s->phase++;
    s->window = 0;
  }
}

// Joins the first level's opened rows and the second level's binding to the claim and the
// weights, each under a challenge. The weights are only these until `weights_pass`.
static void batch_pass(open_stage_t* s) {
  gf_t factors[SECOND_LOG];
  exchange_grind(&s->stream, OPENING_BATCH_WORK[1]);
  gf_t gamma = exchange_draw(&s->stream);
  s->claim = gf_mul(s->claim, gamma);
  s->scale = gf_mul(s->scale, gamma);
  for (uint32_t row = 0; row < OPEN_ROWS; row++) {
    s->scalars[row] = gf_mul(s->scalars[row], gamma);
  }
  memset(s->held, 0, sizeof(s->held));
  for (uint32_t i = 0; i < (uint32_t)COMMIT_BIND_SAMPLES + OPENING_QUERIES[0]; i++) {
    // An opened row's weights are the basis's at the row's position.
    int pin = i < COMMIT_BIND_SAMPLES;
    gf_t point = {pin ? 0 : s->rows.opened[i - COMMIT_BIND_SAMPLES], 0};
    gf_t value = pin ? s->pins[i] : s->rows.folded[i - COMMIT_BIND_SAMPLES];
    gf_t scale = exchange_draw(&s->stream);
    s->claim = gf_add(s->claim, gf_mul(scale, value));
    row_factors(&s->basis, factors, SECOND_LOG, 0, pin ? s->pin_points[i] : point);
    row_add(s->held, factors, SECOND_LOG, scale);
  }
  s->phase++;
}

// Adds the weights the first level's folds leave, 2^9 of them: the claim's, folded, and every row.
// They wait until the opened rows are done with, which need their room.
static void weights_pass(open_stage_t* s, const commit_seeds_t* seeds) {
  explicit_bzero(&s->work, sizeof(s->work));
  open_weights_start(&s->work.folds.weights, s->from, s->host, s->key);
  // The claim's weights take the scale with their places' in a fold.
  for (uint32_t i = 0; i < 1u << OPEN_FOLDS; i++) {
    s->eq[i] = gf_mul(s->eq[i], s->scale);
  }
  s->first = 0;
  commit_mixer(seeds->mixer, &COMMIT_WHOLE, pad_weight, s);
  for (uint32_t at = COMMIT_DATA; at < COMMIT_END; at++) {
    gf_t* entry = &s->held[at >> OPEN_FOLDS];
    *entry = gf_add(*entry, gf_mul(data_weight(s, at), fold_weight(s, at)));
  }
  gf_equality(s->eq, s->point, OPEN_FOLDS);
  for (uint32_t row = 0; row < OPEN_ROWS; row++) {
    // As `open_stage_start` and `fold_pass` made its factors. A fold took the lowest of them.
    gf_t factors[OPEN_LOG];
    uint32_t bits = OPEN_LOG, lanes_log = COMMIT_LANES_LOG;
    if (row >= COMMIT_BIND_SAMPLES) {
      uint32_t fold = (row - COMMIT_BIND_SAMPLES) / OPEN_DEEP;
      bits = OPEN_LOG - 1 - fold;
      lanes_log = fold == 0 ? COMMIT_LANES_LOG - 1 : 0;
    }
    row_factors(&s->basis, factors, bits, lanes_log, s->points[row]);
    row_add(s->held, factors + bits - SECOND_LOG, SECOND_LOG, s->scalars[row]);
  }
  s->failed |= s->work.folds.weights.lost;
  s->phase++;
}

// A fold of the second level, on the message and the weights where they are.
static void second_pass(open_stage_t* s) {
  uint32_t log = SECOND_LOG - 1 - s->window;  // Of the pairs.
  gf_t* message = s->work.second.message;
  gf_t factors[OPEN_DEEP][SECOND_LOG - 1];
  gf_t sums[OPEN_DEEP][2];
  gf_t polynomial[2] = {{0, 0}, {0, 0}};
  memset(sums, 0, sizeof(sums));
  for (uint32_t d = 0; d < OPEN_DEEP; d++) {
    row_factors(&s->basis, factors[d], log, 0, exchange_draw(&s->stream));
    row_sums(sums[d], factors[d], log, message, 0, 1u << log);
  }
  for (uint32_t pair = 0; pair < 1u << log; pair++) {
    const gf_t* words = message + 2 * pair;
    const gf_t* weights = s->held + 2 * pair;
    polynomial[0] = gf_add(polynomial[0], gf_mul(words[0], weights[0]));
    polynomial[1] = gf_add(polynomial[1], gf_mul(gf_add(words[0], words[1]),
                                                 gf_add(weights[0], weights[1])));
  }
  for (uint32_t d = 0; d < OPEN_DEEP; d++) {
    exchange_field(&s->stream, sums[d][0]);
    exchange_field(&s->stream, sums[d][1]);
  }
  exchange_field(&s->stream, polynomial[0]);
  exchange_field(&s->stream, polynomial[1]);
  exchange_grind(&s->stream, OPENING_FOLD_WORK[1]);
  gf_t x = exchange_draw(&s->stream);
  s->claim = fold_claim(s->claim, polynomial, x);
  exchange_grind(&s->stream, OPENING_BATCH_WORK[1]);
  gf_t gamma = exchange_draw(&s->stream);
  s->claim = gf_mul(s->claim, gamma);
  for (uint32_t i = 0; i < 1u << log; i++) {
    message[i] = gf_join(message[2 * i], message[2 * i + 1], x);
    s->held[i] = gf_mul(gf_join(s->held[2 * i], s->held[2 * i + 1], x), gamma);
  }
  for (uint32_t d = 0; d < OPEN_DEEP; d++) {
    gf_t scale = exchange_draw(&s->stream);
    s->claim = gf_add(s->claim, gf_mul(scale, gf_join(sums[d][0], sums[d][1], x)));
    row_add(s->held, factors[d], log, scale);
  }
  s->second[s->window] = x;
  if (++s->window == OPEN_SECOND_FOLDS) {
    s->phase++;
    s->window = 0;
  }
  explicit_bzero(sums, sizeof(sums));
}

// Writes the next words of the message the second level's folds leave, but for the zeros at its
// end.
//
// Before the first, the message under the weights must be the claim. That fails when a sum of
// this stage was worked out wrong. With the message a host could then solve for how far off the
// sum was, which follows from secrets.
static void final_pass(open_stage_t* s) {
  enum { WORDS = COMMIT_END / COMMIT_FINAL_LANES, WORDS_STEP = OPEN_STAGE_OUT / sizeof(gf_t) };
  const gf_t* message = s->work.second.message;
  if (s->window == 0) {
    gf_t sum = s->claim;
    for (uint32_t i = 0; i < WORDS; i++) {
      sum = gf_add(sum, gf_mul(message[i], s->held[i]));
    }
    if (!gf_is_zero(sum)) {
      s->failed = 1;
      return;
    }
  }
  for (uint32_t i = 0; i < WORDS_STEP && s->window < WORDS; i++, s->window++) {
    exchange_field(&s->stream, message[s->window]);
  }
  if (s->window == WORDS) {
    s->phase++;
    s->window = 0;
  }
}

// A pass of the second tree's second run: its rows until one that the level opens, which the
// pass writes, but for the word the folded message gives a verifier.
static void second_rows_pass(open_stage_t* s) {
  commit_root_t* tree = &s->work.second.tree;
  uint16_t* opened = s->work.second.opened;
  if (s->window == 0 && !s->pending) {
    s->level = 1;
    exchange_grind(&s->stream, OPENING_QUERY_WORK);
    positions(s, opened, OPENING_QUERIES[1]);
    commit_root_start(tree, &s->salts, OPEN_SECOND_LANES);
    commit_root_open(tree, opened, OPENING_QUERIES[1], s->host, s->key, SECOND_SIBLINGS);
    s->emitted = 0;
  }
  for (uint32_t i = 0; i < TREE_STEP && s->window < SECOND_PASSES; i++) {
    uint32_t first = s->window * SECOND_ROWS;
    if (!s->pending) {
      second_rows(s, first);
      for (uint32_t row = 0; row < SECOND_ROWS; row++) {
        commit_root_row(tree, s->held + row * OPEN_SECOND_LANES);
      }
      s->pending = 1;
    }
    if (row_due(s, first, SECOND_ROWS)) {
      // A verifier works out the first lane whose weight under the folds is not zero.
      gf_t weights[OPEN_SECOND_LANES];
      const gf_t* row = s->held + (opened[s->emitted++] - first) * OPEN_SECOND_LANES;
      uint32_t omitted = 0;
      gf_equality(weights, s->second, OPEN_SECOND_FOLDS);
      while (omitted < OPEN_SECOND_LANES - 1 && gf_is_zero(weights[omitted])) {
        omitted++;
      }
      for (uint32_t lane = 0; lane < OPEN_SECOND_LANES; lane++) {
        if (lane != omitted) {
          memcpy(s->stream.out, &row[lane], sizeof(gf_t));
          s->stream.out += sizeof(gf_t);
          s->stream.length += sizeof(gf_t);
        }
        absorb(s, row[lane]);
      }
      return;
    }
    s->pending = 0;
    s->window++;
  }
  if (s->window == SECOND_PASSES) {
    rows_end(s);
  }
}

stage_result_t open_stage_pass(open_stage_t* s, const witness_input_t* input,
                               const commit_seeds_t* seeds, uint8_t out[OPEN_STAGE_OUT],
                               uint32_t* length) {
  s->stream.out = out;
  s->stream.length = 0;
  switch (s->phase) {
    case PHASE_ABSORB:
      absorb_pass(s);
      break;
    case PHASE_FOLD:
      fold_pass(s, input, seeds);
      break;
    case PHASE_WEIGHTS:
      weights_pass(s, seeds);
      break;
    case PHASE_MESSAGE:
    case PHASE_BATCH_MESSAGE:
    case PHASE_FINAL_MESSAGE:
      message_pass(s, input, seeds);
      break;
    case PHASE_TREE:
      tree_pass(s);
      break;
    case PHASE_ROWS:
      rows_pass(s, input, seeds);
      break;
    case PHASE_OPENED:
      opened_pass(s);
      break;
    case PHASE_SIBLINGS:
    case PHASE_SECOND_SIBLINGS:
      siblings_pass(s);
      break;
    case PHASE_SECOND_SALTS:
      salts_pass(s);
      break;
    case PHASE_BATCH:
      batch_pass(s);
      break;
    case PHASE_SECOND:
      second_pass(s);
      break;
    case PHASE_FINAL:
      final_pass(s);
      break;
    case PHASE_SECOND_ROWS:
      second_rows_pass(s);
      break;
    default:
      s->failed = 1;
      break;
  }
  *length = s->stream.length;
  if (s->failed) {
    explicit_bzero(s, sizeof(*s));
    return STAGE_FAILED;
  }
  return s->phase == PHASE_DONE ? STAGE_DONE : STAGE_MORE;
}

uint32_t open_stage_at(const open_stage_t* s) {
  // A pass that writes a row and has another due stays at its window.
  uint32_t row = s->pending ? s->emitted : 0;
  return s->phase << 26 | s->fold << 22 | s->window << 10 | row;
}
