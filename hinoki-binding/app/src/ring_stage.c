#include "ring_stage.h"

#include <string.h>

#include "bindings.h"
#include "blake3_chunk.h"
#include "os_utils.h"
#include "witness_bits.h"

enum {
  QUARTER = 1 << RING_QUARTER_LOG,
  LAST_SWEEP = RING_SWEEPS - 1,
};

// A sweep's digest of the host's weights (slot_digest_t) adds each weight once, by its place,
// so a place read twice would let both reads be changed and the digest stay as it was. No place
// may lie in two windows or in both runs of slots, at any level: the windows start at multiples
// of the largest place, and the two runs lie in different ones.
_Static_assert(4 * LAST_SWEEP <= RING_QUARTER_LOG && PROJECT_REST % QUARTER == 0 &&
                   RING_SPLIT % QUARTER == 0 && RING_LAST % QUARTER == 0,
               "a place of the folded weights in two windows");
_Static_assert((PROJECT_WORDS_END - 1) >> (4 * LAST_SWEEP) < PROJECT_REST >> (4 * LAST_SWEEP),
               "a place of the folded weights in both runs of slots");

static const gf_t ZERO = {0, 0};

// Whether the window holds the bit at `address`.
static int holds(const ring_stage_t* s, uint32_t address) {
  if (s->band) {
    return address < BITZ_COLUMNS << RING_ROWS_LOG &&
           (address >> RING_QUARTER_LOG & 3) == s->start;
  }
  return address >= s->start && address < s->end;
}

// Where the window holds the bit at `address`. A block of rows that a sweep sums by is a run
// of the window's bits.
static uint32_t place(const ring_stage_t* s, uint32_t address) {
  return s->band ? address >> RING_ROWS_LOG << RING_QUARTER_LOG | (address & (QUARTER - 1))
                 : address - s->start;
}

// The window's bit at place `at`.
static uint64_t bit_at(const ring_stage_t* s, uint32_t at) {
  return s->area.window[at / 64] >> (at % 64) & 1;
}

// A `hash_bits_put_t` for the window: keeps the bits of a run that fall in it. Which do
// depends on the run's address alone.
static void keep(void* to, uint32_t address, uint64_t bits, uint32_t count) {
  ring_stage_t* s = to;
  while (count > 0) {
    // The run's part in one quarter, which the window holds whole or not at all.
    uint32_t take = QUARTER - (address & (QUARTER - 1));
    take = take < count ? take : count;
    if (holds(s, address)) {
      uint32_t at = place(s, address);
      uint64_t part = take < 64 ? bits & (((uint64_t)1 << take) - 1) : bits;
      s->area.window[at / 64] |= part << (at % 64);
      if (at % 64 + take > 64) {
        s->area.window[at / 64 + 1] |= part >> (64 - at % 64);
      }
    }
    address += take;
    count -= take;
    bits = take < 64 ? bits >> take : 0;
  }
}

// The window's 16^`level` bits from place `at` on, folded at the rounds the sweeps before
// this one bound. No branch or address follows a bit.
static gf_t fold(const ring_stage_t* s, uint32_t at, uint32_t level) {
  gf_t sum = ZERO;
  if (level == 1) {
    uint64_t bits = s->area.window[at / 64] >> (at % 64);
    for (uint32_t i = 0; i < 16; i++) {
      sum = gf_add(sum, gf_keep(s->eq[0][i], bits >> i & 1));
    }
    return sum;
  }
  for (uint32_t i = 0; i < 16; i++) {
    gf_t part = fold(s, at + (i << (4 * level - 4)), level - 1);
    sum = gf_add(sum, gf_mul(s->eq[level - 1][i], part));
  }
  return sum;
}

// Ends a run's block: adds to the sweep's table the block's weights by place times its bits
// by place.
static void take(ring_stage_t* s, ring_run_t* r) {
  if (r->scaled) {
    for (uint32_t i = 0; i < 16; i++) {
      r->sums[i] = gf_mul(r->sums[i], s->claim.beta);
    }
  }
  if (s->sweep == LAST_SWEEP) {
    // The block is a column, and the places are its quarters.
    for (uint32_t quarter = 0; quarter < 4; quarter++) {
      gf_t (*weights)[4] = s->table.held.weights;
      if (!r->rows) {
        uint32_t column = r->last >> RING_ROWS_LOG;
        weights[column][quarter] = gf_add(weights[column][quarter], r->sums[quarter]);
        continue;
      }
      for (uint32_t column = 0; column < BITZ_COLUMNS; column++) {
        gf_t weight = gf_mul(s->columns[column], r->sums[quarter]);
        weights[column][quarter] = gf_add(weights[column][quarter], weight);
      }
    }
  } else {
    uint32_t shift = 4 * s->sweep;
    uint32_t first = r->last >> (shift + 4) << (shift + 4);
    for (uint32_t c = 0; c < 16; c++) {
      // The bits at place `c`: one bit in the first sweep, and then a run of rows folded. A
      // row's weight counts in every column of the band, each times the column's weight.
      gf_t value = ZERO;
      uint64_t bit = 0;
      if (r->rows) {
        for (uint32_t column = 0; column < BITZ_COLUMNS; column++) {
          uint32_t at = place(s, column << RING_ROWS_LOG | first) + (c << shift);
          gf_t part = s->sweep == 0 ? gf_keep(s->columns[column], bit_at(s, at))
                                    : gf_mul(s->columns[column], fold(s, at, s->sweep));
          value = gf_add(value, part);
        }
      } else if (s->sweep == 0) {
        bit = bit_at(s, place(s, first) + c);
      } else {
        value = fold(s, place(s, first) + (c << shift), s->sweep);
      }
      for (uint32_t b = 0; b < 16; b++) {
        gf_t term = s->sweep == 0 && !r->rows ? gf_keep(r->sums[b], bit) : gf_mul(r->sums[b], value);
        s->table.sums[b][c] = gf_add(s->table.sums[b][c], term);
      }
    }
  }
  memset(r->sums, 0, sizeof(r->sums));
}

// Carries up the sums of the run's groups that `next` is not in, and ends its block if `next`
// is not in it either.
static void close(ring_stage_t* s, ring_run_t* r, uint32_t next) {
  if (!r->live) {
    return;
  }
  for (uint32_t level = 0; level < s->sweep; level++) {
    uint32_t shift = 4 * level + 4;
    if (r->last >> shift == next >> shift) {
      return;
    }
    gf_t part = r->parts[level];
    uint32_t digit = r->last >> shift & 15;
    r->parts[level] = ZERO;
    if (level + 1 < s->sweep) {
      r->parts[level + 1] = gf_add(r->parts[level + 1], gf_mul(part, s->eq[level + 1][digit]));
    } else {
      // The last sweep's places are a column's four quarters.
      digit &= s->sweep == LAST_SWEEP ? 3 : 15;
      r->sums[digit] = gf_add(r->sums[digit], part);
    }
  }
  uint32_t block = s->sweep == LAST_SWEEP ? RING_ROWS_LOG : 4 * s->sweep + 4;
  if (r->last >> block != next >> block) {
    take(s, r);
  }
}

// Takes the weight of an address the window holds. A run is right in any order, and cheapest
// in the order of its addresses.
static void add(ring_stage_t* s, ring_run_t* r, uint32_t address, gf_t weight) {
  close(s, r, address);
  r->last = address;
  r->live = 1;
  if (s->sweep == 0) {
    r->sums[address & 15] = gf_add(r->sums[address & 15], weight);
  } else {
    r->parts[0] = gf_add(r->parts[0], gf_mul(weight, s->eq[0][address & 15]));
  }
}

// Starts a run.
static ring_run_t* run(ring_stage_t* s, uint32_t index, uint32_t rows, uint32_t scaled) {
  ring_run_t* r = &s->runs[index];
  memset(r, 0, sizeof(*r));
  r->rows = rows;
  r->scaled = scaled;
  return r;
}

// Ends a run.
static void finish(ring_stage_t* s, ring_run_t* r) {
  close(s, r, ~r->last);
  r->live = 0;
}

// The first reduction's weights of the band's rows, as the prover's `factored_row_claim`:
// the row's weight at the reduction's point, times each fold's weight and its image less one.
static void rows(ring_stage_t* s) {
  ring_run_t* r = run(s, 0, 1, 0);
  gf_t scale = gf_add(GF_ONE, s->bitz->branch);
  const gf_t folds[2] = {gf_mul(s->folds[0], scale), gf_mul(s->folds[1], scale)};
  for (uint32_t row = s->start << RING_QUARTER_LOG; row < (s->start + 1) << RING_QUARTER_LOG; row++) {
    uint64_t weight[2];
    bitz_row_weight(s->rows, row, weight);
    gf_t sum = gf_mul(folds[0], gf_add(gf_power(weight[0]), GF_ONE));
    sum = gf_add(sum, gf_mul(folds[1], gf_add(gf_power(weight[1]), GF_ONE)));
    add(s, r, row, gf_mul(sum, gf_chunks_weight(s->tails, 4, row)));
  }
  finish(s, r);
}

// The hash circuit's weights of the slots from `first` to `end` that there are, which the
// host has, folded at the sweeps before: one for each run of 16^sweep addresses, the runs of
// the word additions' slots and then the rest's. They count toward the sweep's digest.
static void slots(ring_stage_t* s, const host_data_t* host, uint32_t first, uint32_t end) {
  uint32_t rest = first >= PROJECT_REST;
  uint32_t low = rest ? PROJECT_REST : PROJECT_FIRST;
  uint32_t high = rest ? PROJECT_END : PROJECT_WORDS_END;
  first = first < low ? low : first;
  end = end > high ? high : end;
  if (first >= end) {
    return;
  }
  uint32_t shift = 4 * s->sweep;
  uint32_t words = ((PROJECT_WORDS_END - 1) >> shift) - (PROJECT_FIRST >> shift) + 1;
  uint32_t block = s->sweep == LAST_SWEEP ? RING_ROWS_LOG : shift + 4;
  ring_run_t* r = run(s, 0, 0, 1);
  first >>= shift;
  end = ((end - 1) >> shift) + 1;
  host_weights_start(&s->weights, HOST_SLOTS, first - (low >> shift) + (rest ? words : 0), end - first);
  for (uint32_t place = first; place < end; place++) {
    gf_t weight = host_weights_next(&s->weights, host, &s->failed);
    uint32_t address = place << shift;
    slot_digest_add(&s->digest, place, weight);
    // A folded weight is a whole place of its block: a quarter of a column in the last sweep.
    if (r->live && r->last >> block != address >> block) {
      take(s, r);
    }
    r->last = address;
    r->live = 1;
    uint32_t digit = place & (s->sweep == LAST_SWEEP ? 3 : 15);
    r->sums[digit] = gf_add(r->sums[digit], weight);
  }
  finish(s, r);
}

// The equalities' weights: each bit's counts at its slot and at its cell.
static void bindings(ring_stage_t* s) {
  ring_run_t* runs[2] = {run(s, 0, 0, 1), run(s, 1, 0, 1)};
  blake3_chunk_t mode;
  gf_t block[4];
  uint32_t bit = 0, held = UINT32_MAX;
  blake3_chunk_keyed(&mode, s->project->seed);
  for (uint32_t i = 0; i < BINDING_RUNS; i++) {
    const binding_run_t* b = &BINDINGS[i];
    for (uint32_t j = 0; j < (uint32_t)b->width * b->count; j++, bit++) {
      const uint32_t addresses[2] = {
          b->slots + j, b->cells + (uint32_t)((int32_t)(j / b->width) * b->step) + j % b->width};
      for (uint32_t side = 0; side < (b->constant ? 1u : 2u); side++) {
        if (!holds(s, addresses[side])) {
          continue;
        }
        // The weights are a stream under the seed, four to a block of it.
        if (held != bit / 4) {
          held = bit / 4;
          blake3_chunk_output(&mode, NULL, 0, 64 * (uint64_t)held, (uint8_t*)block, sizeof(block));
        }
        add(s, runs[side], addresses[side], block[bit % 4]);
      }
    }
  }
  finish(s, runs[0]);
  finish(s, runs[1]);
}

// The pads' weights, as the prover's `project_factor`: a leaf over a pad bit counts its lane's
// weight, its row's, and its image less one.
static void leaves(ring_stage_t* s) {
  ring_run_t* r = run(s, 0, 0, 0);
  const gf_t blocks[2] = {gf_add(GF_ONE, s->bitz->branch), s->bitz->branch};
  for (uint32_t tree = 0; tree < BITZ_TREES; tree++) {
    // The checks' trees are lanes of the third fold, and the folds' are in the second block.
    uint32_t lane = tree < BITZ_CHECKS ? 2 * BITZ_COLUMNS + tree : 64 + tree - BITZ_CHECKS;
    gf_t scale = gf_mul(gf_mul(s->columns[lane & 15], s->folds[lane >> 4 & 3]), blocks[lane >> 6]);
    for (uint32_t index = 0; index < bitz_leaves(tree); index++) {
      uint32_t at;
      gf_t image = bitz_leaf_image(&s->bitz->checks, &s->area.last.pads, s->bits, tree, index, &at);
      if (at == BITZ_PAD_BITS) {
        continue;
      }
      gf_t weight = gf_mul(scale, gf_chunks_weight(s->tails, 4, index));
      add(s, r, RING_PADS + at, gf_mul(weight, gf_add(image, GF_ONE)));
    }
  }
  finish(s, r);
}

// Sends a round's two values under their masks, draws its challenge and moves the target on,
// as the prover's `message_round`.
static gf_t round_send(ring_stage_t* s, const commit_seeds_t* seeds, uint32_t round, gf_t endpoint,
                       gf_t quadratic) {
  gf_t low = exchange_masked(&s->stream, seeds, RING_MASKS + 2 * round, endpoint);
  gf_t high = exchange_masked(&s->stream, seeds, RING_MASKS + 2 * round + 1, quadratic);
  gf_t x = exchange_scalar(&s->stream);
  gf_t inner = gf_add(s->claim.target, gf_mul(gf_add(x, GF_ONE), high));
  s->claim.target = gf_add(low, gf_mul(x, inner));
  s->claim.point[round] = x;
  return x;
}

// The four rounds a sweep's table gives, as the prover's first four.
static void table_rounds(ring_stage_t* s, const commit_seeds_t* seeds) {
  const gf_t* point = s->claim.point + 4 * s->sweep;
  for (uint32_t j = 0; j < 4; j++) {
    gf_t eq[8];
    gf_t endpoint = ZERO, quadratic = ZERO;
    uint32_t bound = (1u << j) - 1;
    gf_equality(eq, point, j);
    for (uint32_t b = 0; b < 16; b++) {
      for (uint32_t c = 0; c < 16; c++) {
        if (b >> (j + 1) != c >> (j + 1)) {
          continue;
        }
        gf_t term = gf_mul(gf_mul(eq[b & bound], eq[c & bound]), s->table.sums[b][c]);
        quadratic = gf_add(quadratic, term);
        if (((b | c) >> j & 1) == 0) {
          endpoint = gf_add(endpoint, term);
        }
      }
    }
    round_send(s, seeds, 4 * s->sweep + j, endpoint, quadratic);
  }
  gf_equality(s->eq[s->sweep], point, 4);
}

// A round over `count` values and their weights, as the prover's `round` and `bind`: sends
// it and folds both by its challenge. The values are `step` entries apart, and so are the
// weights. One past the count is zero.
static void fold_round(ring_stage_t* s, const commit_seeds_t* seeds, uint32_t round, gf_t* weights,
                       gf_t* values, uint32_t count, uint32_t step) {
  gf_t endpoint = ZERO, quadratic = ZERO;
  for (uint32_t pass = 0; pass < 2; pass++) {
    gf_t x = pass == 0 ? ZERO : round_send(s, seeds, round, endpoint, quadratic);
    for (uint32_t i = 0; i < count; i += 2) {
      gf_t* w = &weights[i * step];
      gf_t* v = &values[i * step];
      gf_t w1 = i + 1 < count ? w[step] : ZERO, v1 = i + 1 < count ? v[step] : ZERO;
      if (pass == 0) {
        endpoint = gf_add(endpoint, gf_mul(*v, *w));
        quadratic = gf_add(quadratic, gf_mul(gf_add(*v, v1), gf_add(*w, w1)));
      } else {
        weights[i / 2 * step] = gf_join(*w, w1, x);
        values[i / 2 * step] = gf_join(*v, v1, x);
      }
    }
  }
}

// The rounds after the last sweep: the rows' last two, then the columns'.
static void held_rounds(ring_stage_t* s, const commit_seeds_t* seeds) {
  gf_t (*weights)[4] = s->table.held.weights;
  gf_t (*values)[4] = s->table.held.values;
  uint32_t round = 4 * LAST_SWEEP;
  // Each column's quarters, then its halves, summed over the columns.
  for (uint32_t size = 4; size > 1; size /= 2, round++) {
    gf_t endpoint = ZERO, quadratic = ZERO;
    for (uint32_t column = 0; column < RING_HELD; column++) {
      for (uint32_t i = 0; i < size; i += 2) {
        const gf_t* w = &weights[column][i];
        const gf_t* v = &values[column][i];
        endpoint = gf_add(endpoint, gf_mul(v[0], w[0]));
        quadratic = gf_add(quadratic, gf_mul(gf_add(v[0], v[1]), gf_add(w[0], w[1])));
      }
    }
    gf_t x = round_send(s, seeds, round, endpoint, quadratic);
    for (uint32_t column = 0; column < RING_HELD; column++) {
      for (uint32_t i = 0; i < size; i += 2) {
        weights[column][i / 2] = gf_join(weights[column][i], weights[column][i + 1], x);
        values[column][i / 2] = gf_join(values[column][i], values[column][i + 1], x);
      }
    }
  }
  // The columns: 64 of them, of which the first RING_HELD hold anything.
  for (uint32_t count = RING_HELD; round < RING_ROUNDS; count = (count + 1) / 2, round++) {
    fold_round(s, seeds, round, weights[0], values[0], count, 4);
  }
  s->claim.weight = weights[0][0];
}

void ring_stage_start(ring_stage_t* s, const transcript_t* opening, const gate_claim_t* gates,
                      const bit_claim_t* bits, const bitz_claim_t* bitz,
                      const project_claim_t* project) {
  memset(s, 0, sizeof(*s));
  exchange_resume(&s->stream, opening);
  s->stream.mask = RING_MASKS;
  s->gates = gates;
  s->bits = bits;
  s->bitz = bitz;
  s->project = project;
  s->expected = project->digest;
  slot_digest_start(&s->digest, project->key, 0);
  // The prover's `batch`: one claim, the first reduction's and beta times the hash circuit's.
  transcript_absorb(&s->stream.transcript, &bitz->target, sizeof(gf_t));
  transcript_absorb(&s->stream.transcript, &project->target, sizeof(gf_t));
  transcript_sample(&s->stream.transcript, &s->claim.beta, sizeof(gf_t));
  s->claim.target = gf_add(bitz->target, gf_mul(s->claim.beta, project->target));

  bitz_rows_fill(s->rows, bits);
  gf_chunks_fill(s->tails, bitz->point + BITZ_LANE_LOG, BITZ_ROWS_LOG);
  // The first 16 columns have zeros in their two high bits.
  gf_t high = gf_mul(gf_add(GF_ONE, bitz->point[4]), gf_add(GF_ONE, bitz->point[5]));
  gf_equality(s->columns, bitz->point, 4);
  for (uint32_t i = 0; i < BITZ_COLUMNS; i++) {
    s->columns[i] = gf_mul(s->columns[i], high);
  }
  gf_equality(s->folds, bitz->point + 6, 2);
}

// Whether the host's weights read in this sweep are not the ones their digest must be of.
static int digest_differs(const ring_stage_t* s) {
  return !gf_is_zero(gf_add(slot_digest_value(&s->digest), s->expected));
}

ring_stage_result_t ring_stage_pass(ring_stage_t* s, const witness_input_t* input,
                                    const commit_seeds_t* seeds, const host_data_t* host,
                                    uint8_t out[RING_STAGE_OUT], uint32_t* length) {
  static const uint32_t TAILS[RING_TAILS + 1] = {PROJECT_REST, RING_SPLIT, RING_LAST,
                                                 RING_LAST + RING_LAST_BITS};
  uint32_t window = s->pass % RING_WINDOWS;
  int last = window == RING_WINDOWS - 1;
  s->stream.out = out;
  s->stream.length = 0;
  s->band = window < RING_BANDS;
  s->start = s->band ? window : TAILS[window - RING_BANDS];
  s->end = s->band ? 0 : TAILS[window - RING_BANDS + 1];
  memset(&s->area, 0, sizeof(s->area));
  if (window == 0 && s->sweep > 0) {
    // The host folds its weights at the last sweep's rounds. Their bytes left with that pass.
    uint8_t request[2 + 4 * sizeof(gf_t)] = {0, (uint8_t)s->sweep};
    memcpy(request + 2, s->claim.point + 4 * (s->sweep - 1), 4 * sizeof(gf_t));
    s->failed |= host->ask(host->to, request, sizeof(request)) != 0;
  }
  s->failed |= witness_bits_write(input, keep, s);
  if (last) {
    bitz_pads_t* pads = &s->area.last.pads;
    bitz_pads_fill(pads, seeds, s->gates, s->bits);
    memcpy(s->area.last.bits + (RING_PADS - RING_LAST) / 64, pads->pads, sizeof(pads->pads));
  }
  if (s->sweep == LAST_SWEEP) {
    // Each quarter the window holds, folded.
    gf_t (*values)[4] = s->table.held.values;
    for (uint32_t column = 0; s->band && column < BITZ_COLUMNS; column++) {
      values[column][window] = fold(s, column << RING_QUARTER_LOG, LAST_SWEEP);
    }
    for (uint32_t first = s->start; !s->band && first < s->end; first += QUARTER) {
      values[first >> RING_ROWS_LOG][first >> RING_QUARTER_LOG & 3] =
          fold(s, first - s->start, LAST_SWEEP);
    }
  }

  if (s->band) {
    rows(s);
    for (uint32_t column = PROJECT_FIRST >> RING_ROWS_LOG; column < BITZ_COLUMNS; column++) {
      uint32_t first = column << RING_ROWS_LOG | window << RING_QUARTER_LOG;
      slots(s, host, first, first + QUARTER);
    }
  } else {
    slots(s, host, s->start, s->end);
  }
  bindings(s);
  if (last) {
    leaves(s);
  }
  explicit_bzero(&s->area, sizeof(s->area));
  s->pass++;

  if (last) {
    // Before a round that follows from the host's weights is sent, they must sum to what the
    // projection stage's equations need, which ends its check, and then be those folded.
    s->failed |= digest_differs(s);
    if (!s->failed) {
      if (s->sweep == LAST_SWEEP) {
        held_rounds(s, seeds);
      } else {
        table_rounds(s, seeds);
      }
      // Compared again before the rounds leave, since what the next sweep's digest must be
      // follows from this one's: a glitch that skips one comparison meets the other.
      s->failed |= digest_differs(s);
    }
    explicit_bzero(&s->table, sizeof(s->table));
    if (++s->sweep < RING_SWEEPS) {
      s->expected = slot_digest_folded(&s->digest, s->eq[s->sweep - 1]);
      slot_digest_start(&s->digest, s->project->key, s->sweep);
    }
  }
  *length = s->stream.length;
  s->failed |= s->stream.bare;
  return s->failed ? RING_STAGE_FAILED : s->sweep == RING_SWEEPS ? RING_STAGE_DONE : RING_STAGE_MORE;
}

uint32_t ring_stage_at(const ring_stage_t* s) {
  return s->sweep == s->pass / RING_WINDOWS ? s->pass : UINT32_MAX;
}

void ring_stage_end(ring_stage_t* s, ring_claim_t* claim, transcript_t* opening) {
  *claim = s->claim;
  *opening = s->stream.transcript;
  explicit_bzero(s, sizeof(*s));
}
