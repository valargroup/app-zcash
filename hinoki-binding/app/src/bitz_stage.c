#include "bitz_stage.h"

#include <string.h>

#include "fq.h"
#include "os_utils.h"

enum {
  ROWS = 1 << BITZ_ROWS_LOG,
  WINDOWS = WITNESS_ROWS_STEP,
  // The lanes of a block that are not all ones are in its first 16 columns. The lanes' rounds
  // hold those of each fold of each block: 16 * 4 * 2 values a side.
  HELD_COLUMNS = BITZ_COLUMNS,
  HELD = HELD_COLUMNS * 4 * 2,
  SUMMED = 8,  // The fewest leaves of a node that are summed as exponents.
};

_Static_assert(BITZ_COLUMNS * ROWS == WITNESS_ROWS_BITS, "the window holds the columns");
_Static_assert(BITZ_DATA_LANES == GF_BATCH, "a node's lanes are a batch of powers");
_Static_assert(BITZ_MASK_PRODUCTS + 6 * BITZ_LAYERS <= COMMIT_MASK_COUNT, "the masks are there");
_Static_assert(sizeof(((bitz_stage_t*)0)->table.sides[0]) == HELD * sizeof(gf_t),
               "a side's table holds its lanes");

// What a sweep leaves, by the rows a side has left: enough for two rounds, for one, or the
// table.
typedef enum { PAIR, SINGLE, TABLE } sweep_t;

typedef struct {
  sweep_t kind;
  uint32_t rows;    // The layer's rows.
  uint32_t half;    // The rows a side has left.
  uint32_t stride;  // The rows a side has left below the coordinates the sweep's rounds bind.
  uint32_t places;  // The values a side has at each of those rows.
} plan_t;

// The sweep that comes next.
static plan_t plan(const bitz_stage_t* s) {
  plan_t p;
  p.rows = 1u << s->layer;
  p.half = (p.rows >> s->bound) / 2;
  if (p.half >= 16) {
    p.kind = PAIR;
    p.places = 4;
  } else if (p.half == 8) {
    p.kind = SINGLE;
    p.places = 2;
  } else {
    p.kind = TABLE;
    p.places = p.half;
  }
  p.stride = p.kind == TABLE ? 1 : p.half / p.places;
  return p;
}

// The log of a power of two.
static uint32_t log_of(uint32_t power) {
  return 31 - (uint32_t)__builtin_clz(power);
}

// The weight of a stride's row among those the sweep's rounds leave free.
static gf_t tail_weight(const bitz_stage_t* s, uint32_t row) {
  return gf_chunks_weight(s->eq, s->tails, row);
}

// The weight of one setting of the row coordinates that the layer's rounds have bound.
static gf_t bound_weight(const bitz_stage_t* s, uint32_t other) {
  return gf_chunks_weight(s->eq + s->tails, s->bounds, other);
}

// A lane's place in the two sides' tables: its column, then its fold, then its block. The
// witness lanes come first, then the checks' in the third fold, then the folds' trees in the
// second block.
static uint32_t held_index(uint32_t lane) {
  return lane < BITZ_DATA_LANES + BITZ_CHECKS ? lane : lane + 64 - BITZ_DATA_LANES - BITZ_CHECKS;
}

// Sets each lane's weight at the lanes' point, and with `blocks` at the blocks' coordinate
// too, and the weight left for the lanes of ones.
static void lane_weights(bitz_stage_t* s, int blocks) {
  gf_t columns[HELD_COLUMNS], folds[4];
  const gf_t block[2] = {gf_add(GF_ONE, s->branch), s->branch};
  // The first 16 columns have zeros in their two high bits.
  gf_t high = gf_mul(gf_add(GF_ONE, s->lanes[4]), gf_add(GF_ONE, s->lanes[5]));
  gf_equality(columns, s->lanes, 4);
  gf_equality(folds, &s->lanes[6], 2);
  s->unit = GF_ONE;
  for (uint32_t lane = 0; lane < BITZ_LANES; lane++) {
    uint32_t at = held_index(lane);
    gf_t weight = gf_mul(gf_mul(columns[at & 15], high), folds[at >> 4 & 3]);
    if (blocks) {
      weight = gf_mul(weight, block[at >> 6]);
    }
    s->weights[lane] = weight;
    s->unit = gf_add(s->unit, weight);
  }
}

// Hands the host a record, unless a value of this pass left out its mask: the record could have
// the value too.
static void keep(bitz_stage_t* s, host_stream_t stream, uint32_t index, const void* record,
                 uint32_t length) {
  s->lost |= s->stream.bare || host_record_put(s->host, s->key, stream, index, record, length);
}

// Sends a round's two values under their masks, draws its challenge, and moves the claim on,
// as halo2's `reduce_round`. `y` is the coordinate the round binds.
static gf_t round_send(bitz_stage_t* s, const commit_seeds_t* seeds, gf_t y, gf_t endpoint,
                       gf_t high) {
  endpoint = exchange_masked(&s->stream, seeds, 2 * s->round, endpoint);
  high = exchange_masked(&s->stream, seeds, 2 * s->round + 1, high);
  s->round++;
  gf_t x = exchange_scalar(&s->stream);
  // The claim's weight, x / y. The endpoint's then comes to one more.
  gf_t prior = gf_is_zero(y) ? gf_add(GF_ONE, x) : gf_mul(x, gf_inverse(y));
  gf_t square = gf_mul(x, gf_add(GF_ONE, x));
  s->claim = gf_add(gf_mul(s->claim, prior), gf_mul(endpoint, gf_add(GF_ONE, prior)));
  s->claim = gf_add(s->claim, gf_mul(high, square));
  // The two masks' weights are the values' here times the claim's in the layer's later
  // rounds: the product over the whole layer, less the rounds so far. A zero weight, once in
  // 2^128 runs, stops the stage.
  s->prefix = gf_mul(s->prefix, prior);
  s->lost |= gf_is_zero(s->prefix);
  gf_t rest = gf_inverse(s->prefix);
  gf_t note[2] = {gf_mul(gf_add(GF_ONE, prior), rest), gf_mul(square, rest)};
  keep(s, HOST_ROUNDS, s->round - 1, note, sizeof(note));
  return x;
}

// Mask `index` of the six of the layer the stage is at. It is not inlined, and reads the layer
// from memory each time, for exchange_checked's second mask: the two then come from two runs of
// these instructions, and one skipped instruction moves one of them at most. Inlined, the two
// can share a register with the first of the six's number. C promises neither: `hinoki-probe
// skips` checks it in the machine code.
static __attribute__((noinline)) gf_t layer_mask(const bitz_stage_t* s,
                                                 const commit_seeds_t* seeds, uint32_t index) {
  uint32_t layer = *(const volatile uint32_t*)&s->layer;
  return commit_mask(seeds, BITZ_MASK_PRODUCTS + 6 * layer + index);
}

// Fails the pass unless two copies of masked values are the bytes that were sent, and checked,
// from `sent` on. Records are made from the copies, and one that was put together from what a
// register held before the mask went on would hand the host the value.
static void confirm_copies(bitz_stage_t* s, const gf_t copies[2], const uint8_t* sent) {
  s->stream.bare |= os_secure_memcmp(copies, sent, 2 * sizeof(gf_t)) != 0;
}

// Sends a layer's two children under their masks and the two sums that check the masks'
// product, and joins the children at a new challenge, as halo2's `finish_layer`. Returns
// the challenge.
static gf_t layer_send(bitz_stage_t* s, const commit_seeds_t* seeds, gf_t left, gf_t right) {
  gf_t* kept = s->products[s->layer];
  const uint8_t* children = s->stream.out;
  gf_t a = layer_mask(s, seeds, 0), b = layer_mask(s, seeds, 1);
  left = exchange_checked(&s->stream, left, a, layer_mask(s, seeds, 0));
  right = exchange_checked(&s->stream, right, b, layer_mask(s, seeds, 1));
  kept[0] = gf_add(gf_mul(left, right), s->claim);
  gf_t tau = exchange_scalar(&s->stream);
  const uint8_t* sums = s->stream.out;
  gf_t other = gf_mul(tau, layer_mask(s, seeds, 3));
  kept[1] = exchange_checked(&s->stream, a, other, gf_mul(tau, layer_mask(s, seeds, 3)));
  other = layer_mask(s, seeds, 4);
  kept[2] = exchange_checked(&s->stream, b, other, layer_mask(s, seeds, 4));
  confirm_copies(s, &kept[1], sums);
  gf_t next = exchange_scalar(&s->stream);
  s->claim = gf_join(left, right, next);
  gf_t note[5] = {left, right, tau, next, s->prefix};
  confirm_copies(s, note, children);
  keep(s, HOST_LAYERS, s->layer, note, sizeof(note));
  s->prefix = GF_ONE;
  s->firsts[s->layer + 1] = (uint8_t)s->round;
  return next;
}

// Fills `table` with the product of each choice of the `rows` images, times `scale` if there
// is one: entry `i` has the images whose bit `i` has.
static void cases(gf_t* table, const gf_t* images, uint32_t rows, const gf_t* scale) {
  table[0] = scale != NULL ? *scale : GF_ONE;
  for (uint32_t j = 0; j < rows; j++) {
    for (uint32_t i = 0; i < 1u << j; i++) {
      table[i | 1u << j] = i == 0 && scale == NULL ? images[j] : gf_mul(table[i], images[j]);
    }
  }
}

// Sets `values` to each witness lane's node: the product of its leaves at `row` and every
// `step` rows after it, `count` of them, times `scale` if there is one. A leaf is one, or the
// row's image where the witness's bit is set, which is the generator to the row's weight. So the
// product is the generator to the sum of the weights where the lane has a one. The bits are
// secret, and so are the sums, which take `sums`, the caller's room for a batch.
static __attribute__((noinline)) void node_summed(const bitz_stage_t* s, uint32_t row,
                                                  uint32_t step, uint32_t count,
                                                  const gf_t* scale, uint64_t sums[GF_BATCH][2],
                                                  gf_t values[2][BITZ_COLUMNS]) {
  memset(sums, 0, GF_BATCH * sizeof(*sums));
  for (uint32_t i = 0; i < count; i++) {
    uint32_t at = row + i * step;
    uint64_t weight[2];
    bitz_row_weight(s->rows, at, weight);
    for (uint32_t column = 0; column < BITZ_COLUMNS; column++) {
      uint64_t bit = witness_rows_bit(&s->work.window, column * ROWS + at);
      bitz_sum_add(sums[column], weight[0], bit);
      bitz_sum_add(sums[BITZ_COLUMNS + column], weight[1], bit);
    }
  }
  gf_power_batch(sums, 64 + log_of(count));
  for (uint32_t lane = 0; lane < BITZ_DATA_LANES; lane++) {
    gf_t value = {sums[lane][0], sums[lane][1]};
    values[lane / BITZ_COLUMNS][lane % BITZ_COLUMNS] =
        scale != NULL ? gf_mul(value, *scale) : value;
  }
  explicit_bzero(sums, GF_BATCH * sizeof(*sums));
}

// As node_summed, for the few leaves that it would be slower for: `count` is a power of two
// below SUMMED, so SUMMED / 2 at most. `images` has the rows' images, two to a row. A fold's 16
// lanes have the same images, so their products are 16 cases at most, and each lane takes its own
// by its bits, which are secret: every case is read.
// Kept out of the sweep's frame: node_summed's batch is not made under these tables.
static __attribute__((noinline)) void node(const bitz_stage_t* s, uint32_t row, uint32_t step,
                                           uint32_t count, const gf_t* scale,
                                           const uint64_t (*images)[2],
                                           gf_t values[2][BITZ_COLUMNS]) {
  gf_t tables[2][1 << (SUMMED / 2)];
  for (uint32_t fold = 0; fold < 2; fold++) {
    gf_t image[SUMMED / 2];
    for (uint32_t j = 0; j < count; j++) {
      image[j] = (gf_t){images[2 * j + fold][0], images[2 * j + fold][1]};
    }
    cases(tables[fold], image, count, scale);
  }
  for (uint32_t column = 0; column < BITZ_COLUMNS; column++) {
    uint32_t bits = 0;
    for (uint32_t j = 0; j < count; j++) {
      bits |= (uint32_t)witness_rows_bit(&s->work.window, column * ROWS + row + j * step) << j;
    }
    for (uint32_t fold = 0; fold < 2; fold++) {
      values[fold][column] = gf_select(tables[fold], 1u << count, bits);
    }
  }
}

// Adds to the sweep's sums a lane's products at one stride: of the two sides' values at each
// place, and of their sums over each coordinate the sweep's rounds bind. `a` and `b` are the two
// sides' values, under `weight`.
static void combine(bitz_stage_t* s, const gf_t* a, const gf_t* b, uint32_t places, gf_t weight) {
  gf_t x[4], *sums = s->sums;
  for (uint32_t i = 0; i < places; i++) {
    x[i] = gf_mul(a[i], weight);
    sums[i] = gf_add(sums[i], gf_mul(x[i], b[i]));
  }
  if (places == 2) {
    sums[2] = gf_add(sums[2], gf_mul(gf_add(x[0], x[1]), gf_add(b[0], b[1])));
    return;
  }
  gf_t first[2] = {gf_add(x[0], x[2]), gf_add(x[1], x[3])};
  gf_t other[2] = {gf_add(b[0], b[2]), gf_add(b[1], b[3])};
  sums[4] = gf_add(sums[4], gf_mul(first[0], other[0]));
  sums[5] = gf_add(sums[5], gf_mul(first[1], other[1]));
  sums[6] = gf_add(sums[6], gf_mul(gf_add(x[0], x[1]), gf_add(b[0], b[1])));
  sums[7] = gf_add(sums[7], gf_mul(gf_add(x[2], x[3]), gf_add(b[2], b[3])));
  sums[8] = gf_add(sums[8], gf_mul(gf_add(first[0], first[1]), gf_add(other[0], other[1])));
}

// The first row of node `index` of those at a stride's row: a node for each side, then for each
// place, then for each setting of the bound coordinates.
static uint32_t node_row(const bitz_stage_t* s, const plan_t* p, uint32_t row, uint32_t index) {
  uint32_t others = 1u << s->bound, places = p->kind == TABLE ? 1 : p->places;
  uint32_t side = index / others / places, place = index / others % places;
  return side * p->rows / 2 + row + place * p->stride + index % others * p->half;
}

// Sets `images` to the images of `rows` rows, two to a row: the rows of the nodes from `index` on
// at a stride's row, a node's rows after each other.
static void row_images(const bitz_stage_t* s, const plan_t* p, uint32_t row, uint32_t index,
                       uint32_t rows, uint64_t images[GF_BATCH][2]) {
  uint32_t count = ROWS / p->rows;
  for (uint32_t i = 0; i < GF_BATCH / 2; i++) {
    // The batch's other rows are raised to zero.
    uint64_t weight[2] = {0, 0};
    if (i < rows) {
      bitz_row_weight(s->rows, node_row(s, p, row, index + i / count) + i % count * p->rows, weight);
    }
    images[2 * i][0] = weight[0];
    images[2 * i + 1][0] = weight[1];
    images[2 * i][1] = images[2 * i + 1][1] = 0;
  }
  gf_power_batch(images, 64);
}

// The witness lanes' part of a sweep, for the rows in the window.
// Kept out of the pass's frame: its tables are 1 KB, and the trees' part does not run under them.
static __attribute__((noinline)) void window_sweep(bitz_stage_t* s) {
  plan_t p = plan(s);
  uint32_t residue = s->work.window.residue;
  gf_t values[2][BITZ_COLUMNS];
  // A batch for gf_power_batch: a summed node's sums, or the images of the rows of nodes that are
  // not, a row's two in entries 2i and 2i + 1.
  uint64_t batch[GF_BATCH][2];
  gf_t (*lanes)[BITZ_DATA_LANES] = s->table.places;
  if (p.kind == TABLE && p.rows <= WINDOWS) {
    // A node has rows in more than one window: its product gathers over them.
    uint32_t at = residue % p.rows;
    gf_t* to = lanes[p.half == 0 ? 0 : 4 * (at / p.half) + at % p.half];
    node_summed(s, residue, WINDOWS, ROWS / WINDOWS, NULL, batch, values);
    for (uint32_t lane = 0; lane < BITZ_DATA_LANES; lane++) {
      to[lane] = gf_mul(to[lane], values[lane / BITZ_COLUMNS][lane % BITZ_COLUMNS]);
    }
    explicit_bzero(values, sizeof(values));
    return;
  }
  uint32_t count = ROWS / p.rows, others = 1u << s->bound;
  uint32_t places = p.kind == TABLE ? 1 : p.places, nodes = 2 * places * others;
  // Nodes that are not summed take their rows' images a batch at a time: the nodes of 16 rows, or
  // all the nodes where they have fewer rows.
  uint32_t group = count >= SUMMED ? 1 : GF_BATCH / 2 / count;
  group = group < nodes ? group : nodes;
  for (uint32_t row = residue; row < p.stride * (p.kind == TABLE ? p.half : 1); row += WINDOWS) {
    // A value for each side and place: the nodes of every setting of the bound coordinates,
    // each under its weight.
    if (p.kind != TABLE) {
      memset(&s->table, 0, sizeof(s->table));
    }
    for (uint32_t index = 0; index < nodes; index++) {
      uint32_t at = node_row(s, &p, row, index);
      gf_t scale = bound_weight(s, index % others);
      const gf_t* scaled = s->bound == 0 ? NULL : &scale;
      if (count >= SUMMED) {
        node_summed(s, at, p.rows, count, scaled, batch, values);
      } else {
        if (index % group == 0) {
          row_images(s, &p, row, index, group * count, batch);
        }
        node(s, at, p.rows, count, scaled, &batch[2 * count * (index % group)], values);
      }
      uint32_t side = index / others / places, place = index / others % places;
      gf_t* to = lanes[4 * side + (p.kind == TABLE ? row : place)];
      for (uint32_t lane = 0; lane < BITZ_DATA_LANES; lane++) {
        to[lane] = gf_add(to[lane], values[lane / BITZ_COLUMNS][lane % BITZ_COLUMNS]);
      }
    }
    if (p.kind != TABLE) {
      gf_t at = tail_weight(s, row);
      for (uint32_t lane = 0; lane < BITZ_DATA_LANES; lane++) {
        gf_t a[4], b[4];
        for (uint32_t place = 0; place < p.places; place++) {
          a[place] = lanes[place][lane];
          b[place] = lanes[4 + place][lane];
        }
        combine(s, a, b, p.places, gf_mul(s->weights[lane], at));
      }
    }
  }
  explicit_bzero(values, sizeof(values));
}

// A tree's lane's part of a sweep. A lane has the tree's leaves in its first rows and ones
// after them.
static void tree_sweep(bitz_stage_t* s, uint32_t tree) {
  plan_t p = plan(s);
  const bitz_pads_t* pads = &s->work.trees.pads;
  uint32_t count = bitz_leaves(tree);
  uint32_t limit = count < p.rows ? count : p.rows;
  gf_t weight = s->weights[BITZ_DATA_LANES + tree];
  gf_t products[BITZ_SPAN], visited = {0, 0}, one[1][8];
  gf_t (*values)[8] = p.kind == TABLE ? one : s->work.trees.values;
  // For two leaves or more to a node, summing the exponents of a check's terms and raising the
  // sums a batch at a time takes less work than multiplying the leaves.
  bitz_walk_t walk;
  bitz_walk_start(&walk, &s->checks, tree, tree >= BITZ_CHECKS || p.rows > BITZ_PRIME_LEAVES / 2);
  // The weight of the last setting of the bound coordinates, which many nodes in a row share.
  uint32_t setting = UINT32_MAX;
  gf_t setting_weight = GF_ONE;
  // The rows of a stride, a span of them at a time, so that the walk takes leaves next to each
  // other. A short stride's spans follow each other.
  uint32_t span = p.stride < BITZ_SPAN ? p.stride : BITZ_SPAN;
  uint32_t step = p.stride < BITZ_SPAN ? BITZ_SPAN : p.stride;
  for (uint32_t row = 0; row < p.stride && row < count; row += span) {
    for (uint32_t i = 0; i < 8 * span; i++) {
      values[i / 8][i % 8] = GF_ONE;
    }
    // Each node that has leaves, in place of the one its setting of the bound coordinates
    // would weigh otherwise.
    for (uint32_t first = row; first < limit; first += step) {
      uint32_t nodes = limit - first < BITZ_SPAN ? limit - first : BITZ_SPAN;
      bitz_nodes(&walk, &s->checks, pads, s->bits, first, nodes, p.rows, products);
      for (uint32_t i = 0; i < nodes; i++) {
        uint32_t at = first + i;
        uint32_t side = p.rows < 2 ? 0 : at / (p.rows / 2);
        uint32_t within = p.rows < 2 ? 0 : at % (p.rows / 2);
        uint32_t place = p.half == 0 ? 0 : within % p.half / p.stride;
        gf_t* value = &values[i % span][4 * side + place];
        gf_t product = gf_add(products[i], GF_ONE);
        if (s->bound != 0) {
          if (setting != within / p.half) {
            setting = within / p.half;
            setting_weight = bound_weight(s, setting);
          }
          product = gf_mul(product, setting_weight);
        }
        *value = gf_add(*value, product);
      }
    }
    for (uint32_t i = 0; p.kind != TABLE && i < span && row + i < count; i++) {
      gf_t at = gf_mul(weight, tail_weight(s, row + i));
      visited = gf_add(visited, at);
      if (count > p.rows / 2) {
        combine(s, values[i], values[i] + 4, p.places, at);
        continue;
      }
      // The second side has no leaf: its values are ones, and all of `combine` but this is products
      // by one or by zero.
      for (uint32_t place = 0; place < p.places; place++) {
        s->sums[place] = gf_add(s->sums[place], gf_mul(values[i][place], at));
      }
    }
  }
  for (uint32_t i = 0; p.kind == TABLE && i < 8; i++) {
    s->work.trees.table[i][tree] = one[0][i];
  }
  if (p.kind != TABLE) {
    // The strides past the leaves have ones at every place.
    gf_t rest = gf_add(weight, visited);
    for (uint32_t i = 0; i < p.places; i++) {
      s->sums[i] = gf_add(s->sums[i], rest);
    }
    explicit_bzero(values, sizeof(s->work.trees.values));
  }
  explicit_bzero(one, sizeof(one));
  explicit_bzero(products, sizeof(products));
}

// A lane's value in the table at a place.
static gf_t* table_at(bitz_stage_t* s, uint32_t place, uint32_t lane) {
  return lane < BITZ_DATA_LANES ? &s->table.places[place][lane]
                                : &s->work.trees.table[place][lane - BITZ_DATA_LANES];
}

// Runs the rounds of the row coordinates that the table still has free, the highest first.
static void table_rounds(bitz_stage_t* s, const commit_seeds_t* seeds, uint32_t half) {
  for (; half > 1; half /= 2) {
    uint32_t pairs = half / 2, coordinate = log_of(pairs);
    gf_t weights[2], y = s->point[coordinate];
    gf_t endpoint = s->unit, high = {0, 0};
    uint32_t end = gf_is_zero(y) ? pairs : 0;
    gf_equality(weights, s->point, coordinate);
    for (uint32_t lane = 0; lane < BITZ_LANES; lane++) {
      for (uint32_t row = 0; row < pairs; row++) {
        gf_t weight = gf_mul(s->weights[lane], weights[row]);
        const gf_t* a = table_at(s, row, lane);
        const gf_t* a_high = table_at(s, row + pairs, lane);
        const gf_t* b = table_at(s, 4 + row, lane);
        const gf_t* b_high = table_at(s, 4 + row + pairs, lane);
        gf_t product = gf_mul(*table_at(s, row + end, lane), *table_at(s, 4 + row + end, lane));
        endpoint = gf_add(endpoint, gf_mul(weight, product));
        product = gf_mul(gf_add(*a, *a_high), gf_add(*b, *b_high));
        high = gf_add(high, gf_mul(weight, product));
      }
    }
    gf_t x = round_send(s, seeds, y, endpoint, high);
    s->point[coordinate] = x;
    for (uint32_t lane = 0; lane < BITZ_LANES; lane++) {
      for (uint32_t place = 0; place < 8; place += 4) {
        for (uint32_t row = 0; row < pairs; row++) {
          gf_t* low = table_at(s, place + row, lane);
          *low = gf_join(*low, *table_at(s, place + row + pairs, lane), x);
        }
      }
    }
  }
}

// One round over the two sides' tables, which binds the coordinate that is their top half.
// `size` is the entries below it and `weights` theirs. With `rest`, the tables leave out
// entries that are ones, whose weights are what the entries' leave of one.
static gf_t held_round(bitz_stage_t* s, const commit_seeds_t* seeds, gf_t y, uint32_t size,
                       const gf_t* columns, const gf_t* weights, int rest) {
  gf_t* a = s->table.sides[0];
  gf_t* b = s->table.sides[1];
  gf_t endpoint = rest ? GF_ONE : (gf_t){0, 0}, high = {0, 0};
  uint32_t end = gf_is_zero(y) ? size : 0;
  for (uint32_t i = 0; i < size; i++) {
    gf_t weight = rest ? gf_mul(columns[i % HELD_COLUMNS], weights[i / HELD_COLUMNS]) : weights[i];
    gf_t product = gf_mul(a[i + end], b[i + end]);
    endpoint = gf_add(endpoint, gf_mul(weight, rest ? gf_add(product, GF_ONE) : product));
    product = gf_mul(gf_add(a[i], a[i + size]), gf_add(b[i], b[i + size]));
    high = gf_add(high, gf_mul(weight, product));
  }
  gf_t x = round_send(s, seeds, y, endpoint, high);
  for (uint32_t i = 0; i < size; i++) {
    a[i] = gf_join(a[i], a[i + size], x);
    b[i] = gf_join(b[i], b[i + size], x);
  }
  return x;
}

// Runs the rounds of the lanes' coordinates, and with `blocks` of the blocks' first, on the
// table's first row of each side, and sets `left` and `right` to what they leave.
static void lane_rounds(bitz_stage_t* s, const commit_seeds_t* seeds, int blocks, gf_t* left,
                        gf_t* right) {
  gf_t* a = s->table.sides[0];
  gf_t* b = s->table.sides[1];
  gf_t columns[HELD_COLUMNS], weights[32];
  // The two sides' lanes by their places, with ones where there is no lane. The roots' layer
  // has a block on each side.
  for (uint32_t i = BITZ_DATA_LANES; i < HELD; i++) {
    a[i] = b[i] = GF_ONE;
  }
  for (uint32_t tree = 0; tree < BITZ_TREES; tree++) {
    uint32_t at = held_index(BITZ_DATA_LANES + tree);
    if (blocks) {
      a[at] = s->work.trees.table[0][tree];
      b[at] = s->work.trees.table[4][tree];
    } else if (at < 64) {
      a[at] = s->work.trees.table[0][tree];
    } else {
      b[at - 64] = s->work.trees.table[0][tree];
    }
  }
  // The coordinates above the columns': the tables hold the first 16 columns, and the rest
  // are ones.
  gf_t high = gf_mul(gf_add(GF_ONE, s->lanes[4]), gf_add(GF_ONE, s->lanes[5]));
  gf_equality(columns, s->lanes, 4);
  for (uint32_t i = 0; i < HELD_COLUMNS; i++) {
    columns[i] = gf_mul(columns[i], high);
  }
  for (uint32_t coordinate = blocks ? 8 : 7; coordinate >= 6; coordinate--) {
    gf_equality(weights, &s->lanes[6], coordinate - 6);
    gf_t* y = coordinate == 8 ? &s->branch : &s->lanes[coordinate];
    *y = held_round(s, seeds, *y, HELD_COLUMNS << (coordinate - 6), columns, weights, 1);
  }
  for (uint32_t i = HELD_COLUMNS; i < 64; i++) {
    a[i] = b[i] = GF_ONE;
  }
  for (uint32_t coordinate = 6; coordinate-- > 0;) {
    gf_equality(weights, s->lanes, coordinate);
    s->lanes[coordinate] =
        held_round(s, seeds, s->lanes[coordinate], 1u << coordinate, NULL, weights, 0);
  }
  *left = a[0];
  *right = b[0];
}

// The product of two values joined at `at`, from the products of their low ends, of their
// high ends and of their sums.
static gf_t join_products(gf_t low, gf_t high, gf_t sum, gf_t at) {
  gf_t inner = gf_add(gf_add(low, high), gf_add(sum, gf_mul(at, sum)));
  return gf_add(low, gf_mul(at, inner));
}

// Adds a weight to the rounds' record of HOST_MASKS or, for `products`, to the layers', and
// hands the record over once it is full. The rounds' masks come first.
static void record_add(bitz_stage_t* s, uint32_t products, gf_t weight) {
  gf_t* record = s->work.masks.records[products];
  uint32_t filled = s->work.masks.filled[products]++;
  record[filled % HOST_MASKS_RECORD] = weight;
  if (filled % HOST_MASKS_RECORD == HOST_MASKS_RECORD - 1) {
    uint32_t index = (products ? BITZ_MASK_PRODUCTS : 0) / HOST_MASKS_RECORD +
                     filled / HOST_MASKS_RECORD;
    keep(s, HOST_MASKS, index, record, HOST_MASKS_RECORD * sizeof(gf_t));
  }
}

// Sets the claim's target once the last layer is done: what the rounds left, the layers'
// checks under a last block of challenges, and the checks' constant leaves. Hands the host
// the masks' weights, as halo2's `State::finish` leaves them: each check's weight is its
// challenge, and a layer's first check carries the claim its rounds left.
static __attribute__((noinline)) void finish(bitz_stage_t* s) {
  gf_t target = s->claim;
  // The weights of a layer's product masks wait for the next layer's: the two children go on
  // into its claim, the left times `joined[0]` and the right times `joined[1]`.
  gf_t* held = s->work.masks.held;
  gf_t* joined = s->work.masks.joined;
  memset(&s->work.masks, 0, sizeof(s->work.masks));
  exchange_work(&s->stream, 4 * BITZ_LAYERS);
  for (uint32_t layer = 0; layer < BITZ_LAYERS; layer++) {
    const gf_t* kept = s->products[layer];
    gf_t batch[4], note[5], round[2];
    for (int i = 0; i < 4; i++) {
      batch[i] = exchange_draw(&s->stream);
    }
    target = gf_add(target, gf_mul(batch[0], kept[0]));
    target = gf_add(target, gf_mul(batch[1], kept[1]));
    target = gf_add(target, gf_mul(batch[2], kept[2]));
    target = gf_add(target, gf_mul(batch[3], gf_mul(kept[1], kept[2])));
    // A record that does not come back as it was handed over ends the stage here: nothing
    // made from it is sent.
    if (host_record_get(s->host, s->key, HOST_LAYERS, layer, note, sizeof(note))) {
      s->lost = 1;
      return;
    }
    gf_t left = note[0], right = note[1], tau = note[2], next = note[3];
    // What the layer's rounds make of the claim they start from, under the layer's check.
    gf_t scale = gf_mul(note[4], batch[0]);
    for (uint32_t i = s->firsts[layer]; i < s->firsts[layer + 1]; i++) {
      if (host_record_get(s->host, s->key, HOST_ROUNDS, i, round, sizeof(round))) {
        s->lost = 1;
        return;
      }
      record_add(s, 0, gf_mul(round[0], scale));
      record_add(s, 0, gf_mul(round[1], scale));
    }
    if (layer > 0) {
      held[0] = gf_add(held[0], gf_mul(joined[0], scale));
      held[1] = gf_add(held[1], gf_mul(joined[1], scale));
      for (int i = 0; i < 6; i++) {
        record_add(s, 1, held[i]);
      }
    }
    // The two triples: a product a b = c and a second that checks it, a' b' = c'.
    held[0] = gf_add(gf_mul(batch[0], right), batch[1]);
    held[1] = gf_add(gf_mul(batch[0], left), batch[2]);
    held[2] = gf_add(batch[0], batch[3]);
    held[3] = gf_mul(tau, gf_add(batch[1], gf_mul(kept[2], batch[3])));
    held[4] = gf_add(batch[2], gf_mul(kept[1], batch[3]));
    held[5] = gf_mul(tau, batch[3]);
    joined[0] = gf_add(GF_ONE, next);
    joined[1] = next;
  }
  // The last layer's children go into the claim itself.
  held[0] = gf_add(held[0], joined[0]);
  held[1] = gf_add(held[1], joined[1]);
  for (int i = 0; i < 6; i++) {
    record_add(s, 1, held[i]);
  }
  // A check's first leaf is a constant, in the first row of its lane.
  gf_t row = GF_ONE;
  for (uint32_t i = 0; i < BITZ_ROWS_LOG; i++) {
    row = gf_mul(row, gf_add(GF_ONE, s->point[i]));
  }
  lane_weights(s, 1);
  for (uint32_t check = 0; check < BITZ_CHECKS; check++) {
    gf_t weight = gf_mul(s->weights[BITZ_DATA_LANES + check], row);
    target = gf_add(target, gf_mul(weight, gf_add(s->checks.constants[check], GF_ONE)));
  }
  // The leaves' claim is of each leaf less one.
  s->claim = gf_add(target, GF_ONE);
}

// Ends a sweep: runs the rounds it left sums for, or with the table the rest of the layer.
// Returns 1 once the last layer is done.
static int sweep_end(bitz_stage_t* s, const commit_seeds_t* seeds) {
  plan_t p = plan(s);
  gf_t* sums = s->sums;
  if (p.kind != TABLE) {
    for (uint32_t i = 0; i < p.places; i++) {
      sums[i] = gf_add(sums[i], s->unit);
    }
  }
  if (p.kind == PAIR) {
    uint32_t second = log_of(p.stride), first = second + 1;
    gf_t y = s->point[first], next = s->point[second];
    uint32_t end = gf_is_zero(y) ? 2 : 0;
    gf_t x = round_send(s, seeds, y, gf_join(sums[end], sums[end + 1], next),
                        gf_join(sums[4], sums[5], next));
    s->point[first] = x;
    end = gf_is_zero(next) ? 1 : 0;
    s->point[second] =
        round_send(s, seeds, next, join_products(sums[end], sums[2 + end], sums[4 + end], x),
                   join_products(sums[6], sums[7], sums[8], x));
    s->bound += 2;
    return 0;
  }
  if (p.kind == SINGLE) {
    uint32_t coordinate = log_of(p.stride);
    gf_t y = s->point[coordinate];
    s->point[coordinate] = round_send(s, seeds, y, sums[gf_is_zero(y) ? 1 : 0], sums[2]);
    s->bound += 1;
    return 0;
  }
  gf_t left, right;
  table_rounds(s, seeds, p.half);
  lane_rounds(s, seeds, s->layer != 0, &left, &right);
  gf_t next = layer_send(s, seeds, left, right);
  if (s->layer == 0) {
    s->branch = next;
  } else {
    s->point[s->layer - 1] = next;
  }
  s->layer++;
  s->bound = 0;
  if (s->layer == BITZ_LAYERS) {
    finish(s);
    return 1;
  }
  return 0;
}

// Starts a sweep: the weights its passes take, and what they add to.
static void sweep_start(bitz_stage_t* s) {
  plan_t p = plan(s);
  uint32_t depth = s->layer == 0 ? 0 : s->layer - 1;
  if (s->bound == 0 && s->layer != 0) {
    lane_weights(s, 1);
  }
  s->tails = gf_chunks_fill(s->eq, s->point, p.kind == TABLE ? 0 : log_of(p.stride));
  s->bounds = gf_chunks_fill(s->eq + s->tails, s->point + depth - s->bound, s->bound);
  memset(s->sums, 0, sizeof(s->sums));
  if (p.kind == TABLE) {
    // A node with rows in more than one window is a product over them, and starts as one.
    gf_t first = p.rows <= WINDOWS ? GF_ONE : (gf_t){0, 0};
    for (uint32_t i = 0; i < 2 * HELD; i++) {
      s->table.sides[i / HELD][i % HELD] = first;
    }
  }
}

// Adds the window's rows to each column's two folds: the sums of the weights of the rows
// where the column has a one. The bits are secret, so each weight is added under a mask.
static void fold_window(bitz_stage_t* s) {
  const witness_rows_t* w = &s->work.window;
  for (uint32_t row = w->residue; row < ROWS; row += WINDOWS) {
    uint64_t weight[2];
    bitz_row_weight(s->rows, row, weight);
    for (uint32_t column = 0; column < BITZ_COLUMNS; column++) {
      uint64_t bit = witness_rows_bit(w, column * ROWS + row);
      for (uint32_t i = 0; i < 2; i++) {
        bitz_sum_add(s->checks.folds[i * BITZ_COLUMNS + column], weight[i], bit);
      }
    }
  }
}

// Announces the folds under their pads, runs the checks, and draws the lanes' point, where
// the roots' claim is what the folds announce. Returns as bitz_checks_run.
static int announce(bitz_stage_t* s, const commit_seeds_t* seeds) {
  static const uint64_t FOLD_HIGH = (1u << (BITZ_FOLD_BITS - 64)) - 1;
  bitz_pads_t* pads = &s->work.trees.pads;
  bitz_pads_fill(pads, seeds, s->gates, s->bits);
  // The stream counts the folds' pads, then the quotients', and then the masks.
  for (uint32_t i = 0; i < BITZ_FOLDS; i++) {
    uint64_t* fold = s->checks.folds[i];
    uint64_t again[2];
    commit_tail(seeds, s->stream.mask++ * sizeof(again), again, sizeof(again));
    again[0] ^= fold[0];
    again[1] = fold[1] ^ (again[1] & FOLD_HIGH);
    fold[0] ^= pads->pads[2 * i];
    fold[1] ^= pads->pads[2 * i + 1] & FOLD_HIGH;
    exchange_write(&s->stream, fold, (BITZ_FOLD_BITS + 7) / 8);
    exchange_confirm(&s->stream, again, (BITZ_FOLD_BITS + 7) / 8);
  }
  s->stream.mask = 0;
  int failed = bitz_checks_run(&s->checks, pads, seeds, s->gates, s->bits, &s->stream);
  s->stream.mask = 0;
  exchange_work(&s->stream, BITZ_LANE_LOG);
  for (uint32_t i = 0; i < BITZ_LANE_LOG; i++) {
    s->lanes[i] = exchange_draw(&s->stream);
  }
  // A fold's lane and its tree's multiply to the generator to the fold as announced. Every
  // other lane's product is one.
  lane_weights(s, 0);
  s->claim = GF_ONE;
  for (uint32_t i = 0; i < BITZ_FOLDS; i++) {
    gf_t image = gf_power_steady(s->checks.folds[i][0], s->checks.folds[i][1]);
    s->claim = gf_add(s->claim, gf_mul(s->weights[i], gf_add(image, GF_ONE)));
  }
  return failed;
}

void bitz_stage_start(bitz_stage_t* s, const uint8_t context[32], const uint8_t root[32],
                      const uint8_t mixer[32], const uint8_t values[32],
                      const gate_claim_t* gates, const bit_claim_t* bits,
                      const uint8_t key[32]) {
  memset(s, 0, sizeof(*s));
  memcpy(s->key, key, sizeof(s->key));
  s->prefix = GF_ONE;
  exchange_start(&s->stream, "Halo2 BitZ Akita reduction v1", context, root, mixer, values);
  exchange_follow(&s->opening, "Halo2 BitZ ring switch v1", context, root, mixer, values,
                  BITZ_STAGE_PROOF);
  s->gates = gates;
  s->bits = bits;
  bitz_rows_fill(s->rows, bits);
}

stage_result_t bitz_stage_pass(bitz_stage_t* s, const witness_input_t* input,
                               const commit_seeds_t* seeds, const host_data_t* host,
                               uint8_t out[BITZ_STAGE_OUT], uint32_t* length) {
  int failed = 0, done = 0;
  s->host = host;
  s->stream.out = out;
  s->stream.length = 0;
  s->stream.next = &s->opening;
  if (!s->folded) {
    failed = witness_rows_fill(&s->work.window, input, s->pass);
    if (!failed) {
      fold_window(s);
      if (++s->pass == WINDOWS) {
        failed = announce(s, seeds);
        s->folded = 1;
        s->pass = 0;
      }
    }
  } else {
    if (s->pass == 0) {
      sweep_start(s);
    }
    if (s->pass < WINDOWS) {
      failed = witness_rows_fill(&s->work.window, input, s->pass);
      if (!failed) {
        window_sweep(s);
      }
    } else if (s->pass == WINDOWS) {
      bitz_pads_fill(&s->work.trees.pads, seeds, s->gates, s->bits);
      for (uint32_t tree = BITZ_CHECKS; tree < BITZ_TREES; tree++) {
        tree_sweep(s, tree);
      }
    } else {
      tree_sweep(s, s->pass - WINDOWS - 1);
    }
    if (!failed && ++s->pass == BITZ_SWEEP_PASSES) {
      s->pass = 0;
      done = sweep_end(s, seeds);
    }
  }
  *length = s->stream.length;
  failed |= (s->lost | s->stream.bare) != 0;
  return failed ? STAGE_FAILED : done ? STAGE_DONE : STAGE_MORE;
}

uint32_t bitz_stage_at(const bitz_stage_t* s) {
  if (!s->folded) {
    return s->pass;
  }
  // A sweep binds two row coordinates while a layer has more than three, then one, and the
  // layer's last sweep takes the last two and the lanes'.
  uint32_t sweeps = (s->bound + 1) / 2, rounds = s->bound;
  for (uint32_t layer = 0; layer < s->layer; layer++) {
    uint32_t rows = layer == 0 ? 0 : layer - 1;
    sweeps += 1 + (rows > 2 ? (rows - 1) / 2 : 0);
    rounds += rows + BITZ_LANE_LOG + (layer != 0);
  }
  return s->round == rounds ? WINDOWS + sweeps * BITZ_SWEEP_PASSES + s->pass : UINT32_MAX;
}

void bitz_stage_end(bitz_stage_t* s, bitz_claim_t* claim, transcript_t* opening) {
  *opening = s->opening;
  memcpy(claim->point, s->lanes, sizeof(s->lanes));
  memcpy(claim->point + BITZ_LANE_LOG, s->point, sizeof(s->point));
  claim->branch = s->branch;
  claim->target = s->claim;
  claim->checks = s->checks;
  explicit_bzero(s, sizeof(*s));
}
