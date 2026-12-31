#include "cell_bits.h"

#include <string.h>

#include "cell_steps.h"
#include "field.h"
#include "os_utils.h"
#include "wipe.h"

enum { SEEK, READ, PUBLIC, VALUE };

// The widths a cell can have.
static const uint8_t WIDTHS[4] = {1, 4, 64, 255};

// Adds `value` to `sum` under a shape's weight.
static void add_weighted(uint64_t sum[4], uint32_t weight, const uint64_t value[4]) {
  if (weight == 0) {
    field_add(sum, value);
  } else if (weight == 1) {
    field_sub(sum, value);
  } else {
    uint64_t scaled[4];
    memcpy(scaled, value, sizeof(scaled));
    field_mul(scaled, CELL_WEIGHTS[weight - 2]);
    field_add(sum, scaled);
    explicit_bzero(scaled, sizeof(scaled));
  }
}

// Sets `sum` to the shape's next sum of kept values, which the program's next bytes name.
static void sum_of(cell_bits_t* g, const uint8_t** shape, uint64_t sum[4]) {
  memset(sum, 0, 4 * sizeof(uint64_t));
  for (uint32_t terms = *(*shape)++; terms > 0; terms--) {
    uint32_t back = CELL_PROGRAM[g->at++];
    add_weighted(sum, *(*shape)++, g->values[(g->kept - back) % CELL_BITS_KEPT]);
  }
}

// Works out a value of the shape at `shape`.
static void value_of(cell_bits_t* g, const uint8_t* shape, uint64_t value[4]) {
  uint64_t sum[4], product[4];
  uint32_t constant = *shape++;
  sum_of(g, &shape, value);
  if (constant > 0) {
    field_add(value, CELL_WEIGHTS[constant - 1]);
  }
  for (uint32_t products = *shape++; products > 0; products--) {
    uint32_t weight = *shape++;
    uint32_t sums = *shape++;
    sum_of(g, &shape, product);
    for (uint32_t left = sums % CELL_BITS_AND; left > 1; left--) {
      sum_of(g, &shape, sum);
      if (sums >= CELL_BITS_AND) {
        product[0] &= sum[0];
      } else {
        field_mul(product, sum);
      }
    }
    add_weighted(value, weight, product);
  }
  explicit_bzero(sum, sizeof(sum));
  explicit_bzero(product, sizeof(product));
}

// Hands on the low `width` bits of `value` as the next bits, or the value, and keeps the value
// if asked.
static void write(cell_bits_t* g, const uint64_t value[4], uint32_t width, uint32_t keep) {
  if (g->made != NULL) {
    g->made(g->to, value);
  }
  for (uint32_t i = 0; g->put != NULL && width > 0; i++) {
    uint32_t count = width < 64 ? width : 64;
    g->put(g->to, g->address, value[i] & (~(uint64_t)0 >> (64 - count)), count);
    g->address += count;
    width -= count;
  }
  if (keep) {
    memcpy(g->values[++g->kept % CELL_BITS_KEPT], value, 4 * sizeof(uint64_t));
  }
}

// Runs the program up to the next cell it reads, or to its end.
static void advance(cell_bits_t* g) {
  const uint8_t* program = CELL_PROGRAM;
  while (g->run == 0 && g->at < sizeof(CELL_PROGRAM)) {
    uint32_t step = program[g->at++];
    uint64_t value[4];
    switch (step >> 6) {
      case SEEK:
        g->address = program[g->at] | program[g->at + 1] << 8 | (uint32_t)program[g->at + 2] << 16;
        g->at += 3;
        break;
      case READ:
        g->width = WIDTHS[step & 3];
        g->keep = step >> 2 & 1;
        g->run = program[g->at++];
        break;
      case PUBLIC:
        memcpy(value, g->public_values[step & 63], sizeof(value));
        write(g, value, 64, 0);
        break;
      case VALUE:
        value_of(g, CELL_SHAPES + CELL_SHAPE_AT[step & 31], value);
        write(g, value, 255, step >> 5 & 1);
        explicit_bzero(value, sizeof(value));
        break;
    }
  }
}

void cell_bits_start(cell_bits_t* g, const uint8_t public_values[CELL_BITS_PUBLIC][32],
                     hash_bits_put_t put, void* to) {
  memset(g, 0, sizeof(*g));
  g->public_values = public_values;
  g->put = put;
  g->to = to;
  advance(g);
}

void cell_bits_start_values(cell_bits_t* g, const uint8_t public_values[CELL_BITS_PUBLIC][32],
                            cell_bits_made_t made, void* to) {
  memset(g, 0, sizeof(*g));
  g->public_values = public_values;
  g->made = made;
  g->to = to;
  advance(g);
}

void cell_bits_cell(cell_bits_t* g, const uint8_t cell[32]) {
  uint64_t value[4];
  // A cell past the program's last is not written.
  if (g->run == 0) {
    g->failed = 1;
    return;
  }
  // A cell of one bit that is not kept waits for the rest of its run: up to 64 go on as one.
  if (g->put != NULL && g->width == 1 && !g->keep) {
    g->bits = g->bits >> 1 | (uint64_t)cell[0] << 63;
    g->held++;
    if (--g->run > 0 && g->held < 64) {
      return;
    }
    g->put(g->to, g->address, g->bits >> (64 - g->held), g->held);
    g->address += g->held;
    g->held = 0;
    advance(g);
    return;
  }
  copy_words(value, cell, sizeof(value));
  g->run--;
  write(g, value, g->width, g->keep);
  wipe_words(value, sizeof(value));
  advance(g);
}

int cell_bits_end(cell_bits_t* g) {
  int failed = g->failed | (g->run != 0) | (g->at != sizeof(CELL_PROGRAM));
  explicit_bzero(g, sizeof(*g));
  return failed;
}
