#include "cell_bits.h"

#include <string.h>

#include "cx.h"
#include "os_utils.h"
#include "words.h"

enum { SEEK, READ, PUBLIC, VALUE };

// The widths a cell can have.
static const uint8_t WIDTHS[4] = {1, 4, 64, 255};

// Sets `a` to a + b in the field.
static void add(uint64_t a[4], const uint64_t b[4]) {
  uint64_t less[4];
  add_masked(a, b, ~(uint64_t)0);
  // Keeps the sum less the modulus unless that borrowed.
  uint64_t keep = subtract(less, a, BASE_MODULUS) - 1;
  for (int i = 0; i < 4; i++) {
    a[i] = (less[i] & keep) | (a[i] & ~keep);
  }
}

// Sets `a` to a - b in the field.
static void sub(uint64_t a[4], const uint64_t b[4]) {
  uint64_t borrow = subtract(a, a, b);
  add_masked(a, BASE_MODULUS, 0 - borrow);
}

// Sets `a` to a * b in the field, with the SDK's multiplication.
static void multiply(cell_bits_t* g, uint64_t a[4], const uint64_t b[4]) {
  uint8_t x[32], y[32], modulus[32], product[32];
  reverse(x, (const uint8_t*)a);
  reverse(y, (const uint8_t*)b);
  reverse(modulus, (const uint8_t*)BASE_MODULUS);
  g->failed |= cx_math_multm_no_throw(product, x, y, modulus, sizeof(product)) != CX_OK;
  reverse((uint8_t*)a, product);
  explicit_bzero(x, sizeof(x));
  explicit_bzero(y, sizeof(y));
  explicit_bzero(product, sizeof(product));
}

// Adds `value` to `sum` under a shape's weight.
static void add_weighted(cell_bits_t* g, uint64_t sum[4], uint32_t weight,
                         const uint64_t value[4]) {
  if (weight == 0) {
    add(sum, value);
  } else if (weight == 1) {
    sub(sum, value);
  } else {
    uint64_t scaled[4];
    memcpy(scaled, value, sizeof(scaled));
    multiply(g, scaled, g->steps->weights[weight - 2]);
    add(sum, scaled);
    explicit_bzero(scaled, sizeof(scaled));
  }
}

// Sets `sum` to the shape's next sum of kept values, which the program's next bytes name.
static void sum_of(cell_bits_t* g, const uint8_t** shape, uint64_t sum[4]) {
  memset(sum, 0, 4 * sizeof(uint64_t));
  for (uint32_t terms = *(*shape)++; terms > 0; terms--) {
    uint32_t back = g->steps->program[g->at++];
    add_weighted(g, sum, *(*shape)++, g->values[(g->kept - back) % CELL_BITS_KEPT]);
  }
}

// Works out a value of the shape at `shape`.
static void value_of(cell_bits_t* g, const uint8_t* shape, uint64_t value[4]) {
  uint64_t sum[4], product[4];
  uint32_t constant = *shape++;
  sum_of(g, &shape, value);
  if (constant > 0) {
    add(value, g->steps->weights[constant - 1]);
  }
  for (uint32_t products = *shape++; products > 0; products--) {
    uint32_t weight = *shape++;
    uint32_t sums = *shape++;
    sum_of(g, &shape, product);
    for (sums--; sums > 0; sums--) {
      sum_of(g, &shape, sum);
      multiply(g, product, sum);
    }
    add_weighted(g, value, weight, product);
  }
  explicit_bzero(sum, sizeof(sum));
  explicit_bzero(product, sizeof(product));
}

// Hands on the low `width` bits of `value` as the next bits, and keeps the value if asked.
static void write(cell_bits_t* g, const uint64_t value[4], uint32_t width, uint32_t keep) {
  for (uint32_t i = 0; width > 0; i++) {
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
  const uint8_t* program = g->steps->program;
  while (g->run == 0 && g->at < g->steps->length) {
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
      default:
        value_of(g, g->steps->shapes + g->steps->shape_at[step & 31], value);
        write(g, value, 255, step >> 5 & 1);
        explicit_bzero(value, sizeof(value));
    }
  }
}

void cell_bits_start(cell_bits_t* g, const cell_steps_t* steps,
                     const uint8_t public_values[CELL_BITS_PUBLIC][32], hash_bits_put_t put,
                     void* to) {
  memset(g, 0, sizeof(*g));
  g->steps = steps;
  g->public_values = public_values;
  g->put = put;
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
  memcpy(value, cell, sizeof(value));
  g->run--;
  write(g, value, g->width, g->keep);
  explicit_bzero(value, sizeof(value));
  advance(g);
}

int cell_bits_end(cell_bits_t* g) {
  int failed = g->failed | (g->run != 0) | (g->at != g->steps->length);
  explicit_bzero(g, sizeof(*g));
  return failed;
}

#include "cell_steps.h"
