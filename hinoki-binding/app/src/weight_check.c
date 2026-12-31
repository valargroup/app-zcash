#include "weight_check.h"

#include <string.h>

// Writes the first `count` powers of `base`, and returns the next.
static gf_t powers(gf_t* table, uint32_t count, gf_t base) {
  gf_t power = GF_ONE;
  for (uint32_t i = 0; i < count; i++) {
    table[i] = power;
    power = gf_mul(power, base);
  }
  return power;
}

void weight_point_fill(weight_point_t* point, gf_t key) {
  gf_t step = powers(point->low, 64, key);
  step = powers(point->middle, 64, step);
  powers(point->high, sizeof(point->high) / sizeof(gf_t), step);
}

void weight_sum_start(weight_sum_t* s, const weight_point_t* point) {
  memset(s, 0, sizeof(*s));
  memset(s->keys, 0xff, sizeof(s->keys));
  memset(s->wires, 0xff, sizeof(s->wires));
  s->point = point;
}

// Moves an entry of the table into the total.
static void leave(weight_sum_t* s, uint32_t entry) {
  uint32_t key = s->keys[entry];
  if (key != UINT32_MAX) {
    gf_t upper = gf_mul(s->point->middle[entry], s->point->high[key >> 6]);
    s->total = gf_add(s->total, gf_mul(s->sums[entry], upper));
    s->sums[entry] = (gf_t){0, 0};
  }
}

// Moves the coefficients held back at `place` into the table.
static void settle(weight_sum_t* s, uint32_t place) {
  uint32_t wire = s->wires[place];
  if (wire == UINT32_MAX) {
    return;
  }
  uint32_t entry = wire >> 6 & 63;
  if (s->keys[entry] != wire >> 6) {
    leave(s, entry);
    s->keys[entry] = wire >> 6;
  }
  s->sums[entry] = gf_add(s->sums[entry], gf_mul(s->recent[place], s->point->low[wire & 63]));
}

void weight_sum_add(weight_sum_t* s, uint32_t wire, gf_t coefficient) {
  uint32_t place = (wire ^ wire >> 4) % WEIGHT_RECENT;
  if (s->wires[place] != wire) {
    settle(s, place);
    s->wires[place] = wire;
    s->recent[place] = (gf_t){0, 0};
  }
  s->recent[place] = gf_add(s->recent[place], coefficient);
}

gf_t weight_sum_end(weight_sum_t* s) {
  for (uint32_t place = 0; place < WEIGHT_RECENT; place++) {
    settle(s, place);
  }
  for (uint32_t entry = 0; entry < 64; entry++) {
    leave(s, entry);
  }
  return s->total;
}
