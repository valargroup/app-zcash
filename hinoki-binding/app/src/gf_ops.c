#include "gf_ops.h"

gf_t gf_select(const gf_t* table, uint32_t stride, uint32_t count, uint32_t index) {
  gf_t r = {0, 0};
  for (uint32_t i = 0; i < count; i++, table += stride) {
    // All ones where the index is this entry's.
    uint64_t keep = 0 - (((uint64_t)(i ^ index) - 1) >> 63);
    r.lo |= table->lo & keep;
    r.hi |= table->hi & keep;
  }
  return r;
}

void gf_equality(gf_t* table, const gf_t* point, uint32_t count) {
  table[0] = GF_ONE;
  for (uint32_t i = 0; i < count; i++) {
    for (uint32_t j = 0; j < 1u << i; j++) {
      gf_t high = gf_mul(table[j], point[i]);
      table[j] = gf_add(table[j], high);
      table[j + (1u << i)] = high;
    }
  }
}

uint32_t gf_chunks_fill(gf_t (*tables)[16], const gf_t* point, uint32_t count) {
  uint32_t filled = 0;
  for (; count > 0; filled++) {
    uint32_t take = count < 4 ? count : 4;
    gf_equality(tables[filled], point, take);
    point += take;
    count -= take;
  }
  return filled;
}

gf_t gf_chunks_weight(const gf_t (*tables)[16], uint32_t count, uint32_t index) {
  gf_t weight = GF_ONE;
  for (uint32_t i = 0; i < count; i++) {
    gf_t part = tables[i][index >> (4 * i) & 15];
    weight = i == 0 ? part : gf_mul(weight, part);
  }
  return weight;
}

gf_t gf_inverse(gf_t a) {
  // a to 2^128 - 2: the product of its squares from the second to the last.
  gf_t r = GF_ONE;
  for (uint32_t i = 1; i < 128; i++) {
    a = gf_mul(a, a);
    r = gf_mul(r, a);
  }
  return r;
}

gf_t gf_power_steady(uint64_t lo, uint64_t hi) {
  // The upper word's part is the generator to `hi`, squared 64 times.
  gf_t upper = gf_power(hi);
  for (uint32_t i = 0; i < 64; i++) {
    upper = gf_mul(upper, upper);
  }
  return gf_mul(gf_power(lo), upper);
}
