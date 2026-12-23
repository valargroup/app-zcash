#include "gf_ops.h"

gf_t gf_select(const gf_t* table, uint32_t count, uint32_t index) {
  gf_t r = {0, 0};
  for (uint32_t i = 0; i < count; i++) {
    // All ones where the index is this entry's.
    uint64_t keep = 0 - (((uint64_t)(i ^ index) - 1) >> 63);
    r.lo |= table[i].lo & keep;
    r.hi |= table[i].hi & keep;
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

gf_t gf_inverse(gf_t a) {
  // a to 2^128 - 2: the product of its squares from the second to the last.
  gf_t r = GF_ONE;
  for (uint32_t i = 1; i < 128; i++) {
    a = gf_mul(a, a);
    r = gf_mul(r, a);
  }
  return r;
}
