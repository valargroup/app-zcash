#include "weight_check.h"

#include <string.h>

#include "blake3_chunk.h"
#include "os_utils.h"

void weight_point_fill(weight_point_t* point, const uint8_t random[32]) {
  blake3_chunk_t mode;
  gf_t coordinates[WEIGHT_WIRES_LOG + 1];
  blake3_chunk_keyed(&mode, random);
  blake3_chunk_output(&mode, NULL, 0, 0, (uint8_t*)coordinates, sizeof(coordinates));
  gf_equality(point->low, coordinates, 6);
  gf_equality(point->middle, coordinates + 6, 6);
  gf_equality(point->high, coordinates + 12, WEIGHT_WIRES_LOG + 1 - 12);
  explicit_bzero(coordinates, sizeof(coordinates));
  explicit_bzero(&mode, sizeof(mode));
}

void weight_sum_start(weight_sum_t* s, const weight_point_t* point) {
  memset(s, 0, sizeof(*s));
  memset(s->keys, 0xff, sizeof(s->keys));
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

void weight_sum_add(weight_sum_t* s, uint32_t wire, gf_t coefficient) {
  uint32_t entry = wire >> 6 & 63;
  if (s->keys[entry] != wire >> 6) {
    leave(s, entry);
    s->keys[entry] = wire >> 6;
  }
  s->sums[entry] = gf_add(s->sums[entry], gf_mul(coefficient, s->point->low[wire & 63]));
}

gf_t weight_sum_end(weight_sum_t* s) {
  for (uint32_t entry = 0; entry < 64; entry++) {
    leave(s, entry);
  }
  return s->total;
}
