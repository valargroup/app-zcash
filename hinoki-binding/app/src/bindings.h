// The equalities that tie the hash circuit's bits to the rest of the witness, as runs.
// `hinoki-probe bindings` writes this from the prover's key.

#ifndef BINDINGS_H
#define BINDINGS_H

#include <stdint.h>

// A run of equalities, each of `width` bits: their slots follow each other from address
// `slots`, and their cells are `step` bits apart from address `cells`. A run with no
// step and one equality whose `constant` is set ties its slots to the bits of `cells`.
typedef struct {
  uint32_t slots;
  uint32_t cells;
  int8_t step;
  uint8_t width;
  uint8_t count;
  uint8_t constant;
} binding_run_t;

enum {
  BINDING_RUNS = 44,
  BINDING_BITS = 4128,
};

static const binding_run_t BINDINGS[BINDING_RUNS] = {
  {189052, 187772, 4, 4, 64, 0},
  {189308, 6, 0, 4, 1, 1},
  {189312, 0, 0, 4, 1, 1},
  {282295, 185468, 64, 64, 8, 0},
  {199607, 187772, 4, 4, 64, 0},
  {199863, 7, 0, 4, 1, 1},
  {199867, 0, 0, 4, 1, 1},
  {302958, 185988, 64, 64, 8, 0},
  {210162, 187772, 4, 4, 64, 0},
  {210418, 8, 0, 4, 1, 1},
  {210422, 0, 0, 4, 1, 1},
  {323621, 186848, 64, 64, 2, 0},
  {323749, 186988, 64, 64, 4, 0},
  {324005, 187256, 64, 64, 2, 0},
  {220717, 188028, 4, 4, 64, 0},
  {220973, 14, 0, 4, 1, 1},
  {220977, 15, 0, 4, 1, 1},
  {220981, 187644, 0, 4, 1, 0},
  {220985, 186556, -4, 4, 15, 0},
  {221045, 187672, 0, 4, 1, 0},
  {221049, 186616, -4, 4, 15, 0},
  {221109, 187704, 0, 4, 1, 0},
  {221113, 186676, -4, 4, 15, 0},
  {221173, 187708, 0, 4, 1, 0},
  {221177, 186736, -4, 4, 15, 0},
  {221237, 186808, -4, 4, 13, 0},
  {221289, 186752, -4, 4, 3, 0},
  {221301, 185980, 0, 4, 1, 0},
  {221305, 187252, -4, 4, 3, 0},
  {221317, 186984, -4, 4, 3, 0},
  {221329, 186844, -4, 4, 9, 0},
  {221365, 187444, -4, 4, 16, 0},
  {221429, 185984, 0, 4, 1, 0},
  {221433, 187504, -4, 4, 15, 0},
  {221493, 187568, -4, 4, 16, 0},
  {221557, 186740, 0, 4, 1, 0},
  {221561, 187628, -4, 4, 15, 0},
  {221621, 187700, -4, 4, 7, 0},
  {221649, 187668, -4, 4, 6, 0},
  {221673, 187640, -4, 4, 3, 0},
  {221685, 186756, 0, 4, 1, 0},
  {221689, 187768, -4, 4, 15, 0},
  {221749, 188284, 4, 4, 64, 0},
  {356627, 188540, 64, 64, 8, 0},
};

#endif
