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
  BINDING_BITS = 4160,
};

static const binding_run_t BINDINGS[BINDING_RUNS] = {
  {189084, 187772, 4, 4, 64, 0},
  {189340, 6, 0, 4, 1, 1},
  {189344, 0, 0, 4, 1, 1},
  {282295, 185468, 64, 64, 8, 0},
  {199639, 187772, 4, 4, 64, 0},
  {199895, 7, 0, 4, 1, 1},
  {199899, 0, 0, 4, 1, 1},
  {302958, 185988, 64, 64, 8, 0},
  {210194, 187772, 4, 4, 64, 0},
  {210450, 8, 0, 4, 1, 1},
  {210454, 0, 0, 4, 1, 1},
  {323621, 186848, 64, 64, 2, 0},
  {323749, 186988, 64, 64, 4, 0},
  {324005, 187256, 64, 64, 2, 0},
  {220749, 188028, 4, 4, 64, 0},
  {221005, 14, 0, 4, 1, 1},
  {221009, 15, 0, 4, 1, 1},
  {221013, 187644, 0, 4, 1, 0},
  {221017, 186556, -4, 4, 15, 0},
  {221077, 187672, 0, 4, 1, 0},
  {221081, 186616, -4, 4, 15, 0},
  {221141, 187704, 0, 4, 1, 0},
  {221145, 186676, -4, 4, 15, 0},
  {221205, 187708, 0, 4, 1, 0},
  {221209, 186736, -4, 4, 15, 0},
  {221269, 186808, -4, 4, 13, 0},
  {221321, 186752, -4, 4, 3, 0},
  {221333, 185980, 0, 4, 1, 0},
  {221337, 187252, -4, 4, 3, 0},
  {221349, 186984, -4, 4, 3, 0},
  {221361, 186844, -4, 4, 9, 0},
  {221397, 187444, -4, 4, 16, 0},
  {221461, 185984, 0, 4, 1, 0},
  {221465, 187504, -4, 4, 15, 0},
  {221525, 187568, -4, 4, 16, 0},
  {221589, 186740, 0, 4, 1, 0},
  {221593, 187628, -4, 4, 15, 0},
  {221653, 187700, -4, 4, 7, 0},
  {221681, 187668, -4, 4, 6, 0},
  {221705, 187640, -4, 4, 3, 0},
  {221717, 186756, 0, 4, 1, 0},
  {221721, 187768, -4, 4, 15, 0},
  {221781, 188284, 4, 4, 72, 0},
  {356627, 188572, 64, 64, 8, 0},
};

#endif
