#include "open_weights.h"

#include <string.h>

// The sum of the `coefficients` at the one bits of `mask`, as halo2's `BitLinearMap::at`.
// The mask moves down a bit at a time, because a shift of 64 bits by a count is a call to the
// compiler's library on this processor.
static gf_t bits_sum(const gf_t* coefficients, gf_t mask) {
  gf_t sum = {0, 0};
  for (uint32_t bit = 0; bit < 64; bit++, mask.lo >>= 1, mask.hi >>= 1) {
    sum = gf_add(sum, gf_keep(coefficients[bit], mask.lo & 1));
    sum = gf_add(sum, gf_keep(coefficients[64 + bit], mask.hi & 1));
  }
  return sum;
}

void open_weights_start(open_weights_t* w, const trace_claim_t* claim, const host_data_t* host,
                        const uint8_t key[32]) {
  transcript_t challenges = claim->challenges;
  memset(w, 0, sizeof(*w));
  w->claim = claim;
  w->host = host;
  w->key = key;
  for (uint32_t i = 0; i < TRACE_LANES; i++) {
    transcript_sample(&challenges, &w->delta[i], sizeof(gf_t));
  }
  gf_chunks_fill(w->tables, claim->point + TRACE_LANE_LOG, TRACE_WORD_LOG);
  // As halo2's `packed_map`: for each bit of a word's weight, the packing's form of the
  // lanes' weights moved up to that bit. The form adds up the squares of the challenges at a
  // value's one bits, which is the square of the challenges' own sum there.
  for (uint32_t lane = 0; lane < TRACE_LANES; lane++) {
    gf_t moved = claim->weight;
    for (uint32_t bit = 0; bit < TRACE_LANE_LOG; bit++) {
      gf_t x = claim->point[bit];
      moved = gf_mul(moved, lane >> bit & 1 ? x : gf_add(x, GF_ONE));
    }
    gf_t dual = trace_dual(lane);
    for (uint32_t bit = 0; bit < TRACE_LANES; bit++) {
      gf_t sum = bits_sum(w->delta, moved);
      w->map[bit] = gf_add(w->map[bit], gf_mul(dual, gf_square(sum)));
      moved = gf_times_x(moved);
    }
  }
}

gf_t open_weights_at(open_weights_t* w, uint32_t index, uint32_t run) {
  const trace_claim_t* c = w->claim;
  if (index < COMMIT_MASKS) {
    return bits_sum(w->map, gf_chunks_weight(w->tables, 4, index));
  }
  index -= COMMIT_MASKS;
  if (index < TRACE_MASKS) {
    gf_t weight = trace_mask_weight(c, w->host, w->key, &w->records[run], index, &w->lost);
    return gf_mul(weight, c->multiplier);
  }
  index -= TRACE_MASKS;
  if (index < TRACE_LANES) {
    // A seed of the packing: its challenge's square, and eta times the challenge.
    return gf_mul(w->delta[index], gf_add(w->delta[index], c->eta));
  }
  // The packing's blind, and its square.
  return index == TRACE_LANES ? c->eta : GF_ONE;
}
