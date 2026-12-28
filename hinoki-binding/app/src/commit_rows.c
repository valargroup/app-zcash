#include "commit_rows.h"

#include <stddef.h>
#include <string.h>

#include "cx.h"
#include "gf_ops.h"

// The basis's factor `index` at a position. It is the same for positions that differ only in
// bits below `index`.
static gf_t factor(const commit_basis_t* basis, uint32_t index, uint32_t position) {
  gf_t value = {.lo = position};
  for (uint32_t i = 0; i < index; i++) {
    gf_t next = {value.lo ^ basis->normalizers[i].lo, value.hi ^ basis->normalizers[i].hi};
    value = gf_mul(value, next);
  }
  return gf_mul(value, basis->inverses[index]);
}

void commit_basis_start(commit_basis_t* basis) {
  for (uint32_t i = 0; i < COMMIT_BASIS_LOG; i++) {
    gf_t value = {.lo = 1u << i};
    for (uint32_t j = 0; j < i; j++) {
      gf_t next = {value.lo ^ basis->normalizers[j].lo, value.hi ^ basis->normalizers[j].hi};
      value = gf_mul(value, next);
    }
    basis->normalizers[i] = value;
    basis->inverses[i] = gf_inverse(value);
  }
}

void commit_code_start(gf_t* multipliers, const commit_basis_t* basis, uint32_t first,
                       uint32_t rows_log, uint32_t blocks_log) {
  // A run's multiplier is the product of the factors its upper bits pick, which these rows
  // share.
  multipliers[0].lo = 1;
  multipliers[0].hi = 0;
  for (uint32_t bit = 0; bit < blocks_log - rows_log; bit++) {
    gf_t upper = factor(basis, rows_log + bit, first);
    for (uint32_t i = 0; i < 1u << bit; i++) {
      multipliers[(1u << bit) + i] = gf_mul(multipliers[i], upper);
    }
  }
}

void commit_code_end(gf_t* rows, const commit_basis_t* basis, uint32_t first, uint32_t rows_log,
                     uint32_t lanes) {
  // The encoder's last stages, on these rows alone.
  for (uint32_t stage = rows_log; stage-- > 0;) {
    uint32_t half = 1u << stage;
    for (uint32_t start = 0; start < 1u << rows_log; start += 2 * half) {
      gf_t twiddle = factor(basis, stage, first + start);
      for (uint32_t row = start; row < start + half; row++) {
        for (uint32_t lane = 0; lane < lanes; lane++) {
          gf_t* low = &rows[row * lanes + lane];
          gf_t* high = &rows[(row + half) * lanes + lane];
          gf_t product = gf_mul(*high, twiddle);
          low->lo ^= product.lo;
          low->hi ^= product.hi;
          high->lo ^= low->lo;
          high->hi ^= low->hi;
        }
      }
    }
  }
}

void commit_rows_start(commit_rows_t* g, const commit_basis_t* basis, uint32_t first,
                       uint32_t lane, uint32_t lanes) {
  memset(g, 0, offsetof(commit_rows_t, rows) + (lanes << COMMIT_ROWS_LOG) * sizeof(gf_t));
  g->basis = basis;
  g->first = first;
  g->part = (commit_part_t){lane, lanes, 0, COMMIT_LANES << COMMIT_BLOCKS_LOG};
  commit_code_start(g->multipliers, basis, first, COMMIT_ROWS_LOG, COMMIT_BLOCKS_LOG);
  cx_trng_get_random_data((uint8_t*)&g->mask, sizeof(g->mask));
  for (uint32_t i = 0; i < COMMIT_ROWS_RUNS; i++) {
    g->masked[i] = gf_mul(g->mask, g->multipliers[i]);
  }
}

void commit_rows_add(void* rows, uint32_t at, gf_t word) {
  commit_rows_t* g = rows;
  uint32_t block = at / COMMIT_LANES, run = block >> COMMIT_ROWS_LOG;
  uint32_t lane = at % COMMIT_LANES - g->part.lane;
  if (lane >= g->part.lanes) {
    return;
  }
  word.lo ^= g->mask.lo;
  word.hi ^= g->mask.hi;
  gf_t product = gf_mul(word, g->multipliers[run]);
  gf_t* sum = &g->rows[block % (1 << COMMIT_ROWS_LOG) * g->part.lanes + lane];
  // The sum hides the product before the mask's own comes off: it starts from pads.
  sum->lo = (sum->lo ^ product.lo) ^ g->masked[run].lo;
  sum->hi = (sum->hi ^ product.hi) ^ g->masked[run].hi;
}

void commit_rows_end(commit_rows_t* g) {
  commit_code_end(g->rows, g->basis, g->first, COMMIT_ROWS_LOG, g->part.lanes);
}
