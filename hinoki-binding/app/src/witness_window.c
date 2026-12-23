#include "witness_window.h"

#include <string.h>

// A `hash_bits_put_t` for a window: keeps the bits of a run that fall in it. Which do depends
// on the run's address alone.
static void keep(void* to, uint32_t address, uint64_t bits, uint32_t count) {
  witness_window_t* w = to;
  if (address + count <= w->start || address >= w->start + WITNESS_WINDOW_HELD) {
    return;
  }
  if (address < w->start) {
    bits >>= w->start - address;
    address = w->start;
  }
  uint32_t at = address - w->start;
  w->words[at / 64] |= bits << (at % 64);
  if (at % 64 != 0) {
    w->words[at / 64 + 1] |= bits >> (64 - at % 64);
  }
}

int witness_window_fill(witness_window_t* w, const witness_input_t* input, uint32_t start,
                        uint8_t public_values[CELL_BITS_PUBLIC][32]) {
  memset(w, 0, sizeof(*w));
  w->start = start;
  return witness_bits_public(input, keep, w, public_values);
}

void witness_window_value(const witness_window_t* w, uint32_t address, uint32_t width,
                          uint64_t value[4]) {
  uint32_t at = address - w->start;
  uint32_t shift = at % 64;
  memset(value, 0, 4 * sizeof(uint64_t));
  for (uint32_t i = 0; 64 * i < width; i++) {
    uint32_t left = width - 64 * i;
    uint64_t word = w->words[at / 64 + i] >> shift;
    if (shift != 0 && 64 - shift < left) {
      word |= w->words[at / 64 + i + 1] << (64 - shift);
    }
    value[i] = left < 64 ? word & (~(uint64_t)0 >> (64 - left)) : word;
  }
}
