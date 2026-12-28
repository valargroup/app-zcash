#include "witness_window.h"

#include <string.h>

_Static_assert(WITNESS_ROWS_STEP == 4, "keep_rows takes every fourth bit");
_Static_assert(WITNESS_ROWS_BITS % (64 * WITNESS_ROWS_STEP) == 0, "the rows fill their words");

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

// A `hash_bits_put_t` for rows: keeps the bits of a run that are in the rows' columns and whose
// addresses have the residue. Which do depends on the run's address alone.
static void keep_rows(void* to, uint32_t address, uint64_t bits, uint32_t count) {
  witness_rows_t* w = to;
  uint32_t i = (w->residue - address) % WITNESS_ROWS_STEP;
  if (i >= count || address + i >= WITNESS_ROWS_BITS) {
    return;
  }
  uint32_t at = (address + i) / WITNESS_ROWS_STEP;
  // Every fourth bit from the first one kept, moved down to lie one after the other: two to a
  // byte, four to two bytes, eight to four, then all sixteen. A run has no bit past its count.
  uint64_t kept = bits >> i & 0x1111111111111111;
  kept = (kept | kept >> 3) & 0x0303030303030303;
  kept = (kept | kept >> 6) & 0x000f000f000f000f;
  kept = (kept | kept >> 12) & 0x000000ff000000ff;
  kept = (kept | kept >> 24) & 0xffff;
  w->words[at / 64] |= kept << (at % 64);
  // The sixteen fit in a word up to its place 48, and past that end in the word after it. The last
  // word has none, and what would go there is past the rows' columns.
  if (at % 64 > 48 && at / 64 + 1 < sizeof(w->words) / sizeof(w->words[0])) {
    w->words[at / 64 + 1] |= kept >> (64 - at % 64);
  }
}

int witness_rows_fill(witness_rows_t* w, const witness_input_t* input, uint32_t residue) {
  memset(w, 0, sizeof(*w));
  w->residue = residue;
  return witness_bits_write(input, keep_rows, w);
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
