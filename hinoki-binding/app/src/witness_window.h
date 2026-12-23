// A run of the witness's bits held in memory, for the passes that read the witness by address.
//
// The witness is 257,382 bits, 32 KB, and its generators write it in their own order. A pass
// that takes each slot's bits in the order of their addresses makes the witness once for each
// window and keeps the bits that fall in it.

#ifndef WITNESS_WINDOW_H
#define WITNESS_WINDOW_H

#include "witness_bits.h"

enum {
  WITNESS_WINDOW_BITS = 1 << 16,
  // The bits kept past a window's end, so that a slot that starts in the window is whole.
  WITNESS_WINDOW_OVER = 256,
  WITNESS_WINDOW_HELD = WITNESS_WINDOW_BITS + WITNESS_WINDOW_OVER,
};

typedef struct {
  uint32_t start;  // The address of the first bit.
  // A run that ends at the last bit kept is written to the word after it too.
  uint64_t words[WITNESS_WINDOW_HELD / 64 + 1];
} witness_window_t;

// Fills the window with the witness's bits from `start` on, and copies out the public values
// if asked. Returns as witness_bits_write.
int witness_window_fill(witness_window_t* w, const witness_input_t* input, uint32_t start,
                        uint8_t public_values[CELL_BITS_PUBLIC][32]);

// Every fourth bit of the columns that hold the cells' values, which are the witness's first,
// for the passes that read all of them a row at a time: the bits whose address is `residue`
// more than a multiple of four. A column is a power of two of bits, so these are the rows with
// that residue in every column.
enum {
  WITNESS_ROWS_STEP = 4,
  WITNESS_ROWS_BITS = 1 << 18,  // The bits of those columns. The hashes' bits follow them.
};

typedef struct {
  uint32_t residue;
  // Bit `address / 4` is the bit at `address`.
  uint64_t words[WITNESS_ROWS_BITS / WITNESS_ROWS_STEP / 64];
} witness_rows_t;

// Fills `w` with the witness's bits at the addresses with `residue`. Returns as
// witness_bits_write.
int witness_rows_fill(witness_rows_t* w, const witness_input_t* input, uint32_t residue);

// The bit at `address`, which has the residue the rows were filled with.
static inline uint64_t witness_rows_bit(const witness_rows_t* w, uint32_t address) {
  uint32_t at = address / WITNESS_ROWS_STEP;
  return w->words[at / 64] >> (at % 64) & 1;
}

// Sets `value` to the `width` bits at `address`, which start in the window.
void witness_window_value(const witness_window_t* w, uint32_t address, uint32_t width,
                          uint64_t value[4]);

#endif
