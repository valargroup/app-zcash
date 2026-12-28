// The witness bits of the cells and of the values worked out from them, with their addresses.
//
// halo2's prover packs these by running a program from its key: each cell it reads goes to a run of
// bits, and 328 more values are sums and products of earlier ones. A prover that keeps nothing
// on its host has neither the key's program nor the memory its 8,844 values take. This follows
// the same program from a table, cell_steps.h, and keeps only the values a later one reads.
// With hash_bits.c it makes the whole witness. Nothing here branches on a value.
//
// `hinoki-probe steps` writes cell_steps.h from the key's program, and `hinoki-probe witness`
// checks every bit and address against halo2's.

#ifndef CELL_BITS_H
#define CELL_BITS_H

#include <stdint.h>

#include "hash_bits.h"

enum {
  CELL_BITS_PUBLIC = 10,  // The statement's public values.
  CELL_BITS_KEPT = 16,    // The values held for later ones to read: cell_steps.h says how many.
  CELL_BITS_AND = 128,    // Added to a product's count of sums, it marks the product as an AND.
};

// The statement's program, in cell_steps.h. A step is one byte and what follows it:
//   SEEK    the address the next bits go to, in three bytes.
//   READ    how many cells come next. The byte has their width and whether they are kept.
//   PUBLIC  a public value, 64 bits wide. The byte has which.
//   VALUE   a value worked out, 255 bits wide. The byte has its shape and whether it is kept,
//           and after it comes how far back each value it reads was kept.
// A shape is a constant, a sum of values, and products of such sums, each with a weight: 0 adds,
// 1 subtracts, and above that the value is first multiplied by one of the table's constants.
// A product of values that are a bit each is their AND. `cell_steps` in probe/src/main.rs, which
// writes the program, adds CELL_BITS_AND to the count of sums of those products alone.

// Takes a value the program makes: a cell, a public value or a value worked out.
typedef void (*cell_bits_made_t)(void* to, const uint64_t value[4]);

typedef struct {
  const uint8_t (*public_values)[32];
  hash_bits_put_t put;      // Where the bits go, or none.
  cell_bits_made_t made;    // Where the values go, or none.
  void* to;
  uint32_t at;       // The next byte of the program.
  uint32_t address;  // Where the next bits go.
  uint32_t run;      // The cells still to come in this run, their width and whether to keep them.
  uint32_t width;
  uint32_t keep;
  uint32_t kept;  // How many values have been kept.
  uint64_t values[CELL_BITS_KEPT][4];
  // The bits that wait to go on as one run, the last at the top, and how many. The bits below them
  // are of runs that went on, and do not go again.
  uint64_t bits;
  uint32_t held;
  int failed;
} cell_bits_t;

// Starts the program. The public values are those witness.c writes, in its order.
void cell_bits_start(cell_bits_t* g, const uint8_t public_values[CELL_BITS_PUBLIC][32],
                     hash_bits_put_t put, void* to);

// Starts the program for its values and not their bits: `made` takes each one in the program's
// order. gate_stage.c reads the gate equations' operands this way.
void cell_bits_start_values(cell_bits_t* g, const uint8_t public_values[CELL_BITS_PUBLIC][32],
                            cell_bits_made_t made, void* to);

// Takes the next cell, in the order witness.c writes them, and hands its bits to `put`, with
// those of every value that follows from the cells so far.
void cell_bits_cell(cell_bits_t* g, const uint8_t cell[32]);

// Forgets the values. Returns 0, or 1 when the cells were not the program's.
int cell_bits_end(cell_bits_t* g);

#endif
