// The witness bits of the cells and of the values worked out from them, with their addresses.
//
// The prover packs these by running a program from its key: each cell it reads goes to a run of
// bits, and 328 more values are sums and products of earlier ones. A prover that keeps nothing
// on its host has neither the key's program nor the memory its 8,844 values take. This follows
// the same program from a table, cell_steps.h, and keeps only the values a later one reads.
// With hash_bits.c it makes the whole witness. Nothing here branches on a value.
//
// `hinoki-probe steps` writes cell_steps.h from the key's program, and `hinoki-probe witness`
// checks every bit and address against the prover's.

#ifndef CELL_BITS_H
#define CELL_BITS_H

#include <stdint.h>

#include "hash_bits.h"

enum {
  CELL_BITS_PUBLIC = 10,  // The statement's public values.
  CELL_BITS_KEPT = 16,    // The values held for later ones to read: cell_steps.h says how many.
};

// The statement's program. A step is one byte and what follows it:
//   SEEK    the address the next bits go to, in three bytes.
//   READ    how many cells come next. The byte has their width and whether they are kept.
//   PUBLIC  a public value, 64 bits wide. The byte has which.
//   VALUE   a value worked out, 255 bits wide. The byte has its shape and whether it is kept,
//           and after it comes how far back each value it reads was kept.
// A shape is a constant, a sum of values, and products of such sums, each with a weight: 0 adds,
// 1 subtracts, and above that the value is first multiplied by an entry of `weights`.
typedef struct {
  const uint8_t* program;
  uint32_t length;
  const uint8_t* shapes;
  const uint8_t* shape_at;  // Where each shape starts in `shapes`.
  const uint64_t (*weights)[4];
} cell_steps_t;

// The statement's steps, from cell_steps.h.
extern const cell_steps_t CELL_STEPS;

typedef struct {
  const cell_steps_t* steps;
  const uint8_t (*public_values)[32];
  hash_bits_put_t put;
  void* to;
  uint32_t at;       // The next byte of the program.
  uint32_t address;  // Where the next bits go.
  uint32_t run;      // The cells still to come in this run, their width and whether to keep them.
  uint32_t width;
  uint32_t keep;
  uint32_t kept;  // How many values have been kept.
  uint64_t values[CELL_BITS_KEPT][4];
  int failed;
} cell_bits_t;

// Starts the program. The public values are those witness.c writes, in its order.
void cell_bits_start(cell_bits_t* g, const cell_steps_t* steps,
                     const uint8_t public_values[CELL_BITS_PUBLIC][32], hash_bits_put_t put,
                     void* to);

// Takes the next cell, in the order witness.c writes them, and hands its bits to `put`, with
// those of every value that follows from the cells so far.
void cell_bits_cell(cell_bits_t* g, const uint8_t cell[32]);

// Forgets the values. Returns 0, or 1 when a call failed or the cells were not the program's.
int cell_bits_end(cell_bits_t* g);

#endif
