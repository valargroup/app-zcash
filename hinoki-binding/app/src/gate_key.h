// The key's gate equations as the sumchecks over the witness's slots read them.
//
// The prover holds the equations as its key's tables and works out from them a weight for each
// of the witness's 8,844 slots, 280 KB, and a weight for each of the 1,220 equations, 39 KB. A
// prover that keeps nothing on its host has room for neither. This follows the equations from
// tables in flash, gate_steps.h, which name for each slot the equations and products that read
// it, in the order of the slots' addresses, and works out each weight as it is wanted.
//
// Every value here is public: the key's, or made from the transcript's challenges. A value
// called scaled is written as itself times 2^256, so that field_product of it and a value as
// it is written is their product.
//
// `hinoki-probe gates` writes gate_steps.h from the key, and `hinoki-probe stages` checks the
// stage built on this against the prover's.

#ifndef GATE_KEY_H
#define GATE_KEY_H

#include <stdint.h>

#include "cell_bits.h"
#include "transcript.h"

enum {
  GATE_LOG = 11,      // An equation and a product are each numbered in 11 bits.
  GATE_PART_LOG = 4,  // The bits of a number that pick from each of a point's first two tables.
  GATE_BITS_LOG = 18,
  GATE_BITS = 1 << GATE_BITS_LOG,  // The slots' addresses are below this.
  GATE_SLOTS_END = 0xffffffff,     // The address after the last slot's.
  GATE_CUBE_LOG = 20,              // The witness grid's bits are numbered in 20 bits.
  GATE_COLUMN_BITS_MAX = 55,       // The bits of a bridge column's sum.
  // The most bits whose weights wait while the slots' limbs are read in order: gate_steps.h's
  // GATE_AHEAD is how many do.
  GATE_AHEAD_MAX = 32,
};

// Sets `a`, a value as it is written, to itself scaled.
void gate_scaled(uint64_t a[4]);
// Sets `a`, a scaled value, to itself as it is written.
void gate_plain(uint64_t a[4]);

// The weights a point gives the corners of its cube, as three tables whose entries multiply:
// corner `i` has low[i % 16] * middle[i / 16 % 16] * high[i / 256]. The prover's `eq_table`
// holds each product, 64 KB.
typedef struct {
  uint64_t low[1 << GATE_PART_LOG][4];
  uint64_t middle[1 << GATE_PART_LOG][4];
  uint64_t high[1 << (GATE_LOG - 2 * GATE_PART_LOG)][4];
} gate_corners_t;

// Fills the tables for a point of scaled values. Their entries are scaled.
void gate_corners(gate_corners_t* c, const uint64_t point[GATE_LOG][4]);

// Sets `weight` to corner `index`'s, scaled.
void gate_corner(const gate_corners_t* c, uint32_t index, uint64_t weight[4]);

// Starts the proof's transcript with what the key and the instance give it.
void gate_head(transcript_t* t, const uint8_t public_values[CELL_BITS_PUBLIC][32]);

// Sets `constant` to the equations' constants under their weights, less the public values
// under theirs, as it is written.
void gate_constant(const gate_corners_t* equations,
                   const uint8_t public_values[CELL_BITS_PUBLIC][32], uint64_t constant[4]);

// Sets `weight` to what product `index`'s second sum is multiplied by: its equation's weight
// times its own, scaled.
void gate_product_weight(const gate_corners_t* equations, uint32_t index, uint64_t weight[4]);

// The slots that an equation or a product reads, in the order of their addresses.
typedef struct {
  const gate_corners_t* equations;
  const gate_corners_t* products;  // The corners of the gate rounds' point, or none before them.
  uint64_t eta[2][4];              // The challenge that adds the products' sums, and its square.
  uint32_t at;                     // The next byte of the table.
  uint32_t address;                // The slot's first bit, or GATE_SLOTS_END after the last.
  uint32_t width;
  uint32_t terms;  // How many equations and products read it.
} gate_slots_t;

// Starts at the first slot. With `products` and the scaled `eta`, a slot's weight includes
// what the gate rounds project onto it, as the prover's `project_factors`.
void gate_slots_start(gate_slots_t* s, const gate_corners_t* equations,
                      const gate_corners_t* products, const uint64_t eta[4]);

// Sets `weight` to the slot's, scaled, and moves to the next slot.
void gate_slots_weight(gate_slots_t* s, uint64_t weight[4]);

#endif
