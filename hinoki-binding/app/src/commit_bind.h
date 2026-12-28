// The binding values: two sums of the message's words, each with weights that the commitment's
// root picks.
//
// halo2's prover adds them up over the message it holds. This takes the message's words a window at
// a time, in any order within the window, as commit_message.c hands them on. The weights are
// public. The time does not depend on the words.

#ifndef COMMIT_BIND_H
#define COMMIT_BIND_H

#include "commit_message.h"

enum {
  COMMIT_BIND_SAMPLES = 2,
  COMMIT_BIND_WORDS = 512,  // The words a window holds: 8 KB. A multiple of COMMIT_LANES.
};

typedef struct {
  // What each bit of a block's number multiplies its weight by, and the weight of each lane.
  gf_t factors[COMMIT_BIND_SAMPLES][COMMIT_BLOCKS_LOG];
  gf_t powers[COMMIT_BIND_SAMPLES][COMMIT_LANES];
  gf_t sums[COMMIT_BIND_SAMPLES];
  uint32_t first;  // The window's first word.
  gf_t words[COMMIT_BIND_WORDS];
} commit_bind_t;

// Draws the two points that a root and the mixer's seed pick. A word's weight under a point
// is a power of the point for its lane, times the basis's weight of its block at the point's
// power COMMIT_LANES.
void commit_bind_points(gf_t points[COMMIT_BIND_SAMPLES], const uint8_t root[32],
                        const uint8_t mixer[32]);

// Draws the weights for a root and the mixer's seed, and clears the sums.
void commit_bind_start(commit_bind_t* b, const commit_basis_t* basis, const uint8_t root[32],
                       const uint8_t mixer[32]);

// Starts the window at word `first`, a multiple of COMMIT_BIND_WORDS.
void commit_bind_window(commit_bind_t* b, uint32_t first);

// A `commit_put_t`: keeps a part of the message's word `at` if the window `bind` holds it.
void commit_bind_add(void* bind, uint32_t at, gf_t word);

// Adds the window's words to the sums, once every part of them is in.
void commit_bind_sum(commit_bind_t* b);

// Writes the values, the first sum and then the second.
void commit_bind_end(const commit_bind_t* b, uint8_t values[COMMIT_BIND_SAMPLES * sizeof(gf_t)]);

#endif
