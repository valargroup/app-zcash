// Where the message the prover commits to holds what, for the key switch statement.
// `hinoki-probe layout` writes this from the prover's key.

#ifndef COMMIT_LAYOUT_H
#define COMMIT_LAYOUT_H

#include <stdint.h>

enum {
  COMMIT_DATA_WORDS = 3692,  // The words at the message's end that hold data.
  COMMIT_FINAL_LANES = 128,  // The mixer's lanes.
  // Of the data's words:
  COMMIT_TAIL = 2791,  // the first the bridge pads,
  COMMIT_ROUNDS = 2836,  // the first that pads a round,
  COMMIT_ROUND_COUNT = 40,  // and how many do,
  COMMIT_PALLAS = 2876,  // the first of a Pallas pad, which is two words,
  COMMIT_PALLAS_COUNT = 31,  // and how many Pallas pads there are,
  COMMIT_MASKS = 2941,  // the first mask,
  COMMIT_MASK_COUNT = 751,  // and how many masks there are.
  COMMIT_WORK_BYTES = 8,  // The bytes of a nonce in the opening's streams.
};

// The bytes that name the commitment's policy to a transcript.
static const uint8_t COMMIT_FRAME[6] = {205, 13, 4, 84, 3, 71};

// The runs of the Pallas pads, and of the masks, whose every third is the product of the two
// before it.
static const uint16_t COMMIT_PALLAS_TRIPLES[2][2] = {{25, 31}, {31, 31}};
static const uint16_t COMMIT_MASK_TRIPLES[2][2] = {{450, 540}, {575, 581}};

#endif
