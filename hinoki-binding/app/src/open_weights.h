// The weights the commitment's opening gives the data's words, each worked out when it is
// read. All public.
//
// The prover holds them as a table, 59 KB. A word of the witness's bits takes its weight from
// its place, through 128 sums the trace packing leaves. A mask takes the weight its stage
// left: the BitZ stage's come back from the host under tags, and the rest follow from the
// claims.

#ifndef OPEN_WEIGHTS_H
#define OPEN_WEIGHTS_H

#include "trace_stage.h"

enum {
  // A lane of the mixer has a word in each of this many runs of masks, so a reader that
  // follows the mixer keeps a record of the host's for each.
  OPEN_WEIGHT_RUNS = (COMMIT_WORDS - COMMIT_MIXED) / COMMIT_FINAL_LANES -
                     (COMMIT_DATA + COMMIT_MASKS - COMMIT_MIXED) / COMMIT_FINAL_LANES,
};

typedef struct {
  const trace_claim_t* claim;
  const host_data_t* host;
  const uint8_t* key;  // Of the host's tags.
  gf_t delta[TRACE_LANES];  // The packing's challenges.
  // What each bit of a word's weight under the ring switch's point adds to its weight here.
  gf_t map[TRACE_LANES];
  gf_t tables[4][16];  // The weights of a word's place, four coordinates to a table.
  trace_record_t records[OPEN_WEIGHT_RUNS];
  int lost;  // Whether the host failed.
} open_weights_t;

// Works out the sums for a claim. About a second on a device.
void open_weights_start(open_weights_t* w, const trace_claim_t* claim, const host_data_t* host,
                        const uint8_t key[32]);

// The weight of the data's word `index`. A mask of the BitZ stage's is read through the
// record that `run` names, which serves the masks of one of the host's records at a time.
gf_t open_weights_at(open_weights_t* w, uint32_t index, uint32_t run);

// The record a reader that follows the mixer uses for the message's word `at`.
static inline uint32_t open_weights_run(uint32_t at) {
  uint32_t first = (COMMIT_DATA + COMMIT_MASKS - COMMIT_MIXED) / COMMIT_FINAL_LANES;
  uint32_t step = (at - COMMIT_MIXED) / COMMIT_FINAL_LANES;
  return step < first ? 0 : step - first;
}

#endif
