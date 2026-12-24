// The sumcheck over Pallas's base field of a prover that keeps nothing on its host: the masked
// messages that reduce the gate equations to one weighted sum of the witness's slots, and the
// claim the verifier is left with.
//
// The prover holds the witness's 8,844 values, a weight for each, and the two sums of each of
// the 2,008 products, which it folds in place. Here a pass makes the witness again from the
// spending key. Four passes read it by address for the first message. A round of the first
// four folds the products' sums as the witness's values come, in the order gate_program.h
// gives, and after one more pass the sums that are left, 128 pairs, are held and folded as the
// prover does. The masks are the Pallas pads the commitment holds, each from its seed.
//
// `hinoki-probe stages` checks the bytes this writes against the prover's proof.

#ifndef GATE_STAGE_H
#define GATE_STAGE_H

#include "commit_message.h"
#include "gate_key.h"
#include "witness_window.h"

enum {
  // The first message, two for each round, and the two sums left at the end.
  GATE_STAGE_MESSAGES = 1 + 2 * GATE_LOG + 2,
  // The messages, four values that check the last product, and a nonce for each round and for
  // each of the two challenges after them.
  GATE_STAGE_PROOF = (GATE_STAGE_MESSAGES + 4) * 32 + (GATE_LOG + 2) * 8,
  GATE_STAGE_HELD_LOG = 7,    // The sums are held once folded down to this many pairs.
  GATE_STAGE_REGISTERS = 16,  // The values held for the products: gate_program.h says how many.
  GATE_STAGE_WINDOWS = GATE_BITS / WITNESS_WINDOW_BITS,
  // A pass for each window, for each round before the sums are held, and to hold them.
  GATE_STAGE_PASSES = GATE_STAGE_WINDOWS + GATE_LOG - GATE_STAGE_HELD_LOG + 1,
};

typedef enum {
  GATE_STAGE_MORE,    // Passes remain.
  GATE_STAGE_DONE,    // The proof's bytes and the claim are ready.
  GATE_STAGE_FAILED,  // A cryptographic call failed.
} gate_stage_result_t;

// What the verifier is left with, which the proof's later stages open: the challenges, and a
// sum of the witness's slots under the weights they give, said to be `announced` plus the
// Pallas pads under `weights`. All public.
typedef struct {
  uint64_t point[GATE_LOG][4];  // The equations' point, scaled as gate_key.h says.
  uint64_t at[GATE_LOG][4];     // The rounds' point, scaled.
  uint64_t eta[4];              // The challenge that adds the products' sums, scaled.
  uint64_t announced[4];
  uint64_t weights[COMMIT_PALLAS_COUNT][4];
} gate_claim_t;

typedef struct {
  transcript_t transcript;
  gate_claim_t claim;
  uint8_t root[32];
  uint8_t values[32];    // The commitment's binding values.
  uint64_t constant[4];  // The equations' constant.
  uint64_t sum[4];       // The slots read so far, under their weights.
  uint64_t nonce;        // The proof's first nonce, before this stage's bytes.
  uint32_t pass;         // The passes done.
  uint32_t written;      // The bytes of the proof written.
  uint32_t masked;       // The values sent under a pad.
  uint32_t bare;         // Not zero once a value nearly left without its pad.
  uint8_t proof[GATE_STAGE_PROOF];
  gate_corners_t equations;
  gate_slots_t slots;
  union {
    witness_window_t window;
    struct {
      uint32_t at;        // The next byte of the program.
      uint32_t skip;      // The values to come that no product reads.
      uint32_t products;  // The products folded so far.
      uint32_t folds;     // How many times this pass folds each.
      uint64_t registers[GATE_STAGE_REGISTERS][4];
      // The first of a pair at each fold, waiting for the second.
      uint64_t waiting[GATE_LOG][2][4];
      uint64_t sums[2][4];  // The round's message so far.
      uint64_t held[2][1 << GATE_STAGE_HELD_LOG][4];
    } rounds;
  } work;
} gate_stage_t;

// Starts the stage from the commit stage's root and binding values.
void gate_stage_start(gate_stage_t* s, const uint8_t root[32], const uint8_t values[32]);

// Runs the next pass, with the key and the seeds the commit stage had.
gate_stage_result_t gate_stage_pass(gate_stage_t* s, const witness_input_t* input,
                                    const commit_seeds_t* seeds);

// Writes what the stage made once it is done, and forgets the rest: the transcript for the
// next stage, the proof's first nonce, the stage's bytes of the proof, and the claim. With
// no `proof` the caller has taken the bytes from the stage's own `proof` already.
void gate_stage_end(gate_stage_t* s, transcript_t* transcript, uint64_t* nonce,
                    uint8_t proof[GATE_STAGE_PROOF], gate_claim_t* claim);

#endif
