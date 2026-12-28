// The words of the message the prover commits to, made again for each pass from five seeds.
//
// halo2's prover builds the message once, 128 KB: 3,072 random pads, then the witness, the
// bridge's pads and the masks, each with a pad times a scale added by a public mixer, and zeros. It
// draws the pads and masks from keyed streams. This hands the same words on one at a time,
// each from its place in its stream, and keeps none. The witness's bits come from
// witness_bits.c.

#ifndef COMMIT_MESSAGE_H
#define COMMIT_MESSAGE_H

#include <stdint.h>

#include "blake2s.h"
#include "commit_layout.h"
#include "commit_rows.h"
#include "witness_bits.h"

enum {
  COMMIT_WORDS = COMMIT_LANES << COMMIT_BLOCKS_LOG,
  COMMIT_PADS = 3072,  // The pads at the message's start.
  // The words after the pads that the mixer adds a pad to: whole runs of its lanes.
  COMMIT_MIXED_WORDS = (COMMIT_DATA_WORDS + COMMIT_FINAL_LANES - 1) / COMMIT_FINAL_LANES *
                       COMMIT_FINAL_LANES,
  COMMIT_END = COMMIT_PADS + COMMIT_MIXED_WORDS,  // The first of the zeros,
  COMMIT_DATA = COMMIT_END - COMMIT_DATA_WORDS,   // and the first word that holds data.
};

// The seeds, in the order halo2's prover draws them. All but the mixer's are secret, and a run
// turns each of those into its stream before it reads one (commit_seeds_open).
typedef struct {
  blake2x_t tail;    // The bridge's pads.
  blake2x_t pallas;  // The Pallas pads among them.
  blake2x_t masks;
  uint8_t mixer[32];  // Which pad each word takes and its scale. The proof carries this seed.
  blake2x_t pads;
} commit_seeds_t;

// Turns the secret seeds into their streams, in place. The functions below take the streams.
void commit_seeds_open(commit_seeds_t* seeds);

// Takes a part of the message's word `at`. Parts of a word add up.
typedef void (*commit_put_t)(void* to, uint32_t at, gf_t word);

// Every word of the message.
extern const commit_part_t COMMIT_WHOLE;

// Hands `put` the words of `part`, and maybe others, all but the witness's bits. Returns 1 when
// a pad for a round is not two values of the 64-bit field, about once in 2^52 runs, or a scale of
// the mixer is zero. halo2's prover then draws that one again. The run here stops, and the
// commitment looks at every word, so no later stage sees either.
int commit_message_write(const commit_seeds_t* seeds, const commit_part_t* part, commit_put_t put,
                         void* to);

// Hands `put` the data's words between the witness's bits and the masks, without the pads the
// mixer adds: the bridge's pads and the Pallas pads.
void commit_message_tail(const commit_seeds_t* seeds, commit_put_t put, void* to);

// What the mixer adds to the message's word `at`: pad `pad` times `scale`. All public.
typedef void (*commit_mix_t)(void* to, uint32_t at, uint32_t pad, gf_t scale);

// Hands `visit` the mixer's draws for a seed and the words of `part`, a lane after the other and
// a lane's words in order: COMMIT_MIXED_WORDS draws for the whole message. Returns 1
// when a scale is zero.
int commit_mixer(const uint8_t seed[32], const commit_part_t* part, commit_mix_t visit, void* to);

// Pallas pad `index` of the COMMIT_PALLAS_COUNT the message holds: a value of Pallas's base
// field from its place in the stream, or for the third of a three the product of the two
// before it. The sumcheck over that field masks its messages with these.
void commit_pallas_pad(const commit_seeds_t* seeds, uint32_t index, uint64_t value[4]);

// Reads `length` bytes of the bridge's pads from byte `offset` of them on: the bytes of the
// message's words from COMMIT_DATA + COMMIT_TAIL, but for the Pallas pads' places.
void commit_tail(const commit_seeds_t* seeds, uint32_t offset, void* out, uint32_t length);

// Mask `index` of the COMMIT_MASK_COUNT the message holds: a word from its place in the masks'
// stream, or for a product the product of the two masks before it.
gf_t commit_mask(const commit_seeds_t* seeds, uint32_t index);

// Hands `put` the witness's bits for `input` in the lanes of `part`, as parts of the message's
// words. Returns as witness_bits_write.
int commit_message_witness(const witness_input_t* input, const commit_part_t* part,
                           commit_put_t put, void* to);

#endif
