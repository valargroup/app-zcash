#include "trace_stage.h"

#include <string.h>

#include "commit_message.h"
#include "opening_layout.h"
#include "os_utils.h"
#include "witness_bits.h"

gf_t trace_mask_weight(const trace_claim_t* claim, const host_data_t* host,
                       const uint8_t key[32], trace_record_t* record, uint32_t index,
                       int* failed) {
  if (index < BITZ_MASKS) {
    // The BitZ stage's, from the host.
    if (record->held != index / HOST_MASKS_RECORD + 1) {
      record->held = index / HOST_MASKS_RECORD + 1;
      if (host_record_get(host, key, HOST_MASKS, record->held - 1, record->weights,
                          sizeof(record->weights)) != 0) {
        record->held = 0;
        *failed = 1;
        return (gf_t){0, 0};
      }
    }
    return gf_mul(record->weights[index % HOST_MASKS_RECORD], claim->tail);
  }
  if (index < BITZ_MASKS + BINARY_MASKS) {
    return claim->binary[index - BITZ_MASKS];
  }
  // A round of the ring switch has two masks. The first's weight is the product of the later
  // rounds' challenges, and the second's is that times x^2 + x for its own.
  uint32_t round = (index - BITZ_MASKS - BINARY_MASKS) / 2;
  gf_t x = claim->point[round];
  gf_t weight = GF_ONE;
  for (uint32_t i = round + 1; i < RING_ROUNDS; i++) {
    weight = gf_mul(weight, claim->point[i]);
  }
  if ((index - BITZ_MASKS - BINARY_MASKS) % 2 == 1) {
    weight = gf_mul(weight, gf_add(gf_mul(x, x), x));
  }
  return weight;
}

// A `commit_put_t` for a stage: adds a part of a data word to the sum of each bit that the
// word's weight has. The weight is public and the time does not depend on the word.
static void slice_add(void* stage, uint32_t at, gf_t word) {
  trace_stage_t* s = stage;
  gf_t weight = gf_chunks_weight(s->tables, 4, at - COMMIT_DATA);
  for (uint32_t bit = 0; bit < TRACE_LANES; bit++) {
    uint64_t has = (bit < 64 ? weight.lo >> bit : weight.hi >> (bit - 64)) & 1;
    s->slices[bit] = gf_add(s->slices[bit], gf_keep(word, has));
  }
}

gf_t trace_dual(uint32_t index) {
  return OPENING_DUAL[index];
}

// Bit `bit` of a word.
static inline uint64_t bit_of(gf_t word, uint32_t bit) {
  return (bit < 64 ? word.lo >> bit : word.hi >> (bit - 64)) & 1;
}

int trace_stage_run(trace_stage_t* s, trace_claim_t* claim, const transcript_t* opening,
                    const ring_claim_t* ring, const binary_claim_t* binary,
                    const witness_input_t* input, const commit_seeds_t* seeds,
                    const host_data_t* host, const uint8_t key[32],
                    uint8_t out[TRACE_STAGE_PROOF]) {
  static const gf_t X = {2, 0};
  const gf_t rho = {0, OPENING_TRACE & (0 - OPENING_TRACE)};  // The trace's lowest bit.
  int failed = 0;
  memset(s, 0, sizeof(*s));
  memset(claim, 0, sizeof(*claim));
  exchange_resume(&s->stream, opening);
  s->stream.out = out;
  s->stream.mask = TRACE_MASKS;
  memcpy(claim->point, ring->point, sizeof(claim->point));
  claim->weight = ring->weight;
  claim->tail = GF_ONE;
  for (uint32_t i = 0; i < RING_ROUNDS; i++) {
    claim->tail = gf_mul(claim->tail, ring->point[i]);
  }
  for (uint32_t i = 0; i < BINARY_MASKS; i++) {
    claim->binary[i] = gf_mul(binary->masks[i], gf_mul(ring->beta, claim->tail));
  }

  // The witness's words and the bridge's pads, by the bits of their weights.
  gf_chunks_fill(s->tables, claim->point + TRACE_LANE_LOG, TRACE_WORD_LOG);
  commit_bits_t bits;
  commit_message_bits_start(&bits, slice_add, s);
  failed |= witness_bits_write(input, commit_message_bits, &bits);
  commit_message_bits_end(&bits);
  commit_message_tail(seeds, slice_add, s);

  // What the earlier stages' masks come to under their weights.
  gf_t masked = {0, 0};
  for (uint32_t i = 0; i < TRACE_MASKS; i++) {
    gf_t weight = trace_mask_weight(claim, host, key, &s->record, i, &failed);
    masked = gf_add(masked, gf_mul(commit_mask(seeds, i), weight));
  }

  // Each value: the claim's part at the value's place, and then a seed's square and the seed.
  for (uint32_t i = 0; i < TRACE_LANES; i++) {
    s->values[i] = gf_add(gf_mul(OPENING_DUAL[i], masked), gf_keep(rho, bit_of(ring->target, i)));
  }
  gf_equality(s->lanes, claim->point, TRACE_LANE_LOG);
  for (uint32_t lane = 0; lane < TRACE_LANES; lane++) {
    // A sum times the dual word goes to each value whose bit the weight, moved up by the
    // sum's place, has.
    gf_t weight = gf_mul(s->lanes[lane], ring->weight);
    for (uint32_t k = 0; k < TRACE_LANES; k++) {
      gf_t part = gf_mul(OPENING_DUAL[lane], s->slices[k]);
      for (uint32_t i = 0; i < TRACE_LANES; i++) {
        s->values[i] = gf_add(s->values[i], gf_keep(part, bit_of(weight, i)));
      }
      weight = gf_mul(weight, X);
    }
  }
  for (uint32_t i = 0; i < TRACE_LANES; i++) {
    gf_t seed = commit_mask(seeds, TRACE_MASKS + i);
    gf_t again = commit_mask(seeds, s->stream.mask++);
    s->values[i] = exchange_checked(&s->stream, s->values[i], gf_add(gf_mul(seed, seed), seed),
                                    gf_add(gf_mul(again, again), again));
    // As the verifier checks. The trace is not zero when a value of the stages before was worked
    // out wrong, and shows a bit of how far off it was, which follows from secrets.
    failed |= __builtin_popcountll(s->values[i].hi & OPENING_TRACE) & 1;
  }

  // The values and the seeds under the packing's challenges.
  exchange_work(&s->stream, TRACE_LANES);
  claim->challenges = s->stream.transcript;
  gf_t sum = {0, 0}, target = {0, 0}, at_target = {0, 0};
  for (uint32_t i = 0; i < TRACE_LANES; i++) {
    gf_t delta = exchange_draw(&s->stream);
    gf_t gamma = gf_mul(delta, delta);
    sum = gf_add(sum, gf_mul(commit_mask(seeds, TRACE_MASKS + i), delta));
    target = gf_add(target, gf_mul(gamma, s->values[i]));
    at_target = gf_add(at_target, gf_keep(gamma, bit_of(ring->target, i)));
    claim->multiplier = gf_add(claim->multiplier, gf_mul(OPENING_DUAL[i], gamma));
  }
  sum = exchange_masked(&s->stream, seeds, TRACE_MASKS + TRACE_LANES, sum);
  claim->eta = exchange_scalar(&s->stream);
  target = gf_add(target, gf_mul(rho, at_target));
  claim->target = gf_add(target, gf_mul(sum, gf_add(sum, claim->eta)));
  transcript_sample(&s->stream.transcript, claim->context, sizeof(claim->context));
  failed |= s->stream.length != TRACE_STAGE_PROOF || s->stream.bare;
  explicit_bzero(s, sizeof(*s));
  return failed;
}
