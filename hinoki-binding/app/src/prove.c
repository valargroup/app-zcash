#include "prove.h"

#include <stddef.h>
#include <string.h>

#include "blake2s.h"
#include "os_utils.h"

// The input's bytes that tell a run's from another's: all but what witness_start adds.
enum { INPUT = 32 + WITNESS_EXTRA + 32 };
_Static_assert(offsetof(witness_input_t, signed_message) + 32 == INPUT, "an input is its bytes");

void prove_seeds(const witness_input_t* input, prove_seeds_t* seeds) {
  void* const secret[] = {&seeds->commit.tail, &seeds->commit.pallas, &seeds->commit.masks,
                          &seeds->commit.pads, &seeds->salts,         seeds->check,
                          seeds->tags};
  blake2s_t h;
  uint8_t key[32];
  blake2s_domain(&h, "zcash/ledger-hinoki/device-seed/v1");
  blake2s_update(&h, input, INPUT);
  blake2s_end(&h, key);
  for (uint32_t i = 0; i < sizeof(secret) / sizeof(secret[0]); i++) {
    // As halo2's `device_seed` hashes: the seed's number in eight bytes, then its draw.
    const uint32_t number[2] = {i};
    blake2s_keyed(&h, key);
    blake2s_update(&h, number, sizeof(number));
    blake2s_update(&h, secret[i], 32);
    blake2s_end(&h, secret[i]);
  }
  explicit_bzero(&h, sizeof(h));
  explicit_bzero(key, sizeof(key));
}

// Hands the link the bytes a pass wrote, if any, and counts them. Returns 0, or 1 to stop.
static int emit(const prove_link_t* link, int second, const uint8_t* bytes, uint32_t length,
                uint32_t* written) {
  *written += length;
  return length != 0 && link->proof(link->to, second, bytes, length);
}

// Whether one of the 32-byte seeds is all zeros, as the mixer's is when a glitch skips the call
// that draws them. Every mask would then be known.
static int unseeded(const prove_seeds_t* seeds) {
  const uint8_t* bytes = (const uint8_t*)seeds;
  int missing = 0;
  for (uint32_t at = 0; at < sizeof(*seeds); at += 32) {
    uint8_t any = 0;
    for (uint32_t i = 0; i < 32; i++) {
      any |= bytes[at + i];
    }
    missing |= any == 0;
  }
  return missing;
}

// The stages in the proof's order. Returns as prove_run. A stage has to say that it is done at its
// last pass, and only there.
//
// A mask hides one value. A stage that runs a pass again, or takes a mask again, because a
// glitch kept its counter from moving would send a second value under it, and the two give
// their difference away. So the passes are counted here too, and before a pass's bytes leave,
// the stage's own state must be at that count.
static int stages(prove_t* p, const witness_input_t* input, prove_seeds_t* seeds,
                  const prove_link_t* link) {
  const commit_seeds_t* commit = &seeds->commit;
  const host_data_t* host = &link->host;
  uint32_t length, written = 0;
  stage_result_t result;
#define PASSES(stage, passes, call, at, second)                          \
  for (uint32_t done = 1; done <= (passes); done++) {                    \
    length = 0;                                                          \
    if (link->pass(link->to, stage)) {                                   \
      return 1 + stage;                                                  \
    }                                                                    \
    result = (call);                                                     \
    if (result != (done == (passes) ? STAGE_DONE : STAGE_MORE) ||        \
        (at) != done || emit(link, second, p->out, length, &written)) {  \
      return 1 + stage;                                                  \
    }                                                                    \
  }

  if (unseeded(seeds)) {
    return 1 + PROVE_COMMIT;
  }
  commit_seeds_open(&seeds->commit);
  blake2x_open(&seeds->salts, BLAKE2X_SALTS);

  commit_stage_t* committing = &p->rest.claims.stage.commit;
  commit_stage_start(committing);
  PASSES(PROVE_COMMIT, COMMIT_STAGE_PASSES, commit_stage_pass(committing, input, commit),
         committing->pass, 0);
  // In one call, since the secret seeds come after the mixer's where that one is.
  commit_stage_end(committing, p->commitment.root, p->commitment.values);
  memcpy(p->commitment.mixer, commit->mixer, sizeof(p->commitment.mixer));
  if (link->proof(link->to, 0, (const uint8_t*)&p->commitment, sizeof(p->commitment))) {
    return 1 + PROVE_COMMIT;
  }

  // The proof's first nonce and the stage's bytes after their length, from the stage's own
  // state, which has them whole.
  gate_stage_t* gates = &p->rest.claims.stage.gate;
  uint8_t head[12];
  uint32_t size = GATE_STAGE_PROOF;
  gate_stage_start(gates, p->commitment.root, p->commitment.values);
  PASSES(PROVE_GATES, GATE_STAGE_PASSES, gate_stage_pass(gates, input, commit), gates->pass, 0);
  memcpy(head, &gates->nonce, 8);
  memcpy(head + 8, &size, 4);
  if (link->proof(link->to, 0, head, sizeof(head)) ||
      link->proof(link->to, 0, gates->proof, GATE_STAGE_PROOF)) {
    return 1 + PROVE_GATES;
  }
  gate_stage_end(gates, &p->transcript, &p->first.gates);

  bit_stage_t* bits = &p->rest.claims.stage.bit;
  bit_stage_start(bits, &p->transcript, &p->first.gates);
  PASSES(PROVE_BITS, BIT_STAGE_PASSES, bit_stage_pass(bits, input, commit, p->out, &length),
         bits->pass, 0);
  bit_stage_end(bits, &p->transcript, &p->rest.claims.bits);

  // The opening's first stream, after its length. Its transcript starts from a context the
  // proof's own gives, and it leaves the second stream's.
  bitz_stage_t* bitz = &p->rest.claims.stage.bitz;
  uint8_t context[32];
  transcript_sample(&p->transcript, context, sizeof(context));
  bitz_stage_start(bitz, context, p->commitment.root, commit->mixer, p->commitment.values,
                   &p->first.gates, &p->rest.claims.bits, seeds->tags);
  size = BITZ_STAGE_PROOF;
  if (link->proof(link->to, 0, (const uint8_t*)&size, 4)) {
    return 1 + PROVE_BITZ;
  }
  written = 0;
  PASSES(PROVE_BITZ, BITZ_STAGE_PASSES,
         bitz_stage_pass(bitz, input, commit, host, p->out, &length), bitz_stage_at(bitz), 0);
  if (written != BITZ_STAGE_PROOF) {
    return 1 + PROVE_BITZ;
  }
  bitz_stage_end(bitz, &p->rest.claims.bitz, &p->transcript);

  binary_stage_t* binary = &p->rest.claims.stage.late.stage.binary;
  if (binary_stage_start(binary, &p->transcript, input)) {
    return 1 + PROVE_BINARY;
  }
  PASSES(PROVE_BINARY, BINARY_STAGE_PASSES, binary_stage_pass(binary, commit, p->out, &length),
         binary_stage_at(binary), 1);
  binary_stage_end(binary, &p->rest.claims.stage.late.binary, &p->transcript);

  if (link->pass(link->to, PROVE_PROJECT) ||
      project_stage_run(&p->rest.claims.stage.late.stage.project, &p->rest.claims.project,
                        &p->transcript, &p->rest.claims.stage.late.binary, host, seeds->check)) {
    return 1 + PROVE_PROJECT;
  }

  ring_stage_t* ring = &p->rest.claims.stage.late.stage.ring;
  ring_stage_start(ring, &p->transcript, &p->first.gates, &p->rest.claims.bits,
                   &p->rest.claims.bitz, &p->rest.claims.project);
  PASSES(PROVE_RING, RING_STAGE_PASSES,
         ring_stage_pass(ring, input, commit, host, p->out, &length), ring_stage_at(ring), 1);
  ring_stage_end(ring, &p->rest.claims.stage.late.ring, &p->transcript);

  // The gate stage's claim is done with, and the packing's takes its place.
  uint8_t* packed = p->rest.claims.stage.late.stage.trace.out;
  if (link->pass(link->to, PROVE_TRACE) ||
      trace_stage_run(&p->rest.claims.stage.late.stage.trace.stage, &p->first.trace,
                      &p->transcript, &p->rest.claims.stage.late.ring,
                      &p->rest.claims.stage.late.binary, input, commit, host, seeds->tags,
                      packed) ||
      link->proof(link->to, 1, packed, TRACE_STAGE_PROOF)) {
    return 1 + PROVE_TRACE;
  }

  // Every other claim is done with, and the opening takes their place. Its passes depend on
  // the rows it opens, so each has to start further on than the last did, and a phase or a
  // fold at its first step: a fold that starts later leaves out its pads.
  open_stage_start(&p->rest.open, &p->first.trace, p->commitment.root, commit->mixer,
                   p->commitment.values, &seeds->salts, host, seeds->tags);
  uint32_t at = 0, last;
  do {
    length = 0;
    if (link->pass(link->to, PROVE_OPEN)) {
      return 1 + PROVE_OPEN;
    }
    last = at;
    at = open_stage_at(&p->rest.open);
    if (at <= last || ((at ^ last) > OPEN_STAGE_STEPS && (at & OPEN_STAGE_STEPS) != 0)) {
      return 1 + PROVE_OPEN;
    }
    result = open_stage_pass(&p->rest.open, input, commit, p->out, &length);
    if (result == STAGE_FAILED || emit(link, 1, p->out, length, &written)) {
      return 1 + PROVE_OPEN;
    }
  } while (result == STAGE_MORE);
#undef PASSES
  return result == STAGE_DONE ? 0 : 1 + PROVE_OPEN;
}

int prove_run(prove_t* p, const witness_input_t* input, prove_seeds_t* seeds,
              const prove_link_t* link) {
  int result = stages(p, input, seeds, link);
  explicit_bzero(p, sizeof(*p));
  return result;
}
