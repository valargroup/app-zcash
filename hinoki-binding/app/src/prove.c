#include "prove.h"

#include <stddef.h>
#include <string.h>

#include "blake3_chunk.h"
#include "os_utils.h"

// The input's bytes that tell a run's from another's: all but what it holds of ak.
enum { INPUT = 32 + WITNESS_EXTRA + 32 };
_Static_assert(offsetof(witness_input_t, signed_message) + 32 == INPUT, "an input is its bytes");

void prove_seeds(const witness_input_t* input, prove_seeds_t* seeds) {
  uint8_t* const secret[] = {seeds->commit.tail, seeds->commit.pallas, seeds->commit.masks,
                             seeds->commit.pads, seeds->commit.salts,  seeds->salts,
                             seeds->check,       seeds->tags};
  blake3_chunk_t mode;
  uint8_t key[32];
  // As halo2's `device_seed` hashes: the seed's number in eight bytes, then its draw.
  uint8_t drawn[8 + 32] = {0};
  blake3_chunk_derived(&mode, "zcash/ledger-hinoki/device-seed/v1");
  blake3_chunk_output(&mode, (const uint8_t*)input, INPUT, 0, key, sizeof(key));
  blake3_chunk_keyed(&mode, key);
  for (uint32_t i = 0; i < sizeof(secret) / sizeof(secret[0]); i++) {
    drawn[0] = (uint8_t)i;
    memcpy(drawn + 8, secret[i], 32);
    blake3_chunk_output(&mode, drawn, sizeof(drawn), 0, secret[i], 32);
  }
  explicit_bzero(&mode, sizeof(mode));
  explicit_bzero(key, sizeof(key));
  explicit_bzero(drawn, sizeof(drawn));
}

// Hands the link the bytes a pass wrote, if any, and counts them. Returns 0, or 1 to stop.
static int emit(const prove_link_t* link, int second, const uint8_t* bytes, uint32_t length,
                uint32_t* written) {
  *written += length;
  return length != 0 && link->proof(link->to, second, bytes, length);
}

// The stages in the proof's order. Returns as prove_run. A stage that takes passes says 0 for
// more and 1 when it is done, and anything else stops the run: that includes the commit
// stage's ask for other seeds, about once in 2^52 runs, which a new run draws.
static int stages(prove_t* p, const witness_input_t* input, const prove_seeds_t* seeds,
                  const prove_link_t* link) {
  const commit_seeds_t* commit = &seeds->commit;
  const host_data_t* host = &link->host;
  uint32_t length, written = 0;
  int result;
#define PASSES(stage, call, second)                     \
  do {                                                  \
    length = 0;                                         \
    if (link->pass(link->to, stage)) {                  \
      return 1 + stage;                                 \
    }                                                   \
    result = (int)(call);                               \
    if (emit(link, second, p->out, length, &written)) { \
      return 1 + stage;                                 \
    }                                                   \
  } while (result == 0);                                \
  if (result != 1) {                                    \
    return 1 + stage;                                   \
  }

  commit_stage_t* committing = &p->rest.claims.stage.commit;
  commit_stage_start(committing, commit);
  PASSES(PROVE_COMMIT, commit_stage_pass(committing, input, commit), 0);
  commit_stage_end(committing, p->root, p->values);
  if (link->proof(link->to, 0, p->root, 32) || link->proof(link->to, 0, commit->mixer, 32) ||
      link->proof(link->to, 0, p->values, 32)) {
    return 1 + PROVE_COMMIT;
  }

  // The proof's first nonce and the stage's bytes after their length, from the stage's own
  // state, which has them whole.
  gate_stage_t* gates = &p->rest.claims.stage.gate;
  uint8_t head[12];
  uint64_t nonce;
  uint32_t size = GATE_STAGE_PROOF;
  gate_stage_start(gates, p->root, p->values);
  PASSES(PROVE_GATES, gate_stage_pass(gates, input, commit), 0);
  memcpy(head, &gates->nonce, 8);
  memcpy(head + 8, &size, 4);
  if (link->proof(link->to, 0, head, sizeof(head)) ||
      link->proof(link->to, 0, gates->proof, GATE_STAGE_PROOF)) {
    return 1 + PROVE_GATES;
  }
  gate_stage_end(gates, &p->transcript, &nonce, NULL, &p->first.gates);

  bit_stage_t* bits = &p->rest.claims.stage.bit;
  bit_stage_start(bits, &p->transcript, &p->first.gates);
  PASSES(PROVE_BITS, bit_stage_pass(bits, input, commit, p->out, &length), 0);
  bit_stage_end(bits, &p->transcript, &p->rest.claims.bits);

  // The opening's first stream, after its length. Its transcript starts from a context the
  // proof's own gives, and it leaves the second stream's.
  bitz_stage_t* bitz = &p->rest.claims.stage.bitz;
  uint8_t context[32];
  transcript_sample(&p->transcript, context, sizeof(context));
  bitz_stage_start(bitz, context, p->root, commit->mixer, p->values, &p->first.gates,
                   &p->rest.claims.bits, seeds->tags);
  size = BITZ_STAGE_PROOF;
  if (link->proof(link->to, 0, (const uint8_t*)&size, 4)) {
    return 1 + PROVE_BITZ;
  }
  written = 0;
  PASSES(PROVE_BITZ, bitz_stage_pass(bitz, input, commit, host, p->out, &length), 0);
  if (written != BITZ_STAGE_PROOF) {
    return 1 + PROVE_BITZ;
  }
  bitz_stage_end(bitz, &p->rest.claims.bitz, &p->transcript);

  binary_stage_t* binary = &p->rest.claims.stage.late.stage.binary;
  if (binary_stage_start(binary, &p->transcript, input)) {
    return 1 + PROVE_BINARY;
  }
  PASSES(PROVE_BINARY, binary_stage_pass(binary, commit, p->out, &length), 1);
  binary_stage_end(binary, &p->rest.claims.stage.late.binary, &p->transcript);

  if (link->pass(link->to, PROVE_PROJECT) ||
      project_stage_run(&p->rest.claims.stage.late.stage.project, &p->rest.claims.project,
                        &p->transcript, &p->rest.claims.stage.late.binary, host, seeds->check)) {
    return 1 + PROVE_PROJECT;
  }

  ring_stage_t* ring = &p->rest.claims.stage.late.stage.ring;
  ring_stage_start(ring, &p->transcript, &p->first.gates, &p->rest.claims.bits,
                   &p->rest.claims.bitz, &p->rest.claims.project);
  PASSES(PROVE_RING, ring_stage_pass(ring, input, commit, host, p->out, &length), 1);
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

  // Every other claim is done with, and the opening takes their place.
  open_stage_start(&p->rest.open, &p->first.trace, p->root, commit->mixer, p->values,
                   seeds->salts, host, seeds->tags);
  PASSES(PROVE_OPEN, open_stage_pass(&p->rest.open, input, commit, p->out, &length), 1);
#undef PASSES
  return 0;
}

int prove_run(prove_t* p, const witness_input_t* input, const prove_seeds_t* seeds,
              const prove_link_t* link) {
  int result = stages(p, input, seeds, link);
  explicit_bzero(p, sizeof(*p));
  return result;
}
