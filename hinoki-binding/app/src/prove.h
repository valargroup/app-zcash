// The whole proof from a key and seeds, a stage after the other, in one block of memory. No
// secret leaves through the calls it makes: the host gets the proof's bytes and public data
// to keep, and what it gives back is checked (host_data.h).
//
// Nor through how long it takes between them: of what the key or a seed changes, a branch of
// the stages follows the challenges alone, and not the proof's own masked values. With the
// challenges held fixed the calls and the branches taken are then the same in every run,
// which `hinoki-probe view` checks.

#ifndef PROVE_H
#define PROVE_H

#include <stdint.h>

#include "binary_stage.h"
#include "bit_stage.h"
#include "bitz_stage.h"
#include "commit_stage.h"
#include "gate_stage.h"
#include "host_data.h"
#include "open_stage.h"
#include "project_stage.h"
#include "ring_stage.h"
#include "trace_stage.h"

typedef enum {
  PROVE_COMMIT,   // The commitment to the witness.
  PROVE_GATES,    // The sumcheck over the Pallas gates,
  PROVE_BITS,     // and over the witness's bits.
  PROVE_BITZ,     // The opening's first stream.
  PROVE_BINARY,   // The second: the hashes' circuit,
  PROVE_PROJECT,  // its weights from the host,
  PROVE_RING,     // the ring switch,
  PROVE_TRACE,    // the trace packing,
  PROVE_OPEN,     // and the commitment's opening.
  PROVE_STAGES,
} prove_stage_t;

// A run's seeds, all of them secret but `commit.mixer`.
typedef struct {
  commit_seeds_t commit;
  blake2x_t salts;    // The salts of the opening's second tree.
  uint8_t check[32];  // The key of the check of the host's weights.
  uint8_t tags[32];   // The key of the tags on what the host keeps.
} prove_seeds_t;

// Makes a run's seeds, in place, from what the device's generator drew for them. Each secret
// seed becomes the hash of its number and its draw under a key made from `input`, as halo2's
// device prover hashes its own under a key made from the witness, which follows from `input`.
// The proof carries the mixer's seed, so a generator that repeats itself would otherwise
// publish the seeds of the masks with it. Hashed, they differ from that seed, from each
// other, and from the seeds of a run with another input. The mixer's seed stays as drawn, so
// that nothing made from the key leaves with it.
void prove_seeds(const witness_input_t* input, prove_seeds_t* seeds);

// The most bytes of the proof that one call hands over.
enum { PROVE_MOST = TRACE_STAGE_PROOF };
_Static_assert(GATE_STAGE_PROOF <= PROVE_MOST && BITZ_STAGE_OUT <= PROVE_MOST, "the other calls'");

// The run's way out. Each call returns 0, or 1 to stop the run, as for more than PROVE_MOST bytes.
typedef struct {
  host_data_t host;
  // Takes the proof's next bytes. `second` is 1 for the bytes of the opening's second stream,
  // which the proof holds after their length in four bytes. That length is known only when the
  // last of them is written, so whoever puts the proof together writes it.
  int (*proof)(void* to, int second, const uint8_t* bytes, uint32_t length);
  // Called before each pass of a stage.
  int (*pass)(void* to, prove_stage_t stage);
  void* to;
} prove_link_t;

// A run's memory. The stages' states take turns in it, and so do the claims they leave, each
// kept for as long as a later stage reads it:
//
//   gates    from the gate stage to the ring switch
//   bits     from the bit stage to the ring switch
//   bitz     from the BitZ stage to the ring switch
//   binary   from the binary stage to the trace packing
//   project  from the projection to the ring switch
//   ring     from the ring switch to the trace packing
//   trace    from the trace packing to the end
typedef struct {
  transcript_t transcript;  // The proof's, then the second stream's.
  struct {                        // The proof's first bytes:
    uint8_t root[32];             // the commitment's root,
    uint8_t mixer[32];            // the mixer's seed,
    uint8_t values[32];           // and the binding values.
  } commitment;
  uint8_t out[BITZ_STAGE_OUT];    // The most of the proof that a pass writes.
  union {
    gate_claim_t gates;
    trace_claim_t trace;
  } first;
  union {
    struct {
      bit_claim_t bits;
      bitz_claim_t bitz;
      project_claim_t project;
      union {
        commit_stage_t commit;
        gate_stage_t gate;
        bit_stage_t bit;
        bitz_stage_t bitz;
        struct {
          binary_claim_t binary;
          ring_claim_t ring;
          union {
            binary_stage_t binary;
            project_stage_t project;
            ring_stage_t ring;
            struct {
              trace_stage_t stage;
              uint8_t out[TRACE_STAGE_PROOF];
            } trace;
          } stage;
        } late;
      } stage;
    } claims;
    open_stage_t open;
  } rest;
} prove_t;

_Static_assert(BIT_STAGE_OUT <= BITZ_STAGE_OUT && BINARY_STAGE_OUT <= BITZ_STAGE_OUT &&
                   RING_STAGE_OUT <= BITZ_STAGE_OUT && OPEN_STAGE_OUT <= BITZ_STAGE_OUT,
               "a pass's bytes fit");

// Writes the proof for `input` through `link`. Returns 0, or one more than the stage that
// stopped: a call failed, or the host's data did not pass a check. Clears `p` either way. The
// seeds are not good for another run: the secret ones are now their streams.
int prove_run(prove_t* p, const witness_input_t* input, prove_seeds_t* seeds,
              const prove_link_t* link);

#endif
