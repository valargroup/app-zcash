// For `hinoki-probe glitch`: puts a counter of a stage back to where it was before the stage's
// last pass moved it on, as a skipped store leaves it. The stage's next pass would then send a
// second value under a mask that it has used, or one with no mask. Or clears a sum that a stage has
// taken part of, or a part of the witness, so that what it sends under a mask is wrong.

#include <string.h>

#include "../app/src/prove.h"

// Called before each pass of `stage`. Does glitch `which` once its place comes, and returns
// whether it did.
int glitch(prove_t* p, uint32_t stage, uint32_t which) {
  commit_stage_t* commit = &p->rest.claims.stage.commit;
  gate_stage_t* gates = &p->rest.claims.stage.gate;
  bit_stage_t* bits = &p->rest.claims.stage.bit;
  bitz_stage_t* bitz = &p->rest.claims.stage.bitz;
  binary_stage_t* binary = &p->rest.claims.stage.late.stage.binary;
  ring_stage_t* ring = &p->rest.claims.stage.late.stage.ring;
  open_stage_t* open = &p->rest.open;
#define ONCE(at, when, back) return stage == (at) && (when) ? ((back), 1) : 0
  switch (which) {
    case 0:  // The columns' sums, which the pass masks in place, would lose their masks.
      ONCE(PROVE_BITS, bits->pass == GATE_STAGE_WINDOWS, bits->pass--);
    case 1:  // The folds would be announced again.
      ONCE(PROVE_BITZ, bitz->folded, bitz->folded = 0);
    case 2:  // The next round would take the last one's masks.
      ONCE(PROVE_BITZ, bitz->round != 0, bitz->round--);
    case 3:
      ONCE(PROVE_BITZ, bitz->layer == 2, bitz->layer--);
    case 4:
      ONCE(PROVE_BINARY, binary->round != 0, binary->round--);
    case 5:
      ONCE(PROVE_RING, ring->sweep != 0, ring->sweep--);
    case 6:  // The opening would send more sums of the message than it has pads for.
      ONCE(PROVE_OPEN, open->fold == 1, open->fold--);
    case 7:  // The first fold, phase 2, would start past its pads, and send its sums bare.
      ONCE(PROVE_OPEN, open->phase == 2 && open->window == 0,
           open->window = COMMIT_PADS / OPEN_WINDOW);
#define CLEAR(sum) memset(sum, 0, sizeof(sum))
    case 8:
      ONCE(PROVE_COMMIT, commit->pass == COMMIT_STAGE_PASSES - 2, CLEAR(commit->held.bind.sums));
    case 9:
      ONCE(PROVE_GATES, gates->pass == 2, CLEAR(gates->sum));
    case 10:
      ONCE(PROVE_BITS, bits->pass == GATE_STAGE_WINDOWS + 2, CLEAR(bits->table.sums));
    case 11:
      ONCE(PROVE_BITZ, bitz->layer == 10 && bitz->pass == 2, CLEAR(bitz->sums));
    case 12:
      ONCE(PROVE_BINARY, binary->round == 4, CLEAR(binary->hashed));
    case 13:
      ONCE(PROVE_RING, ring->pass == 3, CLEAR(ring->table.sums));
    case 14:
      ONCE(PROVE_OPEN, open->fold == 1 && open->window == 2, CLEAR(open->work.folds.sums));
#undef CLEAR
    default:
      return 0;
  }
#undef ONCE
}

// The step of the opening that the next pass takes (open_stage.c), or 0 before the opening.
uint32_t glitch_step(const prove_t* p, uint32_t stage) {
  return stage == PROVE_OPEN ? p->rest.open.phase : 0;
}
