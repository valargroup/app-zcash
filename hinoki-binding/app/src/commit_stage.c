#include "commit_stage.h"

#include <string.h>

#include "os_utils.h"
#include "witness_bits.h"

void commit_stage_start(commit_stage_t* s, const commit_seeds_t* seeds) {
  memset(s, 0, sizeof(*s));
  commit_basis_start(&s->basis);
  commit_root_start(&s->root, seeds->salts, COMMIT_LANES);
}

// Hands the witness's bits to `put` as parts of the message's words. Returns 0, or 1 when a
// cryptographic call failed.
static int write_witness(const witness_input_t* input, commit_put_t put, void* to) {
  commit_bits_t bits;
  commit_message_bits_start(&bits, put, to);
  int failed = witness_bits_write(input, commit_message_bits, &bits);
  commit_message_bits_end(&bits);
  return failed;
}

commit_stage_result_t commit_stage_pass(commit_stage_t* s, const witness_input_t* input,
                                        const commit_seeds_t* seeds) {
  int failed = 0;
  if (s->pass < COMMIT_STAGE_ROW_PASSES) {
    commit_rows_start(&s->held.rows, &s->basis, s->pass << COMMIT_ROWS_LOG);
    if (commit_message_write(seeds, commit_rows_add, &s->held.rows)) {
      return COMMIT_STAGE_SEEDS;
    }
    failed = write_witness(input, commit_rows_add, &s->held.rows);
    const gf_t* rows = commit_rows_end(&s->held.rows);
    for (uint32_t row = 0; row < COMMIT_ROWS; row++) {
      commit_root_row(&s->root, rows + row * COMMIT_LANES);
    }
  } else {
    uint32_t first = (s->pass - COMMIT_STAGE_ROW_PASSES) * COMMIT_BIND_WORDS;
    uint32_t end = first + COMMIT_BIND_WORDS;
    if (first == 0) {
      commit_bind_start(&s->held.bind, &s->basis, commit_root_end(&s->root), seeds->mixer);
    }
    // The words between the pads and the first that takes a pad are zero, and the witness's
    // bits are the data's first words.
    if (first < COMMIT_PADS || end > COMMIT_MIXED) {
      commit_bind_window(&s->held.bind, first);
      commit_message_write(seeds, commit_bind_add, &s->held.bind);
      if (end > COMMIT_DATA && first < COMMIT_DATA + COMMIT_TAIL) {
        failed = write_witness(input, commit_bind_add, &s->held.bind);
      }
      commit_bind_sum(&s->held.bind);
    }
  }
  if (failed) {
    return COMMIT_STAGE_FAILED;
  }
  return ++s->pass == COMMIT_STAGE_PASSES ? COMMIT_STAGE_DONE : COMMIT_STAGE_MORE;
}

void commit_stage_end(commit_stage_t* s, uint8_t root[32],
                      uint8_t values[COMMIT_BIND_SAMPLES * sizeof(gf_t)]) {
  memcpy(root, commit_root_end(&s->root), 32);
  commit_bind_end(&s->held.bind, values);
  explicit_bzero(s, sizeof(*s));
}
