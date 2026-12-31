#include "commit_stage.h"

#include <string.h>

#include "os_utils.h"

void commit_stage_start(commit_stage_t* s) {
  memset(s, 0, sizeof(*s));
  commit_basis_start(&s->basis);
  commit_root_start(&s->root, NULL, 0);
}

stage_result_t commit_stage_pass(commit_stage_t* s, const witness_input_t* input,
                                 const commit_seeds_t* seeds) {
  int failed = 0;
  if (s->pass < COMMIT_LEAVES_PASSES) {
    commit_rows_t* code = &s->held.code;
    commit_leaves_start(code, &s->basis, s->pass);
    if (commit_message_write(seeds, &code->part, commit_rows_add, code)) {
      return STAGE_FAILED;
    }
    failed = commit_message_witness(input, &code->part, commit_rows_add, code);
    commit_rows_end(code);
    commit_leaves_end(code, &s->root);
  } else {
    uint32_t first = (s->pass - COMMIT_LEAVES_PASSES) * COMMIT_BIND_WORDS;
    const commit_part_t part = {0, COMMIT_LANES, first, first + COMMIT_BIND_WORDS};
    if (first == 0) {
      commit_bind_start(&s->held.bind, &s->basis, commit_root_end(&s->root), seeds->mixer);
    }
    commit_bind_window(&s->held.bind, first);
    commit_message_write(seeds, &part, commit_bind_add, &s->held.bind);
    // The witness's bits are the data's first words.
    if (part.end > COMMIT_DATA && first < COMMIT_DATA + COMMIT_TAIL) {
      failed = commit_message_witness(input, &part, commit_bind_add, &s->held.bind);
    }
    commit_bind_sum(&s->held.bind);
  }
  if (failed) {
    return STAGE_FAILED;
  }
  return ++s->pass == COMMIT_STAGE_PASSES ? STAGE_DONE : STAGE_MORE;
}

void commit_stage_end(commit_stage_t* s, uint8_t root[32],
                      uint8_t values[COMMIT_BIND_SAMPLES * sizeof(gf_t)]) {
  memcpy(root, commit_root_end(&s->root), 32);
  commit_bind_end(&s->held.bind, values);
  explicit_bzero(s, sizeof(*s));
}
