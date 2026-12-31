// What the view build of the stages calls at each branch (clang's trace-pc-guard): a count and
// a running hash of the branches taken. Runs that take the same branches in the same order do the
// same work, which is what timing would show. One run at a time, as the stages themselves.

#include <stdint.h>

// The branches, numbered from 1.
static uint32_t branches;

static struct {
  uint64_t count, hash;
} seen;

void __sanitizer_cov_trace_pc_guard_init(uint32_t* first, uint32_t* end) {
  if (first == end || *first != 0) {
    return;
  }
  for (uint32_t* branch = first; branch < end; branch++) {
    *branch = ++branches;
  }
}

void __sanitizer_cov_trace_pc_guard(uint32_t* branch) {
  seen.count++;
  seen.hash = (seen.hash ^ *branch) * 0x100000001b3ull;
}

// How many branches were taken since the last call, and a hash of them in order.
void view_branches_take(uint64_t out[2]) {
  out[0] = seen.count;
  out[1] = seen.hash;
  seen.count = seen.hash = 0;
}
