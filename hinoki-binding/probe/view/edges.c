// What the view build of the stages calls at each branch (clang's trace-pc-guard): a count and
// a running hash of the branches taken, and how often each is. Runs that take the same
// branches in the same order do the same work, which is what timing would show. One run at a
// time, as the stages themselves.

#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

// The branches, numbered from 1, and where in the code each one is, once it has run.
static uint32_t branches;
static void** places;

static struct {
  uint64_t count, hash;
  uint64_t* taken;  // How often each branch was taken, or NULL when nobody asked.
} seen;

void __sanitizer_cov_trace_pc_guard_init(uint32_t* first, uint32_t* end) {
  if (first == end || *first != 0) {
    return;
  }
  for (uint32_t* branch = first; branch < end; branch++) {
    *branch = ++branches;
  }
  places = calloc(branches + 1, sizeof(*places));
}

void __sanitizer_cov_trace_pc_guard(uint32_t* branch) {
  seen.count++;
  seen.hash = (seen.hash ^ *branch) * 0x100000001b3ull;
  if (seen.taken != NULL) {
    seen.taken[*branch]++;
  }
  places[*branch] = __builtin_return_address(0);
}

// How many branches the view build has.
uint32_t view_branches(void) {
  return branches;
}

// Counts the branches into `taken`, which has an entry for each and one more.
void view_branches_count(uint64_t* taken) {
  seen.taken = taken;
}

// How many branches were taken since the last call, and a hash of them in order.
void view_branches_take(uint64_t out[2]) {
  out[0] = seen.count;
  out[1] = seen.hash;
  seen.count = seen.hash = 0;
}

// The name of the function that holds a branch, or NULL when no run has taken it, with where
// the function starts and where in the code the branch is.
const char* view_branch_function(uint32_t branch, uintptr_t* start, uintptr_t* place) {
  Dl_info found;
  if (places[branch] == NULL || dladdr(places[branch], &found) == 0) {
    return NULL;
  }
  *start = (uintptr_t)found.dli_saddr;
  *place = (uintptr_t)places[branch];
  return found.dli_sname;
}
