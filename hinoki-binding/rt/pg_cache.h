// The page cache's settings, its transport and its counters. See pg_cache.c.

#ifndef PG_CACHE_H
#define PG_CACHE_H

#include "pg.h"

// Pages of the prover's memory held in RAM.
#ifndef PG_SLOTS
#define PG_SLOTS 64
#endif
// PG_SLOTS rounded up to a power of two. The page map is four times this many entries.
#ifndef PG_SLOTS_POW2
#define PG_SLOTS_POW2 64
#endif
// Counter pages held in RAM.
#ifndef PG_COUNTER_SLOTS
#define PG_COUNTER_SLOTS 8
#endif
// Data pages whose version counters can go round, each up to 255 times. A page is written out
// 127 times before its counter does, and one page or one time too many stops the prover.
#ifndef PG_TURNS
#define PG_TURNS 128
#endif
// The most pages the prover's memory can have.
#ifndef PG_MAX_PAGES
#define PG_MAX_PAGES ((12u << 20) >> PG_BITS)
#endif

// What a page holds: the prover's memory, or the version counters of data pages.
enum { PGT_NONE = 0, PGT_DATA = 1, PGT_COUNTERS = 2 };

// One page crossing to or from the host: its kind, number and version, and its PG_SIZE bytes.
typedef struct {
  uint32_t kind;
  uint32_t number;
  uint32_t version;
  uint8_t* data;
} pgt_page_t;

// Gives the host `out` to keep (unless its kind is PGT_NONE) and takes back `in` (unless its
// kind is PGT_NONE), in one round trip. The transport seals `out` under its kind, number and
// version, and refuses an `in` that isn't the page sealed under exactly those. The two may
// share their bytes: `out` is read before `in` is written. Between the two the transport calls
// pg_sealed.
void pgt_exchange(const pgt_page_t* out, const pgt_page_t* in);

// For the transport to call once it has read `out` and before it writes `in`. With a store
// (PG_STORE_SLOTS) the cache then moves the page that is leaving it into the store.
void pg_sealed(void);

#ifdef PG_STORE_SLOTS
// The store: PG_STORE_SLOTS pages in the device's own flash, which cost a write to change and
// nothing to read. Supplied by the build. See the store in pg_cache.c.
const uint8_t* pgs_page(uint32_t slot);
// Writes `data` to `slot`, and `beside`, if it is not null, to the slot that shares a flash
// page with it (slot ^ 1), in the same flash write.
void pgs_write(uint32_t slot, const uint8_t* data, const uint8_t* beside);
#endif

enum { PG_FATAL_RANGE = 1, PG_FATAL_SEAL = 2, PG_FATAL_TRAP = 3, PG_FATAL_WRAP = 4 };

// Stops the prover. Does not return.
void pg_fatal(int reason) __attribute__((noreturn));

typedef struct {
  // Pages fetched from the host and pages sent to it.
  uint64_t page_ins;
  uint64_t page_outs;
  // Pages entered without a fetch: first used, which read as zeros, or about to be
  // overwritten whole.
  uint64_t zero_fills;
  // Pages written to the store and pages read back from it.
  uint64_t store_writes;
  uint64_t store_reads;
  // Round trips that moved data pages, and round trips that moved counter pages.
  uint64_t data_trips;
  uint64_t counter_trips;
} pg_stats_t;

extern pg_stats_t pg_stats;

void pg_init(void);

// Forgets the whole pages inside the `n` bytes at `addr`, which the prover has freed. They are
// not written out, and they read as zeros, without asking the host, until written again.
void pg_discard(uint32_t addr, uint32_t n);

#ifdef PG_PROFILE
// Called on each page miss, for the simulator's profile.
void pg_miss_hook(uint32_t pn, int write, void* caller);
#endif

#endif
