// The page cache: the few pages of the prover's memory that are in RAM.
//
// The layers, top down:
//   - the data cache: PG_SLOTS pages of the prover's memory, replaced by CLOCK
//   - the store, in a build with PG_STORE_SLOTS: pages in the device's own flash, which take
//     the changed pages that leave the data cache
//   - the version counters: one for each page the host holds, so the host can't hand back an
//     old copy of a page. Counters live in counter pages, which the host also holds, and the
//     counter of each counter page stays in RAM
//   - the transport (pgt_exchange, supplied by the build): seals a page under its kind, number
//     and version and swaps it with the host
//
// A page nobody has written out has version 0 and reads as the module's initial memory, from the
// device's flash (pg_seed) or zeros, without asking the host. A page the prover has freed
// (pg_discard) reads as zeros too, until it is written out again. Its counter keeps its place
// under DISCARDED, so that no version of a page is ever sealed twice.
//
// A counter is a byte and goes round after 127. How often each page's has is kept in RAM
// (`turns`).

#include "pg_cache.h"

#define NONE 0xffffffffu
// A data page's number as the cache's tables keep it: in two bytes when the app's 256-byte
// pages allow, which is RAM for two more pages. The simulator's 32-byte pages need four.
#if PG_MAX_PAGES < 0xffff
typedef uint16_t pn_t;
#else
typedef uint32_t pn_t;
#endif
// No page.
#define FREE ((pn_t)-1)
#define DIRTY 1
#define REFERENCED 2

pg_tlb_t pg_rtlb[PG_TLB];
pg_tlb_t pg_wtlb[PG_TLB];
#ifdef PG_COUNT
uint64_t pg_accesses;
uint32_t pg_touch_last = UINT32_MAX;
#endif
pg_stats_t pg_stats;

// ---------------------------------------------------------------------------------------------
// Version counters.

// The top bit of a counter: the host's copy of the page is not wanted back.
#define DISCARDED 0x80
// The rest of a counter counts from 1 to this.
#define COUNT_MAX 0x7f

// Counters per counter page: each is a byte.
#define FANOUT PG_SIZE
#define ROOTS ((PG_MAX_PAGES + FANOUT - 1) / FANOUT)

typedef struct {
  uint32_t index;
  uint8_t dirty;
  uint8_t age;
  uint8_t data[PG_SIZE];
} counter_slot_t;

static counter_slot_t counters[PG_COUNTER_SLOTS];
static uint16_t roots[ROOTS];
static uint8_t tick;

// The counter page `index`, loaded if need be.
static counter_slot_t* counter_page(uint32_t index) {
  counter_slot_t* victim = 0;
  for (uint32_t i = 0; i < PG_COUNTER_SLOTS; i++) {
    counter_slot_t* slot = &counters[i];
    if (slot->index == index) {
      slot->age = ++tick;
      return slot;
    }
    // An empty slot first, else the least recently used.
    if (!victim || (victim->index != NONE &&
                    (slot->index == NONE ||
                     (uint8_t)(tick - slot->age) > (uint8_t)(tick - victim->age)))) {
      victim = slot;
    }
  }
  pgt_page_t out = {PGT_NONE, 0, 0, 0};
  if (victim->index != NONE && victim->dirty) {
    if (++roots[victim->index] == 0) {
      pg_fatal(PG_FATAL_WRAP);
    }
    out = (pgt_page_t){PGT_COUNTERS, victim->index, roots[victim->index], victim->data};
  }
  // The incoming page is opened where the outgoing one was: see pgt_exchange.
  pgt_page_t in = {PGT_NONE, 0, 0, 0};
  if (roots[index] != 0) {
    in = (pgt_page_t){PGT_COUNTERS, index, roots[index], victim->data};
  }
  if (out.kind != PGT_NONE || in.kind != PGT_NONE) {
    pgt_exchange(&out, &in);
    pg_stats.counter_trips++;
  }
  if (in.kind == PGT_NONE) {
    memset(victim->data, 0, PG_SIZE);
  }
  victim->index = index;
  victim->dirty = 0;
  victim->age = ++tick;
  return victim;
}

// The pages whose counters have gone round, and how many times. With 81 data pages a run has
// 71 such pages of 31,393, and the busiest goes round three times.
static pn_t turn_pn[PG_TURNS];
static uint8_t turn_count[PG_TURNS];
static uint32_t turns;

// Where page `pn` is in the table, or `turns` if it is not there.
static uint32_t turn_find(uint32_t pn) {
  uint32_t i = 0;
  while (i < turns && turn_pn[i] != pn) {
    i++;
  }
  return i;
}

// The version of data page `pn` whose counter reads `count`.
static uint32_t version_of(uint32_t pn, uint8_t count) {
  uint32_t i = turn_find(pn);
  return count + (i < turns ? COUNT_MAX * turn_count[i] : 0);
}

// The version of data page `pn` to fetch from the host, or 0 if the host has none to give.
static uint32_t version_read(uint32_t pn) {
  uint8_t count = counter_page(pn / FANOUT)->data[pn % FANOUT];
  return count == 0 || (count & DISCARDED) ? 0 : version_of(pn, count);
}

// Moves data page `pn` to its next version and returns it.
static uint32_t version_bump(uint32_t pn) {
  counter_slot_t* slot = counter_page(pn / FANOUT);
  uint8_t count = slot->data[pn % FANOUT] & COUNT_MAX;
  if (count == COUNT_MAX) {
    uint32_t i = turn_find(pn);
    if (i == turns) {
      if (turns == PG_TURNS) {
        pg_fatal(PG_FATAL_WRAP);
      }
      turn_pn[i] = (pn_t)pn;
      turn_count[i] = 0;
      turns++;
    }
    if (++turn_count[i] == 0) {
      pg_fatal(PG_FATAL_WRAP);
    }
    count = 0;
  }
  slot->data[pn % FANOUT] = ++count;
  slot->dirty = 1;
  return version_of(pn, count);
}

// ---------------------------------------------------------------------------------------------
// Data cache.

// Word-aligned, for the loads and stores at the end of this file.
static uint8_t slot_data[PG_SLOTS][PG_SIZE] __attribute__((aligned(4)));
static pn_t slot_pn[PG_SLOTS];
static uint8_t slot_flags[PG_SLOTS];
#ifndef PG_STORE_SLOTS
// The version a dirty page goes out under. Its counter moves at the page's first write, while
// the counter page is still at hand from the page's fetch, not when the page is replaced.
static uint16_t slot_version[PG_SLOTS];
#endif
// Open-addressed map from page number to slot + 1, with backward-shift deletion.
#define HASH_SIZE (2 * PG_SLOTS_POW2)
#if PG_SLOTS < 255
typedef uint8_t hash_entry_t;
#else
typedef uint16_t hash_entry_t;
#endif
static hash_entry_t hash[HASH_SIZE];
static uint32_t hand;

static uint32_t hash_home(uint32_t pn) {
  return (pn * 0x9e3779b1u) >> 16 & (HASH_SIZE - 1);
}

static int hash_find(uint32_t pn) {
  for (uint32_t i = hash_home(pn);; i = (i + 1) & (HASH_SIZE - 1)) {
    if (hash[i] == 0) {
      return -1;
    }
    if (slot_pn[hash[i] - 1] == pn) {
      return hash[i] - 1;
    }
  }
}

static void hash_insert(uint32_t pn, uint32_t slot) {
  uint32_t i = hash_home(pn);
  while (hash[i] != 0) {
    i = (i + 1) & (HASH_SIZE - 1);
  }
  hash[i] = (hash_entry_t)(slot + 1);
}

static void hash_remove(uint32_t pn) {
  uint32_t i = hash_home(pn);
  while (slot_pn[hash[i] - 1] != pn) {
    i = (i + 1) & (HASH_SIZE - 1);
  }
  uint32_t hole = i;
  for (uint32_t j = (i + 1) & (HASH_SIZE - 1); hash[j] != 0; j = (j + 1) & (HASH_SIZE - 1)) {
    uint32_t home = hash_home(slot_pn[hash[j] - 1]);
    if (((hole - home) & (HASH_SIZE - 1)) <= ((j - home) & (HASH_SIZE - 1))) {
      hash[hole] = hash[j];
      hole = j;
    }
  }
  hash[hole] = 0;
}

static void tlb_drop(uint32_t pn) {
  pg_tlb_t* entry = &pg_rtlb[pn & (PG_TLB - 1)];
  if (entry->base == pn << PG_BITS) {
    entry->base = NONE;
  }
  entry = &pg_wtlb[pn & (PG_TLB - 1)];
  if (entry->base == pn << PG_BITS) {
    entry->base = NONE;
  }
}

// ---------------------------------------------------------------------------------------------
// The module's initial memory.

static const pg_seed_t* seeds;
static uint32_t seed_count;

void pg_seed(const pg_seed_t* pieces, uint32_t count) {
  seeds = pieces;
  seed_count = count;
}

// Fills `page` with what page `pn` holds before anything is written to it. A freed page is one
// of the heap's, which no seed reaches.
static void initial_page(uint32_t pn, uint8_t* page) {
  uint32_t start = pn << PG_BITS;
  memset(page, 0, PG_SIZE);
  for (uint32_t i = 0; i < seed_count; i++) {
    const pg_seed_t* seed = &seeds[i];
    uint32_t from = seed->addr > start ? seed->addr : start;
    uint32_t to = seed->addr + seed->length;
    to = to < start + PG_SIZE ? to : start + PG_SIZE;
    if (from < to) {
      memcpy(page + (from - start), (const uint8_t*)pg_placed(seed->bytes) + (from - seed->addr), to - from);
    }
  }
}

// ---------------------------------------------------------------------------------------------
// The store.
//
// A changed page that leaves the data cache goes to the store, into the one slot its number
// maps to, and not to the host. Only the page it pushes out of that slot is sealed and sent. A
// page in the store is the only current copy outside the data cache: the host's copy, if it
// has one, is older, and its counter moves when the page is sealed, not when it is written.

#ifdef PG_STORE_SLOTS
#define STORE_FREE 0xff
_Static_assert(PG_MAX_PAGES / PG_STORE_SLOTS < STORE_FREE, "a slot's tag is a byte");
_Static_assert(PG_STORE_SLOTS % 2 == 0, "two slots to a flash page");
// Each slot's page number divided by PG_STORE_SLOTS: the rest of the number is the slot.
static uint8_t store_tag[PG_STORE_SLOTS];
// Whether a page is waiting to be written to the store, the data slot it is in and the store
// slot it goes to. A Ledger app has no initialised data, so "none" is not a value of a slot.
static uint8_t put_waits;
static uint32_t put_from, put_to;

static int store_has(uint32_t pn) {
  return store_tag[pn % PG_STORE_SLOTS] == pn / PG_STORE_SLOTS;
}

void pg_sealed(void) {
  if (!put_waits) {
    return;
  }
  put_waits = 0;
  // The page whose slot shares the flash page goes along if it is cached and changed, which
  // saves it a write of its own later. Nothing holds a page's bytes across a call into the
  // cache, so no write to it is under way.
  uint32_t beside = (store_tag[put_to] * PG_STORE_SLOTS + put_to) ^ 1, place = put_to ^ 1;
  const uint8_t* pair = 0;
  int cached = hash_find(beside);
  if (cached >= 0 && (slot_flags[cached] & DIRTY) &&
      (store_tag[place] == STORE_FREE || store_has(beside))) {
    pair = slot_data[cached];
    store_tag[place] = (uint8_t)(beside / PG_STORE_SLOTS);
    slot_flags[cached] &= (uint8_t)~DIRTY;
    tlb_drop(beside);
  }
  pgs_write(put_to, slot_data[put_from], pair);
  pg_stats.store_writes++;
}

// Finds where the changed page `old` in data slot `slot` goes as it leaves the cache to make
// room for `pn`. Returns the page to give the host, if any, and sets `put` to the store slot
// `old` is to be written to once that page is sealed, or leaves it.
static pgt_page_t store_place(uint32_t old, uint32_t slot, uint32_t pn, uint32_t* put) {
  pgt_page_t out = {PGT_NONE, 0, 0, 0};
  uint32_t place = old % PG_STORE_SLOTS;
  uint8_t tag = store_tag[place];
  if (tag != STORE_FREE && tag != old / PG_STORE_SLOTS) {
    uint32_t loser = tag * PG_STORE_SLOTS + place;
    if (loser == pn) {
      // The page coming in holds the slot, and is read from it after this. `old` goes to the
      // host in its place.
      pg_stats.page_outs++;
      return (pgt_page_t){PGT_DATA, old, version_bump(old), slot_data[slot]};
    }
    int cached = hash_find(loser);
    if (cached >= 0) {
      // The loser's copy in the data cache is now its only one.
      slot_flags[cached] |= DIRTY;
    } else {
      out = (pgt_page_t){PGT_DATA, loser, version_bump(loser), (uint8_t*)pgs_page(place)};
      pg_stats.page_outs++;
      tlb_drop(loser);
    }
  }
  store_tag[place] = (uint8_t)(old / PG_STORE_SLOTS);
  *put = place;
  return out;
}
#else
void pg_sealed(void) {}
#endif

void pg_init(void) {
#ifdef PG_STORE_SLOTS
  memset(store_tag, STORE_FREE, sizeof(store_tag));
  put_waits = 0;
#endif
  for (uint32_t i = 0; i < PG_TLB; i++) {
    pg_rtlb[i].base = NONE;
    pg_wtlb[i].base = NONE;
  }
  for (uint32_t i = 0; i < PG_SLOTS; i++) {
    slot_pn[i] = FREE;
    slot_flags[i] = 0;
  }
  for (uint32_t i = 0; i < PG_COUNTER_SLOTS; i++) {
    counters[i].index = NONE;
  }
  memset(hash, 0, sizeof(hash));
  memset(roots, 0, sizeof(roots));
  turns = 0;
  seed_count = 0;
  hand = 0;
}

// Picks the slot to replace. A page read or written since the hand last passed gets another
// turn, and leaves the lookaside tables so that its next use is seen.
static uint32_t clock_victim(void) {
  for (;;) {
    uint32_t slot = hand;
    hand = (hand + 1) % PG_SLOTS;
    if (slot_pn[slot] == FREE) {
      return slot;
    }
    if (slot_flags[slot] & REFERENCED) {
      slot_flags[slot] &= (uint8_t)~REFERENCED;
      tlb_drop(slot_pn[slot]);
      continue;
    }
    return slot;
  }
}

// Brings a page into the cache if it is not there, and marks it used. With `load` clear the
// caller is about to overwrite the whole page, so a page that is not cached is not fetched.
static uint8_t* enter(uint32_t pn, int write, int load) {
  if (pn >= PG_MAX_PAGES) {
    pg_fatal(PG_FATAL_RANGE);
  }
  int found = hash_find(pn);
#ifdef PG_STORE_SLOTS
  if (found < 0 && !write && store_has(pn)) {
    // A page in the store is read where it lies, and takes a place in the data cache only
    // when it is written.
    pg_tlb_t* entry = &pg_rtlb[pn & (PG_TLB - 1)];
    entry->base = pn << PG_BITS;
    entry->data = (uint8_t*)pgs_page(pn % PG_STORE_SLOTS);
    return entry->data;
  }
#endif
  uint32_t slot;
  if (found >= 0) {
    slot = (uint32_t)found;
  } else {
    slot = clock_victim();
#ifdef PG_PROFILE
    pg_miss_hook(pn, write, __builtin_return_address(0));
#endif
    pgt_page_t out = {PGT_NONE, 0, 0, 0};
#ifdef PG_STORE_SLOTS
    uint32_t put = NONE;
#endif
    if (slot_pn[slot] != FREE) {
      uint32_t old = slot_pn[slot];
      if (slot_flags[slot] & DIRTY) {
#ifdef PG_STORE_SLOTS
        out = store_place(old, slot, pn, &put);
#else
        out = (pgt_page_t){PGT_DATA, old, slot_version[slot], slot_data[slot]};
        pg_stats.page_outs++;
#endif
      }
      hash_remove(old);
      tlb_drop(old);
    }
#ifdef PG_STORE_SLOTS
    int stored = load && store_has(pn);
#else
    int stored = 0;
#endif
    uint32_t version = load && !stored ? version_read(pn) : 0;
    // The incoming page is opened where the outgoing one was: see pgt_exchange.
    pgt_page_t in = {PGT_NONE, 0, 0, 0};
    if (version != 0) {
      in = (pgt_page_t){PGT_DATA, pn, version, slot_data[slot]};
      pg_stats.page_ins++;
    } else if (!stored) {
      pg_stats.zero_fills++;
    }
#ifdef PG_STORE_SLOTS
    // Set only now: looking up the versions above can swap a counter page, and that exchange
    // calls pg_sealed too.
    if (put != NONE) {
      put_waits = 1;
      put_from = slot;
      put_to = put;
    }
#endif
    if (out.kind != PGT_NONE || in.kind != PGT_NONE) {
      pgt_exchange(&out, &in);
      pg_stats.data_trips++;
    }
    // With no exchange, nothing has moved the outgoing page to the store yet.
    pg_sealed();
    if (stored) {
#ifdef PG_STORE_SLOTS
      memcpy(slot_data[slot], pgs_page(pn % PG_STORE_SLOTS), PG_SIZE);
      pg_stats.store_reads++;
#endif
    } else if (in.kind == PGT_NONE) {
      initial_page(pn, slot_data[slot]);
    }
    slot_pn[slot] = (pn_t)pn;
    slot_flags[slot] = 0;
    hash_insert(pn, slot);
  }
  slot_flags[slot] |= REFERENCED;
  pg_tlb_t* entry = &pg_rtlb[pn & (PG_TLB - 1)];
  entry->base = pn << PG_BITS;
  entry->data = slot_data[slot];
  if (write) {
    if (!(slot_flags[slot] & DIRTY)) {
#ifndef PG_STORE_SLOTS
      slot_version[slot] = (uint16_t)version_bump(pn);
#endif
      slot_flags[slot] |= DIRTY;
    }
    entry = &pg_wtlb[pn & (PG_TLB - 1)];
    entry->base = pn << PG_BITS;
    entry->data = slot_data[slot];
  }
  return slot_data[slot];
}

void pg_discard(uint32_t addr, uint32_t n) {
  uint32_t end = (addr + n) >> PG_BITS;
  for (uint32_t pn = (addr + PG_SIZE - 1) >> PG_BITS; pn < end; pn++) {
    int found = hash_find(pn);
    if (found >= 0) {
      hash_remove(pn);
      tlb_drop(pn);
      slot_pn[found] = FREE;
      slot_flags[found] = 0;
    }
#ifdef PG_STORE_SLOTS
    if (store_has(pn)) {
      store_tag[pn % PG_STORE_SLOTS] = STORE_FREE;
      tlb_drop(pn);
    }
#endif
    counter_slot_t* slot = counter_page(pn / FANOUT);
    uint8_t count = slot->data[pn % FANOUT];
    if (count != 0 && !(count & DISCARDED)) {
      slot->data[pn % FANOUT] = count | DISCARDED;
      slot->dirty = 1;
    }
  }
}

uint8_t* pg_slow(uint32_t pn, int write) {
  return enter(pn, write, 1);
}

// A page for writing when all of it will be overwritten.
static uint8_t* page_whole(uint32_t pn) {
  pg_tlb_t* entry = &pg_wtlb[pn & (PG_TLB - 1)];
  PG_COUNT_ACCESS(pn, 1);
  if (entry->base == pn << PG_BITS) {
    return entry->data;
  }
  return enter(pn, 1, 0);
}

// The page to write `part` bytes to at `offset`.
static uint8_t* page_for_write(uint32_t pn, uint32_t offset, uint32_t part) {
  return offset == 0 && part == PG_SIZE ? page_whole(pn) : pg_page_w(pn);
}

void pg_read_slow(uint32_t addr, void* out, uint32_t n) {
  uint8_t* to = out;
  while (n > 0) {
    uint32_t offset = addr & (PG_SIZE - 1);
    uint32_t part = PG_SIZE - offset < n ? PG_SIZE - offset : n;
    memcpy(to, pg_page_r(addr >> PG_BITS) + offset, part);
    addr += part;
    to += part;
    n -= part;
  }
}

void pg_select16(uint32_t table, uint32_t index, uint64_t out[2]) {
  uint64_t lo = 0, hi = 0;
  uint32_t pn = NONE;
  const uint8_t* page = 0;
  for (uint32_t i = 0; i < 16; i++, table += 16) {
    if (table >> PG_BITS != pn) {
      pn = table >> PG_BITS;
      page = pg_page_r(pn);
    }
    uint64_t entry[2];
    memcpy(entry, page + (table & (PG_SIZE - 1)), sizeof(entry));
    uint64_t keep = 0 - (uint64_t)(((i ^ index) - 1u) >> 31);
    lo |= entry[0] & keep;
    hi |= entry[1] & keep;
  }
  out[0] = lo;
  out[1] = hi;
}

void pg_write_slow(uint32_t addr, const void* in, uint32_t n) {
  const uint8_t* from = in;
  while (n > 0) {
    uint32_t offset = addr & (PG_SIZE - 1);
    uint32_t part = PG_SIZE - offset < n ? PG_SIZE - offset : n;
    memcpy(page_for_write(addr >> PG_BITS, offset, part) + offset, from, part);
    addr += part;
    from += part;
    n -= part;
  }
}

void pg_fill(uint32_t dest, uint8_t value, uint32_t n) {
  while (n > 0) {
    uint32_t offset = dest & (PG_SIZE - 1);
    uint32_t part = PG_SIZE - offset < n ? PG_SIZE - offset : n;
    memset(page_for_write(dest >> PG_BITS, offset, part) + offset, value, part);
    dest += part;
    n -= part;
  }
}

// Copies through a small buffer, so the two pages need not be in the cache at once. Regions
// that overlap with the source below the destination are copied from the top down. Otherwise
// each part ends at a page boundary of the destination, so whole pages are written without
// being fetched first.
void pg_copy(uint32_t dest, uint32_t src, uint32_t n) {
  uint8_t buffer[PG_SIZE];
  if (dest > src && dest - src < n) {
    while (n > 0) {
      uint32_t part = n < sizeof(buffer) ? n : (uint32_t)sizeof(buffer);
      n -= part;
      pg_read_slow(src + n, buffer, part);
      pg_write_slow(dest + n, buffer, part);
    }
    return;
  }
  while (n > 0) {
    uint32_t room = PG_SIZE - (dest & (PG_SIZE - 1));
    uint32_t part = n < room ? n : room;
    pg_read_slow(src, buffer, part);
    pg_write_slow(dest, buffer, part);
    src += part;
    dest += part;
    n -= part;
  }
}

#define LOAD(name, type)            \
  type name(uint32_t addr) {        \
    type value;                     \
    pg_r(addr, &value, sizeof(type)); \
    return value;                   \
  }
#define STORE(name, type)                 \
  void name(uint32_t addr, type value) {  \
    pg_w(addr, &value, sizeof(type));     \
  }

// A Ledger app is compiled for a core without unaligned access, so a copy to or from a plain
// byte pointer moves a byte at a time. Nearly all of the prover's loads and stores are of words
// at word-aligned addresses (931 million of a run's 1,004 million), and a page's bytes are
// word-aligned, so those move as words. The few that are not take the slow path.
typedef uint32_t __attribute__((may_alias)) word32_t;
typedef uint64_t __attribute__((may_alias, aligned(4))) word64_t;
#define IN_WORDS(addr, type) \
  __builtin_expect((addr) % 4 == 0 && ((addr) & (PG_SIZE - 1)) + sizeof(type) <= PG_SIZE, 1)
// An aligned word's address with its place in the page cleared is its page's first address. One
// that is not aligned keeps a low bit, and so matches no entry of a lookaside table.
#define WORD_BASE(addr) ((addr) & ~(uint32_t)(PG_SIZE - 4))
// Whether a word at an aligned address ends inside its page. A four-byte one always does.
#define FITS(addr, type) \
  (sizeof(type) == 4 || ((addr) & (PG_SIZE - 1)) <= PG_SIZE - sizeof(type))
// A word in a page that is in the lookaside table is loaded or stored with no call and no
// stack frame. Everything else is the `rest`, kept out of line for that.
#define LOAD_WORDS(name, type, word)                                                      \
  static __attribute__((noinline)) type name##_rest(uint32_t addr) {                      \
    if (IN_WORDS(addr, type)) {                                                           \
      PG_COUNT_ACCESS(addr >> PG_BITS, 0);                                                \
      return *(const word*)(pg_slow(addr >> PG_BITS, 0) + (addr & (PG_SIZE - 1)));        \
    }                                                                                     \
    type value;                                                                           \
    pg_read_slow(addr, &value, sizeof(type));                                             \
    return value;                                                                         \
  }                                                                                       \
  type name(uint32_t addr) {                                                              \
    const pg_tlb_t* entry = &pg_rtlb[(addr >> PG_BITS) & (PG_TLB - 1)];                   \
    if (FITS(addr, type) && __builtin_expect(entry->base == WORD_BASE(addr), 1)) {        \
      PG_COUNT_ACCESS(addr >> PG_BITS, 0);                                                \
      return *(const word*)(entry->data + (addr & (PG_SIZE - 1)));                        \
    }                                                                                     \
    return name##_rest(addr);                                                             \
  }
#define STORE_WORDS(name, type, word)                                                     \
  static __attribute__((noinline)) void name##_rest(uint32_t addr, type value) {          \
    if (IN_WORDS(addr, type)) {                                                           \
      PG_COUNT_ACCESS(addr >> PG_BITS, 1);                                                \
      *(word*)(pg_slow(addr >> PG_BITS, 1) + (addr & (PG_SIZE - 1))) = value;             \
    } else {                                                                              \
      pg_write_slow(addr, &value, sizeof(type));                                          \
    }                                                                                     \
  }                                                                                       \
  void name(uint32_t addr, type value) {                                                  \
    const pg_tlb_t* entry = &pg_wtlb[(addr >> PG_BITS) & (PG_TLB - 1)];                   \
    if (FITS(addr, type) && __builtin_expect(entry->base == WORD_BASE(addr), 1)) {        \
      PG_COUNT_ACCESS(addr >> PG_BITS, 1);                                                \
      *(word*)(entry->data + (addr & (PG_SIZE - 1))) = value;                             \
      return;                                                                             \
    }                                                                                     \
    name##_rest(addr, value);                                                             \
  }

LOAD(pg_load8, uint8_t)
LOAD(pg_load16, uint16_t)
LOAD_WORDS(pg_load32, uint32_t, word32_t)
LOAD_WORDS(pg_load64, uint64_t, word64_t)
STORE(pg_store8, uint8_t)
STORE(pg_store16, uint16_t)
STORE_WORDS(pg_store32, uint32_t, word32_t)
STORE_WORDS(pg_store64, uint64_t, word64_t)
