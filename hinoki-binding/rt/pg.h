// The prover's memory, as the converted WebAssembly module reaches it.
//
// The module's linear memory is several megabytes. A Ledger app has about 40 KB of RAM, so only a
// few pages are held at a time (see pg_cache.c) and the rest live with the host. Every load and
// store in the generated C goes through pg_r and pg_w below.

#ifndef PG_H
#define PG_H

#include <stdint.h>
#include <string.h>

#ifndef PG_BITS
#define PG_BITS 8
#endif
#define PG_SIZE (1u << PG_BITS)

// Entries in each direct-mapped lookaside table. A power of two.
#ifndef PG_TLB
#define PG_TLB 32
#endif

typedef struct {
  // The address of the page's first byte, or all ones for no page. An address with any of its
  // low bits set equals no entry's, which the word loads and stores in pg_cache.c use.
  uint32_t base;
  uint8_t* data;
} pg_tlb_t;

// Pages last read, and pages last written (already marked dirty).
extern pg_tlb_t pg_rtlb[PG_TLB];
extern pg_tlb_t pg_wtlb[PG_TLB];

// Brings page `pn` into the cache and returns its bytes. `write` marks it dirty.
uint8_t* pg_slow(uint32_t pn, int write);

// Accesses that cross a page boundary.
void pg_read_slow(uint32_t addr, void* out, uint32_t n);
void pg_write_slow(uint32_t addr, const void* in, uint32_t n);

// Entry `index` of the 16-byte entries at `table`, which is aligned to 16 bytes and holds 16.
// Reads every entry, so that neither the pages touched nor the time follows `index`.
void pg_select16(uint32_t table, uint32_t index, uint64_t out[2]);

// Where a function or constant is, given the address in a pointer that is stored in flash. An app
// runs elsewhere than it was linked for, and such pointers still hold the linked addresses. The
// SDK's PIC does the same for the 400 KB an app may have, and a test build can be larger.
static inline const void* pg_placed(const void* linked) {
  static const void* const self = &self;
  const char* linked_self = *(const void* const volatile*)&self;
  return (const char*)&self + ((const char*)linked - linked_self);
}

// A piece of a module's initial memory: a data segment of the generated C.
typedef struct {
  const uint8_t* bytes;
  uint32_t addr;
  uint32_t length;
} pg_seed_t;

// Sets the module's initial memory, whose pieces stay where they are. A page nobody has written
// is made from them each time it is fetched, and never comes from the host.
void pg_seed(const pg_seed_t* pieces, uint32_t count);

// memory.fill and memory.copy.
void pg_fill(uint32_t dest, uint8_t value, uint32_t n);
void pg_copy(uint32_t dest, uint32_t src, uint32_t n);

// The same accesses as calls, for a build that has to be small (PG_OUTLINE).
uint8_t pg_load8(uint32_t addr);
uint16_t pg_load16(uint32_t addr);
uint32_t pg_load32(uint32_t addr);
uint64_t pg_load64(uint32_t addr);
void pg_store8(uint32_t addr, uint8_t value);
void pg_store16(uint32_t addr, uint16_t value);
void pg_store32(uint32_t addr, uint32_t value);
void pg_store64(uint32_t addr, uint64_t value);

#ifdef PG_COUNT
extern uint64_t pg_accesses;
// The page last touched, with whether it was for writing. The simulator's hook is called for
// each touch that differs from it.
extern uint32_t pg_touch_last;
void pg_touch_hook(uint32_t touch);

static inline void pg_touch(uint32_t touch) {
  pg_accesses++;
  if (touch != pg_touch_last) {
    pg_touch_last = touch;
    pg_touch_hook(touch);
  }
}
#define PG_COUNT_ACCESS(pn, write) pg_touch((pn) << 1 | (write))
#else
#define PG_COUNT_ACCESS(pn, write)
#endif

static inline __attribute__((always_inline)) uint8_t* pg_page_r(uint32_t pn) {
  pg_tlb_t* entry = &pg_rtlb[pn & (PG_TLB - 1)];
  PG_COUNT_ACCESS(pn, 0);
  if (__builtin_expect(entry->base == pn << PG_BITS, 1)) {
    return entry->data;
  }
  return pg_slow(pn, 0);
}

static inline __attribute__((always_inline)) uint8_t* pg_page_w(uint32_t pn) {
  pg_tlb_t* entry = &pg_wtlb[pn & (PG_TLB - 1)];
  PG_COUNT_ACCESS(pn, 1);
  if (__builtin_expect(entry->base == pn << PG_BITS, 1)) {
    return entry->data;
  }
  return pg_slow(pn, 1);
}

static inline __attribute__((always_inline)) void pg_r(uint32_t addr, void* out, uint32_t n) {
  uint32_t offset = addr & (PG_SIZE - 1);
  if (__builtin_expect(offset + n <= PG_SIZE, 1)) {
    memcpy(out, pg_page_r(addr >> PG_BITS) + offset, n);
  } else {
    pg_read_slow(addr, out, n);
  }
}

static inline __attribute__((always_inline)) void pg_w(uint32_t addr, const void* in, uint32_t n) {
  uint32_t offset = addr & (PG_SIZE - 1);
  if (__builtin_expect(offset + n <= PG_SIZE, 1)) {
    memcpy(pg_page_w(addr >> PG_BITS) + offset, in, n);
  } else {
    pg_write_slow(addr, in, n);
  }
}

#endif
