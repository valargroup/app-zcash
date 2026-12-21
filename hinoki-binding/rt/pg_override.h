// Included into the generated C right after wasm2c's own load and store macros (see
// w2c_patch.py). Replaces them, and the bulk memory helpers, with paged access.

#include "pg.h"

#ifdef PG_OUTLINE

// A build for size: each access is a call, not a copy of the lookaside check.
#define PG_LOAD(addr, result)                                                    \
  do {                                                                          \
    uint64_t raw = sizeof(result) == 1   ? pg_load8(addr)                       \
                   : sizeof(result) == 2 ? pg_load16(addr)                      \
                   : sizeof(result) == 4 ? pg_load32(addr)                      \
                                         : pg_load64(addr);                     \
    memcpy(&(result), &raw, sizeof(result));                                    \
  } while (0)
#define PG_STORE(addr, wrapped)                                                  \
  do {                                                                          \
    uint64_t raw = 0;                                                           \
    memcpy(&raw, &(wrapped), sizeof(wrapped));                                  \
    if (sizeof(wrapped) == 1) {                                                 \
      pg_store8(addr, (uint8_t)raw);                                            \
    } else if (sizeof(wrapped) == 2) {                                          \
      pg_store16(addr, (uint16_t)raw);                                          \
    } else if (sizeof(wrapped) == 4) {                                          \
      pg_store32(addr, (uint32_t)raw);                                          \
    } else {                                                                    \
      pg_store64(addr, raw);                                                    \
    }                                                                           \
  } while (0)

#else

#define PG_LOAD(addr, result) pg_r(addr, &(result), sizeof(result))
#define PG_STORE(addr, wrapped) pg_w(addr, &(wrapped), sizeof(wrapped))

#endif

#undef DEFINE_LOAD
#define DEFINE_LOAD(name, t1, t2, t3, force_read)                               \
  static inline __attribute__((always_inline)) t3 name##_default32(             \
      uint8_t* const base, uint64_t size, wasm_rt_memory_t* mem, u64 addr) {    \
    t1 result;                                                                  \
    (void)base;                                                                 \
    (void)size;                                                                 \
    (void)mem;                                                                  \
    PG_LOAD((uint32_t)addr, result);                                            \
    return (t3)(t2)result;                                                      \
  }                                                                             \
  static inline __attribute__((always_inline)) t3 name(                         \
      uint8_t* const base, uint64_t size, wasm_rt_memory_t* mem, u64 addr) {    \
    return name##_default32(base, size, mem, addr);                             \
  }

#undef DEFINE_STORE
#define DEFINE_STORE(name, t1, t2)                                              \
  static inline __attribute__((always_inline)) void name##_default32(           \
      uint8_t* const base, uint64_t size, wasm_rt_memory_t* mem, u64 addr,      \
      t2 value) {                                                               \
    t1 wrapped = (t1)value;                                                     \
    (void)base;                                                                 \
    (void)size;                                                                 \
    (void)mem;                                                                  \
    PG_STORE((uint32_t)addr, wrapped);                                          \
  }                                                                             \
  static inline __attribute__((always_inline)) void name(                       \
      uint8_t* const base, uint64_t size, wasm_rt_memory_t* mem, u64 addr,      \
      t2 value) {                                                               \
    name##_default32(base, size, mem, addr, value);                             \
  }

#undef LOAD_DATA
#define LOAD_DATA(m, o, i, s) pg_write_slow((uint32_t)(o), (i), (uint32_t)(s))

#define memory_fill(mem, d, val, n) pg_fill((uint32_t)(d), (uint8_t)(val), (uint32_t)(n))
#define memory_copy(dest, src, d, s, n) pg_copy((uint32_t)(d), (uint32_t)(s), (uint32_t)(n))

#ifdef PG_PIC
// An app that runs at another address than it was linked for moves a table's function pointer
// before calling it. The type check is dropped with it: it compares pointers to type names,
// which such an app would also have to move.
#undef CALL_INDIRECT
#define CALL_INDIRECT(table, t, ft, x, ...)             \
  ((void)((x) < table.size || TRAP(CALL_INDIRECT)),     \
   ((t)PG_PIC(table.data[x].func))(__VA_ARGS__))
#endif
