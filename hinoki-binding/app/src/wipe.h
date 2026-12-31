// Wipes and copies a word at a time, for the few functions a run calls millions of times. The
// SDK's explicit_bzero and memcpy take a byte at a time, and were a tenth of a run's
// instructions. Everything else uses the SDK's.
//
// The writes are volatile, so the compiler can't drop a wipe, or turn either loop back into a call
// to the SDK's.

#ifndef WIPE_H
#define WIPE_H

#include <stdint.h>

// Four bytes of anything, at any address. The SDK builds without unaligned access, so where the
// compiler can't see that an address is a word's, it reads and writes this a byte at a time.
typedef struct __attribute__((packed, may_alias)) {
  uint32_t word;
} wipe_word_t;

// Four bytes of anything, at a word's address.
typedef uint32_t __attribute__((may_alias)) aligned_word_t;

// Zeros `length` bytes, a multiple of four.
static inline void wipe_words(void* bytes, uint32_t length) {
  volatile wipe_word_t* to = bytes;
  for (uint32_t i = 0; i < length / 4; i++) {
    to[i].word = 0;
  }
}

// Copies `length` bytes, a multiple of four. Fastest when both are at words' addresses.
static inline void copy_words(void* to, const void* from, uint32_t length) {
  if (((uintptr_t)to | (uintptr_t)from) % 4 == 0) {
    volatile aligned_word_t* out = to;
    const aligned_word_t* in = from;
    for (uint32_t i = 0; i < length / 4; i++) {
      out[i] = in[i];
    }
  } else {
    volatile wipe_word_t* out = to;
    const wipe_word_t* in = from;
    for (uint32_t i = 0; i < length / 4; i++) {
      out[i].word = in[i].word;
    }
  }
}

#endif
