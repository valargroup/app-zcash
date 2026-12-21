// Replays a touch trace from the simulator against a cache design, to see what the design would
// move between device and host without building it.
//
//   model <touches file> <page bytes> <slots> <lru|min> [stages]
//
// The trace is at 32-byte granularity (a sim built with PG_BITS=5 and run with SIM_TOUCHES).
// `lru` evicts the page used longest ago, which is close to what the device's own clock does.
// `min` evicts the page whose next use is furthest away, which only a host that knows the
// coming touches can choose. It also leaves out the store of a page that is never touched
// again. With `stages`, prints each stage's counts as well.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NEVER UINT32_MAX
#define STAGE_END UINT32_MAX

typedef struct {
  uint64_t ins, outs, zero, dropped, touches;
} counts_t;

// Reads the whole file. Returns its length in words.
static uint32_t* load(const char* path, size_t* words) {
  FILE* file = fopen(path, "rb");
  if (!file) {
    perror(path);
    exit(1);
  }
  fseek(file, 0, SEEK_END);
  size_t bytes = (size_t)ftell(file);
  fseek(file, 0, SEEK_SET);
  uint32_t* data = malloc(bytes);
  if (!data || fread(data, 1, bytes, file) != bytes) {
    fprintf(stderr, "could not read %s\n", path);
    exit(1);
  }
  fclose(file);
  *words = bytes / 4;
  return data;
}

int main(int argc, char** argv) {
  if (argc < 5) {
    fprintf(stderr, "usage: model <touches file> <page bytes> <slots> <lru|min> [stages]\n");
    return 1;
  }
  size_t raw_len;
  uint32_t* raw = load(argv[1], &raw_len);
  uint32_t page_bytes = (uint32_t)atoi(argv[2]);
  uint32_t slots = (uint32_t)atoi(argv[3]);
  int min = strcmp(argv[4], "min") == 0;
  int by_stage = argc > 5;
  uint32_t shift = 0;
  while ((32u << shift) < page_bytes) {
    shift++;
  }

  // Coarsen to the page size, dropping repeats of the last touch.
  uint32_t* trace = malloc(raw_len * 4);
  size_t len = 0;
  uint32_t last = NEVER - 1, pages = 0;
  for (size_t i = 0; i < raw_len; i++) {
    uint32_t touch = raw[i];
    if (touch != STAGE_END) {
      touch = (touch >> 1 >> shift) << 1 | (touch & 1);
      if (touch == last) {
        continue;
      }
      if ((touch >> 1) >= pages) {
        pages = (touch >> 1) + 1;
      }
    }
    last = touch;
    trace[len++] = touch;
  }
  free(raw);
  if (len >= NEVER) {
    fprintf(stderr, "trace too long\n");
    return 1;
  }

  // next[i]: the index of the next touch of the page touched at i.
  uint32_t* next = malloc(len * 4);
  uint32_t* seen = malloc((size_t)pages * 4);
  memset(seen, 0xff, (size_t)pages * 4);
  for (size_t i = len; i-- > 0;) {
    if (trace[i] == STAGE_END) {
      next[i] = NEVER;
      continue;
    }
    uint32_t page = trace[i] >> 1;
    next[i] = seen[page];
    seen[page] = (uint32_t)i;
  }
  free(seen);

  // The cache: for each slot its page, whether it is dirty, and when it is next (min) or was
  // last (lru) used. `where` maps a page to its slot.
  uint32_t* slot_page = malloc(slots * 4);
  uint32_t* slot_key = malloc(slots * 4);
  uint8_t* slot_dirty = calloc(slots, 1);
  uint32_t* where = malloc((size_t)pages * 4);
  uint8_t* on_host = calloc(pages, 1);
  memset(where, 0xff, (size_t)pages * 4);
  uint32_t used = 0;
  counts_t total = {0}, stage = {0};
  int stage_index = 0;

  for (size_t i = 0; i < len; i++) {
    uint32_t touch = trace[i];
    if (touch == STAGE_END) {
      if (by_stage) {
        printf("  stage %2d: ins %9llu outs %9llu zero %8llu dropped %8llu touches %10llu\n",
               stage_index, (unsigned long long)stage.ins, (unsigned long long)stage.outs,
               (unsigned long long)stage.zero, (unsigned long long)stage.dropped,
               (unsigned long long)stage.touches);
      }
      total.ins += stage.ins;
      total.outs += stage.outs;
      total.zero += stage.zero;
      total.dropped += stage.dropped;
      total.touches += stage.touches;
      memset(&stage, 0, sizeof(stage));
      stage_index++;
      continue;
    }
    stage.touches++;
    uint32_t page = touch >> 1;
    uint32_t slot = where[page];
    if (slot == NEVER) {
      if (used < slots) {
        slot = used++;
      } else {
        // The victim: the largest key for min (furthest next use), the smallest for lru.
        slot = 0;
        for (uint32_t s = 1; s < slots; s++) {
          if (min ? slot_key[s] > slot_key[slot] : slot_key[s] < slot_key[slot]) {
            slot = s;
          }
        }
        uint32_t old = slot_page[slot];
        if (slot_dirty[slot]) {
          if (min && slot_key[slot] == NEVER) {
            stage.dropped++;
            on_host[old] = 0;
          } else {
            stage.outs++;
            on_host[old] = 1;
          }
        }
        where[old] = NEVER;
      }
      if (on_host[page]) {
        stage.ins++;
      } else {
        stage.zero++;
      }
      slot_page[slot] = page;
      slot_dirty[slot] = 0;
      where[page] = slot;
    }
    slot_dirty[slot] |= touch & 1;
    slot_key[slot] = min ? next[i] : (uint32_t)i;
  }

  printf("page %4u B, %4u slots (%5.1f KB of pages), %s: ins %9llu outs %9llu zero %8llu "
         "dropped %8llu | MB in %7.1f out %7.1f\n",
         page_bytes, slots, page_bytes * slots / 1024.0, min ? "min" : "lru",
         (unsigned long long)total.ins, (unsigned long long)total.outs,
         (unsigned long long)total.zero, (unsigned long long)total.dropped,
         total.ins * (double)page_bytes / 1e6, total.outs * (double)page_bytes / 1e6);
  return 0;
}
