// Runs the converted prover on the host behind the Ledger's page cache, and counts what the
// cache would have asked of the host: page fetches, page stores and round trips, per stage.
//
//   sim <data directory> [proof output]
//
// The host side here is a plain array, so this measures the paging, not the transport. The
// device's random bytes are a fixed stream, so a run repeats: SIM_SEED gives another one.

#include <execinfo.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "gf.h"
#include "pg_cache.h"
#include "prover.h"
#include "weights.h"

// ---------------------------------------------------------------------------------------------
// The host's store, and the transport to it.

typedef struct {
  uint32_t version;
  uint8_t data[PG_SIZE];
} stored_t;

static stored_t* store[3];
static uint32_t store_pages[3];
static uint64_t trips;
static uint64_t bytes_out, bytes_in;
static uint32_t high_page;

#define CONTENT_IN 0x100
static void content_log(uint32_t tag, const pgt_page_t* page);

void pg_fatal(int reason) {
  fprintf(stderr, "fatal: %d\n", reason);
  exit(2);
}

#ifdef PG_STORE_SLOTS
// The device's flash, as an array, and how often each flash page of two slots was written.
static uint8_t flash[PG_STORE_SLOTS][PG_SIZE];
static uint32_t flash_wear[PG_STORE_SLOTS / 2];

const uint8_t* pgs_page(uint32_t slot) {
  return flash[slot];
}

void pgs_write(uint32_t slot, const uint8_t* data, const uint8_t* beside) {
  flash_wear[slot / 2]++;
  memcpy(flash[slot], data, PG_SIZE);
  if (beside) {
    memcpy(flash[slot ^ 1], beside, PG_SIZE);
  }
}
#endif

void pgt_exchange(const pgt_page_t* out, const pgt_page_t* in) {
  trips++;
  if (out->kind != PGT_NONE) {
    stored_t* page = &store[out->kind][out->number];
    // A version is never sealed twice. One is skipped when a page is freed before it goes out.
    if (out->number >= store_pages[out->kind] || out->version <= page->version) {
      fprintf(stderr, "store of kind %u page %u: version %u after %u\n", out->kind, out->number,
              out->version, page->version);
      exit(2);
    }
    page->version = out->version;
    memcpy(page->data, out->data, PG_SIZE);
    content_log(out->kind, out);
    bytes_out += PG_SIZE;
    if (out->kind == PGT_DATA && out->number > high_page) {
      high_page = out->number;
    }
  }
  pg_sealed();
  if (in->kind != PGT_NONE) {
    stored_t* page = &store[in->kind][in->number];
    if (in->number >= store_pages[in->kind] || in->version != page->version) {
      fprintf(stderr, "fetch of kind %u page %u: version %u, host has %u\n", in->kind,
              in->number, in->version, page->version);
      exit(2);
    }
    memcpy(in->data, page->data, PG_SIZE);
    bytes_in += PG_SIZE;
    content_log(in->kind | CONTENT_IN, in);
  }
}

// ---------------------------------------------------------------------------------------------
// The trace of what the prover touches, for checking that it does not follow secrets.
//
// `touch_hash` covers the pages touched in the stage in progress, in order, with whether each
// touch was a write. It does not depend on what the cache held. `work_hash` also covers how many
// accesses and field operations fell between touches, which catches a secret-dependent branch
// that stays on one page. Three environment variables find where two runs part:
//   SIM_CHECKPOINTS=file       writes both hashes every BLOCK touches
//   SIM_DUMP=stage:block:file  writes that block's touches
//   SIM_BREAK=stage:index      prints the call stack at that touch
// SIM_TOUCHES=file writes every touch of the run, with UINT32_MAX after each stage, for
// sim/model.c to replay against other cache designs.
// SIM_CONTENT=file writes every page sent or fetched with a hash of its bytes, and a record
// after each stage, for sim/public.py to find the pages whose contents do not follow secrets.

#define FNV_START 0xcbf29ce484222325ull
#define FNV_PRIME 0x100000001b3ull
#define BLOCK 4096

typedef struct {
  uint32_t touch;
  uint32_t accesses;
  uint32_t field_ops;
} touch_t;

static uint64_t field_muls, carryless_muls, word_images;
static uint64_t touch_hash = FNV_START, work_hash = FNV_START;
static uint64_t touch_count, touch_accesses, touch_ops;
static uint32_t stage_index;
static FILE* checkpoints;
static FILE* dump;
static FILE* touches;
static FILE* contents;
static uint32_t dump_stage, dump_block;
static uint32_t break_stage;
static int64_t break_index = -1;

void pg_touch_hook(uint32_t touch) {
  uint64_t ops = field_muls + carryless_muls + word_images;
  touch_t record = {touch, (uint32_t)(pg_accesses - touch_accesses), (uint32_t)(ops - touch_ops)};
  touch_accesses = pg_accesses;
  touch_ops = ops;
  touch_hash = (touch_hash ^ touch) * FNV_PRIME;
  work_hash = (work_hash ^ touch) * FNV_PRIME;
  work_hash = (work_hash ^ record.accesses) * FNV_PRIME;
  work_hash = (work_hash ^ record.field_ops) * FNV_PRIME;
  if (dump && stage_index == dump_stage && touch_count / BLOCK == dump_block) {
    fwrite(&record, sizeof(record), 1, dump);
  }
  if (stage_index == break_stage && (int64_t)touch_count == break_index) {
    void* frames[48];
    fflush(stdout);
    backtrace_symbols_fd(frames, backtrace(frames, 48), 1);
  }
  if (touches) {
    fwrite(&touch, sizeof(touch), 1, touches);
  }
  touch_count++;
  if (checkpoints && touch_count % BLOCK == 0) {
    uint64_t record[2] = {touch_hash, work_hash};
    fwrite(record, sizeof(record), 1, checkpoints);
  }
}

// Writes one SIM_CONTENT record: `tag` is the page's kind, with CONTENT_IN for a fetch, or
// UINT32_MAX with no page at the end of a stage.
static void content_log(uint32_t tag, const pgt_page_t* page) {
  if (!contents) {
    return;
  }
  uint64_t hash = FNV_START;
  for (uint32_t i = 0; page && i < PG_SIZE; i++) {
    hash = (hash ^ page->data[i]) * FNV_PRIME;
  }
  uint32_t head[4] = {tag, page ? page->number : 0, page ? page->version : 0, 0};
  fwrite(head, sizeof(head), 1, contents);
  fwrite(&hash, sizeof(hash), 1, contents);
}

// Reports the stage's hashes and starts the next stage's.
static void touch_stage_end(void) {
  content_log(UINT32_MAX, 0);
  printf("      touch %016llx work %016llx touches %llu\n", (unsigned long long)touch_hash,
         (unsigned long long)work_hash, (unsigned long long)touch_count);
  if (checkpoints) {
    // A stage ends on a block boundary in the file, whatever its length.
    uint64_t record[2] = {touch_hash, work_hash};
    fwrite(record, sizeof(record), 1, checkpoints);
    uint64_t end[2] = {UINT64_MAX, touch_count};
    fwrite(end, sizeof(end), 1, checkpoints);
  }
  if (touches) {
    uint32_t end = UINT32_MAX;
    fwrite(&end, sizeof(end), 1, touches);
  }
  touch_hash = work_hash = FNV_START;
  touch_count = 0;
  pg_touch_last = UINT32_MAX;
  stage_index++;
}

// Reads the environment variables above.
static void touch_setup(void) {
  const char* text = getenv("SIM_CHECKPOINTS");
  if (text) {
    checkpoints = fopen(text, "wb");
  }
  text = getenv("SIM_TOUCHES");
  if (text) {
    touches = fopen(text, "wb");
    setvbuf(touches, 0, _IOFBF, 1 << 22);
  }
  text = getenv("SIM_CONTENT");
  if (text) {
    contents = fopen(text, "wb");
    setvbuf(contents, 0, _IOFBF, 1 << 22);
  }
  char path[512];
  text = getenv("SIM_DUMP");
  if (text && sscanf(text, "%u:%u:%511s", &dump_stage, &dump_block, path) == 3) {
    dump = fopen(path, "wb");
  }
  text = getenv("SIM_BREAK");
  if (text) {
    long long index;
    if (sscanf(text, "%u:%lld", &break_stage, &index) == 2) {
      break_index = index;
    }
  }
}

#ifdef PG_PROFILE
// Page misses by the generated function that caused them, for the stage in progress.
#include <dlfcn.h>
#include <execinfo.h>
#define PROFILE_SIZE 4096
static struct {
  void* symbol;
  const char* name;
  uint64_t misses;
} profile[PROFILE_SIZE];
static uint64_t region_misses[64];
// Misses for the page after one of the last 32 missed: what reading ahead could have brought
// along with that one.
static uint32_t recent_misses[32];
static uint64_t sequential_misses, all_misses;
void pg_miss_hook(uint32_t pn, int write, void* caller) {
  (void)write;
  region_misses[(uint64_t)pn * PG_SIZE >> 17 & 63]++;
  for (int i = 0; i < 32; i++) {
    if (recent_misses[i] + 1 == pn) {
      sequential_misses++;
      break;
    }
  }
  recent_misses[all_misses++ % 32] = pn;
  // The innermost generated function: a miss inside a copy or a fill counts for its caller.
  void* frames[8];
  int depth = backtrace(frames, 8);
  Dl_info info = {0};
  for (int i = 1; i < depth; i++) {
    if (dladdr(frames[i], &info) && info.dli_saddr && strncmp(info.dli_sname, "pg_", 3) &&
        strcmp(info.dli_sname, "enter") && strncmp(info.dli_sname, "page_", 5)) {
      break;
    }
    info.dli_saddr = 0;
  }
  (void)caller;
  if (!info.dli_saddr) {
    return;
  }
  for (uint32_t i = (uint32_t)((uintptr_t)info.dli_saddr >> 4) % PROFILE_SIZE;;
       i = (i + 1) % PROFILE_SIZE) {
    if (!profile[i].symbol) {
      profile[i].symbol = info.dli_saddr;
      profile[i].name = info.dli_sname;
    }
    if (profile[i].symbol == info.dli_saddr) {
      profile[i].misses++;
      return;
    }
  }
}

static void profile_report(uint64_t total) {
  // SIM_PROFILE_MIN lowers the size from which a stage's sources are listed.
  const char* least = getenv("SIM_PROFILE_MIN");
  if (total >= (least ? strtoull(least, NULL, 10) : 40000) && !getenv("SIM_TRACE_ONLY")) {
    for (int rank = 0; rank < 10; rank++) {
      int best = -1;
      for (int i = 0; i < PROFILE_SIZE; i++) {
        if (profile[i].misses && (best < 0 || profile[i].misses > profile[best].misses)) {
          best = i;
        }
      }
      if (best < 0) {
        break;
      }
      printf("      %9llu  %.230s\n", (unsigned long long)profile[best].misses,
             profile[best].name + (strncmp(profile[best].name, "w2c_prover_0x5F", 15) ? 0 : 14));
      profile[best].misses = 0;
    }
    printf("      by 128 KB region:");
    for (int i = 0; i < 64; i++) {
      if (region_misses[i]) {
        printf(" %d:%lluk", i, (unsigned long long)region_misses[i] / 1000);
      }
    }
    printf("\n");
  }
  memset(profile, 0, sizeof(profile));
  memset(region_misses, 0, sizeof(region_misses));
}
#endif

// ---------------------------------------------------------------------------------------------
// The wasm2c runtime the module needs. Its memory is the page cache, so these only keep sizes.

void wasm_rt_trap(wasm_rt_trap_t code) {
  fprintf(stderr, "trap: %d\n", code);
  exit(3);
}

bool wasm_rt_is_initialized(void) {
  return true;
}

void wasm_rt_allocate_memory(wasm_rt_memory_t* memory, uint64_t initial_pages, uint64_t max_pages,
                             bool is64, uint32_t page_size) {
  (void)is64;
  memory->data = 0;
  memory->pages = initial_pages;
  memory->max_pages = max_pages;
  memory->size = initial_pages * page_size;
  memory->page_size = page_size;
}

uint64_t wasm_rt_grow_memory(wasm_rt_memory_t* memory, uint64_t delta) {
  uint64_t old = memory->pages;
  uint64_t pages = old + delta;
  if (pages * memory->page_size > (uint64_t)PG_MAX_PAGES * PG_SIZE) {
    return (uint64_t)-1;
  }
  memory->pages = pages;
  memory->size = pages * memory->page_size;
  return old;
}

void wasm_rt_free_memory(wasm_rt_memory_t* memory) {
  (void)memory;
}

static wasm_rt_funcref_t table_entries[64];

void wasm_rt_allocate_funcref_table(wasm_rt_funcref_table_t* table, uint32_t elements,
                                    uint32_t max_elements) {
  if (elements > 64) {
    exit(4);
  }
  table->size = elements;
  table->max_size = max_elements;
  table->data = table_entries;
}

void wasm_rt_free_funcref_table(wasm_rt_funcref_table_t* table) {
  (void)table;
}

// ---------------------------------------------------------------------------------------------
// The module's imports.

static struct {
  uint8_t* bytes;
  uint32_t len;
} files[5];

// The first four are the host's. The last is the witness, which on a device the app works out
// (app/src/witness.c) and the host never sees.
#define WITNESS_FILE 4
#define PUBLIC_BYTES (10 * 32)
#define BIT_BYTES 2080

static uint64_t file_bytes, file_bytes_of[5], file_reads_of[5];
static pg_stats_t last_stats;
static uint64_t last_trips, last_accesses, last_muls;
static struct timespec last_time;
static const char* proof_path;
static w2c_prover instance;

static void load(int index, const char* directory, const char* name) {
  char path[1024];
  snprintf(path, sizeof(path), "%s/%s", directory, name);
  FILE* file = fopen(path, "rb");
  if (!file) {
    perror(path);
    exit(1);
  }
  fseek(file, 0, SEEK_END);
  files[index].len = (uint32_t)ftell(file);
  fseek(file, 0, SEEK_SET);
  files[index].bytes = malloc(files[index].len);
  if (fread(files[index].bytes, 1, files[index].len, file) != files[index].len) {
    exit(1);
  }
  fclose(file);
}

u32 w2c_env_host_size(struct w2c_env* env, u32 file) {
  (void)env;
  return files[file].len;
}

// SIM_BAD_WEIGHT spoils one weight, to show that the prover's check of them stops it: "slots"
// or "derived" for one of that file, "second" for a slot's weight on the second pass only.
static int bad_weight(const char* which) {
  const char* asked = getenv("SIM_BAD_WEIGHT");
  return asked && strcmp(asked, which) == 0;
}

void w2c_env_host_read(struct w2c_env* env, u32 file, u32 offset, u32 ptr, u32 len) {
  (void)env;
  if (file >= WITNESS_FILE || offset + len > files[file].len) {
    exit(5);
  }
  static int slot_passes;
  if (file == 2 && offset == 0 && ++slot_passes == 2 && bad_weight("second")) {
    files[2].bytes[16000] ^= 1;
  }
  pg_write_slow(ptr, files[file].bytes + offset, len);
  file_bytes += len;
  file_bytes_of[file] += len;
  file_reads_of[file]++;
}

// The app writes each part front to back too, so the pages are touched as they are there.
void w2c_env_host_witness(struct w2c_env* env, u32 public, u32 bits, u32 cells) {
  (void)env;
  const uint8_t* bytes = files[WITNESS_FILE].bytes;
  uint32_t before_cells = PUBLIC_BYTES + BIT_BYTES;
  pg_write_slow(public, bytes, PUBLIC_BYTES);
  pg_write_slow(bits, bytes + PUBLIC_BYTES, BIT_BYTES);
  pg_write_slow(cells, bytes + before_cells, files[WITNESS_FILE].len - before_cells);
}

// Works out the two weight files, as the page server does on a device's host.
void w2c_env_host_weights(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  uint8_t request[1024];
  if (len < 10 || len > sizeof(request)) {
    exit(6);
  }
  pg_read_slow(ptr, request, len);
  size_t out_len;
  uint8_t* weights = weights_compute(files[1].bytes, files[1].len, request, len, &out_len);
  if (!weights) {
    exit(6);
  }
  uint32_t slots;
  memcpy(&slots, request + 2, 4);
  files[2].bytes = weights;
  files[2].len = 16 * slots;
  files[3].bytes = weights + files[2].len;
  files[3].len = (uint32_t)out_len - files[2].len;
  if (bad_weight("slots") || bad_weight("derived")) {
    files[bad_weight("slots") ? 2 : 3].bytes[16000] ^= 1;
  }
}

// The device's random number generator: a fixed stream (splitmix64) from SIM_SEED.
u32 w2c_env_host_random(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  static uint64_t state;
  static int seeded;
  if (!seeded) {
    const char* seed = getenv("SIM_SEED");
    state = seed ? strtoull(seed, NULL, 0) : 0x17;
    seeded = 1;
  }
  for (u32 i = 0; i < len; i++) {
    uint64_t word = state += 0x9e3779b97f4a7c15ull;
    word = (word ^ word >> 30) * 0xbf58476d1ce4e5b9ull;
    word = (word ^ word >> 27) * 0x94d049bb133111ebull;
    uint8_t byte = (uint8_t)(word ^ word >> 31);
    pg_write_slow(ptr + i, &byte, 1);
  }
  return 1;
}

// The upper half of the last product or power, which the prover takes with host_high.
static uint64_t high;

u64 w2c_env_host_clmul64(struct w2c_env* env, u64 a, u64 b) {
  (void)env;
  uint64_t product[2];
  gf_clmul64(a, b, product);
  carryless_muls++;
  high = product[1];
  return product[0];
}

u64 w2c_env_host_f128_mul(struct w2c_env* env, u64 a_lo, u64 a_hi, u64 b_lo, u64 b_hi) {
  (void)env;
  gf_t product = gf_mul((gf_t){a_lo, a_hi}, (gf_t){b_lo, b_hi});
  field_muls++;
  high = product.hi;
  return product.lo;
}

u64 w2c_env_host_power(struct w2c_env* env, u64 lo, u64 hi) {
  (void)env;
  gf_t image = gf_power(lo, hi);
  word_images++;
  high = image.hi;
  return image.lo;
}

u64 w2c_env_host_select16(struct w2c_env* env, u32 table, u32 index) {
  (void)env;
  uint64_t entry[2];
  pg_select16(table, index, entry);
  high = entry[1];
  return entry[0];
}

u64 w2c_env_host_fq2_mul(struct w2c_env* env, u64 a0, u64 a1, u64 b0, u64 b1) {
  (void)env;
  uint64_t product[2];
  fq2_mul((uint64_t[2]){a0, a1}, (uint64_t[2]){b0, b1}, product);
  high = product[1];
  return product[0];
}

u64 w2c_env_host_high(struct w2c_env* env) {
  (void)env;
  return high;
}

void w2c_env_host_discard(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  // What is freed decides which pages the host is asked for later, so it is in the trace.
  touch_hash = ((touch_hash ^ ptr) * FNV_PRIME ^ len) * FNV_PRIME;
  work_hash = ((work_hash ^ ptr) * FNV_PRIME ^ len) * FNV_PRIME;
  if (!getenv("SIM_KEEP_FREED")) {
    pg_discard(ptr, len);
  }
}

void w2c_env_host_stage(struct w2c_env* env, u32 name, u32 len) {
  (void)env;
  char text[128];
  if (len > sizeof(text) - 1) {
    len = sizeof(text) - 1;
  }
  pg_read_slow(name, text, len);
  text[len] = 0;
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  double ms = (now.tv_sec - last_time.tv_sec) * 1e3 + (now.tv_nsec - last_time.tv_nsec) / 1e6;
  printf("%-52s %9llu in %9llu out %7llu zero %9llu trips %8llu ctr %11llu acc %9llu mul %7.0f ms\n",
         text, (unsigned long long)(pg_stats.page_ins - last_stats.page_ins),
         (unsigned long long)(pg_stats.page_outs - last_stats.page_outs),
         (unsigned long long)(pg_stats.zero_fills - last_stats.zero_fills),
         (unsigned long long)(trips - last_trips),
         (unsigned long long)(pg_stats.counter_trips - last_stats.counter_trips),
         (unsigned long long)(pg_accesses - last_accesses),
         (unsigned long long)(field_muls - last_muls), ms);
  touch_stage_end();
#ifdef PG_PROFILE
  profile_report(pg_stats.page_ins + pg_stats.zero_fills - last_stats.page_ins -
                 last_stats.zero_fills);
#endif
  last_stats = pg_stats;
  last_trips = trips;
  last_accesses = pg_accesses;
  last_muls = field_muls;
  last_time = now;
}

void w2c_env_host_proof(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  uint8_t* proof = malloc(len);
  pg_read_slow(ptr, proof, len);
  printf("proof: %u bytes\n", len);
  if (proof_path) {
    FILE* file = fopen(proof_path, "wb");
    fwrite(proof, 1, len, file);
    fclose(file);
  }
  free(proof);
}

int main(int argc, char** argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: sim <data directory> [proof output]\n");
    return 1;
  }
  proof_path = argc > 2 ? argv[2] : 0;
  load(0, argv[1], "binding_key.bin");
  load(1, argv[1], "binding_steps.bin");
  load(WITNESS_FILE, argv[1], "binding_witness.bin");
  store_pages[PGT_DATA] = PG_MAX_PAGES;
  store_pages[PGT_COUNTERS] = PG_MAX_PAGES / PG_SIZE + 1;
  for (int kind = 1; kind < 3; kind++) {
    store[kind] = calloc(store_pages[kind], sizeof(stored_t));
  }
  touch_setup();
  pg_init();
  clock_gettime(CLOCK_MONOTONIC, &last_time);
  struct timespec start = last_time;
  wasm2c_prover_instantiate(&instance, 0);
  u32 result = w2c_prover_prove(&instance);
  struct timespec end;
  clock_gettime(CLOCK_MONOTONIC, &end);
  printf("\nresult %d (1 = proved: probe verify checks the proof)\n", (int)result);
  if (touches) {
    fclose(touches);
  }
  if (contents) {
    fclose(contents);
  }
  if (checkpoints) {
    fclose(checkpoints);
  }
  if (dump) {
    fclose(dump);
  }
  uint32_t most[3] = {0, 0, 0};
  for (int kind = 1; kind < 3; kind++) {
    for (uint32_t i = 0; i < store_pages[kind]; i++) {
      if (store[kind][i].version > most[kind]) {
        most[kind] = store[kind][i].version;
      }
    }
  }
  printf("page size %u, data slots %u (%u KB), counter slots %u, lookaside %u\n", PG_SIZE,
         PG_SLOTS, PG_SLOTS * PG_SIZE >> 10, PG_COUNTER_SLOTS, PG_TLB);
  printf("most versions of one data page %u, of one counter page %u\n", most[PGT_DATA],
         most[PGT_COUNTERS]);
#ifdef PG_PROFILE
  printf("misses that follow a recent one: %llu of %llu\n", (unsigned long long)sequential_misses,
         (unsigned long long)all_misses);
#endif
  printf("memory: %llu KB grown, highest page stored %u (%u KB)\n",
         (unsigned long long)(instance.w2c_memory.size >> 10), high_page,
         (high_page + 1) * PG_SIZE >> 10);
  printf("accesses %llu, page ins %llu, page outs %llu, zero fills %llu\n",
         (unsigned long long)pg_accesses, (unsigned long long)pg_stats.page_ins,
         (unsigned long long)pg_stats.page_outs, (unsigned long long)pg_stats.zero_fills);
#ifdef PG_STORE_SLOTS
  uint32_t busiest = 0;
  for (uint32_t i = 0; i < PG_STORE_SLOTS / 2; i++) {
    busiest = flash_wear[i] > busiest ? flash_wear[i] : busiest;
  }
  printf("store of %u pages: %llu writes, %llu reads, %u writes to the busiest flash page\n",
         PG_STORE_SLOTS, (unsigned long long)pg_stats.store_writes,
         (unsigned long long)pg_stats.store_reads, busiest);
#endif
  printf("round trips %llu (data %llu, counters %llu), bytes to host %llu, from host %llu\n",
         (unsigned long long)trips, (unsigned long long)pg_stats.data_trips,
         (unsigned long long)pg_stats.counter_trips, (unsigned long long)bytes_out,
         (unsigned long long)bytes_in);
  printf("public file bytes read %llu, field multiplies %llu, carry-less multiplies %llu, "
         "generator powers %llu\n",
         (unsigned long long)file_bytes, (unsigned long long)field_muls,
         (unsigned long long)carryless_muls, (unsigned long long)word_images);
  static const char* const file_names[4] = {"key", "steps", "slot weights", "derived weights"};
  printf("  of them");
  for (int i = 0; i < 4; i++) {
    printf("%s %s %llu in %llu reads", i ? "," : "", file_names[i],
           (unsigned long long)file_bytes_of[i], (unsigned long long)file_reads_of[i]);
  }
  printf("\n");
  printf("host time %.1f s\n",
         (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1e9);
  return result == 1 ? 0 : 1;
}
