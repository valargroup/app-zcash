// Runs the converted wallet module on the host behind the Ledger's page cache, with a wallet's
// request, and counts what the cache would have asked of the host.
//
//   sim-wallet <request> <keys from hinoki-probe keys> [response output]
//
// Approves what it is asked, or rejects it with SIM_REJECT set. Prints the review, the answer and
// a hash of the pages touched, in order, there and at the question whether to pair.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pg_cache.h"
#include "wallet.h"

#define REQUEST_FILE 4

// The host's copy of each page, with the version it was sent under.
typedef struct {
  uint32_t version;
  uint8_t data[PG_SIZE];
} stored_t;

static stored_t store[3][PG_MAX_PAGES];
static uint64_t trips;

void pg_fatal(int reason) {
  fprintf(stderr, "fatal: %d\n", reason);
  exit(2);
}

void pgt_exchange(const pgt_page_t* out, const pgt_page_t* in) {
  trips++;
  if (out->kind != PGT_NONE) {
    stored_t* page = &store[out->kind][out->number];
    page->version = out->version;
    memcpy(page->data, out->data, PG_SIZE);
  }
  pg_sealed();
  if (in->kind != PGT_NONE) {
    stored_t* page = &store[in->kind][in->number];
    if (in->version != page->version) {
      fprintf(stderr, "page %u: version %u, not %u\n", in->number, page->version, in->version);
      exit(2);
    }
    memcpy(in->data, page->data, PG_SIZE);
  }
}

// The pages touched, in order, as sim/main.c hashes them.
static uint64_t touch_hash = 0xcbf29ce484222325ull;

void pg_touch_hook(uint32_t touch) {
  touch_hash = (touch_hash ^ touch) * 0x100000001b3ull;
}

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
  memory->pages += delta;
  memory->size = memory->pages * memory->page_size;
  return memory->size > (uint64_t)PG_MAX_PAGES * PG_SIZE ? (uint64_t)-1 : old;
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

static uint8_t request[1 << 16];
static uint32_t request_length;
static uint8_t keys[96 + 32 + 36 + 18];
static const char* response_path;

u32 w2c_env_host_size(struct w2c_env* env, u32 file) {
  (void)env;
  return file == REQUEST_FILE ? request_length : 0;
}

void w2c_env_host_read(struct w2c_env* env, u32 file, u32 offset, u32 ptr, u32 len) {
  (void)env;
  if (file != REQUEST_FILE || offset + len > request_length) {
    exit(5);
  }
  pg_write_slow(ptr, request + offset, len);
}

void w2c_env_host_keys(struct w2c_env* env, u32 ptr) {
  (void)env;
  pg_write_slow(ptr, keys, sizeof(keys));
}

u32 w2c_env_host_approve_pairing(struct w2c_env* env) {
  (void)env;
  printf("asked to pair, after %llu round trips, pages %016llx\n", (unsigned long long)trips,
         (unsigned long long)touch_hash);
  return !getenv("SIM_REJECT");
}

u32 w2c_env_host_approve_switch(struct w2c_env* env, u32 lines, u32 len) {
  (void)env;
  printf("asked to switch, after %llu round trips:\n", (unsigned long long)trips);
  char text[1024];
  pg_read_slow(lines, text, len);
  for (u32 at = 0; at < len; at += (u32)strlen(text + at) + 1) {
    printf("  %s\n", text + at);
  }
  return !getenv("SIM_REJECT");
}

// Prints bytes of the module's memory in hex.
static void print_hex(const char* name, u32 ptr, u32 len) {
  printf("%s ", name);
  for (u32 i = 0; i < len; i++) {
    printf("%02x", pg_load8(ptr + i));
  }
  printf("\n");
}

void w2c_env_host_respond(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  print_hex("response", ptr, len);
  FILE* file = response_path ? fopen(response_path, "wb") : 0;
  for (u32 i = 0; file && i < len; i++) {
    fputc(pg_load8(ptr + i), file);
  }
  if (file) {
    fclose(file);
  }
}

void w2c_env_host_statement(struct w2c_env* env, u32 public_key, u32 sighash) {
  (void)env;
  print_hex("public key", public_key, 36);
  print_hex("sighash", sighash, 32);
}

void w2c_env_host_refuse(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  char text[256];
  len = len < sizeof(text) ? len : sizeof(text);
  pg_read_slow(ptr, text, len);
  printf("refused: %.*s\n", (int)len, text);
}

void w2c_env_host_discard(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  touch_hash = ((touch_hash ^ ptr) * 0x100000001b3ull ^ len) * 0x100000001b3ull;
  pg_discard(ptr, len);
}

// Reads a file into `bytes` and returns its length.
static uint32_t load(const char* path, uint8_t* bytes, size_t most) {
  FILE* file = fopen(path, "rb");
  if (!file) {
    perror(path);
    exit(1);
  }
  uint32_t length = (uint32_t)fread(bytes, 1, most, file);
  fclose(file);
  return length;
}

int main(int argc, char** argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: sim-wallet <request> <keys> [response output]\n");
    return 1;
  }
  request_length = load(argv[1], request, sizeof(request));
  if (load(argv[2], keys, sizeof(keys)) != sizeof(keys)) {
    return 1;
  }
  response_path = argc > 3 ? argv[3] : 0;
  static w2c_wallet instance;
  pg_init();
  wasm2c_wallet_instantiate(&instance, 0);
  printf("module loaded, %llu round trips\n", (unsigned long long)trips);
  u32 result = w2c_wallet_answer_request(&instance);
  printf("result %u, %llu round trips, %llu accesses, memory %llu KB, pages %016llx\n", result,
         (unsigned long long)trips, (unsigned long long)pg_accesses,
         (unsigned long long)(instance.w2c_memory.size >> 10), (unsigned long long)touch_hash);
  return 0;
}
