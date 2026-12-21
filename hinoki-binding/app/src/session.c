#include "session.h"

#include <string.h>

#include "chapoly.h"
#include "cx.h"
#include "gf.h"
#include "io.h"
#include "link.h"
#include "os.h"
#include "os_io_legacy.h"
#include "pg_cache.h"
#include "prover.h"
#include "ux.h"

#define TAG_SIZE 16
#define SEALED_SIZE (PG_SIZE + TAG_SIZE)
// A reason past the page cache's own: the host answered out of turn.
#define FATAL_HOST 5

static w2c_prover instance;
// The run's key for sealing pages.
static uint32_t page_key[8];
// The request being built, and the bytes of the host's last answer that are still in use. Each
// is at most a header and a sealed page.
#define PAGE_HEADER 9
// The two bytes before the request are its length, for when it goes over the link, and before
// those is the room the link asks for.
static uint8_t request_room[LINK_ROOM + 2 + PAGE_HEADER + SEALED_SIZE];
#define message (request_room + LINK_ROOM)
#define request (message + 2)
// Whether this run's traffic goes over the link (see link.h) and not HID.
static bool on_link;
_Static_assert(PG_MAX_PAGES <= 1 << 24, "a page number is sent in three bytes");
static uint8_t held[SEALED_SIZE];

// Bounds of the app's stack, from the linker.
extern uint8_t _stack;
extern uint8_t _estack;

void pg_fatal(int reason) {
  THROW(0x6f00 + reason);
}

// The bytes of the host's last answer, in the command buffer.
static const uint8_t* answer;

// Requests between the calls that put off the device's auto-lock during a run, and how far each
// call puts it off.
#define LOCK_DELAY_EVERY 64
#define LOCK_DELAY_MS 120000
static uint32_t asks;

// Sends `length` bytes of `message` over the link and reads events until they are out and,
// when `reply` is set, the host's answer is in. Returns the answer's length, 0 without `reply`,
// and leaves `answer` at its bytes. A command on HID meanwhile ends the run.
static uint32_t ask_link(uint32_t length, bool reply) {
  link_send(message, (uint16_t)length, G_io_apdu_buffer, sizeof(G_io_apdu_buffer));
  while (!link_sent() || (reply && !link_received())) {
    if (link_event() > 0) {
      on_link = false;
      pg_fatal(FATAL_HOST);
    }
  }
  if (!reply) {
    return 0;
  }
  answer = G_io_apdu_buffer + 2;
  return G_io_apdu_buffer[0] | G_io_apdu_buffer[1] << 8;
}

// Sends `length` bytes of `request` and waits for the host's answer. `reply` is whether the
// answer has any bytes: on the link the host sends no empty answers, which saves a packet and a
// wait for each. On HID every request is answered, by a CONTINUE command in the short form or,
// for more than 255 bytes, the extended one. Returns the answer's length and leaves `answer` at
// its bytes.
static uint32_t ask(uint32_t length, bool reply) {
  // A run outlasts any auto-lock, and a locked device refuses the host's answers.
  if (++asks % LOCK_DELAY_EVERY == 0) {
    G_ux_params.ux_id = BOLOS_UX_DELAY_LOCK;
    G_ux_params.u.lock_delay.delay_ms = LOCK_DELAY_MS;
    G_ux_params.len = sizeof(G_ux_params.u.lock_delay);
    os_ux(&G_ux_params);
  }
  if (on_link) {
    message[0] = (uint8_t)length;
    message[1] = (uint8_t)(length >> 8);
    return ask_link(2 + length, reply);
  }
  io_send_response_pointer(request, length, 0x9000);
  int received = io_recv_command();
  if (received < 5 || G_io_apdu_buffer[0] != SESSION_CLA ||
      G_io_apdu_buffer[1] != SESSION_INS_CONTINUE) {
    pg_fatal(FATAL_HOST);
  }
  if (G_io_apdu_buffer[4] == received - 5) {
    answer = G_io_apdu_buffer + 5;
    return (uint32_t)received - 5;
  }
  if (received < 7 || G_io_apdu_buffer[4] != 0 ||
      (G_io_apdu_buffer[5] << 8 | G_io_apdu_buffer[6]) != received - 7) {
    pg_fatal(FATAL_HOST);
  }
  answer = G_io_apdu_buffer + 7;
  return (uint32_t)received - 7;
}

_Static_assert(PG_SIZE % 16 == 0, "a page is a whole number of the seal's blocks");

// Writes the nonce a page is sealed under: its kind, number and version, so that the host's copy
// of any other page, or an older copy of this one, fails to open. The seal runs inside the app:
// the hardware AES costs a call into the operating system for every block, which on a device
// came to 8 ms a page.
static void page_nonce(const pgt_page_t* page, uint32_t nonce[3]) {
  nonce[0] = page->kind;
  nonce[1] = page->number;
  nonce[2] = page->version;
}

#ifdef PG_STORE_SLOTS
#define FLASH_PAGE 512
// The store's pages, in the app's own flash, and a flash page that is left alone: the emulator
// refuses a write that ends where the app's flash ends.
static const uint8_t N_store[PG_STORE_SLOTS * PG_SIZE + FLASH_PAGE]
    __attribute__((aligned(FLASH_PAGE)));
_Static_assert(2 * PG_SIZE == FLASH_PAGE, "two slots to a flash page");

const uint8_t* pgs_page(uint32_t slot) {
  return (const uint8_t*)PIC(N_store) + slot * PG_SIZE;
}

void pgs_write(uint32_t slot, const uint8_t* data, const uint8_t* beside) {
  if (!beside) {
    nvm_write((void*)pgs_page(slot), (void*)data, PG_SIZE);
    return;
  }
  uint8_t both[FLASH_PAGE];
  memcpy(both + (slot & 1) * PG_SIZE, data, PG_SIZE);
  memcpy(both + (~slot & 1) * PG_SIZE, beside, PG_SIZE);
  nvm_write((void*)pgs_page(slot & ~1u), both, FLASH_PAGE);
}

#endif

void session_wipe(void) {
#ifdef PG_STORE_SLOTS
  for (uint32_t at = 0; at < PG_STORE_SLOTS * PG_SIZE; at += FLASH_PAGE) {
    nvm_write((uint8_t*)PIC(N_store) + at, NULL, FLASH_PAGE);
  }
#endif
}

void pgt_exchange(const pgt_page_t* out, const pgt_page_t* in) {
  // The kind in the top byte of each page number.
  uint32_t incoming = in->kind << 24 | in->number;
  uint32_t outgoing = out->kind << 24 | out->number;
  uint32_t length = PAGE_HEADER;
  request[0] = REQUEST_PAGE;
  memcpy(request + 1, &incoming, 4);
  memcpy(request + 5, &outgoing, 4);
  uint32_t nonce[3];
  if (out->kind != PGT_NONE) {
    page_nonce(out, nonce);
    chapoly_seal(page_key, nonce, out->data, request + PAGE_HEADER, PG_SIZE,
                 request + PAGE_HEADER + PG_SIZE);
    length += SEALED_SIZE;
  }
  pg_sealed();
  uint32_t got = ask(length, in->kind != PGT_NONE);
  if (in->kind != PGT_NONE) {
    page_nonce(in, nonce);
    if (got != SEALED_SIZE ||
        !chapoly_open(page_key, nonce, answer, answer + PG_SIZE, in->data, PG_SIZE)) {
      pg_fatal(PG_FATAL_SEAL);
    }
  }
}

// ---------------------------------------------------------------------------------------------
// The runtime the generated prover needs. Its memory is the page cache, so these keep sizes only.

void wasm_rt_trap(wasm_rt_trap_t code) {
  (void)code;
  pg_fatal(PG_FATAL_TRAP);
  for (;;) {
  }
}

bool wasm_rt_is_initialized(void) {
  return true;
}

void wasm_rt_allocate_memory(wasm_rt_memory_t* memory, uint64_t initial_pages,
                             uint64_t max_pages, bool is64, uint32_t page_size) {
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

// The prover's indirect calls, which include the hooks it takes from `prove` in the core.
static wasm_rt_funcref_t table_entries[40];

void wasm_rt_allocate_funcref_table(wasm_rt_funcref_table_t* table, uint32_t elements,
                                    uint32_t max_elements) {
  if (elements > sizeof(table_entries) / sizeof(table_entries[0])) {
    pg_fatal(PG_FATAL_RANGE);
  }
  table->size = elements;
  table->max_size = max_elements;
  table->data = table_entries;
}

void wasm_rt_free_funcref_table(wasm_rt_funcref_table_t* table) {
  (void)table;
}

// ---------------------------------------------------------------------------------------------
// The prover's imports.

u32 w2c_env_host_size(struct w2c_env* env, u32 file) {
  (void)env;
  request[0] = REQUEST_SIZE;
  request[1] = (uint8_t)file;
  if (ask(2, true) != 4) {
    pg_fatal(FATAL_HOST);
  }
  u32 size;
  memcpy(&size, answer, 4);
  return size;
}

void w2c_env_host_read(struct w2c_env* env, u32 file, u32 offset, u32 ptr, u32 len) {
  (void)env;
  while (len > 0) {
    u32 part = len < sizeof(held) ? len : sizeof(held);
    request[0] = REQUEST_READ;
    request[1] = (uint8_t)file;
    memcpy(request + 2, &offset, 4);
    request[6] = (uint8_t)part;
    request[7] = (uint8_t)(part >> 8);
    if (ask(8, true) != part) {
      pg_fatal(FATAL_HOST);
    }
    // Writing to the prover's memory can swap a page, which reuses the command buffer.
    memcpy(held, answer, part);
    pg_write_slow(ptr, held, part);
    offset += part;
    ptr += part;
    len -= part;
  }
}

void w2c_env_host_stage(struct w2c_env* env, u32 name, u32 len) {
  (void)env;
  if (len > 64) {
    len = 64;
  }
  pg_read_slow(name, held, len);
  request[0] = REQUEST_STAGE;
  memcpy(request + 1, held, len);
  ask(1 + len, false);
}

void w2c_env_host_proof(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  while (len > 0) {
    u32 part = len < sizeof(held) ? len : sizeof(held);
    pg_read_slow(ptr, held, part);
    request[0] = REQUEST_PROOF;
    memcpy(request + 1, held, part);
    ask(1 + part, false);
    ptr += part;
    len -= part;
  }
}

void w2c_env_host_weights(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  while (len > 0) {
    u32 part = len < sizeof(held) ? len : sizeof(held);
    pg_read_slow(ptr, held, part);
    request[0] = REQUEST_WEIGHTS;
    request[1] = len > part;
    memcpy(request + 2, held, part);
    ask(2 + part, false);
    ptr += part;
    len -= part;
  }
}

// The prover's blinding and its check of the host's weights are seeded from here.
u32 w2c_env_host_random(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  while (len > 0) {
    u32 part = len < sizeof(held) ? len : sizeof(held);
    cx_trng_get_random_data(held, part);
    pg_write_slow(ptr, held, part);
    ptr += part;
    len -= part;
  }
  explicit_bzero(held, sizeof(held));
  return 1;
}

// The upper half of the last product or power, which the prover takes with
// halo2_hinoki_paged_high.
static uint64_t high;

u64 w2c_env_halo2_hinoki_paged_clmul64(struct w2c_env* env, u64 a, u64 b) {
  (void)env;
  uint64_t product[2];
  gf_clmul64(a, b, product);
  high = product[1];
  return product[0];
}

u64 w2c_env_halo2_hinoki_paged_f128_mul(struct w2c_env* env, u64 a_lo, u64 a_hi, u64 b_lo,
                                        u64 b_hi) {
  (void)env;
  gf_t product = gf_mul((gf_t){a_lo, a_hi}, (gf_t){b_lo, b_hi});
  high = product.hi;
  return product.lo;
}

u64 w2c_env_halo2_hinoki_paged_power(struct w2c_env* env, u64 lo, u64 hi) {
  (void)env;
  gf_t image = gf_power(lo, hi);
  high = image.hi;
  return image.lo;
}

u64 w2c_env_halo2_hinoki_paged_high(struct w2c_env* env) {
  (void)env;
  return high;
}

void w2c_env_host_discard(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  pg_discard(ptr, len);
}

// ---------------------------------------------------------------------------------------------

#define STACK_PAINT 0xa5

// Marks the unused stack, so that stack_used can tell how deep the run went.
static void stack_paint(void) {
  volatile uint8_t here;
  for (uint8_t* at = &_stack; at < (uint8_t*)&here - 64; at++) {
    *at = STACK_PAINT;
  }
}

// The most stack used since stack_paint, in bytes.
static uint32_t stack_used(void) {
  uint8_t* at = &_stack;
  while (at < &_estack && *at == STACK_PAINT) {
    at++;
  }
  return (uint32_t)(&_estack - at);
}

void session_run(void) {
  // A START with sizes for the link moves the run to it. HID has the answer to this command
  // first, so the host knows where to listen.
  on_link = G_io_apdu_buffer[2] != 0;
  if (on_link) {
    link_sizes(G_io_apdu_buffer[2], G_io_apdu_buffer[3]);
    io_send_sw(0x9000);
  }
  cx_trng_get_random_data((uint8_t*)page_key, sizeof(page_key));
  stack_paint();
  pg_init();
  memset(&pg_stats, 0, sizeof(pg_stats));
  wasm2c_prover_instantiate(&instance, 0);
  u32 result = w2c_prover_prove(&instance);

  uint32_t report[9] = {
      result,
      (uint32_t)pg_stats.page_ins,
      (uint32_t)pg_stats.page_outs,
      (uint32_t)pg_stats.data_trips,
      (uint32_t)pg_stats.counter_trips,
      stack_used(),
      (uint32_t)(instance.w2c_memory.size >> 10),
      (uint32_t)pg_stats.store_writes,
      (uint32_t)pg_stats.store_reads,
  };
  session_wipe();
  request[0] = REQUEST_DONE;
  memcpy(request + 1, report, sizeof(report));
  explicit_bzero(page_key, sizeof(page_key));
  if (on_link) {
    message[0] = 1 + sizeof(report);
    message[1] = 0;
    ask_link(3 + sizeof(report), false);
  } else {
    io_send_response_pointer(request, 1 + sizeof(report), 0x9000);
  }
}

void session_failed(uint16_t status) {
  session_wipe();
  if (on_link) {
    message[0] = 2;
    message[1] = LINK_FAILED >> 8;
    message[2] = (uint8_t)(status >> 8);
    message[3] = (uint8_t)status;
    ask_link(4, false);
  } else {
    io_send_sw(status);
  }
}
