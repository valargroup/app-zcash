// The paged prover's run. A build with STAGES has prove_session.c in its place.
#ifndef STAGES

#include "session.h"

#include <string.h>

#include "cx.h"
#include "gen/digests.h"
#include "gf.h"
#include "io.h"
#include "os.h"
#include "os_hdkey.h"
#include "os_io_legacy.h"
#include "os_utils.h"
#include "pg_cache.h"
#include "prover.h"
#include "screen.h"
#include "seal.h"
#include "usbd_ledger.h"
#include "ux.h"
#include "witness.h"

#define TAG_SIZE 16
#define SEALED_SIZE (PG_SIZE + TAG_SIZE)
// A reason past the page cache's own: the host answered out of turn.
#define FATAL_HOST 5
#define FATAL_CRYPTO 6
// A public file the host served is not the one the app was built for.
#define FATAL_FILE 7

static w2c_prover instance;
// What the run proves.
static const key_switch_t* proving;
// The run's key for sealing pages (see seal.h).
static uint32_t page_key[16];
// The request being built, and the bytes of the host's last answer that are still in use. Each
// is at most a header and a sealed page.
#define PAGE_HEADER 9
static uint8_t request[PAGE_HEADER + SEALED_SIZE];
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

// Requests between the calls that put off the device's auto-lock and power-off during a run, and
// how far each call puts off the lock.
#define LOCK_DELAY_EVERY 64
#define LOCK_DELAY_MS 120000
// The requests this run has made.
static uint32_t asks;

// About the requests of a whole run, from the emulator. They vary by half a percent with the
// challenges. Only the progress on the screen depends on this.
#ifdef HAVE_SE_TOUCH
#define RUN_REQUESTS 328323
#else
#define RUN_REQUESTS 306064
#endif
static uint32_t percent_shown;

// Draws the run's progress when it has moved by a percent. The prover can be so deep in its stack
// that drawing doesn't fit, and then a later call draws it.
static void update_progress(void) {
  uint32_t percent = MIN(asks * 100 / RUN_REQUESTS, 99);
  uint8_t here;
  if (percent == percent_shown || (uint32_t)(&here - &_stack) < SCREEN_STACK) {
    return;
  }
#ifdef HAVE_SE_TOUCH
  // A new screen would start a hold of its button over.
  io_touch_info_t touch;
  touch_get_last_info(&touch);
  if (touch.state == SEPROXYHAL_TAG_FINGER_EVENT_TOUCH) {
    return;
  }
#endif
  show_progress(percent);
  percent_shown = percent;
}

// Starts to send `length` bytes of `request` and a status, and leaves the rest to the receive that
// follows. The SDK's own send (os_io_tx_cmd) waits for the end and drops the touches, buttons and
// timer ticks that come in meanwhile. A run sends so much that it would lose most of them.
static void send_request(uint32_t length, uint16_t status) {
  bool webusb = G_io_app.apdu_media == IO_APDU_MEDIA_USB_WEBUSB;
  memcpy(G_io_tx_buffer, request, length);
  U2BE_ENCODE(G_io_tx_buffer, length, status);
  USBD_LEDGER_send(webusb ? USBD_LEDGER_CLASS_WEBUSB : USBD_LEDGER_CLASS_HID,
                   webusb ? OS_IO_PACKET_TYPE_USB_WEBUSB_APDU : OS_IO_PACKET_TYPE_USB_HID_APDU,
                   G_io_tx_buffer, length + 2, 0);
  os_io_set_reply_pending(false);
}

// Sends `length` bytes of `request`, again for each REPEAT command, and waits for the host's
// answer, a CONTINUE command in the short form or, for more than 255 bytes, the extended one.
// Returns the answer's length and leaves `answer` at its bytes.
static uint32_t ask(uint32_t length) {
  // A run outlasts any auto-lock, and a locked device refuses the host's answers.
  if (++asks % LOCK_DELAY_EVERY == 0) {
    G_ux_params.ux_id = BOLOS_UX_DELAY_LOCK;
    G_ux_params.u.lock_delay.delay_ms = LOCK_DELAY_MS;
    G_ux_params.len = sizeof(G_ux_params.u.lock_delay);
    os_ux(&G_ux_params);
    // The power-off timer is another one, and a run has no touches to restart it.
    G_ux_params.ux_id = BOLOS_UX_WAKE_UP;
    G_ux_params.len = 0;
    os_ux(&G_ux_params);
    update_progress();
  }
  send_request(length, 0x9000);
  int received = io_recv_command();
  while (received >= 4 && G_io_apdu_buffer[0] == SESSION_CLA &&
         G_io_apdu_buffer[1] == SESSION_INS_REPEAT) {
    send_request(length, SESSION_SW_REPEATED);
    received = io_recv_command();
  }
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
// of any other page, or an older copy of this one, fails to open. The seal is ChaCha20 and
// keyed BLAKE3 (seal.h): the hardware AES costs a call into the operating system for every
// block, which on a device came to 8 ms a page.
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
    if (!seal_page(page_key, nonce, out->data, request + PAGE_HEADER, PG_SIZE,
                   request + PAGE_HEADER + PG_SIZE)) {
      pg_fatal(PG_FATAL_SEAL);
    }
    length += SEALED_SIZE;
  }
  pg_sealed();
  uint32_t got = ask(length);
  if (in->kind != PGT_NONE) {
    page_nonce(in, nonce);
    if (got != SEALED_SIZE ||
        !open_page(page_key, nonce, answer, answer + PG_SIZE, in->data, PG_SIZE)) {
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

static wasm_rt_funcref_t table_entries[32];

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

// The public files, whose sizes and digests are in the app.
enum { FILE_KEY = 0, FILE_STEPS = 1 };

u32 w2c_env_host_size(struct w2c_env* env, u32 file) {
  (void)env;
  if (file <= FILE_STEPS) {
    return file == FILE_KEY ? KEY_SIZE : STEPS_SIZE;
  }
  request[0] = REQUEST_SIZE;
  request[1] = (uint8_t)file;
  if (ask(2) != 4) {
    pg_fatal(FATAL_HOST);
  }
  u32 size;
  memcpy(&size, answer, 4);
  return size;
}

// The digest of the bytes a module reads from a public file, which it reads only in the pieces
// that have one, or null for a file that isn't one of those.
static const uint8_t* digest_of(u32 file, u32 offset, u32 len) {
  if (file > FILE_STEPS) {
    return NULL;
  }
  u32 piece = file == FILE_KEY ? KEY_SIZE : STEPS_PIECE;
  u32 size = file == FILE_KEY ? KEY_SIZE : STEPS_SIZE;
  if (offset >= size || offset % piece != 0 || len != MIN(piece, size - offset)) {
    pg_fatal(FATAL_FILE);
  }
  return DIGESTS[file == FILE_KEY ? 0 : 1 + offset / piece];
}

void w2c_env_host_read(struct w2c_env* env, u32 file, u32 offset, u32 ptr, u32 len) {
  (void)env;
  // The module has none of these bytes until this returns, by when their digest is checked.
  const uint8_t* digest = digest_of(file, offset, len);
  cx_blake2b_t hash;
  if (digest && cx_blake2b_init_no_throw(&hash, 8 * sizeof(DIGESTS[0])) != CX_OK) {
    pg_fatal(FATAL_CRYPTO);
  }
  while (len > 0) {
    u32 part = len < sizeof(held) ? len : sizeof(held);
    request[0] = REQUEST_READ;
    request[1] = (uint8_t)file;
    memcpy(request + 2, &offset, 4);
    request[6] = (uint8_t)part;
    request[7] = (uint8_t)(part >> 8);
    if (ask(8) != part) {
      pg_fatal(FATAL_HOST);
    }
    // Writing to the prover's memory can swap a page, which reuses the command buffer.
    memcpy(held, answer, part);
    if (digest && cx_blake2b_update(&hash, held, part) != CX_OK) {
      pg_fatal(FATAL_CRYPTO);
    }
    pg_write_slow(ptr, held, part);
    offset += part;
    ptr += part;
    len -= part;
  }
  if (digest) {
    cx_blake2b_final(&hash, held);
    if (memcmp(held, digest, sizeof(DIGESTS[0])) != 0) {
      pg_fatal(FATAL_FILE);
    }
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
  ask(1 + len);
}

// Sends the host `len` bytes at `ptr` of the module's memory, as part of the response.
static void send_response(uint32_t ptr, uint32_t len) {
  while (len > 0) {
    uint32_t part = len < sizeof(held) ? len : sizeof(held);
    pg_read_slow(ptr, held, part);
    request[0] = REQUEST_RESPONSE;
    memcpy(request + 1, held, part);
    ask(1 + part);
    ptr += part;
    len -= part;
  }
}

// Sends the wallet the proof, in the response that carries one: the header, the proof's length
// and the proof.
void w2c_env_host_proof(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  static const uint8_t header[] = {'H', 'W', 'K', 'S', 5, 4};
  request[0] = REQUEST_RESPONSE;
  memcpy(request + 1, header, sizeof(header));
  memcpy(request + 1 + sizeof(header), &len, 4);
  ask(1 + sizeof(header) + 4);
  send_response(ptr, len);
}

void w2c_env_host_weights(struct w2c_env* env, u32 ptr, u32 len) {
  (void)env;
  while (len > 0) {
    u32 part = len < sizeof(held) ? len : sizeof(held);
    pg_read_slow(ptr, held, part);
    request[0] = REQUEST_WEIGHTS;
    request[1] = len > part;
    memcpy(request + 2, held, part);
    ask(2 + part);
    ptr += part;
    len -= part;
  }
}

// Where the next bytes of each part of the witness go in the prover's memory.
static uint32_t witness_at[WITNESS_PARTS];

// Writes the next bytes of a part of the witness to the prover's memory.
static void witness_put(witness_part_t part, const uint8_t* bytes, uint32_t length) {
  pg_write_slow(witness_at[part], bytes, length);
  witness_at[part] += length;
}

#define HARDENED 0x80000000u

// Derives Orchard's spending key of account 0 from the device's seed, as a Keystone does (ZIP 32,
// m/32'/133'/0'). Returns 0, or 1 when the operating system refuses.
static int spending_key(uint8_t key[32]) {
  const uint32_t path[] = {HARDENED | 32, HARDENED | 133, HARDENED | 0};
  return sys_hdkey_derive(HDKEY_DERIVE_MODE_ZIP32_ORCHARD, CX_CURVE_PALLAS, path, 3, key, 32, NULL,
                          0, NULL, 0) != 0;
}

// The witness for the device's own key and the key switch being proved.
void w2c_env_host_witness(struct w2c_env* env, u32 public, u32 bits, u32 cells) {
  (void)env;
  witness_input_t input;
  memcpy(input.extra, proving->public_key, sizeof(input.extra));
  memcpy(input.signed_message, proving->sighash, sizeof(input.signed_message));
  int failed = spending_key(input.key);
  witness_at[WITNESS_PUBLIC] = public;
  witness_at[WITNESS_BITS] = bits;
  witness_at[WITNESS_CELLS] = cells;
  failed = failed || witness_write(&input, witness_put);
  explicit_bzero(&input, sizeof(input));
  if (failed) {
    pg_fatal(FATAL_CRYPTO);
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

// The upper half of the last result below, which the prover takes with host_high.
static uint64_t high;

u64 w2c_env_host_clmul64(struct w2c_env* env, u64 a, u64 b) {
  (void)env;
  uint64_t product[2];
  gf_clmul64(a, b, product);
  high = product[1];
  return product[0];
}

u64 w2c_env_host_f128_mul(struct w2c_env* env, u64 a_lo, u64 a_hi, u64 b_lo, u64 b_hi) {
  (void)env;
  gf_t product = gf_mul((gf_t){a_lo, a_hi}, (gf_t){b_lo, b_hi});
  high = product.hi;
  return product.lo;
}

u64 w2c_env_host_power(struct w2c_env* env, u64 lo, u64 hi) {
  (void)env;
  gf_t image = gf_power(lo, hi);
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
  pg_discard(ptr, len);
}

// ---------------------------------------------------------------------------------------------

#define STACK_PAINT 0xa5

// Marks the unused stack, so that stack_used can tell how deep the run went, and wipes what an
// earlier call left there.
void stack_paint(void) {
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

// Starts the paged memory over for a module. The page versions start over with it, so it takes a
// new key: one key must never seal two pages under the same number and version.
static void new_memory(void) {
  cx_trng_get_random_data((uint8_t*)page_key, sizeof(page_key));
  pg_init();
  memset(&pg_stats, 0, sizeof(pg_stats));
}

void session_run(const key_switch_t* key_switch) {
  stack_paint();
  proving = key_switch;
  asks = percent_shown = 0;
  show_progress(0);
  new_memory();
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
  io_send_response_pointer(request, 1 + sizeof(report), 0x9000);
}

void session_failed(uint16_t status) {
  session_wipe();
  io_send_sw(status);
}

#endif
