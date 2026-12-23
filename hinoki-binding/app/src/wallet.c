#include "wallet.h"

#include <string.h>

#include "gen/wallet.h"
#include "os.h"
#include "os_hdkey.h"
#include "pg_cache.h"
#include "screen.h"
#include "session.h"

static w2c_wallet instance;

// The key switch the user approved.
static struct {
  uint8_t public_key[WITNESS_EXTRA];
  uint8_t sighash[32];
} approved;

#define HARDENED 0x80000000u

// Derives Orchard's spending key of account 0 from the device's seed, as a Keystone does (ZIP 32,
// m/32'/133'/0'). Returns 0, or 1 when the operating system refuses.
static int spending_key(uint8_t key[32]) {
  const uint32_t path[] = {HARDENED | 32, HARDENED | 133, HARDENED | 0};
  return sys_hdkey_derive(HDKEY_DERIVE_MODE_ZIP32_ORCHARD, CX_CURVE_PALLAS, path, 3, key, 32, NULL,
                          0, NULL, 0) != 0;
}

uint32_t wallet_answer(void) {
  wasm2c_wallet_instantiate(&instance, 0);
  return w2c_wallet_answer_request(&instance);
}

int wallet_statement(witness_input_t* input) {
  memcpy(input->extra, approved.public_key, sizeof(input->extra));
  memcpy(input->signed_message, approved.sighash, sizeof(input->signed_message));
  return spending_key(input->key);
}

// ---------------------------------------------------------------------------------------------
// The wallet module's own imports. It shares the others with the prover (session.c).

void w2c_env_host_keys(struct w2c_env* env, u32 ptr) {
  (void)env;
  show_checking();
  uint8_t key[32];
  device_keys_t keys;
  int failed = spending_key(key) || device_keys(key, &keys);
  explicit_bzero(key, sizeof(key));
  if (!failed) {
    pg_write_slow(ptr, &keys, sizeof(keys));
  }
  explicit_bzero(&keys, sizeof(keys));
  if (failed) {
    pg_fatal(PG_FATAL_TRAP);
  }
}

u32 w2c_env_host_approve_pairing(struct w2c_env* env) {
  (void)env;
  return ask_to_pair();
}

u32 w2c_env_host_approve_switch(struct w2c_env* env, u32 lines, u32 length) {
  (void)env;
  // The module refuses a key switch with more to show.
  char text[SCREEN_LINES];
  if (length > sizeof(text)) {
    pg_fatal(PG_FATAL_RANGE);
  }
  pg_read_slow(lines, text, length);
  return ask_to_switch(text, length);
}

void w2c_env_host_respond(struct w2c_env* env, u32 ptr, u32 length) {
  (void)env;
  session_send(REQUEST_RESPONSE, ptr, length);
}

void w2c_env_host_refuse(struct w2c_env* env, u32 ptr, u32 length) {
  (void)env;
  session_send(REQUEST_REFUSED, ptr, length);
}

void w2c_env_host_statement(struct w2c_env* env, u32 public_key, u32 sighash) {
  (void)env;
  pg_read_slow(public_key, approved.public_key, sizeof(approved.public_key));
  pg_read_slow(sighash, approved.sighash, sizeof(approved.sighash));
}
