#include "seal.h"

#include <string.h>

#include "lcx_blake3.h"
#include "lcx_chacha.h"
#include "os_utils.h"

// Encrypts or decrypts `length` bytes from `in` to `out` with ChaCha20 under `key`, starting at
// block 0.
static bool cipher(const uint8_t* key, const uint32_t nonce[3], const uint8_t* in, uint8_t* out,
                   uint32_t length) {
  cx_chacha_context_t context;
  uint8_t iv[16] = {0};
  memcpy(iv + 4, nonce, 12);
  cx_chacha_init(&context, 20);
  bool done = cx_chacha_set_key(&context, key, 32) == CX_OK &&
              cx_chacha_start(&context, iv, sizeof(iv)) == CX_OK &&
              cx_chacha_update(&context, in, out, length) == CX_OK;
  explicit_bzero(&context, sizeof(context));
  return done;
}

// Writes the 16-byte keyed BLAKE3 under `key` of the nonce and `length` bytes.
static bool tag_of(const uint8_t* key, const uint32_t nonce[3], const uint8_t* sealed,
                   uint32_t length, uint8_t tag[16]) {
  cx_blake3_t mac;
  bool done = cx_blake3_init(&mac, SEAL_BLAKE3_KEYED, key, NULL, 0) == CX_OK &&
              cx_blake3_update(&mac, nonce, 12) == CX_OK &&
              cx_blake3_update(&mac, sealed, length) == CX_OK &&
              cx_blake3_final(&mac, tag, 16) == CX_OK;
  explicit_bzero(&mac, sizeof(mac));
  return done;
}

bool seal_page(const uint32_t key[16], const uint32_t nonce[3], const uint8_t* in, uint8_t* out,
               uint32_t length, uint8_t tag[16]) {
  const uint8_t* keys = (const uint8_t*)key;
  return cipher(keys, nonce, in, out, length) && tag_of(keys + 32, nonce, out, length, tag);
}

bool open_page(const uint32_t key[16], const uint32_t nonce[3], const uint8_t* in,
               const uint8_t tag[16], uint8_t* out, uint32_t length) {
  const uint8_t* keys = (const uint8_t*)key;
  uint8_t expected[16];
  return tag_of(keys + 32, nonce, in, length, expected) &&
         os_secure_memcmp(expected, tag, sizeof(expected)) == 0 &&
         cipher(keys, nonce, in, out, length);
}
