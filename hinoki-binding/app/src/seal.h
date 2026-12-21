// The page seal, encrypt then MAC, from the SDK's cryptography library (lib_cxng, compiled into
// the app, as the operating system exports neither): ChaCha20, and BLAKE3 in its keyed mode cut
// to a 16-byte tag. The SDK's ChaCha20-Poly1305 is not used because its Poly1305 makes about 140
// system calls for a page. The key and nonce are words, read as little-endian bytes. The first
// half of the key is ChaCha20's and the second the MAC's.

#pragma once

#include <stdbool.h>
#include <stdint.h>

// BLAKE3's keyed mode, KEYED_HASH in the SDK's lib_cxng/src/cx_blake3.h.
#define SEAL_BLAKE3_KEYED (1 << 4)

// Encrypts `length` bytes from `in` to `out` and writes the tag of the nonce and those encrypted
// bytes. Returns whether the SDK did. A key must never seal two messages under one nonce.
bool seal_page(const uint32_t key[16], const uint32_t nonce[3], const uint8_t* in, uint8_t* out,
               uint32_t length, uint8_t tag[16]);

// Checks `tag` over the nonce and the `length` sealed bytes at `in` and, if it holds, decrypts
// them to `out`. Returns whether it held.
bool open_page(const uint32_t key[16], const uint32_t nonce[3], const uint8_t* in,
               const uint8_t tag[16], uint8_t* out, uint32_t length);
