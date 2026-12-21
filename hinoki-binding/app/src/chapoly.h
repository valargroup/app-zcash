// ChaCha20-Poly1305 as in RFC 8439, cut down to what a page seal needs: no associated data, and
// messages of whole 64-byte blocks. The key and nonce are words, read as little-endian bytes.

#pragma once

#include <stdbool.h>
#include <stdint.h>

// Encrypts `length` bytes from `in` to `out` and writes their tag. A key must never seal two
// messages under one nonce.
void chapoly_seal(const uint32_t key[8], const uint32_t nonce[3], const uint8_t* in, uint8_t* out,
                  uint32_t length, uint8_t tag[16]);

// Checks `tag` over the `length` sealed bytes at `in` and, if it holds, decrypts them to `out`.
// Returns whether it held.
bool chapoly_open(const uint32_t key[8], const uint32_t nonce[3], const uint8_t* in,
                  const uint8_t tag[16], uint8_t* out, uint32_t length);
