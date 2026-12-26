#include "transcript.h"

#include "field.h"
#include "os_utils.h"

enum { WORK_BITS = 10 };  // The zero bits a round's proof of work starts with.

// The 64-bit field's modulus, 2^64 - 59.
static const uint64_t SMALL_MODULUS = 0xffffffffffffffc5;

// Hashes the byte and the length that come before a message or a draw.
static void frame(transcript_t* t, uint8_t kind, uint32_t length) {
  const uint8_t head[9] = {kind, (uint8_t)length, (uint8_t)(length >> 8), (uint8_t)(length >> 16),
                           (uint8_t)(length >> 24)};
  blake2s_update(t, head, sizeof(head));
}

void transcript_start(transcript_t* t, const char* domain) {
  blake2s_domain(t, domain);
}

void transcript_absorb(transcript_t* t, const void* message, uint32_t length) {
  frame(t, 0, length);
  blake2s_update(t, message, length);
}

void transcript_absorb_open(transcript_t* t, uint32_t length) {
  frame(t, 0, length);
}

void transcript_absorb_part(transcript_t* t, const void* part, uint32_t length) {
  blake2s_update(t, part, length);
}

void transcript_sample(transcript_t* t, void* out, uint32_t length) {
  blake2x_t stream;
  frame(t, 1, length);
  blake2x_expand(&stream, t);
  blake2x_read(&stream, 0, out, length);
  blake2s_update(t, out, length);
}

void transcript_field(transcript_t* t, uint64_t out[4]) {
  uint8_t bytes[64];
  transcript_sample(t, bytes, sizeof(bytes));
  field_from_wide(out, bytes);
}

void transcript_small(transcript_t* t, uint64_t out[2]) {
  do {
    transcript_sample(t, out, 2 * sizeof(uint64_t));
  } while (out[0] >= SMALL_MODULUS || out[1] >= SMALL_MODULUS);
}

// Finds the first nonce whose hash after what `work` has taken is zero at the bits `zero` of its
// first eight bytes, and has the transcript take it.
static uint64_t search(transcript_t* t, const blake2s_t* work, uint64_t zero) {
  uint64_t nonce;
  // The nonce is sent. Cleared twice, it can't start as what the stack held, which may be secret,
  // if one instruction is skipped.
  explicit_bzero(&nonce, sizeof(nonce));
  for (nonce = 0;; nonce++) {
    blake2s_t h = *work;
    uint64_t hash[4];
    blake2s_update(&h, &nonce, sizeof(nonce));
    blake2s_end(&h, hash);
    if ((hash[0] & zero) == 0) {
      break;
    }
  }
  transcript_absorb(t, &nonce, sizeof(nonce));
  return nonce;
}

uint64_t transcript_work(transcript_t* t) {
  blake2s_t work;
  uint8_t seed[32];
  transcript_sample(t, seed, sizeof(seed));
  blake2s_domain(&work, "zcash/halo2-blake2s-bitz/work/v1");
  blake2s_update(&work, seed, sizeof(seed));
  // The top bits of the hash's first four bytes.
  return search(t, &work, UINT32_MAX << (32 - WORK_BITS));
}

uint64_t transcript_grind(transcript_t* t, uint32_t bits) {
  blake2s_t work;
  uint8_t hash[32];
  blake2s_end(t, hash);
  blake2s_domain(&work, "Halo2 BitZ opening proof of work v1");
  blake2s_update(&work, hash, sizeof(hash));
  blake2s_update(&work, &bits, sizeof(bits));
  return search(t, &work, UINT64_MAX << (64 - bits));
}
