#include "exchange.h"

#include <string.h>

#include "os_utils.h"

// The logs of the witness grid's rows and columns.
static const uint8_t SHAPE[2] = {14, 6};

// Starts a transcript under `domain` and binds it to the proof so far.
static void bind(transcript_t* t, const char* domain, const uint8_t context[32],
                 const uint8_t root[32], const uint8_t mixer[32], const uint8_t values[32]) {
  static const char BINARY[] = "masked binary reduction v1";
  static const char PRODUCTS[] = "masked GKR products v1";
  transcript_start(t, domain);
  transcript_absorb(t, context, 32);
  transcript_absorb(t, root, 32);
  transcript_absorb(t, mixer, 32);
  transcript_absorb(t, values, 32);
  transcript_absorb(t, SHAPE, sizeof(SHAPE));
  transcript_absorb(t, COMMIT_FRAME, sizeof(COMMIT_FRAME));
  transcript_absorb(t, BINARY, sizeof(BINARY) - 1);
  transcript_absorb(t, PRODUCTS, sizeof(PRODUCTS) - 1);
}

void exchange_start(exchange_t* e, const char* domain, const uint8_t context[32],
                    const uint8_t root[32], const uint8_t mixer[32], const uint8_t values[32]) {
  bind(&e->transcript, domain, context, root, mixer, values);
  e->out = NULL;
  e->length = 0;
  e->next = NULL;
  e->mask = 0;
  e->bare = 0;
}

void exchange_follow(transcript_t* next, const char* domain, const uint8_t context[32],
                     const uint8_t root[32], const uint8_t mixer[32], const uint8_t values[32],
                     uint32_t length) {
  bind(next, domain, context, root, mixer, values);
  transcript_absorb_open(next, length);
}

void exchange_resume(exchange_t* e, const transcript_t* transcript) {
  e->transcript = *transcript;
  e->out = NULL;
  e->length = 0;
  e->next = NULL;
  e->mask = 0;
  e->bare = 0;
}

// Hands on bytes the stream has written.
static void written(exchange_t* e, uint32_t length) {
  if (e->next != NULL) {
    transcript_absorb_part(e->next, e->out, length);
  }
  e->out += length;
  e->length += length;
}

void exchange_write(exchange_t* e, const void* message, uint32_t length) {
  memcpy(e->out, message, length);
  written(e, length);
  transcript_absorb(&e->transcript, message, length);
}

void exchange_field(exchange_t* e, gf_t value) {
  exchange_write(e, &value, sizeof(value));
}

void exchange_confirm(exchange_t* e, const void* again, uint32_t length) {
  if (os_secure_memcmp(e->out - length, again, length) != 0) {
    explicit_bzero(e->out - length, length);
    e->bare = 1;
  }
}

gf_t exchange_checked(exchange_t* e, gf_t value, gf_t mask, gf_t again) {
  e->bare |= (mask.lo == 0) | (mask.hi == 0);
  gf_t sent = gf_add(value, mask);
  exchange_field(e, sent);
  again = gf_add(value, again);
  exchange_confirm(e, &again, sizeof(again));
  return sent;
}

gf_t exchange_masked(exchange_t* e, const commit_seeds_t* seeds, uint32_t index, gf_t value) {
  gf_t mask = commit_mask(seeds, index);
  return exchange_checked(e, value, mask, commit_mask(seeds, e->mask++));
}

void exchange_table_message(exchange_t* e, const gf_t table[16][16], uint32_t size,
                            gf_t message[2]) {
  gf_t again[2];
  gf_table_message(table, size, message);
  gf_table_message(table, size, again);
  e->bare |= os_secure_memcmp(message, again, sizeof(again)) != 0;
}

void exchange_grind(exchange_t* e, uint32_t bits) {
  uint64_t nonce = transcript_grind(&e->transcript, bits);
  // The transcript took all of the nonce. The stream has the bytes that a nonce fills.
  memcpy(e->out, &nonce, COMMIT_WORK_BYTES);
  written(e, COMMIT_WORK_BYTES);
}

void exchange_nonce(exchange_t* e) {
  uint64_t nonce = transcript_work(&e->transcript);
  memcpy(e->out, &nonce, sizeof(nonce));
  written(e, sizeof(nonce));
}

void exchange_work(exchange_t* e, uint32_t count) {
  // As many bits as 3 * count - 1 has, so that a block of challenges costs its size in work.
  exchange_grind(e, 32 - (uint32_t)__builtin_clz(3 * count - 1));
}

gf_t exchange_draw(exchange_t* e) {
  gf_t x;
  transcript_sample(&e->transcript, &x, sizeof(x));
  return x;
}

gf_t exchange_scalar(exchange_t* e) {
  exchange_work(e, 1);
  return exchange_draw(e);
}
