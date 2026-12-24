#include "commit_bind.h"

#include <string.h>

#include "blake3_chunk.h"

// Adds `b` to `a`.
static inline void add(gf_t* a, gf_t b) {
  a->lo ^= b.lo;
  a->hi ^= b.hi;
}

// Writes a message into a transcript of zeros at `length`, after a zero byte and the message's
// length. Returns the transcript's new length.
static uint32_t absorb(uint8_t* transcript, uint32_t length, const uint8_t* message,
                       uint8_t count) {
  transcript[length + 1] = count;
  memcpy(transcript + length + 9, message, count);
  return length + 9 + count;
}

void commit_bind_points(gf_t points[COMMIT_BIND_SAMPLES], const uint8_t root[32],
                        const uint8_t mixer[32]) {
  // The transcript, as the prover's `binding_weights` writes it: four messages, and then for
  // each point a one byte, the point's length, and the point once it is drawn.
  uint8_t transcript[4 * 9 + 32 + sizeof(COMMIT_FRAME) + 8 + 32 +
                     COMMIT_BIND_SAMPLES * (9 + sizeof(gf_t))] = {0};
  const uint8_t data_words[8] = {(uint8_t)COMMIT_DATA_WORDS, COMMIT_DATA_WORDS >> 8};
  blake3_chunk_t mode;
  uint32_t length = 0;
  blake3_chunk_derived(&mode, "Halo2 BEEP witness binding v1");
  length = absorb(transcript, length, root, 32);
  length = absorb(transcript, length, COMMIT_FRAME, sizeof(COMMIT_FRAME));
  length = absorb(transcript, length, data_words, sizeof(data_words));
  length = absorb(transcript, length, mixer, 32);
  for (int i = 0; i < COMMIT_BIND_SAMPLES; i++) {
    transcript[length] = 1;
    transcript[length + 1] = sizeof(gf_t);
    length += 9;
    blake3_chunk_output(&mode, transcript, length, 0, (uint8_t*)&points[i], sizeof(gf_t));
    memcpy(transcript + length, &points[i], sizeof(gf_t));
    length += sizeof(gf_t);
  }
}

void commit_bind_start(commit_bind_t* b, const commit_basis_t* basis, const uint8_t root[32],
                       const uint8_t mixer[32]) {
  gf_t points[COMMIT_BIND_SAMPLES];
  memset(b, 0, sizeof(*b));
  commit_bind_points(points, root, mixer);
  for (int i = 0; i < COMMIT_BIND_SAMPLES; i++) {
    gf_t value = {.lo = 1};
    for (int lane = 0; lane < COMMIT_LANES; lane++) {
      b->powers[i][lane] = value;
      value = gf_mul(value, points[i]);
    }
    for (int bit = 0; bit < COMMIT_BLOCKS_LOG; bit++) {
      gf_t next = value;
      b->factors[i][bit] = gf_mul(value, basis->inverses[bit]);
      add(&next, basis->normalizers[bit]);
      value = gf_mul(value, next);
    }
  }
}

void commit_bind_window(commit_bind_t* b, uint32_t first) {
  b->first = first;
  memset(b->words, 0, sizeof(b->words));
}

void commit_bind_add(void* bind, uint32_t at, gf_t word) {
  commit_bind_t* b = bind;
  if (at - b->first < COMMIT_BIND_WORDS) {
    add(&b->words[at - b->first], word);
  }
}

void commit_bind_sum(commit_bind_t* b) {
  for (uint32_t start = 0; start < COMMIT_BIND_WORDS; start += COMMIT_LANES) {
    uint32_t block = (b->first + start) / COMMIT_LANES;
    for (int i = 0; i < COMMIT_BIND_SAMPLES; i++) {
      gf_t sum = {0, 0};
      for (int lane = 0; lane < COMMIT_LANES; lane++) {
        add(&sum, gf_mul(b->words[start + lane], b->powers[i][lane]));
      }
      for (int bit = 0; bit < COMMIT_BLOCKS_LOG; bit++) {
        if (block >> bit & 1) {
          sum = gf_mul(sum, b->factors[i][bit]);
        }
      }
      add(&b->sums[i], sum);
    }
  }
}

void commit_bind_end(const commit_bind_t* b, uint8_t values[COMMIT_BIND_SAMPLES * sizeof(gf_t)]) {
  memcpy(values, b->sums, sizeof(b->sums));
}
