#include "commit_bind.h"

#include <string.h>

#include "transcript.h"

// Adds `b` to `a`.
static inline void add(gf_t* a, gf_t b) {
  a->lo ^= b.lo;
  a->hi ^= b.hi;
}

void commit_bind_points(gf_t points[COMMIT_BIND_SAMPLES], const uint8_t root[32],
                        const uint8_t mixer[32]) {
  // As the prover's `binding_points`.
  const uint8_t data_words[8] = {(uint8_t)COMMIT_DATA_WORDS, COMMIT_DATA_WORDS >> 8};
  transcript_t t;
  transcript_start(&t, "Halo2 BEEP witness binding v1");
  transcript_absorb(&t, root, 32);
  transcript_absorb(&t, COMMIT_FRAME, sizeof(COMMIT_FRAME));
  transcript_absorb(&t, data_words, sizeof(data_words));
  transcript_absorb(&t, mixer, 32);
  for (int i = 0; i < COMMIT_BIND_SAMPLES; i++) {
    transcript_sample(&t, &points[i], sizeof(gf_t));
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
