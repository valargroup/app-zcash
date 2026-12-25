#include "commit_message.h"

#include <string.h>

#include "blake3_chunk.h"
#include "field.h"
#include "os_utils.h"

enum {
  // The words of a lane that the mixer adds a pad to.
  DRAWS = (COMMIT_WORDS - COMMIT_MIXED) / COMMIT_FINAL_LANES,
  STREAM_WORDS = 4,  // The words in 64 bytes of a stream.
};

// The 64-bit field's modulus, 2^64 - 59.
static const uint64_t SMALL_MODULUS = 0xffffffffffffffc5;

// Whether `index` is the third of a three in `runs`.
static int is_product(const uint16_t runs[2][2], uint32_t index) {
  int found = 0;
  for (int i = 0; i < 2; i++) {
    found |= index >= runs[i][0] && index < runs[i][1] && (index - runs[i][0]) % 3 == 2;
  }
  return found;
}

// A hash's output, read in order.
typedef struct {
  blake3_chunk_t mode;
  const uint8_t* input;
  uint32_t input_length;
  uint32_t at;
  uint8_t block[64];
} stream_t;

// Takes the stream's next `length` bytes.
static void take(stream_t* s, void* out, uint32_t length) {
  uint8_t* bytes = out;
  for (uint32_t i = 0; i < length; i++, s->at++) {
    if (s->at % 64 == 0) {
      blake3_chunk_output(&s->mode, s->input, s->input_length, s->at, s->block, 64);
    }
    bytes[i] = s->block[s->at % 64];
  }
}

// Entry `index` of the pads outside `lane`, after the draws that `moved` lists.
static uint32_t entry(const uint16_t moved[][2], uint32_t count, uint32_t lane, uint32_t index) {
  for (uint32_t i = 0; i < count; i++) {
    if (moved[i][0] == index) {
      return moved[i][1];
    }
  }
  uint32_t offset = index % (COMMIT_FINAL_LANES - 1);
  return index / (COMMIT_FINAL_LANES - 1) * COMMIT_FINAL_LANES + offset + (offset >= lane);
}

void commit_mixer(const uint8_t seed[32], commit_mix_t visit, void* to) {
  // As the prover's `Layout::visit`: for each word from COMMIT_MIXED on, draws a pad outside
  // the word's lane that no other word of the lane takes, and a scale that is not zero.
  stream_t stream = {.input = seed, .input_length = 32};
  uint16_t moved[DRAWS][2];
  blake3_chunk_derived(&stream.mode, "Halo2 BEEP compact mixer v1");
  for (uint32_t lane = 0; lane < COMMIT_FINAL_LANES; lane++) {
    uint32_t count = 0;
    // The pads in this lane are out.
    uint32_t available = COMMIT_PADS - ((COMMIT_PADS - 1 - lane) / COMMIT_FINAL_LANES + 1);
    for (uint32_t i = 0; i < DRAWS; i++) {
      uint32_t draw[2];
      uint32_t remaining = available - i;
      gf_t scale;
      take(&stream, draw, sizeof(draw));
      // The draw as a 64-bit number, modulo `remaining`, in 32-bit steps.
      uint32_t radix = (0xffffffff % remaining + 1) % remaining;
      uint32_t j = i + (draw[1] % remaining * radix + draw[0] % remaining) % remaining;
      // Swaps entries `i` and `j`. No later draw reads entry `i`.
      uint32_t chosen = entry(moved, count, lane, j);
      if (j != i) {
        uint32_t displaced = entry(moved, count, lane, i);
        uint32_t at = 0;
        while (at < count && moved[at][0] != j) {
          at++;
        }
        moved[at][0] = (uint16_t)j;
        moved[at][1] = (uint16_t)displaced;
        count += at == count;
      }
      do {
        take(&stream, &scale, sizeof(scale));
      } while ((scale.lo | scale.hi) == 0);
      visit(to, COMMIT_MIXED + lane + i * COMMIT_FINAL_LANES, chosen, scale);
    }
  }
}

// Where the mixer's products go.
typedef struct {
  blake3_chunk_t pads;
  commit_put_t put;
  void* to;
} mix_t;

// A `commit_mix_t` for a `mix_t`: hands on the pad times the scale.
static void mix_put(void* to, uint32_t at, uint32_t pad, gf_t scale) {
  mix_t* m = to;
  gf_t word;
  blake3_chunk_output(&m->pads, NULL, 0, pad * sizeof(gf_t), (uint8_t*)&word, sizeof(word));
  m->put(m->to, at, gf_mul(word, scale));
}

// Hands on what the mixer adds to each word from COMMIT_MIXED on.
static void mix(const commit_seeds_t* seeds, commit_put_t put, void* to) {
  mix_t m = {.put = put, .to = to};
  blake3_chunk_keyed(&m.pads, seeds->pads);
  commit_mixer(seeds->mixer, mix_put, &m);
  explicit_bzero(&m, sizeof(m));
}

gf_t commit_pad(const commit_seeds_t* seeds, uint32_t index) {
  blake3_chunk_t pads;
  gf_t word;
  blake3_chunk_keyed(&pads, seeds->pads);
  blake3_chunk_output(&pads, NULL, 0, index * sizeof(gf_t), (uint8_t*)&word, sizeof(word));
  explicit_bzero(&pads, sizeof(pads));
  return word;
}

void commit_tail(const commit_seeds_t* seeds, uint32_t offset, void* out, uint32_t length) {
  blake3_chunk_t stream;
  blake3_chunk_keyed(&stream, seeds->tail);
  blake3_chunk_output(&stream, NULL, 0, offset, out, length);
  explicit_bzero(&stream, sizeof(stream));
}

// The bridge's pads: random words after the witness's bits. Returns 1 when a pad for a round
// is not two values of the 64-bit field.
static int pad_tail(const commit_seeds_t* seeds, commit_put_t put, void* to) {
  blake3_chunk_t stream;
  gf_t words[STREAM_WORDS];
  int failed = 0;
  blake3_chunk_keyed(&stream, seeds->tail);
  for (uint32_t i = COMMIT_TAIL; i < COMMIT_MASKS; i++) {
    uint32_t index = i - COMMIT_TAIL;
    if (index % STREAM_WORDS == 0) {
      blake3_chunk_output(&stream, NULL, 0, index * sizeof(gf_t), (uint8_t*)words, sizeof(words));
    }
    gf_t word = words[index % STREAM_WORDS];
    // The Pallas pads take these words' places.
    if (i >= COMMIT_PALLAS && i < COMMIT_PALLAS + 2 * COMMIT_PALLAS_COUNT) {
      continue;
    }
    if (i >= COMMIT_ROUNDS && i < COMMIT_ROUNDS + COMMIT_ROUND_COUNT) {
      failed |= (word.lo >= SMALL_MODULUS) | (word.hi >= SMALL_MODULUS);
    }
    put(to, COMMIT_DATA + i, word);
  }
  explicit_bzero(&stream, sizeof(stream));
  explicit_bzero(words, sizeof(words));
  return failed;
}

// Pallas pad `index` as its stream gives it.
static void pallas_drawn(const blake3_chunk_t* stream, uint32_t index, uint64_t value[4]) {
  uint8_t bytes[64];
  blake3_chunk_output(stream, NULL, 0, index * sizeof(bytes), bytes, sizeof(bytes));
  field_from_wide(value, bytes);
  explicit_bzero(bytes, sizeof(bytes));
}

void commit_pallas_pad(const commit_seeds_t* seeds, uint32_t index, uint64_t value[4]) {
  blake3_chunk_t stream;
  blake3_chunk_keyed(&stream, seeds->pallas);
  if (is_product(COMMIT_PALLAS_TRIPLES, index)) {
    uint64_t other[4];
    pallas_drawn(&stream, index - 2, value);
    pallas_drawn(&stream, index - 1, other);
    field_mul(value, other);
    explicit_bzero(other, sizeof(other));
  } else {
    pallas_drawn(&stream, index, value);
  }
  explicit_bzero(&stream, sizeof(stream));
}

// The Pallas pads, each two words.
static void pad_pallas(const commit_seeds_t* seeds, commit_put_t put, void* to) {
  uint64_t value[4];
  for (uint32_t i = 0; i < COMMIT_PALLAS_COUNT; i++) {
    commit_pallas_pad(seeds, i, value);
    for (uint32_t half = 0; half < 2; half++) {
      gf_t word = {value[2 * half], value[2 * half + 1]};
      put(to, COMMIT_DATA + COMMIT_PALLAS + 2 * i + half, word);
    }
  }
  explicit_bzero(value, sizeof(value));
}

// The masks: random words, the third of some threes the product of the two before it, and
// the last the square of the one before it.
static void mask(const commit_seeds_t* seeds, commit_put_t put, void* to) {
  blake3_chunk_t stream;
  gf_t words[STREAM_WORDS];
  gf_t last[3] = {{0}};
  blake3_chunk_keyed(&stream, seeds->masks);
  for (uint32_t i = 0; i < COMMIT_MASK_COUNT; i++) {
    gf_t* word = &last[i % 3];
    if (i % STREAM_WORDS == 0) {
      blake3_chunk_output(&stream, NULL, 0, i * sizeof(gf_t), (uint8_t*)words, sizeof(words));
    }
    if (i == COMMIT_MASK_COUNT - 1) {
      *word = gf_mul(last[(i + 2) % 3], last[(i + 2) % 3]);
    } else if (is_product(COMMIT_MASK_TRIPLES, i)) {
      *word = gf_mul(last[(i + 1) % 3], last[(i + 2) % 3]);
    } else {
      *word = words[i % STREAM_WORDS];
    }
    put(to, COMMIT_DATA + COMMIT_MASKS + i, *word);
  }
  explicit_bzero(&stream, sizeof(stream));
  explicit_bzero(words, sizeof(words));
  explicit_bzero(last, sizeof(last));
}

// Mask `index` as its stream gives it.
static gf_t mask_drawn(const blake3_chunk_t* stream, uint32_t index) {
  gf_t word;
  blake3_chunk_output(stream, NULL, 0, index * sizeof(gf_t), (uint8_t*)&word, sizeof(word));
  return word;
}

gf_t commit_mask(const commit_seeds_t* seeds, uint32_t index) {
  blake3_chunk_t stream;
  gf_t word, other = {0, 0};
  blake3_chunk_keyed(&stream, seeds->masks);
  if (index == COMMIT_MASK_COUNT - 1) {
    other = mask_drawn(&stream, index - 1);
    word = gf_mul(other, other);
  } else if (is_product(COMMIT_MASK_TRIPLES, index)) {
    word = mask_drawn(&stream, index - 2);
    other = mask_drawn(&stream, index - 1);
    word = gf_mul(word, other);
  } else {
    word = mask_drawn(&stream, index);
  }
  explicit_bzero(&stream, sizeof(stream));
  explicit_bzero(&other, sizeof(other));
  return word;
}

void commit_message_tail(const commit_seeds_t* seeds, commit_put_t put, void* to) {
  pad_pallas(seeds, put, to);
  pad_tail(seeds, put, to);
}

int commit_message_write(const commit_seeds_t* seeds, commit_put_t put, void* to) {
  blake3_chunk_t stream;
  gf_t words[STREAM_WORDS];
  blake3_chunk_keyed(&stream, seeds->pads);
  for (uint32_t i = 0; i < COMMIT_PADS; i += STREAM_WORDS) {
    blake3_chunk_output(&stream, NULL, 0, i * sizeof(gf_t), (uint8_t*)words, sizeof(words));
    for (uint32_t j = 0; j < STREAM_WORDS; j++) {
      put(to, i + j, words[j]);
    }
  }
  explicit_bzero(&stream, sizeof(stream));
  explicit_bzero(words, sizeof(words));
  mix(seeds, put, to);
  pad_pallas(seeds, put, to);
  mask(seeds, put, to);
  return pad_tail(seeds, put, to);
}

// Where the witness's bits go, and the word they are filling.
typedef struct {
  commit_put_t put;
  void* to;
  uint32_t at;
  gf_t word;
} commit_bits_t;

// Hands on the word that is filled so far.
static void hand_on(commit_bits_t* b) {
  b->put(b->to, b->at, b->word);
  b->word.lo = 0;
  b->word.hi = 0;
}

// Adds a part to the word being filled, after handing that word on if the part is another's.
static void fill(commit_bits_t* b, uint32_t at, uint64_t lo, uint64_t hi) {
  if (at != b->at) {
    hand_on(b);
    b->at = at;
  }
  b->word.lo ^= lo;
  b->word.hi ^= hi;
}

// A `hash_bits_put_t` for a `commit_bits_t`: takes a run of the witness's bits as parts of the
// message's words. A witness is 12,656 runs. Runs that fill one word after the other go on as
// one part, 3,774 in all, since `put` multiplies each.
static void put_run(void* bits, uint32_t address, uint64_t run, uint32_t count) {
  commit_bits_t* b = bits;
  uint32_t at = COMMIT_DATA + address / 128;
  uint32_t shift = address % 128;
  if (shift >= 64) {
    fill(b, at, 0, run << (shift - 64));
  } else {
    fill(b, at, run << shift, shift == 0 ? 0 : run >> (64 - shift));
  }
  // A run that ends in the next word.
  if (shift + count > 128) {
    fill(b, at + 1, run >> (128 - shift), 0);
  }
}

int commit_message_witness(const witness_input_t* input, commit_put_t put, void* to) {
  commit_bits_t bits = {put, to, COMMIT_DATA, {0, 0}};
  int failed = witness_bits_write(input, put_run, &bits);
  hand_on(&bits);
  return failed;
}
