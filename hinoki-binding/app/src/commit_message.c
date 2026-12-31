#include "commit_message.h"

#include <string.h>

#include "field.h"
#include "fq.h"
#include "os_utils.h"

enum {
  // The words of a lane that the mixer adds a pad to.
  DRAWS = COMMIT_MIXED_WORDS / COMMIT_FINAL_LANES,
  STREAM_WORDS = 2,  // The words in a block of a stream.
  DRAW = 6,          // The 32-bit words of the mixer's stream for a draw: a pad and a scale.
};

// Whether `index` is the third of a three in `runs`.
static int is_product(const uint16_t runs[2][2], uint32_t index) {
  int found = 0;
  for (int i = 0; i < 2; i++) {
    found |= index >= runs[i][0] && index < runs[i][1] && (index - runs[i][0]) % 3 == 2;
  }
  return found;
}

void commit_seeds_open(commit_seeds_t* seeds) {
  blake2x_open(&seeds->tail, BLAKE2X_MASKS);
  blake2x_open(&seeds->pallas, BLAKE2X_MASKS);
  blake2x_open(&seeds->masks, BLAKE2X_MASKS);
  blake2x_open(&seeds->pads, BLAKE2X_MASKS);
}

const commit_part_t COMMIT_WHOLE = {0, COMMIT_LANES, 0, COMMIT_WORDS};

// Whether a part has lane `lane` of the rows.
static int has_lane(const commit_part_t* part, uint32_t lane) {
  return lane - part->lane < part->lanes;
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

int commit_mixer(const uint8_t seed[32], const commit_part_t* part, commit_mix_t visit, void* to) {
  // As halo2's `Layout::visit`: for each word between the pads and the zeros, draws a pad outside
  // the word's lane that no other word of the lane takes, and a scale that is not zero. The
  // prover draws a scale of zero again, which would move every draw after it.
  blake2x_t stream;
  uint32_t block[8];
  uint16_t moved[DRAWS][2];
  blake2s_t hash;
  int failed = 0;
  blake2s_domain(&hash, "Halo2 BEEP compact mixer v1");
  blake2s_update(&hash, seed, 32);
  blake2x_expand(&stream, &hash);
  for (uint32_t lane = 0; lane < COMMIT_FINAL_LANES; lane++) {
    if (!has_lane(part, lane % COMMIT_LANES)) {
      continue;
    }
    uint32_t next = lane * DRAWS * DRAW, count = 0;
    // The pads in this lane are out.
    uint32_t available = COMMIT_PADS - ((COMMIT_PADS - 1 - lane) / COMMIT_FINAL_LANES + 1);
    for (uint32_t i = 0; i < DRAWS; i++) {
      uint32_t at = COMMIT_PADS + lane + i * COMMIT_FINAL_LANES;
      uint32_t draw[DRAW];
      uint32_t remaining = available - i;
      // A draw depends on the lane's draws before it alone.
      if (at >= part->end) {
        break;
      }
      for (uint32_t word = 0; word < DRAW; word++, next++) {
        if (word + i == 0 || next % 8 == 0) {
          blake2x_read(&stream, next / 8 * sizeof(block), block, sizeof(block));
        }
        draw[word] = block[next % 8];
      }
      // The draw as a 64-bit number, modulo `remaining`, in 32-bit steps.
      uint32_t radix = (0xffffffff % remaining + 1) % remaining;
      uint32_t j = i + (draw[1] % remaining * radix + draw[0] % remaining) % remaining;
      // Swaps entries `i` and `j`. No later draw reads entry `i`.
      uint32_t chosen = entry(moved, count, lane, j);
      if (j != i) {
        uint32_t displaced = entry(moved, count, lane, i);
        uint32_t place = 0;
        while (place < count && moved[place][0] != j) {
          place++;
        }
        moved[place][0] = (uint16_t)j;
        moved[place][1] = (uint16_t)displaced;
        count += place == count;
      }
      if (at >= part->first) {
        gf_t scale = {(uint64_t)draw[3] << 32 | draw[2], (uint64_t)draw[5] << 32 | draw[4]};
        failed |= (scale.lo | scale.hi) == 0;
        visit(to, at, chosen, scale);
      }
    }
  }
  return failed;
}

// Where the mixer's products go.
typedef struct {
  const blake2x_t* pads;
  commit_put_t put;
  void* to;
} mix_t;

// A `commit_mix_t` for a `mix_t`: hands on the pad times the scale.
static void mix_put(void* to, uint32_t at, uint32_t pad, gf_t scale) {
  mix_t* m = to;
  gf_t word;
  blake2x_read(m->pads, pad * sizeof(gf_t), &word, sizeof(word));
  m->put(m->to, at, gf_mul(word, scale));
}

void commit_tail(const commit_seeds_t* seeds, uint32_t offset, void* out, uint32_t length) {
  blake2x_read(&seeds->tail, offset, out, length);
}

// The bridge's pads: random words after the witness's bits. Returns 1 when a pad for a round
// is not two values of the 64-bit field.
static int pad_tail(const commit_seeds_t* seeds, commit_put_t put, void* to) {
  gf_t words[STREAM_WORDS];
  int failed = 0;
  for (uint32_t i = COMMIT_TAIL; i < COMMIT_MASKS; i++) {
    uint32_t index = i - COMMIT_TAIL;
    if (index % STREAM_WORDS == 0) {
      blake2x_read(&seeds->tail, index * sizeof(gf_t), words, sizeof(words));
    }
    gf_t word = words[index % STREAM_WORDS];
    // The Pallas pads take these words' places.
    if (i >= COMMIT_PALLAS && i < COMMIT_PALLAS + 2 * COMMIT_PALLAS_COUNT) {
      continue;
    }
    if (i >= COMMIT_ROUNDS && i < COMMIT_ROUNDS + COMMIT_ROUND_COUNT) {
      failed |= (word.lo >= FQ_MODULUS) | (word.hi >= FQ_MODULUS);
    }
    put(to, COMMIT_DATA + i, word);
  }
  explicit_bzero(words, sizeof(words));
  return failed;
}

// Pallas pad `index` as its stream gives it.
static void pallas_drawn(const commit_seeds_t* seeds, uint32_t index, uint64_t value[4]) {
  uint8_t bytes[64];
  blake2x_read(&seeds->pallas, index * sizeof(bytes), bytes, sizeof(bytes));
  field_from_wide(value, bytes);
  explicit_bzero(bytes, sizeof(bytes));
}

void commit_pallas_pad(const commit_seeds_t* seeds, uint32_t index, uint64_t value[4]) {
  if (is_product(COMMIT_PALLAS_TRIPLES, index)) {
    uint64_t other[4];
    pallas_drawn(seeds, index - 2, value);
    pallas_drawn(seeds, index - 1, other);
    field_mul(value, other);
    explicit_bzero(other, sizeof(other));
  } else {
    pallas_drawn(seeds, index, value);
  }
}

// The Pallas pads with a word in a part's lanes, each two words.
static void pad_pallas(const commit_seeds_t* seeds, const commit_part_t* part, commit_put_t put,
                       void* to) {
  uint64_t value[4];
  for (uint32_t i = 0; i < COMMIT_PALLAS_COUNT; i++) {
    uint32_t lane = (COMMIT_DATA + COMMIT_PALLAS + 2 * i) % COMMIT_LANES;
    if (!has_lane(part, lane) && !has_lane(part, (lane + 1) % COMMIT_LANES)) {
      continue;
    }
    commit_pallas_pad(seeds, i, value);
    for (uint32_t half = 0; half < 2; half++) {
      gf_t word = {value[2 * half], value[2 * half + 1]};
      put(to, COMMIT_DATA + COMMIT_PALLAS + 2 * i + half, word);
    }
  }
  explicit_bzero(value, sizeof(value));
}

// Mask `index` as its stream gives it.
static gf_t mask_drawn(const commit_seeds_t* seeds, uint32_t index) {
  gf_t word;
  blake2x_read(&seeds->masks, index * sizeof(gf_t), &word, sizeof(word));
  return word;
}

gf_t commit_mask(const commit_seeds_t* seeds, uint32_t index) {
  gf_t word, other = {0, 0};
  if (index == COMMIT_MASK_COUNT - 1) {
    other = mask_drawn(seeds, index - 1);
    word = gf_mul(other, other);
  } else if (is_product(COMMIT_MASK_TRIPLES, index)) {
    word = mask_drawn(seeds, index - 2);
    other = mask_drawn(seeds, index - 1);
    word = gf_mul(word, other);
  } else {
    word = mask_drawn(seeds, index);
  }
  explicit_bzero(&other, sizeof(other));
  return word;
}

// The masks in a part's lanes: random words, the third of some threes the product of the two
// before it, and the last the square of the one before it.
static void mask(const commit_seeds_t* seeds, const commit_part_t* part, commit_put_t put,
                 void* to) {
  for (uint32_t i = 0; i < COMMIT_MASK_COUNT; i++) {
    if (has_lane(part, (COMMIT_DATA + COMMIT_MASKS + i) % COMMIT_LANES)) {
      put(to, COMMIT_DATA + COMMIT_MASKS + i, commit_mask(seeds, i));
    }
  }
}

void commit_message_tail(const commit_seeds_t* seeds, commit_put_t put, void* to) {
  pad_pallas(seeds, &COMMIT_WHOLE, put, to);
  pad_tail(seeds, put, to);
}

int commit_message_write(const commit_seeds_t* seeds, const commit_part_t* part, commit_put_t put,
                         void* to) {
  mix_t mixed = {&seeds->pads, put, to};
  gf_t words[STREAM_WORDS];
  for (uint32_t i = part->first; i < COMMIT_PADS && i < part->end; i += STREAM_WORDS) {
    if (!has_lane(part, i % COMMIT_LANES)) {
      continue;
    }
    blake2x_read(&seeds->pads, i * sizeof(gf_t), words, sizeof(words));
    for (uint32_t j = 0; j < STREAM_WORDS; j++) {
      put(to, i + j, words[j]);
    }
  }
  explicit_bzero(words, sizeof(words));
  int failed = commit_mixer(seeds->mixer, part, mix_put, &mixed);
  if (part->end > COMMIT_DATA + COMMIT_TAIL) {
    pad_pallas(seeds, part, put, to);
    mask(seeds, part, put, to);
    failed |= pad_tail(seeds, put, to);
  }
  return failed;
}

// Where the witness's bits go, the part of the message that is wanted, and the word they are
// filling.
typedef struct {
  const commit_part_t* part;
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
// message's words. A witness is 6,837 runs. Runs that fill one word after the other go on as
// one part, 3,774 in all, since `put` multiplies each.
static void put_run(void* bits, uint32_t address, uint64_t run, uint32_t count) {
  commit_bits_t* b = bits;
  uint32_t at = COMMIT_DATA + address / 128;
  uint32_t shift = address % 128;
  int wanted = has_lane(b->part, at % COMMIT_LANES);
  if (wanted && shift >= 64) {
    fill(b, at, 0, run << (shift - 64));
  } else if (wanted) {
    fill(b, at, run << shift, shift == 0 ? 0 : run >> (64 - shift));
  }
  // A run that ends in the next word.
  if (shift > 64 && shift + count > 128 && has_lane(b->part, (at + 1) % COMMIT_LANES)) {
    fill(b, at + 1, run >> (128 - shift), 0);
  }
}

int commit_message_witness(const witness_input_t* input, const commit_part_t* part,
                           commit_put_t put, void* to) {
  commit_bits_t bits = {part, put, to, COMMIT_DATA, {0, 0}};
  int failed = witness_bits_write(input, put_run, &bits);
  hand_on(&bits);
  return failed;
}
