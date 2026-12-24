#include "bit_stage.h"

#include <string.h>

#include "fq.h"
#include "os_utils.h"

enum {
  // Where the bridge's pads hold a round's two masks, in their 16-byte words, and the column
  // sums' masks, eight bytes each, which end where the rounds' start.
  ROUND_MASKS = COMMIT_ROUNDS - COMMIT_TAIL,
  COLUMN_MASKS = ROUND_MASKS - (BIT_COLUMNS * 8 + 15) / 16,
  SWEEPS = BIT_STAGE_STREAMED + 2,
};

_Static_assert(COMMIT_ROUND_COUNT == 2 * GATE_CUBE_LOG, "the commitment's round pads");

// The bytes of the proof that a pass has made.
typedef struct {
  uint8_t* bytes;
  uint32_t length;
} out_t;

// Digit `index` of a 256-bit value.
static uint32_t digit(const uint64_t value[4], uint32_t index) {
  uint32_t bit = index * BIT_LIMB;
  uint64_t bits = value[bit / 64] >> (bit % 64);
  if (bit % 64 > 64 - BIT_LIMB && bit / 64 < 3) {
    bits |= value[bit / 64 + 1] << (64 - bit % 64);
  }
  return (uint32_t)bits & ((1 << BIT_LIMB) - 1);
}

// Sets `weight` to the sum of the digits under the mixes of the columns they reach, as the
// prover's `projection`.
static void limb_weight(const uint32_t digits[BIT_LIMBS], const uint64_t mixes[][2],
                        uint64_t weight[2]) {
  for (uint32_t coordinate = 0; coordinate < 2; coordinate++) {
    // The sums of the digits times each half of a mix. A digit is 20 bits, so neither
    // overflows.
    uint64_t low = 0, high = 0;
    for (uint32_t i = 0; i < BIT_LIMBS; i++) {
      low += (uint64_t)digits[i] * (uint32_t)mixes[i][coordinate];
      high += (uint64_t)digits[i] * (uint32_t)(mixes[i][coordinate] >> 32);
    }
    // 2^64 is 59 in the field.
    weight[coordinate] = fq_add(high << 32, low + (high >> 32) * 59);
  }
}

// Sets `second` to first + at * (second - first), as the prover's `fold`.
static void fold(uint64_t second[2], const uint64_t first[2], const uint64_t at[2]) {
  fq2_sub(second, first);
  fq2_product(second, at);
  fq2_add(second, first);
}

// Adds a pair of entries of the two tables to a round's message: the product of the first
// entries, and the product of the entries' differences.
static void add_pair(uint64_t sums[2][2], const uint64_t first[2][2], const uint64_t weight[2],
                     const uint64_t value[2]) {
  uint64_t left[2], right[2];
  memcpy(left, first[0], sizeof(left));
  fq2_product(left, first[1]);
  fq2_add(sums[0], left);
  memcpy(left, weight, sizeof(left));
  fq2_sub(left, first[0]);
  memcpy(right, value, sizeof(right));
  fq2_sub(right, first[1]);
  fq2_product(left, right);
  fq2_add(sums[1], left);
  explicit_bzero(left, sizeof(left));
  explicit_bzero(right, sizeof(right));
}

// Takes the next bit's weight and value: folds them with the entries waiting, and adds what
// comes out to the round's message or holds it.
static void push(bit_stage_t* s, uint32_t folds, uint32_t index, uint64_t weight[2],
                 uint64_t value[2]) {
  uint32_t level = 0;
  for (; level < folds && (index & 1) != 0; level++, index >>= 1) {
    fold(weight, s->waiting[level][0], s->claim.point[level]);
    fold(value, s->waiting[level][1], s->claim.point[level]);
  }
  if (level == BIT_STAGE_STREAMED) {
    memcpy(s->held[0][index], weight, 2 * sizeof(uint64_t));
    memcpy(s->held[1][index], value, 2 * sizeof(uint64_t));
  } else if ((index & 1) != 0) {
    add_pair(s->sums, s->waiting[level], weight, value);
  } else {
    memcpy(s->waiting[level][0], weight, 2 * sizeof(uint64_t));
    memcpy(s->waiting[level][1], value, 2 * sizeof(uint64_t));
  }
}

// Folds the bits before `end`, whose weights are whole once nothing left to read reaches
// them.
static void fold_bits(bit_stage_t* s, uint32_t folds, uint32_t end) {
  uint64_t value[2] = {0};
  for (; s->cursor < end; s->cursor++) {
    uint32_t at = s->cursor - s->window.start;
    uint64_t* weight = s->ahead[s->cursor % GATE_AHEAD_MAX];
    value[0] = s->window.words[at / 64] >> (at % 64) & 1;
    value[1] = 0;
    push(s, folds, s->cursor, weight, value);
    memset(weight, 0, 2 * sizeof(uint64_t));
  }
  explicit_bzero(value, sizeof(value));
}

// Reads the slots that start in the window. For the columns, adds each slot's limbs times its
// weight's digits to the sums, as the prover's `column_sums`. For a round, adds each limb's
// weight to its bits', a power of two for each, and folds the bits behind it that the next
// slot does not reach.
static void read_slots(bit_stage_t* s, int columns, uint32_t folds) {
  uint64_t value[4], weight[4], limb[2];
  uint32_t digits[BIT_LIMBS];
  uint32_t end = s->window.start + WITNESS_WINDOW_BITS;
  while (s->slots.address < end) {
    uint32_t address = s->slots.address, width = s->slots.width;
    gate_slots_weight(&s->slots, weight);
    gate_plain(weight);
    for (uint32_t i = 0; i < BIT_LIMBS; i++) {
      digits[i] = digit(weight, i);
    }
    if (columns) {
      witness_window_value(&s->window, address, width, value);
      for (uint32_t i = 0; BIT_LIMB * i < width; i++) {
        for (uint32_t j = 0; j < BIT_LIMBS; j++) {
          s->claim.columns[i + j] += (uint64_t)digit(value, i) * digits[j];
        }
      }
      continue;
    }
    fold_bits(s, folds, address);
    for (uint32_t i = 0; BIT_LIMB * i < width; i++) {
      uint32_t bit = address + BIT_LIMB * i;
      uint32_t last = i + 1 < (width + BIT_LIMB - 1) / BIT_LIMB ? bit + BIT_LIMB : address + width;
      limb_weight(digits, s->claim.mixes + i, limb);
      for (; bit < last; bit++) {
        fq2_add(s->ahead[bit % GATE_AHEAD_MAX], limb);
        fq2_add(limb, limb);
      }
      fold_bits(s, folds, last < s->slots.address ? last : s->slots.address);
    }
  }
  if (!columns) {
    fold_bits(s, folds, end);
  }
  explicit_bzero(value, sizeof(value));
}

// Writes masked values to the proof and the transcript. `again` is the same values under the
// masks' second read. Returns 0, or 1 and clears the bytes when the two differ, as
// exchange_confirm does and for its reason.
static int send(bit_stage_t* s, out_t* out, const void* bytes, const void* again, uint32_t length) {
  uint8_t* to = out->bytes + out->length;
  memcpy(to, bytes, length);
  out->length += length;
  transcript_absorb(&s->transcript, bytes, length);
  if (os_secure_memcmp(to, again, length) != 0) {
    explicit_bzero(to, length);
    return 1;
  }
  return 0;
}

// Reads a message's masks twice, `length` bytes: from word `at` of the bridge's pads on, and
// from the word that the stage's own count is at.
static void read_masks(bit_stage_t* s, const commit_seeds_t* seeds, uint32_t at, uint64_t* masks,
                       uint64_t* again, uint32_t length) {
  commit_tail(seeds, at * 16, masks, length);
  commit_tail(seeds, s->masks * 16, again, length);
  s->masks += (length + 15) / 16;
}

// Sends the column sums, each under its mask, and draws the challenges that mix them. The
// verifier's value starts as the masked sums under their mixes. Returns as `send`.
static int send_columns(bit_stage_t* s, const commit_seeds_t* seeds, out_t* out) {
  static const uint64_t BITS = ((uint64_t)1 << GATE_COLUMN_BITS_MAX) - 1;
  uint64_t masks[BIT_COLUMNS], again[BIT_COLUMNS];
  int failed = 0;
  read_masks(s, seeds, COLUMN_MASKS, masks, again, sizeof(masks));
  // Not in the loop below, as in end_round.
  for (uint32_t i = 0; i < BIT_COLUMNS; i++) {
    again[i] = s->claim.columns[i] ^ (again[i] & BITS);
  }
  for (uint32_t i = 0; i < BIT_COLUMNS; i++) {
    s->claim.columns[i] ^= masks[i] & BITS;
    failed |= send(s, out, &s->claim.columns[i], &again[i], sizeof(uint64_t));
  }
  for (uint32_t i = 0; i < BIT_COLUMNS; i++) {
    uint64_t term[2] = {s->claim.columns[i] % FQ_MODULUS, 0};
    transcript_small(&s->transcript, s->claim.mixes[i]);
    fq2_product(term, s->claim.mixes[i]);
    fq2_add(s->claim.value, term);
  }
  explicit_bzero(masks, sizeof(masks));
  explicit_bzero(again, sizeof(again));
  return failed;
}

// Sends a round's message under its masks, with its proof of work, and draws its challenge.
// The verifier's value moves through the masked round, as the prover's `eval_round`. Returns
// as `send`.
static int end_round(bit_stage_t* s, const commit_seeds_t* seeds, uint32_t round, out_t* out) {
  static const uint64_t ONE[2] = {1, 0};
  uint64_t message[2][2], again[2][2], term[2];
  uint64_t* at = s->claim.point[round];
  int failed = 0;
  read_masks(s, seeds, ROUND_MASKS + 2 * round, message[0], again[0], sizeof(message));
  // Not in the loop below: a turn of it done twice would change both.
  fq2_add(again[0], s->sums[0]);
  fq2_add(again[1], s->sums[1]);
  for (uint32_t i = 0; i < 2; i++) {
    fq2_add(message[i], s->sums[i]);
    failed |= send(s, out, message[i], again[i], sizeof(message[i]));
  }
  uint64_t nonce = transcript_work(&s->transcript);
  memcpy(out->bytes + out->length, &nonce, sizeof(nonce));
  out->length += sizeof(nonce);
  transcript_small(&s->transcript, at);
  // constant + at * (value - 2 constant + square * (at - 1))
  memcpy(term, at, sizeof(term));
  fq2_sub(term, ONE);
  fq2_product(term, message[1]);
  fq2_add(term, s->claim.value);
  fq2_sub(term, message[0]);
  fq2_sub(term, message[0]);
  fq2_product(term, at);
  fq2_add(term, message[0]);
  memcpy(s->claim.value, term, sizeof(term));
  explicit_bzero(s->sums, sizeof(s->sums));
  return failed;
}

// Runs a round on the held tables, whose entries past `count` are zero, and folds them.
// Returns as `send`.
static int held_round(bit_stage_t* s, const commit_seeds_t* seeds, uint32_t round,
                       uint32_t count, out_t* out) {
  uint64_t second[2][2];
  uint32_t pairs = (count + 1) / 2;
  int failed = 0;
  for (uint32_t fold_them = 0; fold_them < 2; fold_them++) {
    for (uint32_t i = 0; i < pairs; i++) {
      memset(second, 0, sizeof(second));
      if (2 * i + 1 < count) {
        memcpy(second[0], s->held[0][2 * i + 1], sizeof(second[0]));
        memcpy(second[1], s->held[1][2 * i + 1], sizeof(second[1]));
      }
      if (!fold_them) {
        uint64_t first[2][2];
        memcpy(first[0], s->held[0][2 * i], sizeof(first[0]));
        memcpy(first[1], s->held[1][2 * i], sizeof(first[1]));
        add_pair(s->sums, first, second[0], second[1]);
        explicit_bzero(first, sizeof(first));
        continue;
      }
      for (uint32_t table = 0; table < 2; table++) {
        fold(second[table], s->held[table][2 * i], s->claim.point[round]);
        memcpy(s->held[table][i], second[table], sizeof(second[table]));
      }
    }
    if (!fold_them) {
      failed = end_round(s, seeds, round, out);
    }
  }
  explicit_bzero(second, sizeof(second));
  return failed;
}

void bit_stage_start(bit_stage_t* s, const transcript_t* transcript, const gate_claim_t* gates) {
  memset(s, 0, sizeof(*s));
  memcpy(&s->transcript, transcript, sizeof(s->transcript));
  s->gates = gates;
  s->masks = COLUMN_MASKS;
  gate_corners(&s->equations, gates->point);
  gate_corners(&s->products, gates->at);
}

bit_stage_result_t bit_stage_pass(bit_stage_t* s, const witness_input_t* input,
                                  const commit_seeds_t* seeds, uint8_t bytes[BIT_STAGE_OUT],
                                  uint32_t* length) {
  out_t out = {bytes, 0};
  int failed = 0;
  // The first sweep of the windows is the columns', and each after it folds once more.
  uint32_t sweep = s->pass / GATE_STAGE_WINDOWS, window = s->pass % GATE_STAGE_WINDOWS;
  if (sweep >= SWEEPS) {
    uint32_t round = BIT_STAGE_STREAMED + s->pass - SWEEPS * GATE_STAGE_WINDOWS;
    uint32_t folded = round - BIT_STAGE_STREAMED;
    uint32_t count = folded < BIT_STAGE_HELD_LOG ? 1u << (BIT_STAGE_HELD_LOG - folded) : 1;
    failed = held_round(s, seeds, round, count, &out);
    if (round == GATE_CUBE_LOG - 1) {
      memcpy(s->claim.weight, s->held[0][0], sizeof(s->claim.weight));
    }
  } else {
    if (window == 0) {
      gate_slots_start(&s->slots, &s->equations, &s->products, s->gates->eta);
      s->cursor = 0;
    }
    if (witness_window_fill(&s->window, input, window * WITNESS_WINDOW_BITS, NULL)) {
      return BIT_STAGE_FAILED;
    }
    read_slots(s, sweep == 0, sweep - 1);
    if (window == GATE_STAGE_WINDOWS - 1 && sweep == 0) {
      failed = send_columns(s, seeds, &out);
    } else if (window == GATE_STAGE_WINDOWS - 1 && sweep <= BIT_STAGE_STREAMED) {
      failed = end_round(s, seeds, sweep - 1, &out);
    }
  }
  if (failed) {
    return BIT_STAGE_FAILED;
  }
  *length = out.length;
  return ++s->pass == BIT_STAGE_PASSES ? BIT_STAGE_DONE : BIT_STAGE_MORE;
}

void bit_stage_end(bit_stage_t* s, transcript_t* transcript, bit_claim_t* claim) {
  memcpy(transcript, &s->transcript, sizeof(*transcript));
  memcpy(claim, &s->claim, sizeof(*claim));
  explicit_bzero(s, sizeof(*s));
}
