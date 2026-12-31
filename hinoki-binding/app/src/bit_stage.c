#include "bit_stage.h"

#include <string.h>

#include "fq.h"
#include "os_utils.h"

enum {
  // Where the bridge's pads hold a round's two masks, in their 16-byte words, and the column
  // sums' masks, eight bytes each, which end where the rounds' start.
  ROUND_MASKS = COMMIT_ROUNDS - COMMIT_TAIL,
  COLUMN_MASKS = ROUND_MASKS - (BIT_COLUMNS * 8 + 15) / 16,
};

_Static_assert(COMMIT_ROUND_COUNT == 2 * GATE_CUBE_LOG, "the commitment's round pads");

// Digit `index` of a 256-bit value.
static uint32_t digit(const uint64_t value[4], uint32_t index) {
  uint32_t bit = index * BIT_LIMB;
  uint64_t bits = value[bit / 64] >> (bit % 64);
  if (bit % 64 > 64 - BIT_LIMB && bit / 64 < 3) {
    bits |= value[bit / 64 + 1] << (64 - bit % 64);
  }
  return (uint32_t)bits & ((1 << BIT_LIMB) - 1);
}

// Sets `weight` to the sum of the digits under the mixes of the columns they reach, as
// halo2's `limb_weight`.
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

// Sets `second` to first + at * (second - first), as halo2's `fold`.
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

// Adds the block's weights times its values to the table of sums. In the first sweep, whose
// values are bits, `bits` is set.
static void sum_block(bit_stage_t* s, int bits) {
  uint64_t term[2];
  for (uint32_t b = 0; b < 16; b++) {
    for (uint32_t c = 0; c < 16; c++) {
      const uint64_t* value = s->block[1][c];
      memcpy(term, s->block[0][b], sizeof(term));
      if (bits) {
        term[0] &= 0 - value[0];
        term[1] &= 0 - value[0];
      } else {
        fq2_product(term, value);
      }
      fq2_add(s->table.sums[b][c], term);
    }
  }
  explicit_bzero(term, sizeof(term));
}

// Takes the next bit's weight and value: folds them with the entries waiting, and puts what
// comes out in the block, or holds it.
static void push(bit_stage_t* s, uint32_t folds, uint32_t index, uint64_t weight[2],
                 uint64_t value[2]) {
  uint32_t level = 0;
  for (; level < folds && (index & 1) != 0; level++, index >>= 1) {
    fold(weight, s->waiting[level][0], s->claim.point[level]);
    fold(value, s->waiting[level][1], s->claim.point[level]);
  }
  int hold = folds == BIT_STAGE_STREAMED;
  uint64_t* to[2] = {s->block[0][index % 16], s->block[1][index % 16]};
  if (level < folds) {
    to[0] = s->waiting[level][0];
    to[1] = s->waiting[level][1];
  } else if (hold) {
    to[0] = s->table.held[0][index];
    to[1] = s->table.held[1][index];
  }
  memcpy(to[0], weight, 2 * sizeof(uint64_t));
  memcpy(to[1], value, 2 * sizeof(uint64_t));
  if (level == folds && !hold && index % 16 == 15) {
    sum_block(s, folds == 0);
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
// weight's digits to the sums, as halo2's `column_sums`. For a round, adds each limb's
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

// Reads a message's masks twice, `length` bytes: from word `at` of the bridge's pads on, and
// from the word that the stage's own count is at.
static void read_masks(bit_stage_t* s, const commit_seeds_t* seeds, uint32_t at, uint64_t* masks,
                       uint64_t* again, uint32_t length) {
  commit_tail(seeds, at * 16, masks, length);
  commit_tail(seeds, s->stream.mask * 16, again, length);
  s->stream.mask += (length + 15) / 16;
}

// Sends the column sums, each under its mask, and draws the challenges that mix them. The
// verifier's value starts as the masked sums under their mixes.
static void send_columns(bit_stage_t* s, const commit_seeds_t* seeds) {
  static const uint64_t BITS = ((uint64_t)1 << GATE_COLUMN_BITS_MAX) - 1;
  uint64_t masks[BIT_COLUMNS], again[BIT_COLUMNS];
  read_masks(s, seeds, COLUMN_MASKS, masks, again, sizeof(masks));
  // Not in the loop below, as in end_round.
  for (uint32_t i = 0; i < BIT_COLUMNS; i++) {
    again[i] = s->claim.columns[i] ^ (again[i] & BITS);
  }
  for (uint32_t i = 0; i < BIT_COLUMNS; i++) {
    s->claim.columns[i] ^= masks[i] & BITS;
    exchange_write(&s->stream, &s->claim.columns[i], sizeof(uint64_t));
    exchange_confirm(&s->stream, &again[i], sizeof(uint64_t));
  }
  for (uint32_t i = 0; i < BIT_COLUMNS; i++) {
    uint64_t term[2] = {s->claim.columns[i] % FQ_MODULUS, 0};
    transcript_small(&s->stream.transcript, s->claim.mixes[i]);
    fq2_product(term, s->claim.mixes[i]);
    fq2_add(s->claim.value, term);
  }
  explicit_bzero(masks, sizeof(masks));
  explicit_bzero(again, sizeof(again));
}

// Sends a round's message under its masks, with its proof of work, and draws its challenge.
// The verifier's value moves through the masked round, as halo2's `eval_round`.
static void end_round(bit_stage_t* s, const commit_seeds_t* seeds, uint32_t round,
                      const uint64_t sums[2][2]) {
  static const uint64_t ONE[2] = {1, 0};
  uint64_t message[2][2], again[2][2], term[2];
  uint64_t* at = s->claim.point[round];
  read_masks(s, seeds, ROUND_MASKS + 2 * round, message[0], again[0], sizeof(message));
  // Not in the loop below: a turn of it done twice would change both.
  fq2_add(again[0], sums[0]);
  fq2_add(again[1], sums[1]);
  for (uint32_t i = 0; i < 2; i++) {
    fq2_add(message[i], sums[i]);
    exchange_write(&s->stream, message[i], sizeof(message[i]));
    exchange_confirm(&s->stream, again[i], sizeof(again[i]));
  }
  exchange_nonce(&s->stream);
  transcript_small(&s->stream.transcript, at);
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
}

// Sends the four rounds from `round` on that a sweep's table gives, and folds the table at each.
static void table_rounds(bit_stage_t* s, const commit_seeds_t* seeds, uint32_t round) {
  uint64_t (*table)[16][2] = s->table.sums;
  uint64_t message[2][2];
  for (uint32_t size = 16; size > 1; size /= 2, round++) {
    // The products of the first pairs, and of the pairs' differences.
    memset(message, 0, sizeof(message));
    for (uint32_t i = 0; i < size; i += 2) {
      fq2_add(message[0], table[i][i]);
      fq2_add(message[1], table[i][i]);
      fq2_sub(message[1], table[i][i + 1]);
      fq2_sub(message[1], table[i + 1][i]);
      fq2_add(message[1], table[i + 1][i + 1]);
    }
    end_round(s, seeds, round, message);
    const uint64_t* at = s->claim.point[round];
    for (uint32_t i = 0; i < size / 2; i++) {
      for (uint32_t j = 0; j < size / 2; j++) {
        uint64_t (*low)[2] = &table[2 * i][2 * j], (*high)[2] = &table[2 * i + 1][2 * j];
        fold(low[1], low[0], at);
        fold(high[1], high[0], at);
        fold(high[1], low[1], at);
        memcpy(table[i][j], high[1], sizeof(table[i][j]));
      }
    }
  }
  explicit_bzero(message, sizeof(message));
}

// Runs a round on the held tables, whose entries past `count` are zero, and folds them.
static void held_round(bit_stage_t* s, const commit_seeds_t* seeds, uint32_t round,
                       uint32_t count) {
  uint64_t second[2][2], sums[2][2] = {{0}};
  uint32_t pairs = (count + 1) / 2;
  for (uint32_t fold_them = 0; fold_them < 2; fold_them++) {
    for (uint32_t i = 0; i < pairs; i++) {
      memset(second, 0, sizeof(second));
      if (2 * i + 1 < count) {
        memcpy(second[0], s->table.held[0][2 * i + 1], sizeof(second[0]));
        memcpy(second[1], s->table.held[1][2 * i + 1], sizeof(second[1]));
      }
      if (!fold_them) {
        uint64_t first[2][2];
        memcpy(first[0], s->table.held[0][2 * i], sizeof(first[0]));
        memcpy(first[1], s->table.held[1][2 * i], sizeof(first[1]));
        add_pair(sums, first, second[0], second[1]);
        explicit_bzero(first, sizeof(first));
        continue;
      }
      for (uint32_t table = 0; table < 2; table++) {
        fold(second[table], s->table.held[table][2 * i], s->claim.point[round]);
        memcpy(s->table.held[table][i], second[table], sizeof(second[table]));
      }
    }
    if (!fold_them) {
      end_round(s, seeds, round, sums);
    }
  }
  explicit_bzero(second, sizeof(second));
  explicit_bzero(sums, sizeof(sums));
}

void bit_stage_start(bit_stage_t* s, const transcript_t* transcript, const gate_claim_t* gates) {
  memset(s, 0, sizeof(*s));
  exchange_resume(&s->stream, transcript);
  s->gates = gates;
  s->stream.mask = COLUMN_MASKS;
  gate_corners(&s->equations, gates->point);
  gate_corners(&s->products, gates->at);
}

stage_result_t bit_stage_pass(bit_stage_t* s, const witness_input_t* input,
                              const commit_seeds_t* seeds, uint8_t bytes[BIT_STAGE_OUT],
                              uint32_t* length) {
  s->stream.out = bytes;
  s->stream.length = 0;
  // The first sweep of the windows is the columns', and each after it folds four times more.
  uint32_t sweep = s->pass / GATE_STAGE_WINDOWS, window = s->pass % GATE_STAGE_WINDOWS;
  if (sweep >= BIT_STAGE_SWEEPS) {
    uint32_t round = BIT_STAGE_STREAMED + s->pass - BIT_STAGE_SWEEPS * GATE_STAGE_WINDOWS;
    uint32_t folded = round - BIT_STAGE_STREAMED;
    uint32_t count = folded < BIT_STAGE_HELD_LOG ? 1u << (BIT_STAGE_HELD_LOG - folded) : 1;
    held_round(s, seeds, round, count);
    if (round == GATE_CUBE_LOG - 1) {
      memcpy(s->claim.weight, s->table.held[0][0], sizeof(s->claim.weight));
    }
  } else {
    if (window == 0) {
      gate_slots_start(&s->slots, &s->equations, &s->products, s->gates->eta);
      s->cursor = 0;
      memset(&s->table, 0, sizeof(s->table));
    }
    if (witness_window_fill(&s->window, input, window * WITNESS_WINDOW_BITS, NULL)) {
      return STAGE_FAILED;
    }
    uint32_t folds = sweep == 0 ? 0 : 4 * (sweep - 1);
    read_slots(s, sweep == 0, folds);
    if (window == GATE_STAGE_WINDOWS - 1 && sweep == 0) {
      send_columns(s, seeds);
    } else if (window == GATE_STAGE_WINDOWS - 1 && folds < BIT_STAGE_STREAMED) {
      table_rounds(s, seeds, folds);
    }
  }
  if (s->stream.bare) {
    return STAGE_FAILED;
  }
  *length = s->stream.length;
  return ++s->pass == BIT_STAGE_PASSES ? STAGE_DONE : STAGE_MORE;
}

void bit_stage_end(bit_stage_t* s, transcript_t* transcript, bit_claim_t* claim) {
  memcpy(transcript, &s->stream.transcript, sizeof(*transcript));
  memcpy(claim, &s->claim, sizeof(*claim));
  explicit_bzero(s, sizeof(*s));
}
