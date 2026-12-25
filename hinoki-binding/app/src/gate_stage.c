#include "gate_stage.h"

#include <string.h>

#include "field.h"
#include "gate_program.h"
#include "os_utils.h"

_Static_assert(GATE_REGISTERS <= GATE_STAGE_REGISTERS, "gate_stage.h holds too few values");
_Static_assert(GATE_STAGE_MESSAGES + 6 == COMMIT_PALLAS_COUNT, "the commitment's Pallas pads");

enum {
  STREAMED = GATE_LOG - GATE_STAGE_HELD_LOG,  // The rounds before the sums are held.
  // The pads after the messages': the last product's two masks and their product, and three
  // more that check it.
  PRODUCT = GATE_STAGE_MESSAGES,
  // Where the proof holds the values that are not messages.
  MASKED = (1 + 2 * GATE_LOG + 2) * 32 + GATE_LOG * 8,
};

// Writes a value to the proof and the transcript.
static void send(gate_stage_t* s, const uint64_t value[4]) {
  memcpy(s->proof + s->written, value, 32);
  s->written += 32;
  transcript_absorb(&s->transcript, value, 32);
}

// Sends `masked`, a secret under a pad. `again` is the same, made a second time. As
// exchange_confirm does, this compares it with what was written, clears that if they differ, and
// sets `bare`.
static void send_checked(gate_stage_t* s, const uint64_t masked[4], const uint64_t again[4]) {
  uint8_t* wrote = s->proof + s->written;
  send(s, masked);
  if (os_secure_memcmp(wrote, again, 32) != 0) {
    explicit_bzero(wrote, 32);
    s->bare = 1;
  }
}

// Sends `clear` under Pallas pad `index`, which has to be the next that hides a value.
static void send_masked(gate_stage_t* s, const commit_seeds_t* seeds, uint32_t index,
                        const uint64_t clear[4]) {
  uint64_t masked[4], again[4];
  commit_pallas_pad(seeds, index, masked);
  field_add(masked, clear);
  commit_pallas_pad(seeds, s->masked++, again);
  field_add(again, clear);
  send_checked(s, masked, again);
}

// Writes a round's proof of work and draws the challenge after it, scaled.
static void challenge(gate_stage_t* s, uint64_t at[4]) {
  uint64_t nonce = transcript_work(&s->transcript);
  memcpy(s->proof + s->written, &nonce, sizeof(nonce));
  s->written += sizeof(nonce);
  transcript_field(&s->transcript, at);
  gate_scaled(at);
}

// Starts the transcript and the first message, once the witness has given the public values.
static void begin(gate_stage_t* s, const commit_seeds_t* seeds,
                  const uint8_t public_values[CELL_BITS_PUBLIC][32]) {
  static const char BINARY[] = "masked binary reduction v1";
  static const char TAG[] = "Halo2 BitZ masked Akita bridge v1";
  static const char STAGE[] = "masked Pallas circuit reduction v2";
  transcript_t* t = &s->transcript;
  gate_head(t, public_values);
  transcript_absorb(t, s->root, sizeof(s->root));
  transcript_absorb(t, COMMIT_FRAME, sizeof(COMMIT_FRAME));
  transcript_absorb(t, BINARY, sizeof(BINARY) - 1);
  transcript_absorb(t, seeds->mixer, sizeof(seeds->mixer));
  transcript_absorb(t, s->values, sizeof(s->values));
  transcript_absorb(t, TAG, sizeof(TAG) - 1);
  s->nonce = transcript_work(t);
  for (uint32_t i = 0; i < GATE_LOG; i++) {
    transcript_field(t, s->claim.point[i]);
    gate_scaled(s->claim.point[i]);
  }
  transcript_absorb(t, STAGE, sizeof(STAGE) - 1);
  gate_corners(&s->equations, s->claim.point);
  gate_constant(&s->equations, public_values, s->constant);
  gate_slots_start(&s->slots, &s->equations, NULL, NULL);
}

// Adds a window's slots to the first message's sum, and sends the message after the last.
static int read_window(gate_stage_t* s, const witness_input_t* input,
                       const commit_seeds_t* seeds) {
  uint8_t public_values[CELL_BITS_PUBLIC][32];
  uint64_t value[4], weight[4];
  uint32_t start = s->pass * WITNESS_WINDOW_BITS;
  int failed = witness_window_fill(&s->work.window, input, start, public_values);
  if (s->pass == 0) {
    begin(s, seeds, public_values);
  }
  while (s->slots.address < start + WITNESS_WINDOW_BITS) {
    witness_window_value(&s->work.window, s->slots.address, s->slots.width, value);
    gate_slots_weight(&s->slots, weight);
    field_product(value, weight);
    field_add(s->sum, value);
  }
  if (s->pass == GATE_STAGE_WINDOWS - 1) {
    send_masked(s, seeds, 0, s->sum);
  }
  explicit_bzero(value, sizeof(value));
  return failed;
}

// Adds a pair of entries of the two tables to a round's message: the product of the first
// entries, and the product of the entries' differences.
static void add_pair(uint64_t sums[2][4], const uint64_t first[2][4], const uint64_t a[4],
                     const uint64_t b[4]) {
  uint64_t left[4], right[4];
  memcpy(left, first[0], sizeof(left));
  field_product(left, first[1]);
  field_add(sums[0], left);
  memcpy(left, a, sizeof(left));
  field_sub(left, first[0]);
  memcpy(right, b, sizeof(right));
  field_sub(right, first[1]);
  field_product(left, right);
  field_add(sums[1], left);
  explicit_bzero(left, sizeof(left));
  explicit_bzero(right, sizeof(right));
}

// Sets `second` to first + at * (second - first), as the prover's `fold`.
static void fold(uint64_t second[4], const uint64_t first[4], const uint64_t at[4]) {
  field_sub(second, first);
  field_product(second, at);
  field_add(second, first);
}

// Takes the next entry of the two tables, scaled: folds it with the entries waiting, and adds
// what comes out to the round's message or holds it.
static void push(gate_stage_t* s, uint64_t a[4], uint64_t b[4]) {
  uint32_t index = s->work.rounds.products++;
  uint64_t (*waiting)[2][4] = s->work.rounds.waiting;
  uint32_t level = 0;
  for (; level < s->work.rounds.folds; level++, index >>= 1) {
    if ((index & 1) == 0) {
      break;
    }
    fold(a, waiting[level][0], s->claim.at[level]);
    fold(b, waiting[level][1], s->claim.at[level]);
  }
  if (level == s->work.rounds.folds && level == STREAMED) {
    memcpy(s->work.rounds.held[0][index], a, 4 * sizeof(uint64_t));
    memcpy(s->work.rounds.held[1][index], b, 4 * sizeof(uint64_t));
  } else if (level == s->work.rounds.folds && (index & 1) != 0) {
    add_pair(s->work.rounds.sums, waiting[level], a, b);
  } else {
    memcpy(waiting[level][0], a, 4 * sizeof(uint64_t));
    memcpy(waiting[level][1], b, 4 * sizeof(uint64_t));
  }
}

// Sets `sum` to the next sum of held values the program names, scaled.
static void sum_of(gate_stage_t* s, uint32_t terms, uint64_t sum[4]) {
  memset(sum, 0, 4 * sizeof(uint64_t));
  for (; terms > 0; terms--) {
    uint32_t term = GATE_PROGRAM[s->work.rounds.at++];
    if (term >> 7) {
      field_sub(sum, s->work.rounds.registers[term & 31]);
    } else {
      field_add(sum, s->work.rounds.registers[term & 31]);
    }
  }
  gate_scaled(sum);
}

// A `cell_bits_made_t` for the rounds: holds a value the products read, and folds in the
// products whose values are all there. Nothing here branches on a value.
static void made(void* to, const uint64_t value[4]) {
  gate_stage_t* s = to;
  uint64_t a[4], b[4], weight[4];
  if (s->work.rounds.skip > 0) {
    s->work.rounds.skip--;
    return;
  }
  uint32_t step = GATE_PROGRAM[s->work.rounds.at++];
  if (step >> 7) {
    s->work.rounds.skip = step & 127;
    return;
  }
  if ((step & 31) < GATE_STAGE_REGISTERS) {
    memcpy(s->work.rounds.registers[step & 31], value, 4 * sizeof(uint64_t));
  }
  uint32_t count = step >> 5;
  if (count == 3) {
    count = GATE_PROGRAM[s->work.rounds.at++];
  }
  for (; count > 0; count--) {
    uint32_t shape = GATE_PROGRAM[s->work.rounds.at++];
    sum_of(s, (shape & 3) + 1, a);
    sum_of(s, (shape >> 2 & 3) + 1, b);
    gate_product_weight(&s->equations, s->work.rounds.products, weight);
    field_product(b, weight);
    push(s, a, b);
  }
  explicit_bzero(a, sizeof(a));
  explicit_bzero(b, sizeof(b));
}

// Sends a round's message, whose sums are scaled, and draws the round's challenge.
static void end_round(gate_stage_t* s, const commit_seeds_t* seeds, uint32_t round) {
  for (uint32_t i = 0; i < 2; i++) {
    gate_plain(s->work.rounds.sums[i]);
    send_masked(s, seeds, 1 + 2 * round + i, s->work.rounds.sums[i]);
  }
  challenge(s, s->claim.at[round]);
  memset(s->work.rounds.sums, 0, sizeof(s->work.rounds.sums));
}

// Reads the value at `offset` of the proof's bytes, scaled.
static void sent(const gate_stage_t* s, uint32_t offset, uint64_t value[4]) {
  memcpy(value, s->proof + offset, 32);
  gate_scaled(value);
}

// Adds `value` times `weight` to `sum`, or takes it away.
static void add_scaled(uint64_t sum[4], const uint64_t value[4], const uint64_t weight[4],
                       int minus) {
  uint64_t term[4];
  memcpy(term, value, sizeof(term));
  field_product(term, weight);
  if (minus) {
    field_sub(sum, term);
  } else {
    field_add(sum, term);
  }
}

// Works out the claim the verifier is left with, as the prover's `Exchange` does from the
// messages: every check the verifier makes, each under a power of `mix`, added to the first
// message's sum and the products' two sums under `eta`. `tau` is the challenge that checks the
// last product. All scaled.
// Kept out of the pass's frame: its tables are 2 KB, and the witness is not made under them.
static __attribute__((noinline)) void claim(gate_stage_t* s, const uint64_t tau[4],
                                            const uint64_t mix[4]) {
  // A value the verifier knows and a weight for each pad: `rounds` is the sumcheck's claim,
  // and `sum` the claim left.
  uint64_t rounds[1 + COMMIT_PALLAS_COUNT][4] = {{0}}, sum[1 + COMMIT_PALLAS_COUNT][4] = {{0}};
  uint64_t one[4], weight[4], message[4], x[4], y[4], d[4], e[4], power[4];
  uint64_t (*pads)[4] = sum + 1;
  memcpy(one, FIELD_SQUARE, sizeof(one));
  gate_plain(one);

  // The rounds: the equations' constant and the first message's sum, taken away.
  sent(s, 0, message);
  memcpy(weight, s->constant, sizeof(weight));
  gate_scaled(weight);
  field_sub(rounds[0], weight);
  field_sub(rounds[0], message);
  field_add(rounds[1], one);
  for (uint32_t round = 0; round < GATE_LOG; round++) {
    const uint64_t* at = s->claim.at[round];
    for (uint32_t i = 0; i <= 2 * round + 1; i++) {
      field_product(rounds[i], at);
    }
    for (uint32_t i = 0; i < 2; i++) {
      // The constant under 1 - 2 at, and the square's weight under at^2 - at.
      memcpy(weight, at, sizeof(weight));
      if (i == 0) {
        field_add(weight, at);
        field_sub(weight, one);
      } else {
        field_sub(weight, one);
        field_product(weight, at);
      }
      sent(s, 32 + round * (64 + 8) + 32 * i, message);
      add_scaled(rounds[0], message, weight, i == 0);
      // The message is its sum and a pad, so the pad comes off.
      if (i == 0) {
        field_add(rounds[2 + 2 * round + i], weight);
      } else {
        field_sub(rounds[2 + 2 * round + i], weight);
      }
    }
  }

  // The first message's sum, and the products' two sums under eta and its square.
  sent(s, 0, sum[0]);
  field_sub(pads[0], one);
  memcpy(power, s->claim.eta, sizeof(power));
  for (uint32_t i = 0; i < 2; i++) {
    sent(s, MASKED - 64 + 32 * i, message);
    add_scaled(sum[0], message, power, 0);
    field_sub(pads[GATE_STAGE_MESSAGES - 2 + i], power);
    field_product(power, s->claim.eta);
  }

  sent(s, MASKED, x);
  sent(s, MASKED + 32, y);
  sent(s, MASKED + 64, d);
  sent(s, MASKED + 96, e);
  // The two masked sums are the sums under the product's masks.
  memcpy(power, mix, sizeof(power));
  for (uint32_t i = 0; i < 2; i++) {
    sent(s, MASKED - 64 + 32 * i, message);
    field_sub(i == 0 ? x : y, message);
    add_scaled(sum[0], i == 0 ? x : y, power, 0);
    field_add(i == 0 ? x : y, message);
    field_sub(pads[PRODUCT + i], power);
    field_add(pads[GATE_STAGE_MESSAGES - 2 + i], power);
    field_product(power, mix);
  }
  // The second three of pads are the first's errors: d and e are differences of masks.
  add_scaled(sum[0], d, power, 0);
  field_sub(pads[PRODUCT], power);
  add_scaled(pads[PRODUCT + 3], tau, power, 0);
  field_product(power, mix);
  add_scaled(sum[0], e, power, 0);
  field_sub(pads[PRODUCT + 1], power);
  field_add(pads[PRODUCT + 4], power);
  field_product(power, mix);
  // And d * e is the difference of the masks' products, with the cross terms.
  memcpy(weight, d, sizeof(weight));
  field_product(weight, e);
  add_scaled(sum[0], weight, power, 0);
  field_sub(pads[PRODUCT + 2], power);
  add_scaled(pads[PRODUCT + 5], tau, power, 0);
  memcpy(weight, tau, sizeof(weight));
  field_product(weight, e);
  add_scaled(pads[PRODUCT + 3], weight, power, 0);
  add_scaled(pads[PRODUCT + 4], d, power, 0);
  field_product(power, mix);
  // The product of the masked sums, less the masks' parts, is the rounds' claim.
  memcpy(weight, x, sizeof(weight));
  field_product(weight, y);
  add_scaled(sum[0], weight, power, 0);
  add_scaled(pads[PRODUCT], y, power, 1);
  add_scaled(pads[PRODUCT + 1], x, power, 1);
  field_add(pads[PRODUCT + 2], power);
  for (uint32_t i = 0; i < 1 + COMMIT_PALLAS_COUNT; i++) {
    add_scaled(sum[i], rounds[i], power, 1);
  }

  gate_plain(sum[0]);
  memcpy(s->claim.announced, sum[0], sizeof(sum[0]));
  for (uint32_t i = 0; i < COMMIT_PALLAS_COUNT; i++) {
    gate_plain(pads[i]);
    memcpy(s->claim.weights[i], pads[i], sizeof(pads[i]));
  }
}

// Runs the rounds on the held sums, and sends what closes the stage: the two sums left, each
// under its mask and under the last product's, and that product's check.
static void finish(gate_stage_t* s, const commit_seeds_t* seeds) {
  uint64_t (*held)[1 << GATE_STAGE_HELD_LOG][4] = s->work.rounds.held;
  uint64_t tau[4], mix[4], pad[2][4], other[4];
  for (uint32_t round = STREAMED; round < GATE_LOG; round++) {
    uint32_t pairs = 1u << (GATE_LOG - 1 - round);
    for (uint32_t i = 0; i < pairs; i++) {
      uint64_t first[2][4];
      memcpy(first[0], held[0][2 * i], sizeof(first[0]));
      memcpy(first[1], held[1][2 * i], sizeof(first[1]));
      add_pair(s->work.rounds.sums, first, held[0][2 * i + 1], held[1][2 * i + 1]);
      explicit_bzero(first, sizeof(first));
    }
    end_round(s, seeds, round);
    for (uint32_t i = 0; i < pairs; i++) {
      for (uint32_t table = 0; table < 2; table++) {
        fold(held[table][2 * i + 1], held[table][2 * i], s->claim.at[round]);
        memcpy(held[table][i], held[table][2 * i + 1], 4 * sizeof(uint64_t));
      }
    }
  }
  gate_plain(held[0][0]);
  gate_plain(held[1][0]);
  for (uint32_t i = 0; i < 2; i++) {
    send_masked(s, seeds, GATE_STAGE_MESSAGES - 2 + i, held[i][0]);
  }
  for (uint32_t i = 0; i < 2; i++) {
    send_masked(s, seeds, PRODUCT + i, held[i][0]);
  }
  // The check's challenge comes after both threes of pads are committed.
  transcript_field(&s->transcript, tau);
  for (uint32_t i = 0; i < 2; i++) {
    commit_pallas_pad(seeds, PRODUCT + 3, other);
    field_mul(other, tau);
    commit_pallas_pad(seeds, PRODUCT, pad[i]);
    field_sub(pad[i], other);
  }
  send_checked(s, pad[0], pad[1]);
  for (uint32_t i = 0; i < 2; i++) {
    commit_pallas_pad(seeds, PRODUCT + 4, other);
    commit_pallas_pad(seeds, PRODUCT + 1, pad[i]);
    field_sub(pad[i], other);
  }
  send_checked(s, pad[0], pad[1]);
  challenge(s, s->claim.eta);
  challenge(s, mix);
  gate_scaled(tau);
  claim(s, tau, mix);
  explicit_bzero(pad, sizeof(pad));
  explicit_bzero(other, sizeof(other));
}

// Makes the witness's values again and folds the products' sums as many times as rounds are
// done: for a round's message, or to hold what is left and finish.
static int fold_products(gate_stage_t* s, const witness_input_t* input,
                         const commit_seeds_t* seeds) {
  uint64_t zero[2][4];
  uint32_t round = s->pass - GATE_STAGE_WINDOWS;
  // All but the held sums, which are the last of the pass's state.
  memset(&s->work.rounds, 0, sizeof(s->work.rounds) - sizeof(s->work.rounds.held));
  s->work.rounds.folds = round;
  int failed = witness_values_write(input, made, s);
  failed |= s->work.rounds.at != sizeof(GATE_PROGRAM);
  // The tables end in zeros.
  while (s->work.rounds.products < 1 << GATE_LOG) {
    memset(zero, 0, sizeof(zero));
    push(s, zero[0], zero[1]);
  }
  if (round < STREAMED) {
    end_round(s, seeds, round);
  } else {
    finish(s, seeds);
  }
  return failed;
}

void gate_stage_start(gate_stage_t* s, const uint8_t root[32], const uint8_t values[32]) {
  memset(s, 0, sizeof(*s));
  memcpy(s->root, root, sizeof(s->root));
  memcpy(s->values, values, sizeof(s->values));
}

gate_stage_result_t gate_stage_pass(gate_stage_t* s, const witness_input_t* input,
                                    const commit_seeds_t* seeds) {
  int failed = s->pass < GATE_STAGE_WINDOWS ? read_window(s, input, seeds)
                                            : fold_products(s, input, seeds);
  if (failed || s->bare) {
    return GATE_STAGE_FAILED;
  }
  return ++s->pass == GATE_STAGE_PASSES ? GATE_STAGE_DONE : GATE_STAGE_MORE;
}

void gate_stage_end(gate_stage_t* s, transcript_t* transcript, uint64_t* nonce,
                    uint8_t proof[GATE_STAGE_PROOF], gate_claim_t* claim) {
  memcpy(transcript, &s->transcript, sizeof(*transcript));
  *nonce = s->nonce;
  if (proof != NULL) {
    memcpy(proof, s->proof, GATE_STAGE_PROOF);
  }
  memcpy(claim, &s->claim, sizeof(*claim));
  explicit_bzero(s, sizeof(*s));
}
