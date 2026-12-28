// The integer checks of the opening's first reduction, and the leaves of the product trees
// that prove them, for a prover that keeps nothing on its host.
//
// The reduction announces each column's two integer row folds under a pad, then proves five
// integer equations over the pads' bits: the Pallas bridge modulo three primes the transcript
// draws, and the 64-bit field's equation in each of its two coordinates. Each fold and each
// equation becomes a tree of factors, one a pad bit, whose product the next step proves.
//
// halo2's prover lists every factor, megabytes of them. Here a factor is worked out from its place
// in its tree whenever a pass reads it, and the pads come from their seed.

#ifndef BITZ_CHECKS_H
#define BITZ_CHECKS_H

#include "bit_stage.h"
#include "exchange.h"

enum {
  BITZ_COLUMNS = 16,              // The witness's columns that hold bits.
  BITZ_FOLDS = 2 * BITZ_COLUMNS,  // A fold for each column and coordinate.
  BITZ_FOLD_BITS = 78,            // A fold is a sum of 2^14 values below 2^64.
  BITZ_PRIMES = 3,
  BITZ_CHECKS = BITZ_PRIMES + 2,  // The equations: one a prime, one a coordinate.
  BITZ_QUOTIENT_BITS = 24,
  BITZ_QUOTIENT_BYTES = 3,
  // Where the pads' bits are, counted from the first: a word for each fold, then
  BITZ_PAD_COLUMNS = BITZ_FOLDS * 128,                           // a column's pad in 64 bits,
  BITZ_PAD_ROUNDS = (COMMIT_ROUNDS - COMMIT_TAIL) * 128,         // two words for each round,
  BITZ_PAD_PALLAS = (COMMIT_PALLAS - COMMIT_TAIL) * 128,         // the Pallas pads,
  BITZ_PAD_QUOTIENTS = BITZ_PAD_PALLAS + COMMIT_PALLAS_COUNT * 256,  // and 64 bits a quotient.
  BITZ_PAD_BITS = (COMMIT_MASKS - COMMIT_TAIL) * 128,
  // The bridge's terms: a bit of a column's pad or of a Pallas pad.
  BITZ_BRIDGE_TERMS = BIT_COLUMNS * GATE_COLUMN_BITS_MAX + COMMIT_PALLAS_COUNT * 256,
  // A prime's tree: a constant, the bridge's terms, and the bits of two quotients.
  BITZ_PRIME_LEAVES = 1 + BITZ_BRIDGE_TERMS + 2 * BITZ_QUOTIENT_BITS,
  // A coordinate's tree: a constant, the bits of the folds' pads, of the rounds' and of the
  // columns', and the bits of a quotient.
  BITZ_SMALL_TERMS = BITZ_FOLDS * BITZ_FOLD_BITS + COMMIT_ROUND_COUNT * 128 +
                     BIT_COLUMNS * GATE_COLUMN_BITS_MAX,
  BITZ_SMALL_LEAVES = 1 + BITZ_SMALL_TERMS + BITZ_QUOTIENT_BITS,
  // The trees: the checks' first, then the folds'.
  BITZ_TREES = BITZ_CHECKS + BITZ_FOLDS,
  BITZ_CHECKS_OUT = (1 + BITZ_CHECKS) * BITZ_QUOTIENT_BYTES,
};

// A prime the transcript drew, with what its residues take.
typedef struct {
  uint64_t modulus;
  uint64_t inverse;    // Minus its inverse modulo 2^64.
  uint64_t powers[3];  // 2^128, 2^192 and 2^256 modulo it.
  uint64_t pallas;     // Pallas's modulus modulo it.
} bitz_prime_t;

// What the checks announce, all in the proof.
typedef struct {
  uint64_t folds[BITZ_FOLDS][2];  // Each masked fold: its low word, then 14 bits.
  uint32_t bridge;                // The bridge's masked quotient.
  uint32_t quotients[BITZ_CHECKS];
  bitz_prime_t primes[BITZ_PRIMES];
  gf_t constants[BITZ_CHECKS];  // Each check's first leaf.
} bitz_checks_t;

// The pads and what the leaves over them take, made again for each pass that reads leaves.
// The pads are secret.
typedef struct {
  uint64_t pads[BITZ_PAD_BITS / 64];
  uint64_t pallas[COMMIT_PALLAS_COUNT][4];  // Minus each Pallas pad's weight, times 2^256.
  uint64_t columns[BITZ_COLUMNS][2];        // A fold's weight in the 64-bit field's equation.
  // The product of the bit sumcheck's points after each, and last of them all.
  uint64_t tails[GATE_CUBE_LOG + 1][2];
} bitz_pads_t;

// Makes the pads from their seeds, and the weights from the two sumchecks' claims.
void bitz_pads_fill(bitz_pads_t* p, const commit_seeds_t* seeds, const gate_claim_t* gates,
                    const bit_claim_t* bits);

// Pad bit `at`, counted from the first.
static inline uint64_t bitz_pad_bit(const bitz_pads_t* p, uint32_t at) {
  return p->pads[at / 64] >> (at % 64) & 1;
}

// Runs the checks once `c->folds` holds the masked folds, which the stream has taken: writes
// the six masked quotients, BITZ_CHECKS_OUT bytes, and sets the rest of `c`. Returns 0, or 1
// when an equation does not hold or a term's coefficient is zero, about once in 2^57 runs. A
// caller then starts over from new seeds.
int bitz_checks_run(bitz_checks_t* c, const bitz_pads_t* p, const commit_seeds_t* seeds,
                    const gate_claim_t* gates, const bit_claim_t* bits, exchange_t* stream);

// The leaves of tree `tree`.
static inline uint32_t bitz_leaves(uint32_t tree) {
  return tree < BITZ_PRIMES   ? BITZ_PRIME_LEAVES
         : tree < BITZ_CHECKS ? BITZ_SMALL_LEAVES
                              : BITZ_FOLD_BITS;
}

// A walk along a tree's leaves. Most of a check's terms are the bits of pads, and along a pad
// each term's coefficient is twice the one before it, less a modulus or two. So when a walk
// takes the leaf after its last one, the generator's power is the last one squared, times a
// power that stands for what was taken off. Over a fold's pad or a column's a term has a sign,
// from the bit under the pad as announced, so there the walk doubles a term and minus it. All
// public.
typedef struct {
  uint32_t tree;
  int powers;         // Whether the walk keeps `power`.
  uint32_t next;      // The term after the last one taken, and its pad bit.
  uint32_t at;
  uint32_t sign;      // The announced bit under the pad bit that the doubling started at.
  // The last term with the sign that bit gave, and then with the other:
  uint64_t pallas[2][4];  // its coefficient in Pallas's field, for a prime's check,
  uint64_t term[2];       // and in the check's own,
  gf_t power[2];          // and the generator to that.
  // The generator to minus the check's modulus as often as the second index says. With the first
  // set, times the generator to what Pallas's modulus lacks to a multiple of the check's.
  gf_t less[2][3];
} bitz_walk_t;

// Starts a walk along tree `tree`. Without `powers` it only gives bitz_nodes the coefficients.
void bitz_walk_start(bitz_walk_t* w, const bitz_checks_t* c, uint32_t tree, int powers);

// What leaf `index` of the walk's tree is where its pad bit is set, and that bit in `at`, counted
// from the pads' first. Where the bit is clear the leaf is one. A check's first leaf follows
// no bit: it is what this returns, and `at` is then BITZ_PAD_BITS. Both are public.
gf_t bitz_leaf_image(bitz_walk_t* w, const bitz_checks_t* c, const bitz_pads_t* p,
                     const bit_claim_t* bits, uint32_t index, uint32_t* at);

// Adds `value` to a sum of two words where `bit` is one, with no branch on it.
static inline void bitz_sum_add(uint64_t sum[2], uint64_t value, uint64_t bit) {
  value &= 0 - bit;
  sum[0] += value;
  sum[1] += sum[0] < value;
}

// The most nodes bitz_nodes makes at once.
enum { BITZ_SPAN = 32 };

// Sets `products` to the products of the walk's tree's leaves from `first` on, each `step` after
// the one before, and the same for the `nodes - 1` leaves after `first`. No branch or address
// follows a pad's bit.
void bitz_nodes(bitz_walk_t* w, const bitz_checks_t* c, const bitz_pads_t* p,
                const bit_claim_t* bits, uint32_t first, uint32_t nodes, uint32_t step,
                gf_t products[BITZ_SPAN]);

// The weights of the bit sumcheck's point over a row's bits 0 to 4, 5 to 9 and 10 to 13, as
// halo2's `eq_table`. A row's weight is the product of an entry of each.
enum { BITZ_ROW_TABLES = 32 + 32 + 16 };
void bitz_rows_fill(uint64_t rows[BITZ_ROW_TABLES][2], const bit_claim_t* bits);

// The weight of a row at the bit sumcheck's point. A witness bit in the row counts this much
// in its column's two folds, and the row's leaves are the generator to its two coordinates.
void bitz_row_weight(const uint64_t rows[BITZ_ROW_TABLES][2], uint32_t row, uint64_t weight[2]);

#endif
