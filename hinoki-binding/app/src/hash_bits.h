// The witness bits of the key switch statement's four BLAKE2b hashes, worked out on the device
// from the hashes' inputs.
//
// The prover holds 163,325 bits for the hashes: their inputs, their digests, and for each word
// addition either its sum and operands or its carries. It makes them today by running the
// circuit's schedule, 422 KB that the host streams. This runs BLAKE2b itself instead and writes
// the same bits at the same witness addresses. No branch or address here depends on a secret.
// `hinoki-probe witness` checks what this makes against the prover's own bits.

#ifndef HASH_BITS_H
#define HASH_BITS_H

#include <stdint.h>

enum {
  // The four inputs one after the other, as witness.c writes their bits: the spending key and a
  // domain byte three times, then the commitment's 161 bytes.
  HASH_BITS_INPUT = 3 * 33 + 161,
  // A block's mixes, and the words of a mix that can have bits in the witness.
  HASH_BITS_MIXES = 12 * 8,
  HASH_BITS_WORDS = 10,
};

// Where the hashes' bits are in the witness.
typedef struct {
  // The first address of the bits the word additions take, and of the rest.
  uint32_t start[2];
  // The masks that say which bits of a word are in the witness. The first is 0.
  const uint64_t* masks;
  // For a kind of mix, the mask of each of its words: for each of its two halves the second
  // operand of the first addition, the first, the sum, that addition's carries, and the second
  // addition's carries.
  const uint8_t (*kinds)[HASH_BITS_WORDS];
  // The kind of each mix, a block after the other.
  const uint8_t* mixes;
} hash_sites_t;

// The statement's, from hash_sites.h.
extern const hash_sites_t HASH_SITES;

// Takes the witness's bits from `address` up, `count` of them and at most 64.
typedef void (*hash_bits_put_t)(void* to, uint32_t address, uint64_t bits, uint32_t count);

// Hands every bit of the four hashes of `input` to `put`.
void hash_bits_write(const hash_sites_t* sites, const uint8_t input[HASH_BITS_INPUT],
                     hash_bits_put_t put, void* to);

// Takes the product gates of one addition, the lowest bit first: for each bit of `mask`, a
// gate multiplies that bit of `left` by that bit of `right`. `gate` is the first one's number
// among all the circuit's gates, and the rest follow it.
typedef void (*hash_products_put_t)(void* to, uint32_t gate, uint64_t left, uint64_t right,
                                    uint64_t mask);

// Hands the operands of every product gate of the hashes' circuit to `put`, in the gates'
// order. A gate makes one carry of an addition the circuit checks bit by bit.
void hash_products_write(const hash_sites_t* sites, const uint8_t input[HASH_BITS_INPUT],
                         hash_products_put_t put, void* to);

#endif
