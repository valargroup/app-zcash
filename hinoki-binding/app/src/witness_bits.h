// The whole witness as runs of bits, or as the values behind them: what witness.c writes, through
// hash_bits.c and cell_bits.c.

#ifndef WITNESS_BITS_H
#define WITNESS_BITS_H

#include "cell_bits.h"
#include "witness.h"

// Hands every run of the witness's bits for `input` to `put`. Returns 0, or 1 when a
// cryptographic call failed or the cells were not the statement's.
int witness_bits_write(const witness_input_t* input, hash_bits_put_t put, void* to);

// The same, and copies out the statement's public values, which witness.c makes on its way.
int witness_bits_public(const witness_input_t* input, hash_bits_put_t put, void* to,
                        uint8_t public_values[CELL_BITS_PUBLIC][32]);

// Hands `made` every value cell_bits.c makes for `input`, in its program's order, and none of
// the hashes' bits. Returns as witness_bits_write.
int witness_values_write(const witness_input_t* input, cell_bits_made_t made, void* to);

// Writes only the bytes that the statement's four hashes take for `input`, as hash_bits.h has
// them. Returns as witness_bits_write.
int witness_bits_hashed(const witness_input_t* input, uint8_t hashed[HASH_BITS_INPUT]);

#endif
