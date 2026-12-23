// The whole witness as runs of bits: what witness.c writes, through hash_bits.c and cell_bits.c.

#ifndef WITNESS_BITS_H
#define WITNESS_BITS_H

#include "hash_bits.h"
#include "witness.h"

// Hands every run of the witness's bits for `input` to `put`. Returns 0, or 1 when a
// cryptographic call failed or the cells were not the statement's.
int witness_bits_write(const witness_input_t* input, hash_bits_put_t put, void* to);

#endif
