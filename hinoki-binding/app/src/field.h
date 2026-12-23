// Pallas's base field in the app's own code, for witness.c and cell_bits.c. A value is four 64-bit
// words, lowest first, below the modulus. No branch or address here depends on a value.
//
// The SDK's multiplication takes 3.5 ms a call on a Flex, which a witness made again for each
// pass of a prover cannot pay 346 times.

#ifndef FIELD_H
#define FIELD_H

#include <stdint.h>

// Sets `a` to a + b.
void field_add(uint64_t a[4], const uint64_t b[4]);
// Sets `a` to a - b.
void field_sub(uint64_t a[4], const uint64_t b[4]);
// Sets `a` to a * b.
void field_mul(uint64_t a[4], const uint64_t b[4]);

// Sets `a` to the value of 64 bytes, lowest first, in the field. Its time does not depend on
// the bytes.
void field_from_wide(uint64_t a[4], const uint8_t bytes[64]);

#endif
