#include "witness_bits.h"

#include <string.h>

#include "cell_bits.h"
#include "os_utils.h"

// What a witness's parts go through. witness.c's `put` takes no pointer, so there is one.
static struct {
  hash_bits_put_t put;
  cell_bits_made_t made;
  void* to;
  uint32_t values;  // The public values taken.
  uint32_t bits;    // The hash input bits taken.
  int started;      // Whether the first cell has come.
  uint8_t public_values[CELL_BITS_PUBLIC][32];
  uint8_t input[HASH_BITS_INPUT];
  cell_bits_t cells;
} current;

// Takes the next bytes of a witness, as witness.c's `put`: keeps the public values and the hash
// inputs, hands on the hashes' bits before the first cell, and then each cell's.
static void part(witness_part_t part, const uint8_t* bytes, uint32_t length) {
  if (part == WITNESS_PUBLIC) {
    memcpy(current.public_values[current.values++], bytes, 32);
  } else if (part == WITNESS_BITS) {
    for (uint32_t i = 0; i < length; i++, current.bits++) {
      current.input[current.bits / 8] |= (uint8_t)(bytes[i] << (current.bits % 8));
    }
  } else if (current.put != NULL || current.made != NULL) {
    if (!current.started) {
      current.started = 1;
      if (current.made != NULL) {
        cell_bits_start_values(&current.cells, current.public_values, current.made, current.to);
      } else {
        hash_bits_write(&HASH_SITES, current.input, current.put, current.to);
        cell_bits_start(&current.cells, current.public_values, current.put, current.to);
      }
    }
    cell_bits_cell(&current.cells, bytes);
  }
}

// Runs witness.c for the bits or for the values, and copies the public values out if asked.
// With neither it copies the hashes' inputs to `to`.
static int run(const witness_input_t* input, hash_bits_put_t put, cell_bits_made_t made, void* to,
               uint8_t public_values[CELL_BITS_PUBLIC][32]) {
  memset(&current, 0, sizeof(current));
  current.put = put;
  current.made = made;
  current.to = to;
  int failed = witness_write(input, part);
  if (put != NULL || made != NULL) {
    failed |= cell_bits_end(&current.cells);
  } else {
    memcpy(to, current.input, sizeof(current.input));
  }
  if (public_values != NULL) {
    memcpy(public_values, current.public_values, sizeof(current.public_values));
  }
  explicit_bzero(&current, sizeof(current));
  return failed;
}

int witness_bits_write(const witness_input_t* input, hash_bits_put_t put, void* to) {
  return run(input, put, NULL, to, NULL);
}

int witness_bits_public(const witness_input_t* input, hash_bits_put_t put, void* to,
                        uint8_t public_values[CELL_BITS_PUBLIC][32]) {
  return run(input, put, NULL, to, public_values);
}

int witness_values_write(const witness_input_t* input, cell_bits_made_t made, void* to) {
  return run(input, NULL, made, to, NULL);
}

int witness_bits_hashed(const witness_input_t* input, uint8_t hashed[HASH_BITS_INPUT]) {
  return run(input, NULL, NULL, hashed, NULL);
}
