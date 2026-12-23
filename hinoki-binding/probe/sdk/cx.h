// The few calls app/src/witness.c and cell_bits.c take from Ledger's SDK, for running them off a
// device. They are defined in ../src/sdk.rs.

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CX_OK 0
#define CX_CURVE_PALLAS 0

typedef uint32_t cx_err_t;
typedef int cx_curve_t;
// The bytes hashed so far.
typedef struct {
  uint8_t bytes[256];
  size_t length;
} cx_blake2b_t;

cx_err_t cx_blake2b_init2_no_throw(cx_blake2b_t* hash, size_t out_bits, uint8_t* salt,
                                   size_t salt_len, uint8_t* perso, size_t perso_len);
cx_err_t cx_blake2b_update(cx_blake2b_t* hash, const uint8_t* data, size_t len);
cx_err_t cx_blake2b_final(cx_blake2b_t* hash, uint8_t* digest);
cx_err_t cx_ecfp_scalar_mult_no_throw(cx_curve_t curve, uint8_t* point, const uint8_t* scalar,
                                      size_t scalar_len);
cx_err_t cx_math_invprimem_no_throw(uint8_t* r, const uint8_t* a, const uint8_t* m, size_t len);
cx_err_t cx_math_multm_no_throw(uint8_t* r, const uint8_t* a, const uint8_t* b, const uint8_t* m,
                                size_t len);
