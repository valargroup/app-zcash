#include "prf.h"

#include "cx.h"
#include "os_utils.h"

int prf_expand(const uint8_t key[32], uint8_t domain, const uint8_t* rest, uint32_t length,
               uint8_t out[64]) {
  cx_blake2b_t hash;
  cx_err_t failed =
      cx_blake2b_init2_no_throw(&hash, 512, NULL, 0, (uint8_t*)"Zcash_ExpandSeed", 16);
  failed |= cx_blake2b_update(&hash, key, 32);
  failed |= cx_blake2b_update(&hash, &domain, 1);
  failed |= cx_blake2b_update(&hash, rest, length);
  failed |= cx_blake2b_final(&hash, out);
  explicit_bzero(&hash, sizeof(hash));
  return failed != CX_OK;
}
