#include "spending_key.h"

#include "os.h"
#include "os_hdkey.h"

#define HARDENED 0x80000000u

int spending_key(uint8_t key[32]) {
  const uint32_t path[] = {HARDENED | 32, HARDENED | 133, HARDENED | 0};
  return sys_hdkey_derive(HDKEY_DERIVE_MODE_ZIP32_ORCHARD, CX_CURVE_PALLAS, path, 3, key, 32, NULL,
                          0, NULL, 0) != 0;
}
