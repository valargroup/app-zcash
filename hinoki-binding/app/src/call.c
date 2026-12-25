#include "call.h"

#include "os_utils.h"
#include "prf.h"
#include "session.h"
#include "spending_key.h"

uint16_t call_refused(const key_switch_t* key_switch, const uint8_t tag[CALL_TAG]) {
  uint8_t key[32], own[64];
  uint16_t refused = 0;
  if (spending_key(key) || prf_expand(key, CALL_TAG_DOMAIN, (const uint8_t*)key_switch,
                                      sizeof(*key_switch), own)) {
    refused = FAILED_KEY;
  } else if (os_secure_memcmp(own, tag, CALL_TAG) != 0) {
    refused = REFUSED_CALLER;
  }
  explicit_bzero(key, sizeof(key));
  explicit_bzero(own, sizeof(own));
  return refused;
}
