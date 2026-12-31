// The key a proof is for.

#ifndef SPENDING_KEY_H
#define SPENDING_KEY_H

#include <stdint.h>

// Derives Orchard's spending key of account 0 from the device's seed, as a Keystone does (ZIP 32,
// m/32'/133'/0'). Returns 0, or 1 when the operating system refuses.
int spending_key(uint8_t key[32]);

#endif
