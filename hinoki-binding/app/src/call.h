// How another app has this one make a proof: os_lib_call with "Hinoki binding" and a call_t.
//
// The Zcash app checks a key switch and has the user approve it first (src/key_switch.rs there).
// Nothing in a call is secret, since this app derives the spending key itself. It can't tell which
// app called it, so it asks the user once more. It wipes its RAM before it returns, because the
// caller gets that RAM back.
//
// While the call lasts, the host talks to this app (session.h).

#ifndef CALL_H
#define CALL_H

#include <stdint.h>

// What Ledger's own apps give as the library call's identifier.
#define CALL_ID 0x100
// Clear of the commands that the Exchange app calls coin apps with.
#define CALL_PROVE_KEY_SWITCH 0x4b530001

// A W375 Bonsai public key: the public seed and the root.
#define BONSAI_PUBLIC_KEY 36

// The key switch to prove: the key whose commitment it registers, and its SigHash.
typedef struct {
  uint8_t public_key[BONSAI_PUBLIC_KEY];
  uint8_t sighash[32];
} key_switch_t;

typedef struct {
  uint32_t id;
  uint32_t command;
  const key_switch_t* key_switch;
} call_t;

#endif
