// How another app has this one make a proof: os_lib_call with "Hinoki binding" and a call_t. The
// call has the form that Ledger's Exchange app gives its own (libargs_t in the SDK).
//
// The Zcash app checks a key switch and has the user approve it first (src/key_switch.rs there).
// The proof is as good as a signature on the SigHash, and this app can't check what the SigHash
// is of, so it has to know that the Zcash app did. No system call says who called. The caller
// shows it with a tag that takes the account's spending key to make. An app that can make one is
// allowed to derive that key, and gains nothing here that it couldn't do itself.
//
// The tag vouches for one key switch, and nothing else in a call is secret. This app wipes its RAM
// before it returns, because the caller gets that RAM back.
//
// While the call lasts, the host talks to this app (session.h).

#ifndef CALL_H
#define CALL_H

#include <stdint.h>

// What Ledger's own apps give as the library call's identifier.
#define CALL_ID 0x100
// Commands, clear of the ones that the Exchange app calls coin apps with. The first only returns:
// the operating system throws at the caller if this app isn't installed. 0x4b530001 and 0x4b530002
// were calls of other forms.
#define CALL_CHECK_PRESENCE 0x4b530000
#define CALL_PROVE_KEY_SWITCH 0x4b530003

// A W375 Bonsai public key: the public seed and the root.
#define BONSAI_PUBLIC_KEY 36

// The key switch to prove: the key whose commitment it registers, and its SigHash.
typedef struct {
  uint8_t public_key[BONSAI_PUBLIC_KEY];
  uint8_t sighash[32];
} key_switch_t;

// A call's tag: the first bytes of PRF^expand of the spending key, this domain and the key switch.
#define CALL_TAG 32
#define CALL_TAG_DOMAIN 0xf2

// What CALL_PROVE_KEY_SWITCH takes, and what it gives back.
typedef struct {
  key_switch_t key_switch;
  uint8_t tag[CALL_TAG];
  // The caller sets 0, and this app 1 once it has made the proof.
  uint32_t result;
} call_parameters_t;

typedef struct {
  uint32_t id;
  uint32_t command;
  uint32_t unused;
  call_parameters_t* parameters;
} call_t;

// Checks a call's tag. Returns 0, or the status to refuse the call with (session.h).
uint16_t call_refused(const key_switch_t* key_switch, const uint8_t tag[CALL_TAG]);

#endif
