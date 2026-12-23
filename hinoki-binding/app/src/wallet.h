// The wallet's side of a run: its request, checked by the wallet module (wallet/) and approved on
// the screen, and what the prover then proves.

#ifndef WALLET_H
#define WALLET_H

#include <stdint.h>

#include "witness.h"

// What wallet_answer returns: the wallet module's own results.
enum { WALLET_REFUSED = 0, WALLET_PROVE = 1, WALLET_PAIRED = 2 };

// Reads the wallet's request, checks it, asks the user, and sends the response or the refusal,
// unless there is a key switch to prove first.
uint32_t wallet_answer(void);

// Fills in what the witness is made from: the device's spending key, its Bonsai public key and the
// SigHash of the key switch the user approved. Returns 0, or 1 when deriving the key failed.
int wallet_statement(witness_input_t* input);

#endif
