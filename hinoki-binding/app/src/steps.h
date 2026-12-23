// The hash circuit's schedule, read from the host a step at a time, as the prover's
// `StepStream`.
//
// The schedule is 422 KB that the host streams. It is public and the same for every proof, so
// the reader hashes what it reads and a caller compares the hash with the one the app holds
// before it uses anything a read gave. A stream that is not the schedule makes the reader
// stop. It never reads outside its own memory.

#ifndef STEPS_H
#define STEPS_H

#include "host_data.h"
#include "transcript.h"

enum {
  STEPS_LENGTH = 421552,  // The schedule's bytes.
  STEPS_BUFFER = 240,     // The bytes of one read.
  STEPS_WIRES = 96,       // The most wires the forms of one step have together.
  STEPS_GATES = 132733,
  STEPS_PRODUCTS = 92947,
  STEPS_DERIVED = 187031,
  STEPS_SLOTS = 163325,
  STEP_GATE = 1,          // A step's kinds: a gate with one form,
  STEP_PRODUCT = 2,       // a gate with a form and two factors,
  STEP_DERIVATION = 3,    // and a derived wire's form.
};

// A wire is a slot's number, or a derived wire's with this bit.
#define STEPS_DERIVED_WIRE 0x80000000u

// A gate or a derivation. A form is a sum of wires and maybe of one.
typedef struct {
  uint32_t kind;
  uint32_t index;    // Its number among the gates, or among the derived wires.
  uint32_t product;  // A product gate's number among those.
  uint32_t output;   // A gate's slot.
  uint32_t base;
  // Each form's count of wires, shifted over whether the form adds one. A gate's own form,
  // then a product gate's left factor and its right.
  uint32_t forms[3];
  uint32_t wires[STEPS_WIRES];  // The forms' wires, one form after the other.
} step_t;

typedef struct {
  const host_data_t* host;
  transcript_t hash;
  uint8_t buffer[STEPS_BUFFER];
  uint32_t at, filled;  // The next byte of the buffer, and how many it holds.
  uint32_t offset;      // The stream's bytes read.
  uint32_t gate, product, derived, last_output;
  uint32_t repeat;      // The copies still to come of a repeat, and whether it alternates.
  uint32_t alternate;
  step_t recent[2];     // The last two steps that were not additions.
  uint32_t current;     // Which of them is the later.
  int failed;
} steps_t;

void steps_start(steps_t* r, const host_data_t* host);

// Reads the next gate or derivation into `*step`, which stays good until the next call.
// Returns its kind, or 0 once the stream has ended or failed.
uint32_t steps_next(steps_t* r, const step_t** step);

// Whether the whole stream was read and is the schedule the app holds the hash of.
int steps_end(steps_t* r);

// The hash of what was read, which `hinoki-probe pin` writes to steps_pin.h.
void steps_hash(steps_t* r, uint8_t hash[32]);

#endif
