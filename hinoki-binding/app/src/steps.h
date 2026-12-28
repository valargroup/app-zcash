// The hash circuit's schedule, read from the host a step at a time. probe/halo2.patch writes the
// stream and describes its format.
//
// The schedule is 293 KB that the host streams. It is public and the same for every proof, so
// the reader hashes what it reads and a caller compares the hash with the one the app holds
// before it uses anything a read gave. A stream that is not the schedule makes the reader
// stop. It never reads outside its own memory.

#ifndef STEPS_H
#define STEPS_H

#include "host_data.h"
#include "schedule.h"
#include "transcript.h"

enum {
  STEPS_WIRES = 96,     // The most wires the forms of one step have together.
  STEP_GATE = 1,        // A step's kinds: a gate with one form,
  STEP_PRODUCT = 2,     // a gate with a form and two factors,
  STEP_DERIVATION = 3,  // and a derived wire's form.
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
  uint8_t buffer[HOST_BUFFER];
  uint32_t at, filled;  // The next byte of the buffer, and how many it holds.
  uint32_t offset;      // The stream's bytes read.
  uint32_t gate, product, derived, last_output;
  uint32_t repeat;      // The copies still to come of a repeat, whether it alternates,
  uint32_t alternate;
  uint32_t march;       // and whether all its wires move as one.
  // The two steps a repeat can copy: the last one that was not an addition, and the one before it
  // or that it alternates with. A copy takes its original's place, and a new step the older one's.
  step_t recent[2];
  uint32_t current;     // Which of them is the last.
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
