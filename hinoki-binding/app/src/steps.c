#include "steps.h"

#include <string.h>

#include "steps_pin.h"

// The low bits of a record's first number that are not a step's kind. See the stream's format
// in halo2's compact.rs.
enum { ADDITION = 3, REPEAT = 7 };

void steps_start(steps_t* r, const host_data_t* host) {
  memset(r, 0, sizeof(*r));
  r->host = host;
  transcript_start(&r->hash, "Hinoki key switch schedule v1");
  transcript_absorb_open(&r->hash, STEPS_LENGTH);
}

// The stream's next byte, or 0 once it has ended or failed.
static uint32_t byte(steps_t* r) {
  if (r->at == r->filled) {
    uint32_t length = host_read_length(r->host, STEPS_LENGTH - r->offset);
    if (r->failed || length == 0 ||
        r->host->read(r->host->to, HOST_STEPS, r->offset, r->buffer, length) != 0) {
      r->failed = 1;
      return 0;
    }
    transcript_absorb_part(&r->hash, r->buffer, length);
    r->offset += length;
    r->at = 0;
    r->filled = length;
  }
  return r->buffer[r->at++];
}

// The next number, seven bits a byte from the lowest. One too long for the format fails.
static uint64_t number(steps_t* r) {
  uint64_t value = 0;
  for (uint32_t shift = 0; shift < 64; shift += 7) {
    uint32_t next = byte(r);
    value |= (uint64_t)(next & 0x7f) << shift;
    if (next < 0x80) {
      return value;
    }
  }
  r->failed = 1;
  return 0;
}

// Skips an addition after its record's first number. It names no gate: the product gates
// after it check its carries.
static void addition(steps_t* r) {
  uint32_t output = (uint32_t)number(r), width = (uint32_t)number(r);
  uint32_t carry_width = (uint32_t)number(r);
  uint64_t left = (uint64_t)width * (uint32_t)number(r);
  while (left != 0 && !r->failed) {
    uint64_t run = number(r);
    if (run & 1) {
      number(r);
    }
    if (run >> 2 == 0 || run >> 2 > left) {
      r->failed = 1;
    }
    left -= run >> 2;
  }
  r->last_output = output + width + carry_width - 1;
}

uint32_t steps_next(steps_t* r, const step_t** out) {
  uint64_t head = 0;
  while (r->repeat == 0) {
    if (r->failed || (r->at == r->filled && r->offset == STEPS_LENGTH)) {
      return 0;
    }
    head = number(r);
    if ((head & 7) == ADDITION) {
      addition(r);
    } else if ((head & 7) == REPEAT) {
      r->alternate = (uint32_t)(head >> 3) & 1;
      r->march = (uint32_t)(head >> 4) & 1;
      r->repeat = head >> 5 > STEPS_GATES + STEPS_DERIVED ? 0 : (uint32_t)(head >> 5);
      if (r->repeat == 0) {
        r->failed = 1;
      }
    } else {
      // A new step takes the place of the older of the two.
      r->current ^= 1;
      r->recent[r->current].kind = (uint32_t)(head & 3) + 1;
      break;
    }
  }
  int repeated = r->repeat != 0;
  if (repeated) {
    r->repeat--;
    r->current ^= r->alternate;
  }
  step_t* step = &r->recent[r->current];
  uint32_t kind = step->kind;
  uint32_t forms = kind == STEP_PRODUCT ? 3 : 1;
  // A slot's wire is read against the step's output, a derived wire's against their count.
  uint32_t output = r->last_output + (kind != STEP_DERIVATION), base = r->derived;
  uint32_t count = 0;
  if (repeated) {
    for (uint32_t form = 0; form < forms; form++) {
      count += step->forms[form] >> 1;
    }
    uint32_t moved[2] = {output - step->output, base - step->base};
    // In a march every wire moves by the slots and the derived wires since, together. Wherever a
    // wrong stream moves a wire to, the check below sees that the circuit has it.
    if (r->march) {
      moved[0] += moved[1];
      moved[1] = moved[0];
    }
    for (uint32_t i = 0; i < count; i++) {
      step->wires[i] += moved[step->wires[i] >> 31];
    }
  } else {
    uint64_t header = head >> 2;
    for (uint32_t form = 0; form < forms; form++) {
      if (form != 0) {
        header = number(r);
      }
      if (header >> 1 > STEPS_WIRES - count) {
        r->failed = 1;
        header &= 1;
      }
      step->forms[form] = (uint32_t)header;
      for (uint32_t i = 0; i < header >> 1; i++) {
        uint64_t value = number(r);
        uint64_t distance = value >> 1;
        step->wires[count++] =
            value & 1 ? (base - 1 - (uint32_t)distance) | STEPS_DERIVED_WIRE
                      : output - (uint32_t)(distance >> 1 ^ (0 - (distance & 1)));
      }
    }
  }
  // A stream that names a wire or a slot the circuit does not have is not the schedule, and a
  // reader indexes its tables by them.
  for (uint32_t i = 0; i < count; i++) {
    uint32_t wire = step->wires[i];
    if (wire & STEPS_DERIVED_WIRE ? (wire ^ STEPS_DERIVED_WIRE) >= STEPS_DERIVED
                                  : wire >= STEPS_SLOTS) {
      r->failed = 1;
    }
  }
  if (kind != STEP_DERIVATION && output >= STEPS_SLOTS) {
    r->failed = 1;
  }
  step->output = output;
  step->base = base;
  if (kind == STEP_DERIVATION) {
    step->index = r->derived++;
  } else {
    step->index = r->gate++;
    r->last_output = output;
    if (kind == STEP_PRODUCT) {
      step->product = r->product++;
    }
  }
  // A stream with more steps than the schedule's is not it, and a copy before any step is not.
  if (kind == 0 || r->gate > STEPS_GATES || r->product > STEPS_PRODUCTS ||
      r->derived > STEPS_DERIVED) {
    r->failed = 1;
  }
  if (r->failed) {
    return 0;
  }
  *out = step;
  return kind;
}

void steps_hash(steps_t* r, uint8_t hash[32]) {
  transcript_sample(&r->hash, hash, 32);
}

int steps_end(steps_t* r) {
  uint8_t hash[32];
  steps_hash(r, hash);
  // Nothing here is secret, so the comparison need not hide where it stops.
  return !r->failed && r->offset == STEPS_LENGTH && r->at == r->filled && r->repeat == 0 &&
         r->gate == STEPS_GATES && r->product == STEPS_PRODUCTS && r->derived == STEPS_DERIVED &&
         memcmp(hash, STEPS_PIN, sizeof(hash)) == 0;
}
