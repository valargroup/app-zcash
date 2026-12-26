// The hash circuit's weights, worked out on the host.
//
// The ring switch needs one public weight for every witness bit of the hash circuit: the sum of
// the gate weights that reach the bit through the circuit's forms. That takes two reverse walks of
// the schedule with the weights of the live wires in memory, which a device does not have. They
// depend only on the schedule and on challenges the verifier draws, so the host does the walk, and
// the device checks what it is sent (app/src/weight_check.h). A wrong answer here makes the device
// stop, nothing more.
//
//   weights <step stream>  < request  > weights
//
// The request is what the device sends: the number of coordinates of the gate point and of the
// product point (a byte each), the number of slots and of derived wires (u32 each), then the
// two points and eta as field elements. The answer is the slots' weights and then the derived
// wires', 16 bytes each. Everything is little-endian.
//
//   weights --fold <first place> <end>  < challenges and weights  > weights
//
// The ring switch binds the weights' addresses four rounds a sweep, and a sweep after the first
// takes the weights folded at the rounds before it. The device sends those rounds' four
// challenges, and the host folds the table it has, 16 places to one. The device knows what the
// folded table must sum to at a secret number, from its own read of the table before.

#include "weights.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DERIVED 0x80000000u
// The low bits of a record's first varint. See the stream's format in app/src/steps.h.
enum { GATE = 0, PRODUCT_GATE = 1, DERIVATION = 2, ADDITION = 3, REPEAT = 7 };

static gf_t add(gf_t a, gf_t b) {
  return (gf_t){a.lo ^ b.lo, a.hi ^ b.hi};
}

// The equality table of a point: entry i is the product, over the point's coordinates, of the
// coordinate where i has a one bit and of one plus it where i has a zero.
static gf_t* eq_table(const gf_t* point, uint32_t coordinates) {
  gf_t* table = calloc((size_t)1 << coordinates, sizeof(gf_t));
  table[0] = (gf_t){1, 0};
  for (uint32_t i = 0; i < coordinates; i++) {
    for (size_t j = 0; j < (size_t)1 << i; j++) {
      gf_t high = gf_mul(table[j], point[i]);
      table[j | (size_t)1 << i] = high;
      table[j] = add(table[j], high);
    }
  }
  return table;
}

// Where varint reads. `hinoki-probe binary` works out the weights in several threads at once.
static _Thread_local const uint8_t* at;

static uint64_t varint(void) {
  uint64_t value = 0;
  for (int shift = 0;; shift += 7) {
    uint8_t byte = *at++;
    value |= (uint64_t)(byte & 0x7f) << shift;
    if (byte < 0x80) {
      return value;
    }
  }
}

// A growing array of words.
typedef struct {
  uint32_t* words;
  size_t len, room;
} tape_t;

static void push(tape_t* tape, uint32_t word) {
  if (tape->len == tape->room) {
    tape->room = tape->room ? 2 * tape->room : 1 << 16;
    tape->words = realloc(tape->words, tape->room * sizeof(uint32_t));
  }
  tape->words[tape->len++] = word;
}

typedef struct {
  gf_t* slots;
  gf_t* derived;
  uint32_t slot_count, derived_count;
} weights_t;

// Adds `weight` to every wire of the form at `*tape`, and steps past the form. Returns 0 for a
// wire outside the counts the device gave.
static int spread(weights_t* weights, const uint32_t** tape, gf_t weight) {
  uint32_t len = *(*tape)++;
  for (uint32_t i = 0; i < len; i++) {
    uint32_t wire = *(*tape)++;
    if (wire & DERIVED) {
      if ((wire & ~DERIVED) >= weights->derived_count) {
        return 0;
      }
      weights->derived[wire & ~DERIVED] = add(weights->derived[wire & ~DERIVED], weight);
    } else {
      if (wire >= weights->slot_count) {
        return 0;
      }
      weights->slots[wire] = add(weights->slots[wire], weight);
    }
  }
  return 1;
}

uint8_t* weights_compute(const uint8_t* steps, size_t steps_len, const uint8_t* request,
                         size_t request_len, size_t* out_len) {
  if (request_len < 10) {
    return NULL;
  }
  uint32_t gate_coordinates = request[0], product_coordinates = request[1];
  weights_t weights;
  memcpy(&weights.slot_count, request + 2, 4);
  memcpy(&weights.derived_count, request + 6, 4);
  if (gate_coordinates > 24 || product_coordinates > 24 ||
      request_len != 10 + 16 * (size_t)(gate_coordinates + product_coordinates + 1)) {
    return NULL;
  }
  gf_t challenges[49];
  memcpy(challenges, request + 10, request_len - 10);
  gf_t* gate_eq = eq_table(challenges, gate_coordinates);
  gf_t* product_eq = eq_table(challenges + gate_coordinates, product_coordinates);
  gf_t eta = challenges[gate_coordinates + product_coordinates];

  // The whole schedule decoded: for each step its tag, index, output and product, then its
  // forms, each as its length and its wires with a derived wire marked DERIVED.
  tape_t tape = {0}, starts = {0};
  // The last two steps that were not additions, the later one first: where each one's forms
  // start on the tape, and the reference and derived count its wires were read against.
  struct {
    uint32_t tag, forms, reference, base;
  } recent[2] = {{0}}, other;
  uint32_t gate = 0, product = 0, derived = 0, last_output = 0;
  uint64_t repeat = 0, alternate = 0, head = 0;
  at = steps;
  while (repeat || at < steps + steps_len) {
    int repeated = repeat != 0;
    if (!repeated) {
      head = varint();
      if ((head & 7) == ADDITION) {
        push(&starts, (uint32_t)tape.len);
        push(&tape, ADDITION);
        uint32_t output = (uint32_t)varint(), width = (uint32_t)varint();
        uint32_t carry_width = (uint32_t)varint(), operands = (uint32_t)varint();
        for (uint64_t left = (uint64_t)width * operands; left;) {
          uint64_t run = varint();
          if (run & 1) {
            varint();
          }
          if (run >> 2 == 0 || run >> 2 > left) {
            return NULL;
          }
          left -= run >> 2;
        }
        last_output = output + width + carry_width - 1;
        continue;
      }
      if ((head & 7) == REPEAT) {
        alternate = head & 8;
        repeat = head >> 4;
        repeated = 1;
        if (!repeat || !recent[alternate != 0].forms) {
          return NULL;
        }
      } else {
        recent[1] = recent[0];
        recent[0].tag = head & 3;
      }
    }
    if (repeated) {
      repeat--;
      if (alternate) {
        other = recent[0];
        recent[0] = recent[1];
        recent[1] = other;
      }
    }
    uint32_t tag = recent[0].tag;
    uint32_t reference = last_output + (tag != DERIVATION), base = derived;
    push(&starts, (uint32_t)tape.len);
    push(&tape, tag);
    if (tag == DERIVATION) {
      push(&tape, derived++);
    } else {
      push(&tape, gate++);
      push(&tape, reference);
      last_output = reference;
      if (tag == PRODUCT_GATE) {
        push(&tape, product++);
      }
    }
    uint32_t forms = (uint32_t)tape.len;
    uint64_t header = head >> 2;
    for (size_t form = 0, from = recent[0].forms; form < (tag == PRODUCT_GATE ? 3 : 1); form++) {
      if (repeated) {
        header = (uint64_t)tape.words[from++] << 1;
      } else if (form) {
        header = varint();
      }
      push(&tape, (uint32_t)(header >> 1));
      for (uint64_t i = 0; i < header >> 1; i++) {
        if (repeated) {
          uint32_t wire = tape.words[from++];
          push(&tape, wire + (wire & DERIVED ? base - recent[0].base
                                             : reference - recent[0].reference));
        } else {
          uint64_t value = varint();
          uint64_t distance = value >> 1;
          push(&tape, value & 1 ? (base - 1 - (uint32_t)distance) | DERIVED
                                : reference - (uint32_t)((int64_t)(distance >> 1) ^
                                                         -(int64_t)(distance & 1)));
        }
      }
    }
    recent[0].forms = forms;
    recent[0].reference = reference;
    recent[0].base = base;
  }
  size_t step_count = starts.len;

  // The reverse walk: a wire's weight is complete by the time the walk reaches the step that
  // defines it, since every use comes later in the schedule.
  weights.slots = calloc(weights.slot_count + 1, sizeof(gf_t));
  weights.derived = calloc(weights.derived_count + 1, sizeof(gf_t));
  int ok = 1;
  for (size_t i = step_count; ok && i-- > 0;) {
    const uint32_t* step = tape.words + starts.words[i];
    uint32_t tag = *step++;
    if (tag == DERIVATION) {
      uint32_t index = *step++;
      ok = index < weights.derived_count && spread(&weights, &step, weights.derived[index]);
    } else if (tag != ADDITION) {
      uint32_t index = *step++, output = *step++;
      if (index >> gate_coordinates || output >= weights.slot_count) {
        ok = 0;
        break;
      }
      gf_t weight = gate_eq[index];
      weights.slots[output] = add(weights.slots[output], weight);
      if (tag == PRODUCT_GATE) {
        uint32_t product = *step++;
        if (product >> product_coordinates) {
          ok = 0;
          break;
        }
        gf_t product_weight = gf_mul(eta, product_eq[product]);
        ok = spread(&weights, &step, weight) && spread(&weights, &step, product_weight) &&
             spread(&weights, &step, gf_mul(product_weight, gf_mul(eta, weight)));
      } else {
        ok = spread(&weights, &step, weight);
      }
    }
  }
  free(tape.words);
  free(starts.words);
  free(gate_eq);
  free(product_eq);

  uint8_t* out = NULL;
  if (ok) {
    size_t slots_len = 16 * (size_t)weights.slot_count;
    *out_len = slots_len + 16 * (size_t)weights.derived_count;
    out = malloc(*out_len + 1);
    memcpy(out, weights.slots, slots_len);
    memcpy(out + slots_len, weights.derived, *out_len - slots_len);
  }
  free(weights.slots);
  free(weights.derived);
  return out;
}

uint8_t* weights_fold(const uint8_t* weights, uint32_t first, uint32_t end,
                      const uint8_t* challenges, size_t* out_len) {
  gf_t point[4];
  memcpy(point, challenges, sizeof(point));
  gf_t* eq = eq_table(point, 4);
  uint32_t groups = ((end - 1) >> 4) - (first >> 4) + 1;
  gf_t* folded = calloc(groups, sizeof(gf_t));
  for (uint32_t place = first; place < end; place++) {
    gf_t weight;
    memcpy(&weight, weights + 16 * (size_t)(place - first), sizeof(weight));
    gf_t* group = &folded[(place >> 4) - (first >> 4)];
    *group = add(*group, gf_mul(weight, eq[place & 15]));
  }
  free(eq);
  *out_len = groups * sizeof(gf_t);
  return (uint8_t*)folded;
}

#ifdef WEIGHTS_MAIN
// Reads all of `file` into a new buffer.
static uint8_t* slurp(FILE* file, size_t* len) {
  size_t room = 1 << 20;
  uint8_t* bytes = malloc(room);
  *len = 0;
  for (size_t got; (got = fread(bytes + *len, 1, room - *len, file)) > 0;) {
    *len += got;
    if (*len == room) {
      bytes = realloc(bytes, room *= 2);
    }
  }
  return bytes;
}

int main(int argc, char** argv) {
  size_t steps_len, request_len, out_len;
  if (argc == 4 && strcmp(argv[1], "--fold") == 0) {
    uint32_t first = (uint32_t)strtoul(argv[2], NULL, 10), end = (uint32_t)strtoul(argv[3], NULL, 10);
    uint8_t* request = slurp(stdin, &request_len);
    if (first >= end || request_len != 64 + 16 * (size_t)(end - first)) {
      fprintf(stderr, "the weights are not those of the places\n");
      return 1;
    }
    uint8_t* out = weights_fold(request + 64, first, end, request, &out_len);
    return fwrite(out, 1, out_len, stdout) == out_len ? 0 : 1;
  }
  FILE* file = argc == 2 ? fopen(argv[1], "rb") : NULL;
  if (!file) {
    fprintf(stderr, "usage: weights <step stream>  < request  > weights\n");
    return 2;
  }
  uint8_t* steps = slurp(file, &steps_len);
  uint8_t* request = slurp(stdin, &request_len);
  uint8_t* out = weights_compute(steps, steps_len, request, request_len, &out_len);
  if (!out) {
    fprintf(stderr, "the request does not fit the step stream\n");
    return 1;
  }
  return fwrite(out, 1, out_len, stdout) == out_len ? 0 : 1;
}
#endif
