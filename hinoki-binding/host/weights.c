// The hash circuit's weights, worked out on the host.
//
// The ring switch needs one public weight for every witness bit of the hash circuit: the sum of
// the gate weights that reach the bit through the circuit's forms. That takes two reverse walks of
// the schedule with the weights of the live wires in memory, which a device does not have. They
// depend only on the schedule and on challenges the verifier draws, so the host does the walk, and
// the device checks what it is sent (app/src/weight_check.h). A wrong answer here makes the device
// stop, nothing more.
//
//   weights <step stream> <slots' addresses>  < request  > table and derived wires' weights
//
// The request is what the device sends: the number of coordinates of the gate point and of the
// product point (a byte each), the number of slots and of derived wires (u32 each), then the
// two points and eta as field elements. The answer is a table of the slots' weights and then the
// derived wires', 16 bytes each. Everything is little-endian.
//
// The table has the slots' weights in the order of the slots' addresses, which the device reads
// them in. The addresses are two runs, each without a gap: the word additions' slots, which are
// below 2^18, and the rest. The table starts with each run's first address and its end (u32 each),
// which the device doesn't get, and the runs' weights follow.
//
//   weights --fold  < request and table  > table
//
// The ring switch binds the weights' addresses four rounds a sweep, and a sweep after the first
// takes the weights folded at the rounds before it. The device sends a zero, the sweep's number (a
// byte each) and those rounds' four challenges, and the host folds the table it has, 16 addresses
// to one. The device knows what the folded table must sum to at a secret number, from its own read
// of the table before.

#include "weights.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DERIVED 0x80000000u
// The word additions' slots have the addresses below this.
#define WORDS_END (1u << 18)
// The bytes of a request to fold.
#define FOLD_REQUEST (2 + 4 * sizeof(gf_t))
// The low bits of a record's first varint. See the stream's format in probe/halo2.patch.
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

uint8_t* weights_compute(const uint8_t* steps, size_t steps_len, const uint32_t* addresses,
                         size_t address_count, const uint8_t* request, size_t request_len,
                         size_t* out_len) {
  if (request_len < 10) {
    return NULL;
  }
  uint32_t gate_coordinates = request[0], product_coordinates = request[1];
  weights_t weights;
  memcpy(&weights.slot_count, request + 2, 4);
  memcpy(&weights.derived_count, request + 6, 4);
  if (gate_coordinates > 24 || product_coordinates > 24 || weights.slot_count != address_count ||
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
  // The two steps a repeat can copy, as in steps.h, the last one first: where each one's forms
  // start on the tape, and the reference and derived count its wires were read against.
  struct {
    uint32_t tag, forms, reference, base;
  } recent[2] = {{0}}, other;
  uint32_t gate = 0, product = 0, derived = 0, last_output = 0;
  uint64_t repeat = 0, alternate = 0, march = 0, head = 0;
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
        march = head & 16;
        repeat = head >> 5;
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
          // A wire moves by the change of its own count, or in a march by both changes.
          uint32_t wire = tape.words[from++];
          uint32_t moved[2] = {reference - recent[0].reference, base - recent[0].base};
          push(&tape, wire + (march ? moved[0] + moved[1] : moved[wire >> 31]));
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

  // The table: each run's first address and its end, which is the first and the run's count of
  // addresses, and then the runs' weights.
  uint32_t runs[2][2] = {{UINT32_MAX, 0}, {UINT32_MAX, 0}}, counts[2] = {0};
  for (size_t slot = 0; slot < address_count; slot++) {
    int run = addresses[slot] >= WORDS_END;
    runs[run][0] = addresses[slot] < runs[run][0] ? addresses[slot] : runs[run][0];
    runs[run][1] = runs[run][0] + ++counts[run];
  }
  size_t table_len = sizeof(runs) + 16 * address_count;
  *out_len = table_len + 16 * (size_t)weights.derived_count;
  uint8_t* out = calloc(1, *out_len);
  memcpy(out, runs, sizeof(runs));
  for (size_t slot = 0; slot < address_count; slot++) {
    int run = addresses[slot] >= WORDS_END;
    size_t place = addresses[slot] - runs[run][0];
    ok = ok && place < counts[run];
    if (ok) {
      memcpy(out + sizeof(runs) + 16 * (place + (run ? counts[0] : 0)), &weights.slots[slot], 16);
    }
  }
  memcpy(out + table_len, weights.derived, *out_len - table_len);
  if (!ok) {
    free(out);
    out = NULL;
  }
  free(weights.slots);
  free(weights.derived);
  return out;
}

uint8_t* weights_fold(const uint8_t* request, size_t request_len, const uint8_t* table,
                      size_t table_len, size_t* out_len) {
  uint32_t runs[2][2], folded[2][2];
  gf_t point[4];
  if (request_len != FOLD_REQUEST || request[0] != 0 || table_len < sizeof(runs)) {
    return NULL;
  }
  memcpy(point, request + 2, sizeof(point));
  memcpy(runs, table, sizeof(runs));
  size_t left = table_len - sizeof(runs);
  *out_len = sizeof(folded);
  for (int run = 0; run < 2; run++) {
    uint32_t first = runs[run][0], end = runs[run][1];
    if (first >= end || left / 16 < end - first) {
      return NULL;
    }
    left -= 16 * (size_t)(end - first);
    folded[run][0] = first >> 4;
    folded[run][1] = ((end - 1) >> 4) + 1;
    *out_len += 16 * (size_t)(folded[run][1] - folded[run][0]);
  }
  if (left != 0) {
    return NULL;
  }
  gf_t* eq = eq_table(point, 4);
  uint8_t* out = calloc(1, *out_len);
  memcpy(out, folded, sizeof(folded));
  const uint8_t* from = table + sizeof(runs);
  gf_t* to = (gf_t*)(out + sizeof(folded));
  for (int run = 0; run < 2; run++) {
    for (uint32_t address = runs[run][0]; address < runs[run][1]; address++, from += 16) {
      gf_t weight;
      memcpy(&weight, from, sizeof(weight));
      gf_t* group = &to[(address >> 4) - folded[run][0]];
      *group = add(*group, gf_mul(weight, eq[address & 15]));
    }
    to += folded[run][1] - folded[run][0];
  }
  free(eq);
  return out;
}

#ifdef WEIGHTS_MAIN
// Reads all of `file` into a new buffer. NULL when there is no file.
static uint8_t* slurp(FILE* file, size_t* len) {
  if (!file) {
    return NULL;
  }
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
  size_t steps_len, addresses_len, in_len, out_len;
  uint8_t* out = NULL;
  if (argc == 2 && strcmp(argv[1], "--fold") == 0) {
    uint8_t* in = slurp(stdin, &in_len);
    out = in_len > FOLD_REQUEST
              ? weights_fold(in, FOLD_REQUEST, in + FOLD_REQUEST, in_len - FOLD_REQUEST, &out_len)
              : NULL;
  } else {
    uint8_t* steps = argc == 3 ? slurp(fopen(argv[1], "rb"), &steps_len) : NULL;
    uint8_t* addresses = argc == 3 ? slurp(fopen(argv[2], "rb"), &addresses_len) : NULL;
    if (!steps || !addresses) {
      fprintf(stderr, "usage: weights <step stream> <slots' addresses>  < request\n"
                      "       weights --fold  < request and table\n");
      return 2;
    }
    uint8_t* in = slurp(stdin, &in_len);
    out = weights_compute(steps, steps_len, (const uint32_t*)addresses, addresses_len / 4, in,
                          in_len, &out_len);
  }
  if (!out) {
    fprintf(stderr, "the request does not fit the schedule or the table\n");
    return 1;
  }
  return fwrite(out, 1, out_len, stdout) == out_len ? 0 : 1;
}
#endif
