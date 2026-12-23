#include "gate_key.h"

#include <string.h>

#include "field.h"
#include "gate_steps.h"

_Static_assert(GATE_EQUATIONS_LOG == GATE_LOG && GATE_PRODUCTS_LOG == GATE_LOG,
               "gate_key.h numbers equations and products in other bits");
_Static_assert(GATE_ARITHMETIC_END <= GATE_BITS && GATE_ACTIVE_BITS == GATE_BITS,
               "gate_key.h ends the slots elsewhere");
_Static_assert(GATE_LOG_BITS == GATE_CUBE_LOG && GATE_COLUMN_BITS == GATE_COLUMN_BITS_MAX &&
                   GATE_AHEAD <= GATE_AHEAD_MAX,
               "gate_key.h has another bit sumcheck");

static const uint64_t ONE[4] = {1};

void gate_scaled(uint64_t a[4]) {
  field_product(a, FIELD_SQUARE);
}

void gate_plain(uint64_t a[4]) {
  field_product(a, ONE);
}

// Fills `table` with the weights of the corners of `count` coordinates, as the prover's
// `eq_table`.
static void corners(uint64_t table[][4], const uint64_t point[][4], uint32_t count) {
  memcpy(table[0], FIELD_SQUARE, sizeof(FIELD_SQUARE));
  gate_plain(table[0]);
  for (uint32_t i = 0; i < count; i++) {
    for (uint32_t j = 0; j < 1u << i; j++) {
      uint64_t* high = table[j + (1u << i)];
      memcpy(high, table[j], 4 * sizeof(uint64_t));
      field_product(high, point[i]);
      field_sub(table[j], high);
    }
  }
}

void gate_corners(gate_corners_t* c, const uint64_t point[GATE_LOG][4]) {
  corners(c->low, point, GATE_PART_LOG);
  corners(c->middle, point + GATE_PART_LOG, GATE_PART_LOG);
  corners(c->high, point + 2 * GATE_PART_LOG, GATE_LOG - 2 * GATE_PART_LOG);
}

void gate_corner(const gate_corners_t* c, uint32_t index, uint64_t weight[4]) {
  uint32_t part = (1 << GATE_PART_LOG) - 1;
  memcpy(weight, c->low[index & part], 4 * sizeof(uint64_t));
  field_product(weight, c->middle[index >> GATE_PART_LOG & part]);
  field_product(weight, c->high[index >> 2 * GATE_PART_LOG]);
}

// Takes a count as the prover writes one, in eight bytes.
static void absorb_count(transcript_t* t, uint64_t count) {
  transcript_absorb(t, &count, sizeof(count));
}

void gate_head(transcript_t* t, const uint8_t public_values[CELL_BITS_PUBLIC][32]) {
  transcript_start(t, "Halo2 BitZ circuit proof v1");
  transcript_absorb(t, GATE_DOMAIN, sizeof(GATE_DOMAIN));
  transcript_absorb(t, GATE_DIGEST, sizeof(GATE_DIGEST));
  absorb_count(t, GATE_LOG_ROWS);
  for (uint32_t column = 0; column < sizeof(GATE_INSTANCE); column++) {
    absorb_count(t, GATE_INSTANCE[column]);
    for (uint32_t row = 0; row < GATE_INSTANCE[column]; row++) {
      transcript_absorb(t, *public_values++, 32);
    }
  }
}

void gate_constant(const gate_corners_t* equations,
                   const uint8_t public_values[CELL_BITS_PUBLIC][32], uint64_t constant[4]) {
  uint64_t term[4], weight[4];
  memset(constant, 0, 4 * sizeof(uint64_t));
  for (uint32_t i = 0; i < sizeof(GATE_CONSTANTS) / sizeof(GATE_CONSTANTS[0]); i += 2) {
    gate_corner(equations, GATE_CONSTANTS[i], term);
    field_product(term, GATE_LINEAR[GATE_CONSTANTS[i + 1]]);
    field_add(constant, term);
  }
  gate_plain(constant);
  for (uint32_t i = 0; i < sizeof(GATE_PUBLIC) / sizeof(GATE_PUBLIC[0]); i += 2) {
    memcpy(term, public_values[GATE_PUBLIC[i + 1]], sizeof(term));
    gate_corner(equations, GATE_PUBLIC[i], weight);
    field_product(term, weight);
    field_sub(constant, term);
  }
}

void gate_product_weight(const gate_corners_t* equations, uint32_t index, uint64_t weight[4]) {
  gate_corner(equations, GATE_PRODUCT_EQUATION[index], weight);
  field_product(weight, GATE_WEIGHTS[GATE_PRODUCT_WEIGHT[index]]);
}

// Reads the next slot's address, width and count of terms.
static void next(gate_slots_t* s) {
  if (s->at == sizeof(GATE_TERMS)) {
    s->address = GATE_SLOTS_END;
    return;
  }
  uint32_t step = GATE_TERMS[s->at++];
  if (step == 255) {
    s->address =
        GATE_TERMS[s->at] | GATE_TERMS[s->at + 1] << 8 | (uint32_t)GATE_TERMS[s->at + 2] << 16;
    s->at += 3;
  } else {
    s->address += step;
  }
  uint32_t shape = GATE_TERMS[s->at++];
  s->width = GATE_WIDTHS[shape & 15];
  s->terms = (shape >> 4) + 1;
  if (s->terms == 16) {
    s->terms = GATE_TERMS[s->at++];
  }
}

void gate_slots_start(gate_slots_t* s, const gate_corners_t* equations,
                      const gate_corners_t* products, const uint64_t eta[4]) {
  memset(s, 0, sizeof(*s));
  s->equations = equations;
  s->products = products;
  if (products != NULL) {
    memcpy(s->eta[0], eta, sizeof(s->eta[0]));
    memcpy(s->eta[1], eta, sizeof(s->eta[1]));
    field_product(s->eta[1], eta);
  }
  next(s);
}

void gate_slots_weight(gate_slots_t* s, uint64_t weight[4]) {
  uint64_t term[4], other[4];
  memset(weight, 0, 4 * sizeof(uint64_t));
  for (; s->terms > 0; s->terms--, s->at += 3) {
    uint32_t packed =
        GATE_TERMS[s->at] | GATE_TERMS[s->at + 1] << 8 | (uint32_t)GATE_TERMS[s->at + 2] << 16;
    // What reads the slot, its number, and the weight inside it.
    uint32_t kind = packed >> 22, index = packed >> 11 & 0x7ff, inner = packed & 0x7ff;
    if (kind == 0) {
      // An equation: the table's first two weights are one and minus one.
      gate_corner(s->equations, index, term);
      if (inner > 1) {
        field_product(term, GATE_LINEAR[inner]);
      }
    } else if (s->products == NULL) {
      continue;
    } else {
      // A product's first sum or its second.
      gate_corner(s->products, index, term);
      field_product(term, s->eta[kind - 1]);
      if (kind == 2) {
        gate_product_weight(s->equations, index, other);
        field_product(term, other);
      }
    }
    if (inner == 1) {
      field_sub(weight, term);
    } else {
      field_add(weight, term);
    }
  }
  next(s);
}
