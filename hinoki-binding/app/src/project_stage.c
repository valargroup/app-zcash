#include "project_stage.h"

#include <string.h>

#include "blake3_chunk.h"
#include "hash_bits.h"
#include "os_utils.h"

// Adds `coefficient` times the number of each wire of a form, and returns the coefficient if
// the form adds one.
static gf_t spread(project_stage_t* s, const uint32_t* wires, uint32_t form, gf_t coefficient) {
  for (uint32_t i = 0; i < form >> 1; i++) {
    uint32_t wire = wires[i];
    weight_sum_add(&s->sum, wire & STEPS_DERIVED_WIRE ? (wire & ~STEPS_DERIVED_WIRE) | WEIGHT_DERIVED
                                                      : wire, coefficient);
  }
  return gf_keep(coefficient, form & 1);
}

// Entry `index` of the weights of the gates' point, or of the products'. The gates come in
// order, so 64 in a row share the part of two of the three tables.
static gf_t entry(project_stage_t* s, uint32_t products, uint32_t index) {
  const gf_t (*tables)[64] = products ? s->products : s->gates;
  if (s->blocks[products] != index >> 6) {
    s->blocks[products] = index >> 6;
    s->shared[products] = gf_mul(tables[1][index >> 6 & 63], tables[2][index >> 12]);
  }
  return gf_mul(tables[0][index & 63], s->shared[products]);
}

// Takes the slots that hash_bits.c writes next, as a `hash_bits_put_t`: it writes them in the
// slots' order and gives their addresses. Reads each one's weight.
static void slots(void* to, uint32_t address, uint64_t bits, uint32_t count) {
  project_stage_t* s = to;
  uint32_t rest = address >= PROJECT_REST;
  (void)bits;
  // Each of the two runs of addresses is written from its first address on.
  s->failed |= address != s->next[rest];
  s->next[rest] += count;
  for (uint32_t i = 0; i < count; i++) {
    gf_t value = host_weights_next(&s->weights[rest], s->host, &s->failed);
    weight_sum_add(&s->sum, s->slot++, value);
    slot_digest_add(&s->digests[rest], address + i, value);
  }
}

void slot_digest_start(slot_digest_t* d, gf_t key, uint32_t level) {
  memset(d, 0, sizeof(*d));
  d->base = project_power(key, 1u << (4 * level));
  d->step = project_power(d->base, 16);
  d->power = GF_ONE;
}

void slot_digest_add(slot_digest_t* d, uint32_t place, gf_t weight) {
  uint32_t group = place >> 4;
  if (group != d->group) {
    d->power = group == d->group + 1 ? gf_mul(d->power, d->step) : project_power(d->step, group);
    d->group = group;
  }
  d->sums[place & 15] = gf_add(d->sums[place & 15], gf_mul(weight, d->power));
}

gf_t slot_digest_value(const slot_digest_t* d) {
  gf_t value = {0, 0};
  for (uint32_t i = 16; i-- > 0;) {
    value = gf_add(gf_mul(value, d->base), d->sums[i]);
  }
  return value;
}

gf_t slot_digest_folded(const slot_digest_t* d, const gf_t eq[16]) {
  gf_t value = {0, 0};
  for (uint32_t i = 0; i < 16; i++) {
    value = gf_add(value, gf_mul(eq[i], d->sums[i]));
  }
  return value;
}

gf_t project_power(gf_t key, uint32_t exponent) {
  gf_t power = GF_ONE;
  for (uint32_t bit = 32; bit-- > 0;) {
    power = gf_mul(power, power);
    if (exponent >> bit & 1) {
      power = gf_mul(power, key);
    }
  }
  return power;
}

gf_t project_binding(const project_claim_t* claim, uint32_t index) {
  blake3_chunk_t mode;
  gf_t value;
  blake3_chunk_keyed(&mode, claim->seed);
  blake3_chunk_output(&mode, NULL, 0, 16 * (uint64_t)index, (uint8_t*)&value, sizeof(value));
  return value;
}

int project_stage_run(project_stage_t* s, project_claim_t* claim, transcript_t* opening,
                      const binary_claim_t* binary, const host_data_t* host,
                      const uint8_t random[32]) {
  static const char BINDINGS_DOMAIN[] = "Halo2 BitZ binary cell bindings v1";
  memset(s, 0, sizeof(*s));
  memset(claim, 0, sizeof(*claim));
  s->host = host;
  s->claim = claim;
  s->blocks[0] = s->blocks[1] = UINT32_MAX;
  transcript_absorb(opening, BINDINGS_DOMAIN, sizeof(BINDINGS_DOMAIN) - 1);
  transcript_sample(opening, claim->seed, sizeof(claim->seed));

  // The secret point, and after its coordinates the digests' number.
  blake3_chunk_t mode;
  weight_point_fill(&s->point, random);
  blake3_chunk_keyed(&mode, random);
  blake3_chunk_output(&mode, NULL, 0, 16 * (WEIGHT_WIRES_LOG + 1), (uint8_t*)&claim->key,
                      sizeof(claim->key));
  explicit_bzero(&mode, sizeof(mode));

  // What the weights follow from: the two points' sizes, the circuit's, the points and eta.
  uint8_t request[10 + 16 * (BINARY_GATE_LOG + BINARY_ROUNDS + 1)] = {BINARY_GATE_LOG, BINARY_ROUNDS};
  uint32_t counts[2] = {STEPS_SLOTS, STEPS_DERIVED};
  memcpy(request + 2, counts, sizeof(counts));
  memcpy(request + 10, binary->gates, sizeof(request) - 10);
  s->failed = host->ask(host->to, request, sizeof(request)) != 0;
  for (uint32_t part = 0; part < 3; part++) {
    gf_equality(s->gates[part], binary->gates + 6 * part, 6);
    gf_equality(s->products[part], binary->products + 6 * part,
                part < 2 ? 6 : BINARY_ROUNDS - 12);
  }

  // The equations, in one read of the schedule and of the derived wires' weights.
  gf_t constant = binary->target;
  const step_t* step;
  steps_start(&s->steps, host);
  host_weights_start(&s->weights[0], HOST_DERIVED, 0, STEPS_DERIVED);
  weight_sum_start(&s->sum, &s->point);
  for (uint32_t kind; (kind = steps_next(&s->steps, &step)) != 0;) {
    if (kind == STEP_DERIVATION) {
      gf_t value = host_weights_next(&s->weights[0], host, &s->failed);
      weight_sum_add(&s->sum, step->index | WEIGHT_DERIVED, value);
      constant = gf_add(constant, spread(s, step->wires, step->forms[0], value));
      continue;
    }
    gf_t gate = entry(s, 0, step->index);
    weight_sum_add(&s->sum, step->output, gate);
    constant = gf_add(constant, spread(s, step->wires, step->forms[0], gate));
    if (kind == STEP_PRODUCT) {
      // Both factors weigh eta times the product's weight, the right one times the gate's too.
      gf_t left = gf_mul(binary->eta, entry(s, 1, step->product));
      gf_t right = gf_mul(left, gf_mul(binary->eta, gate));
      const uint32_t* wires = step->wires + (step->forms[0] >> 1);
      constant = gf_add(constant, spread(s, wires, step->forms[1], left));
      constant = gf_add(constant, spread(s, wires + (step->forms[1] >> 1), step->forms[2], right));
    }
  }
  gf_t equations = weight_sum_end(&s->sum);
  s->failed |= !steps_end(&s->steps) || !host_weights_done(&s->weights[0]);

  // The slots' weights. hash_bits.c gives each slot's address whatever it hashes.
  uint8_t nothing[HASH_BITS_INPUT] = {0};
  s->next[0] = PROJECT_FIRST;
  s->next[1] = PROJECT_REST;
  host_weights_start(&s->weights[0], HOST_SLOTS, 0, PROJECT_WORDS);
  host_weights_start(&s->weights[1], HOST_SLOTS, PROJECT_WORDS, STEPS_SLOTS - PROJECT_WORDS);
  slot_digest_start(&s->digests[0], claim->key, 0);
  slot_digest_start(&s->digests[1], claim->key, 0);
  weight_sum_start(&s->sum, &s->point);
  hash_bits_write(&HASH_SITES, nothing, slots, s);
  s->failed |= !host_weights_done(&s->weights[0]) || !host_weights_done(&s->weights[1]);
  s->failed |= !gf_is_zero(gf_add(equations, weight_sum_end(&s->sum)));
  claim->digest = gf_add(slot_digest_value(&s->digests[0]), slot_digest_value(&s->digests[1]));

  // The equalities that tie a slot to a constant add the weight of each bit that is one.
  uint32_t bit = 0;
  for (uint32_t i = 0; i < BINDING_RUNS; i++) {
    const binding_run_t* run = &BINDINGS[i];
    for (uint32_t j = 0; j < (uint32_t)run->width * run->count; j++, bit++) {
      if (run->constant && (run->cells >> j & 1)) {
        constant = gf_add(constant, project_binding(claim, bit));
      }
    }
  }
  claim->target = constant;
  int failed = s->failed;
  explicit_bzero(s, sizeof(*s));
  if (failed) {
    explicit_bzero(claim, sizeof(*claim));
  }
  return failed;
}
