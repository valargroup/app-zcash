// The hash circuit's schedule: its counts, and where its slots are in the packed witness.
// `hinoki-probe schedule` writes this.

#ifndef SCHEDULE_H
#define SCHEDULE_H

enum {
  STEPS_LENGTH = 421562,  // The schedule's bytes.
  STEPS_GATES = 132733,
  STEPS_PRODUCTS = 92947,
  STEPS_DERIVED = 187031,
  STEPS_SLOTS = 163357,
  // The slots' addresses: the word additions' follow each other, and so do the rest.
  PROJECT_FIRST = 189084,
  PROJECT_WORDS_END = 257446,
  PROJECT_REST = 262144,
  PROJECT_END = 357139,
};

#endif
