// How a stage's pass ended.

#ifndef STAGE_H
#define STAGE_H

typedef enum {
  STAGE_MORE,    // Passes remain.
  STAGE_DONE,    // What the stage makes is ready.
  STAGE_FAILED,  // The run has to stop. The stage's pass function says why.
} stage_result_t;

#endif
