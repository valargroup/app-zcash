// The generated prover (wasm2c's output, patched by rt/w2c_patch.py), with the app's fix for
// function pointers: the app runs at an address other than the one it was linked for, so a
// pointer stored in a table has to be moved before it is called.

#include "os_pic.h"

#define PG_PIC(function) PIC(function)

#pragma clang diagnostic ignored "-Weverything"
#include "gen/prover-paged.inc"
