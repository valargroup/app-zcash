// See weights.c.

#ifndef WEIGHTS_H
#define WEIGHTS_H

#include <stddef.h>
#include <stdint.h>

#include "gf.h"

// The weights for the device's `request` over the forward step stream `steps`: a new buffer of
// `*out_len` bytes, the slots' weights and then the derived wires'. NULL when the request does
// not fit the stream.
uint8_t* weights_compute(const uint8_t* steps, size_t steps_len, const uint8_t* request,
                         size_t request_len, size_t* out_len);

#endif
