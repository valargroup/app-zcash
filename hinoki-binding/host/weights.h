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

// The weights of the places `first` to `end`, 16 bytes each, folded at four of the ring
// switch's rounds as the device's later sweeps read them (app/src/ring_stage.h): a new buffer
// of `*out_len` bytes with one weight for each group of 16 places, the group's weights each
// times the entry of the four challenges' equality table at the place's low four bits. `first`
// must be below `end`.
uint8_t* weights_fold(const uint8_t* weights, uint32_t first, uint32_t end,
                      const uint8_t* challenges, size_t* out_len);

#endif
