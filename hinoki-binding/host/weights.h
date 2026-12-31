// See weights.c.

#ifndef WEIGHTS_H
#define WEIGHTS_H

#include <stddef.h>
#include <stdint.h>

#include "gf.h"

// The weights for the device's `request` over the forward step stream `steps`, with each slot's
// address in `addresses`: a new buffer of `*out_len` bytes, the table of the slots' weights (see
// weights.c) and then the derived wires' weights. NULL when the request does not fit the stream
// and the addresses.
uint8_t* weights_compute(const uint8_t* steps, size_t steps_len, const uint32_t* addresses,
                         size_t address_count, const uint8_t* request, size_t request_len,
                         size_t* out_len);

// The table folded at the four challenges in `request`, as the device's later sweeps read it
// (app/src/ring_stage.h): a new buffer of `*out_len` bytes, a table with one weight for each group
// of 16 addresses, the group's weights each times the entry of the challenges' equality table at
// the address's low four bits. NULL when the request is not one to fold or the table is not one.
uint8_t* weights_fold(const uint8_t* request, size_t request_len, const uint8_t* table,
                      size_t table_len, size_t* out_len);

#endif
