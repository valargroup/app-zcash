// What a prover that keeps nothing secret on its host still asks the host for: public data
// that is too large for the device, or that the host can work out and the device only check.
//
// Nothing read here is trusted. Each reader checks what it gets before it relies on it: a
// hash the app holds, a sum at a secret random point, or a digest of an earlier read.

#ifndef HOST_DATA_H
#define HOST_DATA_H

#include <stdint.h>

#include "gf.h"

typedef enum {
  HOST_STEPS,    // The hash circuit's schedule, the same for every proof.
  HOST_DERIVED,  // The projection weights of the schedule's derived wires, 16 bytes each,
  HOST_SLOTS,    // and of the circuit's slots, in the order of the slots' addresses.
} host_stream_t;

typedef struct {
  // Sends the host what the weights follow from. Returns 0, or 1 when the host fails.
  int (*ask)(void* to, const uint8_t* request, uint32_t length);
  // Reads `length` bytes of `stream` from byte `offset` on. Returns as `ask`.
  int (*read)(void* to, host_stream_t stream, uint32_t offset, uint8_t* out, uint32_t length);
  void* to;
} host_data_t;

enum { HOST_BUFFER = 15 * 16 };  // The bytes of one read of weights.

// A run of a stream's weights, read in order.
typedef struct {
  host_stream_t stream;
  uint32_t offset;      // The stream's next byte to read,
  uint32_t end;         // and the run's end.
  uint32_t at, filled;  // The next byte of the buffer, and how many it holds.
  uint8_t buffer[HOST_BUFFER];
} host_weights_t;

// Starts a run of `count` weights from the stream's weight `first` on.
void host_weights_start(host_weights_t* r, host_stream_t stream, uint32_t first, uint32_t count);

// The run's next weight. Past the run's end or when the host fails, sets `failed` and
// returns zero.
gf_t host_weights_next(host_weights_t* r, const host_data_t* host, int* failed);

// Whether the run was read to its end.
static inline int host_weights_done(const host_weights_t* r) {
  return r->offset == r->end && r->at == r->filled;
}

#endif
