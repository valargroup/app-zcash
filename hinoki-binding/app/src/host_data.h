// What a prover that keeps nothing secret on its host still asks the host for: public data
// that is too large for the device, or that the host can work out and the device only check.
//
// Nothing read here is trusted. Each reader checks what it gets before it relies on it: a
// hash the app holds, a sum at a secret random point, a digest of an earlier read, or a tag
// the device made when it handed the bytes over.

#ifndef HOST_DATA_H
#define HOST_DATA_H

#include <stdint.h>

#include "gf.h"

typedef enum {
  HOST_STEPS,    // The hash circuit's schedule, the same for every proof.
  HOST_DERIVED,  // The projection weights of the schedule's derived wires, 16 bytes each,
  HOST_SLOTS,    // and of the circuit's slots, in the order of the slots' addresses.
  // Records the device hands over and reads back, each under a tag:
  HOST_ROUNDS,    // what a round of the BitZ stage leaves of its two masks' weights,
  HOST_LAYERS,    // what a layer of it leaves of its six,
  HOST_MASKS,     // the weights of the BitZ stage's masks, HOST_MASKS_RECORD a record,
  HOST_SIBLINGS,  // and the hashes beside the paths of a tree's opened leaves.
} host_stream_t;

typedef struct {
  // Sends the host what the weights follow from. Returns 0, or 1 when the host fails.
  int (*ask)(void* to, const uint8_t* request, uint32_t length);
  // Reads `length` bytes of `stream` from byte `offset` on. Returns as `ask`.
  int (*read)(void* to, host_stream_t stream, uint32_t offset, uint8_t* out, uint32_t length);
  // Hands the host `length` bytes to keep at byte `offset` of `stream`. Returns as `ask`.
  int (*write)(void* to, host_stream_t stream, uint32_t offset, const uint8_t* data,
               uint32_t length);
  void* to;
} host_data_t;

enum {
  HOST_BUFFER = 15 * 16,   // The bytes of one read of weights.
  HOST_TAG = 16,           // The bytes of a record's tag.
  HOST_MASKS_RECORD = 10,  // The weights in a record of HOST_MASKS.
};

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

// Hands the host record `index` of a stream: `length` bytes, HOST_BUFFER at most, and a tag
// over them, the stream and the index under `key`, which never leaves the device. The records
// are public. A record is handed over once. Returns 0, or 1 when the host fails.
int host_record_put(const host_data_t* host, const uint8_t key[32], host_stream_t stream,
                    uint32_t index, const void* data, uint32_t length);

// Reads a record back. Returns 0, or 1 when the host fails or the bytes are not the record
// that was handed over, and `data` is then zeros.
int host_record_get(const host_data_t* host, const uint8_t key[32], host_stream_t stream,
                    uint32_t index, void* data, uint32_t length);

#endif
