#include "host_data.h"

#include <string.h>

void host_weights_start(host_weights_t* r, host_stream_t stream, uint32_t first, uint32_t count) {
  r->stream = stream;
  r->offset = 16 * first;
  r->end = 16 * (first + count);
  r->at = r->filled = 0;
}

gf_t host_weights_next(host_weights_t* r, const host_data_t* host, int* failed) {
  gf_t value = {0, 0};
  if (r->at == r->filled) {
    uint32_t length = r->end - r->offset;
    length = length < HOST_BUFFER ? length : HOST_BUFFER;
    if (*failed || length == 0 ||
        host->read(host->to, r->stream, r->offset, r->buffer, length) != 0) {
      *failed = 1;
      return value;
    }
    r->offset += length;
    r->at = 0;
    r->filled = length;
  }
  memcpy(&value, r->buffer + r->at, sizeof(value));
  r->at += sizeof(value);
  return value;
}
