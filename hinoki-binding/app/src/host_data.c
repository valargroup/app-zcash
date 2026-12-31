#include "host_data.h"

#include <string.h>

#include "blake2s.h"
#include "os_utils.h"

void host_weights_start(host_weights_t* r, host_stream_t stream, uint32_t first, uint32_t count) {
  r->stream = stream;
  r->offset = 16 * first;
  r->end = 16 * (first + count);
  r->at = r->filled = 0;
}

gf_t host_weights_next(host_weights_t* r, const host_data_t* host, int* failed) {
  gf_t value = {0, 0};
  if (r->at == r->filled) {
    uint32_t length = host_read_length(host, r->end - r->offset);
    if (*failed || length == 0 || length % sizeof(value) != 0 ||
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

// A record on its way: the stream and the index, the bytes, and the tag.
typedef struct {
  uint32_t header[2];
  uint8_t bytes[HOST_BUFFER + HOST_TAG];
} record_t;

// Sets `tag` for a record of `length` bytes: a keyed hash of its header and bytes.
static void record_tag(record_t* r, const uint8_t key[32], host_stream_t stream, uint32_t index,
                       uint32_t length, uint8_t tag[HOST_TAG]) {
  blake2s_t h;
  uint8_t hash[32];
  r->header[0] = (uint32_t)stream;
  r->header[1] = index;
  blake2s_keyed(&h, key);
  blake2s_update(&h, r, sizeof(r->header) + length);
  blake2s_end(&h, hash);
  memcpy(tag, hash, HOST_TAG);
  explicit_bzero(&h, sizeof(h));
}

int host_record_put(const host_data_t* host, const uint8_t key[32], host_stream_t stream,
                    uint32_t index, const void* data, uint32_t length) {
  record_t r;
  if (length > HOST_BUFFER) {
    return 1;
  }
  memcpy(r.bytes, data, length);
  // A skipped instruction can have the copy start elsewhere, such as at the key.
  if (os_secure_memcmp(r.bytes, data, length) != 0) {
    return 1;
  }
  record_tag(&r, key, stream, index, length, r.bytes + length);
  return host->write(host->to, stream, index * (length + HOST_TAG), r.bytes,
                     r.bytes + length + HOST_TAG) != 0;
}

int host_record_get(const host_data_t* host, const uint8_t key[32], host_stream_t stream,
                    uint32_t index, void* data, uint32_t length) {
  record_t r;
  uint8_t tag[HOST_TAG];
  // A caller that goes on after a failure works with zeros, not with what its memory held.
  memset(data, 0, length);
  if (length > HOST_BUFFER ||
      host->read(host->to, stream, index * (length + HOST_TAG), r.bytes, length + HOST_TAG) != 0) {
    return 1;
  }
  record_tag(&r, key, stream, index, length, tag);
  if (os_secure_memcmp(tag, r.bytes + length, HOST_TAG) != 0) {
    return 1;
  }
  memcpy(data, r.bytes, length);
  return 0;
}
