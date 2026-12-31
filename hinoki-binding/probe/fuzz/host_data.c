// A fuzz target for the code that reads a host's bytes before any check of them has passed:
// the projection stage, which reads the schedule (steps.c) and the derived wires' weights
// (host_data.c) and sums them (weight_check.c), and the read of a tagged record. None of it reads
// the witness. run.sh builds it with libFuzzer and the sanitizers and runs it.
//
// An input is a byte that says how many reads the host answers, a list of patches to the
// schedule, and the bytes the host answers every other read with.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "project_stage.h"

static uint8_t schedule[STEPS_LENGTH];  // The app's own, from the file HINOKI_STEPS names.
static uint8_t patched[STEPS_LENGTH];

// What the host answers with, and how many reads it still answers.
typedef struct {
  const uint8_t* pool;
  size_t pool_size;
  uint32_t reads;
} fuzz_host_t;

// A `host_data_t` request for the weights, which the host takes.
static int fuzz_ask(void* to, const uint8_t* request, uint32_t length) {
  (void)to, (void)request, (void)length;
  return 0;
}

// A `host_data_t` read: the patched schedule, or the input's bytes over and over. A read
// outside its stream is the reader's mistake, and stops the program.
static int fuzz_read(void* to, host_stream_t stream, uint32_t offset, uint8_t* out,
                     uint32_t length) {
  fuzz_host_t* host = to;
  uint32_t size = stream == HOST_STEPS ? STEPS_LENGTH
                : stream == HOST_DERIVED ? 16 * STEPS_DERIVED : UINT32_MAX;
  if (length > HOST_BUFFER + HOST_TAG || offset > size || length > size - offset) {
    abort();
  }
  if (host->reads == 0) {
    return 1;
  }
  host->reads--;
  if (stream == HOST_STEPS) {
    memcpy(out, patched + offset, length);
    return 0;
  }
  for (uint32_t i = 0; i < length; i++) {
    out[i] = host->pool_size != 0 ? host->pool[(offset + i) % host->pool_size] : 0;
  }
  return 0;
}

// A `host_data_t` write, which nothing here makes.
static int fuzz_write(void* to, host_stream_t stream, uint32_t offset, const uint8_t* data,
                      const uint8_t* end) {
  (void)to, (void)stream, (void)offset, (void)data, (void)end;
  abort();
}

// libFuzzer's start: reads the schedule.
int LLVMFuzzerInitialize(int* argc, char*** argv) {
  (void)argc, (void)argv;
  const char* path = getenv("HINOKI_STEPS");
  FILE* file = fopen(path != NULL ? path : "data/binding_steps.bin", "rb");
  if (file == NULL || fread(schedule, 1, STEPS_LENGTH, file) != STEPS_LENGTH) {
    fprintf(stderr, "no schedule: run probe/build.sh\n");
    exit(1);
  }
  fclose(file);
  return 0;
}

// libFuzzer's run of one input.
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) {
    return 0;
  }
  // The two sizes the app uses, and two that a lost one could be: past the buffers, and not whole
  // weights.
  static const uint32_t MOST[4] = {HOST_BUFFER, 224, 0xa5a5a5a5, 230};
  // The host answers every read, or stops after the first few.
  fuzz_host_t to = {.reads = data[0] < 0x80 ? UINT32_MAX : (uint32_t)(data[0] & 0x7f) * 16};
  uint32_t patches = data[1] & 7, most = MOST[data[1] >> 3 & 3];
  data += 2, size -= 2;
  memcpy(patched, schedule, sizeof(patched));
  for (; patches != 0 && size >= 4; patches--) {
    uint32_t at = (data[0] | (uint32_t)data[1] << 8 | (uint32_t)data[2] << 16) % STEPS_LENGTH;
    uint32_t length = data[3] % 8 + 1;
    data += 4, size -= 4;
    for (uint32_t i = 0; i < length && size != 0 && at + i < STEPS_LENGTH; i++, data++, size--) {
      patched[at + i] = *data;
    }
  }
  to.pool = data;
  to.pool_size = size;
  const host_data_t host = {
      .ask = fuzz_ask, .read = fuzz_read, .write = fuzz_write, .to = &to, .most = most};

  static project_stage_t stage;
  project_claim_t claim;
  binary_claim_t binary;
  transcript_t opening;
  uint8_t random[32];
  memset(&binary, 0x5a, sizeof(binary));
  memset(random, 0xa5, sizeof(random));
  transcript_start(&opening, "fuzz");
  int failed = project_stage_run(&stage, &claim, &opening, &binary, &host, random);
  // Only the app's schedule passes. Wrong weights leave a wrong digest, which the ring switch
  // checks when it reads the slots' weights.
  if (!failed && memcmp(patched, schedule, sizeof(schedule)) != 0) {
    abort();
  }

  // A record nobody handed over does not come back, and leaves zeros.
  uint8_t record[HOST_BUFFER];
  uint32_t length = size != 0 ? data[0] % (HOST_BUFFER + 1) : 0;
  memset(record, 0xff, sizeof(record));
  to.reads = UINT32_MAX;
  if (!host_record_get(&host, random, HOST_ROUNDS, (uint32_t)size, record, length)) {
    abort();
  }
  for (uint32_t i = 0; i < length; i++) {
    if (record[i] != 0) {
      abort();
    }
  }
  return 0;
}
