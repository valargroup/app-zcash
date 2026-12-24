// Calls the proof app with the key switch and the tag that a host gives it, and then says what the
// proof app left in the RAM the two share. For the emulator only.

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "../../app/src/call.h"
#include "io.h"
#include "os.h"
#include "os_lib.h"

extern uint8_t _bss;

// Whether the proof app cleared this byte: it zeroes its data and paints its stack.
static inline bool cleared(uint8_t byte) {
  return byte == 0 || byte == 0xa5;
}

// The SDK's entry. The host's first command has the call. After the call each command gets the
// call's result, a number and up to 240 bytes: how many there are from the first byte the proof app
// did not clear to the last, and those from 240 times the command's third byte on.
void app_main(void) {
  call_parameters_t passed = {0};
  const size_t length = offsetof(call_parameters_t, result);
  char name[] = "Hinoki binding";
  io_init();
  while (io_recv_command() != 5 + (int)length) {
    io_send_sw(0x6d00);
  }
  memcpy(&passed, G_io_apdu_buffer + 5, length);
  io_send_sw(0x9000);
  unsigned int call[] = {(unsigned int)name, CALL_ID, CALL_PROVE_KEY_SWITCH, 0,
                         (unsigned int)&passed};
  os_lib_call(call);

  uint8_t* end;
  __asm volatile("mov %0, sp" : "=r"(end));
  uint8_t* first = &_bss;
  while (first < end && cleared(*first)) {
    first++;
  }
  while (end > first && cleared(end[-1])) {
    end--;
  }
  uint8_t left[960];
  const uint32_t count = (uint32_t)(end - first), after[] = {passed.result, count};
  memcpy(left, first, MIN(count, sizeof(left)));
  common_app_init();
  io_init();
  for (;;) {
    io_recv_command();
    const buffer_t answer[] = {{.ptr = (const uint8_t*)after, .size = sizeof(after)},
                               {.ptr = left + 240 * (G_io_apdu_buffer[2] % 4), .size = 240}};
    io_send_response_buffers(answer, 2, 0x9000);
  }
}
