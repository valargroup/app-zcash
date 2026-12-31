// One run of prove.c's prover for the host. Every secret stays on the device: the host holds
// public data, which the stages check when they read it back, and takes the proof. The requests
// are in session.h.

#include <string.h>

#include "cx.h"
#include "io.h"
#include "os.h"
#include "os_io_legacy.h"
#include "os_utils.h"
#include "prove.h"
#include "screen.h"
#include "session.h"
#include "spending_key.h"
#include "usbd_ledger.h"
#include "ux.h"

// The run's memory, what it drew at random and the key it proves. All are cleared when the
// run ends.
static prove_t memory;
static prove_seeds_t seeds;
static witness_input_t input;

// The request being built: a header, and a record with its tag at most.
#define REQUEST_HEADER 6
#define REQUEST_BYTES (HOST_BUFFER + HOST_TAG)
static uint8_t request[REQUEST_HEADER + REQUEST_BYTES];
// The bytes of one read over USB. A report carries 59 bytes of a command, so this many take four
// reports and HOST_BUFFER takes five. Over Bluetooth both take two frames.
#define USB_READ 224
_Static_assert(USB_READ <= HOST_BUFFER && USB_READ % 16 == 0 && HOST_BUFFER % 16 == 0,
               "a read is whole weights and fits its buffer");
// The bytes of the host's last answer, in the command buffer.
static const uint8_t* answer;

// Requests between the calls that put off the device's auto-lock and power-off, and how far
// each call puts off the lock.
#define LOCK_DELAY_EVERY 64
#define LOCK_DELAY_MS 120000
// Requests between the ticks taken within a pass. A pass that makes this many takes seconds.
#define TICK_EVERY 512
// The most ticks a finger on the screen gets at a time. A hold of the stop button takes 12.
#define TOUCH_TICKS 20
// The requests this run has made.
static uint32_t asks;

// The stage the run is in, and the requests made before it.
static prove_stage_t stage_now;
static uint32_t asks_before;
static uint32_t percent_shown;

// The percents from one drawing of the progress to the next. Each holds a run up for 0.8 seconds on
// a Flex, and over Bluetooth a step takes up to 50.
#define PROGRESS_STEP 3

// For the host's log.
static const char* const STAGE_NAMES[PROVE_STAGES] = {
    "Commitment",     "Pallas gates", "Bit sumcheck",  "Opening: BitZ",       "Opening: hash circuit",
    "Opening: weights", "Opening: ring switch", "Opening: trace packing", "Opening: rows",
};
// A stage's requests, and its share of a run's time in percent, about halfway between USB's and
// Bluetooth's. Only the progress on the screen depends on either. It counts requests because a
// stage can make thousands in one pass, which takes minutes over Bluetooth.
static const uint16_t STAGE_ASKS[PROVE_STAGES] = {207, 15, 41, 1128, 9, 8622, 11721, 64, 3100};
static const uint8_t STAGE_SHARE[PROVE_STAGES] = {7, 0, 3, 27, 1, 18, 27, 0, 17};

// Bounds of the app's stack, from the linker.
extern uint8_t _stack[];
extern uint8_t _estack[];

#define STACK_PAINT 0xa5

// Marks the unused stack, so that stack_used can tell how deep the run went, and wipes what an
// earlier call left there.
void stack_paint(void) {
  volatile uint8_t here;
  for (uint8_t* at = _stack; at < (uint8_t*)&here - 64; at++) {
    *at = STACK_PAINT;
  }
}

// The most stack used since stack_paint, in bytes.
static uint32_t stack_used(void) {
  uint8_t* at = _stack;
  while (at < _estack && *at == STACK_PAINT) {
    at++;
  }
  return (uint32_t)((uintptr_t)_estack - (uintptr_t)at);
}

static bool ticked;

// The SDK calls this for each tick that reaches the app.
void app_ticker_event_callback(void) {
  ticked = true;
}

// Waits for a tick, 100 ms at most, and passes it to the operating system. The system puts the
// lock off from the time of the last tick it was given. A run gives it few otherwise, because
// the SDK drops the ticks that come while a request leaves.
static void take_tick(void) {
  ticked = false;
  while (!ticked) {
    if (io_legacy_apdu_rx(1) > 0) {
      // A host that lost the link asks for a request that is not made yet. It asks again.
      io_send_sw(SWO_COMMAND_NOT_ACCEPTED);
    }
  }
}

// Puts off the device's auto-lock and restarts its power-off timer. A run outlasts both, and
// a locked device refuses the host's answers.
static void stay_awake(void) {
  G_ux_params.ux_id = BOLOS_UX_DELAY_LOCK;
  G_ux_params.u.lock_delay.delay_ms = LOCK_DELAY_MS;
  G_ux_params.len = sizeof(G_ux_params.u.lock_delay);
  os_ux(&G_ux_params);
  G_ux_params.ux_id = BOLOS_UX_WAKE_UP;
  G_ux_params.len = 0;
  os_ux(&G_ux_params);
}

#ifdef HAVE_SE_TOUCH
// Whether a finger is on the screen, and where.
static bool touched(io_touch_info_t* touch) {
  touch_get_last_info(touch);
  return touch->state == SEPROXYHAL_TAG_FINGER_EVENT_TOUCH;
}
#endif

// Lets a finger on the screen hold the stop button. The SDK counts a hold in the ticks that reach
// the app, and its send drops most of them, and the event that starts a touch.
static void follow_touch(void) {
#ifdef HAVE_SE_TOUCH
  io_touch_info_t touch;
  if (!touched(&touch)) {
    return;
  }
  uint8_t event[11] = {SEPROXYHAL_TAG_FINGER_EVENT, 0, 8, SEPROXYHAL_TAG_FINGER_EVENT_TOUCH};
  U2BE_ENCODE(event, 4, touch.x);
  U2BE_ENCODE(event, 6, touch.y);
  ux_process_finger_event(event);
  for (uint32_t ticks = 0; ticks < TOUCH_TICKS && !run_stopped() && touched(&touch); ticks++) {
    take_tick();
  }
#endif
}

// Draws the run's progress when it has moved by PROGRESS_STEP.
static void update_progress(void) {
  uint32_t before = 0;
  for (uint32_t stage = 0; stage < stage_now; stage++) {
    before += STAGE_SHARE[stage];
  }
  uint32_t most = STAGE_ASKS[stage_now];
  uint32_t percent = before + STAGE_SHARE[stage_now] * MIN(asks - asks_before, most) / most;
  percent = MIN(percent, 99);
  percent -= percent % PROGRESS_STEP;
  if (percent == percent_shown) {
    return;
  }
#ifdef HAVE_SE_TOUCH
  // A new screen would start a hold of its button over.
  io_touch_info_t touch;
  if (touched(&touch)) {
    return;
  }
#endif
  show_progress(percent);
  percent_shown = percent;
}

// Sends `length` bytes of `request` and a status.
static void send_request(uint32_t length, uint16_t status) {
  memcpy(G_io_tx_buffer, request, length);
  U2BE_ENCODE(G_io_tx_buffer, length, status);
  io_legacy_apdu_tx(G_io_tx_buffer, length + 2);
}

// Sends `length` bytes of `request`, again for each REPEAT command, and waits for the host's
// answer, a CONTINUE command in the short form or the extended one. Returns the answer's
// length and leaves `answer` at its bytes, or returns -1 when the host answered out of turn or
// the user stopped the run.
static int ask(uint32_t length) {
  if (++asks % LOCK_DELAY_EVERY == 0) {
    if (asks % TICK_EVERY == 0) {
      take_tick();
    }
    stay_awake();
    follow_touch();
    update_progress();
  }
  if (run_stopped()) {
    return -1;
  }
  send_request(length, SWO_SUCCESS);
  int received = io_recv_command();
  while (received >= 4 && G_io_apdu_buffer[0] == SESSION_CLA &&
         G_io_apdu_buffer[1] == SESSION_INS_REPEAT) {
    send_request(length, SESSION_SW_REPEATED);
    received = io_recv_command();
  }
  if (received < 5 || G_io_apdu_buffer[0] != SESSION_CLA ||
      G_io_apdu_buffer[1] != SESSION_INS_CONTINUE) {
    return -1;
  }
  if (G_io_apdu_buffer[4] == received - 5) {
    answer = G_io_apdu_buffer + 5;
    return received - 5;
  }
  if (received < 7 || G_io_apdu_buffer[4] != 0 ||
      (G_io_apdu_buffer[5] << 8 | G_io_apdu_buffer[6]) != received - 7) {
    return -1;
  }
  answer = G_io_apdu_buffer + 7;
  return received - 7;
}

// Sends the first `header` bytes of `request`, and after them the next bytes from `data` up to
// `end`. The host answers with nothing. Returns where the next part starts, or NULL when the host
// fails or `end` is not near.
//
// With an instruction skipped, a length or an address can be anything, and the seeds and the key are
// in the same memory. So every byte is checked against `end`, and `end` against `data`.
static const uint8_t* send_part(uint32_t header, const uint8_t* data, const uint8_t* end) {
  uint32_t length = header;
  if ((uint32_t)(end - data) > PROVE_MOST) {
    return NULL;
  }
  while (data < end && length < header + REQUEST_BYTES) {
    request[length++] = *data++;
  }
  return ask(length) == 0 ? data : NULL;
}

// host_data.h's `ask`.
static int host_ask(void* to, const uint8_t* bytes, uint32_t length) {
  UNUSED(to);
  const uint8_t* end = bytes + length;
  while (bytes != end) {
    request[0] = REQUEST_WEIGHTS;
    request[1] = (uint32_t)(end - bytes) > REQUEST_BYTES;
    bytes = send_part(2, bytes, end);
    if (bytes == NULL) {
      return 1;
    }
  }
  return 0;
}

// host_data.h's `read`.
static int host_read(void* to, host_stream_t stream, uint32_t offset, uint8_t* out,
                     uint32_t length) {
  UNUSED(to);
  while (length > 0) {
    uint32_t part = MIN(length, (uint32_t)REQUEST_BYTES);
    request[0] = REQUEST_READ;
    request[1] = (uint8_t)stream;
    memcpy(request + 2, &offset, 4);
    request[6] = (uint8_t)part;
    request[7] = (uint8_t)(part >> 8);
    if (ask(8) != (int)part) {
      return 1;
    }
    memcpy(out, answer, part);
    out += part;
    offset += part;
    length -= part;
  }
  return 0;
}

// host_data.h's `write`.
static int host_write(void* to, host_stream_t stream, uint32_t offset, const uint8_t* data,
                      const uint8_t* end) {
  UNUSED(to);
  request[0] = REQUEST_KEEP;
  request[1] = (uint8_t)stream;
  memcpy(request + 2, &offset, 4);
  return send_part(REQUEST_HEADER, data, end) != end;
}

// prove.h's `proof`.
static int on_proof(void* to, int second, const uint8_t* bytes, uint32_t length) {
  UNUSED(to);
  const uint8_t* end = bytes + length;
  while (bytes != end) {
    request[0] = second ? REQUEST_SECOND : REQUEST_RESPONSE;
    bytes = send_part(1, bytes, end);
    if (bytes == NULL) {
      return 1;
    }
  }
  return 0;
}

// Looks at the screen and puts the lock off, between two passes. A touch from during the last pass
// only reaches the app with the events taken here. After a long pass a tick is due, so there is no
// wait for it.
static void between_passes(void) {
  take_tick();
  stay_awake();
  follow_touch();
}

// prove.h's `pass`: tells the host of the pass, with the stage's name when it is the stage's
// first. That keeps the device listening to its screen and to USB between passes, which can
// be seconds apart with no other request.
static int on_pass(void* to, prove_stage_t stage) {
  UNUSED(to);
  uint32_t length = 1;
  if (stage != stage_now) {
    stage_now = stage;
    asks_before = asks;
    const char* name = (const char*)PIC(STAGE_NAMES[stage]);
    length += strlen(name);
    memcpy(request + 1, name, length - 1);
  }
  between_passes();
  update_progress();
  request[0] = REQUEST_STAGE;
  return ask(length) != 0;
}

void session_wipe(void) {
  explicit_bzero(&memory, sizeof(memory));
  explicit_bzero(&seeds, sizeof(seeds));
  explicit_bzero(&input, sizeof(input));
}

uint16_t session_run(const key_switch_t* key_switch, bool* proved) {
  // A constant that holds addresses is linked at one address and runs at another.
  const prove_link_t link = {
      .host = {.ask = PIC(host_ask),
               .read = PIC(host_read),
               .write = PIC(host_write),
               .most = G_io_app.apdu_media == IO_APDU_MEDIA_BLE ? HOST_BUFFER : USB_READ},
      .proof = PIC(on_proof),
      .pass = PIC(on_pass),
  };
  stack_paint();
  explicit_bzero(&input, sizeof(input));
  memcpy(input.extra, key_switch->nullifier, sizeof(key_switch->nullifier));
  memcpy(input.signed_message, key_switch->sighash, sizeof(input.signed_message));
  if (spending_key(input.key) || witness_start(&input)) {
    return FAILED_KEY;
  }
  asks = percent_shown = 0;
  stage_now = PROVE_STAGES;
  show_progress(0);
  cx_trng_get_random_data((uint8_t*)&seeds, sizeof(seeds));
  prove_seeds(&input, &seeds);
  int failed = prove_run(&memory, &input, &seeds, &link);
  session_wipe();
  if (run_stopped()) {
    return STOPPED;
  }
  *proved = failed == 0;
  uint32_t report[3] = {(uint32_t)(failed == 0 ? 1 : -failed), stack_used(), asks};
  request[0] = REQUEST_DONE;
  memcpy(request + 1, report, sizeof(report));
  io_send_response_pointer(request, 1 + sizeof(report), SWO_SUCCESS);
  return 0;
}

void session_failed(uint16_t status) {
  session_wipe();
  io_send_sw(status);
}
