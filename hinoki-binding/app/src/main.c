// The app's entries, from the dashboard and from another app, and its screens.

#include <string.h>

#include "call.h"
#include "glyphs.h"
#include "io.h"
#include "macros.h"
#include "nbgl_layout.h"
#include "nbgl_use_case.h"
#include "os.h"
#include "os_io.h"
#include "os_io_legacy.h"
#include "os_io_seph_cmd.h"
#include "os_lib.h"
#include "os_utils.h"
#include "screen.h"
#include "session.h"

// What a call that the user stops ends with.
#define STOPPED 0x6985

// How long a run takes on a Flex or a Stax, for the question before one.
#ifdef STAGES
#define RUN_TAKES "an hour"
#else
#define RUN_TAKES "90 minutes"
#endif

// Whether another app called this one.
static bool called;

// Leaves the app, or ends the other app's call.
static void quit(void) {
  if (called) {
    THROW(STOPPED);
  }
  os_sched_exit(-1);
}

// What the home screen says.
static const char* home_text(void) {
  return called ? "Waiting for your wallet" : "Open the Zcash app to use this one";
}

// The user's answer to the question on the screen, once there is one.
static enum { ASKED, APPROVED, REJECTED } user_choice;

// The progress screen's changing line, which the screen keeps a pointer to.
static char progress_line[32];

#ifdef HAVE_SE_TOUCH
enum { TOKEN_QUIT, TOKEN_CHOICE };

// Takes the touch of a button.
static void on_touch(int token, uint8_t index) {
  if (token == TOKEN_QUIT) {
    quit();
  }
  user_choice = index == 0 ? APPROVED : REJECTED;
}

// Starts an empty screen.
static nbgl_layout_t* new_screen(void) {
  nbgl_layoutDescription_t description = {.tapTuneId = NBGL_NO_TUNE, .onActionCallback = on_touch};
  return nbgl_layoutGet(&description);
}

// The app's name and a button. The SDK's own home screen takes several kilobytes more flash,
// which the Flex build does not have.
void show_home(void) {
  nbgl_layout_t* layout = new_screen();
  nbgl_layoutAddText(layout, APPNAME, home_text());
  nbgl_layoutButton_t button = {.text = "Quit",
                                .token = TOKEN_QUIT,
                                .style = BLACK_BACKGROUND,
                                .onBottom = true,
                                .tuneId = TUNE_TAP_CASUAL};
  nbgl_layoutAddButton(layout, &button);
  nbgl_layoutDraw(layout);
  nbgl_refresh();
}

void show_progress(uint32_t percent) {
  snprintf(progress_line, sizeof(progress_line), "%d%%. Keep this app open.", percent);
  nbgl_layout_t* layout = new_screen();
  nbgl_layoutAddProgressBar(layout, "Proving your key", progress_line, percent);
  nbgl_layoutAddLongPressButton(layout, "Hold to stop", TOKEN_QUIT, TUNE_TAP_CASUAL);
  nbgl_layoutDraw(layout);
  nbgl_refreshSpecial(FULL_COLOR_PARTIAL_REFRESH);
}

// Asks whether to start the proof.
static void show_question(void) {
  nbgl_layout_t* layout = new_screen();
  nbgl_layoutAddText(layout, "Prove your key switch?", "Takes about " RUN_TAKES ". Stay plugged in.");
  nbgl_layoutChoiceButtons_t buttons = {.topText = "Start",
                                        .bottomText = "Reject",
                                        .token = TOKEN_CHOICE,
                                        .style = ROUNDED_AND_FOOTER_STYLE,
                                        .tuneId = TUNE_TAP_CASUAL};
  nbgl_layoutAddChoiceButtons(layout, &buttons);
  nbgl_layoutDraw(layout);
  nbgl_refresh();
}
#else
static const char* const info_types[] = {"Version"};
static const char* const info_contents[] = {APPVERSION};
static const nbgl_contentInfoList_t info_list = {
    .nbInfos = 1,
    .infoTypes = info_types,
    .infoContents = info_contents,
};

// The SDK's home screen.
void show_home(void) {
  nbgl_useCaseHomeAndSettings(APPNAME, &C_app_16px, home_text(), INIT_HOME_PAGE, NULL, &info_list,
                              NULL, quit);
}

// Leaves the app when both buttons are pressed.
static void on_buttons(nbgl_layout_t* layout, nbgl_buttonEvent_t event) {
  UNUSED(layout);
  if (event == BUTTON_BOTH_PRESSED) {
    quit();
  }
}

void show_progress(uint32_t percent) {
  snprintf(progress_line, sizeof(progress_line), "Proving key: %d%%", percent);
  nbgl_layoutDescription_t description = {.onActionCallback = on_buttons};
  nbgl_layoutProgressBar_t bar = {
      .percentage = percent, .text = progress_line, .subText = "Press both to stop"};
  nbgl_layout_t* layout = nbgl_layoutGet(&description);
  nbgl_layoutAddProgressBar(layout, &bar);
  nbgl_layoutDraw(layout);
  nbgl_refresh();
}

// Takes the user's answer.
static void on_choice(bool approve) {
  user_choice = approve ? APPROVED : REJECTED;
}

// Asks whether to start the proof.
static void show_question(void) {
  nbgl_useCaseChoice(NULL, "Prove your key switch?", "Takes about 2 hours. Stay plugged in.",
                     "Start", "Reject", on_choice);
}
#endif

#ifdef USE_OS_IO_STACK
// Waits for an event. Returns the length of the command that it completes, if it does.
static int handle_event(void) {
  return io_legacy_apdu_rx(1);
}
#else
// The SDK's one-event cache (io/src/os_io.c), which no header declares.
extern unsigned char G_io_seph_buffer[OS_IO_SEPH_BUFFER_SIZE + 1];
extern size_t G_io_seph_buffer_size;

// Waits for an event and handles it as the SDK's own receive does, with one system call fewer for
// each USB packet. The SDK's asks for an event, is refused because the app has not ended its turn
// with the USB chip, ends the turn and asks again. Ending the turn first saves the refused call.
// An event the SDK has put aside meanwhile is taken first, and its turn is still open. Returns the
// length of the command that the event completes, if it does.
static int handle_event(void) {
  if (G_io_seph_buffer_size == 0) {
    os_io_seph_cmd_general_status();
  }
  if (G_io_seph_buffer_size == 0) {
    int length = os_io_seph_se_rx_event(G_io_seph_buffer, sizeof(G_io_seph_buffer), NULL, true, 0);
    if (length > 0) {
      G_io_seph_buffer_size = (size_t)length;
    }
  }
  return io_legacy_apdu_rx(1);
}
#endif

// Waits for a command.
int io_recv_command(void) {
  static bool started;
  if (!started) {
    started = true;
    for (int i = 0; i < 3; i++) {
      io_seproxyhal_io_heartbeat();
    }
    os_io_start();
  }
  int status = 0;
  while (status <= 0) {
    status = handle_event();
  }
  return status;
}

// Asks whether to start the proof and waits for the answer. The host has nothing to say meanwhile,
// so a command from it rejects.
static bool approved(void) {
  user_choice = ASKED;
  show_question();
  while (user_choice == ASKED) {
    if (handle_event() > 0) {
      return false;
    }
  }
  return user_choice == APPROVED;
}

#ifdef PROBE
#include "lcx_blake2.h"
#include "lcx_blake3.h"
#include "lcx_chacha.h"
#include "lcx_hmac.h"
#include "seal.h"
#include "rt/gf.h"
#include "rt/pg.h"
#include "rt/pg_cache.h"

#define PROBE_INS 0x20
#define FLASH_PAGE 512
// Flash for the probe's writes: PROBE whole flash pages, the last of which is left alone. The
// emulator refuses a write that ends where the app's flash ends.
static const uint8_t N_probe[PROBE * FLASH_PAGE];
#define PROBE_PAGES (PROBE - 1)

// Repeats one of the device's own costs `times` times, for host/probe.py to time. A build with
// PROBE set has this command, and no other build does.
static void probe(uint8_t what, uint32_t times) {
  static const uint32_t key[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  static uint32_t round;
  uint32_t nonce[3] = {0, 0, 0};
  uint8_t tag[16];
  gf_t x = {0x0123456789abcdefull, 0xfedcba9876543210ull};
  uint8_t* flash = (uint8_t*)PIC(N_probe);
  if (what == 10) {
    pg_init();
  }
  for (uint32_t i = 0; i < times; i++, round++) {
    uint8_t* page = flash + round % PROBE_PAGES * FLASH_PAGE;
    G_io_apdu_buffer[0] = (uint8_t)round;
    switch (what) {
      case 1:  // Seal a page.
        nonce[0] = round;
        (void)seal_page(key, nonce, G_io_apdu_buffer, G_io_apdu_buffer, 256, tag);
        break;
      case 2:  // 64 field multiplies.
        for (int j = 0; j < 64; j++) {
          x = gf_mul(x, x);
        }
        break;
      case 3:  // Write a whole flash page, from the app's own code so that each write differs.
        nvm_write(page, (uint8_t*)PIC(app_main) + (round & 0xff) * 4, FLASH_PAGE);
        break;
      case 4:  // Write the first half of a flash page.
        nvm_write(page, G_io_apdu_buffer, FLASH_PAGE / 2);
        break;
      case 5:  // Write the halves of a flash page in turn.
        nvm_write(flash + round % (2 * PROBE_PAGES) * (FLASH_PAGE / 2), G_io_apdu_buffer,
                  FLASH_PAGE / 2);
        break;
      case 6:  // Copy a page out of flash.
        memmove(G_io_apdu_buffer, page, 256);
        break;
      case 8:  // A system call that does next to nothing.
        os_flags();
        break;
      case 10:  // 256 word loads from two pages of the prover's memory that are in the cache.
        for (uint32_t j = 0; j < 256; j++) {
          x.lo += pg_load32(0x8000 + (j * 4 & 0x1fc));
        }
        break;
      case 11:  // 64 field multiplies of zero, to set against the 64 of case 2.
        x.lo = x.hi = 0;
        for (int j = 0; j < 64; j++) {
          x = gf_mul(x, x);
        }
        break;
      case 12:  // 256 multiplies of two words into two.
        for (uint32_t j = 0; j < 256; j++) {
          x.lo += (uint64_t)((uint32_t)x.lo | 1) * (uint32_t)(x.hi + j);
        }
        break;
      case 13:  // The same loop with the product cut to one word.
        for (uint32_t j = 0; j < 256; j++) {
          x.lo += (uint32_t)(((uint32_t)x.lo | 1) * (uint32_t)(x.hi + j));
        }
        break;
      case 15: {  // The seal's cipher alone: ChaCha20 over a page.
        cx_chacha_context_t chacha;
        uint8_t iv[16] = {0};
        iv[4] = (uint8_t)round;
        cx_chacha_init(&chacha, 20);
        if (cx_chacha_set_key(&chacha, (const uint8_t*)key, 32) != CX_OK ||
            cx_chacha_start(&chacha, iv, sizeof(iv)) != CX_OK ||
            cx_chacha_update(&chacha, G_io_apdu_buffer, G_io_apdu_buffer, 256) != CX_OK) {
          THROW(0x6f10);
        }
        break;
      }
      case 16: {  // The operating system's HMAC-SHA256 of a nonce and a page.
        cx_hmac_sha256_t hmac;
        uint8_t mac[32];
        size_t size = sizeof(mac);
        if (cx_hmac_sha256_init_no_throw(&hmac, (const uint8_t*)key, 32) != CX_OK ||
            cx_hmac_update((cx_hmac_t*)&hmac, (const uint8_t*)nonce, 12) != CX_OK ||
            cx_hmac_update((cx_hmac_t*)&hmac, G_io_apdu_buffer, 256) != CX_OK ||
            cx_hmac_final((cx_hmac_t*)&hmac, mac, &size) != CX_OK) {
          THROW(0x6f10);
        }
        break;
      }
      case 17: {  // The seal's MAC alone: keyed BLAKE3 of a nonce and a page.
        cx_blake3_t blake3;
        if (cx_blake3_init(&blake3, SEAL_BLAKE3_KEYED, (const uint8_t*)key, NULL, 0) != CX_OK ||
            cx_blake3_update(&blake3, nonce, 12) != CX_OK ||
            cx_blake3_update(&blake3, G_io_apdu_buffer, 256) != CX_OK ||
            cx_blake3_final(&blake3, tag, 16) != CX_OK) {
          THROW(0x6f10);
        }
        break;
      }
      case 18: {  // The operating system's BLAKE2b of a key, a nonce and a page.
        cx_blake2b_t blake2b;
        if (cx_blake2b_init2_no_throw(&blake2b, 128, NULL, 0, NULL, 0) != CX_OK ||
            cx_blake2b_update(&blake2b, (const uint8_t*)key, 32) != CX_OK ||
            cx_blake2b_update(&blake2b, (const uint8_t*)nonce, 12) != CX_OK ||
            cx_blake2b_update(&blake2b, G_io_apdu_buffer, 256) != CX_OK) {
          THROW(0x6f10);
        }
        cx_blake2b_final(&blake2b, tag);
        break;
      }
    }
  }
  G_io_apdu_buffer[0] = (uint8_t)x.lo;
}
#endif

// The SDK's entry for an app that the user opened. This one only works for the Zcash app.
void app_main(void) {
  show_home();
  session_wipe();
  for (;;) {
    int length = io_recv_command();
#ifdef PROBE
    if (length >= 4 && G_io_apdu_buffer[0] == SESSION_CLA && G_io_apdu_buffer[1] == PROBE_INS) {
      probe(G_io_apdu_buffer[2], G_io_apdu_buffer[3]);
      io_send_sw(0x9000);
      continue;
    }
#endif
    UNUSED(length);
    io_send_sw(0x6d00);
  }
}

// Waits for the host to start the run.
static void wait_for_start(void) {
  while (io_recv_command() < 4 || G_io_apdu_buffer[0] != SESSION_CLA ||
         G_io_apdu_buffer[1] != SESSION_INS_START) {
    io_send_sw(0x6d00);
  }
}

// Answers a call from another app (call.h) and returns to it.
static NORETURN void answer_call(const call_t* call) {
  if (call->id != CALL_ID) {
    app_exit();
  }
  if (call->command != CALL_PROVE_KEY_SWITCH) {
    // CALL_CHECK_PRESENCE, or not a command of this app, which has written nothing yet.
    os_lib_end();
  }
  // This app's RAM is the caller's, so take what it passed before using any of it. The result's
  // place is the caller's to choose, on its stack or in the data that this app clears.
  call_parameters_t passed;
  uint32_t* result = &call->parameters->result;
  memcpy(&passed, call->parameters, sizeof(passed));
  volatile bool proved = false;
  os_explicit_zero_BSS_segment();
  BEGIN_TRY {
    TRY {
      called = true;
      common_app_init();
      show_home();
      wait_for_start();
      uint16_t refused = call_refused(&passed.key_switch, passed.tag);
      if (refused != 0) {
        THROW(refused);
      }
      if (!approved()) {
        THROW(STOPPED);
      }
      proved = session_run(&passed.key_switch);
    }
    CATCH_OTHER(e) {
      session_failed(e);
    }
    FINALLY {
    }
  }
  END_TRY;
  // The caller gets all of this app's RAM back, and the run left secrets in it.
  stack_paint();
  os_explicit_zero_BSS_segment();
  *result = proved;
  os_lib_end();
}

// Where the operating system starts the app: with 0 from the dashboard, and with the address of
// the call from another app.
BOOT_SECTION int main(int arg0) {
  os_boot();
  if (arg0 == 0) {
    standalone_app_main();
  }
  answer_call((const call_t*)arg0);
}
