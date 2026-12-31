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
#include "os_io_default_apdu.h"
#include "os_io_legacy.h"
#include "os_lib.h"
#include "os_utils.h"
#include "screen.h"
#include "session.h"

// Whether another app called this one.
static bool called;
// Whether the user, or the host, ended that app's call.
static bool stopped;

// Leaves the app, or has the other app's call end.
static void quit(void) {
  if (!called) {
    os_sched_exit(-1);
  }
  stopped = true;
}

bool run_stopped(void) {
  return stopped;
}

// What the home screen says.
static const char* home_text(void) {
  return called ? "Waiting for your wallet" : "Open the Zcash app to use this one";
}

// The progress screen's changing line, which the screen keeps a pointer to.
static char progress_line[32];

#ifdef HAVE_SE_TOUCH
enum { TOKEN_QUIT };

// Takes the touch of a button.
static void on_touch(int token, uint8_t index) {
  UNUSED(index);
  if (token == TOKEN_QUIT) {
    quit();
  }
}

// Starts an empty screen.
static nbgl_layout_t* new_screen(void) {
  nbgl_layoutDescription_t description = {.tapTuneId = NBGL_NO_TUNE, .onActionCallback = on_touch};
  return nbgl_layoutGet(&description);
}

// The app's name and a button. The SDK's own home screen takes several kilobytes more flash.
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
  snprintf(progress_line, sizeof(progress_line), "Proving your key: %d%%", percent);
  nbgl_layout_t* layout = new_screen();
  // How long a Flex takes over either link.
  nbgl_layoutAddProgressBar(
      layout, progress_line,
      G_io_app.apdu_media == IO_APDU_MEDIA_BLE
          ? "Takes about 25 minutes.\nStay near your wallet and\nkeep this app open."
          : "Takes about 15 minutes.\nStay plugged in and keep\nthis app open.",
      percent);
  nbgl_layoutAddLongPressButton(layout, "Hold to stop", TOKEN_QUIT, TUNE_TAP_CASUAL);
  nbgl_layoutDraw(layout);
  nbgl_refreshSpecial(FULL_COLOR_PARTIAL_REFRESH);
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

#endif

// Waits for an event. Returns the length of the command that it completes, if it does.
static int handle_event(void) {
  return io_legacy_apdu_rx(1);
}

// Answers one of the commands that every app has, such as the one that asks for its name, by the
// SDK's own code. The one to quit ends a call as the user does, so that the run's secrets are
// wiped.
static void answer_default(int length) {
  size_t answered = sizeof(G_io_tx_buffer) - 2;
  os_io_apdu_post_action_t action = OS_IO_APDU_POST_ACTION_NONE;
  bolos_err_t status =
      os_io_handle_default_apdu(G_io_apdu_buffer, length, G_io_tx_buffer, &answered, &action);
  if (status != SWO_SUCCESS) {
    answered = 0;
  }
  U2BE_ENCODE(G_io_tx_buffer, answered, status);
  io_legacy_apdu_tx(G_io_tx_buffer, answered + 2);
  if (action == OS_IO_APDU_POST_ACTION_EXIT) {
    quit();
  }
}

// Waits for a command of this app's. Returns its length, or 0 once the user or the host has
// stopped the call.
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
  while (status <= 0 && !stopped) {
    status = handle_event();
    if (status > 0 && G_io_apdu_buffer[0] == DEFAULT_APDU_CLA) {
      answer_default(status);
      status = 0;
    }
  }
  return MAX(status, 0);
}

// The SDK's entry for an app that the user opened. This one only works for the Zcash app.
void app_main(void) {
  show_home();
  session_wipe();
  for (;;) {
    int length = io_recv_command();
    UNUSED(length);
    io_send_sw(SWO_INVALID_INS);
  }
}

// Waits for the host to start the run, checks the call and makes the proof. Returns as
// session_run does.
static uint16_t prove_call(const call_parameters_t* passed, bool* proved) {
  while (io_recv_command() < 4 || G_io_apdu_buffer[0] != SESSION_CLA ||
         G_io_apdu_buffer[1] != SESSION_INS_START) {
    if (stopped) {
      return STOPPED;
    }
    io_send_sw(SWO_INVALID_INS);
  }
  uint16_t refused = call_refused(&passed->key_switch, passed->tag);
  return refused != 0 ? refused : session_run(&passed->key_switch, proved);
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
  bool proved = false;
  os_explicit_zero_BSS_segment();
  // This app throws nothing, but the operating system's calls do when they fail.
  BEGIN_TRY {
    TRY {
      called = true;
      common_app_init();
      show_home();
      uint16_t failed = prove_call(&passed, &proved);
      if (failed != 0) {
        session_failed(failed);
      }
    }
    CATCH_OTHER(e) {
      proved = false;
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
