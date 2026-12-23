// The app's screens.

#ifndef SCREEN_H
#define SCREEN_H

#include <stdbool.h>
#include <stdint.h>

// The stack to leave show_progress. It took 542 bytes on a Flex in the emulator.
#define SCREEN_STACK 800

// Draws the home screen, with a way to leave the app.
void show_home(void);

// The most bytes of lines ask_to_switch takes. REVIEW_BYTES in wallet/src/lib.rs.
#define SCREEN_LINES 1024

// Asks the user whether to share the viewing key with the wallet, and waits for the answer.
bool ask_to_pair(void);

// Shows the user a key switch and waits for the answer. `lines` holds a label and its value in
// turn, each ended by a zero byte, in `length` bytes.
bool ask_to_switch(const char* lines, uint32_t length);

// Draws the screen for the time it takes to check a request.
void show_checking(void);

// Draws the screen of a run that is `percent` done. Stopping the run from here takes holding a
// button, or both buttons at once on a Nano, so that a stray touch doesn't end it.
void show_progress(uint32_t percent);

#endif
