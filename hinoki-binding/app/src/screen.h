// The app's screens.

#ifndef SCREEN_H
#define SCREEN_H

#include <stdint.h>

// The stack to leave show_progress. It took 542 bytes on a Flex in the emulator.
#define SCREEN_STACK 800

// Draws the home screen, or the one that waits for the host, with a way to leave the app.
void show_home(void);

// Draws the screen of a run that is `percent` done. Stopping the run from here takes holding a
// button, or both buttons at once on a Nano, so that a stray touch doesn't end it.
void show_progress(uint32_t percent);

#endif
