// The app's screens.

#ifndef SCREEN_H
#define SCREEN_H

#include <stdbool.h>
#include <stdint.h>

// Draws the home screen, or the one that waits for the host, with a way to leave the app.
void show_home(void);

// Draws the screen of a run that is `percent` done. Stopping the run from here takes holding a
// button, or both buttons at once on a Nano, so that a stray touch doesn't end it.
void show_progress(uint32_t percent);

// Whether the user stopped the run from either screen.
bool run_stopped(void);

#endif
