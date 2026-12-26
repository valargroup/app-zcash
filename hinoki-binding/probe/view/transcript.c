// The app's transcript, deaf to its messages, for `hinoki-probe view`. What it draws then
// follows only how much was drawn before, so runs with other secrets get the same challenges,
// as they would for the same proof. build.rs compiles this in place of the app's transcript.c.

// The app's code under other names: the nonces of its proofs of work still go in.
#undef transcript_absorb
#undef transcript_absorb_open
#undef transcript_absorb_part
#define transcript_absorb view_heard
#define transcript_absorb_open view_heard_open
#define transcript_absorb_part view_heard_part
#include "../../app/src/transcript.c"
// The names every caller uses, as view_rename.h has them.
#undef transcript_absorb
#undef transcript_absorb_open
#undef transcript_absorb_part
#include "view_rename.h"

void transcript_absorb(transcript_t* t, const void* message, uint32_t length) {
  (void)t;
  (void)message;
  (void)length;
}

void transcript_absorb_open(transcript_t* t, uint32_t length) {
  (void)t;
  (void)length;
}

void transcript_absorb_part(transcript_t* t, const void* part, uint32_t length) {
  (void)t;
  (void)part;
  (void)length;
}
