// The app's steps.c for `hinoki-probe view`. Its transcript is not the proof's: it hashes the
// schedule, which the app checks against a hash it holds. So it hears, where view/transcript.c
// makes every other transcript deaf.

#undef transcript_absorb_open
#undef transcript_absorb_part
#define transcript_absorb_open view_heard_open
#define transcript_absorb_part view_heard_part
#include "../../app/src/steps.c"
