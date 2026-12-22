// The SDK's header that app/src/witness.c takes explicit_bzero from. See cx.h.

#pragma once

#include <string.h>

#define explicit_bzero(bytes, length) memset(bytes, 0, length)
