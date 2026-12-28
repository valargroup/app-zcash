// The SDK's header that the app takes these two calls from. See cx.h.

#pragma once

#include <string.h>

#define explicit_bzero(bytes, length) memset(bytes, 0, length)
#define os_secure_memcmp(a, b, length) memcmp(a, b, length)
