# The Hinoki binding prover as a Ledger app: the prover runs from a few kilobytes of RAM and
# keeps the rest of its memory with the host, sealed. See ../README.md.

ifeq ($(BOLOS_SDK),)
$(error Environment variable BOLOS_SDK is not set)
endif

include $(BOLOS_SDK)/Makefile.target

APPNAME      = "Hinoki binding"
APPVERSION_M = 0
APPVERSION_N = 1
APPVERSION_P = 0
APPVERSION   = "$(APPVERSION_M).$(APPVERSION_N).$(APPVERSION_P)"

APP_SOURCE_PATH += src

# STAGES=1 builds the app around another prover: prove.c's, which keeps every secret on the
# device and has no paged memory (src/prove_session.c). The Zcash app calls either build by the
# one name, so a device holds one of them.
ifeq ($(STAGES),1)
DEFINES += STAGES WITNESS_TABLE
endif

ICON_NANOSP = icons/app_14px.gif
ICON_NANOX  = icons/app_14px.gif
ICON_STAX   = icons/app_32px.gif
ICON_FLEX   = icons/app_40px.gif

# Orchard's keys, by ZIP 32, which the operating system files under jubjub.
CURVE_APP_LOAD_PARAMS = jubjub
PATH_APP_LOAD_PARAMS  = "32'/133'"
VARIANT_PARAM  = COIN
VARIANT_VALUES = hinoki_binding

# The Zcash app calls this one (src/call.h), which is of no use without it. So a device takes this
# app only with that one installed, as with the Ethereum app's plugins.
HAVE_APPLICATION_FLAG_LIBRARY = 1
DEP_APP_LOAD_PARAMS = Zcash

ENABLE_NBGL_FOR_NANO_DEVICES = 1
DISABLE_STANDARD_U2F    = 1
# The screens only format strings and small numbers. Leaving out the long formats saves flash,
# which the Flex build has under two kilobytes of.
DISABLE_STANDARD_SNPRINTF = 1
DEFINES += HAVE_SPRINTF

# The page cache. PG_SLOTS data pages of 1 << PG_BITS bytes stay in RAM.
PG_BITS          ?= 8
PG_SLOTS         ?= 99
PG_SLOTS_POW2    ?= 128
PG_COUNTER_SLOTS ?= 10
DEFINES += PG_BITS=$(PG_BITS) PG_SLOTS=$(PG_SLOTS) PG_SLOTS_POW2=$(PG_SLOTS_POW2)
DEFINES += PG_COUNTER_SLOTS=$(PG_COUNTER_SLOTS) PG_TLB=32 PG_OUTLINE
# PG_STORE_SLOTS=<pages> adds a store of that many pages in the app's flash, which takes the
# pages that leave RAM before the host does (the store in rt/pg_cache.c). Each costs a byte of
# RAM, and the build needs more flash than the SDK allows an app: see FLASH in build.sh.
ifneq ($(PG_STORE_SLOTS),)
DEFINES += PG_STORE_SLOTS=$(PG_STORE_SLOTS)
endif
# The prover's memory tops out at 8.9 MB, and this allows 12 MB of 256-byte pages. Each 64 KB
# of it costs two bytes of RAM, for the version counter of the counter page that covers it.
DEFINES += PG_MAX_PAGES=49152
ifeq ($(STAGES),1)
# The operating system's USB stack, and Bluetooth, as in the Zcash app and Ledger's own. So neither
# has to restart when the Zcash app calls this one.
ENABLE_BLUETOOTH = 1
else
# A sealed page and its header are 281 bytes going out and 279 coming in. The operating
# system's USB stack stops at 272, so the app brings its own, with room for them.
DISABLE_OS_IO_STACK_USE = 1
DEFINES += CUSTOM_IO_APDU_BUFFER_SIZE=320
endif
# The generated prover: no asserts, and no call depth counter (the stack is measured instead).
DEFINES += NDEBUG WASM_RT_NONCONFORMING_UNCHECKED_STACK_EXHAUSTION=1

# PROBE=<flash pages, two or more> adds a command that times the device's own costs. See
# host/probe.py.
ifneq ($(PROBE),)
DEFINES += PROBE=$(PROBE)
endif

APP_STACK_MIN_SIZE = $(STACK_MIN)

# The page seal is the SDK's ChaCha20 and keyed BLAKE3 (app/src/seal.h), which the operating
# system does not export.
DEFINES += HAVE_CHACHA HAVE_BLAKE3
APP_SOURCE_FILES += $(addprefix $(BOLOS_SDK)/lib_cxng/src/,cx_chacha.c cx_blake3.c cx_blake3_ref.c)

include $(BOLOS_SDK)/Makefile.standard_app

CFLAGS += -Oz
# The seal runs for every page that crosses USB, the page cache for every memory access and the
# field arithmetic for every product, so those are built for speed.
%cx_chacha.o %cx_blake3.o %cx_blake3_ref.o %pg_cache.o %gf.o: CFLAGS += -O2
# A build with STAGES has flash to spare, and a run is these files' loops.
ifeq ($(STAGES),1)
STAGE_FILES = blake3_chunk field witness witness_bits witness_window hash_bits cell_bits \
    commit_message commit_rows commit_root commit_bind commit_stage transcript exchange gf_ops \
    gate_key gate_stage bit_stage bitz_checks bitz_stage binary_stage host_data steps \
    weight_check project_stage ring_stage trace_stage open_weights open_stage bonsai
$(addprefix %,$(addsuffix .o,$(STAGE_FILES))): CFLAGS += -O2
endif
# FAST=1 builds the generated prover for speed too. Like a store, that takes more flash than the
# SDK allows an app (see FLASH in build.sh).
ifeq ($(FAST),1)
%prover_gen.o: CFLAGS += -O2
endif
