# The Zcash Prover app, which the Zcash app calls for a key switch. See ../README.md.

ifeq ($(BOLOS_SDK),)
$(error Environment variable BOLOS_SDK is not set)
endif

include $(BOLOS_SDK)/Makefile.target

APPNAME      = "Zcash Prover"
APPVERSION_M = 0
APPVERSION_N = 1
APPVERSION_P = 0
APPVERSION   = "$(APPVERSION_M).$(APPVERSION_N).$(APPVERSION_P)"

APP_SOURCE_PATH += src

ICON_NANOSP = icons/app_14px.gif
ICON_STAX   = icons/app_32px.gif
ICON_FLEX   = icons/app_40px.gif
ICON_APEX_P = icons/app_32px.gif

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
DISABLE_STANDARD_U2F = 1
# The system's USB code, and Bluetooth, as in the Zcash app and Ledger's own. So neither has to
# restart when the Zcash app calls this one.
ENABLE_BLUETOOTH = 1
# The screens only format strings and small numbers.
DISABLE_STANDARD_SNPRINTF = 1
DEFINES += HAVE_SPRINTF
DEFINES += NDEBUG
# The SDK would leave the app at once when the host asks it to quit, with a run's secrets still in
# RAM. src/main.c answers the SDK's commands instead.
DEFINES += HAVE_BOLOS_NO_DEFAULT_APDU

# A run goes 5,180 bytes deep in the emulator, and 5,256 on a Flex.
APP_STACK_MIN_SIZE = 6000

# Three tables, which are too long to read and quick to make. One is made again when its script
# has changed since.
TABLES := $(shell mkdir -p src/gen; \
    made() { test -s "$$1" && test "$$1" -nt "$$2"; }; \
    made src/gen/gf_powers.h gf_tables.py || python3 gf_tables.py src/gen/gf_powers.h; \
    made src/gen/bitz_powers.h bitz_table.py || python3 bitz_table.py > src/gen/bitz_powers.h; \
    made src/gen/curve_table.h curve_table.py || python3 curve_table.py > src/gen/curve_table.h)

include $(BOLOS_SDK)/Makefile.standard_app

CFLAGS += -Oz
# A run is these files' loops. Built for speed they still leave about 3 KB of a Flex's flash.
FAST = gf blake2s field witness witness_bits witness_window hash_bits cell_bits \
    commit_message commit_rows commit_root commit_bind commit_stage transcript exchange gf_ops \
    gate_key gate_stage bit_stage bitz_checks bitz_stage binary_stage host_data steps \
    weight_check project_stage ring_stage trace_stage open_weights open_stage
$(addprefix %,$(addsuffix .o,$(FAST))): CFLAGS += -O2
# Leaves out the SDK's command that opens an app's settings and info pages, which take 15 KB. This
# app has no settings, and its home screen leads to its info.
%os_io_default_apdu.o: DEFINES := $(filter-out NBGL_USE_CASE,$(DEFINES))
# The SDK's code has a variable that only its answers to its own commands use.
%os_io_legacy.o: CFLAGS += -Wno-unused-variable
