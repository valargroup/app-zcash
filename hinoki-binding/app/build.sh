#!/usr/bin/env bash
# Builds the Ledger app in Ledger's builder image.
#
#   app/build.sh [nanos2|flex|stax|apex_p] [extra make variables]
#
# FLASH=<size> links the app into that much flash, as in FLASH=1024K, where the SDK's linker
# script allows 400K. A build with a store (PG_STORE_SLOTS) needs it.
#
# The prover core is built for wasm32 at the smallest size, converted to C, patched to page its
# memory, and compiled with the app. CORE_OPT=<s, 2 or 3> builds the prover's own code at that
# Rust optimisation level and its dependencies at 3, where both are otherwise at z, the
# smallest. That is faster and larger: 70 KB more flash at s.
set -euo pipefail
cd "$(dirname "$0")/.."
# In the Zcash app's repository cargo also reads the app's settings, whose flags need a nightly
# compiler. An empty RUSTFLAGS takes their place.
export RUSTFLAGS=

target=${1:-nanos2}
shift || true
image=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest

level=${CORE_OPT:-z}
gen=app/src/gen
mkdir -p "$gen" app/src/rt build/dev
sim/data.sh
app/digests.py data > "$gen/digests.h"
# The wallet module is always at z. It runs for a minute or two of a run.
cp "$(rt/prover_wasm.sh "$level" "$level")" build/dev/prover.wasm
cp "$(CRATE=wallet rt/prover_wasm.sh z z)" build/dev/wallet.wasm
for module in prover wallet; do
    wasm2c "build/dev/$module.wasm" -o "build/dev/$module.c" --module-name="$module"
    python3 rt/w2c_patch.py "build/dev/$module.c" "$gen/$module-paged.inc"
    cp "build/dev/$module.h" "$gen/"
done
# The SDK has its own jmp_buf, which the C library's setjmp.h would define again.
sed 's|#include <setjmp.h>|#include "exceptions.h"|' "$(brew --prefix wabt)/include/wasm-rt.h" \
    > "$gen/wasm-rt.h"
python3 rt/gf_tables.py app/src/rt/gf_powers.h
cp rt/pg.h rt/pg_cache.h rt/pg_cache.c rt/pg_override.h rt/gf.h rt/gf.c app/src/rt/

case "$target" in
    nanos2) sdk='$NANOSP_SDK' ;;
    flex) sdk='$FLEX_SDK' ;;
    stax) sdk='$STAX_SDK' ;;
    apex_p) sdk='$APEX_P_SDK' ;;
    *) echo "unknown target $target" >&2; exit 1 ;;
esac
# make does not see a changed variable, so a build with other variables than the last starts
# clean.
clean=
if [ "$(cat build/dev/variables 2>/dev/null)" != "$target $* ${FLASH:-} $level" ]; then
    clean="make BOLOS_SDK=$sdk clean;"
fi
echo "$target $* ${FLASH:-} $level" > build/dev/variables
# The container is thrown away after the build, so the SDK is changed in place. The operating
# system only finds an app's pictures, texts and callbacks in its first 400 KB, so a larger app has
# the generated code last.
flash=${FLASH:+"sed -i 's/LENGTH = 400K/LENGTH = $FLASH/' $sdk/target/*/script.ld;
    sed -i -e 's/^    \*(\.text\*)/    *(EXCLUDE_FILE(*_gen.o) .text*)/' \
        -e 's/^    \*(\.rodata\.N\[^_\]\*)/&\n    *_gen.o(.text*)/' $sdk/target/common.ld;"}
docker run --rm -v "$PWD":/work -w /work/app "$image" sh -c "
    [ -f icons/app_14px.gif ] || python3 icons.py
    $flash
    $clean
    make -j8 BOLOS_SDK=$sdk STACK_MIN=${STACK_MIN:-6000} $*"
