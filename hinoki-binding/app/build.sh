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
quoted=\"$level\"
case $level in [0-9]) quoted=$level ;; esac
deps=()
if [ "$level" != z ]; then
    deps=(--config 'profile.release.package."*".opt-level=3')
fi
(cd core && cargo +1.97.1 build --release --config "profile.release.opt-level=$quoted" ${deps[@]+"${deps[@]}"} \
    --target wasm32-unknown-unknown --target-dir "target-$level" 2>&1 | grep -E "^error|Finished" || true)
gen=app/src/gen
mkdir -p "$gen" app/src/rt build/dev
# Binaryen's size pass with its inlining off takes 10 KB off the app, which has 400 KB of flash.
wasm-opt -Oz -fimfs=0 -aimfs=0 -ocimfs=0 --enable-bulk-memory --enable-sign-ext --enable-mutable-globals \
    --enable-nontrapping-float-to-int \
    "core/target-$level/wasm32-unknown-unknown/release/hinoki_core.wasm" -o build/dev/prover.wasm
wasm2c build/dev/prover.wasm -o build/dev/prover.c --module-name=prover
python3 rt/w2c_patch.py build/dev/prover.c "$gen/prover-paged.inc"
cp build/dev/prover.h "$gen/"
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
# The container is thrown away after the build, so the SDK's linker script is changed in place.
flash=${FLASH:+"sed -i 's/LENGTH = 400K/LENGTH = $FLASH/' $sdk/target/*/script.ld;"}
docker run --rm -v "$PWD":/work -w /work/app "$image" sh -c "
    [ -f icons/app_14px.gif ] || python3 icons.py
    $flash
    $clean
    make -j8 BOLOS_SDK=$sdk STACK_MIN=${STACK_MIN:-6000} $*"
