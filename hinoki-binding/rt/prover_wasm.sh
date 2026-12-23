#!/usr/bin/env bash
# Builds the prover core as the WebAssembly a device gets, and prints the file's path.
#
#   rt/prover_wasm.sh <level> <name> [cargo arguments]
#
# <level> is the Rust optimisation level of the prover's own code: z, s, 2 or 3. Above z its
# dependencies are built at 3. Binaryen's size pass follows, with its inlining off, which takes
# 10 KB off the app. The app, the simulator and the leak check take the prover from here, so
# that what is checked is what a device runs. <name> keeps builds with different arguments apart.
#
# CRATE=wallet builds the module that handles the wallet's requests (wallet/) instead.
set -euo pipefail
cd "$(dirname "$0")/.."
# In the Zcash app's repository cargo also reads the app's settings, whose flags need a nightly
# compiler. An empty RUSTFLAGS takes their place.
export RUSTFLAGS=

level=$1
name=$2
shift 2
crate=${CRATE:-core}
if [ "$crate" = wallet ]; then
    wallet/firmware.sh
fi
quoted=\"$level\"
case $level in [0-9]) quoted=$level ;; esac
deps=()
if [ "$level" != z ]; then
    deps=(--config 'profile.release.package."*".opt-level=3')
fi
(cd "$crate" && cargo +1.97.1 build --release --config "profile.release.opt-level=$quoted" ${deps[@]+"${deps[@]}"} \
    --target wasm32-unknown-unknown --target-dir "target-$name" "$@" 2>&1 | grep -E "^error|Finished" >&2 || true)
mkdir -p build/wasm
wasm-opt -Oz -fimfs=0 -aimfs=0 -ocimfs=0 --enable-bulk-memory --enable-sign-ext --enable-mutable-globals \
    --enable-nontrapping-float-to-int \
    "$crate/target-$name/wasm32-unknown-unknown/release/hinoki_$crate.wasm" -o "build/wasm/$crate-$name.new"
# The file keeps its date when nothing changed, so that what is built from it is not built again.
if cmp -s "build/wasm/$crate-$name.new" "build/wasm/$crate-$name.wasm"; then
    rm "build/wasm/$crate-$name.new"
else
    mv "build/wasm/$crate-$name.new" "build/wasm/$crate-$name.wasm"
fi
echo "build/wasm/$crate-$name.wasm"
