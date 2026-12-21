#!/usr/bin/env bash
# Builds the prover core as the WebAssembly a device gets, and prints the file's path.
#
#   rt/prover_wasm.sh <level> <name> [cargo arguments]
#
# <level> is the Rust optimisation level of the prover's own code: z, s, 2 or 3. Above z its
# dependencies are built at 3. Binaryen's size pass follows, with its inlining off, which takes
# 10 KB off the app. The app, the simulator and the leak check take the prover from here, so
# that what is checked is what a device runs. <name> keeps builds with different arguments apart.
# FIXED_CHALLENGES=1 builds the prover with challenges that ignore its messages, for sim/trace.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
# The prover's build for a device that pages its memory, with the field arithmetic it links
# (halo2_hinoki_paged_*) as imports. In the Zcash app's repository cargo would otherwise read
# the app's settings, whose flags need a nightly compiler.
export RUSTFLAGS="--cfg hinoki_paged -C link-arg=--import-undefined${FIXED_CHALLENGES:+ --cfg hinoki_fixed_challenges}"

level=$1
name=$2
shift 2
quoted=\"$level\"
case $level in [0-9]) quoted=$level ;; esac
deps=()
if [ "$level" != z ]; then
    deps=(--config 'profile.release.package."*".opt-level=3')
fi
(cd core && cargo +1.97.1 build --release --config "profile.release.opt-level=$quoted" ${deps[@]+"${deps[@]}"} \
    --target wasm32-unknown-unknown --target-dir "target-$name" "$@" 2>&1 | grep -E "^error|Finished" >&2 || true)
mkdir -p build/wasm
wasm-opt -Oz -fimfs=0 -aimfs=0 -ocimfs=0 --enable-bulk-memory --enable-sign-ext --enable-mutable-globals \
    --enable-nontrapping-float-to-int \
    "core/target-$name/wasm32-unknown-unknown/release/hinoki_core.wasm" -o "build/wasm/$name.new"
# The file keeps its date when nothing changed, so that what is built from it is not built again.
if cmp -s "build/wasm/$name.new" "build/wasm/$name.wasm"; then
    rm "build/wasm/$name.new"
else
    mv "build/wasm/$name.new" "build/wasm/$name.wasm"
fi
echo "build/wasm/$name.wasm"
