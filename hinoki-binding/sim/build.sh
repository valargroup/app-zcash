#!/usr/bin/env bash
# Builds the prover core for wasm32, converts it to C, and builds the host simulator.
#
#   sim/build.sh [page bits] [data slots] [counter slots] [lookaside entries]
#
# STORE=<pages> adds a store of that many pages (see the store in rt/pg_cache.c). CORE_OPT=<z, s,
# 2 or 3> takes the prover as a device build at that level gets it (see rt/prover_wasm.sh).
# Without it the prover is built at level 3 with no size pass, which is quicker to build and run.
set -euo pipefail
cd "$(dirname "$0")/.."
# In the Zcash app's repository cargo also reads the app's settings, whose flags need a nightly
# compiler. An empty RUSTFLAGS takes their place.
export RUSTFLAGS=

bits=${1:-8}
slots=${2:-64}
counters=${3:-4}
tlb=${4:-32}
pow2=1
while [ "$pow2" -lt "$slots" ]; do pow2=$((pow2 * 2)); done

mkdir -p build
wasm=core/target/wasm32-unknown-unknown/release/hinoki_core.wasm
if [ -n "${CORE_OPT:-}" ]; then
    wasm=$(rt/prover_wasm.sh "$CORE_OPT" "$CORE_OPT")
elif [ ! -f build/prover.c ] || [ "${REBUILD:-}" = 1 ]; then
    (cd core && cargo +1.97.1 build --release --target wasm32-unknown-unknown)
fi
if [ ! -f build/prover.c ] || [ "$wasm" -nt build/prover.c ] || [ "${REBUILD:-}" = 1 ]; then
    wasm2c "$wasm" -o build/prover.c --module-name=prover
    python3 rt/w2c_patch.py build/prover.c build/prover_paged.c
fi

python3 rt/gf_tables.py build/gf_powers.h
# The host's part of the ring switch, for the page server and the probe. See host/weights.c.
clang -O2 -I rt -I build -DWEIGHTS_MAIN host/weights.c rt/gf.c -o build/weights

# The key as the device reads it: postcard, not zstd. A device has no room to unpack zstd's
# window, and the key is public, so the host unpacks it.
if [ ! -f data/binding_key.bin ]; then
    zstd -d -q data/binding_key_split.zst -o data/binding_key.bin
fi
# The schedule as the device reads it: a stream of steps, not zstd frames. Unpacking a frame
# takes 40 to 100 KB, which the device would page out and back in.
if [ ! -f data/binding_steps.bin ]; then
    (cd probe && cargo +1.97.1 build --release 2>&1 | grep -E "^error|Finished")
    probe/target/release/hinoki-probe data --expand | tail -2
fi

# The generated C depends only on the page size and the lookaside size, and takes a minute or
# two to compile, so its object is kept.
object=build/prover-$bits-$tlb.o
if [ ! -f "$object" ] || [ build/prover_paged.c -nt "$object" ]; then
    clang -O2 -w -c -I rt -I build -I "$(brew --prefix wabt)/include" \
        -DPG_COUNT -DPG_BITS="$bits" -DPG_TLB="$tlb" build/prover_paged.c -o "$object"
fi
out=build/sim-$bits-$slots-$counters-$tlb${STORE:+-store$STORE}${SUFFIX:-}
clang -O2 -g -w -I rt -I host -I build -I "$(brew --prefix wabt)/include" \
    -DPG_COUNT -DPG_BITS="$bits" -DPG_SLOTS="$slots" -DPG_SLOTS_POW2="$pow2" \
    -DPG_COUNTER_SLOTS="$counters" -DPG_TLB="$tlb" ${STORE:+-DPG_STORE_SLOTS=$STORE} ${EXTRA:-} \
    "$object" rt/pg_cache.c rt/gf.c host/weights.c sim/main.c -o "$out"
echo "$out"
