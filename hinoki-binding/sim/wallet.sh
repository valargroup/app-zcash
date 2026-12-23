#!/usr/bin/env bash
# Builds the simulator for the wallet module, at the app's cache size, and prints its path.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p build/wallet
wasm2c "$(CRATE=wallet rt/prover_wasm.sh z z)" -o build/wallet/wallet.c --module-name=wallet
python3 rt/w2c_patch.py build/wallet/wallet.c build/wallet/wallet_paged.c
clang -O2 -g -w -I rt -I build/wallet -I "$(brew --prefix wabt)/include" \
    -DPG_COUNT -DPG_BITS=8 -DPG_SLOTS="${SLOTS:-81}" -DPG_SLOTS_POW2=128 -DPG_COUNTER_SLOTS=10 \
    build/wallet/wallet_paged.c rt/pg_cache.c sim/wallet.c -o build/wallet/sim
echo build/wallet/sim
