#!/usr/bin/env bash
# Builds the phone's side and prints its path. Vizor's key switch and its demo, at the commit pinned
# here, go to build/vizor-wallet, where Cargo.toml takes them from. Vizor has no later version of
# them, so vizor-wallet.patch has what the Common commit in Cargo.toml asks for, a key switch of one
# pool at a time, and one that pays someone.
set -euo pipefail
cd "$(dirname "$0")/.."
# In the Zcash app's repository cargo also reads the app's settings, whose flags need a nightly
# compiler. An empty RUSTFLAGS takes their place.
export RUSTFLAGS=
./checkout.sh vizor-wallet chainapsis/vizor-wallet af63db14e4d3ab30e4e9d67c081747edc016e689 \
    phone/vizor-wallet.patch \
    /rust/hw_demo /rust/key_switch
(cd phone && cargo +1.97.1 build --release 2>&1 | grep -E "^error|^warning|Finished" -A8 >&2)
echo phone/target/release/hinoki-phone
