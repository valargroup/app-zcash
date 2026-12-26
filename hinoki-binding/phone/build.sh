#!/usr/bin/env bash
# Builds the phone's side and prints its path. Vizor's key switch demo, at the commit pinned here,
# goes to build/vizor-wallet, where Cargo.toml takes it from.
set -euo pipefail
cd "$(dirname "$0")/.."
# In the Zcash app's repository cargo also reads the app's settings, whose flags need a nightly
# compiler. An empty RUSTFLAGS takes their place.
export RUSTFLAGS=
./checkout.sh vizor-wallet chainapsis/vizor-wallet e34ceeb512d2fedfaff80b783c4e0900feea3ace '' \
    /rust/hw_demo
(cd phone && cargo +1.97.1 build --release 2>&1 | grep -E "^error|^warning|Finished" -A8 >&2)
echo phone/target/release/hinoki-phone
