#!/usr/bin/env bash
# Builds hinoki-probe and has it write what a host serves the proof app to data/. It includes
# halo2's own Hinoki prover from the source orchard pins, with halo2.patch, which only adds ways to
# read what the prover holds. See ../README.md.
set -euo pipefail
cd "$(dirname "$0")/.."
# In the Zcash app's repository cargo also reads the app's settings, whose flags need a nightly
# compiler. An empty RUSTFLAGS takes their place.
export RUSTFLAGS=
# build.rs builds the app's C with a flag that only Clang has.
export CC=${CC:-clang}
./checkout.sh halo2 zakura-core/common 083e57e692feafe8e07011faf296d0e7ba94ece2 probe/halo2.patch \
    /crates/hinoki/src
(cd probe && cargo +1.97.1 build --release 2>&1 | grep -E "^error|^warning|Finished" -A8 >&2)
probe/target/release/hinoki-probe export data
