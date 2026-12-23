#!/usr/bin/env bash
# Writes the statement's public files, from orchard, unless they are there: the key without its
# schedule, and the schedule as a stream of steps. For the simulators it adds the witness and the
# keys that the wallet module takes, for a made-up spending key. data/key1 and data/key2 hold the
# same for two other keys, for the leak checks.
set -euo pipefail
cd "$(dirname "$0")/.."
# In the Zcash app's repository cargo also reads the app's settings, whose flags need a nightly
# compiler. An empty RUSTFLAGS takes their place.
export RUSTFLAGS=
if [ ! -f data/key2/binding_derived.bin ]; then
    (cd probe && cargo +1.97.1 build --release 2>&1 | grep -E "^error|Finished")
    probe/target/release/hinoki-probe export data
    probe/target/release/hinoki-probe export data/key1 18 > /dev/null
    probe/target/release/hinoki-probe export data/key2 99 > /dev/null
fi
