#!/usr/bin/env bash
# Runs prove.c on a host that lies (`hinoki-probe hostile`), with the app's C built with the
# address and undefined behavior sanitizers, which stop a case at the first fault they see.
# JOBS is how many processes, 8 unless given. It takes about half an hour of eight cores.
set -euo pipefail
cd "$(dirname "$0")/.."
# See data.sh for the empty RUSTFLAGS.
export RUSTFLAGS=
(cd probe && HINOKI_SANITIZE=1 CARGO_TARGET_DIR=target-sanitize cargo +1.97.1 build --release 2>&1 \
    | grep -E "^error|Finished")
probe/target-sanitize/release/hinoki-probe hostile "${JOBS:-8}"
