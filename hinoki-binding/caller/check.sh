#!/usr/bin/env bash
# Has a hostile app call the proof app in Speculos: without leave to derive the account's keys, with
# a wrong tag, and with a good tag on another Bonsai public key. The proof app must refuse each, and
# leave no secret in the RAM they share, which it must not either when the host has it quit.
#
#   caller/check.sh [proof app ELF]
#
# The proof app is a Flex build. A good call is host/speculos.sh's.
set -euo pipefail
cd "$(dirname "$0")/.."
image=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest
docker run --rm -v "$PWD":/work -w /work/caller "$image" sh -c "
    for allowed in other account; do
        make -j8 BOLOS_SDK=\$FLEX_SDK clean > /dev/null 2>&1
        make -j8 BOLOS_SDK=\$FLEX_SDK ALLOWED=\$allowed > /tmp/build.log 2>&1 || { tail -20 /tmp/build.log; exit 1; }
        cp build/flex/bin/app.elf /tmp/\$allowed.elf
    done
    python3 -u check.py ../${1:-app/build/flex/bin/app.elf} /tmp"
