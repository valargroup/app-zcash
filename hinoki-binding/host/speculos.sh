#!/usr/bin/env bash
# Runs the app in Speculos (Ledger's emulator) with the page server next to it.
#
#   host/speculos.sh [model] [app ELF] [name for the outputs in build/] [more for serve.py]
#
# With WEBUSB=1 the run goes over the SDK's WebUSB interface and not HID. With STAGES=1 the app
# is one built with STAGES=1, which host/stages.py serves.
set -euo pipefail
cd "$(dirname "$0")/.."
model=${1:-nanosp}
elf=${2:-app/bin/app.elf}
run=${3:-$model}
more=${4:-}
emulator=speculos
if [ "${WEBUSB:-0}" = 1 ]; then
    emulator="python3 host/speculos_webusb.py"
fi
server=host/serve.py
if [ "${STAGES:-0}" = 1 ]; then
    server=host/stages.py
fi
image=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest
# The container is named and killed on exit, so stopping this script stops the emulator too.
name=hinoki-speculos-$run-$$
trap 'docker kill "$name" > /dev/null 2>&1 || true' EXIT
docker run --rm --name "$name" -v "$PWD":/work -w /work "$image" sh -c "
    cc -O2 -I rt -I build -DWEIGHTS_MAIN host/weights.c rt/gf.c -o build/weights-linux
    $emulator --model $model --display headless --apdu-port 9999 --log-level apdu:WARNING $elf > build/speculos-$run.out 2>&1 &
    sleep 4
    python3 $server data --proof build/proof-$run.bin --weights build/weights-linux $more
" > "build/speculos-$run.log" 2>&1
# The verifier a phone runs. The emulator's random bytes differ by run, so no two proofs match.
probe/target/release/hinoki-probe verify "build/proof-$run.bin" | tee -a "build/speculos-$run.log"
