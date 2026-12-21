#!/usr/bin/env bash
# Runs the app in Speculos (Ledger's emulator) with the page server next to it.
#
#   host/speculos.sh [model] [app ELF] [name for the outputs in build/] [more for serve.py]
#
# With LINK set to the two sizes for the app's second USB interface (app/src/link.h), the run
# goes over a stand-in for that interface. LINK_GATHER=0 makes the stand-in hand over one packet
# at a time.
set -euo pipefail
cd "$(dirname "$0")/.."
model=${1:-nanosp}
elf=${2:-app/bin/app.elf}
run=${3:-$model}
more=${4:-}
emulator=speculos
if [ -n "${LINK:-}" ]; then
    emulator="python3 host/speculos_link.py"
    more="$more --link $LINK"
fi
image=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest
# The container is named and killed on exit, so stopping this script stops the emulator too.
name=hinoki-speculos-$run-$$
trap 'docker kill "$name" > /dev/null 2>&1 || true' EXIT
docker run --rm --name "$name" -e LINK_GATHER="${LINK_GATHER:-1}" -v "$PWD":/work -w /work "$image" sh -c "
    cc -O2 -I rt -I build -DWEIGHTS_MAIN host/weights.c rt/gf.c -o build/weights-linux
    $emulator --model $model --display headless --apdu-port 9999 --log-level apdu:WARNING $elf > build/speculos-$run.out 2>&1 &
    sleep 4
    python3 host/serve.py data --proof build/proof-$run.bin --weights build/weights-linux $more
" > "build/speculos-$run.log" 2>&1
# The verifier a phone runs. The emulator's random bytes differ by run, so no two proofs match.
probe/target/release/hinoki-probe verify "build/proof-$run.bin" | tee -a "build/speculos-$run.log"
