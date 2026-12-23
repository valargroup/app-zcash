#!/usr/bin/env bash
# Pairs the Zcash app with the demo wallet (phone/) and makes a key switch, which the Zcash app has
# the proof app prove, all in Speculos, Ledger's emulator.
#
#   host/speculos.sh [model] [proof app ELF] [name for the outputs in build/]
#
# The Zcash app is the one `cargo ledger build <model>` leaves in ../target.
# The emulated device has Speculos's published test seed. host/approve.py approves on its screen,
# which a touch model needs to have. With WEBUSB=1 the run goes over the SDK's WebUSB interface and
# not HID. TAMPER=<key or steps> spoils a byte of that public file, which the app must notice, and
# REJECT=<pair, review or proof> says no to the pairing, to the key switch in the Zcash app's review,
# or in the proof app. STAGES=1 is for a proof app built with STAGES=1, which host/stages.py serves
# and which reads no key file.
set -euo pipefail
cd "$(dirname "$0")/.."
model=${1:-flex}
elf=${2:-app/build/$model/bin/app.elf}
run=${3:-$model}
emulator=speculos
if [ "${WEBUSB:-0}" = 1 ]; then
    emulator="python3 host/speculos_webusb.py"
fi
image=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest
phrase="glory promote mansion idle axis finger extra february uncover one trip resource lawn turtle enact monster seven myth punch hobby comfort wild raise skin"
# The BIP 39 seed of that phrase, with no passphrase.
seed=$(python3 -c "
import hashlib, sys
print(hashlib.pbkdf2_hmac('sha512', sys.argv[1].encode(), b'mnemonic', 2048).hex())" "$phrase")

phone=$(phone/build.sh)
# For the weights helper, which the container builds.
python3 rt/gf_tables.py build/gf_powers.h
out=build/run-$run
mkdir -p "$out/data"
cp data/binding_key.bin data/binding_steps.bin "$out/data/"
server=host/serve.py
if [ "${STAGES:-0}" = 1 ]; then
    server=host/stages.py
    cp data/binding_addresses.bin "$out/data/"
fi
if [ -n "${TAMPER:-}" ]; then
    python3 -c "
import sys
data = bytearray(open(sys.argv[1], 'rb').read())
data[len(data) // 2] ^= 1
open(sys.argv[1], 'wb').write(data)" "$out/data/binding_$TAMPER.bin"
fi

# The container is named and killed on exit, so stopping this script stops the emulator too.
name=hinoki-speculos-$run-$$
trap 'docker kill "$name" > /dev/null 2>&1 || true' EXIT
docker run -d --rm --name "$name" -v "$(dirname "$PWD")":/work -w "/work/$(basename "$PWD")" "$image" sh -c "
    cc -O2 -I rt -I build -DWEIGHTS_MAIN host/weights.c rt/gf.c -o build/weights-linux
    python3 host/relocated.py ../target/$model/release/zcash $out/zcash.elf
    exec $emulator --model $model --display headless --apdu-port 9999 --api-port 5000 \
        --seed '$phrase' --log-level apdu:WARNING \
        -l 'Hinoki binding:$elf' $out/zcash.elf > $out/speculos.out 2>&1" > /dev/null
sleep 5
docker exec -d "$name" sh -c "python3 host/approve.py $out ${REJECT:+--reject=$REJECT} > $out/screens.log 2>&1"
"$phone" --seed "$seed" "$out" docker exec "$name" python3 -u $server "$out/data" \
    --weights build/weights-linux 2>&1 | tee "$out/run.log"
