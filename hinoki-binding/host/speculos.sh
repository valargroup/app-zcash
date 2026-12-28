#!/usr/bin/env bash
# Pairs the Zcash app with the demo wallet (phone/), makes payments, and makes a key switch, which the
# Zcash app has the proof app prove, all in Speculos, Ledger's emulator.
#
#   host/speculos.sh [model] [proof app ELF] [name for the outputs in build/]
#
# Needs both apps built for the model, the Zcash app by `cargo ledger build <model>` in the
# repository's root, and data/ from probe/build.sh. The emulated device has Speculos's published
# test seed. host/approve.py approves on its screen, which a touch model needs to have.
# PAYMENTS=1 stops before the key switch, which takes minutes.
# REJECT=<pair, prepare, review or run> says no to the pairing, or to preparing a key switch, or to
# the first transaction in the Zcash app's review, or stops the proof.
set -euo pipefail
cd "$(dirname "$0")/.."
model=${1:-flex}
elf=${2:-app/build/$model/bin/app.elf}
run=${3:-$model}
image=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest
phrase="glory promote mansion idle axis finger extra february uncover one trip resource lawn turtle enact monster seven myth punch hobby comfort wild raise skin"
# The BIP 39 seed of that phrase, with no passphrase.
seed=$(python3 -c "
import hashlib, sys
print(hashlib.pbkdf2_hmac('sha512', sys.argv[1].encode(), b'mnemonic', 2048).hex())" "$phrase")

phone=$(phone/build.sh)
out=build/run-$run
mkdir -p "$out"

# The container is named and killed on exit, so stopping this script stops the emulator too.
name=hinoki-speculos-$run-$$
trap 'docker kill "$name" > /dev/null 2>&1 || true' EXIT
docker run -d --rm --name "$name" -v "$(dirname "$PWD")":/work -w "/work/$(basename "$PWD")" "$image" sh -ec "
    host/weights.sh build/weights-linux
    python3 host/relocated.py ../target/$model/release/zcash $out/zcash.elf
    # The Zcash app closes after the proof, and its user opens it again to pay.
    for opened in once again; do
        speculos --model $model --display headless --apdu-port 9999 --api-port 5000 \
            --seed '$phrase' --log-level apdu:WARNING \
            -l 'Zcash Prover:$elf' $out/zcash.elf
    done > $out/speculos.out 2>&1" > /dev/null
sleep 5
docker exec -d "$name" sh -c "python3 host/approve.py $out ${REJECT:+--reject=$REJECT} > $out/screens.log 2>&1"
"$phone" ${PAYMENTS:+--payments} --seed "$seed" "$out" docker exec "$name" python3 -u host/serve.py data \
    --weights build/weights-linux 2>&1 | tee "$out/run.log"
