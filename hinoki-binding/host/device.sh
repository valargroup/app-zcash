#!/usr/bin/env bash
# Loads the proof app and the Zcash app onto a Ledger on this machine's USB, pairs it with the demo
# wallet (phone/) and makes a key switch, with the page server here. Someone at the device unlocks
# it, approves both installs, opens the Zcash app, and then approves the pairing, the key switch and
# the proof.
#
#   host/device.sh <proof app> <Zcash app> <name for the outputs in build/>
#
# Each app is a directory with its app.apdu and app.elf. The Zcash app's are the zcash.apdu and
# zcash that `cargo ledger build` leaves in ../target.
#
# Needs venv/ with hidapi and ledgerblue, build/gf_powers.h and data/ from sim/build.sh, and the
# demo wallet from phone/build.sh. The load script removes an earlier copy of each app first. Set
# LOAD=0 to run the copies already installed, WEBUSB=1 to run over the SDK's WebUSB interface and not
# HID (needs libusb1 in venv/), RESUME=1 to carry on with a key switch whose server was stopped
# while the proof app stayed open (it saves the response, but the demo wallet is gone by then),
# STOP_AFTER to a number of seconds to time that much and stop, and PROBE=1 to time the device's
# own costs first (host/probe.py, for a proof app built with PROBE set). STAGES=1 is for a proof app
# built with STAGES=1, which host/stages.py serves and which RESUME, STOP_AFTER and PROBE do not
# apply to.
set -uo pipefail
cd "$(dirname "$0")/.."
proof=$1 zcash=$2 run=$3
py=venv/bin/python

wait_for() {
    $py host/wait_for.py "$1"
}

{
    cc -O2 -I rt -I build -DWEIGHTS_MAIN host/weights.c rt/gf.c -o build/weights || exit 1
    if [ "${LOAD:-1}" = 1 ] && [ "${RESUME:-0}" = 0 ]; then
        # The device keeps the proof app only with the Zcash app, so the old proof app goes first:
        # deleting it is the first command of its own load script.
        mkdir -p build/remove-proof
        head -1 "$proof/app.apdu" > build/remove-proof/app.apdu
        cp "$proof/app.elf" build/remove-proof/
        for app in build/remove-proof "$zcash" "$proof"; do
            echo "[$(date +%H:%M:%S)] waiting for the unlocked dashboard"
            wait_for BOLOS || exit 1
            echo "[$(date +%H:%M:%S)] installing $app: approve it on the device"
            $py -m ledgerblue.runScript --scp --fileName "$app/app.apdu" --elfFile "$app/app.elf" || exit 1
        done
    fi
    if [ "${PROBE:-0}" = 1 ]; then
        echo "[$(date +%H:%M:%S)] open Hinoki binding on the device to time its own costs"
        wait_for "Hinoki binding" || exit 1
        $py host/probe.py
    fi
    if [ "${RESUME:-0}" = 0 ]; then
        echo "[$(date +%H:%M:%S)] open Zcash on the device"
        wait_for Zcash || exit 1
    fi
    echo "[$(date +%H:%M:%S)] running the prover"
    out=build/run-$run
    link=$([ "${WEBUSB:-0}" = 1 ] && echo --webusb || echo --hid)
    serve="$py -u host/serve.py data $link --log build/requests-$run.log \
        ${STOP_AFTER:+--stop-after $STOP_AFTER}"
    if [ "${STAGES:-0}" = 1 ]; then
        serve="$py -u host/stages.py data $link"
    fi
    if [ "${RESUME:-0}" = 1 ]; then
        caffeinate -i $serve --resume --request "$out/key-switch-request.bin" \
            --response "$out/key-switch-response.bin"
    else
        caffeinate -i phone/target/release/hinoki-phone "$out" $serve
    fi
    status=$?
    echo "[$(date +%H:%M:%S)] finished with status $status"
} 2>&1 | tee $([ "${RESUME:-0}" = 1 ] && echo -a) "build/device-$run.log"
