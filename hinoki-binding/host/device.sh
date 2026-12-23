#!/usr/bin/env bash
# Loads the app onto a Ledger on this machine's USB, pairs it with the demo wallet (phone/) and
# makes a key switch, with the page server here. Someone at the device unlocks it, approves the
# install, opens the app, and then approves the pairing and the key switch.
#
#   host/device.sh <directory with app.apdu and app.elf> <name for the outputs in build/>
#
# Needs venv/ with hidapi and ledgerblue, build/gf_powers.h and data/ from sim/build.sh, and the
# demo wallet from phone/build.sh. The load script removes an earlier copy of the app first. Set
# LOAD=0 to run the copy already installed, WEBUSB=1 to run over the SDK's WebUSB interface and not
# HID (needs libusb1 in venv/), RESUME=1 to carry on with a key switch whose server was stopped
# while the app stayed open (it saves the response, but the demo wallet is gone by then),
# STOP_AFTER to a number of seconds to time that much and stop, and PROBE=1 to time the device's
# own costs first (host/probe.py, for a build with PROBE set).
set -uo pipefail
cd "$(dirname "$0")/.."
app=$1 run=$2
py=venv/bin/python

wait_for() {
    $py host/wait_for.py "$1"
}

{
    cc -O2 -I rt -I build -DWEIGHTS_MAIN host/weights.c rt/gf.c -o build/weights || exit 1
    if [ "${LOAD:-1}" = 1 ] && [ "${RESUME:-0}" = 0 ]; then
        echo "[$(date +%H:%M:%S)] waiting for the unlocked dashboard"
        wait_for BOLOS || exit 1
        echo "[$(date +%H:%M:%S)] installing $app: approve it on the device"
        $py -m ledgerblue.runScript --scp --fileName "$app/app.apdu" --elfFile "$app/app.elf" || exit 1
    fi
    if [ "${RESUME:-0}" = 0 ]; then
        echo "[$(date +%H:%M:%S)] open Hinoki binding on the device"
        wait_for "Hinoki binding" || exit 1
    fi
    if [ "${PROBE:-0}" = 1 ]; then
        echo "[$(date +%H:%M:%S)] timing the device's own costs"
        $py host/probe.py
        # A probe that stops the app leaves the dashboard, so wait for the app again.
        wait_for "Hinoki binding" || exit 1
    fi
    echo "[$(date +%H:%M:%S)] running the prover"
    out=build/run-$run
    serve="$py -u host/serve.py data $([ "${WEBUSB:-0}" = 1 ] && echo --webusb || echo --hid) \
        --log build/requests-$run.log ${STOP_AFTER:+--stop-after $STOP_AFTER}"
    if [ "${RESUME:-0}" = 1 ]; then
        caffeinate -i $serve --resume --request "$out/key-switch-request.bin" \
            --response "$out/key-switch-response.bin"
    else
        caffeinate -i phone/target/release/hinoki-phone "$out" $serve
    fi
    status=$?
    echo "[$(date +%H:%M:%S)] finished with status $status"
} 2>&1 | tee $([ "${RESUME:-0}" = 1 ] && echo -a) "build/device-$run.log"
