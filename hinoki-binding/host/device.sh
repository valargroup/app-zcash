#!/usr/bin/env bash
# Loads the app onto a Ledger on this machine's USB and runs the prover on it, with the page
# server here. Someone at the device unlocks it, approves the install and then opens the app.
#
#   host/device.sh <directory with app.apdu and app.elf> <name for the outputs in build/>
#
# Needs venv/ with hidapi and ledgerblue, and build/gf_powers.h and data/ from sim/build.sh. The
# proof is checked with `probe verify` where the probe is built, here or on another machine. The
# load script removes an earlier copy of the app first. Set LOAD=0 to run the copy already
# installed, WEBUSB=1 to run over the SDK's WebUSB interface and not HID (needs libusb1 in venv/),
# RESUME=1 to carry on with a run whose server was stopped while the app stayed open,
# STOP_AFTER to a number of seconds to time that much and stop, and PROBE=1 to time the device's
# own costs first (host/probe.py, for a build with PROBE set). STAGES=1 is for an app built with
# STAGES=1, which host/stages.py serves and which none of the other settings but LOAD and WEBUSB
# apply to.
set -uo pipefail
cd "$(dirname "$0")/.."
app=$1 run=$2
py=venv/bin/python
name="Hinoki binding"
if [ "${STAGES:-0}" = 1 ]; then
    name="Hinoki stages"
fi
link=$([ "${WEBUSB:-0}" = 1 ] && echo --webusb || echo --hid)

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
        echo "[$(date +%H:%M:%S)] open $name on the device"
        wait_for "$name" || exit 1
    fi
    if [ "${PROBE:-0}" = 1 ]; then
        echo "[$(date +%H:%M:%S)] timing the device's own costs"
        $py host/probe.py
        # A probe that stops the app leaves the dashboard, so wait for the app again.
        wait_for "Hinoki binding" || exit 1
    fi
    echo "[$(date +%H:%M:%S)] running the prover"
    if [ "${STAGES:-0}" = 1 ]; then
        caffeinate -i $py host/stages.py data $link --proof "build/proof-$run.bin"
    else
        caffeinate -i $py host/serve.py data $link --proof "build/proof-$run.bin" \
            --log "build/requests-$run.log" $([ "${RESUME:-0}" = 1 ] && echo --resume) \
            ${STOP_AFTER:+--stop-after "$STOP_AFTER"}
    fi
    status=$?
    if [ -x probe/target/release/hinoki-probe ]; then
        probe/target/release/hinoki-probe verify "build/proof-$run.bin"
    fi
    echo "[$(date +%H:%M:%S)] finished with status $status"
} 2>&1 | tee $([ "${RESUME:-0}" = 1 ] && echo -a) "build/device-$run.log"
