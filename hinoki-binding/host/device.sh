#!/usr/bin/env bash
# Loads the proof app and the Zcash app onto a Ledger on this machine's USB, pairs it with the demo
# wallet (phone/), makes payments and makes two key switches. Someone at the device unlocks it,
# approves both installs, opens the Zcash app, and then approves the pairing, preparing a key switch,
# the payments and the key switches. After each proof they open the Zcash app again. A payment comes
# last.
# Until the app that is due is open, host/wait_for.py closes any other one.
#
#   host/device.sh <proof app> <Zcash app> <name for the outputs in build/>
#
# Each app is a directory with its app.apdu and app.elf. The Zcash app's are the zcash.apdu and
# zcash that `cargo ledger build` leaves in ../target.
#
# Needs venv/ with hidapi and ledgerblue, data/ from probe/build.sh, and the demo wallet from
# phone/build.sh. The load script removes an earlier copy of each app first. LOAD=0 runs the copies
# already installed. PAYMENTS=1 stops before the key switches.
set -uo pipefail
cd "$(dirname "$0")/.."
proof=$1 zcash=$2 run=$3
py=venv/bin/python

{
    host/weights.sh || exit 1
    if [ "${LOAD:-1}" = 1 ]; then
        # The device keeps the proof app only with the Zcash app, so the old proof app goes first:
        # deleting it is the first command of its own load script.
        mkdir -p build/remove-proof
        head -1 "$proof/app.apdu" > build/remove-proof/app.apdu
        cp "$proof/app.elf" build/remove-proof/
        for app in build/remove-proof "$zcash" "$proof"; do
            echo "[$(date +%H:%M:%S)] waiting for the unlocked dashboard"
            $py host/wait_for.py BOLOS || exit 1
            echo "[$(date +%H:%M:%S)] installing $app: approve it on the device"
            $py -m ledgerblue.runScript --scp --fileName "$app/app.apdu" --elfFile "$app/app.elf" || exit 1
        done
    fi
    echo "[$(date +%H:%M:%S)] open Zcash on the device"
    $py host/wait_for.py Zcash || exit 1
    echo "[$(date +%H:%M:%S)] running the prover"
    caffeinate -i phone/target/release/hinoki-phone ${PAYMENTS:+--payments} "build/run-$run" $py -u host/serve.py data --hid
    status=$?
    echo "[$(date +%H:%M:%S)] finished with status $status"
    exit $status
} 2>&1 | tee "build/device-$run.log"
