#!/usr/bin/env bash
# Rebuilds both simulators, verifies the proof, checks the witness the app makes, and prints the
# leak table and traffic totals.
# BITS, SLOTS and CTR set the page bits, data slots and counter slots. The app's are the default.
set -e
cd "$(dirname "$0")/.."
mkdir -p build
sim/data.sh
(sim/trace.sh 2>&1 | tail -20) &
# What prove.c shows its host under other secrets, which takes a minute and a half.
probe/target/release/hinoki-probe view > build/view.txt 2>&1 &
view=$!
bits=${BITS:-8} slots=${SLOTS:-99} counters=${CTR:-10}
REBUILD=1 sim/build.sh "$bits" "$slots" "$counters" 32 > build/build-normal.log 2>&1 \
    || { tail -20 build/build-normal.log; exit 1; }
"build/sim-$bits-$slots-$counters-32" data build/proof.bin | grep -E "^result|^accesses|^round trips|^public|^host time"
# The verifier a phone runs, on the prover orchard pins.
probe/target/release/hinoki-probe verify build/proof.bin
# The app's own witness and its bits by address, for other keys and inputs, and the tables they
# follow.
probe/target/release/hinoki-probe witness 300
probe/target/release/hinoki-probe rows
# The Bonsai public key the app holds a caller to, against the Zcash app's code.
probe/target/release/hinoki-probe bonsai 300
# The app's commit stage from a key and six seeds, against the prover's own.
probe/target/release/hinoki-probe commit 2
# The app's stages after the commitment, against the bytes of the prover's own proof.
probe/target/release/hinoki-probe stages 2
# prove.c after a glitch that would have a stage use a mask twice.
probe/target/release/hinoki-probe glitch
probe/target/release/hinoki-probe gates | cmp - app/src/gate_steps.h && echo "gate_steps.h: up to date"
probe/target/release/hinoki-probe program | cmp - app/src/gate_program.h && echo "gate_program.h: up to date"
probe/target/release/hinoki-probe layout | cmp - app/src/commit_layout.h && echo "commit_layout.h: up to date"
probe/target/release/hinoki-probe cells | app/order.py | cmp - app/src/order.h && echo "order.h: up to date"
probe/target/release/hinoki-probe sites | cmp - app/src/hash_sites.h && echo "hash_sites.h: up to date"
probe/target/release/hinoki-probe steps | cmp - app/src/cell_steps.h && echo "cell_steps.h: up to date"
app/bitz_table.py | cmp - app/src/bitz_powers.h && echo "bitz_powers.h: up to date"
probe/target/release/hinoki-probe schedule | cmp - app/src/schedule.h && echo "schedule.h: up to date"
probe/target/release/hinoki-probe pin | cmp - app/src/steps_pin.h && echo "steps_pin.h: up to date"
probe/target/release/hinoki-probe bindings | cmp - app/src/bindings.h && echo "bindings.h: up to date"
probe/target/release/hinoki-probe opening | cmp - app/src/opening_layout.h && echo "opening_layout.h: up to date"
# The host's weights for the ring switch, spoiled three ways: each must stop the prover.
for which in slots derived second; do
    SIM_BAD_WEIGHT=$which "build/sim-$bits-$slots-$counters-32" data 2>&1 | grep -q "^trap" \
        && echo "spoiled weights ($which): stopped" || echo "spoiled weights ($which): NOT STOPPED"
done
wait "$view" && cat build/view.txt || { cat build/view.txt; echo "view: FAILED"; }
wait
grep -E "^\s{0,2}\S.* in +[0-9]+ out" build/fixed/trace-data.txt | awk '{n=""; for(i=1;i<=NF;i++){ if($(i+1)=="in"){v=$i; break} n=n" "$i }; printf "%s=%d  ", n, v} END {print ""}'
