#!/usr/bin/env bash
# Checks the app's C on this machine against halo2's own prover, in a few minutes. Each check ends
# with a status, and this stops at the first that fails. ../README.md lists the longer ones.
set -euo pipefail
cd "$(dirname "$0")/.."
probe/build.sh
probe=probe/target/release/hinoki-probe
# The tables the app is built with, each against the relation it comes from. To write one again,
# send the same command's output to its file.
table() {
    "${@:2}" | cmp - "app/src/$1" && echo "$1: up to date"
}
table gate_steps.h $probe gates
table gate_program.h $probe program
table commit_layout.h $probe layout
table hash_sites.h $probe sites
table cell_steps.h $probe steps
table schedule.h $probe schedule
table steps_pin.h $probe pin
table bindings.h $probe bindings
table opening_layout.h $probe opening
table bitz_powers.h app/bitz_table.py
$probe cells | table order.h app/order.py
# The witness, the commitment's code and the Bonsai key, for other keys and inputs.
$probe witness 300
$probe rows
$probe bonsai 300
# Each stage, and whole proofs, against the bytes halo2's prover makes from the same seeds.
$probe stages 2
$probe same 4 2
# What a host sees under other secrets, and a run after a glitch that repeats a mask.
$probe view
$probe glitch
