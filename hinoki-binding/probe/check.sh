#!/usr/bin/env bash
# Checks the app's tables and its witness against the relation it proves, in a few minutes. Each
# check ends with a status, and this stops at the first that fails.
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
$probe cells | table order.h app/order.py
# The witness, for other keys and inputs.
$probe witness 300
