#!/usr/bin/env bash
# Fuzzes the code that reads a host's bytes before any check of them has passed (host_data.c),
# with libFuzzer and the address and undefined behavior sanitizers.
#
#   probe/fuzz/run.sh [seconds] [processes]
#
# It needs data/ from probe/build.sh, and a clang that has libFuzzer: Homebrew's llvm has one,
# Apple's does not.
set -euo pipefail
cd "$(dirname "$0")/../.."
clang=${CLANG:-/opt/homebrew/opt/llvm/bin/clang}
mkdir -p build/fuzz/corpus
python3 app/gf_tables.py build/fuzz/gf_powers.h
"$clang" -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
    -Iprobe/sdk -Iapp/src -Ibuild/fuzz \
    probe/fuzz/host_data.c app/src/project_stage.c app/src/steps.c app/src/host_data.c \
    app/src/weight_check.c app/src/hash_bits.c app/src/blake2s.c app/src/transcript.c \
    app/src/gf_ops.c app/src/field.c app/src/gf.c -o build/fuzz/host_data
# First inputs for the fuzzer to change: one that leaves the schedule as it is, and one with the
# size of a read lost. libFuzzer writes each process's log where it runs.
printf '\0\0' > build/fuzz/corpus/honest
printf '\0\20' > build/fuzz/corpus/lost
cd build/fuzz
HINOKI_STEPS=../../data/binding_steps.bin ./host_data -max_len=256 -len_control=0 \
    -max_total_time="${1:-60}" -jobs="${2:-1}" -workers="${2:-1}" corpus
