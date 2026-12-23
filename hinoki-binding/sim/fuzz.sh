#!/usr/bin/env bash
# Fuzzes the code that reads a host's bytes before any check of them has passed
# (probe/fuzz/host_data.c), with libFuzzer and the address and undefined behavior sanitizers.
# The first argument is how many seconds to run, 60 unless given, and JOBS how many processes.
# It needs a clang that has libFuzzer: Homebrew's llvm has one, Apple's does not.
set -euo pipefail
cd "$(dirname "$0")/.."
clang=${CLANG:-/opt/homebrew/opt/llvm/bin/clang}
sim/data.sh
mkdir -p build/fuzz/corpus
python3 rt/gf_tables.py build/fuzz/gf_powers.h
"$clang" -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
    -Iprobe/sdk -Iapp/src -I. -Irt -Ibuild/fuzz \
    probe/fuzz/host_data.c app/src/project_stage.c app/src/steps.c app/src/host_data.c \
    app/src/weight_check.c app/src/hash_bits.c app/src/blake3_chunk.c app/src/transcript.c \
    app/src/gf_ops.c app/src/field.c rt/gf.c -o build/fuzz/host_data
# A first input that leaves the schedule as it is, for the fuzzer to change. libFuzzer writes
# each process's log where it runs.
printf '\0\0' > build/fuzz/corpus/honest
cd build/fuzz
HINOKI_STEPS=../../data/binding_steps.bin ./host_data -max_len=256 -len_control=0 \
    -max_total_time="${1:-60}" -jobs="${JOBS:-1}" -workers="${JOBS:-1}" corpus
