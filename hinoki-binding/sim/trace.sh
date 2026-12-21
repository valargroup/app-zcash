#!/usr/bin/env bash
# Checks whether the pages the prover touches, and so the pages a device asks its host for,
# follow its secrets.
#
#   sim/trace.sh
#
# CORE_OPT is the level the device build has, z unless given (see app/build.sh). What a compiler
# makes of a choice between two values differs by level: a choice that is a select at level 3
# can be a read from one of two addresses at `s`. So the check is only good for the level it ran at.
#
# Builds the prover with challenges that ignore its messages (`fixed-challenges`), then runs it
# on witnesses that differ only in the blinding seed, and on valid witnesses for other spending
# keys (data/key1, data/key2). For each stage it compares two hashes across the runs: one of
# the pages touched, in order, and a stricter one that also covers how many accesses and field
# operations fell between touches. "same" means every run agreed. A page DIFFER is a leak to
# the host. A work DIFFER with the same pages is not seen in the requests, only in their
# timing. sim/diverge.py finds the code behind a DIFFER.
set -euo pipefail
cd "$(dirname "$0")/.."
# In the Zcash app's repository cargo also reads the app's settings, whose flags need a nightly
# compiler. An empty RUSTFLAGS takes their place.
export RUSTFLAGS=
out=build/fixed
mkdir -p "$out"

level=${CORE_OPT:-z}
wasm2c "$(rt/prover_wasm.sh "$level" "$level-fixed" --features fixed-challenges)" -o "$out/prover.c" \
    --module-name=prover
python3 rt/w2c_patch.py "$out/prover.c" "$out/prover_paged.c"
python3 rt/gf_tables.py build/gf_powers.h
# The cache the app is built with, unless the environment says otherwise.
slots=${SLOTS:-99}
pow2=1
while [ "$pow2" -lt "$slots" ]; do pow2=$((pow2 * 2)); done
clang -O2 -g -w -I rt -I host -I "$out" -I build -I "$(brew --prefix wabt)/include" \
    -DPG_COUNT -DPG_PROFILE -DPG_BITS="${BITS:-8}" -DPG_SLOTS="$slots" -DPG_SLOTS_POW2="$pow2" \
    -DPG_COUNTER_SLOTS="${CTR:-10}" -DPG_TLB=32 \
    "$out/prover_paged.c" rt/pg_cache.c rt/gf.c host/weights.c sim/main.c -o "$out/sim"

python3 - <<'PY'
import os

def varint(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, at

# The witness file: domain, instance columns, the binary inputs (a byte each), the tape of
# field elements, the 32-byte blinding seed, then the expected proof.
witness = bytearray(open("data/binding_witness.bin", "rb").read())
length, at = varint(witness, 0)
at += length
columns, at = varint(witness, at)
for _ in range(columns):
    length, at = varint(witness, at)
    at += 32 * length
inputs, inputs_at = varint(witness, at)
tape, seed_at = varint(witness, inputs_at + inputs)
seed_at += 32 * tape

for value in (0x18, 0x99):
    copy = bytearray(witness)
    copy[seed_at : seed_at + 32] = bytes([value]) * 32
    os.makedirs(f"build/alt/seed{value:x}", exist_ok=True)
    open(f"build/alt/seed{value:x}/binding_witness.bin", "wb").write(copy)
    for file in ("binding_key.bin", "binding_steps.bin"):
        link = f"build/alt/seed{value:x}/{file}"
        if not os.path.lexists(link):
            os.symlink(os.path.abspath(f"data/{file}"), link)
PY

for run in data build/alt/seed18 build/alt/seed99 data/key1 data/key2; do
    SIM_TRACE_ONLY=1 "$out/sim" "$run" > "$out/trace-$(basename "$run").txt" 2>&1 &
done
wait

python3 - <<'PY'
import re

def stages(run):
    rows, name = [], None
    for line in open(f"build/fixed/trace-{run}.txt"):
        found = re.match(r"^\s{0,2}(\S.*?)\s+\d+ in\s+\d+ out", line)
        if found:
            name = found.group(1)
        elif line.startswith("      touch"):
            parts = line.split()
            rows.append((name, parts[1], parts[3]))
    return rows

base = stages("data")
others = {run: stages(run) for run in ("seed18", "seed99", "key1", "key2")}

def verdict(runs, index, column):
    if any(index >= len(others[run]) for run in runs):
        return "not reached"
    same = all(others[run][index][column] == base[index][column] for run in runs)
    return "same" if same else "DIFFER"

print(f"{'':<52} {'blinding seed':>17} {'spending key':>17}")
print(f"{'stage':<52} {'pages':>8} {'work':>8} {'pages':>8} {'work':>8}")
for index, (name, _, _) in enumerate(base):
    cells = [verdict(runs, index, column)
             for runs in (("seed18", "seed99"), ("key1", "key2")) for column in (1, 2)]
    print(f"{name[:50]:<52} " + " ".join(f"{cell:>8}" for cell in cells))
PY
