#!/usr/bin/env bash
# Builds the helper that works out the hash circuit's weights: host/weights.sh [output]
set -euo pipefail
cd "$(dirname "$0")/.."
tables=$(mktemp -d)
python3 app/gf_tables.py "$tables/gf_powers.h"
# With Clang, as the app is built: gf.c has an attribute that GCC does not know.
clang -O2 -I app/src -I "$tables" -DWEIGHTS_MAIN host/weights.c app/src/gf.c app/src/gf_ops.c -o "${1:-build/weights}"
