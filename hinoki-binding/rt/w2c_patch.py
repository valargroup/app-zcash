#!/usr/bin/env python3
"""Route the generated C's memory accesses through the pager.

    w2c_patch.py <prover.c from wasm2c> <patched output>

wasm2c writes its load, store and bulk memory helpers into the generated file itself, so they
can't be swapped with a compiler flag. This inserts `#include "pg_override.h"` after the
originals are defined and before they are first used, and renames the three static bulk helpers
that the override replaces with macros. The data segments' loads become one call that hands the
pager a constant table of them.
"""
import re
import sys

source = open(sys.argv[1]).read()

first_use = "DEFINE_LOAD(i32_load, u32, u32, u32, FORCE_READ_INT)"
assert source.count(first_use) == 1, "wasm2c's layout changed: first load definition"
source = source.replace(first_use, '#include "pg_override.h"\n' + first_use)

for name in ("memory_fill", "memory_copy"):
    definition = f"static inline void {name}("
    assert source.count(definition) == 1, f"wasm2c's layout changed: {name}"
    source = source.replace(definition, f"static inline void w2c_unused_{name}(")

# memory_init is unused by this module, and its body would expand the LOAD_DATA override with a
# struct argument. Drop it.
source, dropped = re.subn(
    r"static inline void memory_init\(.*?\n}\n", "", source, count=1, flags=re.S
)
assert dropped == 1, "wasm2c's layout changed: memory_init"
assert "memory_init(" not in source, "the module uses memory.init"

loads = re.findall(r"  LOAD_DATA\(instance->\w+, (\w+), (\w+), (\d+)\);\n", source)
assert loads and source.count("LOAD_DATA(instance") == len(loads), "wasm2c's layout changed: LOAD_DATA"
rows = "".join(f"    {{{bytes_}, {addr}, {length}u}},\n" for addr, bytes_, length in loads)
source = re.sub(r"  LOAD_DATA\(instance.*\n", "", source)
start = "static void init_memories("
definition = source.rindex(start)
source = (
    source[:definition]
    + f"static const pg_seed_t initial_memory[] = {{\n{rows}}};\n\n"
    + source[definition:]
)
opening = source.index("{\n", source.rindex(start)) + 2
source = source[:opening] + f"  pg_seed(initial_memory, {len(loads)});\n" + source[opening:]

open(sys.argv[2], "w").write(source)
