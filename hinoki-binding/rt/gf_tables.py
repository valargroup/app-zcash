#!/usr/bin/env python3
"""Write gf_powers.h: the powers of x that gf_power multiplies.

    gf_tables.py <output>

The exponent's lower word is taken WINDOW bits at a time (6 unless the environment says
otherwise). Row i of `gf_low` holds x^(j * 2^(WINDOW * i)) for each j a window can hold, so x
to a one-word exponent is the product of one entry from each row. A 6-bit window is 10 KB of
flash and 10 multiplies, a 4-bit one 4 KB and 15. Few exponents have an upper word, so that one
gets `gf_high`, a kilobyte with x^(2^(64 + i)) for each of its bits.
"""
import os
import sys

MODULUS = (1 << 128) | 0x87


def mul(a, b):
    """The product of two field elements."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a >> 128:
            a ^= MODULUS
    return r


def entries(values):
    """The values as C initializers, a few to a line."""
    cells = [f"{{0x{v & (1 << 64) - 1:016x}ull, 0x{v >> 64:016x}ull}}" for v in values]
    return [f"  {', '.join(cells[at : at + 4])}," for at in range(0, len(cells), 4)]


window = int(os.environ.get("WINDOW", "6"))
rows = -(-64 // window)
low, high = [], []
base = 2
for bit in range(128):
    if bit < 64 and bit % window == 0:
        # A row, which is short if it is the last and the windows do not divide the word.
        value = 1
        for _ in range(1 << min(window, 64 - bit)):
            low.append(value)
            value = mul(value, base)
    if bit >= 64:
        high.append(base)
    base = mul(base, base)
lines = [
    "// Written by gf_tables.py. Do not edit.",
    f"#define GF_WINDOW {window}",
    f"#define GF_ROWS {rows}",
    f"static const gf_t gf_low[{len(low)}] = {{",
    *entries(low),
    "};",
    "static const gf_t gf_high[64] = {",
    *entries(high),
    "};",
]
open(sys.argv[1], "w").write("\n".join(lines) + "\n")
