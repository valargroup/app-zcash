#!/usr/bin/env python3
"""Writes gf_powers.h, the powers of x that gf.c's gf_power multiplies.

    gf_tables.py <output>

The exponent is taken 8 bits at a time. Row i of GF_POWERS holds x^(j * 2^(8 i)) for each j a window
can hold, so a power is the product of one entry from each row: 7 products, for 32 KB of flash.
"""
import sys

MODULUS = (1 << 128) | 0x87
WINDOW = 8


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


powers, base = [], 2
for bit in range(0, 64, WINDOW):
    # A last row is short when the windows do not divide the word.
    value = 1
    for _ in range(1 << min(WINDOW, 64 - bit)):
        powers.append(value)
        value = mul(value, base)
    for _ in range(WINDOW):
        base = mul(base, base)
cells = [f"{{0x{v & (1 << 64) - 1:016x}ull, 0x{v >> 64:016x}ull}}" for v in powers]
lines = [
    "// Written by gf_tables.py. Do not edit.",
    f"#define GF_WINDOW {WINDOW}",
    f"#define GF_ROWS {-(-64 // WINDOW)}",
    f"static const gf_t GF_POWERS[{len(powers)}] = {{",
    *(f"  {', '.join(cells[at : at + 4])}," for at in range(0, len(cells), 4)),
    "};",
]
open(sys.argv[1], "w").write("\n".join(lines) + "\n")
