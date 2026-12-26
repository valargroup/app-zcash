#!/usr/bin/env python3
"""Writes gf_powers.h, the powers of x that gf.c's gf_power multiplies.

    gf_tables.py <output>

gf_power takes the exponent's low 7 bits with a shift, and the rest 8 bits at a time. Row i of
GF_POWERS holds x^(j * 2^(7 + 8 i)) for each j its bits can hold. The last row takes the 9 bits that
are left. So a power is one entry from each row and a shift: 6 products, for 32 KB of flash.

gf_power_secret takes 4 bits at a time and reads all 16 entries that they could pick. Those of bits
7 to 62 are in GF_POWERS, 1 or 16 apart. GF_POWERS_HIGH has the four digits from bit 63 up.
"""
import sys

MODULUS = (1 << 128) | 0x87
SHIFTED = 7
WINDOW = 8
ROWS = (64 - SHIFTED) // WINDOW
HIGH = 63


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


def row(bit, count):
    """x to each multiple of 2^bit below `count` of them, as C."""
    base, value, cells = 2, 1, []
    for _ in range(bit):
        base = mul(base, base)
    for _ in range(count):
        cells.append(f"{{0x{value & (1 << 64) - 1:016x}ull, 0x{value >> 64:016x}ull}}")
        value = mul(value, base)
    return cells


def table(cells):
    """The lines of an array of `cells`."""
    return [f"  {', '.join(cells[at : at + 4])}," for at in range(0, len(cells), 4)]


bits = [SHIFTED + WINDOW * i for i in range(ROWS)] + [64]
powers = [cell for low, high in zip(bits, bits[1:]) for cell in row(low, 1 << high - low)]
high = [cell for i in range(4) for cell in row(HIGH + 4 * i, 16)]
lines = [
    "// Written by gf_tables.py. Do not edit.",
    f"#define GF_SHIFTED {SHIFTED}",
    f"#define GF_WINDOW {WINDOW}",
    f"#define GF_ROWS {ROWS}",
    f"#define GF_HIGH {HIGH}",
    f"static const gf_t GF_POWERS[{len(powers)}] = {{",
    *table(powers),
    "};",
    f"static const gf_t GF_POWERS_HIGH[{len(high)}] = {{",
    *table(high),
    "};",
]
open(sys.argv[1], "w").write("\n".join(lines) + "\n")
