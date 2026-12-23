#!/usr/bin/env python3
"""Writes curve_table.h, the points a build of witness.c with WITNESS_TABLE adds up to ak = ask G.

ask is taken 4 bits at a time. Window w below the last has (d + 2) 16^w G for each digit d, and the
last has (d 16^63 - 2 (16^63 - 1) / 15) G, which takes the twos back off. The generator is read
from witness.c.
"""
import pathlib
import re

P = 0x40000000000000000000000000000000224698FC094CF91B992D30ED00000001
Q = 0x40000000000000000000000000000000224698FC0994A8DD8C46EB2100000001


def add(a, b):
    """The sum of two points of Pallas, where None is the point at infinity."""
    if a is None or b is None:
        return a or b
    (x1, y1), (x2, y2) = a, b
    if x1 != x2:
        slope = (y2 - y1) * pow(x2 - x1, -1, P)
    elif (y1 + y2) % P:
        slope = 3 * x1 * x1 * pow(2 * y1, -1, P)
    else:
        return None
    x = (slope * slope - x1 - x2) % P
    return x, (slope * (x1 - x) - y1) % P


def times(scalar, point):
    """`scalar` times `point`."""
    out = None
    while scalar:
        if scalar & 1:
            out = add(out, point)
        point = add(point, point)
        scalar >>= 1
    return out


source = (pathlib.Path(__file__).parent / "src/witness.c").read_text()
encoded = re.search(r"GENERATOR\[65\] = \{(.*?)\}", source, re.S).group(1)
encoded = bytes(int(byte, 16) for byte in re.findall(r"0x[0-9a-f]{2}", encoded))
generator = int.from_bytes(encoded[1:33], "big"), int.from_bytes(encoded[33:], "big")

print("// Written by app/curve_table.py: for each window of ask, the 16 points it can add, each its x")
print("// then its y as four 64-bit words, lowest first.")
print("static const uint64_t CURVE_TABLE[64][16][8] = {")
for window in range(64):
    step = times(16**window, generator)
    first = times(2, step) if window < 63 else times(-2 * (16**63 - 1) // 15 % Q, generator)
    print("    {")
    for digit in range(16):
        x, y = add(first, times(digit, step))
        words = [(x >> 64 * i) % 2**64 for i in range(4)] + [(y >> 64 * i) % 2**64 for i in range(4)]
        print("        {" + ", ".join(f"0x{word:016x}" for word in words) + "},")
    print("    },")
print("};")
