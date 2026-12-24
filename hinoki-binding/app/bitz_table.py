#!/usr/bin/env python3
"""Writes bitz_powers.h, the constants that bitz_checks.c's leaves take.

BITZ_POWERS is the binary field's generator x to each power of two a row fold's bits weigh, and
to minus it. BITZ_RADIX is each power of the limbs' radix, 2^20, in Pallas's field and times
2^256, as field_product takes its second operand.
"""
MODULUS = (1 << 128) | 0x87
P = 0x40000000000000000000000000000000224698FC094CF91B992D30ED00000001
FOLD_BITS = 78
COLUMNS = 25


def mul(a, b):
    """The product of two elements of the binary field."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a >> 128:
            a ^= MODULUS
    return r


def power(exponent):
    """x to `exponent` in the binary field."""
    r, base = 1, 2
    while exponent:
        if exponent & 1:
            r = mul(r, base)
        base = mul(base, base)
        exponent >>= 1
    return r


def words(value, count):
    """`value` as `count` 64-bit words, lowest first."""
    return "{" + ", ".join(f"0x{value >> 64 * i & (1 << 64) - 1:016x}ull" for i in range(count)) + "}"


print("// Written by app/bitz_table.py. Do not edit.")
print(f"static const gf_t BITZ_POWERS[2][{FOLD_BITS}] = {{")
for sign in (1, -1):
    print("    {")
    for bit in range(FOLD_BITS):
        print(f"        {words(power(sign * (1 << bit) % ((1 << 128) - 1)), 2)},")
    print("    },")
print("};")
print(f"static const uint64_t BITZ_RADIX[{COLUMNS}][4] = {{")
for column in range(COLUMNS):
    print(f"    {words(pow(2, 20 * column + 256, P), 4)},")
print("};")
