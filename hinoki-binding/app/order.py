#!/usr/bin/env python3
"""Writes src/order.h: the order the prover reads the witness cells in, as a short program for
witness.c.

    hinoki-probe cells | app/order.py > app/src/order.h

The prover reads 6,994 cells in an order that follows the circuit's gates, and most of them come
in runs: the bits of a word, the nibbles of a key, the coordinates of a point. This maps every cell
to the value it holds, from the statement's layout, and folds the runs. It stops on a cell it does
not know, so a changed statement cannot go through unnoticed.
"""
import sys

# The words of witness.c's table, under its names: one reduction's words from its first, the
# reductions one after the other, and then the check of ak.
HASH, QUOTIENT, REMAINDER, COMPLEMENT, CARRIES, CHECK, STEP = 0, 8, 13, 17, 21, 29, 33
AK, AK_COMPLEMENT, AK_CHECK = 3 * STEP, 3 * STEP + 4, 3 * STEP + 8
# witness.c's operations.
BITS, WORD, NIBBLES, LOW, CURVE, BYTES, TOP, CARRY = range(8)

# The first row of each reduction, and of the words of its hash.
REDUCTION_ROWS = (0, 230, 460)
HASH_ROWS = (80, 147, 229)
# The first row of the nibbles of the spending key, the trapdoor and the Bonsai public key, and how
# many nibbles each has.
BYTE_ROWS = {16: 64, 311: 64, 771: 72}
# The first row of the nibbles of the committed words: ak, nk and rivk.
COMMITTED_ROW = 375
# A committed word takes this many rows: 16 nibbles, and the word above every third.
COMMITTED_STEP = 33
# The first column of the eight that hold a range check's bits.
BIT_COLUMN = 27

bit_runs = {}  # The cell a range check starts at: its word and how many bits it has.
steps = {}  # A cell on its own: the operation and the word.


def range_check(row, word, width=64):
    """A word's bits, eight to a row."""
    bit_runs[BIT_COLUMN, row] = word, width


for i, row in enumerate(REDUCTION_ROWS):
    first = i * STEP
    for j in range(5):
        range_check(row + 8 * j, first + QUOTIENT + j)
        steps[20, row + 104 + j] = WORD, first + QUOTIENT + j
    for j in range(4):
        range_check(row + 40 + 8 * j, first + REMAINDER + j)
        range_check(row + 72 + 8 * j, first + COMPLEMENT + j)
        range_check(row + 194 + 9 * j, first + CHECK + j, 67)
        steps[20, row + 189 + j] = WORD, first + REMAINDER + j
        steps[24, row + 189 + j] = WORD, first + COMPLEMENT + j
        steps[25, row + 194 + 9 * j] = WORD, first + CHECK + j
    for j in range(8):
        range_check(row + 113 + 9 * j, first + CARRIES + j, 67)
        steps[25, row + 113 + 9 * j] = CARRY, first + CARRIES + j
        steps[19, HASH_ROWS[i] + j] = WORD, first + HASH + j
for j in range(4):
    range_check(722 + 8 * j, AK + j)
    range_check(755 + 8 * j, AK + j)
    range_check(787 + 8 * j, AK_COMPLEMENT + j)
    range_check(828 + 9 * j, AK_CHECK + j, 67)
    steps[24, 823 + j] = WORD, AK_COMPLEMENT + j
    steps[25, 828 + 9 * j] = WORD, AK_CHECK + j
steps[21, 654] = BYTES, 3  # 1 / ak's y.

# The committed words, by the row their nibbles start at.
committed = {}
for first in (AK, STEP + REMAINDER, 2 * STEP + REMAINDER):
    for j in range(4):
        row = COMMITTED_ROW + COMMITTED_STEP * len(committed)
        committed[row] = first + j
        steps[17, row + 32] = WORD, first + j
        steps[17, row + 31] = TOP, first + j
        steps[13, row] = LOW, first + j


def curve_cells():
    """The cells of ak = ask G in witness.c's order: see put_curve there."""
    cells = [(1, 0), *((5 + bit, 0) for bit in range(4)), (2, 0)]
    for window in range(1, 63):
        row = 3 * window - 2
        cells += [(0, row + 1), *((5 + bit, row) for bit in range(4)), (1, row + 1)]
        cells += [(0, 188), (1, 188)] if window == 62 else [(2, row + 2), (3, row + 2)]
    cells += [(1, 187), *((5 + bit, 187) for bit in range(4)), (2, 187)]
    return cells + [(4, 188), (5, 188), (6, 188), (2, 189), (3, 189)]


def nibble_group(column, row):
    """The word a group of nibbles belongs to and which group it is, from the top, with the
    cells it reads: three nibbles down, and the word above them. That word has a step of its own
    (TOP) in the last group."""
    start = max(first for first in committed if first <= row)
    group = (start + 15 - row) // 3
    cells = [(13, start + 15 - 3 * group - i) for i in range(3)]
    if group < 4:
        cells.append((17, start + 19 + 3 * group))
    return committed[start], group, cells


def program(order):
    """The steps that read the cells of `order`: an operation, its word (or count, for CURVE),
    the first group for NIBBLES, and how many of the same follow on."""
    curve, at = curve_cells(), 0
    out = []

    def add(op, word, group=0):
        last = out[-1] if out else None
        follows = last and last[0] == op and (
            (op == NIBBLES and last[1] == word and last[2] + last[3] == group)
            or (op in (BITS, WORD, CARRY) and last[1] + last[3] == word)
        )
        if follows:
            last[3] += 1
        else:
            out.append([op, word, group, 1])

    def take(cells):
        nonlocal i
        assert order[i : i + len(cells)] == cells, (order[i], cells[0])
        i += len(cells)

    i = 0
    while i < len(order):
        column, row = cell = order[i]
        if cell in bit_runs:
            word, width = bit_runs[cell]
            take([(BIT_COLUMN + bit % 8, row + bit // 8) for bit in range(width)])
            add(BITS, word)
        elif at < len(curve) and cell == curve[at]:
            count = 0
            while order[i + count : i + count + 1] == curve[at + count : at + count + 1] != []:
                count += 1
            take(curve[at : at + count])
            at += count
            add(CURVE, count)
        elif column == 13 and row in BYTE_ROWS:
            take([(13, row + nibble) for nibble in range(BYTE_ROWS[row])])
            add(BYTES, list(BYTE_ROWS).index(row))
        elif cell in steps:
            take([cell])
            add(*steps[cell])
        else:
            word, group, cells = nibble_group(column, row)
            take(cells)
            add(NIBBLES, word, group)
    assert at == len(curve)
    return out


def encode(steps):
    """The steps as witness.c's put_cells reads them."""
    code = []
    for op, word, group, count in steps:
        if op == CURVE:
            while word:
                part = min(word, 31)
                code.append(op << 5 | part)
                word -= part
        elif op == NIBBLES and group:
            code += [op << 5 | group + count, word | 128, group]
        else:
            code += [op << 5 | count, word]
    return code


code = encode(program([tuple(map(int, line.split())) for line in sys.stdin]))
print("// Written by ../order.py. The steps are described in witness.c.")
print("static const uint8_t ORDER[] = {")
for start in range(0, len(code), 20):
    print("    " + ", ".join(map(str, code[start : start + 20])) + ",")
print("};")
