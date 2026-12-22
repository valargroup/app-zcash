#!/usr/bin/env python3
"""Finds the pages whose contents do not follow the prover's secrets.

    sim/public.py <stage names file> <content file> <content file> ...

Each content file is one run's SIM_CONTENT log, from a simulator built with fixed challenges
(see sim/trace.sh) and run with other random bytes (SIM_SEED) or another spending key. The runs move the same
pages in the same order, so their records line up. A page sent out is called public here when
its bytes were the same in every run, and a fetch is public when it brings such a page back.
The stage names file is one run's printed output.

This is a test over the runs it is given, not a proof that a page is public.
"""
import re
import struct
import sys

RECORD = struct.Struct("<IIIIQ")
STAGE_END = 0xFFFFFFFF
FETCH = 0x100
KINDS = {1: "data", 2: "counters"}
# The app's page size.
PAGE_BYTES = 256


def fnv(data):
    """The simulator's hash of a page's bytes."""
    value = 0xCBF29CE484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value


def records(path):
    """A run's records, up to its last stage end."""
    data = open(path, "rb").read()
    rows = [RECORD.unpack_from(data, at) for at in range(0, len(data), RECORD.size)]
    last = max(index for index, row in enumerate(rows) if row[0] == STAGE_END)
    return rows[: last + 1]


def main():
    names = [found.group(1) for line in open(sys.argv[1])
             if (found := re.match(r"^\s{0,2}(\S.*?)\s+\d+ in\s+\d+ out", line))]
    runs = [records(path) for path in sys.argv[2:]]
    if len({len(run) for run in runs}) != 1:
        sys.exit("the runs moved different numbers of pages")
    zero = fnv(bytes(PAGE_BYTES))

    public = {}
    stage = 0
    counts = {}
    totals = {}
    print(f"{'stage':<52} {'sent':>8} {'public':>8} {'zeros':>7} {'fetched':>8} {'public':>8}")

    def report(name, row):
        print(f"{name[:50]:<52} {row['sent']:>8} {row['sent_public']:>8} {row['zeros']:>7} "
              f"{row['fetched']:>8} {row['fetched_public']:>8}")

    for index, first in enumerate(runs[0]):
        tag, number, version, _, digest = first
        if any(run[index][:3] != first[:3] for run in runs):
            sys.exit(f"the runs part at record {index}")
        if tag == STAGE_END:
            row = counts or dict.fromkeys(
                ("sent", "sent_public", "zeros", "fetched", "fetched_public"), 0)
            report(names[stage] if stage < len(names) else f"stage {stage}", row)
            for key, value in row.items():
                totals[key] = totals.get(key, 0) + value
            counts = {}
            stage += 1
            continue
        if not counts:
            counts = dict.fromkeys(("sent", "sent_public", "zeros", "fetched", "fetched_public"), 0)
        kind = tag & ~FETCH
        if KINDS.get(kind) != "data":
            continue
        if tag & FETCH:
            counts["fetched"] += 1
            counts["fetched_public"] += public.get((number, version), False)
        else:
            same = all(run[index][4] == digest for run in runs)
            public[(number, version)] = same
            counts["sent"] += 1
            counts["sent_public"] += same
            counts["zeros"] += same and digest == zero
    report("all", totals)


main()
