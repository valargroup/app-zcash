#!/usr/bin/env python3
"""Finds the first place two runs of the simulator touch memory differently.

    sim/diverge.py <sim binary> <data directory A> <data directory B> [--work] [--from STAGE]

Both runs should differ only in secrets (see sim/trace.sh). The script reports the first
touch at which their page traces part: the stage, the pages on each side, and the call stack
at that point in each run. With --work it also compares how many accesses and field
operations fell between touches. --from skips stages before the one given, by number.
"""
import os
import re
import struct
import subprocess
import sys
import tempfile

BLOCK = 4096
RECORD = struct.Struct("<III")
END = 0xFFFFFFFFFFFFFFFF


def run(sim, data, **env):
    """Runs the simulator and returns its output."""
    done = subprocess.run(
        [sim, data],
        env={**os.environ, "SIM_TRACE_ONLY": "1", **env},
        capture_output=True,
        text=True,
    )
    return done.stdout


def checkpoints(path):
    """The hashes a run wrote, as a list of blocks for each stage."""
    stages, blocks = [], []
    raw = open(path, "rb").read()
    for at in range(0, len(raw), 16):
        first, second = struct.unpack_from("<QQ", raw, at)
        if first == END:
            stages.append((blocks, second))
            blocks = []
        else:
            blocks.append((first, second))
    return stages


def records(path):
    raw = open(path, "rb").read()
    return [RECORD.unpack_from(raw, at) for at in range(0, len(raw), RECORD.size)]


def stack(output):
    """The prover's frames from a call stack the simulator printed, innermost first."""
    frames = []
    for line in output.splitlines():
        found = re.match(r"^\d+\s+\S+\s+0x[0-9a-f]+ (\S+) \+ \d+$", line)
        if not found:
            continue
        name = found.group(1)
        if name.startswith("w2c_prover_"):
            name = name[len("w2c_prover_") :].replace("0x5F", "_")
            name = re.sub(r"0x([0-9A-F]{2})", lambda m: chr(int(m.group(1), 16)), name)
        frames.append(name)
    try:
        plain = subprocess.run(
            ["rustfilt"], input="\n".join(frames), capture_output=True, text=True
        ).stdout.splitlines()
    except FileNotFoundError:
        plain = frames
    return [frame for frame in plain if not frame.startswith(("pg_", "main", "start"))]


def describe(record):
    touch, accesses, ops = record
    return (
        f"page {touch >> 1:>6} ({'write' if touch & 1 else 'read '}) "
        f"after {accesses:>5} accesses and {ops:>4} field operations"
    )


def main():
    args = [arg for arg in sys.argv[1:] if not arg.startswith("--")]
    work = "--work" in sys.argv
    skip = int(sys.argv[sys.argv.index("--from") + 1]) if "--from" in sys.argv else 0
    if "--from" in sys.argv:
        args.remove(str(skip))
    sim, first, second = args
    which = 1 if work else 0

    with tempfile.TemporaryDirectory() as scratch:
        paths = [f"{scratch}/a", f"{scratch}/b"]
        outputs = [
            run(sim, data, SIM_CHECKPOINTS=path) for data, path in zip((first, second), paths)
        ]
        names = re.findall(r"^\s{0,2}(\S.*?)\s+\d+ in\s+\d+ out", outputs[0], re.M)
        runs = [checkpoints(path) for path in paths]
        found = None
        for stage, (a, b) in enumerate(zip(*runs)):
            if stage < skip:
                continue
            for block, (x, y) in enumerate(zip(a[0], b[0])):
                if x[which] != y[which]:
                    found = (stage, block)
                    break
            if found:
                break
            if a[1] != b[1]:
                found = (stage, min(a[1], b[1]) // BLOCK)
                break
        if not found:
            reached = min(len(runs[0]), len(runs[1]))
            print(f"no difference in the {reached} stages both runs reached")
            return
        stage, block = found
        dumps = []
        for data, path in zip((first, second), paths):
            run(sim, data, SIM_DUMP=f"{stage}:{block}:{path}.dump")
            dumps.append(records(f"{path}.dump"))
        index = next(
            (
                i
                for i, (x, y) in enumerate(zip(*dumps))
                if (x != y if work else x[0] != y[0])
            ),
            min(len(dumps[0]), len(dumps[1])),
        )
        at = block * BLOCK + index
        print(f"stage {stage} ({names[stage] if stage < len(names) else '?'}), touch {at}")
        for label, data, dumped in zip("AB", (first, second), dumps):
            print(f"\n{label}: {data}")
            for i in range(max(0, index - 3), min(len(dumped), index + 3)):
                print(f"  {'>' if i == index else ' '} {describe(dumped[i])}")
            for frame in stack(run(sim, data, SIM_BREAK=f"{stage}:{at}"))[:12]:
                print(f"    {frame[:170]}")


if __name__ == "__main__":
    main()
