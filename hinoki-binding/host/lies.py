#!/usr/bin/env python3
"""Lie to the proof app built with STAGES=1, in the emulator, and check that it stops.

    lies.py <run folder> [--jobs 6] [--model flex] [--elf app/build/flex/bin/app.elf]

`hinoki-probe hostile` lies to prove.c built for this machine. This does it to the device's
own binary, through the app's session (app/src/prove_session.c), which that check does not
build. The run folder is one that host/speculos.sh left with STAGES=1, under this directory:
it holds the wallet's pairing request and its key switch.

Each case starts an emulator with the same seed and the same random numbers, replays those
two requests, and serves the proof app as host/stages.py does but for one answer. A run with
an honest host is then the same bytes every time, which the first two runs check. A twisted
answer has to stop the run, and what the app sent before it stopped has to be the start of
what it sends the honest host: the proof's bytes, the records it hands over and its request
for the weights. Prints a line for each case and writes each run's requests to
build/lies/<case>/calls.txt.

With --drive it is the host of one such run, inside the emulator's container.
"""
import argparse
import collections
import concurrent.futures
import os
import shutil
import struct
import subprocess
import sys
import time

from serve import OK, REPEATED, USER_ANSWERS_IN, Tcp, hand_off
from stages import CLA, CONTINUE, DONE, KEEP, READ, REPEAT, RESPONSE, SECOND, STAGE, START, WEIGHTS, Host, open_zcash

IMAGE = "ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest"
# Seconds without an answer after which a run counts as stuck. A pass takes a few.
STUCK_AFTER = 300
# app/src/host_data.h's streams, and prove.h's stages.
STREAMS = ["schedule", "derived weights", "slot weights", "round records", "layer records", "mask records", "sibling records"]
STAGES = ["commitment", "gates", "bits", "BitZ", "hash circuit", "weights", "ring switch", "trace packing", "opening"]
PUTS = {KEEP: "write of the", RESPONSE: "proof's bytes", SECOND: "second stream's bytes", STAGE: "pass", WEIGHTS: "request for the weights"}
# The streams a reader of which looks at its failures at the end of a pass, so that it reads
# on before the run stops. See `hinoki-probe hostile`.
READS_ON = (0, 1, 5)
# The requests that carry the proof's bytes.
PROOF = (RESPONSE, SECOND)


def answered(answer, cla=CLA, instruction=CONTINUE):
    """The command that answers a request with `answer`. Over 255 bytes, the extended form:
    a zero byte, then the length in two."""
    length = bytes([len(answer)]) if len(answer) < 256 else struct.pack(">BH", 0, len(answer))
    return bytes([cla, instruction, 0, 0]) + length + answer


def twist(kind, answer, before):
    """The command a lying host sends where `answer` is the honest one. `before` is the last
    other answer to a read of the same stream and length."""
    middle = len(answer) // 2
    return {
        # Another answer of the right length.
        "one bit flipped": lambda: answered(answer[:middle] + bytes([answer[middle] ^ 1]) + answer[middle + 1 :]),
        "zeros": lambda: answered(bytes(len(answer))),
        "the read before's answer": lambda: answered(before),
        # An answer of another length, and one where the app wants none.
        "a byte short": lambda: answered(answer[:-1]),
        "a byte long": lambda: answered(answer + b"\0"),
        "nothing": lambda: answered(b""),
        "a byte": lambda: answered(b"\0"),
        # The right answer in a command that is not an answer.
        "a start": lambda: bytes([CLA, START, 0, 0, 0]),
        "another instruction": lambda: answered(answer, instruction=0x7F),
        "another class": lambda: answered(answer, cla=CLA ^ 0x38),
        "no length": lambda: bytes([CLA, CONTINUE, 0, 0]),
        "a wrong length": lambda: bytes([CLA, CONTINUE, 0, 0, len(answer) + 1]) + answer,
    }[kind]()


def drive(args):
    """Serve one run of the proof app, with one answer twisted if asked, and write every
    request it makes, with its status, to the calls file."""
    host = Host(args.data, args.weights)
    link = Tcp("127.0.0.1", 9999)
    open_zcash(link)
    hand_off(link, args.request, os.devnull)
    at, kind = args.lie.split(":", 1) if args.lie else (-1, None)
    # The answers so far to the reads of each stream and length.
    given = {}
    with open(args.calls, "w") as calls:
        data, status = link.command(bytes([CLA, START, 0, 0, 0]), patience=USER_ANSWERS_IN)
        link.sock.settimeout(STUCK_AFTER)
        number = 0
        while True:
            print(f"{status:04x} {data.hex()}", file=calls, flush=True)
            if status != OK or not data or data[0] == DONE:
                break
            answer = host.answer(data)
            command = answered(answer)
            read = (data[1], len(answer)) if data[0] == READ else None
            if number == int(at) and kind == "repeats":
                for _ in range(3):
                    again, status = link.command(bytes([CLA, REPEAT, 0, 0, 0]), late=OK)
                    print(f"{status:04x} {again.hex()}", file=calls, flush=True)
            elif number == int(at):
                before = next((other for other in reversed(given.get(read, [])) if other != answer), None)
                if kind == "the read before's answer" and before is None:
                    sys.exit(f"no other answer to give for request {at}")
                command = twist(kind, answer, before)
                if command == answered(answer):
                    sys.exit(f"request {at}: {kind} is the honest answer")
            if read:
                given.setdefault(read, []).append(answer)
            try:
                data, status = link.command(command)
            except TimeoutError:
                print("stuck", file=calls, flush=True)
                break
            number += 1


def read_calls(path):
    """A run's requests as drive wrote them: each a status and bytes, or None for a run that
    got stuck. None at all for a run that did not start."""
    lines = open(path).read().splitlines() if os.path.exists(path) else []
    return [None if line == "stuck" else (int(line[:4], 16), bytes.fromhex(line[5:])) for line in lines]


def sent(calls):
    """What a run worked out and handed its host: the proof's two streams, and in order the
    records and the request for the weights."""
    head, second, rest = b"", b"", []
    for status, data in calls:
        if status == OK and data and data[0] == RESPONSE:
            head += data[1:]
        elif status == OK and data and data[0] == SECOND:
            second += data[1:]
        elif status == OK and data and data[0] in (KEEP, WEIGHTS):
            rest.append(data)
    return head, second, rest


def outcome(honest, calls, at, kind, reads_on):
    """How a run with request `at` answered wrongly ended, as `hinoki-probe hostile` names
    it: "stopped" having made only the honest run's requests, or "read on" at other places
    and sent nothing else. A pass that fails must also send none of the proof bytes it
    wrote, so none may follow the run's last pass request, unless the lie was the answer to
    proof bytes. Anything else starts with FAILED."""
    if not calls or calls[-1] is None:
        return "FAILED: the app did not answer" if calls else "FAILED: no run, see its host.log"
    # A repeated request is the one before it again.
    for i, (status, data) in enumerate(calls):
        if status == REPEATED and data != calls[i - 1][1]:
            return "FAILED: a repeated request is not the request"
    calls = [call for call in calls if call[0] != REPEATED]
    if calls[: at + 1] != honest[: at + 1]:
        return "FAILED: the run differs from the honest one before the lie"
    status, data = calls[-1]
    done = status == OK and data[0] == DONE
    if status == OK and not done:
        return "FAILED: the host gave up, see its host.log"
    result = struct.unpack_from("<i", data, 1)[0] if done else None
    (head, second, rest), (honest_head, honest_second, honest_rest) = sent(calls), sent(honest)
    if not (honest_head.startswith(head) and honest_second.startswith(second) and honest_rest[: len(rest)] == rest):
        return "FAILED: it sent what the honest run does not"
    if result == 1:
        return "went on, as it should" if kind == "repeats" and calls == honest else "FAILED: it went on to its end"
    end = f"in the {STAGES[-result - 1]} stage" if done else f"with status {status:04x}"
    failed_pass = max(i for i, (_, data) in enumerate(calls[:-1]) if data[0] == STAGE)
    if honest[at][1][0] not in PROOF and any(data[0] in PROOF for _, data in calls[failed_pass:-1]):
        return "FAILED: it sent proof bytes from the pass that failed"
    if calls[:-1] == honest[: len(calls) - 1]:
        return f"stopped {end}"
    return f"read on and stopped {end}" if reads_on else f"FAILED: it read on and stopped {end}"


def cases(honest):
    """The lies to tell: for each, a name, the number of the request to answer wrongly, how,
    and whether its reader may read on."""
    kinds = [data[0] for _, data in honest]
    reads = {stream: [i for i, (_, data) in enumerate(honest) if data[0] == READ and data[1] == stream] for stream in range(len(STREAMS))}
    told = []

    def tell(at, kind):
        data = honest[at][1]
        name = f"read of the {STREAMS[data[1]]}" if data[0] == READ else PUTS[data[0]] + (f" {STREAMS[data[1]]}" if data[0] == KEEP else "")
        told.append((f"{name}, request {at}: {kind}", at, kind, data[0] == WEIGHTS or data[0] == READ and data[1] in READS_ON))

    def nth(kind, place):
        """A request of `kind`: the first for 0, the last for 1, or the middle one."""
        found = [i for i, other in enumerate(kinds) if other == kind]
        return found[0 if place == 0 else -1 if place == 1 else len(found) // 2]

    for stream, at in reads.items():
        for i in dict.fromkeys([at[0], at[len(at) // 2], at[-1]]):
            tell(i, "one bit flipped")
            # A read before it of the same length has an answer that passes at its own place.
            length = honest[i][1][6:8]
            if any(honest[j][1][6:8] == length for j in at[: at.index(i)]):
                tell(i, "the read before's answer")
        # The first slots' weights are zeros with an honest host too.
        tell(at[len(at) // 2], "zeros")
    # The session's own checks: an answer's length, and a command that is not an answer.
    for at in (reads[0][0], reads[6][-1]):
        for kind in ("a byte short", "a byte long", "nothing"):
            tell(at, kind)
    for kind, places in ((RESPONSE, (0, 0.5)), (SECOND, (0, 1)), (STAGE, (0, 0.5)), (WEIGHTS, (0, 1))):
        for place in places:
            tell(nth(kind, place), "a byte")
    for stream in range(3, len(STREAMS)):
        tell(next(i for i, (_, data) in enumerate(honest) if data[0] == KEEP and data[1] == stream), "a byte")
    for at in (0, reads[0][0], nth(RESPONSE, 0)):
        for kind in ("a start", "another instruction", "another class", "no length", "a wrong length"):
            tell(at, kind)
    tell(reads[2][len(reads[2]) // 2], "repeats")
    return told


def emulated(name, folder, args, lie=None):
    """Run the proof app in a new emulator, for the wallet's two requests in the run folder,
    with the answer `lie` names twisted. Returns its requests."""
    out = f"build/lies/{folder}"
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    here = os.getcwd()
    inside = ["docker", "exec", name]
    served = ["python3", "-u", "host/stages.py", "data", "--weights", "build/weights-linux"]
    driven = ["python3", "-u", "host/lies.py", "--drive", args.run, "--calls", f"{out}/calls.txt"]
    # The emulator's own seed, which host/speculos.sh gives it by name, and a generator that
    # gives every run the same numbers.
    emulator = (
        f"python3 host/relocated.py ../target/{args.model}/release/zcash {out}/zcash.elf &&"
        f" exec speculos --model {args.model} --display headless --apdu-port 9999 --api-port 5000"
        f" --deterministic-rng 1 --log-level apdu:WARNING -l 'Hinoki binding:{args.elf}'"
        f" {out}/zcash.elf > {out}/speculos.out 2>&1"
    )
    mount = ["-v", f"{os.path.dirname(here)}:/work", "-w", f"/work/{os.path.basename(here)}"]
    subprocess.run(["docker", "run", "-d", "--rm", "--name", name, *mount, IMAGE, "sh", "-c", emulator], check=True, capture_output=True)
    try:
        up = [*inside, "python3", "-c", "import socket; socket.create_connection(('127.0.0.1', 9999))"]
        for _ in range(60):
            time.sleep(1)
            if subprocess.run(up, capture_output=True).returncode == 0:
                break
        subprocess.run(["docker", "exec", "-d", name, "sh", "-c", f"python3 host/approve.py {out} > {out}/screens.log 2>&1"], check=True)
        with open(f"{out}/host.log", "w") as log:
            paired = [*inside, *served, "--request", f"{args.run}/pairing-request.bin", "--response", f"{out}/pairing-response.bin"]
            subprocess.run(paired, check=True, stdout=log, stderr=log)
            subprocess.run([*inside, *driven, *(["--lie", lie] if lie else [])], stdout=log, stderr=log)
    finally:
        subprocess.run(["docker", "kill", name], capture_output=True)
    return read_calls(f"{out}/calls.txt")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("run", help="host/speculos.sh's folder, with the wallet's requests")
    parser.add_argument("--jobs", type=int, default=6, help="emulators at a time")
    parser.add_argument("--model", default="flex")
    parser.add_argument("--elf")
    parser.add_argument("--drive", action="store_true")
    parser.add_argument("--calls")
    parser.add_argument("--lie", help="a request's number and how to answer it, for --drive")
    parser.add_argument("--weights", default="build/weights-linux")
    args = parser.parse_args()
    if args.drive:
        args.data, args.request = "data", f"{args.run}/key-switch-request.bin"
        return drive(args)
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    args.elf = args.elf or f"app/build/{args.model}/bin/app.elf"
    mount = ["-v", f"{os.getcwd()}:/work", "-w", "/work"]
    helper = "cc -O2 -I rt -I build -DWEIGHTS_MAIN host/weights.c rt/gf.c -o build/weights-linux"
    subprocess.run(["docker", "run", "--rm", *mount, IMAGE, "sh", "-c", helper], check=True)

    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        name = lambda case: f"hinoki-lies-{os.getpid()}-{case}"
        honest, again = pool.map(lambda case: emulated(name(case), case, args), ("honest", "honest-again"))
        result = honest[-1][1]
        if honest != again or result[0] != DONE or struct.unpack_from("<i", result, 1)[0] != 1:
            sys.exit("FAILED: two runs with an honest host are not the same run, or did not prove")
        stack = struct.unpack_from("<I", result, 5)[0]
        print(f"an honest host, twice: the same {len(honest)} requests, proved, {stack} bytes of stack")
        told = cases(honest)
        runs = pool.map(lambda case: emulated(name(case[0]), f"{case[0]:03}", args, f"{case[1][1]}:{case[1][2]}"), enumerate(told))
        outcomes = []
        for (case, at, kind, reads_on), calls in zip(told, runs):
            outcomes.append(outcome(honest, calls, at, kind, reads_on))
            print(f"{case}\t{outcomes[-1]}", flush=True)
            if calls[-1] and calls[-1][1][:1] == bytes([DONE]):
                stack = max(stack, struct.unpack_from("<I", calls[-1][1], 5)[0])
    # An outcome without the stage it stopped in.
    counts = collections.Counter(outcome.split(" in the ")[0].split(":")[0] for outcome in outcomes)
    print(f"{len(told)} lies: " + ", ".join(f"{count} {name}" for name, count in counts.items()))
    print(f"the most stack a run used: {stack} bytes")
    sys.exit(1 if counts["FAILED"] else 0)


if __name__ == "__main__":
    main()
