#!/usr/bin/env python3
"""Have the Zcash app answer a wallet's request, and serve the proof app when it is a key switch.

    serve.py <data directory> [--port 9999 | --hid] --request <file> --response <file>
             [--sighash <hex>] [--weights build/weights]

The request is one of docs/APDU.md's, and the response is what the wallet wants for it: the keys or
the proof. The exit status is 0 with a response, 3 when the request failed the Zcash app's checks, and
1 when anything else stopped it. That includes an app that approved another SigHash than the wallet's,
which would go unseen until the proof is made.

The Zcash app answers a pairing itself. Once the user approves a key switch in it, it opens the
proof app, which this script then talks to over the same link. That app keeps every secret to
itself. This serves it the hash circuit's schedule and the weights that follow from it, which the
helper built from host/weights.c works out, and keeps public records for it to read back. The app
checks all of it: a wrong byte from here stops the run. The requests are in app/src/session.h.

When the link drops, this waits for the device to come back and has the app send its last request
again. The Zcash app must be the one open before this starts.
"""
import argparse
import struct
import subprocess
import sys
import time

from link import BUSY, CLA, LOCKED, OK, REFUSALS, REPEAT, REPEATED, START, Hid, Tcp, answered, hand_off, open_zcash

READ, STAGE, RESPONSE, DONE, WEIGHTS, KEEP, SECOND = 3, 4, 5, 6, 7, 8, 9
# app/src/host_data.h's streams that this script fills. The rest are the app's records.
STEPS, DERIVED, SLOTS = 0, 1, 2


class Host:
    """What the proof app's requests leave with its host: the streams it reads, which are the
    schedule, the weights and the records it handed over, and the proof's bytes."""

    def __init__(self, data, weights):
        self.files = f"{data}/binding_steps.bin", f"{data}/binding_addresses.bin"
        steps, addresses = (open(file, "rb").read() for file in self.files)
        self.streams = {STEPS: steps}
        self.weights = weights
        # The helper's table of the slots' weights, and where one that isn't folded ends: after its
        # first 16 bytes, it has 16 for each slot, whose address takes four.
        self.table, self.table_end = b"", 16 + 4 * len(addresses)
        self.head, self.second, self.request = bytearray(), bytearray(), bytearray()
        self.helper = 0.0

    def help(self, given, *arguments):
        """What the weights helper writes for `arguments` and the input `given`."""
        done = subprocess.run([self.weights, *arguments], input=given, stdout=subprocess.PIPE)
        if done.returncode:
            sys.exit("the weights helper stopped")
        return done.stdout

    def answer(self, data):
        """Take the app's request `data` and return the bytes that answer it."""
        kind = data[0]
        if kind == READ:
            stream, offset, length = struct.unpack_from("<BIH", data, 1)
            return bytes(self.streams.get(stream, b"")[offset : offset + length])
        if kind == KEEP:
            stream, offset = struct.unpack_from("<BI", data, 1)
            kept = self.streams.setdefault(stream, bytearray())
            kept.extend(bytes(max(0, offset + len(data) - 6 - len(kept))))
            kept[offset : offset + len(data) - 6] = data[6:]
        elif kind == WEIGHTS:
            self.request += data[2:]
            if not data[1]:
                helping = time.time()
                if self.request[0] == 0:
                    # A sweep of the ring switch is over: the weights, folded at its challenges.
                    self.table = self.help(self.request + self.table, "--fold")
                else:
                    weights = self.help(self.request, *self.files)
                    self.table, self.streams[DERIVED] = weights[: self.table_end], weights[self.table_end :]
                self.helper += time.time() - helping
                self.streams[SLOTS] = self.table[16:]
                self.request = bytearray()
        elif kind == RESPONSE:
            self.head += data[1:]
        elif kind == SECOND:
            self.second += data[1:]
        elif kind != STAGE:
            sys.exit(f"unknown request {kind}")
        return b""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("data")
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--hid", action="store_true")
    parser.add_argument("--request", required=True, help="the wallet's request")
    parser.add_argument("--response", required=True, help="a file for the device's response")
    parser.add_argument("--sighash", type=bytes.fromhex, help="the SigHash that the wallet has for it")
    parser.add_argument("--weights", default="build/weights")
    args = parser.parse_args()

    host = Host(args.data, args.weights)
    try:
        link = Hid() if args.hid else Tcp("127.0.0.1", args.port)
    except OSError as error:
        sys.exit(str(error))
    open_zcash(link)
    hand_off(link, args.request, args.response, args.sighash)

    away = 0.0

    def ask(command, last):
        """Send `command`, which answers the app's request `last` or starts a run when there
        is none, and return the app's next request. Sends it again while the device is locked.
        After the link dropped, has the app repeat the request it waits on, to learn whether
        the command arrived."""
        nonlocal away
        repeat = locked = False
        while True:
            try:
                data, status = (
                    link.command(bytes([CLA, REPEAT, 0, 0, 0]), late=OK)
                    if repeat
                    else link.command(command)
                )
            except OSError as error:
                print(f"[{time.strftime('%H:%M:%S')}] lost the device ({error})", flush=True)
                print("plug it in and unlock it to carry on, and leave the app open", flush=True)
                dropped = time.time()
                if not link.reconnect():
                    sys.exit(f"[{time.strftime('%H:%M:%S')}] the device did not come back")
                away += time.time() - dropped
                repeat = True
                continue
            if status == LOCKED:
                # A locked device turns the command away before the app sees it.
                if not locked:
                    print(f"[{time.strftime('%H:%M:%S')}] the device is locked: unlock it to carry on", flush=True)
                locked = True
                time.sleep(1)
                away += 1
                continue
            if repeat and status == BUSY:
                # The app is still sending an earlier answer, as it can be after a USB reset.
                time.sleep(1)
                away += 1
                continue
            if repeat:
                repeat = False
                if status != REPEATED and last is not None:
                    sys.exit(f"the app was closed, and the run went with it (status {status:04x})")
                if status != REPEATED or data == last:
                    # The app never had the command.
                    continue
                return data
            if status in REFUSALS:
                sys.exit(f"the proof app stopped: {REFUSALS[status]}")
            if status != OK:
                sys.exit(f"the device stopped with status {status:04x} after {link.trips} requests")
            return data

    start = began = time.time()
    stage, passes, trips = None, 0, 0

    def stage_done():
        """Print what the stage that just ended took."""
        if stage is not None:
            print(
                f"{stage:<24} {passes:>4} passes {link.trips - trips:>7} requests"
                f" {time.time() - began:>8.1f} s",
                flush=True,
            )

    data = ask(bytes([CLA, START, 0, 0, 0]), None)
    while data[0] != DONE:
        if data[0] == STAGE:
            if len(data) > 1:
                stage_done()
                stage, passes, trips, began = data[1:].decode(), 0, link.trips, time.time()
            passes += 1
        data = ask(answered(host.answer(data)), data)
    stage_done()

    result, stack, asks = struct.unpack_from("<i2I", data, 1)
    proof = host.head + struct.pack("<I", len(host.second)) + host.second
    print(f"\nresult {result} (1 = proved: the wallet checks the proof)")
    print(f"proof {len(proof)} bytes")
    if result == 1:
        open(args.response, "wb").write(proof)
    print(f"requests {asks}, bytes to device {link.bytes_out}, from device {link.bytes_in}")
    print(f"stack used {stack} bytes, records kept {sum(len(host.streams[s]) for s in host.streams if s > SLOTS)} bytes")
    print(
        f"elapsed {time.time() - start:.1f} s, of which {host.helper:.1f} s in the weights helper"
        + (f" and about {away:.0f} s locked or unplugged" if away else "")
    )
    sys.exit(0 if result == 1 else 1)


if __name__ == "__main__":
    main()
