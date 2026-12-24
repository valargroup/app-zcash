#!/usr/bin/env python3
"""Have the Zcash app answer a wallet's request, and drive the proof app built with STAGES=1
when the request is a key switch, as serve.py does for the paged build.

    stages.py <data directory> [--port 9999 | --hid | --webusb] --request <file>
              --response <file> [--proof out.bin] [--weights build/weights]

That proof app keeps every secret itself, so nothing this script holds is sealed. It serves the
hash circuit's schedule and the weights that follow from it, which the helper built from
host/weights.c works out, and it keeps public records the app hands over to read back. The app
checks all of it: a wrong byte from here stops the run. The requests are in app/src/session.h.

The Zcash app must be the one open, by name, before this script sends anything else.
"""
import argparse
import struct
import subprocess
import sys
import time

from serve import BUSY, LOCKED, OK, REFUSALS, REPEATED, USER_ANSWERS_IN, Hid, Tcp, WebUsb, hand_off

NAME = b"Zcash"
CLA, START, CONTINUE, REPEAT = 0xD8, 0x10, 0x11, 0x12
READ, STAGE, RESPONSE, DONE, WEIGHTS, KEEP, SECOND = 3, 4, 5, 6, 7, 8, 9
# What a response that carries a proof starts with, in the key switch demo's HWKS encoding. The
# proof's length follows.
PROVED = b"HWKS\x05\x04"
# app/src/host_data.h's streams that this script fills. The rest are the app's records.
STEPS, DERIVED, SLOTS = 0, 1, 2


def by_address(weights, addresses):
    """The slots' weights in the order of the slots' addresses: the word additions' slots
    follow each other, and so do the rest."""
    rest = min(address for address in addresses if address >= 1 << 18)
    first, words = min(addresses), sum(address < rest for address in addresses)
    ordered = bytearray(16 * len(addresses))
    for slot, address in enumerate(addresses):
        place = address - first if address < rest else words + address - rest
        ordered[16 * place : 16 * place + 16] = weights[16 * slot : 16 * slot + 16]
    return ordered


class Host:
    """What the proof app's requests leave with its host: the streams it reads, which are the
    schedule, the weights and the records it handed over, and the proof's bytes."""

    def __init__(self, data, weights):
        self.steps = f"{data}/binding_steps.bin"
        raw = open(f"{data}/binding_addresses.bin", "rb").read()
        self.addresses = struct.unpack(f"<{len(raw) // 4}I", raw)
        self.streams = {STEPS: open(self.steps, "rb").read()}
        self.weights = weights
        self.head, self.second, self.request = bytearray(), bytearray(), bytearray()
        self.helper = 0.0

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
                weights = subprocess.run(
                    [self.weights, self.steps], input=bytes(self.request), capture_output=True, check=True
                ).stdout
                self.helper += time.time() - helping
                self.streams[SLOTS] = by_address(weights, self.addresses)
                self.streams[DERIVED] = weights[16 * len(self.addresses) :]
        elif kind == RESPONSE:
            self.head += data[1:]
        elif kind == SECOND:
            self.second += data[1:]
        elif kind != STAGE:
            sys.exit(f"unknown request {kind}")
        return b""


def open_zcash(link):
    """Check that the Zcash app is the one open. The dashboard and every app answer this with
    the name of what is open."""
    data, status = link.command(bytes([0xB0, 0x01, 0, 0, 0]))
    while status == LOCKED:
        time.sleep(1)
        data, status = link.command(bytes([0xB0, 0x01, 0, 0, 0]))
    if status != OK or data[2 : 2 + data[1]] != NAME:
        sys.exit(f"{NAME.decode()} is not the app that is open: nothing more was sent")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("data")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--hid", action="store_true")
    parser.add_argument("--webusb", action="store_true")
    parser.add_argument("--request", required=True, help="the wallet's request")
    parser.add_argument("--response", required=True, help="a file for the device's response")
    parser.add_argument("--proof", help="a file for the proof alone")
    parser.add_argument("--weights", default="build/weights")
    args = parser.parse_args()

    host = Host(args.data, args.weights)
    try:
        link = WebUsb() if args.webusb else Hid() if args.hid else Tcp(args.host, args.port)
    except OSError as error:
        sys.exit(str(error))
    open_zcash(link)
    hand_off(link, args.request, args.response)

    away = 0.0

    def ask(command, last):
        """Send `command`, which answers the app's request `last` or starts a run when there
        is none, and return the app's next request. Sends it again while the device is locked.
        After the link dropped, has the app repeat the request it waits on, to learn whether
        the command arrived. A run starts when the user says so, which can take a while."""
        nonlocal away
        patience = {} if last is not None else {"patience": USER_ANSWERS_IN}
        repeat = locked = False
        while True:
            try:
                data, status = (
                    link.command(bytes([CLA, REPEAT, 0, 0, 0]), late=OK)
                    if repeat
                    else link.command(command, **patience)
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
                print(f"the proof app stopped: {REFUSALS[status]}")
                sys.exit(3)
            if status == 0x6D00 and last is None:
                sys.exit("the proof app is not a build with STAGES=1: it did not take the command to start")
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
        answer = host.answer(data)
        # Over 255 bytes, the extended form: a zero byte, then the length in two.
        length = bytes([len(answer)]) if len(answer) < 256 else struct.pack(">BH", 0, len(answer))
        data = ask(bytes([CLA, CONTINUE, 0, 0]) + length + answer, data)
    stage_done()

    result, stack, asks = struct.unpack_from("<i2I", data, 1)
    proof = host.head + struct.pack("<I", len(host.second)) + host.second
    print(f"\nresult {result} (1 = proved: the wallet checks the proof)")
    print(f"proof {len(proof)} bytes")
    if result == 1:
        open(args.response, "wb").write(PROVED + struct.pack("<I", len(proof)) + proof)
    if args.proof:
        open(args.proof, "wb").write(proof)
    print(f"requests {asks}, bytes to device {link.bytes_out}, from device {link.bytes_in}")
    print(f"stack used {stack} bytes, records kept {sum(len(host.streams[s]) for s in host.streams if s > SLOTS)} bytes")
    print(
        f"elapsed {time.time() - start:.1f} s, of which {host.helper:.1f} s in the weights helper"
        + (f" and about {away:.0f} s locked or unplugged" if away else "")
    )
    sys.exit(0 if result == 1 else 1)


if __name__ == "__main__":
    main()
