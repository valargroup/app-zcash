#!/usr/bin/env python3
"""Carry a wallet's request to the Zcash app, and hold the proof app's memory while it proves.

    serve.py <data directory> --request request.bin --response response.bin
             [--port 9999 | --hid | --webusb] [--weights build/weights] [--stop-after seconds]
             [--log requests.log [--resume]]

The request and the response are the payloads a wallet exchanges with a Keystone as QR codes. The
exit status is 0 with a response, 3 when the device refused, and 1 when the run failed.

The Zcash app answers a pairing itself. Once the user approves a key switch in it, it opens the
proof app (../app), which this script then talks to over the same link.

Talks to Speculos's APDU port, or to a Ledger on USB: with --hid over its HID interface, with
--webusb over the SDK's WebUSB interface. The proof app keeps a few kilobytes of the prover's memory in
RAM and asks for the rest page by page. Every page the app hands over is encrypted and tagged with
keys that never leave the device, so this script stores and returns bytes it cannot read or alter. The
request layout is in app/src/session.h. The app also asks for one public table, which the helper
built from host/weights.c works out.

When the link drops, this script waits for the device to come back and has the app send its last
request again. With --log it also keeps the app's requests in a file, pages and all, until the run
ends. If this script is stopped meanwhile, --resume reads them back and carries on, as long as the
app was left open.
"""
import argparse
import os
import socket
import struct
import subprocess
import sys
import time

CLA, START, CONTINUE, REPEAT = 0xE0, 0x10, 0x11, 0x12
# The Zcash app's command for a wallet's request, which comes in pieces.
KEY_SWITCH = 0x5A
PAGE, SIZE, READ, STAGE, RESPONSE, DONE, WEIGHTS = range(1, 8)
FILES = ("binding_key.bin", "binding_steps.bin")

OK, REPEATED, LOCKED, BUSY = 0x9000, 0x9001, 0x5515, 0x6901
REFUSALS = {
    0x6985: "the user said no",
    0x6A80: "the request failed the Zcash app's checks",
    0x6A82: "the proof app is not installed",
    0x6F08: "the call's tag is not one the Zcash app makes for this account",
    0x6F09: "the call's Bonsai public key is not this account's",
}
# Milliseconds to wait for an answer, and for one that the user has to give.
ANSWER_IN, USER_ANSWERS_IN = 60_000, 900_000
# Seconds to wait for a device that went away.
RECONNECT_FOR = 1800


def reports(length):
    """The 64-byte reports a message of `length` bytes takes: 57 bytes fit in the first and
    59 in each one after it."""
    return 1 + max(0, -(-(length - 57) // 59))


class Commands:
    """A run as commands and their answers, over a link that can be opened again. Counts the
    commands, and the bytes and the reports each way, and keeps the seconds spent sending, waiting
    for the first report of an answer, and receiving the rest of it."""

    def __init__(self):
        self.reset()
        self.connect()

    def reset(self):
        """Start counting from here."""
        self.send = self.wait = self.receive = 0.0
        self.trips = self.bytes_out = self.bytes_in = self.frames_out = self.frames_in = 0

    def reconnect(self):
        """Close the link and open it again once the device is back. Returns whether it came."""
        self.close()
        deadline = time.time() + RECONNECT_FOR
        while time.time() < deadline:
            time.sleep(1)
            try:
                self.connect()
                return True
            except OSError:
                pass
        return False

    def command(self, apdu, late=REPEATED, patience=ANSWER_IN):
        """Send one command, count it, and return the answer's data and status. Reads past any
        answer with the status `late`: one from before the link dropped can still come in."""
        self.write_message(apdu)
        data, status = self.read_message(patience)
        while status == late:
            data, status = self.read_message(patience)
        self.trips += 1
        self.bytes_out += len(apdu)
        self.bytes_in += len(data) + 2
        self.frames_out += reports(len(apdu))
        self.frames_in += reports(len(data) + 2)
        return data, status

    def ask(self, request):
        """Have the Zcash app answer a wallet's request. Returns the answer's data and status."""
        pieces = [request[at : at + 255] for at in range(0, len(request), 255)]
        for i, piece in enumerate(pieces):
            last = i == len(pieces) - 1
            command = bytes([CLA, KEY_SWITCH, 0x80 if i else 0, last, len(piece)]) + piece
            data, status = self.command(command, patience=USER_ANSWERS_IN)
            while status == LOCKED:
                time.sleep(1)
                data, status = self.command(command, patience=USER_ANSWERS_IN)
            if status != OK:
                break
        self.reset()
        return data, status

    def start(self):
        """Start a run, which the user has to agree to, and count from there. Returns the proof
        app's first request and a status."""
        answer = self.command(bytes([CLA, START, 0, 0, 0]), patience=USER_ANSWERS_IN)
        self.reset()
        return answer

    def answer(self, answer):
        """Answer the app's request and return its next one and a status."""
        # Over 255 bytes, the extended form: a zero byte, then the length in two.
        length = bytes([len(answer)]) if len(answer) < 256 else struct.pack(">BH", 0, len(answer))
        return self.command(bytes([CLA, CONTINUE, 0, 0]) + length + answer)

    def repeat(self):
        """Return the request the app is waiting on, sent again, and a status."""
        return self.command(bytes([CLA, REPEAT, 0, 0, 0]), late=OK)


class Tcp(Commands):
    """Speculos's APDU port: each message is a four-byte length and then its bytes."""

    def __init__(self, host, port):
        self.address = host, port
        super().__init__()

    def connect(self):
        """Open the link."""
        self.sock = socket.create_connection(self.address)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def close(self):
        """Close the link."""
        self.sock.close()

    def write_message(self, apdu):
        """Send one command."""
        self.sock.sendall(struct.pack(">I", len(apdu)) + apdu)

    def read(self, length):
        """Read `length` bytes."""
        got = bytearray()
        while len(got) < length:
            part = self.sock.recv(length - len(got))
            if not part:
                raise ConnectionError("the device closed the connection")
            got += part
        return bytes(got)

    def read_message(self, patience):
        """Read one answer, however long it takes, and return its data and status."""
        answer = self.read(struct.unpack(">I", self.read(4))[0] + 2)
        return answer[:-2], struct.unpack(">H", answer[-2:])[0]


class Hid(Commands):
    """A Ledger on USB, in Ledger's HID framing: 64-byte reports on channel 0x0101, each with a
    sequence number, and the message's length in front of its first bytes."""

    def connect(self):
        """Open the link."""
        import hid

        found = [d for d in hid.enumerate(0x2C97) if d["usage_page"] == 0xFFA0 or d["interface_number"] == 0]
        if not found:
            raise ConnectionError("no Ledger found on USB")
        self.device = hid.device()
        self.device.open_path(found[0]["path"])
        self.drain()

    def close(self):
        """Close the link."""
        self.device.close()

    def drain(self):
        """Read what an earlier link left on its way out, which would pass for an answer."""
        while self.read_reports(1, 200):
            pass

    def write_reports(self, frames):
        """Send 64-byte reports."""
        for frame in frames:
            # The leading zero is the report number, which hidapi takes off again.
            if self.device.write(b"\0" + frame) < 0:
                raise ConnectionError("the app did not take a report")

    def read_reports(self, count, wait=60_000):
        """Read `count` reports as one string, which is short if none comes in `wait` ms."""
        return b"".join(bytes(self.device.read(64, wait)) for _ in range(count))

    def write_message(self, apdu):
        """Send one command."""
        started = time.perf_counter()
        message = struct.pack(">H", len(apdu)) + apdu
        self.write_reports(
            [
                (struct.pack(">HBH", 0x0101, 5, sequence) + message[at : at + 59]).ljust(64, b"\0")
                for sequence, at in enumerate(range(0, len(message), 59))
            ]
        )
        self.send += time.perf_counter() - started

    def read_message(self, patience):
        """Read one answer that starts within `patience` ms and return its data and status."""
        started = time.perf_counter()
        got = self.read_reports(1, patience)
        first = time.perf_counter()
        # The answer's first report has its length, so the rest are asked for together.
        want = struct.unpack_from(">H", got, 5)[0] if len(got) == 64 else 0
        got += self.read_reports(reports(want) - 1)
        answer = bytearray()
        for sequence in range(reports(want)):
            report = got[64 * sequence : 64 * sequence + 64]
            if len(report) < 64 or struct.unpack_from(">HBH", report) != (0x0101, 5, sequence):
                raise ConnectionError(f"unexpected report {report.hex() or '(none in time)'}")
            answer += report[5:]
        self.wait += first - started
        self.receive += time.perf_counter() - first
        answer = answer[2 : 2 + want]
        return bytes(answer[:-2]), struct.unpack(">H", answer[-2:])[0]


class WebUsb(Hid):
    """A Ledger on USB, over the SDK's WebUSB interface: the reports HID carries, on two
    endpoints of their own, through libusb."""

    def connect(self):
        import usb1

        self.usb1, self.context, self.handle = usb1, usb1.USBContext(), None
        try:
            for device in self.context.getDeviceIterator(skip_on_error=True):
                if device.getVendorID() == 0x2C97:
                    for setting in device.iterSettings():
                        if setting.getClass() == 0xFF and setting.getNumEndpoints() == 2:
                            self.handle = device.open()
                            self.handle.claimInterface(setting.getNumber())
        except usb1.USBError as error:
            raise ConnectionError(f"USB failed: {error}")
        if self.handle is None:
            raise ConnectionError("the Ledger on USB has no WebUSB interface: is the app open?")
        self.drain()

    def close(self):
        try:
            # An app that went quiet while still plugged in, as after some unlocks, answers again
            # after a reset.
            self.handle.resetDevice()
        except self.usb1.USBError:
            pass
        self.handle.close()
        self.context.close()

    def write_reports(self, frames):
        # In one transfer. A transfer for each report would wait for the next USB frame each time.
        try:
            self.handle.bulkWrite(0x03, b"".join(frames), 60_000)
        except self.usb1.USBError as error:
            raise ConnectionError(f"the app did not take a command: {error}")

    def read_reports(self, count, wait=60_000):
        if not count:
            return b""
        try:
            return bytes(self.handle.bulkRead(0x83, 64 * count, wait))
        except self.usb1.USBErrorTimeout:
            return b""
        except self.usb1.USBError as error:
            raise ConnectionError(f"USB failed: {error}")


def logged(path):
    """The requests a stopped run left in its log. A last one that was cut short is dropped, from
    the file too."""
    raw, requests, at = open(path, "rb").read(), [], 0
    while at + 2 <= len(raw):
        end = at + 2 + struct.unpack_from("<H", raw, at)[0]
        if end > len(raw):
            break
        requests.append(raw[at + 2 : end])
        at = end
    os.truncate(path, at)
    return requests


def shape(data):
    """What a request asks for, as far as it changes the device's work around it: a page coming
    in has to be opened after the answer, and a page going out sealed before the request."""
    if data[0] == PAGE:
        incoming, outgoing = struct.unpack_from("<II", data, 1)
        return "page" + (" in" if incoming >> 24 else "") + (" out" if outgoing >> 24 else "")
    return "read" if data[0] == READ else "other"


def hand_off(link, request, response):
    """Have the Zcash app answer the wallet's request in the file `request`. Returns once the user
    approved a key switch there and the proof app is up. Ends the script when the app refuses, and
    when the request was a pairing, whose answer goes to the file `response`."""
    try:
        data, status = link.ask(open(request, "rb").read())
    except OSError as error:
        sys.exit(f"lost the device while the Zcash app had the request: {error}")
    if status in REFUSALS:
        print(f"the Zcash app refused: {REFUSALS[status]}")
        sys.exit(3)
    if status != OK:
        sys.exit(f"the Zcash app stopped with status {status:04x}")
    if data:
        open(response, "wb").write(data)
        print(f"paired, response {len(data)} bytes")
        sys.exit(0)
    print("the user approved the key switch in the Zcash app, and has to tap Start in the proof app", flush=True)
    # A command sent before the proof app is up is lost. Ledger's wallet waits three seconds before
    # it talks to an app that another one called. `reconnect` waits the last of them.
    time.sleep(2)
    if not link.reconnect():
        sys.exit("the device did not come back")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("data")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--hid", action="store_true")
    parser.add_argument("--webusb", action="store_true")
    parser.add_argument("--stop-after", type=float, help="seconds of running to time, then stop")
    parser.add_argument("--request", required=True, help="the wallet's request")
    parser.add_argument("--response", required=True, help="a file for the device's response")
    parser.add_argument("--weights", default="build/weights")
    parser.add_argument("--log", help="a file for the app's requests until the run ends")
    parser.add_argument("--resume", action="store_true", help="carry on with the run in --log")
    args = parser.parse_args()

    # And the two weight files, which come later.
    paths = [f"{args.data}/{name}" for name in FILES]
    files = [open(path, "rb").read() for path in paths] + [b"", b""]
    on_usb = args.hid or args.webusb
    try:
        link = WebUsb() if args.webusb else Hid() if args.hid else Tcp(args.host, args.port)
    except OSError as error:
        sys.exit(str(error))
    if not args.resume:
        hand_off(link, args.request, args.response)
    earlier = iter(logged(args.log) if args.resume else ())
    log = open(args.log, "ab" if args.resume else "wb") if args.log else None

    pages = {}

    response = bytearray()
    weights_request = bytearray()
    helper = 0.0
    counts = {"page": 0, "page out": 0, "page in": 0, "read": 0, "other": 0}
    # Seconds waited by the request answered and the one that came next: count and total.
    waits = {}
    previous = "start"
    start = stage_start = time.time()
    stage_trips = 0
    stage_wait = away = 0.0
    was_locked = False
    progress, minutes = start, 0

    def measured():
        """What the link has timed so far. Waiting is the device's own work plus the link's
        turnaround, from the last report sent to the first one back."""
        trips = max(1, link.trips)
        # An answer's first report ends the wait, so receiving times the ones after it.
        later = max(1, link.frames_in - trips)
        return (
            f"{trips} requests in {time.time() - start - away:.0f} s: sending {link.send:.1f} s"
            f" ({1000 * link.send / max(1, link.frames_out):.2f} ms a report), waiting {link.wait:.1f} s"
            f" ({1000 * link.wait / trips:.2f} ms a request), receiving {link.receive:.1f} s"
            f" ({1000 * link.receive / later:.2f} ms a report)"
        )

    def breakdown():
        """The waiting by what the device did in it, largest first."""
        rows = sorted(waits.items(), key=lambda row: -row[1][1])[:12]
        return "\n".join(
            f"    after {a:<12} before {b:<12} {n:>8} times {1000 * t / n:>7.2f} ms each {t:>8.1f} s"
            for (a, b), (n, t) in rows
        )

    # The last request handled and its answer, and whether to ask for the app's request again.
    last, answer, repeat = None, None, args.resume
    while True:
        data = next(earlier, None)
        live = data is None
        if live:
            waited = link.wait
            try:
                data, status = (
                    link.repeat() if repeat else link.start() if last is None else link.answer(answer)
                )
            except OSError as error:
                print(f"[{time.strftime('%H:%M:%S')}] lost the device ({error}) after {measured()}", flush=True)
                print("plug it in and unlock it to carry on, and leave the app open", flush=True)
                dropped = time.time()
                if not link.reconnect():
                    sys.exit(f"[{time.strftime('%H:%M:%S')}] the device did not come back")
                away += time.time() - dropped
                print(f"[{time.strftime('%H:%M:%S')}] the device is back", flush=True)
                repeat = True
                continue
            if status == LOCKED:
                # A locked device turns the command away before the app sees it, so send it again.
                if not was_locked:
                    print(f"[{time.strftime('%H:%M:%S')}] the device is locked after {measured()}", flush=True)
                    print(breakdown())
                    print("unlock it to carry on", flush=True)
                was_locked = True
                time.sleep(1)
                away += 1
                continue
            if repeat and status == BUSY:
                # The app is still sending an earlier answer, as it can be after a USB reset.
                time.sleep(1)
                away += 1
                continue
            if was_locked:
                print(f"[{time.strftime('%H:%M:%S')}] unlocked, carrying on", flush=True)
                was_locked = False
            if status == 0x6F05 and last is None:
                # The app was still in a run that an earlier server left. That stops it. Start again,
                # and time this run from here: a build with a store clears it as it stops.
                start = stage_start = progress = time.time()
                continue
            if repeat and status != REPEATED:
                # An app that was opened again has no run, and nor has the dashboard.
                if last is not None:
                    sys.exit(f"the app was closed, and the run went with it (status {status:04x})")
                # The link dropped before the app had the command to start.
                repeat = False
                continue
            if status in REFUSALS:
                print(f"the proof app stopped: {REFUSALS[status]}")
                sys.exit(3)
            if not repeat and status != OK:
                sys.exit(f"the device stopped with status {status:04x} after {link.trips} requests")
            if last is None:
                start = stage_start = progress = time.time()
            if repeat:
                repeat = False
                if data == last:
                    # The app never had the answer.
                    continue
            if log:
                log.write(struct.pack("<H", len(data)) + data)
                log.flush()
            entry = waits.setdefault((previous, shape(data)), [0, 0.0])
            entry[0] += 1
            entry[1] += link.wait - waited
            previous = shape(data)
            if on_usb and time.time() - progress >= 60:
                progress, minutes = time.time(), minutes + 1
                print(f"  [{time.strftime('%H:%M:%S')}] {measured()}", flush=True)
                if minutes == 2 or minutes % 10 == 0:
                    print(breakdown(), flush=True)
            if args.stop_after and time.time() - start >= args.stop_after:
                print(breakdown())
                sys.exit(f"stopped to time it: {measured()}")
        last = data
        kind = data[0]
        answer = b""
        if kind == PAGE:
            # Each a page number with its kind in the top byte, where kind 0 is no page.
            incoming, outgoing = struct.unpack_from("<II", data, 1)
            counts["page"] += 1
            if outgoing >> 24:
                pages[outgoing] = data[9:]
                counts["page out"] += 1
            if incoming >> 24:
                answer = pages[incoming]
                counts["page in"] += 1
        elif kind == SIZE:
            answer = struct.pack("<I", len(files[data[1]]))
            counts["other"] += 1
        elif kind == READ:
            file, offset, length = struct.unpack_from("<BIH", data, 1)
            answer = files[file][offset : offset + length]
            counts["read"] += 1
        elif kind == STAGE:
            now = time.time()
            trips = sum(counts[k] for k in ("page", "read", "other"))
            if live:
                print(
                    f"{data[1:].decode():<52} {trips - stage_trips:>9} requests {now - stage_start:>8.1f} s"
                    f" {link.wait - stage_wait:>8.1f} s waiting",
                    flush=True,
                )
            stage_start, stage_trips, stage_wait = now, trips, link.wait
            counts["other"] += 1
        elif kind == RESPONSE:
            response += data[1:]
            counts["other"] += 1
        elif kind == WEIGHTS:
            weights_request += data[2:]
            if not data[1]:
                began = time.time()
                weights = subprocess.run(
                    [args.weights, paths[1]], input=bytes(weights_request), capture_output=True, check=True
                ).stdout
                helper += time.time() - began
                slots = 16 * struct.unpack_from("<I", weights_request, 2)[0]
                files[2:4] = [weights[:slots], weights[slots:]]
            counts["other"] += 1
        elif kind == DONE:
            result, ins, outs, data_trips, counter_trips, stack, memory = struct.unpack_from(
                "<i6I", data, 1
            )
            # A build with a store in flash also says how often it wrote and read it.
            store = struct.unpack_from("<2I", data, 29) if len(data) >= 37 else (0, 0)
            break
        else:
            sys.exit(f"unknown request {kind}")

    if log:
        os.remove(args.log)
    elapsed = time.time() - start
    trips = sum(counts[k] for k in ("page", "read", "other"))
    print(f"\nresult {result} (1 = proved), response {len(response)} bytes")
    open(args.response, "wb").write(response)
    print(f"requests {trips}: page swaps {counts['page']} (in {counts['page in']}, out {counts['page out']}), file reads {counts['read']}")
    print(f"device counters: page ins {ins}, page outs {outs}, data trips {data_trips}, counter trips {counter_trips}")
    if any(store):
        print(f"the store in flash: {store[0]} writes, {store[1]} reads")
    print(
        f"bytes to device {link.bytes_out}, from device {link.bytes_in},"
        f" in {link.frames_out + link.frames_in} reports"
    )
    # An estimate from rates measured over a whole run on a Ledger Flex: see the README's Results.
    # A request's own time ends at the first report of the device's message, so that report is
    # not counted again. The 4.8 ms is a request with nothing to seal, open or work out.
    if not args.webusb:
        rated = 4.8 * trips + 1.86 * link.frames_out + 2.18 * (link.frames_in - trips)
        print(
            "HID time at a Flex's rates (4.8 ms a request, 1.86 ms a report in, 2.18 ms a report "
            f"out), before sealing and the prover's own work: {rated / 60000:.0f} minutes"
        )
    print(f"stack used {stack} bytes, prover memory {memory} KB, sealed pages held {len(pages)}")
    print(
        f"elapsed {elapsed:.1f} s, of which {helper:.1f} s in the weights helper"
        + (f" and about {away:.0f} s locked or unplugged" if away else "")
    )
    if on_usb:
        print(f"measured on USB: {measured()}")
        print(breakdown())
    sys.exit(0 if result == 1 else 1)


if __name__ == "__main__":
    main()
