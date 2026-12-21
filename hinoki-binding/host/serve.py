#!/usr/bin/env python3
"""Drive the Ledger app's binding prover and hold its memory for it.

    serve.py <data directory> [--port 9999 | --hid] [--link 64,64 [--early]] [--proof out.bin]
             [--expect proof.bin] [--weights build/weights] [--stop-after seconds]

Talks to Speculos's APDU port, or with --hid to a Ledger on USB. With --link the run's traffic
goes over the app's second USB interface, and the two numbers are the sizes app/src/link.h
describes. With --early the page a swap asks for goes back while the page it hands over is still
arriving. The app keeps a few kilobytes of the prover's memory in RAM and
asks for the rest page by page. Every page the app hands over is encrypted and tagged with keys
that never leave the device, so this script stores and returns bytes it cannot read or alter. The
request layout is in app/src/session.h. The app also asks for one public table, which the helper
built from host/weights.c works out.
"""
import argparse
import concurrent.futures
import socket
import struct
import subprocess
import sys
import time

CLA, START, CONTINUE = 0xE0, 0x10, 0x11
PAGE, SIZE, READ, STAGE, PROOF, DONE, WEIGHTS = range(1, 8)
FILES = ("binding_key.bin", "binding_steps.bin", "binding_witness.bin")


LOCKED = 0x5515
PACKET = 64


def reports(length):
    """The 64-byte HID reports a message of `length` bytes takes: 57 bytes fit in the first and
    59 in each one after it."""
    return 1 + max(0, -(-(length - 57) // 59))


def packets(length):
    """The USB packets a message of `length` bytes takes on the link, with its two length bytes."""
    return -(-(2 + length) // PACKET)


class Commands:
    """A run as commands and their answers, which is how HID carries it. Counts the bytes and the
    reports each way, and keeps the seconds spent sending, waiting for the first report of an
    answer, and receiving the rest of it."""

    def __init__(self):
        self.send = self.wait = self.receive = 0.0
        self.bytes_out = self.bytes_in = self.frames_out = self.frames_in = 0

    def command(self, apdu):
        """Send one command, count it, and return the answer's data and status."""
        data, status = self.exchange(apdu)
        self.bytes_out += len(apdu)
        self.bytes_in += len(data) + 2
        self.frames_out += reports(len(apdu))
        self.frames_in += reports(len(data) + 2)
        return data, status

    def start(self):
        """Start a run and return the app's first request and a status."""
        return self.command(bytes([CLA, START, 0, 0, 0]))

    def answer(self, answer):
        """Answer the app's request and return its next one and a status."""
        # Over 255 bytes, the extended form: a zero byte, then the length in two.
        length = bytes([len(answer)]) if len(answer) < 256 else struct.pack(">BH", 0, len(answer))
        return self.command(bytes([CLA, CONTINUE, 0, 0]) + length + answer)


class Linked(Commands):
    """A run on the app's second USB interface (app/src/link.h): the START command still goes
    as a command, and after it each request and each answer is a message of a two-byte length
    and its bytes. A subclass moves the messages with `put` and `take_bytes`."""

    # See answer_early. `ahead` is whether the request last taken has its answer sent already.
    early, ahead = None, False

    def answer_early(self, early):
        """Has a request longer than a packet answered while the rest of it arrives, when
        `early` can tell the answer from the request's first bytes and does not return None."""
        self.early = early
        self.pool = concurrent.futures.ThreadPoolExecutor(1)

    def start(self):
        data, status = self.command(bytes([CLA, START, self.sizes[0], self.sizes[1], 0]))
        return self.take(time.perf_counter()) if status == 0x9000 else (data, status)

    def answer(self, answer):
        started = time.perf_counter()
        # The app does not wait for an answer of nothing, so none is sent.
        if answer:
            if not self.ahead:
                self.put(struct.pack("<H", len(answer)) + answer)
            self.bytes_out += 2 + len(answer)
            self.frames_out += packets(len(answer))
        self.ahead = False
        sent = time.perf_counter()
        self.send += sent - started
        return self.take(sent)

    def take(self, since):
        """Read one message from the app: its bytes and 0x9000, or the status of a failed run."""
        got = self.take_bytes(PACKET)
        first = time.perf_counter()
        length = struct.unpack_from("<H", got)[0]
        size = 2 + (length & 0x7FFF)
        sending = None
        if self.early and len(got) < size:
            answer = self.early(bytes(got[2:]))
            if answer is not None:
                sending = self.pool.submit(self.put, struct.pack("<H", len(answer)) + answer)
        while len(got) < size:
            # Whole packets, so that the app's last packet cannot overrun what was asked for.
            got += self.take_bytes(-(-(size - len(got)) // PACKET) * PACKET)
        if sending:
            sending.result()
            self.ahead = True
        self.wait += first - since
        self.receive += time.perf_counter() - first
        self.bytes_in += size
        self.frames_in += packets(size - 2)
        if length & 0x8000:
            return b"", struct.unpack_from(">H", got, 2)[0]
        return bytes(got[2:size]), 0x9000


class Tcp(Commands):
    """Speculos's APDU port: each message is a four-byte length and then its bytes."""

    def __init__(self, host, port):
        super().__init__()
        self.sock = socket.create_connection((host, port))
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def exchange(self, apdu):
        """Send one command and return the answer's data and status."""
        self.sock.sendall(struct.pack(">I", len(apdu)) + apdu)
        return self.read()

    def read(self):
        """Read one answer: its data and status."""
        header = b""
        while len(header) < 4:
            header += self.sock.recv(4 - len(header))
        want = struct.unpack(">I", header)[0] + 2
        answer = bytearray()
        while len(answer) < want:
            part = self.sock.recv(want - len(answer))
            if not part:
                raise ConnectionError("the device closed the connection")
            answer += part
        return bytes(answer[:-2]), struct.unpack(">H", answer[-2:])[0]


class TcpLink(Linked, Tcp):
    """The link as host/speculos_link.py stands in for it on Speculos's APDU port."""

    def __init__(self, host, port, sizes):
        Tcp.__init__(self, host, port)
        self.sizes = sizes
        self.held = b""

    def put(self, message):
        self.sock.sendall(struct.pack(">I", 4 + len(message)) + b"LINK" + message)

    def take_bytes(self, length):
        # The stand-in sends each piece the app hands over, with a status after it. A status
        # alone is the app's answer on HID: it has left the link.
        if not self.held:
            data, status = self.read()
            self.held = data if status == 0x9000 else struct.pack("<H", 0x8002) + struct.pack(">H", status)
        part, self.held = self.held[:length], self.held[length:]
        return bytearray(part)


class Hid(Commands):
    """A Ledger on USB, in Ledger's HID framing: 64-byte reports on channel 0x0101, each with a
    sequence number, and the message's length in front of its first bytes. Keeps the seconds
    spent sending, waiting for the first report of the answer, and receiving the rest of it."""

    def __init__(self):
        import hid

        found = [d for d in hid.enumerate(0x2C97) if d["usage_page"] == 0xFFA0 or d["interface_number"] == 0]
        if not found:
            raise ConnectionError("no Ledger found on USB")
        super().__init__()
        self.device = hid.device()
        self.device.open_path(found[0]["path"])

    def exchange(self, apdu):
        """Send one command and return the answer's data and status."""
        started = time.perf_counter()
        message = struct.pack(">H", len(apdu)) + apdu
        for sequence, at in enumerate(range(0, len(message), 59)):
            report = struct.pack(">HBH", 0x0101, 5, sequence) + message[at : at + 59]
            # The leading zero is the report number, which hidapi takes off again.
            self.device.write(b"\0" + report.ljust(64, b"\0"))
        sent = time.perf_counter()
        answer, want, sequence, first = bytearray(), None, 0, sent
        while want is None or len(answer) < want:
            report = bytes(self.device.read(64, 60_000))
            if sequence == 0:
                first = time.perf_counter()
            if len(report) < 7 or struct.unpack_from(">HBH", report) != (0x0101, 5, sequence):
                raise ConnectionError(f"unexpected report {report.hex() or '(none in a minute)'}")
            if want is None:
                want = struct.unpack_from(">H", report, 5)[0]
                answer += report[7:]
            else:
                answer += report[5:]
            sequence += 1
        done = time.perf_counter()
        self.send += sent - started
        self.wait += first - sent
        self.receive += done - first
        answer = answer[:want]
        return bytes(answer[:-2]), struct.unpack(">H", answer[-2:])[0]


class UsbLink(Linked, Hid):
    """The link on a Ledger's USB: the app's interface with two bulk endpoints, through libusb.
    HID carries the START command."""

    def __init__(self, sizes):
        import usb1

        Hid.__init__(self)
        self.sizes = sizes
        self.timeout, self.failed = usb1.USBErrorTimeout, usb1.USBError
        self.context = usb1.USBContext()
        self.handle = None
        for device in self.context.getDeviceIterator(skip_on_error=True):
            if device.getVendorID() == 0x2C97:
                for setting in device.iterSettings():
                    if setting.getClass() == 0xFF and setting.getNumEndpoints() == 2:
                        self.handle = device.open()
                        self.handle.claimInterface(setting.getNumber())
        if self.handle is None:
            raise ConnectionError("the Ledger on USB has no link interface: is the app open?")
        # Whatever an earlier run left on its way out would be read as this run's first message.
        while self.take_bytes(PACKET, 200):
            pass

    def put(self, message):
        try:
            self.handle.bulkWrite(0x03, message, 60_000)
        except self.timeout:
            raise ConnectionError("the app took none of a message in a minute")
        except self.failed as error:
            raise ConnectionError(f"the link failed: {error}")

    def take_bytes(self, length, wait=60_000):
        try:
            return bytearray(self.handle.bulkRead(0x83, length, wait))
        except self.timeout as error:
            if wait < 60_000:
                return bytearray(getattr(error, "received", b"") or b"")
            raise ConnectionError("no message from the app in a minute")
        except self.failed as error:
            raise ConnectionError(f"the link failed: {error}")


def shape(data):
    """What a request asks for, as far as it changes the device's work around it: a page coming
    in has to be opened after the answer, and a page going out sealed before the request."""
    if data[0] == PAGE:
        incoming, outgoing = struct.unpack_from("<II", data, 1)
        return "page" + (" in" if incoming >> 24 else "") + (" out" if outgoing >> 24 else "")
    return "read" if data[0] == READ else "other"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("data")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--hid", action="store_true")
    parser.add_argument("--link", help="gather,hand: the sizes for the app's second interface")
    parser.add_argument("--early", action="store_true", help="with --link: answer a swap as it arrives")
    parser.add_argument("--stop-after", type=float, help="seconds of running to time, then stop")
    parser.add_argument("--proof")
    parser.add_argument("--expect")
    parser.add_argument("--weights", default="build/weights")
    args = parser.parse_args()

    files = [open(f"{args.data}/{name}", "rb").read() for name in FILES]
    sizes = [int(size) for size in args.link.split(",")] if args.link else None
    if sizes and not (len(sizes) == 2 and sizes[0] in (64, 128, 192) and 0 < sizes[1] < 256):
        sys.exit("--link takes two sizes: 64, 128 or 192 to gather, and 1 to 255 to hand over")
    unit = "packet" if sizes else "report"
    try:
        if sizes:
            link = UsbLink(sizes) if args.hid else TcpLink(args.host, args.port, sizes)
        else:
            link = Hid() if args.hid else Tcp(args.host, args.port)
    except ConnectionError as error:
        sys.exit(str(error))

    pages = {}

    def early(request):
        """The answer to a page swap, which the start of the request is enough to tell."""
        if request[0] == PAGE:
            incoming = struct.unpack_from("<I", request, 1)[0]
            if incoming >> 24:
                return pages[incoming]

    if args.early:
        if not sizes:
            sys.exit("--early goes with --link")
        link.answer_early(early)
    proof = bytearray()
    weights_request = bytearray()
    helper = 0.0
    counts = {"page": 0, "page out": 0, "page in": 0, "read": 0, "other": 0}
    # Seconds waited by the request answered and the one that came next: count and total.
    waits = {}
    previous = "start"
    start = stage_start = time.time()
    stage_trips = 0
    stage_wait = locked = 0.0
    was_locked = False
    progress, minutes = start, 0

    def measured():
        """What the link has timed so far. Waiting is the device's own work plus the link's
        turnaround, from the last report sent to the first one back."""
        trips = max(1, sum(counts[k] for k in ("page", "read", "other")))
        # An answer's first report ends the wait, so receiving times the ones after it.
        later = max(1, link.frames_in - trips)
        return (
            f"{trips} requests in {time.time() - start - locked:.0f} s: sending {link.send:.1f} s"
            f" ({1000 * link.send / max(1, link.frames_out):.2f} ms a {unit}), waiting {link.wait:.1f} s"
            f" ({1000 * link.wait / trips:.2f} ms a request), receiving {link.receive:.1f} s"
            f" ({1000 * link.receive / later:.2f} ms a {unit})"
        )

    def breakdown():
        """The waiting by what the device did in it, largest first."""
        rows = sorted(waits.items(), key=lambda row: -row[1][1])[:12]
        return "\n".join(
            f"    after {a:<12} before {b:<12} {n:>8} times {1000 * t / n:>7.2f} ms each {t:>8.1f} s"
            for (a, b), (n, t) in rows
        )

    answer = None
    while True:
        waited = link.wait
        try:
            data, status = link.start() if answer is None else link.answer(answer)
        except ConnectionError as error:
            print(breakdown())
            sys.exit(f"[{time.strftime('%H:%M:%S')}] the device went quiet ({error}) after {measured()}")
        if status == LOCKED:
            # A locked device turns the command away before the app sees it, so send it again.
            if not was_locked:
                print(f"[{time.strftime('%H:%M:%S')}] the device is locked after {measured()}", flush=True)
                print(breakdown())
                print("unlock it to carry on", flush=True)
            was_locked = True
            time.sleep(1)
            locked += 1
            continue
        if was_locked:
            print(f"[{time.strftime('%H:%M:%S')}] unlocked, carrying on", flush=True)
            was_locked = False
        if status == 0x6F05 and not sum(counts.values()):
            # The app was still in a run that an earlier server left. That stops it. Start again,
            # and time this run from here: a build with a store clears it as it stops.
            start = stage_start = progress = time.time()
            continue
        if status != 0x9000:
            sys.exit(f"the device stopped with status {status:04x} after {sum(counts.values())} requests")
        entry = waits.setdefault((previous, shape(data)), [0, 0.0])
        entry[0] += 1
        entry[1] += link.wait - waited
        previous = shape(data)
        if args.hid and time.time() - progress >= 60:
            progress, minutes = time.time(), minutes + 1
            print(f"  [{time.strftime('%H:%M:%S')}] {measured()}", flush=True)
            if minutes == 2 or minutes % 10 == 0:
                print(breakdown(), flush=True)
        if args.stop_after and time.time() - start >= args.stop_after:
            print(breakdown())
            sys.exit(f"stopped to time it: {measured()}")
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
            print(
                f"{data[1:].decode():<52} {trips - stage_trips:>9} requests {now - stage_start:>8.1f} s"
                f" {link.wait - stage_wait:>8.1f} s waiting",
                flush=True,
            )
            stage_start, stage_trips, stage_wait = now, trips, link.wait
            counts["other"] += 1
        elif kind == PROOF:
            proof += data[1:]
            counts["other"] += 1
        elif kind == WEIGHTS:
            weights_request += data[2:]
            if not data[1]:
                began = time.time()
                steps = f"{args.data}/{FILES[1]}"
                weights = subprocess.run(
                    [args.weights, steps], input=bytes(weights_request), capture_output=True, check=True
                ).stdout
                helper += time.time() - began
                slots = 16 * struct.unpack_from("<I", weights_request, 2)[0]
                files[3:] = [weights[:slots], weights[slots:]]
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

    elapsed = time.time() - start
    trips = sum(counts[k] for k in ("page", "read", "other"))
    print(f"\nresult {result} (1 = the device found the proof it expected, byte for byte)")
    print(f"proof {len(proof)} bytes")
    if args.proof:
        open(args.proof, "wb").write(proof)
    if args.expect:
        print("matches the expected proof file:", proof == open(args.expect, "rb").read())
    print(f"requests {trips}: page swaps {counts['page']} (in {counts['page in']}, out {counts['page out']}), file reads {counts['read']}")
    print(f"device counters: page ins {ins}, page outs {outs}, data trips {data_trips}, counter trips {counter_trips}")
    if any(store):
        print(f"the store in flash: {store[0]} writes, {store[1]} reads")
    print(
        f"bytes to device {link.bytes_out}, from device {link.bytes_in},"
        f" in {link.frames_out + link.frames_in} {'USB packets' if sizes else 'HID reports'}"
    )
    # An estimate from rates measured over a whole run on a Ledger Flex: see the README's Results.
    # A request's own time ends at the first report of the device's message, so that report is
    # not counted again. The 4.8 ms is a request with nothing to seal, open or work out.
    if not sizes:
        rated = 4.8 * trips + 1.86 * link.frames_out + 2.18 * (link.frames_in - trips)
        print(
            "USB time at a Flex's rates (4.8 ms a request, 1.86 ms a report in, 2.18 ms a report "
            f"out), before sealing and the prover's own work: {rated / 60000:.0f} minutes"
        )
    print(f"stack used {stack} bytes, prover memory {memory} KB, sealed pages held {len(pages)}")
    print(
        f"elapsed {elapsed:.1f} s, of which {helper:.1f} s in the weights helper"
        + (f" and about {locked:.0f} s locked" if locked else "")
    )
    if args.hid:
        print(f"measured on USB: {measured()}")
        print(breakdown())
    sys.exit(0 if result == 1 else 1)


if __name__ == "__main__":
    main()
