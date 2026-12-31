"""The host's end of the link to a Ledger, on USB or in Speculos, Ledger's emulator."""
import socket
import struct
import sys
import time

# The Zcash app's class byte and its command for a wallet's request, which comes in pieces.
ZCASH_CLA, KEY_SWITCH = 0xE0, 0x5F
NAME = b"Zcash"
# Its command for normal pairing, which here asks for the Orchard viewing key of the account
# m/32'/133'/0'.
EXPORT_VIEWING_KEY = struct.pack(">6B3I", ZCASH_CLA, 0x50, 0, 1, 13, 3, *(1 << 31 | i for i in (32, 133, 0)))
# What a request to prepare a key switch and one to approve a payment start with.
PREPARE, PAYMENT = 0, 1
# The first parameter that asks for the next part of a payment's signature, and its size in all.
NEXT_PART, SIGNATURE_SIZE = 2, 8954

# The proof app's, from app/src/session.h.
CLA, START, CONTINUE, REPEAT = 0xD8, 0x10, 0x11, 0x12

OK, REPEATED, LOCKED, BUSY = 0x9000, 0x9001, 0x5515, 0x6901
FAILED_CHECKS = 0x6A80
REFUSALS = {
    0x6985: "the user said no",
    FAILED_CHECKS: "the request failed the Zcash app's checks",
    0x6A82: "the proof app is not installed",
    0x6F08: "the call's tag is not one the Zcash app makes for this account",
}
# Milliseconds to wait for an answer, and for one that the user has to give.
ANSWER_IN, USER_ANSWERS_IN = 60_000, 900_000
# Seconds to wait for a device that went away.
RECONNECT_FOR = 1800


def answered(answer, cla=CLA, instruction=CONTINUE):
    """The command that answers a request of the proof app's with `answer`. Over 255 bytes, the
    extended form: a zero byte, then the length in two."""
    length = bytes([len(answer)]) if len(answer) < 256 else struct.pack(">BH", 0, len(answer))
    return bytes([cla, instruction, 0, 0]) + length + answer


class Commands:
    """Commands and their answers over a link that can be opened again."""

    def __init__(self):
        self.trips = self.bytes_out = self.bytes_in = 0
        self.connect()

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
        return data, status

    def unlocked(self, apdu, patience=ANSWER_IN):
        """As `command`, again until the user has unlocked the device, and while the Zcash app shows
        that a pairing is done, when it takes no command."""
        data, status = self.command(apdu, patience=patience)
        told = False
        while status in (LOCKED, BUSY):
            if status == LOCKED and not told:
                print("the device is locked: unlock it to carry on", flush=True)
                told = True
            time.sleep(1)
            data, status = self.command(apdu, patience=patience)
        return data, status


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
        # What an earlier link left on its way out would pass for an answer.
        while self.device.read(64, 200):
            pass

    def close(self):
        """Close the link."""
        self.device.close()

    def write_message(self, apdu):
        """Send one command."""
        message = struct.pack(">H", len(apdu)) + apdu
        for sequence, at in enumerate(range(0, len(message), 59)):
            report = struct.pack(">HBH", 0x0101, 5, sequence) + message[at : at + 59]
            # The leading zero is the report number, which hidapi takes off again.
            if self.device.write(b"\0" + report.ljust(64, b"\0")) < 0:
                raise ConnectionError("the app did not take a report")

    def read_message(self, patience):
        """Read one answer that starts within `patience` ms and return its data and status."""
        answer, sequence, want = bytearray(), 0, 1
        while len(answer) < want:
            report = bytes(self.device.read(64, ANSWER_IN if sequence else patience))
            if len(report) < 64 or struct.unpack_from(">HBH", report) != (0x0101, 5, sequence):
                raise ConnectionError(f"unexpected report {report.hex() or '(none in time)'}")
            answer += report[5:]
            sequence += 1
            want = 2 + struct.unpack_from(">H", answer)[0]
        return bytes(answer[2 : want - 2]), struct.unpack_from(">H", answer, want - 2)[0]


def open_zcash(connect):
    """The link that `connect` opens, once the Zcash app is the one open, which it is not after a
    proof. The dashboard and every app answer this command with the name of what is open."""
    told = False
    deadline = time.time() + RECONNECT_FOR
    while time.time() < deadline:
        try:
            link = connect()
            data, status = link.unlocked(bytes([0xB0, 0x01, 0, 0, 0]))
            if status == OK and data[2 : 2 + data[1]] == NAME:
                return link
            link.close()
        except OSError:
            pass
        if not told:
            print("open Zcash on the device to carry on", flush=True)
            told = True
        time.sleep(1)
    sys.exit("Zcash was not opened: nothing more was sent")


def read_signature(link):
    """The signature of the payment that the user just approved. The app makes it before it gives the
    first part."""
    signature = b""
    while len(signature) < SIGNATURE_SIZE:
        part, status = link.unlocked(bytes([ZCASH_CLA, KEY_SWITCH, NEXT_PART, 0, 0]))
        if status != OK or not part:
            sys.exit(f"the Zcash app gave no signature: status {status:04x}")
        signature += part
    return signature


def hand_off(link, request, response, sighash=None):
    """Have the Zcash app answer the wallet's request in the file `request`. Returns once the user
    approved a key switch there and the proof app is up. Ends the script when the app refuses, when it
    approved another SigHash than `sighash`, if that is given, and when the request was a pairing or a
    payment, whose answer goes to the file `response`. For a pairing, that is the viewing key, which the
    app only gives in a normal pairing, and what the key switch needs beside it. For a payment, it is
    the signature."""
    wanted = open(request, "rb").read()
    pieces = [wanted[at : at + 255] for at in range(0, len(wanted), 255)]
    commands = [
        bytes([ZCASH_CLA, KEY_SWITCH, 0x80 if i else 0, i == len(pieces) - 1, len(piece)]) + piece
        for i, piece in enumerate(pieces)
    ]
    if wanted[0] == PREPARE:
        commands.insert(0, EXPORT_VIEWING_KEY)
    answer = b""
    try:
        for command in commands:
            data, status = link.unlocked(command, patience=USER_ANSWERS_IN)
            answer += data
            if status != OK:
                break
    except OSError as error:
        sys.exit(f"lost the device while the Zcash app had the request: {error}")
    if status == FAILED_CHECKS:
        print(f"the Zcash app refused: {REFUSALS[status]}")
        sys.exit(3)
    if status != OK:
        sys.exit(f"the Zcash app stopped: {REFUSALS.get(status, f'status {status:04x}')}")
    if wanted[0] == PREPARE:
        open(response, "wb").write(answer)
        print(f"paired, {len(answer)} bytes")
        sys.exit(0)
    if sighash not in (None, answer):
        sys.exit("the Zcash app approved another transaction than the wallet made")
    if wanted[0] == PAYMENT:
        start = time.time()
        signature = read_signature(link)
        open(response, "wb").write(signature)
        print(f"the user approved the payment, and the app signed it in {time.time() - start:.1f} s")
        sys.exit(0)
    print("the user approved the key switch in the Zcash app, and the proof app takes over", flush=True)
    # A command sent before the proof app is up is lost. Ledger's wallet waits three seconds before
    # it talks to an app that another one called. `reconnect` waits the last of them.
    time.sleep(2)
    if not link.reconnect():
        sys.exit("the device did not come back")
