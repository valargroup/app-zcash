#!/usr/bin/env python3
"""Runs Speculos with a stand-in for the app's second USB interface (app/src/link.h).

    speculos_link.py <speculos arguments>

Speculos only serves the HID interface. This adds endpoint 3, served the way a USB chip would:
the bytes the app hands over go to the host as they come, and the host's bytes wait until the app
asks for them. Both travel on Speculos's APDU port. A message from the host is the four bytes
"LINK" and then the message. Each piece the app hands over arrives as its bytes and the status
0x9000.

LINK_GATHER=0 hands the app one packet for each request whatever size it asked for, as a USB chip
that does not gather packets would. The Flex's does not.
"""
import os
import socket
import sys

from speculos.main import main
from speculos.mcu import apdu
from speculos.mcu.transport import usb

ENDPOINT, PACKET = 3, 64
GATHER = os.environ.get("LINK_GATHER", "1")

hid_prepare, hid_send = usb.HID.prepare, usb.HID.send
# The host's messages not yet handed over, how far into the first one the app has read, and the
# size the app last asked for.
waiting, read, asked = [], 0, None


def event(transport, tag, data=b""):
    """Tells the app what happened on the endpoint."""
    header = usb.usb_header.build({"endpoint": ENDPOINT, "tag": tag, "length": len(data)})
    transport._send_xfer(header + data)


def hand_over(transport):
    """Gives the app the next bytes of the host's message, if it has asked and there are some."""
    global read, asked
    while asked is not None and waiting:
        left = len(waiting[0]) - read
        size = min(asked if GATHER == "1" else PACKET, left)
        if size > asked or (size < left and size % PACKET):
            raise ValueError(f"the app asked for {asked} bytes with {left} to come: not whole packets")
        event(transport, usb.SephUSBTag.XFER_OUT, waiting[0][read : read + size])
        read += size
        asked = None
        if read == len(waiting[0]):
            del waiting[0]
            read = 0


def prepare(transport, data):
    """The app hands over bytes for the host, or asks for the host's."""
    global asked
    header = usb.usb_header.parse(data[:3])
    if header.endpoint & 0x7F != ENDPOINT:
        return hid_prepare(transport, data)
    if header.tag == usb.SephUSBPrepare.IN:
        event(transport, usb.SephUSBTag.XFER_IN)
        return bytes(data[3 : 3 + header.length]) + b"\x90\x00"
    elif header.tag == usb.SephUSBPrepare.OUT:
        asked = header.length
        hand_over(transport)
    return None


def send(transport, data):
    """A packet from the APDU port: a message for the link, or a command for HID."""
    if data.startswith(b"LINK"):
        waiting.append(bytes(data[4:]))
        hand_over(transport)
    else:
        hid_send(transport, data)


def client(self, sock, made=apdu.ApduClient.__init__):
    """The host's connection. A message's pieces are separate writes, and without this the
    second waits for the host to acknowledge the first."""
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    made(self, sock)


usb.HID.prepare, usb.HID.send, apdu.ApduClient.__init__ = prepare, send, client
sys.exit(main())
