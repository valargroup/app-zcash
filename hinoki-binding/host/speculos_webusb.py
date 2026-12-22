#!/usr/bin/env python3
"""Runs Speculos with its HID framing on the endpoints of the SDK's WebUSB interface.

    speculos_webusb.py <speculos arguments>

Speculos serves HID, on endpoint 2. WebUSB carries the same reports on endpoint 3. An app built
with BULK=1 sends up to three of them at a time, which the USB chip splits and Speculos does not."""
import sys

from speculos.main import main
from speculos.mcu.transport import usb

usb.HID.INTERFACE = 3
prepare_one = usb.HID.prepare


def prepare(self, data):
    """Take a send of several reports as that many sends, and tell the app once that it is done."""
    header = usb.usb_header.parse(data[:3])
    if header.tag != usb.SephUSBPrepare.IN or header.length <= 64 or header.endpoint != self.endpoint_in:
        return prepare_one(self, data)
    send, answer = self._send_xfer, None
    self._send_xfer = lambda packet: None
    for at in range(3, 3 + header.length, 64):
        if at + 64 == 3 + header.length:
            self._send_xfer = send
        answer = self._prepare(data[at : at + 64]) or answer
    return answer


usb.HID.prepare = prepare
sys.exit(main())
