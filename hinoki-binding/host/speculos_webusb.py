#!/usr/bin/env python3
"""Runs Speculos with its HID framing on the endpoints of the SDK's WebUSB interface.

    speculos_webusb.py <speculos arguments>

Speculos serves HID, on endpoint 2. WebUSB carries the same reports on endpoint 3."""
import sys

from speculos.main import main
from speculos.mcu.transport import usb

usb.HID.INTERFACE = 3
sys.exit(main())
