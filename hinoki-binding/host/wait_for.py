#!/usr/bin/env python3
"""Waits up to eight hours for the Ledger on USB to answer as the app named, "BOLOS" being its
dashboard.

  host/wait_for.py <name>

The device leaves and rejoins USB when an app opens, so a failed try opens it afresh. An
install needs the dashboard, so an open copy of the app is asked to quit."""
import sys
import time

from serve import Hid

link = last = None
for _ in range(8 * 3600):
    try:
        link = link or Hid()
        data, status = link.exchange(bytes([0xB0, 0x01, 0, 0, 0]))
        # An answer with no name in it is a late answer to some earlier command.
        name = data[2 : 2 + data[1]].decode() if status == 0x9000 and len(data) > 2 else None
        if name == sys.argv[1]:
            raise SystemExit(0)
        state = "locked" if status == 0x5515 else f"showing {name or hex(status)}"
        if name == "Hinoki binding":
            link.exchange(bytes([0xB0, 0xA7, 0, 0, 0]))
    except (OSError, ConnectionError):
        state = "not answering"
        if link:
            link.device.close()
        link = None
    if state != last:
        print(f"the device is {state}", flush=True)
        last = state
    time.sleep(1)
raise SystemExit(f"gave up waiting for {sys.argv[1]}")
