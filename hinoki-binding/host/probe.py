"""Times the device's own costs on a Ledger running a build with PROBE set (app/src/main.c).

  host/probe.py [seconds for each cost] [tcp]

Each command repeats one cost a number of times. The time of an empty command is taken off.
With `tcp` the commands go to Speculos's APDU port, which shows that they run and nothing about
their time.
"""

import sys
import time

from serve import Hid, Tcp

COSTS = [
    (1, 32, "seal one 256-byte page"),
    (15, 32, "ChaCha20 over one page"),
    (16, 32, "HMAC-SHA256 of one page and its nonce"),
    (17, 32, "keyed BLAKE3 of one page and its nonce"),
    (18, 32, "BLAKE2b of a key, one page and its nonce"),
    (2, 8, "64 field multiplies"),
    (11, 8, "64 field multiplies of zero"),
    (12, 255, "256 multiplies of two words into two"),
    (13, 255, "256 multiplies of two words into one"),
    (10, 255, "256 word loads from paged memory that is in the cache"),
    (6, 255, "copy 256 bytes out of flash"),
    (8, 255, "a system call that does nothing"),
    (3, 8, "write a 512-byte flash page"),
    (4, 8, "write half a flash page"),
    (5, 8, "write the halves of a flash page in turn"),
]


def timed(link, what, times, seconds):
    """Returns the seconds one command of `times` repeats takes, averaged over `seconds`."""
    commands, started = 0, time.perf_counter()
    while time.perf_counter() - started < seconds:
        _, status = link.exchange(bytes([0xE0, 0x20, what, times, 0]))
        if status != 0x9000:
            raise ValueError(f"the device answered {status:#x}")
        commands += 1
    return (time.perf_counter() - started) / commands


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 3
    link = Tcp("127.0.0.1", 9999) if sys.argv[2:] == ["tcp"] else Hid()
    try:
        empty = timed(link, 0, 0, seconds)
    except ValueError as error:
        raise SystemExit(f"{error}: is this a PROBE build?")
    print(f"an empty command: {empty * 1e3:.2f} ms", flush=True)
    for what, times, name in COSTS:
        try:
            each = (timed(link, what, times, seconds) - empty) / times
            print(f"{name}: {each * 1e3:.3f} ms", flush=True)
        except ValueError as error:
            print(f"{name}: {error}", flush=True)
        except (OSError, ConnectionError) as error:
            raise SystemExit(f"{name}: the device stopped answering ({error})")


if __name__ == "__main__":
    main()
