#!/usr/bin/env python3
"""Write the header of digests that the app checks the host's copy of the public files against.

    digests.py <data directory> > digests.h

The prover reads the key in one piece and the step stream in pieces of STEPS_PIECE bytes, front to
back, twice. The app hashes a piece as it comes in and compares it before the prover gets to use
it, so the prover never works from a byte that isn't orchard's. A digest over the whole stream
would come too late, since the app has nowhere to keep the stream until the end.
"""
import hashlib
import sys

# Fifteen of the host's largest answers. STREAM_BUFFER in the prover's lowmem/compact.rs.
STEPS_PIECE = 4080


def digest(piece):
    """BLAKE2b-128. An attacker needs a second preimage of one of these digests."""
    return hashlib.blake2b(piece, digest_size=16).digest()


def main():
    key, steps = (open(f"{sys.argv[1]}/binding_{name}.bin", "rb").read() for name in ("key", "steps"))
    pieces = [steps[at : at + STEPS_PIECE] for at in range(0, len(steps), STEPS_PIECE)]
    print("// Written by app/digests.py.")
    print(f"#define KEY_SIZE {len(key)}")
    print(f"#define STEPS_SIZE {len(steps)}")
    print(f"#define STEPS_PIECE {STEPS_PIECE}")
    print("// The key's digest, then one for each piece of the steps.")
    print(f"static const uint8_t DIGESTS[{1 + len(pieces)}][16] = {{")
    for piece in [key, *pieces]:
        print("    {" + ", ".join(f"0x{byte:02x}" for byte in digest(piece)) + "},")
    print("};")


if __name__ == "__main__":
    main()
