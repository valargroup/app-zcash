"""Run by check.sh in Ledger's image: make calls the proof app must refuse, and one that the host has
it quit, one emulator each, all at once."""
import hashlib
import struct
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, "../host")
import link as links
from link import CLA, CONTINUE, OK, START, Tcp

# An app that has closed doesn't come back, as a device's might when its user opens it again.
links.RECONNECT_FOR = 30

# The commands of every app that ask for its name and have it quit.
GET_VERSION, QUIT = bytes([0xB0, 0x01, 0, 0, 0]), bytes([0xB0, 0xA7, 0, 0, 0])
# The request at which the host has the app quit. The run has the account's key by then.
QUIT_AT = 5
# app/src/session.h's statuses and app/src/call.h's domain.
FAILED_KEY, REFUSED_CALLER = 0x6F06, 0x6F08
CALL_TAG_DOMAIN = 0xF2
# Speculos's published test phrase, as host/speculos.sh has it.
PHRASE = (
    "glory promote mansion idle axis finger extra february uncover one trip resource lawn turtle"
    " enact monster seven myth punch hobby comfort wild raise skin"
)


def prf_expand(key, data):
    """The protocol's PRF^expand."""
    return hashlib.blake2b(key + data, person=b"Zcash_ExpandSeed").digest()


def spending_key(phrase):
    """The Orchard spending key of account 0, m/32'/133'/0', by ZIP 32."""
    seed = hashlib.pbkdf2_hmac("sha512", phrase.encode(), b"mnemonic", 2048)
    node = hashlib.blake2b(seed, person=b"ZcashIP32Orchard").digest()
    for index in (32, 133, 0):
        node = prf_expand(node[32:], b"\x81" + node[:32] + struct.pack("<I", 1 << 31 | index))
    return node[:32]


def ended(port, proof_app, caller, call, quits):
    """Make `call` from the app `caller`, in an emulator on `port` and the one after, and with `quits`
    have the proof app quit in the run. Returns the status the proof app ends the call with, how many
    times it asked for more, and what it left in RAM."""
    emulator = subprocess.Popen(
        ["speculos", "--model", "flex", "--display", "headless", "--apdu-port", str(port)]
        + ["--api-port", str(port + 1), "--seed", PHRASE]
        + ["-l", f"Hinoki binding:{proof_app}", caller],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(60):
            time.sleep(0.5)
            try:
                link = Tcp("127.0.0.1", port)
                break
            except OSError:
                pass
        link.sock.settimeout(30)
        assert link.command(bytes([CLA, 0, 0, 0, len(call)]) + call) == (b"", OK)
        assert link.reconnect()
        link.write_message(bytes([CLA, START, 0, 0, 0]))
        link.sock.settimeout(60)
        asks = 0
        while (status := link.read_message(None)[1]) == OK:
            asks += 1
            if quits and asks == QUIT_AT:
                # Its name is no reason to stop, and the run goes on after it.
                name, status = link.command(GET_VERSION)
                assert status == OK and name[:1] == b"\x01", (name, status)
            if quits and asks == QUIT_AT + 1:
                status = link.command(QUIT)[1]
                break
            link.write_message(bytes([CLA, CONTINUE, 0, 0, 0]))
        assert link.reconnect()
        answers = [link.command(bytes([CLA, 0, part, 0, 0]))[0] for part in range(4)]
        result, count = struct.unpack_from("<II", answers[0])
        left = b"".join(answer[8:] for answer in answers)
        assert result == 0 and count <= len(left)
        return status, asks, left[:count]
    finally:
        emulator.kill()
        emulator.wait()


def main():
    proof_app, callers = sys.argv[1:]
    key = spending_key(PHRASE)
    key_switch = bytes(range(32 + 32))
    # The key, what the run derives from it, and the trapdoor for that first nullifier.
    secrets = [key] + [prf_expand(key, bytes([domain])) for domain in (0x06, 0x07, 0x08, 0xFD)]
    secrets.append(prf_expand(secrets[-1][:32], b"\xfc" + key_switch[:32] + bytes(4)))
    tag = prf_expand(key, bytes([CALL_TAG_DOMAIN]) + key_switch)[:32]
    cases = [
        ("no leave to derive the keys", "other", tag, FAILED_KEY),
        ("a wrong tag", "account", bytes([tag[0] ^ 1]) + tag[1:], REFUSED_CALLER),
        ("a host that has it quit", "account", tag, OK),
    ]
    good = True
    with ProcessPoolExecutor() as pool:
        runs = [
            pool.submit(ended, 9000 + 2 * i, proof_app, f"{callers}/{case[1]}.elf", key_switch + case[2], case[3] == OK)
            for i, case in enumerate(cases)
        ]
    for (name, _, _, expected), run in zip(cases, runs):
        status, asks, left = run.result()
        leaked = any(secret[at : at + 4] in left for secret in secrets for at in range(len(secret) - 3))
        ok = status == expected and not leaked
        good &= ok
        print(
            f"{name}: {status:04x} after {asks} requests,"
            f" {len(left)} bytes not cleared{', with secrets' if leaked else ''}:"
            f" {'as expected' if ok else 'WRONG'}"
        )
        if not ok:
            print(left.hex())
    sys.exit(not good)


if __name__ == "__main__":
    main()
