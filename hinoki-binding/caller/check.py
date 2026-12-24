"""Run by check.sh in Ledger's image: make calls the proof app must refuse, one emulator each, all
at once."""
import hashlib
import json
import struct
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, "../host")
import approve
from serve import CONTINUE, OK, START, Tcp

CLA = 0xD8
# app/src/session.h's statuses and app/src/call.h's domain.
FAILED_KEY, REFUSED_CALLER, REFUSED_KEY = 0x6F06, 0x6F08, 0x6F09
CALL_TAG_DOMAIN = 0xF2
QUESTION = "Prove your key switch?"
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


def refused(port, proof_app, caller, call):
    """Make `call` from the app `caller`, in an emulator on `port` and the one after. Returns the
    status the proof app ends it with, the texts it showed, how many times it asked for more, and
    what it left in RAM."""
    approve.API = f"http://127.0.0.1:{port + 1}"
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
        texts, asks = set(), 0
        link.sock.settimeout(0.5)
        while True:
            try:
                data, status = link.read_message(None)
            except TimeoutError:
                events = json.loads(approve.call("/events?currentscreenonly=true"))["events"]
                texts |= {event["text"] for event in events}
                for event in events:
                    if event["text"] == "Start":
                        approve.touch(event["x"] + event["w"] // 2, event["y"] + event["h"] // 2)
                continue
            if status != OK:
                break
            asks += 1
            link.sock.settimeout(60)
            link.write_message(bytes([CLA, CONTINUE, 0, 0, 0]))
        assert link.reconnect()
        answers = [link.command(bytes([CLA, 0, part, 0, 0]))[0] for part in range(4)]
        result, count = struct.unpack_from("<II", answers[0])
        left = b"".join(answer[8:] for answer in answers)
        assert result == 0 and count <= len(left)
        return status, texts, asks, left[:count]
    finally:
        emulator.kill()
        emulator.wait()


def main():
    proof_app, callers = sys.argv[1:]
    key = spending_key(PHRASE)
    secrets = [key] + [prf_expand(key, bytes([domain])) for domain in (0xF0, 0xF1)]
    key_switch = bytes(range(36 + 32))
    tag = prf_expand(key, bytes([CALL_TAG_DOMAIN]) + key_switch)[:32]
    cases = [
        ("no leave to derive the keys", "other", tag, FAILED_KEY, False),
        ("a wrong tag", "account", bytes([tag[0] ^ 1]) + tag[1:], REFUSED_CALLER, False),
        ("another Bonsai public key", "account", tag, REFUSED_KEY, True),
    ]
    good = True
    with ProcessPoolExecutor() as pool:
        runs = [
            pool.submit(refused, 9000 + 2 * i, proof_app, f"{callers}/{case[1]}.elf", key_switch + case[2])
            for i, case in enumerate(cases)
        ]
    for (name, _, _, expected, asked), run in zip(cases, runs):
        status, texts, asks, left = run.result()
        leaked = any(secret[at : at + 4] in left for secret in secrets for at in range(len(secret) - 3))
        ok = status == expected and (QUESTION in texts) == asked and not leaked
        good &= ok
        print(
            f"{name}: {status:04x} after {asks} requests, {'' if QUESTION in texts else 'not '}asked"
            f" the user, {len(left)} bytes not cleared{', with secrets' if leaked else ''}:"
            f" {'refused' if ok else 'WRONG'}"
        )
        if not ok:
            print(sorted(texts), left.hex())
    sys.exit(not good)


if __name__ == "__main__":
    main()
