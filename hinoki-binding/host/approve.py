#!/usr/bin/env python3
"""Play the user of an emulated touch Ledger: read each screen and approve what it asks.

    approve.py <folder for screenshots> [--reject=pair | --reject=prepare | --reject=review | --reject=run]

Talks to Speculos's API. Prints the text of every new screen, and saves a picture of each one the
app waits on. It touches only what the screen offers: it swipes through a review and holds its last
button, and taps the button of a question. With --reject it says no to the pairing, or to preparing
a key switch, or to a transaction in the Zcash app's review, or stops the proof app's run.
"""
import json
import sys
import time
import urllib.request

API = "http://127.0.0.1:5000"


def call(path, body=None):
    """Make one request of the emulator and return the answer's bytes."""
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(API + path, data, {"Content-Type": "application/json"})
    return urllib.request.urlopen(request, timeout=30).read()


def shown():
    """What the screen shows, or nothing while the emulator is away."""
    try:
        return json.loads(call("/events?currentscreenonly=true"))["events"]
    except OSError:
        return []


def touch(x, y, held=0.1, to=None):
    """Touch the screen, for `held` seconds or, with `to`, moving to that point."""
    body = {"action": "press-and-release", "x": x, "y": y, "delay": held}
    if to:
        body.update(x2=to[0], y2=to[1])
    try:
        call("/finger", body)
    except TimeoutError:
        # The touch went through, but the prover it started keeps the emulator from saying so.
        pass


def main():
    folder, reject = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None
    last, pictures = None, 0
    while True:
        time.sleep(0.5)
        events = shown()
        screen = [(event["text"], event["x"] + event["w"] // 2, event["y"] + event["h"] // 2) for event in events]
        texts = [text for text, _, _ in screen]
        # A screen that is still being drawn has more to come.
        proving = any("Proving your key" in text for text in texts)
        if not texts or texts == last or (proving and reject != "--reject=run"):
            continue
        time.sleep(0.5)
        if shown() != events:
            continue
        last = texts
        print(f"[{time.strftime('%H:%M:%S')}] " + " | ".join(texts), flush=True)

        def find(word):
            return next(((x, y) for text, x, y in screen if text.startswith(word)), None)

        # Only the pairing's screens have a button to cancel.
        cancel = find("Cancel")
        hold, sure, no = find("Hold to"), find("Yes, reject"), find("Reject") or cancel
        if not (hold or sure or no):
            continue
        with open(f"{folder}/screen-{pictures:02}.png", "wb") as picture:
            picture.write(call("/screenshot"))
        pictures += 1
        yes = next(((x, y) for text, x, y in screen if text in ("Confirm", "Share", "Check", "Continue")), None)
        # The review of a payment to an address that the app can't check starts with a question.
        stage = "pair" if cancel else "prepare" if yes and not find("Continue") else "review"
        if sure or reject == f"--reject={stage}":
            touch(*(sure or no))
        elif yes:
            touch(*yes)
        elif hold:
            touch(*hold, held=2.5)
        else:
            touch(280, 300, to=(40, 300))


if __name__ == "__main__":
    main()
