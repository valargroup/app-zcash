# Key switch proof on a Ledger

"Hinoki binding" is a Ledger app that makes one proof, orchard's key switch authorization. A wallet needs one for each key switch, which moves an account's notes to addresses that commit to its Bonsai key. The Zcash app, in the root of this repository, checks the wallet's request and shows it to the user. Once the user approves, it calls the app here, which works out the proof from the device's own spending key.

No secret leaves the device, encrypted or not. The app fits the 400 KB an app may have. A proof took about 27 minutes on a Flex before its hash changed from BLAKE3 to BLAKE2s, and hasn't been timed since. From the same key and the same hashed seeds, it is byte for byte the proof that halo2's own prover makes.

## How it works

1. The host passes a wallet's request to the Zcash app (`INS_KEY_SWITCH` in `docs/APDU.md`). The Zcash app rebuilds the transaction from it, up to 20 notes, and checks that all of it goes to addresses of this device's own Bonsai key and that it carries this device's key commitment. It computes the SigHash itself, and shows what is spent, each output, the fee and the Bonsai key.
2. After approval the Zcash app calls the proof app with `os_lib_call`, the way Ledger's Exchange app calls a coin app. It passes the transaction's first nullifier, the SigHash and a tag over both (`app/src/call.h`). Nothing in the call is secret.
3. The proof app checks the call, draws its random seeds and makes the proof. The host talks to it over the same link (`app/src/session.h`).
4. It wipes its RAM, which it shares with the caller, and returns. The host puts the response together for the wallet.

**The tag.** A proof is as good as a signature on the SigHash, and an app cannot tell which app called it. So the caller has to show a tag that takes the account's spending key to make. An app that can make one is allowed to derive that key already, and gains nothing here.

**The key commitment.** The proof shows that the device knows the spending key behind a commitment `C` to the account's viewing key. `C` also binds the transaction's first nullifier, and its trapdoor comes from that nullifier and a secret `s` of the account, so every key switch has another `C` and nobody can link two by one wallet. The wallet gets `s` when it pairs, to build its requests. The Zcash app works out the nullifier from the note and never takes the wallet's, and both apps derive the trapdoor themselves.

**The prover.** halo2's prover holds megabytes: the witness, the commitment's rows, and tables that it folds in place. A Flex app has 36 KB of RAM. The app here goes through the witness again for each part of the proof and keeps only the sums that part needs. That is about 1,200 passes in nine stages (`app/src/prove.c`), and each stage's header says how it differs from halo2's.

**What the host does.** Some public data is too large for the device, so the host holds it and the device trusts none of it:

| Data | How the device checks it |
| --- | --- |
| The hash circuit's schedule, 422 KB, the same for every proof | Its hash is in the app (`steps_pin.h`) |
| The circuit's weights, which the host works out from the proof's challenges, and folds after each sweep of the ring switch | One sum under powers of a secret key (`weight_check.h`), which ends as the ring switch first reads the slots' weights, and a digest on each later read. A folded table has to match a digest that the device made from its read of the table before (`ring_stage.h`) |
| Records the device hands over to read back: public weights, and tree hashes that go into the proof | A tag under a key that stays on the device (`host_data.h`) |

A wrong answer stops the run.

## What keeps the secrets in

- **Every value that leaves is in the proof or follows from it.** The proof's values are masked, as in halo2's prover.
- **The host's data is checked before anything that depends on it is sent.** A pass's part of the proof leaves at its end, so a pass that fails sends none of it.
- **One set of seeds makes one transcript.** A mask used for two values would show their difference. A run can only stop, or go on to the same bytes. There is no way back to an earlier step and no resuming after the app closes.
- **The host's view follows no secret.** The requests, their order and sizes, and the branches between them are the same for every key, given the proof's public challenges.
- **A repeated pass is stopped.** `prove.c` counts the passes apart from the stages.
- **A lost mask is stopped.** Up to the opening, a value with a mask of its own is compared, in the buffer it leaves from, with the value under a second read of that mask. A copy that goes into a record for the host is compared with that buffer. Most second reads take the mask's number from a count of its own. Two reads that were both cleared would agree, so a mask of zero is refused. In the opening, each value is a sum over thousands of pads, so there is no one mask to lose.
- **A wrong value is stopped before the proof shows how far off it was.** That distance follows from secrets. BitZ's equations, the trace packing's values and the opening's last message are each checked before they leave, and between them they cover every stage that reads the witness.
- **Seeds.** The eight secret seeds are hashed under a key made from the spending key and the request, as in halo2's device prover. A random generator that repeats itself then does not publish the masks' seeds with the ninth, which the proof carries.

## Where it departs from Ledger's guidelines

- **Its own arithmetic and some of its own hashing.** The Pallas field, the binary field and BLAKE2s are in C here, and so is the BLAKE2b that gives the witness a hash's inner bits (`hash_bits.c`). The SDK's multiplication in the binary field takes 1.56 ms on a Flex against 0.017 ms here, and a run makes about 40 million. It has no BLAKE2s, and its BLAKE2b only gives the digest. With its field multiplication a witness took 3.8 s on a Flex against 0.73 s. A run makes 705. Only the first takes the inversions for the key's curve additions, half of that 0.73 s, and the rest check the slopes it kept (`witness.h`). Key derivation, BLAKE2b where the digest is enough, the random generator, inversion and the curve multiplication of the spending key are the SDK's.
- **36 KB of RAM**, against the 24 KB that the guidelines plan for. This is why there is no Nano X build.
- **The spending key stays in RAM for the whole run**, since each pass makes the witness from it again. Every way out wipes it, a quit command from the host too. A crash does not, and whether the operating system clears the RAM then is a question for Ledger.
- **No Ragger tests, and no manifest of its own.** Ragger's screen tests cover the Zcash app's side. `host/speculos.sh` runs both apps, and the proof app has only a progress screen. Where a second app of the Zcash app should live is a question for Ledger.

## Layout

| Folder | |
| --- | --- |
| `app/` | The proof app, in C. `main.c` and `prove_session.c` are the app around the prover, `call.c` checks a call, and `prove.c` and the files under it are the prover |
| `host/` | The host's side: `serve.py` carries a request and serves a run, and `weights.c` works out the circuit's weights. `speculos.sh` runs both apps in Ledger's emulator, and `device.sh` on a Ledger |
| `phone/` | A demo wallet and chain, Vizor's, which take the two apps for a Keystone |
| `caller/` | An app that makes calls the proof app has to refuse |
| `probe/` | The checks of the C on a computer, against halo2's prover and orchard. `halo2.patch` adds ways to read what that prover holds, and changes nothing that it computes |

Each table in `app/src` says at its top what wrote it, from orchard's relation: a command of `probe/`, or a script in `app/`. `gate_steps.h`, the gate equations, is most of them.

## Build and run

The proof app needs Docker and nothing else, for `flex`, `stax`, `apex_p` or `nanos2`:

```bash
app/build.sh flex
```

The checks and the demo wallet need Rust 1.97.1. This one also writes `data/`, which the host serves:

```bash
probe/build.sh
```

For a whole key switch in the emulator, first build the Zcash app in the repository's root, with `cargo ledger build flex` in the same Docker image. Then this pairs the demo wallet through the Zcash app's normal viewing key export, has the app prepare a key switch, sends twelve key switches that the Zcash app has to refuse, and makes the real one, of 20 notes. It takes about ten minutes.

```bash
host/speculos.sh flex
```

`host/device.sh` does the same on a Ledger over USB. Its header says what it needs.

## Checks

`probe/check.sh` runs the first five, in a few minutes. All ran on 25 December, with the prover as it is here.

| Check | What it shows | Result |
| --- | --- | --- |
| Tables | Each generated table is what the relation gives | All the same |
| `hinoki-probe witness 300` | The app's witness is orchard's, for made-up keys | 300 of 300 |
| `hinoki-probe same` | Whole proofs are the bytes of halo2's device prover, each with its own key and seeds | 20 of 20 |
| `hinoki-probe view` | A host sees the same calls, and the C takes the same branches, under other keys and seeds | The same in all nine stages |
| `hinoki-probe glitch` | Eight passes that a skipped store would repeat, and a value worked out wrong in each of seven stages, are stopped in time | All stopped |
| `hinoki-probe hostile` | A host that answers one request wrongly learns nothing: the run stops, having sent only the start of an honest run | 976 lies, all stopped |
| `hinoki-probe binary app/build/flex` | The same as `view` on the Flex app's own machine code, with addresses and divisions, and a list of every instruction that a secret steers | 23 branches follow a secret. Each only asks whether a check held, or whether the seeds have to be drawn again, about once in 2^52 runs. No address and no division does |
| `hinoki-probe skips app/build/flex` | Leaves out instructions of the Flex app's machine code, one a run, and looks in the proof and the host's records for a value without its mask or under another value's. The prover's object code is the same in all four builds | 3.2 million instructions left out, and one chance match, explained below |
| `host/lies.py build/run-flex` | A lying host against the Flex app in the emulator, through its session | 73 lies, all stopped. A repeated request, which is allowed, went on |
| `caller/check.sh` | Calls from an app without the path, or with a wrong tag, are refused. These, and a run that the host has quit, leave no secret in RAM | All as expected |
| `probe/fuzz/run.sh` | Fuzzes the prover's code that reads the host's bytes before they are checked | 1,406 runs in 100 seconds, no crash |

`HINOKI_SANITIZE=1` before `cargo build` in `probe/` builds the C with the address and undefined behavior sanitizers, for `hostile`.

**What `skips` covers.** One pass of each kind in the seven stages with masks, with fixed challenges. It leaves out every instruction from a pass's first mask to its end. In a pass of over 300,000 instructions it does so only around each message.

It lists two kinds of finds and does not fail on them. In 435 runs a mask left without its value, which by itself shows nothing of the value. In 175,000 runs a message changed in a way that ties to no mask, such as a wrong value under its own mask. Stopping those is up to the checks on wrong values, which `glitch` tries. The search does not see a value that is multiplied or hashed into something else before it leaves.

**What it found.** The hash's move to BLAKE2s had put the nonce of a proof of work on the stack. With the store of the first nonce left out, the search for one started from what the stack held before, which was part of a mask, and sent that. It came back under other seeds. The nonce's place is now cleared once more before the search, and the find is gone.

**The chance match.** The search takes any four changed bytes that differ from the honest run's by four bytes of a mask as a bare value, and then exits with 1. In trace packing that is about a million comparisons with 6,608 words of masks, so one or two matches by chance are expected. The search found one there, and three with other seeds, at other instructions, and with those seeds one more in the hash circuit. Each starts at a byte of its value where no word of a mask starts, so none is a value that lost its mask.

## Measured

**The times below are of an earlier build and haven't been measured again.** They are from a Flex over USB on 25 December, before the proof's hash went from BLAKE3 to BLAKE2s, which has ten rounds where that had seven. That build proved a key switch of the demo's earlier version, and the demo's chain accepted it. Two short runs of an earlier build, on 24 December, tried the rest: a quit command closed the proof app, and its button stopped a run. That the RAM is wiped was only seen in the emulator.

| Stage | Passes | Requests | Time |
| --- | ---: | ---: | ---: |
| Commitment | 144 | 147 | 1 min 45 s |
| Pallas gates | 9 | 15 | 4 s |
| Bit sumcheck | 61 | 83 | 1 min 12 s |
| BitZ | 514 | 1,128 | 10 min 30 s |
| Hash circuit | 18 | 36 | 46 s |
| Its weights | 1 | 14,230 | 3 min 45 s |
| Ring switch | 28 | 11,721 | 4 min 18 s |
| Trace packing | 1 | 64 | 5 s |
| Opening of the commitment | 433 | 2,825 | 4 min 14 s |
| Whole proof | | 30,249 | 26 min 39 s |

The proof was 59,350 bytes. A run moves 6.6 MB to the device and 0.4 MB from it. A proof's size and its last stage's passes change a little with the rows it opens. In a run of 56 minutes on 24 December, with the same handover, the device did not lock, and asked for no PIN as one app handed over to the other.

The app as it is here takes 399,467 of the 409,600 bytes of flash it may have on a Flex, 33 KB of that for the tables of powers that `gf_power` and `gf_power_secret` multiply. It used 4,936 of its 6,900 bytes of stack in the emulator. The other three builds are within 1,100 bytes of that flash. Stax has the same stack, and the Apex P and the Nano S Plus have 4 KB more.

## Limits

- **It has not been reviewed outside this project.** That covers the C, and the way it departs from halo2's prover to fit.
- **That the proof hides its witness rests on halo2's Hinoki design.** This prover sends the same bytes, so it is exactly as private as that one.
- **It has run on one Flex, and on no Stax, Apex P or Nano S Plus.** The emulator run plays a touch screen, so it covers no Nano. A Nano X has too little RAM, and the Zcash app refuses the request there.
- **Faults are only partly covered.** `skips` leaves out one instruction a run, for one key and in one pass of each kind. Two in one run, a stuck bit, and a value changed by chance are not searched, and nothing was tried on a real chip.
- **Power analysis is not covered.** The witness is made from the spending key 705 times in a run. Only the multiplication that gives the public key is the operating system's. The rest is this app's own arithmetic, with no protection beyond a random word added in the commitment's rows.
- **Timing is checked as branches, addresses and divisions, not with a clock.** The checks replace the operating system's calls, and Arm does not publish that this core's long multiplication always takes the same time.
- **The app keeps the device awake and unlocked for the run**, with `BOLOS_UX_DELAY_LOCK`. Holding the button on its screen stops it. On a Flex the button's bar showed about a second after the finger, early in the commitment, the only stage tried. By the stages' times it takes up to about five seconds in most of the others.
- **Nothing shows the Zcash app that the proof app is this one.** It calls the app of that name, which gets the Zcash app's RAM. That rests on Ledger's review of the apps it signs.
- **The transaction format is the demo chain's, not Zcash's.**
