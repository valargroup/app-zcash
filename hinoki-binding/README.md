# Key switch proof on a Ledger

"Zcash Prover" is a Ledger app that makes one proof, orchard's key switch authorization. A wallet needs one for each key switch, which moves an account's notes to addresses that commit to its Bonsai key. The Zcash app, in the root of this repository, checks the wallet's request and shows it to the user. Once the user approves, it calls the app here, which works out the proof from the device's own spending key. A payment from the new addresses needs no proof from the device, so the Zcash app signs it without this app.

No secret leaves the device, encrypted or not. The app fits the 400 KB an app may have. A proof takes about 14 minutes on a Flex over USB and 22 over Bluetooth. From the same key and the same hashed seeds, it is byte for byte the proof that halo2's own prover makes.

## How it works

1. The host passes a wallet's request to the Zcash app (`INS_KEY_SWITCH` in `docs/APDU.md`). The request has only the notes to spend and to make, up to 30 old Ironwood ones or 20 old Orchard ones to spend. The Zcash app builds the transaction from them, with this device's own key commitment, and checks that none of it goes back to the account's old addresses, and with Orchard notes that all of it is change. It shows what is spent, whom it pays, what goes to this device's own Bonsai key, the fee and that key, and answers with the SigHash, which the wallet compares with its own.
2. After approval the Zcash app calls the proof app with `os_lib_call`, the way Ledger's Exchange app calls a coin app. It passes the transaction's first nullifier, the SigHash and a tag over both (`app/src/call.h`). Nothing in the call is secret.
3. The proof app checks the call, draws its random seeds and makes the proof. The host talks to it over the same link (`app/src/session.h`).
4. It wipes its RAM, which it shares with the caller, and returns. The host puts the response together for the wallet.

**The tag.** A proof is as good as a signature on the SigHash, and an app cannot tell which app called it. So the caller has to show a tag that takes the account's spending key to make. An app that can make one is allowed to derive that key already, and gains nothing here.

**The key commitment.** The proof shows that the device knows the spending key behind a commitment `C` to the account's viewing key. `C` also binds the transaction's first nullifier, and its trapdoor comes from that nullifier and a secret `s` of the account, so every key switch has another `C` and nobody can link two by one wallet. The wallet gets `s` when it pairs, to build its requests. The Zcash app works out the nullifier from the note, and both apps derive the trapdoor themselves.

**The prover.** halo2's prover holds megabytes: the witness, the commitment's rows, and tables that it folds in place. A Flex app has 36 KB of RAM. The app here goes through the witness again for each part of the proof and keeps only the sums that part needs. That is about 1,200 passes in nine stages (`app/src/prove.c`), and each stage's header says how it differs from halo2's.

**What the host does.** Some public data is too large for the device, so the host holds it and the device trusts none of it:

| Data | How the device checks it |
| --- | --- |
| The hash circuit's schedule, 293 KB, the same for every proof | Its hash is in the app (`steps_pin.h`) |
| The circuit's weights, which the host works out from the proof's challenges, and folds after each sweep of the ring switch | One sum under powers of a secret key (`weight_check.h`), which ends as the ring switch first reads the slots' weights, and a digest on each later read. A folded table has to match a digest that the device made from its read of the table before (`ring_stage.h`) |
| Records the device hands over to read back: public weights, and the opened rows and tree hashes that go into the proof | A tag under a key that stays on the device (`host_data.h`) |

A wrong answer stops the run.

## What keeps the secrets in

- **Every value that leaves is in the proof or follows from it.** The proof's values are masked, as in halo2's prover.
- **The host's data is checked before anything that depends on it is sent.** A pass's part of the proof leaves at its end, so a pass that fails sends none of it.
- **One set of seeds makes one transcript.** A mask used for two values would show their difference. A run can only stop, or go on to the same bytes. There is no way back to an earlier step and no resuming after the app closes.
- **The host's view follows no secret.** The requests, their order and sizes, and the branches between them are the same for every key, given the proof's public challenges.
- **A repeated pass is stopped.** `prove.c` counts the passes apart from the stages.
- **A lost mask is stopped.** Up to the opening, a value with a mask of its own is compared, in the buffer it leaves from, with the value under a second read of that mask. A copy that goes into a record for the host is compared with that buffer. Most second reads take the mask's number from a count of its own. Two reads that were both cleared would agree, so the stages in the binary field refuse a mask of zero. In the opening, each value is a sum over thousands of pads, so there is no one mask to lose.
- **A wrong value is stopped before the proof shows how far off it was.** That distance follows from secrets. BitZ's equations, the trace packing's values and the opening's last message are each checked before they leave, and between them they cover every stage that reads the witness.
- **Seeds.** The seven secret seeds are hashed under a key made from the spending key and the request, as in halo2's device prover. A random generator that repeats itself then does not publish the masks' seeds with the eighth, which the proof carries.

## Where it departs from Ledger's guidelines

- **Its own arithmetic and some of its own hashing.** The Pallas field, the binary field and BLAKE2s are the app's here, and so is the BLAKE2b that gives the witness a hash's inner bits (`hash_bits.c`). They are in C but for the binary field's product (`gf.c`), whose loop is in assembly. The SDK's multiplication in the binary field takes 1.56 ms on a Flex against 0.015 ms here, and a run makes about 15 million. It has no BLAKE2s, and its BLAKE2b only gives the digest. With its field multiplication a witness took 3.8 s on a Flex against 0.73 s. A run makes 674. Only the first takes the inversions for the key's curve additions, half of that 0.73 s, and the rest check the slopes it kept (`witness.h`). Key derivation, BLAKE2b where the digest is enough, the random generator, inversion and the curve multiplication of the spending key are the SDK's.
- **36 KB of RAM**, against the 24 KB that the guidelines plan for. This is why there is no Nano X build.
- **The spending key stays in RAM for the whole run**, since each pass makes the witness from it again. Every way out wipes it, a quit command from the host too. A crash does not, and whether the operating system clears the RAM then is a question for Ledger.
- **No Ragger tests, and no manifest of its own.** Ragger's screen tests cover the Zcash app's side. `host/speculos.sh` runs both apps, and the proof app has only a waiting screen and a progress screen. Where a second app of the Zcash app should live is a question for Ledger.

## Reading the code

Start with the files that hold a secret, make a mask, or take what the host sends. They are about 2,200 of the 10,900 lines in `app/src` that were written by hand. The other 7,500 are generated tables:

| Files in `app/src` | What to look at |
| --- | --- |
| `main.c`, `session.h`, `prove_session.c` | The app: its screens, the host's commands, and the wipe on every way out |
| `call.c`, `spending_key.c` | The check of the Zcash app's call, and the one key that is derived |
| `prove.c` | The stages in order, the seeds, the run's memory, and the count of passes |
| `commit_message.c` | Where each mask comes from |
| `exchange.c`, `transcript.c` | How a value takes its mask and is compared with a second read of it, and how the challenges follow from the proof |
| `host_data.c`, `weight_check.c` | The checks of what the host gives back |

The rest is the proof's arithmetic, from the bottom up:

| Layer | Files in `app/src` |
| --- | --- |
| Fields | `gf.c` and `gf_ops.c` for GF(2^128), `fq.h` for the 64-bit prime field, `field.c` for Pallas |
| Hashing | `blake2s.c`, `transcript.c`, `prf.c` |
| The witness from the spending key | `witness.c`, then its bits in `hash_bits.c`, `cell_bits.c`, `witness_bits.c` and `witness_window.c` |
| The commitment | `commit_message.c`, `commit_rows.c`, `commit_root.c`, `commit_bind.c`, `commit_stage.c` |
| The Pallas gates and the witness's bits | `gate_key.c`, `gate_stage.c`, `bit_stage.c` |
| The integer checks, BitZ | `bitz_checks.c`, `bitz_stage.c` |
| The hash circuit and its weights | `binary_stage.c`, `steps.c`, `project_stage.c`, `weight_check.c` |
| The ring switch and the trace packing | `ring_stage.c`, `trace_stage.c` |
| The opening | `open_weights.c`, `open_stage.c` |

Each stage's header says what halo2's prover keeps in memory and how the stage here does without it. Where a comment says "as halo2's `fold`", that is a function in `crates/hinoki` of [zakura-core/common](https://github.com/zakura-core/common/tree/083e57e692feafe8e07011faf296d0e7ba94ece2/crates/hinoki/src), at the commit whose proof the app makes.

## Layout

| Folder | |
| --- | --- |
| `app/` | The proof app, in C. `main.c` and `prove_session.c` are the app around the prover, `call.c` checks a call, and `prove.c` and the files under it are the prover |
| `host/` | The host's side: `serve.py` carries a request and serves a run, and `weights.c` works out the circuit's weights, puts them in order and folds them. `speculos.sh` runs both apps in Ledger's emulator, and `device.sh` on a Ledger |
| `phone/` | A demo wallet and chain, from the Zcash wallet Vizor. They take the two apps for a Keystone, another hardware wallet. |
| `caller/` | An app that makes calls the proof app has to refuse |
| `probe/` | The checks of the C on a computer, against halo2's prover and orchard. `halo2.patch` adds ways to read what that prover holds, writes the schedule in the format that the app reads, and changes nothing that the prover computes |

Each table in `app/src` says at its top what wrote it, from orchard's relation: a command of `probe/`, or a script in `app/`. `gate_steps.h`, the gate equations, is most of them.

## Build and run

The proof app needs Docker and nothing else, for `flex`, `stax`, `apex_p` or `nanos2`:

```bash
app/build.sh flex
```

The checks and the demo wallet need a Mac with Rust 1.97.1, Clang and Python 3. This one also writes `data/`, which the host serves:

```bash
probe/build.sh
```

For a whole key switch in the emulator, first build the Zcash app in the repository's root, with `cargo ledger build flex` in the same Docker image, `ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest`. Then this pairs the demo wallet through the Zcash app's normal viewing key export, makes payments, sends key switches that the Zcash app has to refuse, makes one of 20 Ironwood notes that also pays someone and another of 5 old Orchard notes, and pays with the notes they moved. It takes about ten minutes. With `PAYMENTS=1` it stops after the first payments, in about two.

```bash
host/speculos.sh flex
```

`host/device.sh` does the same on a Ledger over USB. Its header says what it needs.

## Checks

`probe/check.sh` runs the first five, in a few minutes. All ran on 29 December, with the prover as it is here.

| Check | What it shows | Result |
| --- | --- | --- |
| Tables | Each generated table is what the relation gives | All the same |
| `hinoki-probe witness 300` | The app's witness is orchard's, for made-up keys | 300 of 300 |
| `hinoki-probe same 8 4` | Whole proofs are the bytes of halo2's device prover, each with its own key and seeds | 20 of 20 |
| `hinoki-probe view` | A host sees the same calls, and the C takes the same branches, under other keys and seeds | The same in all nine stages |
| `hinoki-probe glitch` | Eight passes that a skipped store would repeat, and a value worked out wrong in each of seven stages, are stopped in time | All stopped |
| `hinoki-probe hostile` | A host that answers one request wrongly learns nothing: the run stops, having sent only the start of an honest run | 1,085 lies, all stopped. In 121 the app first read other public data |
| `hinoki-probe binary app/build/flex` | The same as `view` on the Flex app's own machine code, with addresses and divisions, and a list of every branch, address and division that a secret steers | 24 branches follow a secret. Read by hand, each only asks whether a check held, or whether a seed gave a mask out of range, which stops about one run in 2^52. The command lists them and does not fail on a new one. No address and no division follows a secret. 302 conditional instructions do, which should take one cycle either way |
| `hinoki-probe skips app/build/flex` | Leaves out instructions of the Flex app's machine code, one a run, and looks in what leaves for a value without its mask or under another value's, a seed or the spending key. The object code is the same in all four builds, but for `main.c` and `prove_session.c` on the Nano S Plus | 3.8 million instructions left out, and 17 chance matches, explained below |
| `host/lies.py build/run-flex` | A lying host against the Flex app in the emulator, through its session | 80 lies, all stopped. A repeated request, which is allowed, went on |
| `caller/check.sh` | Calls from an app without the path, or with a wrong tag, are refused. These, and a run that the host has quit, leave no secret in RAM | All as expected |
| `probe/fuzz/run.sh 50 4` | Fuzzes the prover's code that reads the host's bytes before they are checked | More than 410 runs in 50 seconds by each of four processes, no crash |

`HINOKI_SANITIZE=1` before `cargo build` in `probe/` builds the C with the address and undefined behavior sanitizers, for `hostile`.

**What `skips` covers.** One pass of each kind in each stage, with fixed challenges. In the seven stages with masks it leaves out every instruction from a pass's first mask to its end, and in a pass of over 300,000 instructions only those around each message. In all nine it also leaves out what leads up to a pass's first bytes of the proof and what sends them, and what leads up to the first record or request of each kind. It looks for a mask's value, the secret seeds and the spending key. It runs the app's own calls that send, up to `ask` in `prove_session.c`. One more run leaves out the call that writes the message in a pass of the opening's rows, which is too far ahead of a record for the search to reach, and fails if a row leaves after it. `ask` and `send_request` were read by hand. The SDK's code behind them, which every app uses, was not searched.

It lists two kinds of finds and does not fail on them. In 1,140 runs a mask left without its value, which by itself shows nothing of the value. In 429,000 runs a message changed in a way that ties to no mask, such as a wrong value under its own mask. Stopping those is up to the checks on wrong values, which `glitch` tries. The search does not see a value that is multiplied or hashed into something else before it leaves.

**What it found in earlier builds.** Four places where one skipped instruction would have let something out. All are fixed. A send or a record's copy could start or end at the wrong address and take the app's memory with it, the seeds and the spending key included. A proof of work's nonce could start from what the stack held before. The opening's rows could leave without the pads that hide them. Two copies of a BitZ mask could share a register, so a value could leave under another value's mask.

**Chance matches.** The search takes any four changed bytes that differ from the honest run's by four bytes of a mask as a bare value. There are thousands of masks' words and millions of comparisons, so a few match by chance. The search therefore tries each find once more under other seeds. A value that lost its mask shows up again. One that does not is listed as a match by chance, and the search does not fail on it. With `exchange_confirm` made to do nothing, the search of the hash circuit fails with hundreds of finds.

## Measured

The times, passes and requests here are from the build of 27 December, before halo2 changed the proof in three places: its key's digest, the first tree's leaves and what the opening's challenges follow from. The build here follows those changes and has only run in the emulator.

A key switch of 20 Ironwood and 5 old Orchard notes on a Flex over USB that day, before the Zcash app refused to move both at once. The Zcash app paired, refused 15 bad requests in 1 to 33 seconds each, and showed the real one. The demo chain accepted the proof, and four payments around it, one of them from the moved notes. The app took 13 seconds to sign each payment, and 10 to 11 in a second run that day, with the faster hashes it has now. The proof is from one run.

| Stage | Passes | Requests | Time |
| --- | ---: | ---: | ---: |
| Commitment | 206 | 207 | 1 min 14 s |
| Pallas gates | 9 | 15 | 4 s |
| Bit sumcheck | 28 | 41 | 29 s |
| BitZ | 514 | 1,128 | 4 min 20 s |
| Hash circuit | 4 | 9 | 11 s |
| Its weights | 1 | 9,237 | 2 min 8 s |
| Ring switch | 28 | 12,536 | 3 min 5 s |
| Trace packing | 1 | 64 | 4 s |
| Opening of the commitment | 418 | 3,332 | 2 min 30 s |
| Whole proof | | 26,569 | 14 min 6 s |

The device's screen puts "Opening:" before the last six stages, and calls the last one "Opening: rows".

The proof was 57,270 bytes. It is 1,728 shorter now, without the salts of the 54 rows that it opens in the first tree. A run moves 5.3 MB to the device and 0.4 MB from it. A proof's size and its last stage's passes change a little with the rows it opens. In a run of 56 minutes on 24 December, with the same handover, the device did not lock, and asked for no PIN as one app handed over to the other. Two short runs of an earlier build that day tried the rest: a quit command closed the proof app, and its button stopped a run. That the RAM is wiped was only seen in the emulator.

The app as it is here takes 404,057 of the 409,600 bytes of flash it may have on a Flex, 32 KB of that for the table of powers that `gf_power` multiplies. The other three builds take about the same. Its name, its progress screen and the number of the Zcash app's command were changed after the runs on a device, and have only run in the emulator. It has 7,722 bytes of stack on a Flex and a Stax, and 4 KB more on an Apex P and a Nano S Plus. The run above used 5,256.

## Limits

- **It has not been reviewed outside this project.** That covers the C, and the way it departs from halo2's prover to fit.
- **That the proof hides its witness rests on halo2's Hinoki design.** This prover sends the same bytes, so it is exactly as private as that one.
- **It has run on one Flex, and on no Stax, Apex P or Nano S Plus.** The emulator run plays a touch screen, so it covers no Nano. A Nano X has too little RAM, and the Zcash app refuses the request there.
- **Bluetooth is slower.** The same build took 22 min 28 s over it on 27 December, against 14 min 6 s over USB. A small command and its answer took 30 ms over Bluetooth and 6 ms over USB.
- **Faults are only partly covered.** `skips` leaves out one instruction a run, for one key and in one pass of each kind. Two in one run, a stuck bit, and a value changed by chance are not searched, and nothing was tried on a real chip.
- **Power analysis is not covered.** The witness is made from the spending key 674 times in a run. Only the multiplication that gives the public key is the operating system's. The rest is this app's own arithmetic, with no protection beyond a random word added in the commitment's rows.
- **Timing is checked as branches, addresses and divisions, not with a clock.** The checks replace the operating system's calls, and Arm does not publish that this core's long multiplication always takes the same time.
- **The app keeps the device awake and unlocked for the run**, with `BOLOS_UX_DELAY_LOCK`. Holding the button on its screen stops it. On a Flex the button's bar showed about a second after the finger, early in the commitment, the only stage tried. By the stages' times it takes up to about five seconds in most of the others.
- **Nothing shows the Zcash app that the proof app is this one.** It calls the app of that name, which gets the Zcash app's RAM. That rests on Ledger's review of the apps it signs.
- **The transaction format is the demo chain's, not Zcash's.**
