# Hinoki key binding proof on a Ledger (prototype)

A Ledger Nano S Plus has 40 KB of RAM. The low-memory Hinoki prover needs several megabytes. This prototype runs the prover on the Ledger anyway by keeping 25 KB of the prover's memory in RAM and parking the rest on the host, one encrypted 256-byte page at a time.

The proof is orchard's key switch authorization, the one a Keystone makes. It takes two apps. The Zcash app, in the root of this repository, checks the wallet's request and shows it. Once the user approves, it calls the app here, "Hinoki binding", which only makes the proof. In Ledger's emulator (Speculos), a Flex with both apps pairs with Vizor's key switch demo as a Keystone would, with keys from the device's own seed, and the demo's chain accepts the transaction. Each app fits the 409,600 bytes an app may have (see Flash). A real Flex did the same on 23 December, with test funds, and its proof took 107 minutes 56 seconds (see The two apps on a Flex).

A real Flex made the proof, witness and all, in 87 minutes 38 seconds on 22 December (measured), over the SDK's WebUSB interface with a patch that makes it faster. The patch is to Ledger's SDK, and is kept as a separate change on top of this one. That run was of a single app with a made-up key, and had neither the wallet's request nor the digests below. The version before it took 106 minutes 19 seconds that way and 85 minutes 43 seconds with the patch, for about the same number of requests. That version had an older copy of the prover, an older statement of about the same size and a witness read from a file, and most of the device times in this file are of it. It is not safe to ship. See Limits.

## How it works

The wallet sends the bytes it would show a Keystone as QR codes: a request to pair, or a key switch. The host passes them to the Zcash app (`INS_KEY_SWITCH` in `docs/APDU.md`), which checks them in native code and pages nothing. It first asks whether to pair, and derives no key before the user agrees. For a key switch it then rebuilds the JoinSplits from their notes, checks that the transaction registers this device's key commitment, and computes the SigHash itself (`src/key_switch.rs`). The user then sees the new Bonsai key, what is spent, each output and the fee.

After approval the Zcash app answers the host and calls the proof app with `os_lib_call`, as Ledger's Exchange app calls a coin app. It passes the Bonsai public key, the SigHash and a tag over both, and nothing secret (`app/src/call.h`). From then on the host talks to the proof app. When it is done it wipes its RAM, which it shares with the caller, and tells the Zcash app whether there is a proof. The Zcash app then closes.

The rest of the call follows Ledger's apps too. Before it asks the user anything about a key switch, the Zcash app makes a call that only checks that the proof app is there, as the Ethereum app does for a plugin, and answers `6a82` if it isn't. The proof app names "Zcash" as its dependency, as a plugin names "Ethereum", so a device takes it only with the Zcash app installed. One thing differs: a plugin that the user opens starts the Ethereum app, and the proof app only says to open the Zcash app.

A proof is as good as a signature on the SigHash, and the proof app can't tell what a SigHash is of or which app called it. So the tag takes the account's spending key to make, and the proof app refuses a call without it. An app that can make the tag is allowed to derive that key, and could sign for the account without this call. So the proof starts without another question, as a coin app signs for Ledger's Exchange app without one, and the user can stop it from the progress screen. The build with `STAGES=1` first works out the Bonsai public key from the seed (`app/src/bonsai.c`) and refuses a call with another one. The paged build only checks the tag, with 1,957 bytes of flash left.

The spending key is ZIP 32 account 0 of the device's seed, as on a Keystone. Each app derives it for itself, so both are allowed the path 32'/133'. The prover needs it for its witness, which holds the key's bits in paged memory. That memory leaves the device only sealed.

The prover is halo2's device prover, the one a Keystone's firmware depends on, compiled to WebAssembly and then to C with `wasm2c`. Every memory access in the generated C goes through a small page cache instead of a flat array. On a miss the app asks the host for the page and, if it needs the room, hands a page back.

The host is not trusted with the pages. Each page leaves the device sealed, encrypted with ChaCha20 and then given a tag with keyed BLAKE3, under keys drawn at the start of the run. The nonce is the page's kind, number and version counter, so the host cannot swap two pages or return an old copy. The counters live in pages of their own, sealed the same way, with a 16-bit root counter for each kept in RAM. A counter is one byte. The few pages written out more than 127 times are kept in a small table in RAM (see Less work for each access and each packet).

The seal is Ledger's own code: ChaCha20 and BLAKE3 from the SDK's cryptography library (`lib_cxng`), compiled into the app because the operating system exports neither (`app/src/seal.c`). The first seal used the hardware AES, which takes a call into the operating system for every 16-byte block. On a real Flex those calls came to 9 ms a page, more than everything else the device did between two requests. The SDK's ChaCha20-Poly1305 is not used either, because its Poly1305 makes seven bignum system calls for each 16-byte block. The operating system's HMAC-SHA256 took 3.0 ms a page (see On a Ledger Flex).

When the prover frees a buffer, the allocator tells the page cache. Those pages are not written out, and are not fetched when the memory is used again.

Field arithmetic in GF(2^128) runs natively, outside the paged memory.

The witness is made on the device, so the host never has it. `app/src/witness.c` takes the spending key through the statement's four BLAKE2b hashes, the reductions of three of them, and one curve multiplication in 64 steps, and writes the 6,994 values the prover reads straight into its memory. The hashes and the curve are the operating system's. See The witness.

The circuit's schedule is public. The host expands it once into a stream of steps in evaluation order, and the device reads it a step at a time. It never decodes a schedule chunk into paged memory. The stream is 422 KB. See The step stream.

The ring switch needs a weight for every wire of the circuit. The weights are public: they follow from the schedule and three of the verifier's challenges. Working them out means walking the schedule backwards with a table of 350,000 running sums, which is what paged worst. So the host does the walk and streams the weights, and the device checks them. See The host's weights.

A sealed 256-byte page does not fit the 255 bytes of a short APDU, or the 272-byte buffer of the operating system's USB stack. So the paged build brings the SDK's own USB stack (`DISABLE_OS_IO_STACK_USE`) with a 320-byte buffer, and the host sends long answers as extended APDUs. Nothing the build with `STAGES=1` sends or gets is over 264 bytes, so it uses the operating system's stack, with Bluetooth on, as the Zcash app and Ledger's own apps do.

A run's commands come over HID or over the SDK's WebUSB interface, whichever the host uses. WebUSB carries the same APDUs in the same 64-byte reports, through the same lock check. On the Flex the two are equally fast. See USB transport.

If the link drops, a run carries on where it was, as long as the app stays open. The host asks the app to send its last request again (`SESSION_INS_REPEAT`) and answers that. The device never goes back a step. It sends again the bytes it sent before, sealed as they were. A run whose app was closed, or whose device lost power, has to start over: the keys to its pages were in RAM.

During a run the screen shows how far it is, as a bar and a percentage. The app counts its requests and sets the count against that of a whole run (`RUN_REQUESTS` in `app/src/session.c`). A run's count follows the verifier's challenges and moves little: 287,739 to 289,260 page round trips over 40 seeds in the simulator. The host sees each request anyway, so the count tells it nothing. Stopping a run takes holding a button, or pressing both on a Nano.

The app sends its requests with a function of its own (`send_request`). While the SDK's own send waits for a message to go out, it drops the touches, button presses and timer ticks that arrive, and during a run that is most of them.

A build can also keep pages in the app's own flash, between RAM and the host (`PG_STORE_SLOTS`). The fastest device run so far is such a build. Its pages in flash are not sealed. See A store in the app's flash.

## Layout

- `phone/` is the wallet's side: Vizor's key switch demo, its phone and its chain, with the two apps in the Keystone's place.
- `core/` is the prover as a `wasm32` library. `core/src/plonk/hinoki` is halo2's prover, at the path its own visibility rules expect. The changes made for the Ledger are marked `Ledger:`.
- `rt/` is the paged memory (`pg_cache.c`), the hooks that point `wasm2c`'s loads and stores at it, and the native field arithmetic (`gf.c`). `rt/prover_wasm.sh` builds the prover's WebAssembly as a device gets it, for the app, the simulator and the leak check alike.
- `app/` is the proof app. `app/src/call.h` is how the Zcash app calls it, and `app/src/session.h` describes its protocol with the host. `app/src/witness.c` makes the witness, in the order `app/order.py` writes to `order.h`. `app/digests.py` writes the digests of the public files. `app/src/bonsai.c` works out the Bonsai public key. `app/src/prove.c` is another prover, which keeps every secret on the device, and `STAGES=1` builds the app around it (see The stages as an app).
- `caller/` is a test app that makes calls the proof app must refuse, and `caller/check.sh` runs it in the emulator.
- `host/serve.py` is the host side, and `host/stages.py` is the host side of a build with `STAGES=1`. `host/weights.c` is the host's walk for the ring switch. `host/speculos.sh` runs both apps in the emulator, with a copy of the Zcash app that `host/relocated.py` makes, `host/lies.py` lies to the `STAGES=1` build there (see A host that lies to the device's binary), and `host/device.sh` loads them on a Ledger and runs them there, with `host/wait_for.py` to wait for the device. `host/probe.py` times the device's own costs. `host/speculos_webusb.py` has the emulator serve WebUSB's endpoints, and `host/approve.py` plays the user there.
- `sim/` runs the same paged prover on the Mac with counters and a miss profile. `sim/trace.sh` checks whether page requests follow secrets, and `sim/diverge.py` finds the first access that does. `sim/check.sh` runs that and the proof check after a rebuild. `sim/profile.sh` prints where a stage's page misses come from. `sim/model.c` replays a page trace under other cache sizes and policies. `sim/public.py` compares the pages moved by runs under different secrets, to find the ones whose contents are public.
- `probe/` is the native side, on the orchard revision the statement comes from. `hinoki-probe export` writes the key, the step stream, the slots' addresses for `host/stages.py` and, for the simulator, a witness. `sites` writes `app/src/hash_sites.h` and `steps` writes `app/src/cell_steps.h` (see The hashes' bits without the schedule and The cells' bits without the key's program). `verify` checks a proof as a phone does, and `witness` checks the app's `witness.c` against orchard. `stages` checks the app's stages after the commitment against the prover's own proof (see The two sumchecks from a key and the seeds), `bonsai` checks `bonsai.c` against the Zcash app's code, and `binary` runs a built app's own ARM code (see The same check on the device's binary).
- `data/` is written by `sim/data.sh` with the probe: those files for a made-up spending key, and for two more.

## Build and run

Needs Docker with the `ledger-app-dev-tools` image, Rust 1.97.1 with the `wasm32-unknown-unknown` target, and `wabt` and `binaryen` from Homebrew.

The simulator takes the page bits, data slots, counter slots and lookaside size. This is the app's configuration.

```bash
sim/build.sh 8 99 10 32 && build/sim-8-99-10-32 data
```

```bash
sim/check.sh
```

`CORE_FEATURES=<features>` before `sim/build.sh`, `sim/trace.sh` or `sim/check.sh` turns on features of the prover core. The one there is: see The BitZ forest from the witness's columns.

Flex and Stax have 36 KB of RAM, so their build takes a smaller cache: 81 data pages and 10 counter pages, where the Nano S Plus has 99 and 10.

```bash
app/build.sh flex PG_SLOTS=81 PG_SLOTS_POW2=128 PG_COUNTER_SLOTS=10
```

`STAGES=1` builds the proof app around the prover that keeps every secret on the device (see The stages as an app). `host/speculos.sh` and `host/device.sh` take `STAGES=1` for it too.

```bash
app/build.sh flex STAGES=1
```

The Zcash app builds from the root of the repository, in the same Docker image:

```bash
cargo ledger build flex
```

```bash
host/speculos.sh flex
```

This pairs the Zcash app with the demo wallet, sends it key switches that it must refuse, and then makes the real one with both apps. It takes about 6 minutes, and leaves its log, the messages and pictures of the screens in `build/run-flex/`. `TAMPER=key`, `TAMPER=steps`, `REJECT=pair` and `REJECT=review` each check one way for it to stop. It plays the user by touch, so it doesn't run a Nano.

```bash
caller/check.sh
```

This has a hostile app call the build with `STAGES=1` in the emulator, in under a minute (see Calls that are refused).

To run on a Ledger, copy `host/`, `rt/gf.c`, `rt/gf.h`, `build/gf_powers.h`, `data/`, `phone/target/release/hinoki-phone` and a directory for each app to the machine it is plugged into. Each directory holds the app's `app.apdu` and `app.elf`. The Zcash app's are `zcash.apdu` and `zcash` in `target/flex/release/`, renamed. That machine needs a `venv/` with `hidapi` and `ledgerblue`. Then someone at the device unlocks it, approves the removal of an older proof app and both installs, and opens "Zcash". The Zcash app replaces the one that is installed, and goes on before the proof app, which depends on it. That order worked on a Flex on 23 December.

```bash
WEBUSB=1 host/device.sh build/flex build/zcash-flex flex
```

Without `WEBUSB=1` the run goes over HID. WebUSB also needs `libusb1` in `venv/`. `host/speculos.sh` takes `WEBUSB=1` too. Neither has been tried with two apps over WebUSB.

The script waits for each of those steps, and prints what the USB link measured at the end. A locked device refuses commands before the app sees them, and a run is far longer than any auto-lock. So every 64 requests the app asks the operating system to put the lock off (`BOLOS_UX_DELAY_LOCK`), by 2 minutes (30 seconds in the builds up to the 92-minute run). With it goes a wake-up call (`BOLOS_UX_WAKE_UP`) for the power-off timer, which is separate. The operating system counts the 2 minutes from the last tick the app passed on to it. With the operating system's USB stack the SDK drops the ticks that come while a request leaves, and a first build that way locked 16 minutes after the approval, and again 7 minutes after the user unlocked it. So the build with `STAGES=1` waits for a tick in one of eight of those calls. A Flex then made a whole proof without a lock (one run). If the device locks anyway, the server tries the same command again until it is unlocked, and the run carries on.

If the device is unplugged, the server waits half an hour for it to come back. The server also keeps the app's requests in `build/requests-<name>.log` until the run ends, 45 MB by then. If the server itself was stopped and the proof app was left open, this carries on from that file:

```bash
RESUME=1 WEBUSB=1 host/device.sh build/flex build/zcash-flex flex
```

Before there were two apps, a Flex run in the emulator whose link was dropped 145 times, and whose server was killed five times, gave the expected proof with the usual number of requests. So did a run on a real Flex that was unplugged twice, for 26 seconds and for 2 minutes 17 seconds, and whose server was killed once. The app stayed open on the battery, and the device was locked when it came back, even after the 26 seconds.

A build with a store takes the number of pages to keep in flash, and more flash than the 400 KB the SDK's linker script gives an app, which `FLASH` raises. The simulator takes the same number. With a store, 14 counter pages do better than 10 (see A store in the app's flash).

```bash
STORE=2048 sim/build.sh 8 69 14 32 && build/sim-8-69-14-32-store2048 data
```

```bash
FLASH=1024K app/build.sh flex PG_SLOTS=69 PG_SLOTS_POW2=128 PG_COUNTER_SLOTS=14 PG_STORE_SLOTS=2048
```

`FAST=1` builds the generated prover for speed where it is otherwise built for size, for 112 KB more flash. `CORE_OPT=s` builds the prover's Rust for speed one step earlier, for 70 KB (see The prover built for size or for speed). The fifth device run's build, which fits beside one other app on a Flex:

```bash
CORE_OPT=s FLASH=1024K app/build.sh flex PG_SLOTS=73 PG_SLOTS_POW2=128 PG_COUNTER_SLOTS=14 PG_STORE_SLOTS=1024
```

How much flash a Flex has free is one command, with the device on its dashboard and an approval on it:

```bash
venv/bin/python -m ledgerblue.getMemInfo --targetId 0x33300004
```

A build with `PROBE` set has one more command, which repeats one of the device's own costs: a page sealed, field multiplies, paged loads, a flash write, a system call. `host/probe.py` times each from the host, and `PROBE=1 host/device.sh` runs it before the prover. The number is how many flash pages the app sets aside for the writes.

```bash
app/build.sh flex PG_SLOTS=81 PG_SLOTS_POW2=128 PG_COUNTER_SLOTS=10 PROBE=4
```

## Results

### The key switch in the emulator

Measured with the Flex builds of the commands above, over HID.

| | Page requests | Emulator time |
|---|---|---|
| Pairing | None | 2 s |
| A key switch refused for another commitment, for none or for another fee | None | About 1 s |
| The proof, in three runs | 326,056, 325,915 and 325,798 | 282 s, 267 s and 271 s |
| The proof, once with the call in its present form | 326,125 | 393 s, with other work on the Mac |

The Zcash app and the demo's own check agree on 476 altered requests: 463 that both refuse, and 13 that both accept, such as another expiry height or anchor. Five other kinds of key switch reach the proof app with the right Bonsai key and SigHash: to someone else's address, with two JoinSplits, with one JoinSplit of five notes, with no fee, and with everything sent.

Working out the Bonsai public key is 1,024 one-time keys, or about 296,000 BLAKE2s blocks (worked out), and the Zcash app does it once each time it is opened.

### Calls that are refused

Measured in the emulator on 23 December, with the build with `STAGES=1` and a test app in the Zcash app's place (`caller/check.sh`).

| Call | Status |
|---|---|
| From an app that isn't allowed the path 32'/133', with a good tag | 6f06, the proof app can't derive the key either |
| With a wrong tag | 6f08 |
| With a good tag on another Bonsai public key | 6f09, after the key is worked out |

The first is the emulator's rule: in a call it applies the path permission of the app that the user opened, and not the proof app's. Ledger doesn't document which applies on a device, and none has been tried. The tag is what refuses such a caller under the other rule.

After each the caller finds 268 bytes that the proof app did not clear. They are the frame of the function that clears the rest, with the call's own key switch and tag and some addresses in it. No four bytes in a row are from the spending key, or from the secrets the Bonsai key is made of.

The Zcash app's own first call only checks that the proof app is there. With no proof app installed the Zcash app answered `6a82` to a key switch twice in a row, with no question on the screen, and went on working (measured in the emulator on 23 December). The emulator exits there, where a device's operating system throws `5114`, so the test threw it with the emulator's debugger.

### The two apps on a Flex

Measured on 22 and 23 December, over HID with Ledger's SDK as it is, and with the device's own key.

| | Time |
|---|---|
| Pairing, with the Bonsai key built and the user's tap | 52 seconds |
| A key switch refused for another commitment, for none and for another fee | 6, 6 and 2 seconds |
| The whole proof, from the tap on Start | 107 minutes 56 seconds, for 326,447 requests. The one-app run took 105 minutes 51 seconds |
| The same with the proof app built with `STAGES=1` | 58 minutes 11 seconds, for 73,239 requests (see The stages as an app) |

- In the first try the Zcash app closed 34 seconds into pairing. It handled none of the device's events while it built the Bonsai key, and a device most likely closes an app for that. The app now handles one every 16 leaves and before each note it checks, and the second try paired.
- The demo's chain accepted the transaction with that proof. The device did not lock during the proof, and the stack reached 6,800 of 7,124 bytes.
- The call from one app to the other works, and so does the change of USB stack with it.
- The device asks for its PIN again as one app hands over to the other: within about 2 seconds of the user signing in the Zcash app, in every try, and within about 5 seconds of "Hold to stop", in all three. Its own auto-lock is 2 minutes, and two of the stops came just after that one too. After the PIN the proof app carried on, except as below.
- After that PIN the USB link can go quiet: the device answers nothing, and the proof app still says "Waiting for your wallet". It did so in at least three of seven tries, each time as the PIN went in, before the run had started. A reset of the USB link from the host brought it back each time and kept the run, except once when the server gave up on the app's first answer after the reset, a 0x6901. The server now tries again on that answer, which no device has tested. The cause of the quiet link is not known. The build with `STAGES=1` has not had it, or the PIN, since it left USB to the operating system (below).
- The cause is not known. Three changes did not stop it: leaving USB up around the call, putting the lock off by 2 minutes at each handover, and waiting for the user's finger to leave the screen. Only the first is kept, because Ledger's Exchange app calls coin apps that way and it is less code. Two small test apps that made the same kind of call did not lock in the 8 seconds they waited.

**What Ledger's apps do differently** (read in their source on 23 December). Exchange and the coin apps leave USB to the operating system. An app with a stack of its own always restarts USB as it starts (`os_io_init`), and every app seen to go quiet had one: the paged build, the first build with `STAGES=1`, and a test app that was only locked and unlocked. Exchange has Bluetooth on, and so does the Ethereum app, where the proof app had it off and the Zcash app on. The two test apps that never asked for the PIN had it off. And Ledger's wallet waits three seconds before it talks to the called app. The build with `STAGES=1` and the host now do all three. In both tries since, on one Flex over HID, the device asked for no PIN, the link stayed up and the proof began by itself. Which of the three did it is not known. The paged build needs its own stack and is as it was.

### Flash

| Flex | Bytes | Free of 409,600 | Stack used |
|---|---|---|---|
| The Zcash app, 16,784 of it for the key switch | 295,638 | 113,962 | 13,180 of 21,332 bytes, up to the review, before it checked for the proof app |
| The proof app | 407,643 | 1,957 | 6,864 of 7,124 bytes, with the Zcash app's share |
| The proof app built with `STAGES=1` | 372,827 | 36,773 | 6,456 of 8,956 bytes, with the Zcash app's share. 6,520 on a Flex |

A first version was one app that also checked the key switch, with the Keystone firmware's own crate compiled and paged like the prover. That took 675,427 bytes: the prover is 358,050 as generated C, the crate was 248,284, and the review screens took about 20 KB of Ledger's SDK. The Zcash app already has most of what the checks need, so there they cost 16 KB. The prover alone leaves no room in the proof app for more than it has.

The limit is not only the installer's. The operating system's screen code finds pictures and texts only in an app's first 400 KB, so `FLASH` builds link the generated code last.

### The proof alone

Measured with the Nano S Plus and Flex builds in Speculos before the wallet's side was added, unless marked otherwise.

| | Nano S Plus | Flex |
|---|---|---|
| Proof | 59,606 bytes in one run, and orchard's verifier accepts it. The size varies by run | 59,414 bytes, the same |
| RAM | 34,404 bytes of statics (25,344 of them the cache's data pages) and a 6,548-byte stack region, of which the run used 6,064 | A 7,132-byte stack region, of which the run used 6,064 |
| Flash | 404,550 of 409,600 bytes | 404,051 of 409,600 bytes |
| Requests to the host | 306,064: 269,812 page swaps, 36,019 file reads and the rest setup | 324,839: 288,588 page swaps |
| Bytes moved | 72 MB to the device, 43 MB from it | 77 MB and 45 MB |
| USB reports of 64 bytes, computed from the message sizes | 2,229,890 | 2,368,254 |
| Prover memory | WebAssembly memory grows to 9.4 MB, 1 MB of it a stack region that is mostly unused. The host ends up holding 33,528 sealed pages | The same |
| Time on a device | Not measured | 105 minutes 51 seconds with Ledger's SDK as it is, and 87 minutes 38 seconds with a patched one, which is not in this change |

Stax and Apex apps build too, at 404,054 and 403,491 bytes, and have not been run. At the end of an emulator run over HID `host/serve.py` prints an estimate from the rates of the first device run.

### On a Ledger Flex

Thirteen full runs, all on one Flex (OS 1.7.2). The last is of the version here, and orchard's verifier accepts its proof. The twelve before it are of the version before 22 December, with an older copy of the prover, an older statement and a witness from a file, and each ended with the proof the device expected, byte for byte. The rest of this section and the ones after it give that version's times and counts, unless they say otherwise.

| Run | Build | Requests | Time |
|---|---|---|---|
| 19 to 20 December, over HID | `build/flex`: the hardware AES seal, the first step stream | 608,118 | 4 hours 58 minutes |
| 20 December, 14:03 | `build/flex-next`: the seal in the app, a USB interface of the app's own, half the requests | 312,232 | 92 minutes 30 seconds |
| 20 December, 15:51 | `build/flex-probe`: a faster seal, products returned in registers, `-O2` for three files, no empty answers | 314,598 | 86 minutes 15 seconds |
| 20 December, 18:08 | `build/flex-store1024`: a 256 KB store in the app's flash, one system call fewer for each packet in | 199,568 | 61 minutes 48 seconds |
| 20 December, 19:12 | `build/flex-s-store1024`: the prover's Rust at `s`, the store read in place, shorter word loads and stores | 196,159 | 56 minutes 22 seconds |
| 20 December, 20:11 | `build/flex-s-asm-store1024`: the 32-bit carry-less product in assembly | 196,159 | 53 minutes 9 seconds |
| 21 December, 11:52 | `build/flex-blake3-probe`: no store, the prover at `z`, the seal from the SDK's ChaCha20 and BLAKE3, a lock check for each request | 314,586 | 78 minutes 52 seconds |
| 21 December, 13:11, over HID | The same build, with ordinary APDUs | 314,586 | 107 minutes 49 seconds |
| 21 December, 15:10, over the SDK's WebUSB | `build/flex-trimmed`: small field operations kept out of paged memory, seven prover changes taken out | 325,529 | 106 minutes 19 seconds |
| 21 December, 16:58, over WebUSB with bulk endpoints | `build/flex-bulk`: the same, with the SDK patched | 325,529 | 85 minutes 43 seconds |
| 21 December, 18:27, over WebUSB with bulk endpoints | `build/flex-bulk-repeat`: the same, able to carry on after a lost link. Unplugged twice, and its server killed once | 325,529 | 89 minutes, about 3 of them unplugged or locked |
| 21 December, 21:43, over WebUSB with bulk endpoints | `build/flex-awake`: the same, with the progress screen, the app's own `send_request` and the wake-up call. Its first 20,000 requests were slowed on purpose (see Locking, as seen on the device) | 325,530 | 93 minutes 2 seconds, about 87 without the slowing (estimated) |
| 22 December, 13:52, over WebUSB with bulk endpoints | `build/flex-key-switch-bulk`: the version here, with the current prover and statement and the witness made on the device | 324,753 | 87 minutes 38 seconds |

The last run, by stage. The first stage includes making the witness. Packets into the device took 34.3 minutes at 1.44 ms each, the wait for its next request 43.8 minutes at 8.09 ms, and packets out 8.8 minutes. The stack went 6,064 bytes deep, the device did not lock, and the link did not drop.

| Stage | Requests | Minutes | Of them waiting |
|---|---|---|---|
| Witness made, key decoded | 12,437 | 3.0 | 1.6 |
| fp64 witness | 7,865 | 2.4 | 1.5 |
| Commit | 36,228 | 8.9 | 3.9 |
| Pallas reductions | 10,967 | 2.6 | 1.1 |
| Bit sumcheck | 26,560 | 6.5 | 3.0 |
| Opening | 228,795 | 63.8 | 32.5 |
| Encoding | 619 | 0.2 | 0.1 |

The second to the sixth went over the app's own USB interface, and so did the seventh. That interface is gone: see USB transport.

The split of the second to the fifth, as `host/serve.py` timed them:

| | Fifth run | Fourth run | Third run | Second run |
|---|---|---|---|---|
| Packets into the device | 18.9 minutes, 1.50 ms a packet | 19.3 minutes, 1.50 ms a packet | 37.1 minutes, 1.67 ms | 37.2 minutes, 1.62 ms |
| Waiting for the device's next request | 34.1 minutes, 10.43 ms a request | 39.1 minutes, 11.74 ms a request | 42.6 minutes, 8.12 ms | 48.6 minutes, 9.34 ms |
| Packets out of it | 3.3 minutes, 0.66 ms a packet | 3.3 minutes, 0.66 ms a packet | 6.4 minutes, 0.64 ms | 6.5 minutes, 0.65 ms |

The third run's six minutes all came off the wait, which is where its four changes went. A packet in cost more on average only because the two-byte answers, the cheapest packets, were gone. The fourth run's 24.5 minutes came mostly off the packets: the store kept 115,000 requests from being made. Its wait holds the flash writes, 124,079 of them, and still fell. The fifth run's 5 minutes 26 seconds came off the wait, which is where its three changes went: the device's own work between requests. It wrote flash 111,792 times. No run locked the device. The stack went 5,408 bytes deep in the third run, 5,520 in the fourth and 5,704 in the fifth. The sixth run changed one thing, the product in assembly, and took 3 minutes 12 seconds less, all of it wait: 30.9 minutes, at 9.45 ms a request. The BitZ reduction fell from 24.2 minutes to 22.1 and the ring switch from 12.8 to 12.1.

| Stage | Fifth run: requests | Minutes | Of them waiting | Fourth run: requests | Minutes | Of them waiting |
|---|---|---|---|---|---|---|
| Key decode, witness, Pallas reductions | 23,309 | 5.2 | 2.8 | 23,581 | 5.6 | 3.3 |
| Commit | 21,684 | 4.5 | 2.5 | 18,248 | 4.8 | 2.8 |
| Bit sumcheck | 15,558 | 4.2 | 2.3 | 16,635 | 5.1 | 3.2 |
| Opening: BitZ reduction | 69,083 | 24.2 | 16.3 | 71,949 | 26.3 | 18.0 |
| Opening: masked binary claim | 12,782 | 3.0 | 1.5 | 13,378 | 3.3 | 1.7 |
| Opening: ring switch | 48,871 | 12.8 | 6.7 | 49,420 | 13.3 | 7.3 |
| Opening: BEEP proof | 3,288 | 2.1 | 1.7 | 4,688 | 3.1 | 2.6 |
| fp64 opening, encoding | 522 | 0.1 | 0.1 | 548 | 0.1 | 0.1 |

The seventh run has neither of the parts that are hardest to defend, a store of unsealed pages and a seal of our own. It took 7 minutes 23 seconds less than the third for the same requests. Packets into the device took 33.1 minutes at 1.49 ms each, the wait 39.0 minutes at 7.45 ms a request, and packets out 6.5 minutes. One system call fewer for each packet, the shorter word loads and the product in assembly, all later than the third run, more than paid for the dearer seal and the lock check. The stack went 6,648 bytes deep of 7,200.

The sixth run is 6 minutes 51 seconds inside one hour. The wait is 58 percent of it, and most of that is the prover's own work, which no change to paging or USB reaches. See The prover built for size or for speed.

The second run in more detail. On 20 December the Flex ran the build in `build/flex-next` over the app's own USB interface, with 64-byte receives and 192-byte sends, and found the proof it expected, byte for byte. The run took 92 minutes 30 seconds for 312,232 requests. The device did not lock, and its stack went 5,348 bytes deep.

`host/serve.py` times each exchange from the host's side:

| | Time | Rate |
|---|---|---|
| Packets into the device | 37.2 minutes | 1.62 ms for each 64-byte packet |
| Waiting for the device's next request | 48.6 minutes | 9.34 ms a request |
| Packets out of it | 6.5 minutes | 0.65 ms a packet |

The wait is everything the device does between two requests: the prover's own work, sealing the page it sends and opening the page it got, and its side of the USB exchange. How that divides is not measured. The run's own table bounds it. A wait in which the device opens one page and seals none took 4.50 ms on average after a swap (33,435 times) and 11.91 ms after a plain fetch (85,099 times, 17 minutes in all). The seal's work is the same in both, so the difference is the prover's own work, and there it is the larger part.

| Stage | Requests | Minutes | Of them waiting |
|---|---|---|---|
| Key decode, witness, Pallas reductions | 30,069 | 7.3 | 3.7 |
| Commit | 35,163 | 8.7 | 3.7 |
| Bit sumcheck | 26,273 | 7.8 | 4.1 |
| Opening: BitZ reduction | 111,935 | 38.1 | 21.9 |
| Opening: masked binary claim | 19,284 | 4.9 | 2.1 |
| Opening: ring switch | 57,742 | 16.5 | 8.4 |
| Opening: BEEP proof | 29,304 | 8.8 | 4.4 |
| fp64 opening, encoding | 868 | 0.2 | 0.1 |

The device's own costs, timed on the same Flex on 20 December with a `PROBE` build and `host/probe.py`. Each is a command that repeats the cost, less the time of an empty command:

| | Time |
|---|---|
| Seal one 256-byte page with the app's own ChaCha20-Poly1305, which the 86-minute run used | 0.222 ms |
| The same with the seal written for size, which the 92-minute run used | 0.667 ms |
| Seal one page with the SDK's ChaCha20 and keyed BLAKE3, the seal now, timed on 21 December | 0.420 ms |
| The SDK's ChaCha20 over one page | 0.136 ms |
| The SDK's keyed BLAKE3 of one page and its nonce | 0.227 ms |
| The operating system's BLAKE2b of a key, one page and its nonce | 0.621 ms |
| The operating system's HMAC-SHA256 of one page and its nonce | 3.011 ms |
| A field multiply | 0.0245 ms |
| A field multiply of zero by zero | 0.0246 ms |
| A multiply of two words into two, in a loop | 0.00014 ms |
| A multiply of two words into one, in the same loop | 0.00018 ms |
| A word loaded from paged memory that is in the cache | 0.00059 ms |
| The same with the shorter word load (see Less work for each access and each packet) | 0.00042 ms |
| Copy 256 bytes out of flash | 0.032 ms |
| A system call that does nothing | 0.177 ms |
| Write a 512-byte flash page, or half of one | 2.6 ms |
| A field multiply on the chip's multiplier (`cx_bn_gf2_n_mul`) | 1.56 ms |

What they say about the 92-minute run, by multiplying them with the simulator's counts, so these are estimates:

- Its 379,000 seals were about 4 minutes, and are about 1.4 with the faster seal.
- Its 21.8 million field multiplies were about 9 minutes. A product is about 1,260 instructions, 144 of them long multiplies. A long multiply costs this core no more than a short one, and a product of zeros takes as long as any other, so the multiply's time does not follow its operands here.
- Its paged accesses were about 8 to 10 minutes, at 0.84 to 1.00 billion of them.
- A packet into the device takes four system calls (read from the SDK's source), so 0.71 ms of its 1.62 ms, or about 16 of the 37 minutes of packets in.
- A flash write costs a quarter of what fetching a page from the host does, and a read from flash almost nothing. That is what the store in the app's flash is built on.

The first device run was over HID, with an earlier build. The same Flex ran the whole prover and found the proof it expected, byte for byte. The run took 4 hours 58 minutes for 608,118 requests, and the device did not lock. It used an earlier build: the hardware AES seal, the first step stream, and none of the changes under Fewer passes over paged memory.

`host/serve.py` times each exchange from the host's side. Where the time went:

| | Time | Rate |
|---|---|---|
| Reports into the device | 84 minutes | 1.86 ms for each 64-byte report |
| Reports out of it | 39 minutes | 2.18 ms a report |
| Sealing and opening pages with the AES | 109 minutes | 9.2 ms a page |
| The exchanges themselves | 49 minutes | 4.8 ms a request |
| The prover's own work | 16 minutes | |

The first two rows are measured. The other three split the 174 minutes the host spent waiting for the device, by two kinds of exchange in the run's own table. Between a page going out and the request for the next page in, the device has nothing to seal, open or work out, and that wait was 4.83 ms. Between one page going out and the next going out it seals one page, and that wait was 14.01 ms. The prover's own work is what is left over.

Two cautions about that split. The 4.83 ms includes the first report of the device's reply, about 2.2 ms, so it is not all turnaround that a different protocol could remove. And the 16 minutes is a remainder: an error of 1 ms in the AES figure moves it by about 12 minutes.

| Stage | Requests | Minutes |
|---|---|---|
| Key decode, witness, Pallas reductions | 62,347 | 25 |
| Commit | 63,438 | 33 |
| Bit sumcheck | 43,708 | 21 |
| Opening: BitZ reduction | 264,786 | 141 |
| Opening: masked binary claim | 29,278 | 14 |
| Opening: ring switch | 82,610 | 31 |
| Opening: BEEP proof | 59,168 | 31 |
| fp64 opening, encoding | 1,203 | 1 |

A HID report takes about two USB frames of a millisecond each. That fits a device that needs a little over a millisecond for each packet and then waits for the host's next poll, which HID allows once a millisecond. A bulk endpoint has no such poll.

Locking, as seen on the device:

- The auto-lock stopped the first runs after two minutes. The SDK's wake-up call (`UX_WAKE_UP`) does not hold it off. `BOLOS_UX_DELAY_LOCK` does: the finished run went its 4 hours 58 minutes without a lock.
- A run that was locked for almost three minutes carried on when the device was unlocked.
- One run went silent after a lock and an unlock, with the app still open. A USB reset from the host brought it back. The cause is not known. It happened again on 20 December, in the second of two lock and unlock cycles that day, and the reset cleared it again.
- The builds up to the 92-minute run put the lock off 30 seconds at a time, and only while requests come. When the host stops, the device locks 30 seconds later. Both locks on 20 December came that way, between one timed test and the next. The 92-minute run that followed was not locked once. The app now puts the lock off 2 minutes at a time, and the 86-minute run with that was not locked either.
- The first try at a full run with the progress screen and `send_request` stopped on 21 December after 40 minutes, at request 161,411. The Flex dropped off USB 31 seconds later and was found locked, with the app closed. It is set to lock after 2 minutes and to power off after 5. The next run added only the wake-up call, a readout of those settings and a delay on the host for the first 20,000 requests, so that 40 minutes and request 161,411 came at different times. It passed both and finished. That fits the power-off timer, whose ticks `send_request` lets through and the SDK's send mostly drops. It is one run against one, though, and why the timer would take 40 minutes and not 5 is not known.

### USB transport

A HID report took about 2 ms on the Flex for each 64 bytes, and reports are the largest part of a run over HID. The host may offer or ask for a report only once a millisecond, and the secure element and the USB chip make one exchange for every report.

The first five device runs of 20 December and the first of 21 December moved a run's traffic to a USB interface of the app's own, with two bulk endpoints and messages that were not APDUs. It is gone. Ledger's rules make APDUs the only way into an app, and its messages did not pass the SDK's lock check until the app made one itself.

The app now takes ordinary APDUs over HID or over the SDK's WebUSB interface. As the SDK has it, WebUSB is no faster. The SDK declares its endpoints as interrupt endpoints that are polled once a millisecond, as HID's are, and in the first two minutes of a run on the Flex it made 7,848 requests where HID made 7,854. The SDK's smart card interface (CCID) does have bulk endpoints, but takes short APDUs only, and a sealed page does not fit one.

The same build, timed on the Flex on 21 December both ways:

| | The app's own interface | HID |
|---|---|---|
| Into the device | 33.1 minutes, 1.49 ms a packet | 42.5 minutes, 1.85 ms a report |
| Waiting for the device's next request | 39.0 minutes, 7.45 ms a request | 42.6 minutes, 8.12 ms a request |
| Out of it | 6.5 minutes, 0.65 ms a packet | 22.4 minutes, 2.24 ms a report |
| Whole run | 78 minutes 52 seconds | 107 minutes 49 seconds |

What the app's own interface showed about bulk endpoints on the Flex, each timed for the first 90 seconds of a run on 20 December:

| | Requests in 90 s | A packet into the device | A packet out of it |
|---|---|---|---|
| Bulk, 64 bytes a send | 7,536 | 1.49 ms | 1.60 ms |
| Bulk, 192 bytes a send, which the chip splits | 8,354 | 1.46 ms | 0.63 ms |

- The USB chip hands the app one packet at a time, however many bytes it asks for.
- A send of 255 bytes failed 33 seconds in.
- A small app that only times USB found no faster way in (21 December, over raw bulk endpoints). A packet into the device took 1.74 ms with one endpoint, and the same with two or three open at once. The operating system refuses two of the USB chip's commands in one call, with status -24. An isochronous endpoint of 64 bytes took the device off USB and closed the app. A page's 281 bytes and the request for it took 10.2 ms, before any work on them.
- Answering a swap while the page it hands over was still arriving gained nothing. The secure element takes one packet at a time, whichever way it is going.

So most of the difference between the two runs is in the SDK's hands, and an app cannot make it up on its own. A patch to the SDK that does is kept as a separate change on top of this one. The runs marked as over bulk endpoints used it.

The emulator serves HID. WebUSB is the same reports on endpoint 3 and not 2, and `host/speculos_webusb.py` moves them there. The Flex build gives the expected proof that way:

```bash
WEBUSB=1 host/speculos.sh flex
```

### A store in the app's flash

Built on 20 December, and run on the Flex that evening with 256 KB: 61 minutes 48 seconds, against 86 minutes 15 seconds without (see On a Ledger Flex). The device counted the same 124,079 flash writes and 199,568 requests as the emulator. The other figures here are from the simulator or the emulator unless they say measured.

A page that crosses USB costs a seal, five packets and a wait. The Flex's own timings (see On a Ledger Flex) put a flash write at 2.6 ms and a read of 256 bytes from flash at 0.03 ms. So a build with `PG_STORE_SLOTS` keeps that many pages in the app's flash, inside the secure element:

- A changed page that leaves RAM goes to the store and not to the host. Its slot is its page number modulo the number of slots, and a one-byte tag for each slot in RAM says which page is there.
- Only the page it pushes out of that slot is sealed and sent to the host. A page's version counter now moves when it is sealed, not when it is first written.
- A page wanted again is read from the store if it is there, with no request. A load reads it where it lies in flash, and it is copied back into RAM only when it is written. Reading in place took the simulator's round trips from 159,314 to 156,917 and its flash writes from 120,269 to 110,076 with a 256 KB store.
- A flash page is 512 bytes and holds two slots. When a page is written and its neighbour is in RAM and changed, both go in the one flash write. That took the writes from 143,648 to 118,140 with a 256 KB store.
- The tags take RAM that data pages had, a page for each 256 slots. The counter pages are used differently too, away from the fetch they used to follow, and 14 of them do better than 10.

In the simulator, with the Flex's RAM:

| Store | RAM pages, data and counters | Pages fetched from the host | Pages sent to it | Counter round trips | Flash writes | All round trips |
|---|---|---|---|---|---|---|
| None | 81 and 10 | 217,289 | 140,649 | 6,504 | | 270,822 |
| 256 KB | 73 and 14 | 112,122 | 71,721 | 3,840 | 120,269 | 159,314 |
| 512 KB | 69 and 14 | 84,535 | 56,195 | 3,346 | 113,885 | 127,073 |
| 1 MB | 61 and 14 | 67,439 | 44,208 | 2,131 | 119,410 | 105,506 |

As Flex apps in the emulator, over the app's own USB interface of the time. Each gave the expected proof:

| Store | App size | Requests | To the device | From it | USB packets |
|---|---|---|---|---|---|
| None | 402,531 bytes | 314,598 | 73.0 MB | 44.3 MB | 2,246,558 |
| 256 KB | 666,211 | 199,568 | 42.5 MB | 22.5 MB | 1,272,166 |
| 512 KB | 928,355 | 168,895 | 34.8 MB | 17.7 MB | 1,036,927 |
| 1 MB | 1,452,643 | 144,279 | 29.4 MB | 13.9 MB | 861,447 |

What it should save was an estimate before the run. At 9.7 ms a page fetched and 3.5 ms a page sent (worked out from the 92-minute run's rates), 10 ms a counter round trip (a guess) and the measured 2.6 ms a flash write, the paging of a run came to 44 minutes with no store, 28 with 256 KB, 22 with 512 KB and 19 with 1 MB. The 256 KB run saved 24.5 minutes where that said 16, with the leaner USB loop in the same build.

What the device session of 20 December found:

- **A Flex installs an app over 400 KB.** The SDK's linker script stops an app at 400 KB, and `FLASH` raises that in the build. The Flex took the 666,211-byte build like any other.
- **This Flex has room for about 750 KB.** With the 406,627-byte build and one other app on it, it reported 359,424 bytes free, 687,616 in apps and 522,752 in the system (`getMemInfo`). So the 512 KB and 1 MB stores do not fit beside the other app, and without it there is about 1 MB.

What is not known:

- **What the flash stands.** A run makes about 120,000 flash writes. They spread over the store's flash pages, about 230 writes a page with 256 KB and 60 with 1 MB, but the busiest page gets 1,198 to 1,562. No endurance figure for the Flex's chip was found. The proof is made once for a wallet, not for each transaction.

Which page goes where follows from the order in which pages are touched and from nothing else, and `sim/check.sh` shows that order is the same under different secrets. So the store tells the host nothing new.

Pages in the store are the prover's memory as it is, not sealed, and they outlive a loss of power. The app clears the store when a run ends or fails and when the app starts. A device that loses power mid-run and is never opened again keeps them in its secure element.

### Where the requests went

Requests by stage in Speculos, in thousands.

| Stage | First version | Device walks | Host walks | Now |
|---|---|---|---|---|
| Key decode, witness, Pallas reductions | 528 | 62 | 62 | 30 |
| Commit | 196 | 53 | 53 | 31 |
| Bit sumcheck | 217 | 42 | 42 | 27 |
| Opening: BitZ reduction | 572 | 260 | 261 | 110 |
| Opening: masked binary claim | 73 | 29 | 29 | 19 |
| Opening: ring switch | 1,654 | 159 | 81 | 57 |
| Opening: BEEP proof | 298 | 48 | 48 | 16 |
| All | 3,543 | 654 | 576 | 292 |

The first version had 128-byte pages and a 16 KB cache. Late in this work the prover took 1,293 thousand requests with 128-byte pages and a 20 KB cache. Going to 256-byte pages brought that to 670 thousand, and reporting freed buffers to 654 thousand. Moving the ring switch's walks to the host brought it to 576 thousand. The step stream, the zeroed tables and the changes under Fewer passes over paged memory brought it to 307 thousand, and three more data pages from one-byte counters to 292 thousand. The changes of 20 December for speed left it at 293 thousand. The last column's rows leave out 2 thousand requests for the fp64 opening and the end of the run.

## Page requests and secrets

The host sees which page the device asks for and when. `sim/trace.sh` runs the prover with the verifier's challenges held fixed, under three blinding seeds and three spending keys. For each stage it compares the order of the pages touched and of the buffers freed, and the work between touches, which is what timing would show.

Every stage now agrees across all five runs. The first version differed in ten of seventeen stages.

The check runs on the prover as a device build gets it: the same Rust level and the same size pass, `z` unless `CORE_OPT` says otherwise. Run it with the device build's `CORE_OPT`. What a compiler makes of a choice between two values differs by level, so a clean table at one level says nothing about another.

Until 20 December the check ran on the simulator's build, at level 3, and was clean there, while every device build was at `z` or `s`. At those levels the BitZ stage differed. Two choices in `pcs/bitz`, both in code the port had unchanged, had become a branch or a read from one of two addresses: the last step of `Canonical::double`, and the sign of a coefficient in `pallas_bridge`. Each follows a value the verifier has too, a pad weight or a column the proof announces, so neither told the host a secret. But the check cannot tell such a difference from a real one, and one could have hidden behind them. Both are now free of branches, and the table is clean at `z` and at `s`. The proof and the page requests did not change, and the run makes 1.2 million more paged accesses of 668 million. The device runs so far were of builds without these two changes.

The check starts where the prover has its witness. The app's own code makes it before that, with no branch or address that depends on a secret, and it hands the values over front to back. With two different seeds in the emulator, the proof app sent the same first 97,769 requests but for the sealed bytes: the same pages, sizes and file offsets. That takes in the whole witness and every stage up to the opening, where the verifier's challenges pick the rows to open. The mixer's seed, which is public and drawn for each run, can change the order earlier, and did in an earlier build.

This is a test, not a proof. It covers the inputs it was run with. Two things it holds fixed are public in a real run: the challenges, and the seed of the BEEP mixer, which the proof publishes.

The checks of a key switch are not paged. An earlier version ran the firmware's crate in paged memory, and its page requests followed the viewing key: 400 wallets given one request sent 400 different sequences (in the simulator). In the Zcash app the same checks read only the device's own memory, and the host sees their answer and how long they took.

The Zcash app still asks "Pair with this wallet?" before a key switch, and derives nothing until the user agrees. Whether a key switch passes its checks already tells the wallet if the notes in it are the account's. A wallet that is agreed to may see the viewing key anyway: pairing sends it.

## What the staged prover shows its host

The build with `STAGES=1` has no pages (see The stages as an app). Its host sees the calls `prove.c` makes and the time between them: the request for the hash circuit's weights, each read of the schedule and of what the host keeps, each record handed over, the proof's bytes, and a call at each pass. `hinoki-probe view` checks that none of that follows a secret, as `sim/trace.sh` does for the paged prover. `sim/check.sh` runs it.

The check builds the stages a second time for this machine, with a transcript that ignores the prover's messages, so every run draws the same challenges. It runs that build five times: with one key and set of seeds, with two other sets of secret seeds, and with two other spending keys. The public inputs stay the same, and so does the mixer's seed, which the proof carries.

| Compared | Result (measured, 23 December) |
| --- | --- |
| The calls of each stage: which, in what order, and their streams, offsets and lengths | The same in all five runs, in all nine stages |
| The work of each stage: the branches the C took between calls, in order | The same in all five runs, in all nine stages |
| The records the host keeps, 16 bytes at a time: 2,259 values in a run's 891 records | 975 the same in every run, 1,224 in the run's own proof, 60 in a straight line with a value of the proof |
| The tags on the records | All 4,455 are the keyed hash of the record under the run's key |
| The proofs | Five different ones, of 59,510 bytes |

The 60 are the weights of the BitZ layers' masks, which a verifier works out from the proof and the challenges. For each, the check finds a place in the proof and two values of the binary field, the same in all five runs, such that the record is the first value times the proof's 16 bytes there, plus the second. With a wrong key for the tags the check fails on every record.

Its first run found the work of two stages differing, BitZ and the ring switch. The arithmetic of the BitZ leaves branched on values the proof announces: the masked columns, folds and quotients, in the sign of a coefficient, in the reductions modulo the three primes, and in the power of the generator. None is a pad, so no secret showed. But the check cannot tell such a branch from one on a secret, as in the paged prover (see Page requests and secrets), so these are free of branches now (`prime_reduce` in `app/src/bitz_checks.c`, `gf_power_steady`). The proof's bytes did not change, and the default build is the same file as before. BitZ makes 0.5% more products in the binary field and the ring switch 0.3% (counted on this machine). The two device runs were of the build before this change.

This is a test, not a proof, and it covers these five runs.

- **It runs the C, not the device's binary, and counts branches, not addresses.** The next section does both for the binary.
- **The operating system's calls are stand-ins here**: BLAKE2b, the multiplications on the curve and the inverses modulo a prime. On a device they take secrets, and how long they take is the operating system's.
- **The session's last report is not in it**: the result, the stack's depth and the number of requests, which `app/src/prove_session.c` sends on a device. All three follow the branches taken.
- **With the real transcript the challenges follow the proof**, and so do the calls and the work: which rows the opening reads, and how long a proof of work takes.

### The same check on the device's binary

`hinoki-probe binary app/build/flex` runs the ARM code of a `STAGES=1` build on this machine, one instruction at a time (`probe/src/arm.rs`), and compares the same five runs. It compares every branch, every condition, every address read or written and the operands of every division, in order, for each instruction and stage. A sixth run takes the real transcript. Its proof has to be the C's byte for byte, which shows that the instructions are run right. It also follows the key and the secret seeds through the registers and the memory, and lists each instruction that branches on, divides by or addresses memory with a value made from them. What the device has sent stops counting as secret there.

The app runs at another address than it is linked at, as on a device. The emulator runs it where it is linked, so a table's address that did not go through the SDK's `PIC` works there and points nowhere on a device. Here such a read stops the run, and so does an access that is not aligned. With `PIC` taken out of `hash_bits.c` it stops in the first pass.

It takes 10 to 13 minutes, so `sim/check.sh` does not run it. A number after the directory stops it after that many passes: 5 take half a minute.

| Stage | Instructions | Other secret seeds, other spending keys |
| --- | ---: | --- |
| Commitment | 10,801 million | The same |
| Pallas gates | 236 million | The same |
| Bit sumcheck | 3,750 million | The same |
| BitZ | 50,930 million | Addresses differ with what the proof announces |
| Hash circuit | 3,668 million | The same |
| Its weights | 1,851 million | The same |
| Ring switch | 5,969 million | Addresses differ with what the proof announces |
| Trace packing | 253 million | The same |
| Opening of the commitment | 12,820 million | The same |

- **No table index, no division and, but for the next point, no branch follows a secret** (measured on the Flex build, 23 December). The addresses that differ in BitZ and the ring switch are in `bridge_term`, `bitz_leaf_image` and `gf_power`. They pick a power or a sign by the masked columns, folds and quotients, which are in the proof. In `bridge_term` the C has a mask there, and the compiler made a choice between two addresses of it. On a secret that would have been a leak that the C does not show.
- **Twelve branches take a value made from a secret, and all are the outcome of a check.** Eleven stop the run when something failed, or draw other seeds, about once in 2^52 runs. The twelfth is in `memcmp`, which compares BitZ's quotient with what it has to give and the opening's second root with the one that was sent. In a run that goes on both are equal, so it always reads to the end. The one address the check lists is there too. `memcmp` keeps its place and its result in one register, so the place counts as secret after the first byte, though it only moves on by one while the bytes are equal. A record's tag from the host is compared in constant time.
- **The compiler made instructions under a condition of the C's masks**, 222 that follow a secret. They only compute in registers, and each keeps its place in the code. Whether one that is skipped takes exactly the time of one that runs is not in what Arm publishes on this core, as far as we found.
- **The check can fail.** With a branch on a secret put back into `field.c` and a table read by a digit of ask into `witness.c`, both show in the comparison and in the list.

The Flex's chip is an ST33K1M5 by Ledger's shop page, and the SDK builds for a Cortex-M35P. Division on that family stops early for small numbers, so its operands are compared. A long multiplication timed no slower than a short one on the Flex (see Ideas tried and dropped), but nothing we found says that its time never depends on the operands, and 86 of them take a secret. On a Nano X's Cortex-M3 it does depend on them.

What it leaves out: the operating system's calls, which are stand-ins here too, `app/src/prove_session.c` with its screens and USB, the key's derivation, the time an instruction really takes, and the power it draws.

### A host that lies

`hinoki-probe view` has an honest host. Two more checks cover the rest of what a host can do to `prove.c`, and neither is in `sim/check.sh`, because they take longer.

`hinoki-probe same <count> <processes>` compares `prove.c` with the prover byte for byte, each key with its own nine seeds, where `stages` runs two keys. It adds twelve keys and inputs of one repeated byte. The proof has to be the prover's own and the verifier has to accept it.

`hinoki-probe upstream <count> <processes>` is `same` against halo2's own device prover, as orchard ships it at the revision in `probe/Cargo.toml`, with none of this repository's changes to the prover (see Changes to the prover). That prover synthesizes its witness from the circuit, where the app works its own out. It also hashes each seed it draws under a key made from that witness. The check makes the same seeds from the app's witness and gives them to `prove.c`. The two proofs are then the same bytes only if the app's witness is the circuit's, cell for cell, and `prove.c` uses each seed for what halo2 uses it for.

`hinoki-probe hostile <processes>` runs `prove.c` on a host that answers wrongly. For each of the seven streams it takes ten of the run's reads, from the first to the last, and answers each in ten ways: one flipped bit in three places, zeros, a refusal, a short answer, another read's answer, the answer before again, two answers in the other order, and the answer of a run with other seeds. It also refuses the request for the weights, the proof's bytes, a pass, and a write of each kind of record. Every run has to stop, and what it sent before it stopped has to be the start of what the honest run sends: the proof's bytes, the records and the request. The proof's bytes count where they were sent, so a pass that failed must have sent none of what it wrote. A run may read on before it stops in the four places where a reader looks at its failures at the end of a pass (the projection stage's three reads and the opening's read of the masks' weights). The check also fails if the honest run hands a record over twice, since the host would then hold two answers that pass, or if `prove.c` leaves anything in its memory when it returns.

`sim/hostile.sh` runs the same with the app's C built with the address and undefined behavior sanitizers. `sim/fuzz.sh <seconds>` fuzzes the code that reads a host's bytes before any check of them has passed: the projection stage, with its reader of the schedule and of the weights, and the read of a record (`probe/fuzz/host_data.c`, with libFuzzer and the same sanitizers).

The first run of `hostile`, on 23 December, found three places where the device went on with a host's answer before it had checked it. All three are fixed, and the proof's bytes did not change.

- **The BitZ stage worked out records from a read that had failed.** `finish` only noted a failed read of a layer's or a round's record, and went on to hand the host the masks' weights, made from the buffer the read should have filled. After a first failed read that buffer is stack memory nobody set. Now the stage stops there, and `host_record_get` leaves zeros when it fails.
- **The opening sent folds over weights that were lost.** A mask's weight that did not come back counted as zero, and the folds were sent before anyone looked. Now the batch's grind and each fold look first.
- **The reader of the schedule took any wire's number.** The weight check indexes a table by a wire's upper bits, so a corrupt schedule read up to 16 MB outside it before the schedule's hash was checked. The sanitizer found it. Now `steps_next` fails on a wire or a slot the circuit does not have.

| Check | Result (measured on the Mac, 23 December) |
| --- | --- |
| `hinoki-probe same 320` | 332 of 332 proofs are the prover's own bytes, and accepted |
| `hinoki-probe upstream 320` | 332 of 332 proofs are the bytes of halo2's own device prover, and accepted. 7 minutes 31 seconds on seven processes |
| `hinoki-probe hostile` | 707 runs: 585 stopped having made only the honest run's calls, 122 read on and sent nothing else, none went on to its end, and none sent a failed pass's proof bytes |
| `hostile` on the code that sent a failed pass's proof bytes | 276 of 707 fail |
| `sim/hostile.sh` | The same 707 outcomes and no fault, in 11 minutes 35 seconds on seven processes |
| `sim/fuzz.sh 420` with four processes | 8,800 inputs, no fault. On the reader before its fix it finds the read outside the table within a minute |
| `hostile` on the code before the three fixes, a third of its runs | 81 of 236 fail |
| `same` with one mask used for two values of the ring switch | 0 of 16 proofs are the prover's bytes |
| `upstream` with that mask used twice | 0 of 14 proofs are halo2's bytes |
| `hostile` with a record's tag left unchecked, a sixth of its runs | 42 of 118 fail |

These are tests on this machine's build of the C, with the same limits as `view` above. `hostile` twists one call at a time, at ten places a stream, so a fault that needs two wrong answers, or one at a place between those, would not show.

### A host that lies to the device's binary

`host/lies.py <run folder>` lies to the Flex's own binary in the emulator, through the app's session (`app/src/prove_session.c`), which the checks above do not build. The folder is one that `STAGES=1 host/speculos.sh` left, with the wallet's pairing request and its key switch. For each case the script starts an emulator with the same seed phrase and the same random numbers (`--deterministic-rng`), replays those two requests, and serves the proof app as `host/stages.py` does but for one answer. Two runs with an honest host are then the same requests byte for byte, which the script checks first.

Each case answers one request wrongly. For each of the seven streams it takes the first, the middle and the last read, and gives a flipped bit, the last other answer to a read of that stream and length where there is one, and at the middle read zeros. It answers a read a byte short, a byte long and with nothing. It answers with a byte where the app wants none: for the proof's bytes, a pass, the request for the weights and a write of each kind of record. And it sends the right answer in a command that is not an answer: a start, another instruction, another class, no length and a wrong length. One more case asks three times for a request again, which has to come back byte for byte and leave the run as it was.

Every other case has to stop the run, and what the app sent before it stopped has to be the start of what the honest run sends, as for `hostile`. No proof bytes may follow the run's last pass request, unless the lie was the answer to proof bytes.

The first run of this check, on the build before the guards against a skipped instruction, showed a failed pass's proof bytes leaving. `prove.c` handed over what a pass wrote before it looked at the pass's result, so 23 of the 74 lies got up to 528 bytes that way. They were the honest run's next bytes in every case. `prove.c` now looks first, and the same lies get none.

| Check | Result (in the emulator on the Mac, 23 December) |
| --- | --- |
| `host/lies.py build/run-flex --jobs 14` | Two honest runs are the same 73,275 requests. 74 lies, and none got anything but the start of the honest run: 64 stopped the run having made only the honest run's requests, six of them while it worked out the Bonsai key, 9 read on and stopped, and the repeats left the run as it was. 6,456 bytes of stack at most. 18 minutes on 14 emulators |
| `lies.py`'s runs on a build with a record's tag left unchecked: an honest host, and a flipped bit in a round record and in a layer record | The honest run is the real build's. Both lies run on to the end as another proof, and the check fails them |

The emulator runs the app's own machine code, so this covers the device's compiler and stack. It has the emulator's operating system, random numbers and transport, not the device's. It is one key, one wallet request and one set of seeds, with one wrong answer a run.

### The run's seeds

A run draws nine seeds of 32 bytes from the device's generator, in one call. `prove_seeds` then replaces each of the eight secret ones with the BLAKE3 hash of its number and its draw, under a key derived from the run's input: the spending key, the Bonsai public key and the SigHash.

The reason is the mixer's seed, which the proof carries. A generator that gave the same bytes for every seed would publish the seeds of the masks with it, and the masks hide the witness. Hashed, the secret seeds differ from the mixer's and from each other, and a run with another key, public key or message gets others. With a generator that works they are as random as before.

halo2's device prover hashes its seeds the same way (`device_seed` in its `hinoki/lowmem/mod.rs`). Two things differ here.

- **The key of the hash.** halo2 makes it from the 6,994 cells of the witness, a column after the other. The app makes the cells in the order the prover reads them and has no room to sort them, so it hashes what they follow from.
- **The mixer's seed stays as drawn.** halo2 hashes it too. Here nothing made from the spending key leaves the device outside the proof's masked values, and a seed that is public gains nothing from the hash.

A generator that repeats itself now makes a run repeat: the same input gives the same seeds and the same proof. That is safe as long as a run with the same seeds can only send the start of the same transcript, whatever its host answers, which is what `hostile` checks. The hash protects nothing if the spending key can be guessed.

`hinoki-probe upstream` checks `prove_seeds` against the same hash made with the `blake3` crate, on a generator that gives the same 32 bytes for all nine: the secret seeds are those hashes and the mixer's is as drawn. With one seed left unhashed the check fails. On a Flex the function is 208 bytes of flash and 11 BLAKE3 compressions, about a millisecond at the 84 microseconds measured for one (estimated). A build with it links for the Flex and has not run in the emulator or on a device.

## The witness

The prover reads 6,994 values: bits, nibbles, words and curve coordinates that all follow from the spending key. halo2 makes them by running the circuit, which as WebAssembly takes twice the flash an app may have, and whose table lookups by secret digits would show in the page requests. `app/src/witness.c` works them out directly instead:

- It hashes the spending key for ask, nk and rivk, and divides each hash by its modulus a bit at a time, always 512 steps. The quotient, the remainder and the carries that check them are the first values.
- ak is ask times orchard's generator, four bits of ask at a time. The operating system does each multiplication, 128 in all, and the points on the way are the values the circuit wants. The rest is one modular inverse.
- `app/src/order.h` is the order the prover reads them in, as 450 bytes of steps. `app/order.py` writes it from the order the key itself gives, and stops on a cell it does not know.

It took 20.7 seconds on the Flex for each of three keys (measured, with the same C in an earlier build), and 2.5 KB of flash.

`hinoki-probe witness 300` runs the same C on the build machine, with the operating system's calls done by orchard's own libraries, and checks that orchard's statement holds for the witness of 300 spending keys, and that the keys the app derives are orchard's. `sim/check.sh` runs it, and checks that `order.h` is what `app/order.py` writes.

## The host's weights

The ring switch folds the witness against a weight for each of the circuit's 163,325 slots. A slot's weight is the weight of the gate that writes it plus the weight of every expression it appears in, and the circuit's 187,031 derived wires pass their own weights down the same way. The weights depend on the schedule and on three public challenges, and on nothing secret.

`host/weights.c` works them out with one reverse walk of the step stream. The app sends the challenges in a `REQUEST_WEIGHTS` message, and reads the answer back as two files: the slots' weights, then the derived wires', 16 bytes each.

The device can't take them on trust. Its next messages are sums of weights times witness bits, so a host that chose the weights could read the witness out of the proof. For a made-up example, a weight of 1 on one slot and 0 on the rest turns a sum into that slot's bits.

So the device checks them before it uses them for anything that leaves it. Each weight is defined by one linear equation. The device multiplies every equation by a secret random number and adds them up, and the total has to be zero. That takes one forward read of the step stream and no table of wires:

- The number for wire `n` is entry `n` of the equality table of a secret point of 19 coordinates. It is a product of three entries from small tables, and a 64-entry accumulator brings the cost to about one field multiply for each wire an expression names.
- Wrong weights pass with a chance of at most 19 in 2^128.
- The slot weights are read once for each pass of the stage. The first read gives a digest, the same random sum over the slot weights alone, and each later read has to match it.
- A failed check stops the prover. Until the check passes, the weights only touch sealed memory.

The check only holds while the host does not know the point. The point comes from the device's random number generator and never leaves the device.

`sim/check.sh` flips one bit in the slots' weights, in the derived wires', and in the slots' on their second read. Each run stops.

## The step stream

`hinoki-probe export` writes the schedule as one record for each step, in the order the prover takes them. The first version wrote every step out whole and came to 5.57 MB. The device reads the stream twice, which took 46,418 requests. The stream is now 422 KB, and the two reads take 3,514 requests of 240 bytes each, or 208 pieces of 4,080. The format is described in `core/src/plonk/hinoki/lowmem/compact.rs`, and `host/weights.c` reads the same bytes.

- The counters are not written. Gates, products and derived wires are numbered in the order they come, and a gate writes the slot after the last one written.
- A wire is written as its distance back from the counter it belongs to, which is a small number for most wires.
- A run of additions is a run of bits.
- A step that repeats one of the last two, with every wire moved along by as much as the counters moved, is one or two bytes. Most of the circuit is such repeats.

## Digests of the public files

The app has the size and a BLAKE2b-128 digest of the key, and one for each 4,080 bytes of the step stream (`app/digests.py`, 1,680 bytes of flash). The prover reads the key in one piece and the steps in those pieces, front to back, twice. The app hashes each piece as it comes in and compares it before the prover gets to run on it. One digest for the whole stream would be smaller and too late: the prover uses each step as it reads it, and the app has nowhere to keep the stream until the end.

The larger pieces cost no requests to speak of: 289,289 round trips against 289,105 with 240 bytes at a time (simulator). The hashing covers 1.47 MB a run. At the 0.62 ms the Flex takes to hash a 256-byte page (measured), that is about 4 seconds (worked out).

In the emulator, one flipped bit in the middle of the key stops the run while the key is read, and one in the steps stops it at the piece that has it.

## Changes to the prover

None of these changes the proof. Most do two things at once: the prover was tuned for large CPU caches, with lookup tables indexed by witness bits and branches on them, which both leak and page badly.

- Sums that looked witness bits up in tables, or branched on them, are sums under a mask: the bit sumcheck, the BitZ folds, congruences and fingerprints, the GKR leaf rows, the product sumcheck, and the ring switch.
- The quotient search and the bit length of a witness value take the same steps for every value.
- The auxiliary GKR trees keep every leaf and every level. Trimming unit leaves followed secret bits, and working a level out again from the factors is a pass over paged memory each time.
- Generator powers are computed natively from a table in flash, for 128-bit exponents too.
- The schedule is read as a stream of steps. See How it works.
- The ring switch takes its weights from the host and checks them. See The host's weights.
- A commitment's cosets are encoded in two passes: the top four FFT stages in one, then the rest on 8 KB blocks that are hashed while still in the cache. The large code keeps its cosets instead of encoding them again at the opening.
- The gate weight tables are split so that the part a walk cycles through is 1 KB, not 16 KB.
- The allocator reports freed blocks to the page cache.
- A large table that starts as zeros is not written to when it is made. `vec![zero; n]` wrote every page of it, so each page went to the host as zeros and came back when the table was filled. The allocator now hands such a block over with its pages marked fresh (`zeros` in `core/src/memory.rs`).
- `lowmem::active()` is a constant, which lets the compiler drop the full-memory prover.
- `fixed-challenges` is a test-only feature used by `sim/trace.sh`.

The page cache writes a page that is about to be overwritten whole without fetching it first.

### Fewer passes over paged memory

The prover often builds a table, then reads it for a round's sums, then reads it again to fold it. On a device each of those is the whole table over USB. With the zeroed tables above, these changes took the simulator's run from 489,121 page round trips to 258,042 with 96 data pages (246,819 with the 99 the app has now):

- **Bit sumcheck.** The dense tables are written once, and the round over them is summed while they are written. Six rounds are proved from the packed witness before the tables are made, where the original had five, which halves them. The swapped copy of the witness and the table of interval weights are gone: both are worked out when wanted.
- **Product sumcheck.** The table of right values is built after the second challenge, at a quarter of the size it had after the first.
- **BitZ congruences and fingerprints.** Their terms are public and quick to work out, so they are produced in one pass and not kept as lists of megabytes.
- **GKR.** The row masks are laid out so that the rows a pass reads together sit together. Each layer's first rounds are proved straight from the packed rows, and a table is made only once it is down to 256 rows. The auxiliary lanes bind a challenge and sum the next round in one pass, and take their equality table as two small factors. The auxiliary trees' large levels are written in one pass, and none is read back to make the next.
- **BEEP.** Row weights are worked out when read and not tabulated. A pad is drawn again from its place in the stream and not read back from 32 KB of them. A fold's polynomial comes from the pass that gives the evaluations.
- **Commitment.** A table that was paged out as it was built, and back in for each use, is worked out an entry at a time.

The price is device arithmetic: more of a round is worked out from the source each time. Two of the changes, the GKR rounds from packed rows and the sixth packed round of the bit sumcheck, took 40,000 page round trips off and raised the prover's memory accesses from 455 million to 527 million (simulator counts). What that costs in time on a device is not measured.

### Less work for each access and each packet

These came out of the review under Ideas not tried. None changes the proof, or the leak table of `sim/check.sh`.

- **One-byte version counters.** A counter was two bytes, so a counter page covered 128 data pages. With the Flex's cache only 71 of a run's 31,393 data pages are written out more than 127 times. A counter is now one byte that goes round after 127, and the pages whose counters have gone round are in a 128-entry table in RAM with their number of turns. A counter page covers 256 data pages, and 10 of them in RAM do better than 16 did. The cache's own tables shrank too, and a page is opened straight into its slot and not through a buffer on the stack. Together that gave the Flex 81 data pages where it had 72, and the Nano S Plus 99 where it had 96. In the emulator the Flex build went from 328,325 requests to 312,232 and the Nano S Plus build from 306,576 to 291,832. Stack use fell from 5,860 bytes to 5,348.
- **Loads and stores by the word.** A Ledger app is compiled for a core without unaligned access, so a copy to or from a byte pointer moves one byte at a time. A 64-bit load was eight byte reads. The device build makes 1.00 billion paged accesses, and 931 million of them are words at word-aligned addresses. Those now move as words. The 0.8 million word accesses that are not aligned take the slow path, and bytes and halfwords move as before. It costs no flash. The time saved is not measured.
- **A wider power table.** `gf_power` took 15 multiplies for the lower word of an exponent. With a six-bit window it takes 10, for 3.6 KB of flash. That is 5 million of a run's 27 million field multiplies. Only 1,641 of the 1,004,544 exponents have an upper word, which takes a multiply for each bit set.
- **Small field operations kept out of paged memory.** At the smallest build size the compiler left short operations as calls, whose arguments and results went through the prover's paged stack. One was called 13 million times. Sums, masks and coordinates in the 64-bit field's extension are now always inlined, the product accumulator no longer goes through an iterator, and that field's product and the masked read of a 16-entry table are native calls. The simulator's run went from 921 million paged accesses to 591 million. At the measured 0.42 µs a load that is over two minutes, and what it saves on a device is not measured.

Four more were built on 20 December while the timed run went, after a second review (see Ideas not tried). They are in `build/flex-fast`, and with the `PROBE` command in `build/flex-probe`, which the Flex ran in 86 minutes 15 seconds. Together they took 6 minutes off the wait. What each is worth alone is not measured, except that the seal went from 0.667 ms a page to 0.222.

- **A seal written for speed.** The app's own seal, since replaced by the SDK's ChaCha20 and keyed BLAKE3, was written for size. ChaCha20 now keeps its state in sixteen locals with the double round written out, and Poly1305 writes its 25 products out. It is the same construction: the new seal and the old one agree on 20,000 random pages, and each rejects a changed tag or page. It costs 1 KB of flash.
- **Products come back in registers.** A field product, a carry-less product and a generator power each wrote 16 bytes to a buffer on the prover's stack, which is paged memory. They now return the lower half, and the prover takes the upper half with a second call (`host_high`). The simulator's run makes 443 million paged accesses where it made 527 million, and the build is 6 KB smaller. Page round trips moved from 246,819 to 248,115.
- **The seal, the page cache and the field arithmetic are built for speed** (`-O2`), and the rest of the app for size as before. With the change above the Flex build is 402,019 bytes of 409,600.
- **No empty answers.** A swap that only hands a page over, a stage name, a part of the proof and a part of the weights need no answer, and each got two bytes that took a packet and a wait. On the link the host sends none and the app does not wait. HID answers every command as before. The emulator's link run took 2,246,558 packets where it took 2,288,385, with 2,366 more requests.

`LOCK_DELAY_MS` is 2 minutes in that build, where it was 30 seconds.

Three more followed the device's own timings (see On a Ledger Flex), which put a system call at 0.18 ms and a paged word load at 0.59 µs.

- **One system call fewer for each packet in.** The SDK's receive asks for a USB event, is refused because the app has not ended its turn with the USB chip, ends the turn and asks again. With the call that asks the chip for the next packet, that is four system calls a packet. `link_event` ends the turn first and then asks once, which makes three. On the Flex, one install timed both ways for a minute each from the start of a run: 6,058 requests against 5,670, and 1.50 ms a packet in against 1.69 (measured). The switch that chose between them is gone.
- **The prover built for speed.** `FAST=1` compiles the generated prover with `-O2`. It needs more than the SDK's 400 KB, like a store. The emulator says nothing about time, so what it gains is not known until a device runs it. Its stack went 5,696 bytes deep in the emulator with an 896-page store, 128 more than the build for size.
- **Shorter word loads and stores.** A word load from a page in the lookaside table was 21 instructions on the device, and is 15. Four were the push, pop and stack adjustment that only a miss needs: the miss is now a function of its own that the load jumps to, so a hit touches no stack. The rest were the checks that the address is aligned and the word ends inside its page. A lookaside entry now holds its page's first address, an address that is not aligned keeps a low bit that no entry has, and a four-byte word at an aligned address always ends inside its page. A word store lost the same checks and still saves two registers. Checked in the emulator, where it changes no count. On the Flex a load took 0.42 µs where it took 0.59 (measured).
- **The 32-bit carry-less product in assembly.** A field multiply is nine of these products, sixteen long multiplies each. The compiler's version of one is 107 instructions, 41 of them loads and stores on the stack, because the eight masked words and the running sums do not fit its registers. Written in Thumb-2 assembly (`bmul32` in `rt/gf.c`) it is 64 with nothing on the stack, and a whole field multiply is 742 instructions where it was 1,251. The simulator keeps the C. In the emulator the app with the assembly makes the same proof. On the Flex a field multiply takes 16.6 µs with it, where it took 24.5 (64 of them in 1.060 ms, measured). The sixth device run changed nothing else and took 3 minutes 12 seconds less than the fifth.

### The prover built for size or for speed

The prover is Rust built for WebAssembly, and an app's 400 KB made that the smallest build there is: Rust's `opt-level = "z"`, Binaryen's size pass and `-Oz` for the generated C. A Flex takes a larger app (see A store in the app's flash), so flash can buy speed. The Rust level changes the number of paged accesses a great deal, because a build for size inlines less and keeps more of its working values on the prover's stack, which is paged memory like the rest.

In the simulator, each with Binaryen's size pass after it, and the same proof and the same field multiplies from each:

| Rust level | WebAssembly | Paged accesses in a run | Simulator's CPU time | Flex app with no store |
|---|---|---|---|---|
| `z` | 298,625 bytes | 919 million | 3.6 s | 402,531 bytes |
| `z`, dependencies at 3 | 306,395 | 849 million | 3.3 s | |
| `s` | 354,306 | 669 million | 3.1 s | 472,675 |
| `s`, dependencies at 3 | 358,409 | 668 million | 2.9 s | |
| 2 | 569,142 | 543 million | 2.5 s | |
| 3, dependencies at `z` | 574,826 | 513 million | 2.6 s | |
| 3 | 582,861 | 443 million | 2.0 s | 819,299 |

The CPU time is a Mac's and only ranks them. At the Flex's 0.59 µs a paged load (measured), the accesses alone come to 9.0 minutes of a run at `z`, 6.6 at `s` and 4.4 at 3 (worked out). `CORE_OPT=s app/build.sh ...` builds the prover's own code at `s` and its dependencies at 3, which costs 70 KB of flash. With a 256 KB store and the `PROBE` command that is 746,595 bytes, which this Flex has room for. Level 3 does not fit beside a store on it. The fifth device run had the `s` build and took 5 minutes 26 seconds less than the fourth. The store read in place and the shorter word loads were in the same build, so what the level alone gave is not measured.


### The BitZ forest from the witness's columns

`CORE_FEATURES=forest-by-column` builds a prover whose BitZ opening keeps almost none of the witness's product forest. It is off unless asked for. With it off none of its code is built: the prover gives the same proof and the same counts in the simulator as before, and the Flex app is the same 404,067 bytes.

The forest has a lane for each active column and fold, 32 here, and a layer of 2, 4, up to 16,384 rows. The prover as it is streams the four largest layers from row masks and stores the rest, about a megabyte. With the feature it stores only the layers of 16 rows and fewer, 15 KB, and makes no row masks. Every other layer is worked out again from the witness bits each time the reduction needs it:

- A round's two coefficients are a sum over the lanes, and a lane's part needs only its own column. So a pass takes four columns at a time (`COLUMN_BATCH`), which is 8 KB of witness bits, and beside them holds one value a lane for each coordinate already bound.
- One pass serves two rounds. The second round's values are the first's joined at a challenge the pass does not have yet, so the pass sums nine products where one round needs two, and the second round's coefficients follow from them once the challenge is known (`RoundPair`).
- When 16 rows are left, a last pass makes that table and the rounds go on from it as before.

That is 41 passes over the 16,384 leaf rows in a run. With one round a pass it was 66. A pass works out each row's image once for each batch of columns, which is where the powers go.

In the simulator at level 3, with fixed challenges and the Flex's cache:

| | Stored forest | From the columns |
|---|---|---|
| Page round trips | 283,928 | 261,727 |
| Prover memory | 9,408 KB | 8,384 KB |
| Bytes to the host | 38.4 MB | 35.5 MB |
| Field multiplies | 11,078,245 | 26,563,975 |
| Carry-less multiplies | 4,090,547 | 6,839,603 |
| Generator powers | 906,240 | 5,526,528 |

The proof is the same byte for byte under fixed challenges, also with the batch set to 2, 3, 8 and 16 columns, and with a kept table of 64 or 256 rows on the one-round version. With real challenges it verifies (`probe verify`). The leak table is `same` in every stage at `z`. `joined_products_match_the_dense_terminal_evaluation` has the new mode in its list, but this tree's unit tests did not build before the change and do not now, so that test has not run. The feature adds 4,588 bytes of WebAssembly at `z`. With it the Flex app is 2,643 bytes over the 400 KB of flash an app gets, so the feature has run in the simulator only.

The batch size sets the cost, because the row images are made again for each batch:

| Columns a pass | Witness bits held | Field multiplies | Generator powers |
|---|---|---|---|
| 2 | 4 KB | 37,431,927 | 10,900,480 |
| 4 | 8 KB | 26,563,975 | 5,526,528 |
| 8 | 16 KB | 21,129,999 | 2,839,552 |
| 16 | 32 KB | 18,413,011 | 1,496,064 |

Eight and sixteen columns do not run with the Flex's cache. A pass then touches more pages than the cache has, a stack page goes through more than the 32,385 versions its counters allow, and the cache stops (`PG_FATAL_WRAP`). Their counts are from a simulator with 127 data pages and `-DPG_TURNS=8192`, where sixteen columns took 3,984,313 round trips. On a paged prover the batch stays at four.

At four columns the feature adds 15.5 million field multiplies, 2.7 million carry-less ones and 4.6 million powers. A power is ten multiplies, so that is about 62 million field multiplies, 17 minutes at the Flex's measured 16.6 µs. It takes 22,201 round trips off, under 5 minutes at the rates in A store in the app's flash. Both times are worked out, not run on a device. So on this prototype the feature loses about 12 minutes. It is here as a measurement: a prover that kept every secret in RAM would have to make this forest this way, and these are its counts.

What the feature leaves stored: the auxiliary trees, the BitZ factors, and the witness itself, which a pass reads from paged memory.

### The hashes' bits without the schedule

`app/src/hash_bits.c` works out the 163,325 witness bits of the statement's four BLAKE2b hashes from the hashes' inputs, without the schedule. The default app does not call it. It is a part for a prover that keeps nothing on its host. Such a prover makes the witness again for each pass, and can neither read 422 KB of schedule each time nor hold the 350,356 wire values an evaluation of it takes.

- It runs BLAKE2b itself. For each half of a mix the circuit commits bits of up to five words: the first addition's two operands and its sum with the two bits above, or that addition's 63 carries where the message word is a constant 0, and the second addition's 63 carries. A hash's input bits come before its mixes and its digest after.
- The circuit commits a bit only where it is neither a constant nor committed already. `app/src/hash_sites.h` says which bits those are: 9 masks, 15 kinds of mix, and the kind of each of the 480 mixes, 710 bytes in all.
- The bits go to two runs of addresses, as the prover places them: those the word additions take from 189,052 up, and the rest from 262,144 up.

`hinoki-probe sites` writes `hash_sites.h`. It has `hash_bits.c` write every bit of every word for 128 made-up inputs, and keeps the bits that are the circuit's next one, in the same run of addresses, on all of them. `hinoki-probe witness <count>` then compares what `hash_bits.c` writes with the prover's own evaluation of the schedule, bit and address, for that many other inputs. 4,000 were the same. `sim/check.sh` runs 300 and checks that `hash_sites.h` is what `sites` writes.

The table comes from matching values, not from the BLAKE2b gadget's rules. Where the circuit commits a bit that is the same for every input, the table could take it from an earlier word with the same value. That happened once: in the third mix of a 33-byte hash, 31 carries of the second addition never change, and the table had them under the first addition, whose operands are constants. The witness was the same either way. `sites` now leaves out a word that is constant on every sample, since the circuit folds those away.

`hash_bits.c` also hands on the circuit's 92,947 product gates, for the stage that proves them (see The hashes' circuit from a key and the seeds). A product gate makes one carry of an addition the circuit checks bit by bit: the carry into bit i + 1 is (x ^ c)(y ^ c) ^ c at bit i, where c is the carries. So a gate's operands are the addition's two words under its carries, and its number among the circuit's 132,733 gates is the count of bits written before it by a gate: carries, the operands a word addition holds again, and digests. `hinoki-probe witness` compares each gate's number and operands with the circuit's own for up to 64 inputs. That check is what found the 31 carries, and it ties each carry in the table to the addition it belongs to.

Built for the Flex's processor on its own (`arm-none-eabi-gcc -Os -mcpu=cortex-m35p`) it is 2,340 bytes, 986 of them tables, and uses 528 bytes of stack. In the app the linker leaves it out while nothing calls it, so the Flex app is the same 404,067 bytes.

The table is a constant that holds the addresses of its three parts. An app's constants are linked at one address and run at another, so the generator reads those addresses through the SDK's `PIC`. The Mac cannot show a missing `PIC`, and the emulator did not show this one. One call takes 9.9 microseconds on the build machine and 16.1 ms on a Flex, where it writes the same bits (see the cells' section).

### The cells' bits without the key's program

`app/src/cell_bits.c` writes the witness bits of the cells `witness.c` makes, and of the values worked out from them, each at its address. With `hash_bits.c` that is the whole packed witness. The default app does not call it. Like `hash_bits.c` it is a part for a prover that keeps nothing on its host.

The prover packs these by running the witness program in its key, 8,844 steps with a value in memory for each. For this statement 6,986 steps read a cell, 8 read a public value, 328 work a value out from earlier ones, and 1,522 look again at bits already written. `app/src/cell_steps.h` is the same program in 3,180 bytes:

- A run of cells has a width of 1, 4, 64 or 255 bits and goes to one address after another. The table gives the address where a run starts, 170 times.
- A worked-out value is a constant, a sum of earlier values, and products of such sums, in Pallas's base field. There are 9 shapes of it and 3 constants. That is 346 multiplications a witness, by `field.c` (see The witness made for each pass).
- Only a value a later one reads is kept, and a value names what it reads by how many were kept since. That is never more than 15 back, so the state is 560 bytes.

`hinoki-probe steps` writes `cell_steps.h` from the key's program, so it is derived, where `hash_sites.h` is matched. `hinoki-probe witness <count>` has `witness.c` make the witness for that many spending keys, packs it with `hash_bits.c` and `cell_bits.c`, and compares every word with the prover's own packed witness. 2,000 keys were the same, and with one constant of the table changed none of 5 keys was. `sim/check.sh` runs 300 and checks that `cell_steps.h` is what `steps` writes.

Built for the Flex's processor on its own it is 4,331 bytes, 3,459 of them tables, with 560 bytes of state and about 400 of stack. In the app the linker leaves it out while nothing calls it, and the Flex app is the same 404,067 bytes.

On a Flex, in a small app of their own that only times them, `hash_bits.c` takes 16.1 ms, and `cell_bits.c` took 1,325 ms while the SDK multiplied for it, 3.55 ms a call (measured on 22 December). Both write the same bits as on this machine.

What it does not change is the time `witness.c` takes to make the cells, 20.7 seconds on the Flex, nearly all of it the 128 curve multiplications.

### The witness made for each pass

A prover that keeps nothing on its host makes the witness again for each pass, some hundreds of times, and can pay neither figure above each time. Two parts bring a witness down. The app uses the first only in `cell_bits.c`, which it does not call yet, and is built without the second.

**`app/src/field.c`** adds, subtracts and multiplies in Pallas's base field. The multiplication is Montgomery's, on 32-bit words, twice over so that values stay as they are written. `cell_bits.c` multiplies with it, and makes no SDK call now. It also takes 64 bytes as a value of the field, which the commit stage's Pallas pads are drawn as.

**`witness.c` built with `WITNESS_TABLE`** takes the curve points from a table. ak = ask G is worked out 4 bits of ask at a time, and the witness has each window's own multiple of G and the sum so far, 127 points. The default build multiplies for each, 161 ms a time on a Flex. This build multiplies once, for ak, in `witness_start` before a run's first witness. The input keeps the x of ak and 1 / its y, 64 bytes, for all the witnesses of the run. ak is a viewing key and can't spend. Then:

- A window's multiple comes from `curve_table.h`, which `app/curve_table.py` writes: 64 windows of 16 points, 64 KB. Below the last window a point is (digit + 2) 16^window G. The last window's is (digit 16^63 - 2 (16^63 - 1) / 15) G, which takes the twos back off, so it needs no multiplication either. The C reads all 16 points of a window and keeps one under a mask, so that no address depends on a digit.
- A sum is the sum before it plus the window's multiple, by the formula for two points with different x: one division, which is the SDK's at 5.6 ms on a Flex, and three multiplications of `field.c`. The sum before a window is a smaller multiple of G than the window's own, so the two never have the same x below the last window. At the last they could for about one ask in 2^250, which the statement's own addition does not take either.

With the table, the additions that build ak from ask's digits are the app's own arithmetic, where the default build leaves them to the SDK. The prover's arithmetic on the witness, ask's bits included, is the app's own already (see Limits).

`hinoki-probe witness <count>` builds `witness.c` both ways and compares the two witnesses, and both with orchard's. They are the same for 2,000 keys, and with one point of the table spoiled 11 of 300 are not. In the emulator a Flex build gives orchard's witness for the made-up key, and 300 products of `field.c` are the same as Python's. The app as it is built is the same bytes as before.

Built for the Flex, `field.c` is 746 bytes and this `witness.c` 69,128, of which 65,536 are the table, against 3,330 for the default build.

On a Flex, in the app that only times them (measured on 22 December):

| | Time |
|---|---|
| A multiplication of `field.c` | 0.118 ms |
| `cell_bits.c` | 129 ms |
| `witness.c` with the table | 604 ms |
| A whole witness, through `hash_bits.c` and `cell_bits.c` | 734 ms |

Of the 734 ms, 361 are the 64 divisions and 160 the one multiplication for ak. Every answer was the one this machine gave. That was before `witness_start` took the multiplication and one division out of each witness, which should leave about 568 ms, and take 2 minutes 18 seconds off a run (estimated from the same times).

### The commitment's rows from the message's words

`app/src/commit_rows.c` makes rows of the code the prover commits its message under, 32 neighbouring rows from one pass over the message's words. The default app does not call it. It is the arithmetic of a commit stage that keeps nothing on its host.

The prover encodes the whole message at once: 8,192 words of 16 bytes into 8,192 rows of 16 words, 2 MB, which a device pages out. A row is a weighted sum of the message's 512 blocks of 16 words. For 32 neighbouring rows the weight of block `r` is the weight of block `r mod 32` times a multiplier that depends only on `r / 32`, because the basis's upper factors are the same across those rows. So a pass holds 32 rows of sums, 8 KB:

- `commit_rows_start` works out the 16 multipliers for the rows' positions.
- `commit_rows_add` multiplies a word by its block's multiplier and adds it to its row and lane. The sum is linear, so the words can come in any order, and a word can come in parts.
- A random word of the pass is added to each word before that, and its own product taken off after. Without it a run multiplies each word of the witness, the spending key's own bits among them, by 512 public numbers as it is. That is the textbook setting for reading a secret from a device's power. In a model of it (the weight of one product's bits, plus noise) one run gave up to 8 of 8 key bytes without the random word, and with it no more than guessing does. The model is not a measurement of a Flex. One random word covers a whole pass, so this does not stop an attack that joins two points of a pass, and it does nothing for the witness's own making.
- `commit_rows_end` runs the encoder's last five stages on the 32 rows.

256 passes make every row. The next section makes the message's words for them.

`app/src/commit_root.c` makes the tree's root from the rows in order. The prover keeps every level of the tree over the 8,192 leaves, 512 KB. Taken in order, the leaves need one hash kept for each level, 13 of them: a new hash joins the one waiting at its level for as long as there is one. A leaf is the hash of a row and its salt, and the salt is 32 bytes from the row's place in a keyed stream.

`app/src/blake3_chunk.c` is the hash under both: BLAKE3 for an input of one chunk, with its output read from any byte on. The SDK's BLAKE3 writes a stream only from its start, so a salt or a pad could not be made again from its place.

`hinoki-probe rows` takes a made-up message, adds its words out of order, and compares all 8,192 rows with the prover's own `evaluate_rows`. They are the same, also at 16 and 64 rows a pass, and none is with one twiddle spoiled. `sim/check.sh` runs it. The root is checked with the whole stage, in the next section.

Built for the Flex's processor on their own:

| | Flash | State | Stack |
|---|---|---|---|
| `commit_rows.c` | 1,002 bytes, on the field product in `rt/gf.c` that the app already has | 8,728 bytes, and 288 of basis | About 400 bytes |
| `commit_root.c` | 327 bytes | 560 bytes | About 860 bytes with the hash under it |
| `blake3_chunk.c` | 820 bytes | None | In the line above |

None of the three has run on a device.

### The commit stage from a key and six seeds

`app/src/commit_stage.c` is the commit stage of a prover that keeps nothing on its host. From the spending key and six 32-byte seeds it gives the commitment's root and the two binding values, the same bytes the prover gives from those seeds. The default app does not call it.

The prover builds the message once and holds it, 128 KB. It draws the six seeds on the way: for the bridge's pads, for the Pallas pads among them, for the masks, for the mixer, for the 2,048 pads and for the salts. Here each pass makes the message again and hands its words on one at a time:

- `commit_message.c` makes every word that comes from the seeds alone, each from its place in its keyed stream: the pads, the pad times a scale that the mixer adds to each word from 4,480 on, the bridge's 150 pads with their 31 Pallas values, and the 751 masks. Some Pallas pads and masks are the product of the two before them, and the last mask is a square. `commit_layout.h` says where those are. `hinoki-probe layout` writes it from the prover's key.
- `witness_bits.c` runs `witness.c` through `hash_bits.c` and `cell_bits.c`. Their 12,656 runs of bits go on as 3,774 parts of the message's words.

A word goes to whatever the pass holds. 256 passes hold 32 rows of the code each and hash them into the root. The binding values are sums of the message's words with weights drawn from the root, so they come after it: 12 more passes hold 512 of the message's words each (`commit_bind.c`), and 7 of those need the witness. The words between the pads and 4,480 are zero and take no pass.

The mixer's draws are public, from a seed the proof carries. The device still makes them itself: a host that chose the pads could choose one twice.

The prover draws a pad for a round again when it is not two values of the 64-bit field, about one run in 2^52. `commit_stage_pass` says so instead, and its caller starts over from six new seeds. Pads drawn either way are as random.

`hinoki-probe commit` checks it. The probe's build of the prover draws its seeds from a counter, so the app's code can be given the same six. For made-up keys it compares the root and the binding values with those of the prover's own commit stage, and `sim/check.sh` runs it for two keys. The two agree. They do not with one row's salt spoiled, the last mask left unsquared, one Pallas product left as drawn, one scale of the mixer changed, one run of the witness's bits dropped in one pass, the witness left out of one binding pass, or one lane's weight taken from the next.

Built for the Flex's processor on their own:

| | Flash | State |
|---|---|---|
| `commit_message.c` | 1,826 bytes | None. About 1 KB of stack with the hash under it |
| `commit_bind.c` | 910 bytes | 9,032 bytes, in place of the rows |
| `commit_stage.c` | 372 bytes | 9,888 bytes: the basis, the root's hashes, and the rows or the binding's words |
| `witness_bits.c` | 208 bytes | 1,160 bytes |

With the rows, the root and the hash that is 5.3 KB of flash, and about 11 KB of RAM beside what `witness.c` takes.

A measuring app outside this repository runs the stage for one made-up key and seeds, in the emulator and on a Flex. The root and the binding values are the same as this machine's in both.

On the Flex, on 22 December, the whole stage took 6 minutes 37 seconds: 1.50 seconds for each of the 256 passes for rows, and 12 seconds for the binding values. That is with the files a pass runs built with `-O2`, as `app/Makefile` builds `gf.c`. It costs 13.0 KB of flash over the stage's files, `field.c` and the witness's three. Built with the SDK's own setting the stage took 9 minutes 53 seconds, 2.24 seconds a pass.

A pass's 1.50 seconds, timed part by part on the Flex:

| Part | Time |
|---|---|
| The witness | 0.65 s |
| The message's words from the seeds, not multiplied | 0.61 s. About 0.49 of it is 5,874 BLAKE3 compressions at 84 microseconds each |
| Their products, and the rows' transform | 0.14 s, at 16.8 microseconds a product |
| The witness's products and the 32 rows' hashing | 0.10 s |

### The two sumchecks from a key and the seeds

`app/src/gate_stage.c` and `app/src/bit_stage.c` are the two sumchecks that follow the commitment, for a prover that keeps nothing on its host. The first is the masked sumcheck over the gate equations in Pallas's field. The second carries its claim to the 64-bit field and runs 20 rounds over the witness's bits. From the spending key, the commit stage's seeds, its root and its binding values they write the proof's first nonce and the next 2,036 bytes of the proof, the same bytes the prover writes. The default app does not call them.

The prover holds the witness, a weight for each of its 8,844 slots (280 KB), the 2,008 products' sums, and from the bit rounds' seventh on two tables of 12,288 values. Here each pass makes the witness again and keeps a small part:

- `transcript.c` is the prover's transcript: one running BLAKE3 over what both sides have seen, with its challenges and its 34 proofs of work, in 660 bytes.
- `gate_key.c` reads the equations from `gate_steps.h`, tables that `hinoki-probe gates` writes from the prover's key: for each slot, in the order of the slots' addresses, the equations and products that read it. It works out a slot's weight as it is wanted. A point's weights for the 2,048 equations are three tables of 16, 16 and 8 values whose entries multiply, 1.3 KB where the prover's table is 64 KB.
- `witness_window.c` keeps the witness's bits for one window of 65,536 addresses, 8.2 KB, so that slots can be read by address. Four windows cover them.
- `gate_stage.c` sums the slots under their weights in four window passes. A product is two sums of values that the witness's generator makes in its own order, so `gate_program.h`, which `hinoki-probe program` writes, says which of 14 registers keeps each value and which products are whole after it. A pass for each of the first four rounds folds the products in pairs as they come. One more pass holds the 128 pairs left, and the last seven rounds run on those. That is nine passes.
- `bit_stage.c` reads the slots in address order. A sweep of the four windows sums the 25 columns. A sweep for each of the first eleven rounds turns each slot's weight into a weight for each of its bits, 20-bit limb by limb, and folds the weights and the bits in pairs as they come. At most 32 bits' weights wait at once: `hinoki-probe gates` works that out from the slots. One more sweep holds the 128 pairs left, and the last nine rounds run on those. That is 13 sweeps, 52 passes with the witness.
- The masks are made from the seeds as each is wanted: the 31 Pallas pads by `commit_pallas_pad`, the columns' and the rounds' by `commit_tail`.

`hinoki-probe stages` checks them. The probe now runs the whole prover core on the build machine, with seeds from a counter, and its proofs verify with the verifier a phone runs. For made-up keys the C is given the same seeds and the proof's own root and binding values, and its bytes are compared with the proof's. `sim/check.sh` runs it for two keys. They are the same. They are not with one limb's reduction off by one, one round's mask left off, the sign of one equation's or one product's term in a slot's weight changed, or one product's term read from another register. A changed weight on a slot whose value is zero leaves the gate stage's bytes alone and changes the bit stage's.

What each stage leaves for the next, the claim, was compared once with the prover's by printing both: the gate stage's sum and its 31 pad weights, and the bit stage's value and weight, for two keys. They were the same. The later stages' bytes will check them on every run.

Built for the Flex's processor on their own:

| | Flash | State |
|---|---|---|
| `transcript.c` | 860 bytes | 660 bytes |
| `witness_window.c` | 420 bytes | 8,240 bytes |
| `gate_key.c` | 144,834 bytes, 143,892 of them `gate_steps.h` | 1,280 bytes for a point |
| `gate_stage.c` | 10,766 bytes, 7,858 of them `gate_program.h` | 14,456 bytes, with the window, the transcript and a point |
| `bit_stage.c` | 2,132 bytes | 17,504 bytes, with the window, the transcript and two points |

The gate stage's claim is another 1,760 bytes, which the bit stage reads, and the bit stage's is 952. The bit stage with the gate stage's claim and what `witness.c` takes is about 23 KB, which is all there is. Half a window is 4.1 KB less and one more witness for each pass with one, about 41 seconds over the two stages at the Flex's 0.73 seconds a witness (worked out). `gate_stage.c` also puts 2.4 KB on the stack once, when it works out its claim.

Neither stage has run on a device or in the emulator.

### BitZ from a key and the seeds

`app/src/bitz_stage.c` is the opening's first reduction, BitZ, for the same prover. It writes the opening's first stream, 10,554 bytes, the same bytes the prover writes. The default app does not call it.

BitZ proves two things about the witness's first 16 columns. The first is that the 32 row folds it announces are right (a fold is a column's bits summed under a row weight, one for each of the bit sumcheck's two coordinates). The second is that five integer equations hold between those folds, the bit stage's sums and the pads. Each is a claim about a product of 16,384 leaves: 32 lanes of witness bits, each bit choosing between one and its row's power of the generator, the folds' 32 trees and the five checks' trees. A sumcheck for each of 15 layers takes the 69 products down to the leaves.

The prover builds every layer of every tree. Here a sweep makes the leaves again and leaves what one or two rounds send:

- `witness_window.c` has a second window: every fourth row of the 16 columns, 8.2 KB. Four of them cover the columns.
- `bitz_checks.c` announces the folds, runs the checks and gives a tree's leaf by its number. Its pads are 4 KB from the seeds (`commit_tail`). `bitz_powers.h`, which `app/bitz_table.py` writes, has the powers a leaf takes.
- `exchange.c` is the prover's stream writer: every message goes to a transcript, and every challenge follows a proof of work. `transcript_grind` is that work.
- A node of a layer is the product of the leaves under it. While a layer has 32 rows or more left a side, a sweep keeps nine sums for two rounds, as the prover's `RoundPair` does. At 16 it keeps three for one round. At 8 or fewer it leaves a table of 8 places for each lane, and the rest of the layer runs in RAM: its last row rounds, the nine rounds over the lanes and the layer's four values.
- The rows a layer's rounds have bound are weighed by a table of the challenges so far, kept four coordinates to a table of 16, so a weight is at most three products.
- Witness bits are secret. A node's leaves are taken four rows at a time: the 16 products of four powers are worked out for a fold, and each column takes its own with a read of all 16.
- The masks are `commit_mask`, from the seeds, as each is wanted.

It is 514 passes: 4 for the folds, then 51 sweeps of 10. A sweep is the four windows, the folds' trees, and each check's tree.

`hinoki-probe stages` checks it with the two before it. `sim/check.sh` runs it for two keys.

Built for the Flex's processor on its own (measured, not run):

| | Flash | State |
|---|---|---|
| `bitz_stage.c` | 10,364 bytes | 19,368 bytes, with a window or the pads, the two streams' transcripts and the checks |
| `bitz_checks.c` | 8,043 bytes, 3,296 of them `bitz_powers.h` | in the stage's |
| `exchange.c`, `gf_ops.c` | 746 bytes | |

The deepest frame is 1,664 bytes. The stage reads both earlier claims, so with them it is about 22.1 KB against about 23 KB. A window of every eighth row would be 4.1 KB less for 204 more witnesses, about 2.4 minutes on a Flex (estimated from a measured witness).

On a Flex it takes 21 minutes 22 seconds inside the staged app (measured, see The stages as an app).

The opening's second stream starts by taking all of the first as one message. The stage keeps that stream's transcript beside its own and feeds it each byte it writes (`exchange_follow`), so the host never hands the first stream back.

The stage does not keep what the later stages need of its challenges, the weights of the 540 masks, which would be another 6 KB. They are public and follow from the stream's bytes, so a later stage can replay the stream, which its host holds, against the second transcript, which is a hash of it. That is not built.

### The hashes' circuit from a key and the seeds

`app/src/binary_stage.c` starts the opening's second stream. It writes the stream's first 792 bytes, the same bytes the prover writes. The default app does not call it.

The hashes' circuit has 132,733 gates, and 92,947 of them multiply. The stage proves that every product gate's output is its two operands' product, with one masked sumcheck over the gates: a point of 18 coordinates weighs the gates, and 17 rounds reduce the sum to one product of two values. What is left is a sum over the circuit's bits under public weights, which the ring switch proves with the rest.

The prover holds every gate's operands and folds two tables of them, a megabyte at first. Here a sweep runs the four hashes again, 260 bytes of input, and `hash_bits.c` turns each addition into its gates' operands. A round binds the gates' lowest free coordinate, so after some rounds an entry of the prover's tables is a run of gates next to each other. A sweep holds the entry it is filling and the one before it, and leaves what one round sends. It is 18 passes: one for each round, and one for the last two values.

- A gate's weight is a product of three entries, from tables of 64 for six coordinates each, and so is the weight of its place in an entry. The parts that 64 gates in a row share are kept, so a gate costs three products.
- The operands are secret. Each one keeps a value or drops it under a mask, and which gates there are is public.
- The stage makes one witness, for the hashes' inputs, and keeps those 260 bytes until it ends.

`hinoki-probe stages` checks it with the stages before it.

Built for the Flex's processor on its own (measured, not run): 3,603 bytes of flash, a state of 8,240 bytes and a deepest frame of 824. `hash_bits.c` is 2,516 bytes with the gates. It is about 4.6 million field products (counted from the code, not run), which is about 78 seconds at the Flex's measured 16.84 microseconds a product.

The claim it leaves does not have the constants of the gates' forms yet, and the bits' weights are not worked out. Both need the circuit's wires, which the next stage reads.

### The hash circuit's weights from a host that is checked

`app/src/project_stage.c` turns the binary stage's claim into a sum over the witness's bits, as the prover's `project`. It needs a weight for each of the circuit's 163,325 bits, which follows from the circuit's wires: 421,552 bytes of schedule and the weights of 187,031 derived wires. None of that is secret, and none of it fits the device. So the host holds it, and the device trusts none of it.

- **The schedule** is the same for every proof. `steps.c` reads it once, front to back, and hashes it as it goes. The hash must be the one the app holds (`steps_pin.h`).
- **The weights** are what the host works out from the challenges the device sends it. `weight_check.c` checks all of them with one sum at a secret random point, in that same read of the schedule. Wrong weights pass for about one point in 2^123.
- **Later reads** of the bits' weights must match two digests the stage keeps, which are sums under a secret number.

The stage stops if any check fails, and tells the host no more than that. It reads no part of the witness. A weight the host chose could pull secrets out through the opening, which is why nothing is used before it is checked.

The host sends the bits' weights in the order of the bits' addresses. `hash_bits.c` gives each bit's address whatever it hashes, so the stage needs no table of them.

### The ring switch's rounds by sweeps

`app/src/ring_stage.c` writes the next 800 bytes of the second stream: the 20 rounds of the sumcheck over the witness's 2^20 bits, as the prover's `batch` and `bit_sumcheck`.

The prover folds tables of weights and of bits, megabytes of them. Here a sweep over the witness leaves a table of 16 by 16 sums, which is what four rounds send. A round's message is a sum of products of one weight and one bit. Take every block of 16 rows: the table's entry for places `b` and `c` is the sum, over the blocks, of the weight at place `b` times the bit at place `c`. The first four rounds follow from that table alone. The next sweep does the same with runs of 16 rows folded at those four challenges, and so on. Four sweeps give the 14 rounds over a row, and the last keeps each column's quarters, which the six rounds over a column finish in memory.

A sweep is seven passes, each over a window of the witness made again: a quarter of the rows across the 16 columns that hold the cells and the word additions, four times, then three runs of the columns after them. The weights come from four places.

- **The rows' weights** of the first reduction are a row's weight times a column's. A row's weight costs two powers of the generator, so a pass works it out once for all 16 columns.
- **The pads' weights** come from the first reduction's trees. Each leaf over a pad bit is worked out again from its place, as the BitZ stage does.
- **The hash circuit's weights** come from the host, 2.6 MB a sweep, and must match the projection stage's digests before the sweep sends a round.
- **The equalities' weights** are a stream under a public seed.

`hinoki-probe stages` checks both stages through these bytes, which are the prover's for two keys, and that a spoiled schedule or weight stops them.

Built for the Flex's processor on their own (measured, not run): the projection stage is 4,470 bytes of flash with its two readers and a state of 13,792 bytes, and the ring switch stage is 7,036 bytes and 17,568. With the five claims it reads the ring switch holds 22.8 KB, which is close to what the app has. The ring switch is about 2.3 minutes of arithmetic on a Flex (estimated from counts of products, not run), and the two stages read 16.4 MB from the host, 6 to 8 minutes at the 35 to 44 KB a second the paged prover saw. The host could fold the weights itself after the first sweep, which would cut 7.8 MB of that. Not built.

### The trace packing, and the masks' weights kept by the host

`app/src/trace_stage.c` ends the second stream with the trace packing, 2,080 bytes: 128 values, a blinded sum and two nonces. It turns the ring switch's claim about the witness's bits into one sum over the committed words.

The prover adds the witness's words up by the bits of their public weights. Here one pass over the witness does that, and the rest is arithmetic on 128 sums.

The packing needs the weight of every mask the earlier stages used. The BitZ stage's 540 follow from its challenges, but a round's weight is not known until its layer ends, and the stage has no room to keep them. So it hands the host what each round and each layer leaves of them, reads that back at its end, and hands over the weights themselves (`host_record_put` and `host_record_get` in `host_data.c`).

- **Every record carries a tag**: a keyed BLAKE3 hash of the stream, the record's number and its bytes, under a key that never leaves the device. A reader takes back only what the device handed over, where it handed it.
- **The weights are public.** They follow from the proof's challenges, so the host learns nothing from holding them.

`hinoki-probe stages` checks the bytes, and that a spoiled record stops the stage. Built for the Flex's processor (measured, not run): 4,514 bytes of flash and a state of 7,880 bytes.

### The opening of the commitment

`app/src/open_stage.c` is the rest of the proof, 43,296 bytes for the keys tried: the proof that the committed message, under the weights the packing leaves, comes to its target. It is the prover's BEEP opening, two levels of folds, each followed by rows of its code opened at places the transcript picks.

The prover holds the message and the weights, 128 KB each, and folds both in place. Here:

- **A fold of the first level is a few passes over the message**, made again from the key and the seeds a window of 512 folded words at a time. Four folds take 12, 6, 3 and 2 windows, and the witness is made for 12 of them.
- **The weights are not held.** A word of the witness's bits takes its weight from its place (`open_weights.c`), a mask takes the weight its stage left, and a pad takes what the words that the mixer gives it carry. Each row of weights that a fold adds is a product over the bits of a word's place, so it is kept as its factors, 22 rows in under 4 KB.
- **After four folds the message and the weights are 8 KB each**, and the second level folds them where they are.

A level opens rows of its code with the hashes beside their paths, which needs the whole tree. So each tree is made a second time. For the first level that is the commit stage's 256 passes again. The tree meets those hashes in another order than the proof lists them, and there are too many to hold (about 15 KB), so the host keeps them under tags until the proof takes them. They are part of the proof, so the host learns nothing early.

The second run of a tree must give the root the proof already has, or the stage stops.

`hinoki-probe stages` now runs every stage from a key and the seeds alone: the commit stage's root and values, then each stream. For two keys the bytes are the prover's own proof, and the verifier accepts them. It also checks that a spoiled hash stops the opening.

Built for the Flex's processor (measured, not run): 9,114 bytes of flash and 918 for the weights, a state of 20,800 bytes, and a deepest frame of 1,296. With the packing's claim the stage holds 22.4 KB. Its time is mostly the first tree's second run, about 6.6 minutes by the commit stage's measured time. The folds are about 45 seconds and the second level about 25 (estimated from counts, not run).

What the host does for this prover, all of it public and all of it checked on the device: it holds the schedule, works out the hash circuit's weights, and keeps the masks' weights and the trees' hashes that the device hands it. No secret leaves the device, sealed or not.

### The stages as an app

`app/src/prove.c` runs the stages in the proof's order, from a key and a run's seeds (`prove_run`). It hands its caller the proof's bytes, calls it before each pass, and asks it for the host's data.

It also guards against a glitch. A mask hides one value, so a stage that runs a pass again because a skipped instruction left its counter where it was would send a second value under the same mask. `prove.c` counts the passes itself, and before a pass's bytes leave, the stage's own state has to be at that count. For BitZ and the ring switch that includes the round or sweep that picks the masks. The opening's passes depend on the rows it opens, so there each pass has to start further on than the last did, and a phase or a fold at its first step. A fold that started later would leave out its pads. A run does not start if one of its seeds is all zeros, as it is when the call that draws them is skipped. `hinoki-probe glitch` does eight such glitches, one to a run, and checks that nothing more is sent. It takes 12 seconds, and `sim/check.sh` runs it. What it leaves open is under Limits.

The stages' states take turns in one block of memory, 24,520 bytes on the Flex's processor. So do the claims the stages leave, each kept until the last stage that reads it.

| Claim | Bytes | Written by | Last read by |
| --- | ---: | --- | --- |
| Gates | 1,760 | gate stage | ring switch |
| Bits | 952 | bit stage | ring switch |
| BitZ | 1,144 | BitZ stage | ring switch |
| Binary | 1,248 | binary stage | trace packing |
| Projection | 96 | projection | ring switch |
| Ring switch | 368 | ring switch | trace packing |
| Trace packing | 1,624 | trace packing | opening |

`app/build.sh flex STAGES=1` builds the proof app around this prover, with `app/src/prove_session.c` where the paged prover's session is. It has no paged memory and none of the generated prover. The Zcash app calls either build the same way and by the same name, so a device holds one of them. The default build is 407,643 bytes.

- **The device** derives the spending key as the paged build does (`app/src/spending_key.c`) and takes the Bonsai public key and the SigHash from the call. It checks the call's tag, and works out the Bonsai public key to check that too. It draws the run's seeds from its random generator and hashes the secret ones (`prove_seeds`, see The run's seeds), runs `prove_run`, and clears the block when the run ends or stops.
- **The host** (`host/stages.py`) passes the wallet's request to the Zcash app as `host/serve.py` does. For the proof it serves the schedule and works out the hash circuit's weights with the helper the paged prover uses. It keeps the records the device hands it, puts the proof together and writes the wallet's response around it. It holds nothing sealed, because nothing secret reaches it.
- **Each pass tells the host** it has started, so the device listens to its screen and to USB every few seconds at most.

In the emulator (`STAGES=1 host/speculos.sh flex`) a Flex with the Zcash app and this build pairs with the demo wallet, refuses the three altered key switches and makes the real one, with the key of the emulator's seed. The proof was 59,574 bytes and the demo's chain accepted the transaction (measured, one run on 23 December). A proof's size moves by a few hundred bytes with the rows it opens.

| Stage | Passes | Requests |
| --- | ---: | ---: |
| Commitment | 272 | 275 |
| Pallas gates | 9 | 15 |
| Bit sumcheck | 61 | 83 |
| BitZ | 514 | 1,128 |
| Hash circuit | 18 | 36 |
| Its weights | 1 | 25,121 |
| Ring switch | 28 | 43,661 |
| Trace packing | 1 | 64 |
| Opening of the commitment | 436 | 2,864 |

That is 73,247 requests, with 17.1 MB to the device and 0.8 MB from it. The paged prover's Flex build made about 326,000 requests there, with 77 MB to the device and 45 MB from it.

Another run there went as it should. With `TAMPER=steps` the host serves a schedule with one byte spoiled, and the app stops in the weights stage, where it reads the schedule and checks its hash.

The app was 377,443 bytes of flash, of which 198 KB are the gate stage's tables and the witness's curve table. Its data take 29,464 of the Flex's 36,864 bytes of RAM, which leaves a stack of 7,400. The run used 6,624 of it, with the Zcash app's share (measured in the emulator). What `witness_start` keeps has since taken 64 bytes of the stack, which left 7,336. With the operating system's USB stack the app is 372,827 bytes and the stack 8,956.

The BitZ leaves' arithmetic has since lost its branches (see What the staged prover shows its host). The build with that change is the same size and ran there once more: a proof of 59,414 bytes in 73,237 requests, which the demo's chain accepted, on the same 6,624 bytes of stack (measured, one run on 23 December).

The checks of the call (see How it works) added 3,056 bytes, for 380,499. The build with them ran there once: 64 requests for the Bonsai public key before the first stage and 73,331 in all, a proof of 59,990 bytes that the demo's chain accepted, and 6,472 bytes of stack (measured, one run on 23 December). `hinoki-probe bonsai 300` gets the Zcash app's Bonsai public key from `bonsai.c` for 300 of 300 made-up spending keys. On a Flex that key should take 35 to 40 seconds (estimated, from 296,000 BLAKE2s blocks and the 84 µs a BLAKE3 block took there).

The call has since taken the form of Ledger's own (see How it works), for 380,507 bytes. The build with that ran there once: a proof of 59,862 bytes in 73,334 requests, which the demo's chain accepted, on 6,496 bytes of stack (measured, one run on 23 December).

The fixes for a host that lies and the hashing of the seeds came after that (see A host that lies and The run's seeds). That build is 378,467 bytes of flash and has run in the emulator only, twice with the demo wallet, on the same 6,624 bytes of stack (see A host that lies to the device's binary).

A Flex has run this prover four times over HID, all on 23 December (measured, one run each). The first two were before that change. The first was the build before the join: an app of its own with a made-up key, on the statement before the one that commits to the Bonsai public key, which has 32 fewer bits of witness. It wrote a proof of 59,286 bytes in 58 minutes 23 seconds, and the verifier accepted it. The second was the build of the emulator's first run, with the Zcash app (`host/device.sh` with `STAGES=1`) and the device's own key. The Zcash app paired, refused the three altered key switches and had the real one signed, and it wrote a proof of 59,830 bytes in 58 minutes 11 seconds from the tap on Start. The demo's chain accepted the transaction. The paged prover took 105 minutes 51 seconds alone and 107 minutes 56 seconds with the Zcash app, on the same Flex over the same link.

| Stage | Passes | Requests | Alone | With the Zcash app | Third run | This build |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Bonsai key | 64 | 64 | | | 19 s | 19 s |
| Commitment | 272 | 275 | 6 min 57 s | 6 min 50 s | 6 min 7 s | 6 min 8 s |
| Pallas gates | 9 | 15 | 10 s | 11 s | 9 s | 10 s |
| Bit sumcheck | 61 | 83 | 1 min 50 s | 1 min 48 s | 1 min 39 s | 1 min 39 s |
| BitZ | 514 | 1,128 | 21 min 22 s | 21 min 28 s | 20 min 58 s | 21 min 0 s |
| Hash circuit | 18 | 36 | 1 min 23 s | 1 min 24 s | 1 min 24 s | 1 min 24 s |
| Its weights | 1 | 25,119 | 6 min 12 s | 6 min 11 s | 6 min 15 s | 6 min 10 s |
| Ring switch | 28 | 43,653 | 12 min 11 s | 12 min 10 s | 12 min 11 s | 12 min 1 s |
| Trace packing | 1 | 64 | 6 s | 6 s | 6 s | 6 s |
| Opening of the commitment | 432 | 2,826 | 8 min 11 s | 8 min 4 s | 7 min 16 s | 7 min 20 s |

The passes and requests are the first run's. The second made 73,239 requests, with 430 passes over the opening's rows.

- **This build** leaves USB to the operating system, starts without a question and passes on ticks. Its stages took 56 minutes 17 seconds, and the demo's chain accepted the key switch. The proof was 60,086 bytes, in 73,339 requests. The stack went 6,520 bytes deep of 8,956. The Flex asked for no PIN at the handover, the link stayed up, and it did not lock.
- **The third run** was the build with the checks of the call, the masked rows, the guards and the hashed seeds. Its stages took 56 minutes 24 seconds with the Bonsai key's, and the demo's chain accepted the key switch. The proof was 58,806 bytes, in 73,256 requests. The stack went 6,512 bytes deep of 7,336, 40 more than in the emulator. The Flex asked for its PIN at the handover again, and this time the USB link went quiet until the host reset it.
- **With the Zcash app** the device asked for its PIN again as the Zcash app handed over, as it does for the paged build (see The two apps on a Flex). The link did not go quiet this time. The user's PIN and tap on Start took 5 minutes 29 seconds, which the time above leaves out. The stack went 6,664 bytes deep of 7,400, with the Zcash app's share, 40 more than in the emulator.
- **The first run** made 73,199 requests, with 17.1 MB to the device and 0.8 MB from it. The Flex did not lock and the link did not drop.
- **Its stack** went 5,928 bytes deep of 7,400, eight more than in the emulator.
- **The weights and the ring switch are mostly the link.** Their 68,772 requests took 18 minutes 23 seconds, 16.0 ms each. At the paged prover's packet times the whole run's link time is about 15 minutes (estimated, this run did not time its packets).
- **The emulator's times were no guide.** The Flex took 8 to 13 times as long as the emulator for the stages that mostly hash and make the witness, 32 times for BitZ and 104 times for the hash circuit, whose time is products in the large field.

The first run's app took 735 blocks of 512 bytes on the device, 376,320 bytes (from its install script).

The session's callbacks are a constant that holds addresses, so it passes them through the SDK's `PIC`. The emulator stopped at the first call without it.

## Ideas tried and dropped

- **512-byte pages.** 4 percent fewer requests than 256-byte pages at the same RAM, for twice the bytes.
- **Not sending pages of zeros.** About 27,000 of the pages written out were all zeros. Skipping them in the page cache would tell the host which pages are zero, and that can follow the witness. The zeros that came from clearing new tables are gone another way (see Changes to the prover). The rest are real data and are sent like any other page.
- **Binaryen's inlining.** `wasm-opt -Oz` made the app 16 KB bigger, because `wasm2c` and the C compiler then inline again. With its inlining off it saves 10 KB.
- **Less kept while a small coset is encoded.** The Flex's cache is too small for the BEEP stage's cosets (see Limits). A 1 KB encoding block took 1 percent off the Flex's page round trips for 5 percent more field multiplies. Folding a coset's root without keeping its tree levels, and copying only the opened rows, moved the count by 1 percent or less either way, which is what a change in the compiler's inlining moves it.
- **Other eviction policies.** Replaying a trace of the first version under the best possible eviction (Belady's) saved 20 to 25 percent. Restructuring the stages saved more. On the prover as it is now the same replay saves 15 percent of fetches and 20 percent of sends. It needs a host that knows the coming accesses. See Ideas not tried.
- **The hardware AES in one call.** The SDK's whole-buffer AES (`cx_aes_iv_no_throw`) is library code that makes the same system call for every block (`lib_cxng/src/cx_aes.c`). There is no call that takes a page.
- **Freeing the half a fold leaves behind.** Each sumcheck round halves its tables with `truncate`, which frees nothing, so pages of the dead half still in the cache are sealed and sent when they are evicted. Telling the cache about them took 520 of 132,000 page sends away and added 374 round trips (simulator, 96 data pages). A dropped page still shares its round trip with the fetch that replaces it, and marking it dropped touches counter pages.
- **Reading the files further ahead.** The device reads its files in parts of 272 bytes, in 37,650 requests. A larger part needs a buffer in RAM, and a kilobyte of buffer is four data pages. The other way is for the host to send the next parts unasked. The step stream and the two weight files are read in turn, with page swaps between, so some of what is sent ahead is thrown away. Modelled on a run's own read order, one or two parts ahead halve the requests and waste 2,900 to 5,700 parts. At the HID rates that saves about a minute of a run.
- **Asking for a whole answer at once.** On its own USB interface the app asked for an answer's first packet alone, because that packet says how long the answer is. It could have asked for 192 bytes from the start. The Flex's USB chip hands over one packet whatever is asked for, so there is nothing to gain.
- **The chip's own multiplier for the field.** `cx_bn_gf2_n_mul` multiplies in GF(2^128) on the chip's arithmetic unit and gives the same products as `rt/gf.c`. It takes four system calls a product. On the Flex a product took 1.56 ms that way (measured), against 0.025 ms in software.
- **A USB chip that keeps listening.** If the chip, asked for 192 bytes, went on taking packets until it had them, the app need not ask again after each one, which would save a system call for two packets in three. The app was told to count on that for one timed test on the Flex, and the run stalled at its second request. The chip waits to be asked for each packet. The switch is gone.
- **A store with two places for a page.** The store has one slot for each page number. Giving each page a choice of two, with the one used longer ago replaced, is the usual cure when pages push each other out of a small store. It did nothing here: 107,082 pages fetched where there were 109,969, and 133,188 flash writes where there were 111,801, because neighbours no longer share a flash page (simulator). Keeping neighbours together gave 109,574 and 112,080. The store runs out of room, not out of luck with page numbers.
- **The two commands for a packet in one system call.** The Flex refuses it (see USB transport). For each packet from the host the app tells the USB chip twice: that its turn is over, and to take the next packet. Sent together they would save one of the three system calls a packet costs, about two minutes of a run by the measured 0.177 ms a call. The emulator stops at the first such send too, in either order.
- **A field multiply from short multiplies.** Each 32-bit carry-less product is sixteen long multiplies. Taking its upper half by reversing the bits, as BearSSL's `ctmul32` does, needs twice as many short ones. That pays only on a core whose long multiply is slow, and the Flex's is not: a long multiply timed no slower than a short one in the same loop (measured). Not built.
- **Turning the reverse walk round.** Listing each slot's terms flattens the derived wires and does not finish. Keeping their sums in host-assigned registers was modelled at 140,000 to 340,000 page misses a walk, against about 80,000 for the walk as it was. The host does the walk now.
- **Fetching the next page along.** Three in four misses are for the page after one fetched a moment before, so an answer could carry both. Two pages in an exchange need 1.1 KB more in four buffers, which is five cached pages. A replay of the build's trace with those gone takes the swaps from 281,381 to 204,302, but most of what a swap costs is its bytes, and there are 5 percent more of them. At the measured rates it saves 2.6 minutes over HID. Handing over a changed page early, when an exchange has nothing else going out, needs no RAM and saves 1.4. Neither is built. The replay gives today's cache the simulator's own counts exactly.
- **Changes to the prover that did not pay.** Seven were taken out on 21 December, after each was left out in turn on the build without a store. Moving the prover's memory by a few bytes shifts a run by up to 2,500 round trips on its own, and six were inside that. The seventh proved the sixteen-leaf product layer from the packed rows, for 8,700 round trips. It gives a wrong claim on tables of fewer than sixteen rows a lane, and the cause was not found. Prices from a build with a store do not carry over: the two-pass coset encoding is worth nothing there and 42,000 round trips without one.

## Ideas not tried

- **Sending both ways at once.** A swap sends a page each way, one after the other. The host could start sending the page it expects to be asked for next.
- **Folding the weights on the host.** The ring switch reads the slots' weights twice, 2.6 MB each time. The second read only folds them by public challenges. The host could send the folded tables, about a tenth of the bytes, and the device could check them against a random sum it takes during the first read. The host would need the circuit's address map. Estimated at 3 percent of the bytes and requests.
- **Two rounds for each pass over the auxiliary GKR lanes.** A round reads every page of a lane, and binding its challenge reads them again. The next round's sums could be taken during the first read, as polynomials in the challenge to come, so that two rounds need one pass. With the 72 data pages the Flex build had, the rounds over these lanes are 37,000 of the BitZ stage's 119,000 page misses (`SLOTS=72 CTR=16 sim/profile.sh BitZ`), so this is worth several percent of requests, not the 2 percent first estimated.
- **Not storing the BitZ factors.** `bitz::reduce` is another 28,000 of those misses. The factors of the large checks are public and are written out, read back to build the trees, and read again after GKR. They could be worked out again each time, for more generator powers.
- **A wider power table again.** A run takes 1,004,544 generator powers, each 10 multiplies with the six-bit window: 10 million of its 21.8 million products. The exponents are random 64-bit numbers (half of them have their top bit set, measured in the simulator), so none is short. An eight-bit window takes 7 multiplies for 28 KB more flash, which is 3 million products and about 74 seconds at the measured 24.5 µs. A ten-bit window takes 6 for 112 KB. The store wants the same flash.

The ideas below came out of a review on 20 December with two outside models. The counts are from the simulator. The times are estimates. Five more from that review are built (see Less work for each access and each packet), and two were measured and dropped.

- **Streams in place of requests.** A sealed page is 272 bytes and takes five 64-byte packets, and every request waits for its answer. Packed end to end, the pages, files and proof of the Flex build with 72 data pages were about 1.86 million packets against 2.40 million. That needs the host to send pages before they are asked for, so it has to know the order. The file reads alone are worth about a minute: see Ideas tried and dropped.
- **A host that follows the proof.** The order of page requests depends on the verifier's challenges and on nothing secret. A host that is given each proof message as it is made could run the prover's own code on a made-up witness and know the coming requests. It could then push pages, pack them, and advise the device which page to evict and which dirty page will never be read again. A wrong hint costs time or stops the run, since a dropped page has no sealed copy under its counter. One reviewer's replay of the Flex build, when it had 72 data pages, with that knowledge took the page swaps from 290,432 to 243,970 and the pages sealed or opened from 399,025 to 302,308. Advice learned from one witness does not carry to another, because the challenges differ. In a replay of 21 December the best eviction alone takes the swaps from 281,381 to 253,277, and pages fetched from 232,244 to 189,234. At the measured rates that is about 11 minutes over HID. With two pages for each exchange, and the five cached pages their buffers cost, it is about 17.
- **Leaf hashes kept by the host.** The binary commitment hashes every leaf with its own secret 32-byte salt (`commit_salted`), so a leaf hash tells the host nothing. The device could send the leaf hashes in the clear, keep only the root, and check the paths the host returns when it opens rows. A wrong path gives a proof that does not verify.
- **Public pages.** `sim/public.py` runs the prover with fixed challenges under three spending keys and three blinding seeds. 41,486 of 132,911 pages sent had the same bytes in every run, and 73,868 of 201,215 fetches brought such pages back. They need a tag and no cipher, and the host could supply them from its own copy. The allocator mixes public and secret buffers on one page, so this needs a separate arena for public tables.
- **Native BLAKE3.** The hash is 8 KB of flash as converted Rust. In C it would be a fraction of that, and the larger tables and faster loops above need the room.

Measured and found to be nothing: fetches of pages that are then overwritten whole. A replay that knows nothing of freed buffers finds 40,634, and the cache's count of pages entered without a fetch is 42,000 above the replay's.

A second review with the same two models went on 20 December, while the timed run was on the device. Four of its ideas are built (see Less work for each access and each packet), and so are the store in the app's flash and the fewer system calls for each packet. The chip's multiplier was measured and dropped. The rest are below. A count is from the simulator or a replay of its trace. A time is the reviewer's estimate unless it says otherwise, and none is checked.

- **An isochronous endpoint into the device.** A full-speed bulk packet is 64 bytes, so a sealed page is five packets and five exchanges with the USB chip. An isochronous packet can be up to 1,023 bytes, one each millisecond. The SDK names the endpoint type. A first try on the Flex, with 64-byte packets, took the device off USB. A lost packet is not sent again either. A packet that comes before the app has asked the chip for it is lost too, where a bulk packet waits, so the host would need a signal from the device before each one. Estimated at 4 to 9 minutes before that signal's cost.
- **More data pages from the app's own buffers.** The USB stack and the app hold seven buffers of about 300 bytes. In the simulator the Flex's count only falls from about 94 data pages up: 270,822 round trips at 81, 260,379 at 94 and 256,379 at 96. That takes 3.4 to 3.9 KB.
- **A lighter cipher for the seal** (Ascon-128a). The seal takes 0.42 ms a page on the Flex (measured), so all of a run's seals are under three minutes and there is little left to take.
- **The prover compiled for ARM, not through WebAssembly.** One reviewer counted 69 percent of page touches on the WebAssembly stack, which is paged memory like the rest. Native code would keep its stack in RAM, which the Flex has little of. A large change, estimated at 10 to 16 minutes. A replay of the trace agrees on the touches and not on the gain: the stack is 71 percent of touches but only 8,405 of 251,881 page fetches, because it holds about 11 of the 81 data pages and those stay in RAM.
- **The key as a flat, pinned stream.** Decoding the key takes 12,023 requests. The host could send it already laid out, with its digest fixed in the app.
- **No weights for derived wires.** 3.4 MB of the 10.2 MB the device reads are the weights of derived wires. A different form of the weight check might not need them.
- **Smaller changes to the prover**, a minute or two each by estimate: the 32 short auxiliary lanes of BitZ as one vector, a workspace of its own for the BEEP encoding, the commitment's coset loop turned inside out, and four rounds of the bit sumcheck from a 16 by 16 table.

## Limits

- **The handover between the two apps has two good tries on one Flex** with the build with `STAGES=1`, and none over WebUSB or Bluetooth. Before that build left USB to the operating system, the device asked for its PIN there every time and the link could go quiet, and the paged build still does that (see The two apps on a Flex). A missing proof app has been tried only in the emulator (see Calls that are refused). No other device has run the two, nor has the emulator run any but the Flex's.
- **The build with `STAGES=1` has run with the Zcash app on one Flex, three times, and once as it is here** (see The stages as an app). It has 2,436 bytes of stack to spare there, with the Zcash app's share on it.
- **A run with `STAGES=1` makes the witness from the spending key 833 times**, where the paged prover does it once. The same steps on the same key let an attacker who measures the device average the noise away. Only the operating system's multiplication by ask is made once. The app's own arithmetic in the rest has no protection against that.
- **`prove.c`'s guards against a skipped instruction do not cover the mask of a single value.** They stop the skips found that bared a whole message: the 25 column sums of the bit sumcheck, half the folds' bits in BitZ, and the opening's first fold without its pads. A skip where one value takes its mask still gets through. Three were tried on the ARM code, with the interpreter of `hinoki-probe binary` (23 December). A skipped `commit_mask` call sent one 16-byte value of a BitZ round bare, another put one mask on two values, and a skipped XOR sent the mask in place of half a column sum. That was not a search, so there can be others. Two glitches in one run are not covered either, and nor is a stuck bit.
- **Nothing shows the caller that the proof app is this one.** It calls whatever app has the name "Hinoki binding", which gets the Zcash app's RAM and maybe its path permission. The SDK has no way to name an app's hash or its signer, so this rests on Ledger's review of what it signs, and on the user for an app that Ledger didn't sign.
- **The paged build doesn't work out the Bonsai public key.** It checks the call's tag, and has 1,957 bytes of flash left.
- **The proof app has 260 bytes of stack to spare** on the Flex, with the Zcash app's share on it (measured in the emulator). The call's present form takes 96 of what was spare.
- **The demo's chain is not Zcash.** It checks the proofs and the key switch as Vizor's demo does. Signing a payment with the new key is not here.
- **One finished device run of the proof, on one Flex.** It was with a patched SDK, which is not in this change. The twelve other finished runs are of the version before it. One run of that version, without the wake-up call, stopped halfway. The power-off timer is the likely cause, not a proven one (see Locking, as seen on the device). `FAST=1` has run only in the emulator. No Nano S Plus has run any of it.
- **The page seal puts Ledger's ChaCha20 and keyed BLAKE3 together as encrypt then MAC**, and that composition needs review. The tag covers the nonce and the encrypted page, and is checked before the page is decrypted. Neither has the protection against power analysis that the hardware AES has. Nor does the prover's own arithmetic on the witness.
- **Only the Nano S Plus and Flex builds of the proof have been run.** The Flex build has 20 KB of data pages. In the BEEP stage it takes 29,000 requests where the Nano S Plus build takes 16,000. In the simulator that stage's page reads stay high up to 84 data pages and halve at 96, so what a coset's encoding keeps in use seems to lie between the two. Stax has the same RAM and builds the same way, and Apex builds too, but neither has been run. The Nano X has 28 KB of RAM and is out of scope.
- **The Flex's screens are plain.** The home screen is two lines and a Quit button. The SDK's home screen and its settings pages took 20 KB of flash, and with them the build had 564 bytes left.
- **Ledger's build image cannot build this.** It has no `wasm-opt`, `wasm2c` or Rust target for WebAssembly, and the generated C is not in the repository.
- **The app holds off the auto-lock and the power-off** for as long as a run lasts. A product needs a decision on leaving a device unlocked for that long.
- **Stack overflow** is caught only by the SDK's canary. In the emulator the Nano S Plus build used 6,064 bytes of a 6,548-byte stack region before there were two apps, and the Flex build here uses 6,864 of 7,124. A redraw of the progress takes 542 bytes on a Flex, and is put off while less than 800 are free. BLAKE3 keeps about 500 bytes of state on the stack while it tags a page.
- **The store in flash has three device runs**, keeps pages unsealed, and wears flash whose endurance is not known. See A store in the app's flash.
- **A version counter that runs out stops the run.** A data page can be written out 32,512 times, and 128 pages can pass 127 times. In the simulator a run's busiest page is written out 501 times with the Flex's cache, and 71 pages pass 127.
