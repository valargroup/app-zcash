# Hinoki key binding proof on a Ledger (prototype)

A Ledger Nano S Plus has 40 KB of RAM. The low-memory Hinoki prover needs several megabytes. This prototype runs the prover on the Ledger anyway by keeping 25 KB of the prover's memory in RAM and parking the rest on the host, one encrypted 256-byte page at a time.

The prover is not a copy. It is `halo2_proofs`'s device prover, the one a Keystone's firmware depends on, built for a device that pages its memory (`--cfg hinoki_paged`). It proves orchard's key switch authorization, and orchard's verifier accepts the proof, from the simulator and from the Flex app in Ledger's emulator (Speculos). No device has run this build yet.

Until 21 December the prototype held a 22,000-line copy of an older prover and proved an older statement, checked byte for byte against a Keystone run. A real Flex ran that build six times: in 4 hours 58 minutes with the first device build, in 92 minutes 30 seconds on 20 December with the build that halves the requests and moves them over a second USB interface, in 86 minutes 15 seconds later that day with a faster seal and less paged arithmetic, in 61 minutes 48 seconds that evening with 256 KB of the app's own flash as a store for pages, and in 56 minutes 22 seconds in the run after it with the prover's Rust built a step further for speed, and in 53 minutes 9 seconds in a sixth run with the 32-bit carry-less product in assembly. Every device figure below is that build's. See With the prover as a dependency for how the two compare. It is not safe to ship. See Limits.

## How it works

The prover is a dependency (`core/Cargo.toml`), compiled to WebAssembly and then to C with `wasm2c`. Every memory access in the generated C goes through a small page cache instead of a flat array. On a miss the app asks the host for the page and, if it needs the room, hands a page back.

The host is not trusted with the pages. Each page leaves the device sealed with ChaCha20-Poly1305 under a key drawn at the start of the run. The nonce is the page's kind, number and version counter, so the host cannot swap two pages or return an old copy. The counters live in pages of their own, sealed the same way, with a 16-bit root counter for each kept in RAM. A counter is one byte. The few pages written out more than 127 times are kept in a small table in RAM (see Less work for each access and each packet).

The seal is computed inside the app (`app/src/chapoly.c`). The first seal used the hardware AES, which takes a call into the operating system for every 16-byte block. On a real Flex those calls came to 9 ms a page, more than everything else the device did between two requests.

When the prover frees a buffer, the allocator tells the page cache. Those pages are not written out, and are not fetched when the memory is used again.

Field arithmetic in GF(2^128) runs natively, outside the paged memory.

The circuit's schedule is public. The host expands it once into a stream of steps in evaluation order, and the device reads it a step at a time. It never decodes a schedule chunk into paged memory. The stream is 422 KB. See The step stream.

The ring switch needs a weight for every wire of the circuit. The weights are public: they follow from the schedule and three of the verifier's challenges. Working them out means walking the schedule backwards with a table of 377,000 running sums, which is what paged worst. So the host does the walk and streams the weights, and the device checks them. See The host's weights.

A sealed 256-byte page does not fit the 255 bytes of a short APDU, or the 272-byte buffer of the operating system's USB stack. So the app brings the SDK's own USB stack (`DISABLE_OS_IO_STACK_USE`) with a 320-byte buffer, and the host sends long answers as extended APDUs.

The app also has a second USB interface for a run's traffic (`app/src/link.c`), because HID reports are the largest part of what is left of a run on a real device. The 92-minute and 86-minute runs on the Flex went over it. See The second USB interface.

A build can also keep pages in the app's own flash, between RAM and the host (`PG_STORE_SLOTS`). The fastest device run so far is such a build. See A store in the app's flash.

## Layout

- `core/` is 220 lines around the prover, as a `wasm32` library: the allocator, the imports, and `prove`, which hands the prover its hooks. The prover's changes for a paged device are in its own repository. See Changes to the prover.
- `rt/` is the paged memory (`pg_cache.c`), the hooks that point `wasm2c`'s loads and stores at it, and the native field arithmetic (`gf.c`). `rt/prover_wasm.sh` builds the prover's WebAssembly as a device gets it, for the app, the simulator and the leak check alike.
- `app/` is the Ledger app. `app/src/session.h` describes the protocol.
- `host/serve.py` is the host side. `host/weights.c` is the host's walk for the ring switch. `host/speculos.sh` runs the app in the emulator, and `host/device.sh` loads it on a Ledger and runs it there, with `host/wait_for.py` to wait for the device. `host/probe.py` times the device's own costs. `host/speculos_link.py` adds a stand-in for the second USB interface to the emulator.
- `sim/` runs the same paged prover on the Mac with counters and a miss profile. `sim/trace.sh` checks whether page requests follow secrets, and `sim/diverge.py` finds the first access that does. `sim/check.sh` runs that and the proof check after a rebuild. `sim/profile.sh` prints where a stage's page misses come from. `sim/model.c` replays a page trace under other cache sizes and policies. `sim/public.py` compares the pages moved by runs under different secrets, to find the ones whose contents are public.
- `probe/` is the host's tool for tests. `probe export` writes the statement's key, step stream and a witness for a made-up spending key, from orchard. `probe verify` checks a proof with orchard's verifier, on the prover orchard pins.
- `data/` is written by `sim/data.sh` with `probe export`: the key, the step stream and a witness, and the same under two other spending keys. Nothing in it is kept in the repository.

## Build and run

Needs Docker with the `ledger-app-dev-tools` image, Rust 1.97.1 with the `wasm32-unknown-unknown` target, and `wabt` and `binaryen` from Homebrew. `core/Cargo.toml` and `probe/Cargo.toml` name the commit of the prover's branch for a paged device, in the halo2 fork.

The simulator takes the page bits, data slots, counter slots and lookaside size. This is the app's configuration.

```bash
sim/build.sh 8 99 10 32 && build/sim-8-99-10-32 data
```

```bash
sim/check.sh
```

```bash
app/build.sh nanos2
```

```bash
host/speculos.sh nanosp
```

The emulator run takes about 6 minutes and writes `build/speculos-nanosp.log`.

Flex and Stax have 36 KB of RAM, so their build takes a smaller cache: 81 data pages and 10 counter pages, where the Nano S Plus has 99 and 10. Of the splits of each RAM tried in the simulator, these took the fewest requests.

```bash
app/build.sh flex PG_SLOTS=81 PG_SLOTS_POW2=128 PG_COUNTER_SLOTS=10
```

To run on a Ledger, copy `host/`, `rt/gf.c`, `rt/gf.h`, `build/gf_powers.h`, `data/` and the app's `app.apdu` and `app.elf` to the machine it is plugged into. That machine needs a `venv/` with `hidapi` and `ledgerblue`. Then someone at the device unlocks it, approves the install and opens "Hinoki binding".

```bash
host/device.sh build/flex flex
```

The script waits for each of those steps, and prints what the USB link measured at the end. A locked device refuses commands before the app sees them, and a run is far longer than any auto-lock. So every 64 requests the app asks the operating system to put the lock off (`BOLOS_UX_DELAY_LOCK`), by 2 minutes (30 seconds in the builds up to the 92-minute run). If the device locks anyway, the server tries the same command again until it is unlocked, and the run carries on.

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

### With the prover as a dependency

Measured on 21 December, on a Mac. Each row has the copy on its statement and the dependency on the key switch authorization, built and run the same way. The statements differ, so the rows compare the two builds as wholes.

| | The copy | The dependency |
|---|---|---|
| Lines of the prover in this repository | 22,064 in 44 files | none |
| Prover's WebAssembly code at `z` | 294,663 bytes | 294,843 |
| Flex app's flash, 81 data pages | 401,507 bytes | 403,043 |
| Requests, Flex app in the emulator at 192, 192 | 314,586 | 316,322 |
| Round trips, simulator at `z`, 99 data pages | 255,156 | 261,672 |
| Paged accesses, the same run | 921 million | 913 million |
| Step stream | 325 KB | 422 KB |
| Proof | 59,446 bytes, the Keystone run's | 59,446 to 59,894 bytes in three runs, by the device's random bytes, each verified |
| Leak table at `z` | clean | clean |
| Spoiled weights | stopped, three ways | stopped, three ways |

No device has timed the dependency. By the request counts it should take about as long as the copy did.

### With the copy

Measured with the Nano S Plus build in Speculos, unless marked otherwise.

| | |
|---|---|
| Proof | 59,446 bytes, identical to the expected proof |
| RAM | 34,344 bytes of statics (25,344 of them the cache's data pages) and a 6,608-byte stack region, of which the run used 5,304 |
| Flash | 403,542 of 409,600 bytes |
| Requests to the host | 293,051: 255,158 page swaps, 37,650 stream reads and the rest setup |
| Bytes moved | 69 MB to the device, 41 MB from it |
| USB reports | 2,131,814 64-byte HID reports (computed from the message sizes) |
| Prover memory | 8.9 MB at its peak, held by the host as 31,505 sealed pages |
| Time on a device | Not measured for the Nano S Plus. On a Flex, 86 minutes 15 seconds for the build that fits the SDK's 400 KB, and 53 minutes 9 seconds for one with a store in flash, the prover built at `s` and the carry-less product in assembly |

No Nano S Plus has been timed. The Flex build has the smaller cache and takes 314,598 requests. See On a Ledger Flex. At the end of an emulator run `host/serve.py` prints an estimate from the rates of the first device run over HID, which the second USB interface has since beaten.

### On a Ledger Flex

Six full runs, all on one Flex (OS 1.7.2), each ending with the proof the device expected, byte for byte:

| Run | Build | Requests | Time |
|---|---|---|---|
| 19 to 20 December, over HID | `build/flex`: the hardware AES seal, the first step stream | 608,118 | 4 hours 58 minutes |
| 20 December, 14:03 | `build/flex-next`: the seal in the app, the second USB interface, half the requests | 312,232 | 92 minutes 30 seconds |
| 20 December, 15:51 | `build/flex-probe`: a faster seal, products returned in registers, `-O2` for three files, no empty answers | 314,598 | 86 minutes 15 seconds |
| 20 December, 18:08 | `build/flex-store1024`: a 256 KB store in the app's flash, one system call fewer for each packet in | 199,568 | 61 minutes 48 seconds |
| 20 December, 19:12 | `build/flex-s-store1024`: the prover's Rust at `s`, the store read in place, shorter word loads and stores | 196,159 | 56 minutes 22 seconds |
| 20 December, 20:11 | `build/flex-s-asm-store1024`: the 32-bit carry-less product in assembly | 196,159 | 53 minutes 9 seconds |

The split of the last four, as `host/serve.py` timed them:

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

The sixth run is 6 minutes 51 seconds inside one hour. The wait is 58 percent of it, and most of that is the prover's own work, which no change to paging or USB reaches. See The prover built for size or for speed.

The second run in more detail. On 20 December the Flex ran the build in `build/flex-next` over the second USB interface, with 64-byte receives and 192-byte sends, and found the proof it expected, byte for byte. The run took 92 minutes 30 seconds for 312,232 requests. The device did not lock, and its stack went 5,348 bytes deep.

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
| Seal one 256-byte page | 0.222 ms |
| The same with the seal written for size, which the 92-minute run used | 0.667 ms |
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

A HID report takes about two USB frames of a millisecond each. That fits a device that needs a little over a millisecond for each packet and then waits for the host's next poll, which HID allows once a millisecond. The second USB interface has no such poll.

Locking, as seen on the device:

- The auto-lock stopped the first runs after two minutes. The SDK's wake-up call (`UX_WAKE_UP`) does not hold it off. `BOLOS_UX_DELAY_LOCK` does: the finished run went its 4 hours 58 minutes without a lock.
- A run that was locked for almost three minutes carried on when the device was unlocked.
- One run went silent after a lock and an unlock, with the app still open. A USB reset from the host brought it back. The cause is not known. It happened again on 20 December, in the second of two lock and unlock cycles that day, and the reset cleared it again.
- The builds up to the 92-minute run put the lock off 30 seconds at a time, and only while requests come. When the host stops, the device locks 30 seconds later. Both locks on 20 December came that way, between one timed test and the next. The 92-minute run that followed was not locked once. The app now puts the lock off 2 minutes at a time, and the 86-minute run with that was not locked either.

### The second USB interface

HID reports were two of the five hours of the finished run on the Flex, at about 2 ms for each 64 bytes. With the AES seal gone and the requests halved, they are the largest part of what is left. Two things about HID could explain the 2 ms. The host may offer or ask for a report only once a millisecond. And the secure element and the USB chip make one exchange for every report.

So the app adds a second interface with two bulk endpoints (`app/src/link.c`). The host may retry a bulk packet at once. A message there is a two-byte length and then its bytes, with no command around it. A run moves to it when the START command carries two sizes:

- `gather` is how many bytes the app asks the USB chip to collect from the host in one exchange.
- `hand` is how many bytes the app hands the USB chip to send in one exchange.

With both at 64, every exchange is one packet, as on HID. The SDK's commands take up to 255 bytes. Whether the USB chip's firmware gathers several packets into one receive, or splits a longer send into packets, is not documented. If it does, a page moves in two or three exchanges and not five.

Each piece the app hands the USB chip goes in one system call. The chip's command is six bytes and then the piece, and the SDK's `USBD_LL_Transmit` sends those as two calls. `app/src/link.c` writes the six bytes in front of the piece, over bytes it has already sent, and makes one.

The emulator only serves HID, so `host/speculos_link.py` stands in for the USB chip on the new endpoints. Four full runs of an earlier Flex build each gave the expected proof:

| Run | Sizes | The stand-in |
|---|---|---|
| HID, with the new interface present | none | not used |
| Link | 64, 64 | one packet for each exchange |
| Link | 192, 192 | gathers and splits |
| Link | 192, 255 | splits, but hands over one packet however many the app asked for |

```bash
LINK=192,192 host/speculos.sh flex
```

`LINK_GATHER=0` makes the stand-in hand over one packet at a time. Of the builds as they are now, the Flex build ran over HID and at 64 and 192 without gathering, and the Nano S Plus build over HID. These runs check the app's and the host's side of the framing. They say nothing about a real USB chip, or about time.

`serve.py --early` answers a swap while it arrives. A swap's first packet names the page the app wants, so the host sends that page while the page the app hands over is still coming. 104,452 of the Flex build's 274,339 swaps carry a page each way. The app needed no change, because it listens while it sends. In the emulator the Flex build ran this way at 64 and 64 and at 192 and 255, and the Nano S Plus build at 192 and 192, and each gave the expected proof. On the Flex it gained nothing: see the table below.

On the Flex each setting was timed for the first 90 seconds of a run, on 20 December, with the build as it is now:

| Sizes | Requests in 90 s | A packet into the device | A packet out of it | |
|---|---|---|---|---|
| HID, the finished run | | 1.86 ms | 2.18 ms | |
| 64, 64 | 7,536 | 1.49 ms | 1.60 ms | |
| 192, 64 | 7,550 | 1.47 ms | 1.60 ms | The chip hands over one packet at a time anyway |
| 64, 192 | 8,354 | 1.46 ms | 0.63 ms | The chip splits a send into packets |
| 64, 255 | | | | The link failed 33 seconds in and the device was back on its dashboard |
| 64, 64 with `--early` | 7,537 | 1.14 ms | 2.07 ms | Time moves from sending to receiving |
| 192, 64 with `--early` | 7,552 | 1.14 ms | 2.07 ms | The same |

```bash
LOAD=0 LINK=64,192 STOP_AFTER=90 host/device.sh build/flex-next flex-link-64-192
```

What they show:

- A bulk packet is quicker than a HID report, by a fifth into the device and a quarter out of it. A request with nothing to seal or work out waits 1.64 ms, where it waited 4.83 ms on HID.
- The USB chip does not gather. Asked for 192 bytes, it hands over 64.
- The chip does split a send of 192 bytes. The page's first packet then comes 1.7 ms later, and each packet after it takes 0.63 ms and not 1.60. That is about 2 ms off each page sent, and 11 percent more requests in the 90 seconds.
- A send of 255 bytes fails. Whether the limit is the chip's or the system call's, and where between 193 and 255 it lies, is not known.
- Answering a swap early gains nothing. The secure element takes one packet at a time, whichever way it is going.
- By these figures a packet costs about 0.7 ms for the exchange and 0.8 ms for its 64 bytes. That split is worked out from the 192-byte send and is not measured directly.

The full run that followed used 64 and 192, and its rates held for the 92 minutes: 1.62 ms a packet in and 0.65 ms out. See On a Ledger Flex.

The host side needs `libusb1` in `venv/`.

A link run of the Flex build takes 2,288,385 packets where HID takes 2,291,096 reports, so one packet for each exchange gains only what a bulk packet gains over a report. With 192 and 255, the page swaps take 57 percent of the exchanges they take at 64 (worked out from the message sizes).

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

As Flex apps in the emulator, over the second USB interface. Each gave the expected proof:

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

The host sees which page the device asks for and when. `sim/trace.sh` runs the prover with the verifier's challenges held fixed, under three streams of random bytes from the device, which seed its blinding, and three spending keys. For each stage it compares the order of the pages touched and of the buffers freed, and the work between touches, which is what timing would show.

Every stage agrees across all five runs. The copy's first version differed in ten of seventeen stages. The dependency reports seven stages where the copy reported seventeen, so a difference would be harder to place, though no harder to see: the hashes cover every touch either way. The same build with its real challenges differs from the third stage on when the random bytes change, which shows the check can see a difference.

The check runs on the prover as a device build gets it: the same Rust level and the same size pass, `z` unless `CORE_OPT` says otherwise. Run it with the device build's `CORE_OPT`. What a compiler makes of a choice between two values differs by level, so a clean table at one level says nothing about another.

Until 20 December the check ran on the simulator's build, at level 3, and was clean there, while every device build was at `z` or `s`. At those levels the BitZ stage differed. Two choices in `pcs/bitz`, both in code the port had unchanged, had become a branch or a read from one of two addresses: the last step of `Canonical::double`, and the sign of a coefficient in `pallas_bridge`. Each follows a value the verifier has too, a pad weight or a column the proof announces, so neither told the host a secret. But the check cannot tell such a difference from a real one, and one could have hidden behind them. Both are now free of branches, and the table is clean at `z` and at `s`. The proof and the page requests did not change, and the run makes 1.2 million more paged accesses of 668 million. The device runs so far were of builds without these two changes.

This is a test, not a proof. It covers the inputs it was run with. The challenges it holds fixed are public in a real run.

## The host's weights

The ring switch folds the witness against a weight for each of the circuit's 163,325 slots. A slot's weight is the weight of the gate that writes it plus the weight of every expression it appears in, and the circuit's 214,231 derived wires pass their own weights down the same way. The weights depend on the schedule and on three public challenges, and on nothing secret.

`host/weights.c` works them out with one reverse walk of the step stream. The app sends the challenges in a `REQUEST_WEIGHTS` message, and reads the answer back as two more files: the slots' weights, then the derived wires', 16 bytes each.

The device can't take them on trust. Its next messages are sums of weights times witness bits, so a host that chose the weights could read the witness out of the proof. For a made-up example, a weight of 1 on one slot and 0 on the rest turns a sum into that slot's bits.

So the device checks them before it uses them for anything that leaves it. Each weight is defined by one linear equation. The device multiplies every equation by a secret random number and adds them up, and the total has to be zero. That takes one forward read of the step stream and no table of wires:

- The number for wire `n` is entry `n` of the equality table of a secret point of 19 coordinates. It is a product of three entries from small tables, and a 64-entry accumulator brings the cost to about one field multiply for each wire an expression names.
- Wrong weights pass with a chance of at most 19 in 2^128.
- The slot weights are read once for each pass of the stage. The first read gives a digest, the same random sum over the slot weights alone, and each later read has to match it.
- A failed check stops the prover. Until the check passes, the weights only touch sealed memory.

The check only holds while the host does not know the point. The device draws it from its random number generator, through the prover's `Device::fill_random`.

`sim/check.sh` flips one bit in the slots' weights, in the derived wires', and in the slots' on their second read. Each run stops.

## The step stream

`DeviceKey::expand_schedule` in the prover writes the schedule as one record for each step, in the order the prover takes them, and `probe export` calls it. The first version wrote every step out whole and came to 5.57 MB. The device reads the stream twice, which took 46,418 requests. For the copy's statement the stream came down to 325 KB, and the two reads to 2,712. For the key switch authorization it is 422 KB and 3,514. The format is described in the prover's `lowmem/compact.rs`, and `host/weights.c` reads the same bytes.

- The counters are not written. Gates, products and derived wires are numbered in the order they come, and a gate writes the slot after the last one written.
- A wire is written as its distance back from the counter it belongs to, which is a small number for most wires.
- A run of additions is a run of bits.
- A step that repeats one of the last two, with every wire moved along by as much as the counters moved, is one or two bytes. Most of the circuit is such repeats.

## Changes to the prover

These were made in the copy and are now on the prover's own branch for a paged device, in the halo2 fork. What only suits such a device is behind `--cfg hinoki_paged`: the step stream, the host's weights, the powers from flash, the stored tree levels and the split weight tables. The rest, mostly the sums under a mask, is in every build of the prover, and what it costs a phone or a Keystone has not been measured. See Limits.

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
- A large table that starts as zeros is not written to when it is made. `vec![zero; n]` wrote every page of it, so each page went to the host as zeros and came back when the table was filled. The allocator now hands such a block over with its pages marked fresh (`zeros` in the prover's `mod.rs`).
- `lowmem::active()` is a constant in a paged build, which lets the compiler drop the full-memory prover.
- `--cfg hinoki_fixed_challenges` is a test-only build used by `sim/trace.sh`.
- The prover takes its hooks as values (`PagedDevice`, lent through `Device`), and links only the field's products and the generator's powers by name, each half of a result by its own call: a WebAssembly function returns 128 bits through memory, which the device would page.

The page cache writes a page that is about to be overwritten whole without fetching it first.

### Fewer passes over paged memory

The prover often builds a table, then reads it for a round's sums, then reads it again to fold it. On a device each of those is the whole table over USB. With the zeroed tables above, these changes took the simulator's run from 489,121 page round trips to 258,042 with 96 data pages (246,819 with the 99 the app has now):

- **Bit sumcheck.** The dense tables are written once, and the round over them is summed while they are written. Six rounds are proved from the packed witness before the tables are made, where the original had five, which halves them. The swapped copy of the witness and the table of interval weights are gone: both are worked out when wanted.
- **Product sumcheck.** The table of right values is built after the second challenge, at a quarter of the size it had after the first.
- **BitZ congruences and fingerprints.** Their terms are public and quick to work out, so they are produced in one pass and not kept as lists of megabytes.
- **GKR.** The row masks are laid out so that the rows a pass reads together sit together. Each layer's first rounds are proved straight from the packed rows, and a table is made only once it is down to 256 rows, with the round over it summed as it is filled. The layer of sixteen-leaf products is proved that way too, so the largest table the forest kept is never made. The auxiliary lanes bind a challenge and sum the next round in one pass, and take their equality table as two small factors. The auxiliary trees' large levels are written in one pass, and none is read back to make the next.
- **BEEP.** Row weights are worked out when read and not tabulated. A pad is drawn again from its place in the stream and not read back from 32 KB of them. The message is read where it is, and its polynomial comes from the pass that gives the evaluations.
- **Commitment.** A table that was paged out as it was built, and back in for each use, is worked out an entry at a time.

The price is device arithmetic: more of a round is worked out from the source each time. Two of the changes, the GKR rounds from packed rows and the sixth packed round of the bit sumcheck, took 40,000 page round trips off and raised the prover's memory accesses from 455 million to 527 million (simulator counts). What that costs in time on a device is not measured.

### Less work for each access and each packet

These came out of the review under Ideas not tried. None changes the proof, or the leak table of `sim/check.sh`.

- **One-byte version counters.** A counter was two bytes, so a counter page covered 128 data pages. With the Flex's cache only 71 of a run's 31,393 data pages are written out more than 127 times. A counter is now one byte that goes round after 127, and the pages whose counters have gone round are in a 128-entry table in RAM with their number of turns. A counter page covers 256 data pages, and 10 of them in RAM do better than 16 did. The cache's own tables shrank too, and a page is opened straight into its slot and not through a buffer on the stack. Together that gave the Flex 81 data pages where it had 72, and the Nano S Plus 99 where it had 96. In the emulator the Flex build went from 328,325 requests to 312,232 and the Nano S Plus build from 306,576 to 291,832. Stack use fell from 5,860 bytes to 5,348.
- **Loads and stores by the word.** A Ledger app is compiled for a core without unaligned access, so a copy to or from a byte pointer moves one byte at a time. A 64-bit load was eight byte reads. The device build makes 1.00 billion paged accesses, and 931 million of them are words at word-aligned addresses. Those now move as words. The 0.8 million word accesses that are not aligned take the slow path, and bytes and halfwords move as before. It costs no flash. The time saved is not measured.
- **A wider power table.** `gf_power` took 15 multiplies for the lower word of an exponent. With a six-bit window it takes 10, for 3.6 KB of flash. That is 5 million of a run's 27 million field multiplies. Only 1,641 of the 1,004,544 exponents have an upper word, which takes a multiply for each bit set.
- **One system call for each piece sent, and answering a swap while it arrives.** Both are on the second USB interface. See The second USB interface.

Four more were built on 20 December while the timed run went, after a second review (see Ideas not tried). They are in `build/flex-fast`, and with the `PROBE` command in `build/flex-probe`, which the Flex ran in 86 minutes 15 seconds. Together they took 6 minutes off the wait. What each is worth alone is not measured, except that the seal went from 0.667 ms a page to 0.222.

- **A seal written for speed.** `app/src/chapoly.c` was written for size. ChaCha20 now keeps its state in sixteen locals with the double round written out, and Poly1305 writes its 25 products out. It is the same construction: the new seal and the old one agree on 20,000 random pages, and each rejects a changed tag or page. It costs 1 KB of flash.
- **Products come back in registers.** A field product, a carry-less product and a generator power each wrote 16 bytes to a buffer on the prover's stack, which is paged memory. They now return the lower half, and the prover takes the upper half with a second call (`halo2_hinoki_paged_high`, then `host_high`). The simulator's run makes 443 million paged accesses where it made 527 million, and the build is 6 KB smaller. Page round trips moved from 246,819 to 248,115.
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


## Ideas tried and dropped

- **512-byte pages.** 4 percent fewer requests than 256-byte pages at the same RAM, for twice the bytes.
- **Not sending pages of zeros.** About 27,000 of the pages written out were all zeros. Skipping them in the page cache would tell the host which pages are zero, and that can follow the witness. The zeros that came from clearing new tables are gone another way (see Changes to the prover). The rest are real data and are sent like any other page.
- **Binaryen's inlining.** `wasm-opt -Oz` made the app 16 KB bigger, because `wasm2c` and the C compiler then inline again. With its inlining off it saves 10 KB.
- **Less kept while a small coset is encoded.** The Flex's cache is too small for the BEEP stage's cosets (see Limits). A 1 KB encoding block took 1 percent off the Flex's page round trips for 5 percent more field multiplies. Folding a coset's root without keeping its tree levels, and copying only the opened rows, moved the count by 1 percent or less either way, which is what a change in the compiler's inlining moves it.
- **Other eviction policies.** Replaying a trace of the first version under the best possible eviction (Belady's) saved 20 to 25 percent. Restructuring the stages saved more. On the prover as it is now the same replay saves 15 percent of fetches and 20 percent of sends. It needs a host that knows the coming accesses. See Ideas not tried.
- **The hardware AES in one call.** The SDK's whole-buffer AES (`cx_aes_iv_no_throw`) is library code that makes the same system call for every block (`lib_cxng/src/cx_aes.c`). There is no call that takes a page.
- **Freeing the half a fold leaves behind.** Each sumcheck round halves its tables with `truncate`, which frees nothing, so pages of the dead half still in the cache are sealed and sent when they are evicted. Telling the cache about them took 520 of 132,000 page sends away and added 374 round trips (simulator, 96 data pages). A dropped page still shares its round trip with the fetch that replaces it, and marking it dropped touches counter pages.
- **Reading the files further ahead.** The device reads its files in parts of 272 bytes, in 37,650 requests. A larger part needs a buffer in RAM, and a kilobyte of buffer is four data pages. The other way is for the host to send the next parts unasked. The step stream and the two weight files are read in turn, with page swaps between, so some of what is sent ahead is thrown away. Modelled on a run's own read order, one or two parts ahead halve the requests and waste 2,900 to 5,700 parts. At the HID rates that saves about a minute of a run.
- **Asking for a whole answer at once.** On the second USB interface the app asks for an answer's first packet alone, because that packet says how long the answer is. It could ask for 192 bytes from the start. The Flex's USB chip hands over one packet whatever is asked for, so there is nothing to gain.
- **The chip's own multiplier for the field.** `cx_bn_gf2_n_mul` multiplies in GF(2^128) on the chip's arithmetic unit and gives the same products as `rt/gf.c`. It takes four system calls a product. On the Flex a product took 1.56 ms that way (measured), against 0.025 ms in software.
- **A USB chip that keeps listening.** If the chip, asked for 192 bytes, went on taking packets until it had them, the app need not ask again after each one, which would save a system call for two packets in three. The app was told to count on that for one timed test on the Flex, and the run stalled at its second request. The chip waits to be asked for each packet. The switch is gone.
- **A store with two places for a page.** The store has one slot for each page number. Giving each page a choice of two, with the one used longer ago replaced, is the usual cure when pages push each other out of a small store. It did nothing here: 107,082 pages fetched where there were 109,969, and 133,188 flash writes where there were 111,801, because neighbours no longer share a flash page (simulator). Keeping neighbours together gave 109,574 and 112,080. The store runs out of room, not out of luck with page numbers.
- **The two commands for a packet in one system call.** For each packet from the host the app tells the USB chip twice: that its turn is over, and to take the next packet. Sent together they would save one of the three system calls a packet costs, about two minutes of a run by the measured 0.177 ms a call. The emulator stops at the first such send, in either order, so it was not tried on a device.
- **A field multiply from short multiplies.** Each 32-bit carry-less product is sixteen long multiplies. Taking its upper half by reversing the bits, as BearSSL's `ctmul32` does, needs twice as many short ones. That pays only on a core whose long multiply is slow, and the Flex's is not: a long multiply timed no slower than a short one in the same loop (measured). Not built.
- **Turning the reverse walk round.** Listing each slot's terms flattens the derived wires and does not finish. Keeping their sums in host-assigned registers was modelled at 140,000 to 340,000 page misses a walk, against about 80,000 for the walk as it was. The host does the walk now.

## Ideas not tried

- **Sending both ways at once.** A swap sends a page each way, one after the other. The host could start sending the page it expects to be asked for next.
- **Folding the weights on the host.** The ring switch reads the slots' weights twice, 2.6 MB each time. The second read only folds them by public challenges. The host could send the folded tables, about a tenth of the bytes, and the device could check them against a random sum it takes during the first read. The host would need the circuit's address map. Estimated at 3 percent of the bytes and requests.
- **Two rounds for each pass over the auxiliary GKR lanes.** A round reads every page of a lane, and binding its challenge reads them again. The next round's sums could be taken during the first read, as polynomials in the challenge to come, so that two rounds need one pass. With the 72 data pages the Flex build had, the rounds over these lanes are 37,000 of the BitZ stage's 119,000 page misses (`SLOTS=72 CTR=16 sim/profile.sh BitZ`), so this is worth several percent of requests, not the 2 percent first estimated.
- **Not storing the BitZ factors.** `bitz::reduce` is another 28,000 of those misses. The factors of the large checks are public and are written out, read back to build the trees, and read again after GKR. They could be worked out again each time, for more generator powers.
- **A wider power table again.** A run takes 1,004,544 generator powers, each 10 multiplies with the six-bit window: 10 million of its 21.8 million products. The exponents are random 64-bit numbers (half of them have their top bit set, measured in the simulator), so none is short. An eight-bit window takes 7 multiplies for 28 KB more flash, which is 3 million products and about 74 seconds at the measured 24.5 µs. A ten-bit window takes 6 for 112 KB. The store wants the same flash.
- **Fetching the next page along.** Three in four misses are for the page after one fetched a moment before. The 512-byte result says little about this, because it also halved the number of pages held.

The ideas below came out of a review on 20 December with two outside models. The counts are from the simulator. The times are estimates. Five more from that review are built (see Less work for each access and each packet), and two were measured and dropped.

- **Streams in place of requests.** A sealed page is 272 bytes and takes five 64-byte packets, and every request waits for its answer. Packed end to end, the pages, files and proof of the Flex build with 72 data pages were about 1.86 million packets against 2.40 million. That needs the host to send pages before they are asked for, so it has to know the order. The file reads alone are worth about a minute: see Ideas tried and dropped.
- **A host that follows the proof.** The order of page requests depends on the verifier's challenges and on nothing secret. A host that is given each proof message as it is made could run the prover's own code on a made-up witness and know the coming requests. It could then push pages, pack them, and advise the device which page to evict and which dirty page will never be read again. A wrong hint costs time or stops the run, since a dropped page has no sealed copy under its counter. One reviewer's replay of the Flex build, when it had 72 data pages, with that knowledge took the page swaps from 290,432 to 243,970 and the pages sealed or opened from 399,025 to 302,308. Advice learned from one witness does not carry to another, because the challenges differ.
- **Leaf hashes kept by the host.** The binary commitment hashes every leaf with its own secret 32-byte salt (`commit_salted`), so a leaf hash tells the host nothing. The device could send the leaf hashes in the clear, keep only the root, and check the paths the host returns when it opens rows. A wrong path gives a proof that does not verify.
- **Public pages.** `sim/public.py` runs the prover with fixed challenges under three spending keys and three blinding seeds. 41,486 of 132,911 pages sent had the same bytes in every run, and 73,868 of 201,215 fetches brought such pages back. They need a tag and no cipher, and the host could supply them from its own copy. The allocator mixes public and secret buffers on one page, so this needs a separate arena for public tables.
- **Native BLAKE3.** The hash is 8 KB of flash as converted Rust. In C it would be a fraction of that, and the larger tables and faster loops above need the room.

Measured and found to be nothing: fetches of pages that are then overwritten whole. A replay that knows nothing of freed buffers finds 40,634, and the cache's count of pages entered without a fetch is 42,000 above the replay's.

A second review with the same two models went on 20 December, while the timed run was on the device. Four of its ideas are built (see Less work for each access and each packet), and so are the store in the app's flash and the fewer system calls for each packet. The chip's multiplier was measured and dropped. The rest are below. A count is from the simulator or a replay of its trace. A time is the reviewer's estimate unless it says otherwise, and none is checked.

- **An isochronous endpoint into the device.** A full-speed bulk packet is 64 bytes, so a sealed page is five packets and five exchanges with the USB chip. An isochronous packet can be up to 1,023 bytes, one each millisecond. The SDK names the endpoint type. Whether the USB chip's firmware sets one up, and passes a packet longer than 64 bytes, is not known, and a lost packet is not sent again. A packet that comes before the app has asked the chip for it is lost too, where a bulk packet waits, so the host would need a signal from the device before each one. Estimated at 4 to 9 minutes before that signal's cost.
- **More data pages from the app's own buffers.** The USB stack and the app hold seven buffers of about 300 bytes. In the simulator the Flex's count only falls from about 94 data pages up: 270,822 round trips at 81, 260,379 at 94 and 256,379 at 96. That takes 3.4 to 3.9 KB.
- **A lighter cipher for the seal** (Ascon-128a). The faster ChaCha20 seals a page in 0.22 ms on the Flex (measured), so all of a run's seals are under two minutes and there is little left to take.
- **The prover compiled for ARM, not through WebAssembly.** One reviewer counted 69 percent of page touches on the WebAssembly stack, which is paged memory like the rest. Native code would keep its stack in RAM, which the Flex has little of. A large change, estimated at 10 to 16 minutes. A replay of the trace agrees on the touches and not on the gain: the stack is 71 percent of touches but only 8,405 of 251,881 page fetches, because it holds about 11 of the 81 data pages and those stay in RAM.
- **The key as a flat, pinned stream.** Decoding the key takes 12,023 requests. The host could send it already laid out, with its digest fixed in the app.
- **No weights for derived wires.** 3.4 MB of the 10.2 MB the device reads are the weights of derived wires. A different form of the weight check might not need them.
- **Smaller changes to the prover**, a minute or two each by estimate: the 32 short auxiliary lanes of BitZ as one vector, a workspace of its own for the BEEP encoding, the commitment's coset loop turned inside out, and four rounds of the bit sumcheck from a 16 by 16 table.

## Limits

- **Six finished device runs, on one Flex, all of the copy.** The build with the prover as a dependency has run in the simulator and the emulator only. The sixth, on 20 December, had the store in the app's flash, read in place, the shorter word loads and stores, the prover built at `s` and the product in assembly. `FAST=1` has run only in the emulator. The two choices made free of branches in the BitZ bridge (see Page requests and secrets) are later and have run only in the simulator. No Nano S Plus has run any of it.
- **The witness comes from a file**, for a made-up spending key. The device does not work it out from a key. A Keystone's firmware does, with orchard's `key-switch-device` feature. That synthesis measured 228 KB of WebAssembly code at `z`, and the Flex app has 6.5 KB of the SDK's 400 KB to spare.
- **The prover's branch is not merged.** `core/Cargo.toml` names a commit on a branch of the halo2 fork. Most of its changes apply to every build of the prover, and three of them replace a loop that ran on several cores with one that does not. Their cost on a phone and on a Keystone has not been measured, and a paged build cannot run the prover's own tests, which need `std`. Only this prototype's simulator and emulator runs cover it.
- **The public files are not authenticated.** The key, step stream and witness are read from the host as they come. A real app would pin a digest of the key and stream. The host's weights are the exception: the device checks them.
- **The page seal is this prototype's own ChaCha20-Poly1305** and needs review. The version written for speed matches OpenSSL on 302 pages and the version it replaced on 20,000. It has none of the protection against power analysis that the hardware AES has. Nor does the prover's own arithmetic on the witness.
- **Nano S Plus and Flex builds only.** The Flex build has 20 KB of data pages. It took 314,598 requests in the emulator and the same on the device. In the BEEP stage it takes 29,000 requests where the Nano S Plus build takes 16,000. In the simulator that stage's page reads stay high up to 84 data pages and halve at 96, so what a coset's encoding keeps in use seems to lie between the two. Stax has the same RAM and should build the same way, but was not built. The Nano X has 28 KB of RAM and is out of scope.
- **The Flex's home screen is two lines and a Quit button.** The SDK's home screen and its settings pages took 20 KB of flash, and with them the build had 564 bytes left before the second USB interface went in. Without them, and with the products returned in registers since, it has 7.1 KB to spare, and the Nano S Plus build 6.1 KB.
- **The second USB interface is not behind the lock.** The SDK turns HID commands away while the device is locked. Messages on the new interface do not pass that check. The app puts the lock off during a run, so this has not come up, but a product would have to decide it.
- **The app holds off the auto-lock** for as long as a run lasts, and shows only its home screen meanwhile. A product needs a screen that says what the device is doing, and a decision on leaving a device unlocked for hours.
- **Stack overflow** is caught only by the SDK's canary. The Nano S Plus build's stack region is 6,608 bytes and the emulator run used 5,304 of them. The Flex build's is 7,200 bytes. The build that ran on the Flex for 92 minutes had 7,232 and used 5,348 there. A Flex build with a store has 7,360 and used 5,488 in the emulator, or 5,624 with the prover built for speed.
- **The store in flash has three device runs**, keeps pages unsealed, and wears flash whose endurance is not known. See A store in the app's flash.
- **A version counter that runs out stops the run.** A data page can be written out 32,512 times, and 128 pages can pass 127 times. In the simulator a run's busiest page is written out 501 times with the Flex's cache, and 71 pages pass 127.
