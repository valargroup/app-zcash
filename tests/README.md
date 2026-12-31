The `application_client` directory contains the minimalist python client for crafting and sending APDUs to the application.
It is extracted in order to be able to be used in both tests setup.

The `standalone` directory contains the standalone tests of the application, when it is started from the Dashboard of the device (main use case).

The `swap` directory contains the tests of the **SWAP** feature of the application, when it is started by the Exchange application through the `os_lib_call` API.
This setup needs the Exchange and Ethereum binaries compiled.

PCZT Orchard spend-authorizing signatures are verified against the action's
randomized verification key and an independently computed transaction digest.
Retained signature vectors must verify too. Byte-for-byte comparison is not
appropriate when an optimization changes how many blinded SDK operations consume
the emulator's deterministic random stream before the randomized signature.

Recipient-reuse regressions cover malformed recipient keys, wrong ownership, rho,
rseed and nullifiers for Orchard and Ironwood. The crypto unit tests compare raw
and validated-recipient nullifiers and reject mismatched account/base material.

`test_pczt_key_reuse.py` uses distinct public notes and randomized keys to cover
multiple real spends, leading dummy actions, both pools, wrong account/rk after
cache reuse, and recovery with a fresh valid transaction. Orchard signatures are
checked with the independent Python verifier. See `key-reuse/README.md` for the
separate on-device key-vector harness covering both normalization signs.

The NU7 and NU8 PCZT tests check each signature against a digest the device had no part in:
`sighash-vectors/` rebuilds the fixture transactions with `zcash_primitives` and prints their
NU8, NU7 and NU6.3 signature digests, and each signature must verify under its own branch and
fail under another. `sighash-vectors/export_fixtures.py` writes the fixture
fields it reads; the run command is in `sighash-vectors/src/main.rs`. `bonsai-vectors/` does the
same for v7 transactions that pay or spend PQ coins, with Zakura's Common crates, and prints the
wallet's Bonsai keys for the Speculos seed.

The synthetic branch `0x42e13093` exercises the same transactions under an ID unknown to the
device. To reproduce its V6 and V7 digests, use isolated copies of the reference dependencies.
In each generator's protocol crate (`zcash_protocol` and `zakura-protocol`, respectively),
change only the NU8 branch value from `0x42e13092` to `0x42e13093` in `consensus.rs` and run
the generator on the same fixtures. Use the resulting NU8 payment digests for the synthetic
branch. Keep the firmware and its dependencies unchanged.

### Proving V7 payments signed by Speculos

Build the host tool in release mode outside the device workspace as described in
`bonsai-vectors/src/main.rs`. Its `--withdrawals` mode regenerates
`tests/v7_withdrawals.json` from the public Speculos seed and synthetic note trees.
Run `--shielded` on the exported cases to regenerate the transaction IDs,
signature digests, review addresses and fees. Common applies the standard NU8
fee rule to the encoded sizes of PQ transparent inputs, legacy inputs and
outputs, and the number of actions in each pool. For example, a single Bonsai
input costs 250,000 zatoshis at the standard rate. The device displays the
actual fee and leaves fee selection to the wallet.

Regenerate [the 32-input fixture](testnet/pq_32.json) with the host tool's
`--pq-32` option. The Testnet test requests signatures in reverse order,
checks each against its input digest and saves them in transaction order.
The offline checker compares the regenerated fixture before using those
signatures to finalize the payment with PQ change.

Set `V7_SIGNATURE_DIR` to a fresh writable directory shared by both emulator
runs and the host. Run `test_pczt_v7.py` and `test_bonsai.py` with the Mainnet
app, then `test_pczt_testnet.py` and `test_bonsai_signing_testnet.py` with
the Testnet app. Use the test environment and run from the repository root.

```sh
bash tests/bonsai-vectors/verify-withdrawals.sh "$ZAKURA_CLONE" "$VECTOR_BINARY" "$V7_SIGNATURE_DIR"
```

The clone must contain the revision pinned in the script. The host rebuilds
the PCZTs, checks action signatures, creates and verifies Halo 2 proofs and
adds binding signatures. Common signs dummy spends with its own dummy keys.
The final transaction ID must match the unsigned effects. An isolated copy of
Zakura verifies the serialized transactions with the supplied previous coins,
checks the fee and runs the mempool fee and PQ input standardness checks.
For PQ spends it also checks that paying 10,000 zatoshis would fail fee policy.

These checks use synthetic anchors and previous coins. They do not access live
chain state, submit transactions to a mempool or access a physical wallet.

`test_usb_reply.py` pauses emulator ticker events to verify immediate USB HID
replies and sends overlapping commands during review to check that approval and
rejection still apply to the original transaction. The ticker test is
emulator-only and does not establish physical USB, BLE or NFC timings.
`test_error_cmd.py` checks strict short/extended APDU lengths, four-byte empty
commands and successful communication after framing errors.

The app runs the SDK's `io_new` path (1.37.1 or later) on every supported target.
`io-regression/` compiles that SDK I/O source against a scripted OS: framing
errors, built-in replies, overlapping commands during review, rejection of every
APDU on a locked device, and the swap panic handler's return to Exchange. See
[APDU.md](../docs/APDU.md) for the locked-device contract.
