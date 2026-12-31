# APDU commands

This document describes the app-specific APDU commands used by the Zcash app.
All commands use `CLA = 0xE0`. Unless stated otherwise, `P2 = 0x00` and the
APDU data payload is at most 255 bytes.

The standard BIP32 path encoding used by key/address commands is:

- `path_len u8`
- `path_len` big-endian `u32` path components

Example: `m/32'/133'/0'` is encoded as one length byte `0x03`, followed by
three big-endian `u32` components.

String responses are encoded as:

- `len u16` big-endian UTF-8 byte length
- UTF-8 bytes

PCZT command payload framing is documented separately in
[PCZT_APDU.md](./PCZT_APDU.md).

## Status words

Beyond `0x9000`, these are the app-specific codes a host has to map. Each is
stated again with the command that returns it.

| Status word | Name | Meaning |
| --- | --- | --- |
| `0x6986` | `ConditionsOfUseNotSatisfied` | The request contradicts what the user approved — chiefly a change output whose account is not the one being spent. |
| `0xB007` | `BadState` | The command has no meaning in the current phase: a continuation opened before the review, or any round resuming a finished transaction. |
| `0x6A80` | `IncorrectData` | Malformed payload, or a derivation path outside the shape the command accepts — including a malformed output extension block or user address receivers, a shielded output declared for an account it does not decrypt under or for the account being spent, and user address receivers on a declared output that pays an internal address of its account. |
| `0x6A82` | `ProofAppNotInstalled` | The "Zcash Prover" app, which proves a key switch, is not on the device. |
| `0x6A84` | `NotEnoughMemorySpace` | An allocation the device refused: retained memo text past its per-transaction budget, a shielded action's ciphertext buffer the heap cannot hold, an Orchard derivation past the per-run cap, outputs declared for more than four other accounts, a key switch whose review the heap cannot hold, or a transaction whose remaining parse it cannot hold. Where the outcome depends on which shielded outputs belong to the account (the output budgets, a review the heap cannot draw), the transaction is refused with `Deny` instead. |
| `0x6B00` | `WrongP1P2` | The P1/P2 combination has no meaning for this command. |
| `0x6F03` | `RngFailure` | The hardware random number generator reported a failure. No signature is produced. |
| `0x6985` | `Deny` | The user rejected the review, or the warning shown before it when an output address cannot be checked against the one the user entered, or the device refused the transaction with `Transaction cannot be verified` where the review would start (see `PCZT_APDU.md`). |

Under swap, refusals reach the host as `IncorrectData`: the Exchange app maps
every application error code onto it, so the finer codes this app defines serve
its own logs rather than host discrimination.

`0x6901` `CmdNotAccepted` comes from the SDK when another application command
arrives while a command is still being processed, including during review. Wait
for the original command to finish before retrying. The SDK's built-in commands
(`CLA = 0xB0`) get the same answer while a command is in flight, except
GET_VERSION, which is answered so that a host can still identify the app.

An APDU whose payload length differs from its declared length, in the short or the
extended form, is refused by the SDK before it reaches the app, with `0x6E03`
`BadLen`, a word distinct from the app's own `0x6700` length error. While a command
is in flight it gets `0x6901` `CmdNotAccepted` instead, like any other frame. A command with
no data may use either the four-byte form or an explicit `Lc = 0x00`.

Because such a frame never reaches the app, it leaves a signing session in progress
untouched: a PCZT or legacy round keeps the state built by the frames before it, and
the host may resend the frame correctly and continue. An error the app raises on a
frame it has received still ends a PCZT session.

## Locked devices

When a PIN is configured and the device is locked, every APDU is answered `0x5515`
`DeviceLocked` before it is decoded, whatever its class: Zcash instructions and the
SDK's built-in commands (`CLA = 0xB0`: app name/version, quit, certificate load)
alike, including those queued while a screen is displayed. The SDK applies the check
to each received frame before any decoding (`ledger_device_sdk` 1.41.0,
`src/io_new/event.rs`), and its legacy I/O path applies the same check
(`src/io_legacy.rs`). The app holds no lock check of its own.

## Accepted derivation paths

The app is installed with two BIP32 prefixes: `44'/133'` for the transparent tree
and `32'/133'` for the shielded one. The OS refuses anything outside them, but the
app checks the prefix itself and answers `IncorrectData` (`0x6A80`), because an OS
refusal surfaces through the derivation syscall as an abort rather than as a
status word.

Beyond the prefix, each command constrains the shape it accepts, and the
constraint differs by purpose: signing needs to know whether a path is a change
path, whereas key export must not dictate a shape to the host. The requirement is
stated with each command below.

The testnet build (`variant_testnet`) is installed with `44'/1'` and `32'/1'` instead,
and accepts coin type `1'` only; a mainnet build accepts coin type `133'` only. In
both builds, any other coin type is refused with the status word the command uses for
a path outside its prefixes.

## Legacy transparent signing commands

Four commands implement the transparent and V4-Sapling signing flow the app inherits from
the legacy Bitcoin app: the host builds the transaction incrementally, and each input amount
is authenticated by a device-issued *trusted input* rather than trusted from the wire.

The INS values and their semantics are those of `app-bitcoin-legacy`
(`lib-app-bitcoin/apdu/apdu_constants.h`), whose `doc/btc.asc` specifies the payload framing.
Only the deviations below are Zcash-specific; the shielded flow uses the PCZT commands instead.

| INS | Name | P1 | P2 |
| --- | --- | --- | --- |
| `0x42` | `GET_TRUSTED_INPUT` | `0x00` first chunk, `0x80` next chunk | `0x00` |
| `0x44` | `HASH_INPUT_START` | `0x00` first chunk, `0x80` next chunk | `0x05` Sapling, `0x80` continue |
| `0x4A` | `HASH_INPUT_FINALIZE_FULL` | `0x00` more, `0x80` last, `0xFF` change info | `0x00` |
| `0x48` | `HASH_SIGN` | `0x00` | `0x00` |

Zcash deviations:

- `GET_TRUSTED_INPUT` reads V4, V5 and V6 previous transactions. The transaction being signed
  (`HASH_INPUT_START`) must be V5: V4 and V6 are refused with `IncorrectData` (`0x6A80`), a V6
  transaction being signed through the PCZT commands instead. `P2 = 0x05` selects the Sapling
  variant and `0x80` continues an in-progress hash.
- The header's `consensus_branch_id` must be one the protocol defines — Sprout's `0`, then
  Overwinter through NU8 — or the transaction is refused with `IncorrectData` (`0x6A80`). The
  transaction being signed (`HASH_INPUT_START`) must moreover have a version its branch can
  carry: a V5 transaction under a branch that predates NU5 is refused the same way. A previous
  transaction given to `GET_TRUSTED_INPUT` keeps the branch id the host sends, which for V4 does
  not even enter its txid.
- Anchor streaming depends on the version: a V5 Orchard bundle commits to its anchor in the
  hashed preimage, whereas in a V6 transaction both shielded bundles moved the anchor to the
  authorizing digest (ZIP 229), which a trusted input never computes — so the host streams no
  anchor at all.
- `HASH_INPUT_FINALIZE_FULL` with `P1 = 0xFF` supplies change information, which the app uses
  to decide which outputs to display for approval. The change path must be a five-component
  BIP-44 path with purpose, coin type and account hardened and the address index unhardened,
  and its account must be the one the signing path spends from — otherwise the app parses the
  transaction but refuses to sign it, with `ConditionsOfUseNotSatisfied` (`0x6986`) on the
  `0x48` that asks for the signature. Change is filtered out of the review, so an output
  returning to another account would otherwise be paid without ever being displayed.
  When every output is change, the review shows each of them by amount, as
  `Output #i privacy` `Public (transparent)`, and by the account of the change path, named
  by its ordinal from 1 (`1st Account` for account `0`), never by its address: a change
  address is internal to the wallet, which never shows it to the user.
  Change information is accepted once per transaction; a second `P1 = 0xFF` is refused with
  `ConditionsOfUseNotSatisfied`.
- The path of the `0x48` that asks for the signature must be a five-component BIP-44 path with
  purpose, coin type and account hardened; change and address index are the host's. Any other
  shape, a ZIP-32 account path included, is refused with `ConditionsOfUseNotSatisfied`
  (`0x6986`).
- One signature is released per transparent input of the reviewed transaction. A `0x48` that
  asks for a signature when the transaction has no transparent input, or after each input has
  been signed, is refused with `ConditionsOfUseNotSatisfied` (`0x6986`).
- The outputs sent with `0x4A` start with their CompactSize count, which must be between 1 and
  8; any other count is refused with `IncorrectData` (`0x6A80`).
- **The review runs on the first `HASH_SIGN`, not at the end of `HASH_INPUT_FINALIZE_FULL`.**
  `locktime` and `expiry_height` only reach the device with the eleven-byte header that
  `HASH_SIGN` carries, so reviewing earlier would ask the user to approve a transaction whose
  validity window is still unknown and which the host could then choose freely. The host order
  is unchanged — `0x4A` outputs, then the eleven-byte `0x48` header, then `0x44`
  FIRST+CONTINUE, then the `0x48` that asks for the signature — but the APDU that carries a
  user refusal is now the first `0x48` rather than the last `0x4A`.
- A `HASH_INPUT_START` continuation (`P2 = 0x80`) is refused before the review has happened or
  after the transaction has completed, and no legacy round may resume a transaction the device
  has already finished. Both answer `BadState` (`0xB007`).

## INS_GET_WALLET_PUBLIC_KEY

- INS: `0x40`
- P1:
  - `0x00`: derive without displaying the address
  - `0x01`: display the transparent address for user approval
- P2: `0x00`
- Data: BIP32 path. With `P1 = 0x00`, only the prefix is constrained — purpose `44'` or `32'`
  followed by the Zcash coin type, both hardened — so the host may request the
  two-component prefix itself, an account-level path, or any deeper one. With `P1 = 0x01`, the
  path must be one the app signs from: a five-component BIP-44 path with purpose, coin type and
  account hardened. A path outside these rules, or one whose prefix components are not hardened,
  returns `IncorrectData`. The hardening bit is part of the comparison: the app
  declares `44'/133'` and `32'/133'`, so an unhardened prefix is a path the OS
  will not derive, and it answers that by taking the app down rather than with a
  status word.
- Response:
  - `public_key_len u8`
  - secp256k1 public key bytes, currently 65 bytes
  - `address_len u8`
  - transparent address ASCII bytes
  - chain code `[u8; 32]`

If P1 is `0x01` and the user rejects the address, the command returns `Deny`
with an empty response.

## INS_GET_FIRMWARE_VERSION

- INS: `0xC4`
- P1: `0x00`
- P2: `0x00`
- Data: empty.
- Response: 8 bytes:
  - legacy version prefix `0x38`
  - architecture id `0x30`
  - app major version `u8`
  - app minor version `u8`
  - app patch version `u8`
  - SDK major version `u8`
  - SDK minor version `u8`
  - API level `u8`

## INS_GET_VK

- INS: `0x50`
- P1:
  - `0x00`: start a viewing-key response
  - `0x80`: continue a pending viewing-key response
- P2:
  - `0x00`: unified full viewing key
  - `0x01`: Orchard full viewing key bytes
- Data:
  - P1 `0x00`, P2 `0x00`: Orchard BIP32 account path followed by transparent BIP32 account path.
  - P1 `0x00`, P2 `0x01`: Orchard BIP32 account path.
  - P1 `0x80`: empty.

  Both P2 modes require the Orchard path to be exactly the three-component ZIP-32
  account form `m/32'/<coin_type>'/<account>'`, with purpose and coin type
  hardened and the account hardened; the transparent path of the unified mode must
  likewise be the three-component account form `m/44'/<coin_type>'/<account>'`,
  with purpose and coin type compared hardening bit included and the account
  hardened. The two accounts must match. Anything else returns `IncorrectData`.
  The restriction applies to both modes, not only the unified one: a viewing key
  exposes an account's entire shielded history, and the confirmation screen shows
  the key bytes rather than the path it came from.
- Response:
  - P2 `0x00`: string response containing the UFVK.
  - P2 `0x01`: raw Orchard FVK bytes.

The response is chunked into APDU response payloads of at most 255 bytes. Use
P1 `0x80` with empty data until the full response has been collected. For UFVK,
the first two response bytes encode the total UTF-8 string length.

The command displays the requested viewing key on the device before returning
the first response chunk, naming the account the key belongs to alongside it
by its ordinal from 1 (`1st Account` for account `0`).
User rejection returns `Deny` with an empty response.

Both P2 modes derive an Orchard key, so this command draws on the same
per-run derivation cap as `INS_GET_SHIELD_ADDR` and answers
`NotEnoughMemorySpace` (`0x6A84`) past it.

## INS_GET_SHIELD_ADDR

- INS: `0x51`
- P1:
  - `0x00`: derive without displaying the address
  - `0x01`: display the address for user approval, accepted with P2 `0x00` and `0x02` only
- P2:
  - `0x00`: unified address string response
  - `0x01`: raw Orchard address bytes
  - `0x02`: as `0x00`, with the account's address that commits to its Bonsai key. A prototype, see
    [INS_KEY_SWITCH](#ins_key_switch)
- Data:
  - P2 `0x00` and `0x02`: Orchard BIP32 account path followed by transparent BIP32 address path.
  - P2 `0x01`: Orchard BIP32 account path.
- Response:
  - P2 `0x00` and `0x02`: string response containing the unified address.
  - P2 `0x01`: raw Orchard address bytes.

If P1 is `0x01` and the user rejects the address, the command returns `Deny`
with an empty response.

P1 `0x01` combined with P2 `0x01` returns `WrongP1P2` (`0x6B00`), before any
derivation, so a request destined for rejection consumes no Secure Element
resources. A raw Orchard receiver
has no encoding the holder could read back against their own wallet, so there
is no screen this mode could show, and answering a request for the user's
confirmation without asking for it is what the refusal prevents.

P2 `0x02` is for account 0 only, and returns `IncorrectData` for any other. With
P1 `0x00` it returns `WrongP1P2`: a wallet that prepared a key switch works the
address out itself, and needs the device only to show it. Where
`INS_KEY_SWITCH` isn't supported, neither is this mode.

Every P2 mode derives an Orchard key, and the Secure Element does not reclaim
what such a derivation consumes until the next power cycle. The app therefore
caps the derivations of one run and answers `NotEnoughMemorySpace` (`0x6A84`)
past the cap. The ceiling sits well above a session of normal use.

## INS_PCZT_HEADER

- INS: `0x52`
- P1: `0x00`
- P2: `0x00`
- Data: PCZT magic bytes, PCZT version, and `common::Global` fields.
- Response: empty.

This command resets the transaction context and starts a new PCZT payload. It
must be sent exactly once before any PCZT bundle command. See
[PCZT_APDU.md](./PCZT_APDU.md#pczt_header) for the exact payload layout.

## INS_PCZT_TRANSPARENT_INPUT

- INS: `0x53`
- P1:
  - `0x00`: first APDU packet for this command
  - `0x80`: continuation APDU packet
  - `0x01`: last APDU packet for this command
- P2:
  - `0x00`: PCZT data continues in later PCZT bundle commands
- Data: transparent input fields.
- Response: empty.

This command is always sent, even when the transparent input count is `0`; in
that case the payload contains only CompactSize input count `0`. See
[PCZT_APDU.md](./PCZT_APDU.md#pczt_transparent_input) for the exact payload
layout.

## INS_PCZT_TRANSPARENT_OUTPUT

- INS: `0x54`
- P1:
  - `0x00`: first APDU packet for this command
  - `0x80`: continuation APDU packet
  - `0x01`: last APDU packet for this command
- P2:
  - `0x00`: PCZT data continues in later PCZT bundle commands
- Data: transparent output fields.
- Response: empty.

This command is always sent, even when the transparent output count is `0`; in
that case the payload contains only CompactSize output count `0`. See
[PCZT_APDU.md](./PCZT_APDU.md#pczt_transparent_output) for the exact payload
layout.

An output's `script_pubkey` must be a standard P2PKH or P2SH script. Any other
form, including OP_RETURN, is refused with `IncorrectData`.

## INS_PCZT_ORCHARD_ACTION

- INS: `0x56`
- P1:
  - `0x00`: first APDU packet for this command
  - `0x80`: continuation APDU packet
  - `0x01`: last APDU packet for this command
- P2:
  - `0x00`: PCZT data continues in later PCZT bundle commands
  - `0x01`: this is the final PCZT data APDU (V5 transactions only)
- Data: Orchard action fields, or action count `0` when there are no Orchard
  actions.
- Response: empty.

This command is still sent when a transaction has no Orchard actions. In that
case its payload is only the CompactSize action count `0`.

A shielded output's memo is shown as text only when every one of its bytes is
printable ASCII (`0x20`–`0x7E`) and it fits the review's retention budget.
Anything else is shown as a BLAKE2b-256 digest of the whole 512-byte memo field
instead: a line break, a tab, an accented letter, an emoji, a lead byte above
the text tag, or a memo longer than the budget still allows. Length alone never
forces the digest — a maximum-length printable-ASCII memo is shown in full.
Once even the digest no longer fits the budget the command returns
`NotEnoughMemorySpace` (`0x6A84`). The budget holds two maximum-length memos,
well above what a wallet-built transaction carries. The same applies to
`INS_PCZT_IRONWOOD_ACTION`, which shares the rendering.

An output may declare the account of the seed it pays, in an extension block at
the end of its metadata packet. The device derives that account's viewing keys,
shows the output by that account, named by its ordinal from 1 (`1st Account` for
ZIP 32 account `0`),
only if it decrypts under one of them, and refuses the transaction with
`IncorrectData` otherwise. The output's address follows the account: the
unified address the user entered when the output also carries user address
receivers, its Orchard-only unified address otherwise, and none when it pays an
internal address of the account, where user address receivers are refused with
`IncorrectData`. A fifth distinct
account is refused with `NotEnoughMemorySpace`. The same applies to
`INS_PCZT_IRONWOOD_ACTION`. See
[PCZT_APDU.md](./PCZT_APDU.md#transfers-to-another-account-of-the-seed).

For **V5 transactions**, `P2 = 0x01` on the last APDU marks the PCZT payload
as complete. For **V6 transactions**, the last APDU of this command must use
`P2 = 0x00`; the FINISHED marker moves to the last
`INS_PCZT_IRONWOOD_ACTION` packet instead. See
[PCZT_APDU.md](./PCZT_APDU.md#pczt_orchard_action) for the exact payload
layout.

## INS_PCZT_SIGN_TRANSPARENT

- INS: `0x55`
- P1: `0x00`
- P2: transparent input index to sign.
- Data: empty.
- Response:
  - DER-encoded secp256k1 signature bytes
  - `sighash_type u8`, currently `0x01` (`SIGHASH_ALL`)

The full PCZT payload must have been received and finalized before this command
is accepted. Each transparent input can be signed only once.

If the payload declared a change output, its account must be the one this input
spends from; otherwise the command returns `ConditionsOfUseNotSatisfied`
(`0x6986`) and no signature is produced. Two kinds of output count as change: a
transparent one whose declared path the device recognises as its own, and a
shielded one that decrypts under the account's internal viewing key. Change is
left out of the review, with two exceptions where it is shown by account: when
every output is change, and transparent change when the transaction spends
Orchard or Ironwood value (see
[PCZT_APDU.md](./PCZT_APDU.md#refused-shielded-outputs)). A hidden output
returning to another account would otherwise be paid without the user seeing
it, and a shown one can still be missed. Two change outputs
naming different accounts are refused while the payload is parsed.

The same check guards every command that releases a signature over the approved
digest — `INS_PCZT_SIGN_ORCHARD`, `INS_PCZT_SIGN_IRONWOOD` and legacy
`HASH_SIGN` — since any one of them alone is enough to redirect the change.

## INS_PCZT_SIGN_ORCHARD

- INS: `0x57`
- P1: `0x00`
- P2: Orchard action index to sign.
- Data: empty.
- Response: Orchard spend authorization signature `[u8; 64]`.

The full PCZT payload must have been received and finalized before this command
is accepted. Each Orchard action can be signed only once.

If the payload declared a change output, transparent or shielded, its account
must be the one this action spends from; otherwise the command returns
`ConditionsOfUseNotSatisfied` (`0x6986`) and no signature is produced. A shielded
spend can pay transparent change, and an Orchard output decrypting under the
internal viewing key is change of the account whose path this action declares, so
the account binding is checked here as it is on the transparent path.

## INS_PCZT_IRONWOOD_ACTION

- INS: `0x58`
- P1:
  - `0x00`: first APDU packet for this command
  - `0x80`: continuation APDU packet
  - `0x01`: last APDU packet for this command
- P2:
  - `0x00`: PCZT data continues in later PCZT bundle commands
  - `0x01`: this is the final PCZT data APDU (V6 transactions only)
- Data: Ironwood action fields. The wire layout per action is identical to
  `INS_PCZT_ORCHARD_ACTION`.
- Response: empty. The device prompts the user for review after receiving the
  FINISHED marker.

The Ironwood action count must be at least `1`; a count of `0` is rejected.
`P2 = 0x01` on the last packet of this command marks the full V6 PCZT payload
as complete and triggers the device review screen. See
[PCZT_APDU.md](./PCZT_APDU.md#pczt_ironwood_action) for the exact payload
layout.

## INS_PCZT_SIGN_IRONWOOD

- INS: `0x59`
- P1: `0x00`
- P2: Ironwood action index to sign.
- Data: empty.
- Response: Ironwood spend authorization signature `[u8; 64]` (RedPallas
  SpendAuthSig, identical primitive to Orchard).

The full PCZT payload must have been received and finalized before this command
is accepted. Each Ironwood action can be signed only once.

If the payload declared a change output, transparent or shielded, its account
must be the one this action spends from; otherwise the command returns
`ConditionsOfUseNotSatisfied` (`0x6986`) and no signature is produced — the same
binding as on the Orchard and transparent signing paths, and an Ironwood output
decrypting under the internal viewing key is change just as an Orchard one is.

## INS_DELEGATE_VOTE

Send one command with INS `0x5A`, P1 and P2 zero and 140 data bytes.
The device supports account zero and refuses swaps. The payload contains
`ZV01`, the build's coin type and account as little-endian u32s, a nonzero
canonical 32-byte randomizer, the 32-byte round ID, the 32-byte vote
authority commitment and the 32-byte TX1 digest.

Approval returns a 64-byte randomized RedPallas signature on the exact
112 bytes `ZcashVoteAuthV1!` followed by the round, commitment and digest.
The device never signs the last field by itself. The wallet and vote
chain check the signature against the randomized key in the delegation
proof. The device displays the commitment and cannot identify its owner
or independently verify note eligibility.

## INS_KEY_SWITCH

A prototype. Prepares a key switch, or builds, shows and approves the transaction that makes one: it
moves account 0's Ironwood or Orchard notes to addresses that commit to the account's Bonsai
(post-quantum) key, and may pay someone from the Ironwood ones. Also does so for a payment from
those addresses, and signs it with that key. Both the spending key and the Bonsai key come from the
seed. The transaction format is the one planned for NU9 and may still change.

- INS: `0x5F`
- P1:
  - `0x00`: first piece of a request
  - `0x80`: next piece
  - `0x02`: the next part of an approved payment's signature, with P2 `0x00` and no data
- P2:
  - `0x00`: more pieces follow
  - `0x01`: last piece
- Data: the next piece of the request, at least one byte. A request is at most 5085 bytes in all,
  with its numbers in little endian and its values in zatoshis. To prepare a key switch it is the
  byte `0x00`. For a transaction it is:
  - `0x01` for a payment, or `0x03` for a key switch
  - the expiry height `u32`
  - the number of JoinSplits `u8`, 1 to 3
  - for each JoinSplit how many inputs and outputs it has, `u8` each, then the inputs and the
    outputs. A key switch's has 10 and 2, and a payment's has 2 and 2 or 5 and 5. An input is
    `address [u8; 43]`, `value u64`, `rho [u8; 32]` and `rseed [u8; 32]`. An output is
    `address [u8; 43]`, `value u64`, `rseed [u8; 32]`, the hash of its payload `[u8; 32]`, an
    extension block with its length `u8` in front, and a memo with its length `u16` in front. The
    block is a PCZT output's, and may only have the user address receivers (tag `0x02`). The memo is
    at most 512 bytes, without the zeros that fill it up, and ZIP 302's empty one has no bytes
  - for a key switch, the number of proofs of old Orchard notes `u8`, then ten notes for each, laid
    out as an input is. JoinSplits and these proofs are at most 3 together

  Notes of value 0 with no memo fill the places that are left over.
- Response:
  - Before the last piece: empty.
  - To prepare one: the secret that the trapdoors of the account's key commitments come from
    `[u8; 32]` and the Bonsai public key `[u8; 36]`.
  - For a transaction: its SigHash `[u8; 32]`. `0x9000` says that the user approved it.
  - For the next part of a signature: up to 255 bytes. All 8954 take 36 commands.

To build a key switch, a wallet also needs account 0's Orchard viewing key,
which it gets from `INS_GET_VK`. This command doesn't return it. For a few
seconds after that one's answer the app shows that it is done, and refuses the
next command with `0x6901`. The wallet sends it again.

Each key switch has a key commitment of its own, so that nobody can link two by
one account. Its trapdoor comes from the secret above and the transaction's
first nullifier, which the commitment also binds.

The app builds the transaction from the request's notes and the account's own keys, as the wallet
does: the nullifiers, the output commitments and their encryption, a key switch's key commitment,
the balances and the fee. The wallet never sends the transaction. It compares the SigHash that comes
back with its own, and has nothing to submit if they differ. An output's `rho` is the nullifier of
the input in the same place.

The app asks before it derives anything: each time whether to prepare a key switch, and for a
transaction whether to check it, unless the user agreed to either earlier in the run. It then works
under a screen that says "Checking the request". That takes longer the first time, when the app
makes the Bonsai public key and saves it. A tag on the saved one says that it is this account's, and
with another seed or passphrase the app makes and saves that one's key instead. A rejection there or
in the review returns `Deny`. A key switch on a device without the "Zcash Prover" app returns
`ProofAppNotInstalled` before any question.

A transaction that spends a note twice or one that isn't the account's, that has no output to review
or more than six, or whose fee is over 0.005 ZEC returns `IncorrectData`. So does a key switch that
has Ironwood notes of any value and a proof of Orchard notes, that has an output at one of the
account's old addresses, or that spends Orchard notes and has an output to review that isn't change,
and a payment that spends a note of any other address than the Bonsai key's. The app works out those
addresses itself and takes none from the wallet. It can't check what an output's payload hash is of,
and only binds it in the signed message. The transaction's tree roots are not in the request, since
the signed message doesn't cover them.

Every request draws on the same per-run derivation cap as `INS_GET_SHIELD_ADDR`. A next piece with
no first one returns `BadState`, and any other command drops the pieces that came before it. A
review that is too long for the app's memory returns `NotEnoughMemorySpace` before it is shown.
Under swap, in the testnet app, and always on a Nano X, whose RAM is too small for the proof, the
command returns `InsNotSupported`.

After it answers `0x9000` for a key switch, the app calls the "Zcash Prover"
app (`hinoki-binding/app/src/call.h`), which asks the user nothing more and
takes over the link with a protocol of its own
(`hinoki-binding/app/src/session.h`). The host opens the link again after about
three seconds, when that app is up. When the proof is done or refused, the Zcash
app closes.

A key switch's review has a row for what its notes give, then whom it pays, then its change as one
amount, "Moved to new keys". A payment is reviewed as every other one is: its change is shown only
when it pays nothing else.
With the user address receivers of an output, an empty list if the address has only the paid one,
the app shows the whole address that the user entered. Without them, an address of someone else
comes with the warning that the device can't check it. A memo is shown as a PCZT output's is, so as
its hash if it isn't plain text, and an output of value 0 is reviewed too if it has one. What the
review would leave out is refused with `IncorrectData`: a memo on change, and receivers on change or
on an output with neither value nor memo.

The signature is over the SigHash, then the numbers 0 and how many inputs the JoinSplits have, `u16`
each, under the context `Zcash Ironwood spend`. The second and third say which inputs it authorizes,
which is all of them, since the app takes only the account's own notes.

After the app answers `0x9000`, the wallet asks for the signature part by part.
The app makes it when it is first asked, checks the whole of it, and only then
gives out the first part. Any other command ends that with `BadState`, as does
the command after the last part, and the app drops the signature when no
command comes for 30 seconds. Signing again takes a new approval. A payment
needs no proof from the device, so not the "Zcash Prover" app either. The
wallet makes that proof, with the signature.
