# Bonsai APDU commands

Bonsai keys receive post-quantum transparent outputs in V7 transactions.
Mainnet and testnet builds each derive keys for their own network.

All commands use `CLA = 0xE0`, and `P1 = 0x00` and `P2 = 0x00` unless a
command says otherwise. Any other `P1` or `P2` returns `WrongP1P2` (`0x6B00`).

## Key derivation

The device derives regular key `index` of `account` the way the software wallet
does under ZIP 333: the registered ZIP 32 key
`m_ctx / 333' / coin_type' / account' / 0'` under the context string
`Zcash PQ transparent keys`, where `0'` is the external scope, then the full-width
cryptovalue of child `index'` with path tag `[1, 0]`: scheme 1 (Bonsai), then
mode 0 (regular). The network enters only through the coin type, 133 on mainnet
and 1 on testnet. The first 60 bytes are the key's 40-byte secret and its 20-byte public seed, the inputs of
ZPQ-B2SB-160 (`zpq-blake2-160` 0.4.0-rc.2) key generation.

`account` and `index` must both be below `2^31`. Values at or above `2^31` return
`IncorrectData` (`0x6A80`).

## Combined account export

Use GET_VK (0x50) with P2 0x02 and the usual two matching UFVK paths.
The device reviews the account, viewing key and scope of the first external
PQ transparent key together. Rejecting the request returns no key data.

The first response starts with coin type, account and external index 0
(three big-endian u32s), then a fresh 16-byte stream identifier, then the
unchanged UFVK (big-endian u16 byte count followed by UTF-8). Read up to
255 bytes per response until this length is satisfied. The next 43 responses
carry the leaf pages described below. The last response carries the 212-byte
key reply. The root depends on all leaves, so the key comes last.

Each continuation uses P1 0x80 and P2 0x02 with the stream identifier
followed by the one-byte page number starting at 1. The Zcash app discards
the pending export if it receives an invalid continuation (including a repeated
page, wrong identifier or wrong mode), fails to send a reply, or receives
another command. Completion consumes the export before showing success. No
standalone command can read these pages. Existing UFVK and Orchard-only
exports keep their wire formats.

To cancel a combined export or standalone setup, send the Zcash app's
[`INS_GET_FIRMWARE_VERSION`](APDU.md#ins_get_firmware_version) (`E0 C4 00 00`)
and discard any stream identifier. The SDK handles its own app name and
version query (`B0 01 00 00`) and [framing errors](APDU.md#status-words)
before they reach the app. Neither cancels the export or restarts its timer.

The device dismisses the interactive review immediately on approval. It shows
"Preparing key" for a standalone or combined PQ export and "Exporting viewing
key" for viewing information alone. After each successful nonfinal reply, the
wallet has 30 seconds to request the next page. Waiting for consent and
computing a page do not count toward this limit. Expiry discards the pending
response and returns home. Start a new review to resume.

## Key setup

Setting a key up computes its top tree's 512 live leaves, which takes about
11 s on a Nano S Plus. The device sends the leaves as it computes them and keeps
only the root. The wallet stores the leaves and later supplies the path a
signature needs, after rebuilding the tree to check it hashes to the public key.

The commands run in this order:

1. `INS_BONSAI_KEY_SETUP` once, with approval for this account and index.
2. `INS_BONSAI_TOP_LEAVES` 43 times.
3. `INS_BONSAI_KEY` once. This consumes the setup. An unrelated command
   received by the Zcash app discards it.

A command out of this order returns `BadState` (`0xB007`).
Setup and signing share one slot. A new setup or signature replaces any
previous setup, including a completed key reply. While reading a signature,
finish the path and drain all chunks through the empty reply before starting
another operation. A new PCZT header abandons the old transaction. A version
query leaves the signature stream intact. Other interleaved operations return
`BadState` and discard the interrupted transaction.
A failed signing path or chunk also ends that approval.

### INS_BONSAI_KEY_SETUP

- INS: `0x60`
- Data: `account u32` big-endian, then `index u32` big-endian.
- Response: empty.

### INS_BONSAI_TOP_LEAVES

- INS: `0x61`
- Data: empty.
- Response: the next 12 leaves of the top tree's live subtree, 20 bytes each, in
  order. The last reply holds the remaining 8 and completes the key.

### INS_BONSAI_KEY

- INS: `0x62`
- Data: empty.
- Response, 212 bytes:
  - the public key, 40 bytes: the public seed, then the root;
  - the 7 derived right siblings from the live subtree's root up to the root,
    lowest first, 20 bytes each;
  - the key's tag, 32 bytes.

The tag is BLAKE2b-512 keyed by a key only this seed derives, over
`"Zakura Ledger Bonsai key tag v2"`, `account u32`, `index u32` (both
big-endian) and the public key, truncated to 32 bytes. The tag key is the first
32 bytes of the cryptovalue of child `0'` with path tag `"Ledger Bonsai key tag"`
under the external scope key. The wallet stores the tag with the key. A later command that
carries the public key with its tag shows the device it set that key up, so the
device can trust the public key without repeating the setup.

## Signing

A PQ input of an approved V7 PCZT (see `PCZT_PQ_INPUT` in
[PCZT_APDU.md](./PCZT_APDU.md)) is signed in three steps:

1. `INS_PCZT_SIGN_PQ` starts the signature and names the top-tree leaf it uses.
2. `INS_PCZT_SIGN_PQ_PATH` sends that leaf's 16 siblings, 320 bytes, which the
   wallet takes from the leaves and siblings it stored at key setup.
3. `INS_PCZT_SIGN_PQ_NEXT` returns the 7,812-byte signature in parts.

The device signs the input's ZIP 248 PQ signature digest under the Bonsai
context `ZcashT`, the same on every network. Bonsai frames the context itself,
as FIPS 205 does. This is what Common's Bonsai verifier checks for a format 0,
scheme 1 coin.

Without a signature in progress, `INS_PCZT_SIGN_PQ_PATH` and
`INS_PCZT_SIGN_PQ_NEXT` return `BadState` (`0xB007`). See [Key setup](#key-setup)
for when the device clears a signature.

### INS_PCZT_SIGN_PQ

- INS: `0x5C`
- P2: the PQ input's index.
- Data: empty.
- Response: the top-tree leaf, `u16` big-endian. It is always one of the 512
  live leaves.

Returns `BadState` before the review is approved, and
`ConditionsOfUseNotSatisfied` (`0x6986`) when legacy transparent change returns
to a different account than the input's key. A PQ output to another account
is shown on the review and does not trigger this refusal.

### INS_PCZT_SIGN_PQ_PATH

- INS: `0x5D`
- P1: `0x80` while more of the path follows, `0x00` on its last part.
- Data: the next part of the path, siblings from the leaf upward, 20 bytes
  each.
- Response: empty.

The last part returns `IncorrectData` (`0x6A80`) unless the path hashes to the
key's root.

### INS_PCZT_SIGN_PQ_NEXT

- INS: `0x5E`
- Data: empty.
- Response: the next part of the signature, at most 255 bytes, or empty once it
  is all out. Read through the empty reply to finish this input.

Allow time for the full signing operation on the first read. The app buffers all
7,812 bytes and verifies them against the authenticated public key, approved
input digest and `ZcashT` context. It drops the signing key before returning the
first chunk. Verification failure returns `TechnicalProblem` (`0x6F00`) with no
signature data and ends the approval. The wallet must still verify the assembled
signature independently.
