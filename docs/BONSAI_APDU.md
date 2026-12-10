# Bonsai APDU commands

Bonsai keys are the post-quantum transparent keys that v7 transactions spend
from. Only testnet builds (`variant_testnet`) answer these commands, while the
wallet's key derivation is still provisional. Other builds return
`InsNotSupported` (`0x6D00`).

All commands use `CLA = 0xE0`, `P1 = 0x00` and `P2 = 0x00`. Any other `P1` or
`P2` returns `WrongP1P2` (`0x6B00`).

## Key derivation

The device derives regular key `index` of `account` the way the software wallet
does under the draft ZIP 333: the registered ZIP 32 key
`m_ctx / 333' / coin_type' / account' / 0'` under the context string
`Zcash PQ transparent keys`, where `0'` is the external scope, then the full-width
cryptovalue of child `index'` with path tag `[1, 0]`: scheme 1 (Bonsai), then
mode 0 (regular). The network enters only through the coin type, 1 on testnet.
The first 60 bytes are the key's 40-byte secret and its 20-byte public seed,
the inputs of ZPQ-B2SB-160 (`zpq-blake2-160` 0.4.0-rc.2) key generation.

`account` must be below `2^31` and `index` below `2^31 - 1`. Others return
`IncorrectData` (`0x6A80`).

## Key setup

Setting a key up computes its top tree's 512 live leaves, which takes about
11 s on a Nano S Plus. The device sends the leaves as it computes them and keeps
only the root. The wallet stores the leaves and later supplies the path a
signature needs, after rebuilding the tree to check it hashes to the public key.

The commands run in this order:

1. `INS_BONSAI_KEY_SETUP` once.
2. `INS_BONSAI_TOP_LEAVES` 43 times.
3. `INS_BONSAI_KEY` any number of times.

A command out of this order returns `BadState` (`0xB007`). A new
`INS_BONSAI_KEY_SETUP` drops any setup in progress or finished, and so does any
command that fails.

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
big-endian) and the public key, truncated to 32 bytes. The tag key is the
cryptovalue of child `0'` with path tag `"Ledger Bonsai key tag"` under the same
account key. The wallet stores the tag with the key. A later command that
carries the public key with its tag shows the device it set that key up, so the
device can trust the public key without repeating the setup.
