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

## Key setup

Setting a key up computes its top tree's 512 live leaves, which takes about
11 s on a Nano S Plus. The device sends the leaves as it computes them and keeps
only the root. The wallet stores the leaves and later supplies the path a
signature needs, after rebuilding the tree to check it hashes to the public key.

The commands run in this order:

1. `INS_BONSAI_KEY_SETUP` once.
2. `INS_BONSAI_TOP_LEAVES` 43 times.
3. `INS_BONSAI_KEY` any number of times.

A command out of this order returns `BadState` (`0xB007`). Starting a new
setup discards the previous setup, including a completed key reply.
The device also clears setup if any of these three commands fails during
handling or reply delivery. A header rejected before dispatch leaves setup intact.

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
