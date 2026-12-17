# PCZT APDU framing

This document describes the APDU `data` framing used by the app-specific
`PCZT_*` commands. Every APDU `data` payload MUST be at most 255 bytes.

The byte order inside fields follows the compact PCZT subset parsed by the app:
`Pczt` header and `common::Global` are sent once in `PCZT_HEADER`, followed by
transparent or Orchard bundle fields in the same order as the `pczt` crate
structs. Fields marked `SKIPPED` in the Rust parser are not sent.

PCZT `bip32_derivation` and `zip32_derivation` paths use the standard app
`Bip32Path` encoding: `path_len u8` followed by that many big-endian `u32`
components.

Each path has the shape of the key it names, and any other shape refuses the
packet with `IncorrectData`, ending the PCZT session:

- a transparent input's `bip32_derivation`: a five-component BIP-44 path with
  purpose, coin type and account hardened; change and address index are the
  host's;
- a transparent change output's `bip32_derivation`: the same, with change `1`,
  an account of at most `100` and an address index of at most `50000`;
- an Orchard or Ironwood action's `zip32_derivation`: a ZIP-32 account path,
  `m/32'/<coin_type>'/<account>'`, every component hardened.

## Common rules

- Both shielded pools share a transaction-scoped account-key cache. Each action's
  complete derivation path must match the first action's path, including on cache
  hits. FVK and viewing-key derivation are reused; randomized verification keys,
  spend ownership, nullifiers, and commitments are still checked per action.
  Viewing keys are discarded before review, with FVK, IVK and OVK bytes zeroized.
- Start every transaction with `PCZT_HEADER`, `PCZT_TRANSPARENT_INPUT`, then
  `PCZT_TRANSPARENT_OUTPUT`. The remaining bundle commands depend on the version.
  - V5 sends `PCZT_ORCHARD_ACTION`.
  - V6 sends `PCZT_ORCHARD_ACTION` then `PCZT_IRONWOOD_ACTION`.
  - V7 may omit both shielded commands when neither pool has actions.
    Otherwise send both in the V6 order, with count zero for an absent pool.
    Next send `PCZT_PQ_INPUT` if spending PQ coins. Always end with
    `PCZT_PQ_OUTPUT`, including count zero on a shielded-only transaction.
- `PCZT_HEADER` is sent exactly once and contains only the `Pczt` header and
  `common::Global` fields.
- `PCZT_TRANSPARENT_INPUT` and `PCZT_TRANSPARENT_OUTPUT` are always sent. Use
  count `0` when either transparent section is empty.
- A shielded command with no actions consists of a single count of zero.
  Once the Orchard section starts, V6 and V7 require the Ironwood command.
- `P1_FIRST`, `P1_NEXT`, and `P1_LAST` frame the APDU packet sequence for one
  `PCZT_*` command.
- A one-packet command uses `P1_FIRST`.
- `P2_PCZT_CONTINUE` means more PCZT bundle commands may still follow.
- `P2_PCZT_FINISHED` is set on the last APDU packet of the **last bundle
  command**. For V5 transactions this is the last packet of
  `PCZT_ORCHARD_ACTION`. For V6 transactions this is the last packet of
  `PCZT_IRONWOOD_ACTION`; the last `PCZT_ORCHARD_ACTION` packet must use
  `P2_PCZT_CONTINUE` instead. For V7 transactions this is the last packet of
  `PCZT_PQ_OUTPUT`. Signing commands are accepted only after this marker.
- Small neighboring fields may be grouped into one APDU packet.
- Large `Vec<u8>` fields are sent as their own APDU packet sequence. The first
  packet contains the CompactSize byte length followed by field bytes. If the
  field does not fit in one APDU, following packets continue with only field
  bytes.
- `bip32_derivation` and `zip32_derivation` fields MUST each fit in, and be sent
  as, one APDU packet.
- The current app limits are: at most 32 transparent inputs, at most 10
  transparent outputs, at most 32 Orchard actions, and at most 32 Ironwood
  actions. A bundle declaring more is refused at its count packet, before any
  per-action field is read.
- Under swap, an Orchard or Ironwood bundle carrying any action is refused with
  `IncorrectData` at its count packet: a swap spends and pays transparent funds
  only. Count `0` stays valid.
- Independently of the action counts, at most **4 shielded outputs across both
  shielded pools may be displayed** to the user, and at most **6 may be retained**
  for the review, change notes included. The parser refuses past either bound
  with `NotEnoughMemorySpace`. Dummy outputs do not count, so this bounds the
  review rather than the spend: a bundle may spend 32 notes while showing one
  recipient.
- A wallet may **split its change across several shielded notes**, each counted
  against the retained bound: up to five beside one recipient. A transfer with no
  external recipient shows its change notes, so shielding or rebalancing into more
  than four notes is refused. At most one transparent change output is accepted,
  and none beside a shielded change note (`IncorrectData`). The transparent outputs
  are parsed before either shielded bundle, so it is the shielded change note that
  is refused.
- The bounds above are each within what the device holds, but not all at once:
  shielding into four notes, for instance, fits beside a couple of dozen
  transparent inputs but not beside 32, and one recipient whose address cannot be
  checked, beside five change notes, fits beside 31 transparent inputs. A
  shielded action count that cannot fit returns `NotEnoughMemorySpace`.
  Before offering approval, the device checks that a PQ spend can allocate its
  signing state with all inputs and outputs retained. If that allocation or the
  review screens cannot fit, it shows the refused-output screen and returns
  `Deny` when dismissed. Signing reuses the space freed by review. Before
  the review is built, the heap must hold every block it allocates as one free
  block, which the first-fit allocator then serves in any order. A
  few allocations made while parsing an action, such as encoding a shielded
  output's address, stay infallible: the headroom required at the count packet,
  measured against the bounds above, is what keeps them within the heap.
- The **change note is bound to the account being spent**. A shielded output that
  decrypts under the internal viewing key, and a transparent output whose declared
  path the app recognises as its own, both record the account they return to, and
  every command that releases a signature refuses unless that account is the one it
  signs for. Two change outputs naming different accounts are refused with
  `IncorrectData` while the payload is parsed: whichever one a signing command
  matched, the other would stay hidden.
- A shielded output is accepted as **change only once its whole `enc_ciphertext`
  authenticates** under the internal viewing key, memo and tag included, in both
  the Orchard and the Ironwood pool. An output whose compact prefix decrypts but
  whose ciphertext does not authenticate is refused like any undecryptable output.
- A transparent `script_pubkey` is at most 252 bytes — the largest value a
  one-byte CompactSize encodes, which is the limit the host applies on its own
  side.
- An **input**'s `script_pubkey` must additionally be the 25-byte P2PKH shape
  (`76 a9 14 <hash160> 88 ac`); any other form is refused with `IncorrectData`.
  Two reasons: it is the only shape the app can sign for, a P2SH input needing a
  redeem script this format does not carry; and the script is retained for the
  whole session, the per-input signature digest consuming it, so pinning the
  shape is what makes the retained cost per input fixed rather than
  host-chosen. Output scripts keep accepting P2PKH and P2SH.

## PCZT_HEADER

Single packet:

- magic bytes `PCZT`
- PCZT version `u32`
- `common::Global`:
  - `tx_version u32`
  - `version_group_id u32`
  - `consensus_branch_id u32`
  - `fallback_lock_time Option<u32>`
  - `expiry_height u32`
  - `coin_type u32`
  - `tx_modifiable u8`

For known consensus branches the app requires a transaction version the branch supports.
V5 starts at NU5, V6 at NU6.3 and V7 at NU8. A mismatch, including any of these versions
under Sprout (ID zero), ends the session with `SW_INVALID_TRANSACTION`.

For an unfamiliar `consensus_branch_id`, the app applies NU8 rules, including the ban on
net deposits to Orchard. It still requires a supported transaction version, version group
and PCZT revision. Every hash uses the exact ID supplied by the host. The device cannot
check which branch is active or whether an upgrade changed the meaning of a supported
format. The host must verify compatibility before requesting a signature. A change to
transaction encoding, review semantics or signature hashing may require an app update.

The PCZT version field encodes the PCZT wire-format revision:

- Version `1` is required for V5 (Orchard) transactions.
- Version `2` is required for V6 (Ironwood) transactions.
- Version `3` is required for V7 (ZIP 248) transactions. `fallback_lock_time` is still sent: V7 moves
  the lock time into the transparent bundle, which commits to it when it has inputs.

The app rejects a mismatch between the PCZT version and the transaction version.

## PCZT_TRANSPARENT_INPUT

Packet sequence:

1. Count packet:
   - transparent input count as CompactSize

2. For each `transparent::Input`, in order:
   - Small input packet:
     - `prevout_txid [u8; 32]`
     - `prevout_index u32`
     - `sequence Option<u32>`
     - `value u64`
   - `script_pubkey Vec<u8>` packet sequence:
     - first packet: CompactSize byte length + script bytes
     - continuation packets: script bytes only
   - Signing data packet:
     - `sighash_type u8`, must be `SIGHASH_ALL`
     - `bip32_derivation` as one complete packet payload:
       - CompactSize entry count, currently exactly `1`
       - compressed public key `[u8; 33]`
       - seed fingerprint `[u8; 32]`
       - derivation path as `Bip32Path`

## PCZT_TRANSPARENT_OUTPUT

Packet sequence:

1. Count packet:
   - transparent output count as CompactSize

2. For each `transparent::Output`, in order:
   - Value packet:
     - `value u64`
   - `script_pubkey Vec<u8>` packet sequence:
     - first packet: CompactSize byte length + script bytes
     - continuation packets: script bytes only
   - `bip32_derivation` packet:
     - CompactSize entry count, currently `0` or `1`
     - if present, compressed public key `[u8; 33]`
     - if present, seed fingerprint `[u8; 32]`
     - if present, derivation path as `Bip32Path`
     - when the count is `0`, an optional extension block — see "Transparent
       output extension block" below

Accepted `script_pubkey` forms are P2PKH and P2SH. OP_RETURN and any other
form are refused.

### Transparent output extension block

When the `bip32_derivation` count is `0`, the packet may continue with an
extension block in the same `tag u8 · len u8 · value[len]` format as the shielded
one. Only tag `0x02` (user address receivers, below) is accepted, with the
receivers allowed for a transparent output. The block is accepted from app
version 3.11.0. After a derivation (a change output) nothing may follow the
derivation: trailing bytes are refused, as an app that predates the block
refuses them. A packet without the block is unchanged.

## PCZT_ORCHARD_ACTION

Packet sequence:

1. Count packet:
   - Orchard action count as CompactSize

2. For each `orchard::Action`, in order:
   - Spend small fields packet:
     - `cv_net [u8; 32]`
     - `nullifier [u8; 32]`
     - `rk [u8; 32]`
     - `spend_recipient [u8; 43]`, raw Orchard payment address
     - `spend_value u64`
     - `spend_rho [u8; 32]`
     - `spend_rseed [u8; 32]`
     - `alpha [u8; 32]`
   - `zip32_derivation` packet:
     - seed fingerprint `[u8; 32]`
     - derivation path as `Bip32Path`
   - Output small fields packet:
     - `cmx [u8; 32]`
     - `ephemeral_key [u8; 32]`
   - `enc_ciphertext Vec<u8>` packet sequence:
     - first packet: CompactSize byte length + ciphertext bytes
     - continuation packets: ciphertext bytes only
   - `out_ciphertext Vec<u8>` packet sequence:
     - first packet: CompactSize byte length + ciphertext bytes
     - continuation packets: ciphertext bytes only
   - Output metadata packet:
     - `recipient [u8; 43]`, raw Orchard payment address
     - `value u64`
     - `rseed [u8; 32]`
     - `rcv [u8; 32]`
     - optional output extension block — see "Output extension block" below

3. Bundle trailer packet, only when Orchard action count is greater than `0`:
   - `flags u8`
   - `value_sum` magnitude `u64`
   - `value_sum` negative-sign flag `u8`
   - `anchor [u8; 32]`

### Orchard validation requirements

The app does not trust host-supplied Orchard display fields directly. Before an
action is accepted:

- `rk` is recomputed from the signing key selected by `zip32_derivation` and the
  disclosed `alpha`.
- Every device-signed action needs a nonzero `alpha`. Zero would publish the account's
  own `ak` as `rk`.
- `cv_net` must match `ValueCommitment(spend_value - value, rcv)`.
- `spend_recipient` must derive from the signing Orchard FVK's external or
  internal IVK.
- `nullifier` is recomputed from the signing FVK's `nk`, `spend_recipient`,
  `spend_value`, `spend_rho`, and `spend_rseed`.
- A non-zero output must decrypt with the prepared Orchard decipher keys, and
  the decrypted value and raw Orchard receiver must match `value` and
  `recipient`. One that does not is rejected, at the review (see "Refused
  shielded outputs").
- For a zero-valued output the app recomputes the note commitment from
  `recipient`, zero, the action nullifier used as `rho`, and output `rseed`.
  The commitment must match `cmx`. The app never decrypts, displays or counts
  this output as change. The V7 receiver check below also applies to it.
- The trailer's `value_sum` must equal the spends minus the outputs. Under a
  consensus branch at or after NU6.3, in V5, V6 and V7, it must also be
  nonnegative: ZIP 258 lets no value enter the Orchard pool.

For V7, a nonzero Orchard output must decrypt as internal change and return
to that action's spent receiver. External shielded payments go to Ironwood
([ZIP 326](https://zips.z.cash/zip-0326)). A zero-value input paired with
Orchard change needs a device signature. Pure padding uses a host signature.

### Refused shielded outputs

An output without a declared account is checked against the account named by
`zip32_derivation`: as its change, as an output it sent, or as a dummy output.
Whether that check succeeds would tell the host whether an output belongs to the
account, so its failure is not answered on the action:

- The action answers `9000` and the parse goes on. Any refusal from checking
  that output, the value and recipient match, the dummy commitment and the
  output budgets included, is held until the review.
- At the review, the checks that do not depend on the account's keys, such as
  the fee, run before the refusal and answer the same way whatever the outputs
  were. A review the device cannot draw is refused like a refused output.
- A non-zero output takes the same work whether it is recognized as change,
  refused after its ciphertext opened under the account's keys, or refused
  unopened, so the time
  the action takes does not tell them apart either. A zero-valued output is
  never decrypted, so its handling does not depend on the account.
- A refused output holds what change holds until the review: a retained-output
  slot and its encoded address. The outputs that follow find the same budgets
  and memory whether it was refused or recognized as change.
- When every output is change, the review reveals it, and more retained shielded
  outputs than the review can show are refused the same way: whether they are all
  change depends on the account's keys. Each revealed output is shown by its amount,
  its `Output #i privacy`, and as `Output #i account` with the account of the change path, named by its
  ordinal from 1 (`1st Account` for account `0`), never by its address: change pays an internal address, which
  wallets never show their user.
- When a transaction spends Orchard or Ironwood value, its transparent change is
  revealed the same way, beside the recipients: the value it carries becomes
  public, so its amount, `Public (transparent)` and its account are shown rather
  than hidden as change.
- Where the review would start, at the Orchard trailer in V5, the
  Ironwood trailer in V6 or the final PQ output packet in V7, the app shows `Transaction cannot be verified` in its
  place. Both of its buttons reject: the screen answers `Deny`, like a rejected
  review, and the home screen comes back.
- An output with a declared account is checked as described under the output
  extension block, after the user allowed that account. Its budgets and memory
  are shared with the undeclared outputs before it, so running out of them on
  it is held until the review as well.
- A swap never reaches this refusal: its shielded bundles carry no action.

### Output extension block

The output metadata packet may end with an extension block: a sequence of
entries `tag u8 · len u8 · value[len]` running to the end of the packet. It
lives in the PCZT metadata only; no extension enters any digest the device signs.
A packet without the block is unchanged — 115 bytes for Orchard, 115 or 116 for
Ironwood — so a host that never sends one is unaffected, and an app that predates
the block refuses a longer packet rather than misreading it. The block is accepted
from app version 3.10.0: a host sends it only to that version or a later one.

| Tag | `len` | Value |
| --- | --- | --- |
| `0x01` | `4` | Destination account: the ZIP 32 account index the output pays, `u32` little-endian, from `0` to `100`. Shielded outputs only. |
| `0x02` | `0` to `88` | User address receivers: the receivers of the unified address the user entered, other than the one the output pays. Both output kinds; see "User address receivers". |

The block follows `rcv` in an Orchard packet. In an Ironwood packet it follows
the `notePlaintextVersion` byte, which is then mandatory: the version byte is
what keeps the two optional parts apart, so a 117-byte packet, or an extension
sent without the version byte, is refused.

Tag `0x02` is accepted from app version 3.11.0. Tags `0x01` and `0x02` may go
together on one output from app version 3.11.3: the output pays another account
of the seed, and the review shows the unified address the user entered for it.
Earlier versions refuse the pair.

Refused with `IncorrectData`, ending the PCZT session: an unknown tag, a tag
repeated within one block, a `len` other than the one its tag requires, a value
cut short by the end of the packet, and an account index with the hardened bit
set or above `100`, the highest account the app accepts for a change output too.

### User address receivers

Tag `0x02` lets the user compare the whole unified address they entered with what
the device shows. Its value is a sequence of items `typecode u8 · receiver[n]`,
where `n` is fixed by the typecode: P2PKH `0x00` (20 bytes), P2SH `0x01` (20),
Sapling `0x02` (43), Orchard `0x03` (43). Items are in strictly ascending
typecode order. The host sends the receivers other than the one the output pays;
the device inserts the paid receiver itself, rebuilds the unified address
(ZIP 316 Revision 0, human-readable part `u` on mainnet and `utest` on testnet,
chosen by the app build) and shows it.

- Shielded output (Orchard or Ironwood): P2PKH, P2SH and Sapling are allowed.
  The paid receiver is the Orchard receiver the note decrypts to, so an Orchard
  item is refused. An empty value means the user entered an Orchard-only address.
- Transparent output: Sapling and Orchard are allowed. The paid receiver is the
  P2PKH or P2SH hash of the output's `script_pubkey`, so a transparent item is
  refused, and the value must not be empty.

Refused with `IncorrectData`: an unknown typecode or one not allowed for the
output kind, items out of order or repeated, P2PKH and P2SH together, an item cut
short, the tag repeated, the tag on a change output or a dummy output, and the tag
together with tag `0x01` on an output that pays an internal address of the
declared account.

The rebuilt address is shown in full (about 213 characters with three receivers),
never shortened. The receivers other than the paid one are not verified by the
device: the host chooses them, so the user has to compare the whole address, not
its first and last characters.

A unified address does not say which of its receivers is paid. Every displayed
output therefore carries, right after its amount, a field `Output #i privacy`
with the value `Public (transparent)` or `Private (shielded)`, taken from the
pool of the output itself and never from its address or from host metadata.

Without the tag, a transparent output shows its t-address as before: when the user
entered a unified address, that t-address is visibly not what they entered and
they should reject the transaction. A shielded output without the tag shows the
Orchard receiver as an Orchard-only address under the usual field name
`Output #n address`, preceded by a field `Output #n warning` stating that the
address cannot be checked against the one entered, and one warning screen precedes
the review whenever at least one displayed shielded output lacks the tag. Rejecting
the warning refuses the transaction with `Deny`. The warning is not shown for an
output to another account of the seed, nor under swap.

The device cannot check what the user entered, only that the address it shows
pays the output. A tag with an empty value therefore shows the same Orchard-only
address as no tag, without the warning: the warning tells the user that a host
sent no user address, not that the one it sent is what the user typed.

### Transfers to another account of the seed

An output declared for an account (tag `0x01`) is a claim the device proves
before it shows it:

- The device builds the account's path itself, `m/32'/<coin_type>'/<index>'`,
  taking purpose and coin type from the path of the account being spent, so a
  mainnet transaction cannot reach a testnet key or the reverse. The account
  being spent is not a valid declaration.
- It derives that account's full viewing key, keeps only its internal and
  external incoming viewing keys, and accepts the output only if its
  `enc_ciphertext` decrypts under one of them and passes the full note
  validation: `epk` rederived from the note's `rseed`, `cmx` recomputed (V3 for
  Ironwood), and the decrypted value and recipient equal to `value` and
  `recipient`. Anything else refuses the transaction with `IncorrectData`; a
  declared output is never accepted as change, as a payment recovered by the
  outgoing viewing key, or as a dummy.
- Recognition does not depend on the outgoing ciphertext, so it holds whether the
  sender recorded the output under its external OVK, its internal OVK, or none.
- Each distinct account costs one Orchard derivation against the per-run budget,
  once per transaction however many outputs name it. At most **4 distinct
  accounts** per transaction; a fifth is refused with `NotEnoughMemorySpace`, as
  is a derivation past the per-run budget or one the heap cannot serve.
- A recognized output is an external transfer for every other rule: never change,
  never hidden, and counted against both the displayed and the retained output
  budgets. Running out of either budget, or of memory for the output, refuses the
  transaction at the review (see "Refused shielded outputs"). Change notes beside it stay hidden. A swap carries no shielded
  action, so it never declares one.
- The review shows its amount, its `Output #i privacy`, then `Output #i account` with the
  account named by its ordinal from 1 — `1st Account` for ZIP 32 account `0` — then
  `Output #i address`, then its memo if it has one. The address is the unified
  address the user entered when the output also carries tag `0x02` (see "User
  address receivers"), and the Orchard-only unified address of the note's
  receiver otherwise. An output that decrypts under the account's internal
  viewing key pays an internal address, which wallets never show their user: the
  review shows its account and no `Output #i address` field, and refuses tag
  `0x02` on it.
- The destination account's viewing keys are wiped on a new `PCZT_HEADER`, on
  any parse error, and before the review, like the source account's.

Undeclared outputs are handled exactly as before; an undeclared output the
source account cannot recover is still refused.

The proof runs while the action is parsed, before any review, so its status word
reaches the host whether or not the user ever sees the transaction. The first
declaration of an account in a PCZT session therefore shows a confirmation,
`Check <ordinal> Account?` (`Check 2nd Account?` for account `1`), before that
account's keys are derived:

- It comes after the checks that do not depend on ownership — the path built
  from the source account, and the 4-account bound — so a declaration they
  refuse is refused without asking.
- `Reject` answers `Deny` before any derivation, whether or not the note belongs
  to the account, and ends the PCZT session like a rejected review.
- `Allow` lasts until the account's keys are wiped, so later outputs to the same
  account in that session do not ask again; a new `PCZT_HEADER` does.
- A swap carries no shielded action, so it never reaches this confirmation.

## PCZT_IRONWOOD_ACTION

Sent for V6 and for V7 with a shielded section. The per-action wire layout is identical to
`PCZT_ORCHARD_ACTION` — the same packet types in the same order.

Packet sequence:

1. Count packet:
   - Ironwood action count as CompactSize. Count `0` is valid and carries no
     per-action or trailer packet — see "Empty Ironwood bundle" below.

2. For each Ironwood action, in order: same packet sequence as
   `PCZT_ORCHARD_ACTION` per-action (spend small fields, `zip32_derivation`,
   output small fields, `enc_ciphertext`, `out_ciphertext`, output metadata).

3. Bundle trailer packet:
   - `flags u8`
   - `value_balance` magnitude `u64`
   - `value_balance` negative-sign flag `u8`
   - `anchor [u8; 32]` — committed to the Ironwood authorizing-data digest;
     not included in the txid sighash

In V6 the last APDU packet of the bundle trailer carries `P2_PCZT_FINISHED`,
triggering the device review screen and enabling signing commands. An empty
bundle has no trailer, so its count packet carries the marker instead.
In V7, a disabled spend or output side of a shielded bundle must have zero
value in every action. Each transaction needs both an input and an output.
Each side can be supplied by a legacy or PQ transparent entry or enabled by
a nonempty shielded bundle. Empty bundles contribute neither side.

In V7 all shielded packets use `P2_PCZT_CONTINUE`. No signing is possible
until the user approves the transaction on the final PQ output packet.

### Empty Ironwood bundle

A V6 transaction that neither spends nor creates an Ironwood note — an
Orchard-only spend after NU6.3 — sends this command with action count `0` and
nothing else. The count packet is then the whole command, so it carries
`P1_FIRST` and, being also the last packet of the last bundle command,
`P2_PCZT_FINISHED`. It is what triggers the review screen.

Count `0` is accepted rather than rejected for two independent reasons:

- ZIP 229 makes `ironwood_digest_v6` a child of `txid_digest_v6` for **every** V6
  transaction, taking its empty-input value when the bundle has no actions. The
  node is part of the signed digest tree either way, exactly as the Orchard node
  is, so an empty bundle is not a transaction without an Ironwood commitment.
- A V6 transaction defers its user review to Ironwood finalization, so this
  command is where the review happens. Omitting it leaves the transaction
  reviewed by nothing and therefore unsignable — the device fails closed, but the
  host gets no diagnostic naming the missing section.

An Ironwood bundle on a transaction that declared V5 is rejected, whatever its
action count.

### Ironwood validation requirements

Ironwood action validation applies the same cryptographic checks as Orchard
(see above): `rk` recomputation, `cv_net` verification, recipient derivation,
`nullifier` recomputation, and output note-commitment check for dummy outputs.

**The Ironwood value pool carries V3 note plaintexts only.** One note plaintext version is valid
per value pool — Orchard holds V2, Ironwood holds V3 (`BundleVersion::note_version` upstream) — so a
plaintext belonging to the other pool is not a compatibility case to accommodate but a note this
bundle cannot hold.

When the output metadata packet is 116 bytes or more, byte 116 is `notePlaintextVersion` and it **must
be `0x03`**; anything after it is the output extension block described under `PCZT_ORCHARD_ACTION`. Any other value is rejected with "Bad PCZT ironwood notePlaintextVersion". The 115-byte
form (no `notePlaintextVersion` byte) is still valid and means `0x03`: the parser's per-action reset
leaves the field at that value, so the two encodings agree.

- Non-zero-value outputs: the device deciphers `enc_ciphertext` via the standard IVK/OVK
  trial-decryption path, which accepts a decrypted plaintext only if its lead byte is `0x03`. After
  successful decryption the device verifies `cmx` using the ZIP 2005 quantum-recoverable commitment
  formula (`note_commitment_v3`), whose BLAKE2b-512 rcm derivation additionally binds `g_d`, `pk_d`,
  `value`, `rho` and `psi`. This ties the displayed recipient and value to the exact `cmx` that
  enters the signature digest.
- Zero-value (dummy) outputs: the device recomputes `cmx` with the same V3 formula and verifies it
  against the wire value, without decrypting the output. Dummy outputs carry no displayed value or
  recipient; their value contribution is independently constrained via `cv_net`.

A V2-format ciphertext therefore does not decrypt in this pool. The output is then only accepted on
the dummy path, which requires a zero value **and** a `cmx` that matches the V3 recomputation — so a
genuine V2 note is refused rather than accepted under the V2 formula.

Validation reuses the canonical recipient produced by the same action's account
membership check when computing its nullifier. The typed value contains both the
diversifier base and transmission key; raw bytes cannot replace either one after
validation. Rho, randomness, nullifier and commitment checks still run per action.

The normalized spend authorizing scalar is retained only during validation,
bound to the complete cached account path. The path is checked even on a cache
hit and every action the device signs verifies its own randomized key. The
first spend that needs the scalar derives it. In V7 this can be the zero-value
input of a restricted change action, even before the first nonzero spend.
The retained scalar uses wipe-on-drop storage and redacted debug formatting; it
is discarded before user review and on parser reset or error. The account FVK
follows the same lifetime and is zeroized when dropped. Both are held across the
action APDUs of one bundle, a window that the account spending key the parser
caches for signing already spans. A host that stops sending mid-bundle keeps them
until the next parser reset. Signing still derives its key through the original
post-approval path.

The SpendAuthSig and BindingSig basepoints are held as fixed affine coordinates
rather than decoded from their 32-byte encodings at each use. Each one is checked
against its encoding by a unit test, so the signatures commit to the same
basepoints.

Computed randomized verification keys stay typed as compressed keys until their
bytes are compared with the action's wire encoding. This does not add curve-point
decoding or change the key comparison.

## PCZT_PQ_OUTPUT

Send `0x5A` as the last bundle command of every V7 transaction, even when the PQ output count
is zero. Send a single zero count byte in that case. Empty packets return `WrongApduLength`
and end the session. The command carries the post-quantum outputs of the transparent bundle (ZIP 248):

- output count `CompactSize`, at most `14` minus the number of legacy transparent and retained shielded outputs
- per output:
  - 42 bytes: `value u64`, `format u8`, `scheme u8`, `commitment [u8; 32]`
  - `key u8`: `0` to omit key details, or `1` to supply one of this device's Bonsai
    keys, followed by `account u32` and `index u32` big-endian, the
    key's public key (40 bytes) and its tag (32 bytes) from `INS_BONSAI_KEY`

Outputs follow the count in the same packet and in later ones, each whole within one packet. Only
format `0` with scheme `1` (Bonsai) is accepted. Each payment is shown on the review as a Revision 2
`tu` unified address holding one PQ receiver (typecode `0x04`, data `scheme || commitment`), for the
app's network. The last output runs the review, or the count itself if zero.
Large V7 reviews can show the same fields in sections to fit device memory. The user must
advance through every section and approve the final prompt. Rejecting any section ends the session.

An output that names a key is accepted only if its tag shows this device set up that public key
for that account and index, and its commitment is the key's single-key script, as for
`PCZT_PQ_INPUT`. Otherwise the session ends with `SW_INVALID_TRANSACTION`. A valid tag lets the
review show the account beside the `tu` address.

Under the [proposed ZIP 333 and ZIP 374 rules](https://github.com/zcash/zips/pull/1585), the
app treats a PQ transparent output as change if its scheme and commitment match a verified PQ
input at external scope 0, key index 0. The input proves ownership even when the output omits
key details. With no matching input, even a tagged output appears as a payment.

The review hides this change alongside a normal payment. A deliberate payment back to the same
spent receiver is indistinguishable from change. When all outputs are change or the transaction
spends shielded funds, the review shows the public amount and account. The app allows one
transparent change output across legacy and PQ transparent receivers, refuses a combination
with shielded change and checks the change account before signing each input.

V7 reviews all pools together. The fee equals legacy and PQ inputs minus
legacy and PQ outputs, plus each shielded pool's signed balance (spends
minus outputs). Both kinds of transparent input count as public funds.

The ZIP 248 transaction ID commits to the header and two ordered maps.
The effects map includes each present bundle, with type 0 for transparent
(including PQ), 3 for Orchard and 4 for Ironwood, all variant 0. Each
shielded entry commits to its action digests and flags. Anchors belong to
authorizing data. The value pool delta map contains only nonzero balances,
including the negative fee under type 5.

Every signature covers this ID, all legacy input amounts and scripts, and
the digest of all spent PQ coins. For `PCZT_SIGN_ORCHARD` and
`PCZT_SIGN_IRONWOOD`, append the pool's type and variant, then the action's
zero-based index within that pool as a little-endian `u16`. Count dummy
actions when assigning indices. Each signed action has its own digest.

In V7, every Orchard action must have matching spend and output receivers,
including zero-value inputs and outputs. Ironwood has the same restriction
when bit 2 of its flags is clear. The device remembers mismatches across all
actions until it reads the flags in the trailer. A mismatch in a restricted
bundle leads to a refusal screen in place of approval.

A wallet withdrawing funds pairs the spent note with a zero-value output at
the same receiver and uses a random note ciphertext. To return Orchard change,
use a separate action at an internal receiver. Its input has zero value but
belongs to the account. Supply the account's derivation path, randomized key,
randomizer and note details so the device can verify ownership and the nullifier.
Request a signature for this action as well as each nonzero spend. This also
applies to restricted Ironwood change. Host-signed padding still gets no
device signature. See [ZIP 326](https://zips.z.cash/zip-0326#spending-from-and-rebalancing-within-the-orchard-pool).

`PCZT_SIGN_TRANSPARENT` appends the transparent bundle ID, then the input's outpoint,
amount, script, sequence and two-byte index. Variant 0 allows `SIGHASH_ALL` only.

## PCZT_PQ_INPUT

Send `0x5B` for a V7 transaction that spends PQ coins, after
the optional shielded section and before `PCZT_PQ_OUTPUT`, with `P2_PCZT_CONTINUE`. A transaction
without PQ inputs skips it. It carries every PQ input, each a coin of one of this device's Bonsai
keys:

- input count `CompactSize`, from `1` to `32`
- per input, 162 bytes:
  - `prevout_txid [u8; 32]`, `prevout_index u32` little-endian
  - `sequence u32` little-endian
  - the spent coin, 42 bytes as in `PCZT_PQ_OUTPUT`
  - `account u32` and `index u32`, big-endian: the Bonsai key holding the coin
  - the key's public key, 40 bytes, and its tag, 32 bytes, from `INS_BONSAI_KEY`

Inputs follow the count in the same packet and in later ones, each whole within one packet. The
device refuses an input with `IncorrectData` unless its tag shows this device set up that public key
for that account and index, and its coin is format `0`, scheme `1`, and commits to the key's
single-key script (BLAKE2b-256 personalized by `ZcashIP273Script` over
`0x28 || public key || OP_CHECKBONSAISIG 0xba`). So every PQ input is
the device's own coin. PQ inputs are refused under swap.

Every V7 signature covers the legacy input amounts and scripts. S.4b adds the spent PQ coins
to that same digest. A wrong input value changes the fee and produces signatures the network refuses.

After the review, each PQ input is signed with `PCZT_SIGN_PQ`, and the signature streams out over
`PCZT_SIGN_PQ_PATH` and `PCZT_SIGN_PQ_NEXT`. See "Signing" in [BONSAI_APDU.md](./BONSAI_APDU.md).
Finish reading each PQ signature through its empty terminator before
starting another signature. The session ends when all legacy and PQ inputs
and all real shielded spends have been signed.
