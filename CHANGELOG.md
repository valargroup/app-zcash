# Changelog

## Unreleased

- Prototype: build and show a wallet's request to move account 0's Ironwood or Orchard notes to
  addresses of its Bonsai (post-quantum) key (`INS_KEY_SWITCH`, `0x5F`), then have the "Zcash Prover"
  app prove it. The Ironwood ones can pay someone in the same transaction. Build, show and sign
  payments from those addresses with that key, memos included.
  Show the first of those addresses to receive at (`INS_GET_SHIELD_ADDR`, `0x51`, with P2 `0x02`).
  The transaction format is the one planned for NU9 and may still change. A Nano X refuses all three,
  since its RAM is too small for the proof

## 3.13.0

- Review supported transaction formats under NU8 rules when a consensus branch ID is
  unfamiliar. Sign with the exact ID supplied by the wallet.

- Review and sign V7 Orchard and Ironwood actions alongside legacy and PQ transparent inputs.
  Reject nonzero spends or outputs disabled by their bundle and transactions missing an enabled side.

- Sign ZIP 248 v7 transactions that pay post-quantum (PQ) outputs, each shown as a Revision 2 `tu`
  address. Review large V7 payments in sections when the full list cannot fit in memory.
  Reject empty PQ output packets, including a missing output count.
- Set up Bonsai keys from the device seed on the ZIP 333 path (`INS_BONSAI_KEY_SETUP`,
  `INS_BONSAI_TOP_LEAVES`, `INS_BONSAI_KEY`)
- Show a PQ output that returns to one of the device's Bonsai keys with its account beside its
  address
- Spend PQ coins of the device's Bonsai keys (`INS_PCZT_PQ_INPUT`) and sign them under the `ZcashT`
  context (`INS_PCZT_SIGN_PQ`, `INS_PCZT_SIGN_PQ_PATH`, `INS_PCZT_SIGN_PQ_NEXT`)

## 3.12.0

- Accept the NU8 consensus branch id (`0x42e13092`). V5 and V6 transactions sign under it as under
  NU7, and value still may not enter the Orchard pool
- Build `zcash_protocol`, `zcash_primitives`, `zcash_transparent` and `zcash_encoding` from their
  0.11.0 / 0.31.0 releases with the NU8 branch id added, until a published release carries it

## 3.11.3

- Show a transaction that pays only its own account by that account instead of by the internal
  address its change pays, which wallets never show their user. This applies to PCZT and legacy
  transactions alike
- Show an output declared for another account of the seed (output extension tag `0x01`) without
  its address when it pays that account's internal address
- Accept output extension tags `0x01` and `0x02` together, so that a transfer to another account of
  the seed shows the unified address the user entered rather than its Orchard-only form. Tag `0x02`
  on an output that pays an internal address is refused
- Name accounts by their ordinal from 1, `1st Account`, `2nd Account`, in the transaction review,
  the account check and the viewing key export, instead of `Account index <n + 1>` and `#<n + 1>`
- Security fixes

## 3.11.2

- Build with the built-in Rust targets (`thumbv6m-none-eabi` for Nano X, `thumbv8m.main-none-eabi`
  for the other devices) instead of the custom target specs, and update `ledger_device_sdk` to
  1.47.1. Device-specific code is selected with the `ledger_device` cfg, and the vendored `spin` and
  `secp256k1` select the single-core `portable-atomic` on the targets without compare-and-swap
  (Nano X) rather than by target name
- Pin `nightly-2026-09-15`

## 3.11.1

- Update `ledger_device_sdk` to 1.44.2: NVM data is declared with `nvm_data!`, and the trusted
  input key is stored as a marker byte then the key. As after any update, the app draws a new
  trusted input key on first start, so trusted inputs obtained before the update are refused and
  must be requested again
- A shielded output the device cannot verify no longer fails the action that carries it: the
  device shows `Transaction cannot be verified` where the review would start and answers `Deny`
- Zero-valued shielded outputs are accepted only as dummy outputs and are never shown
- Refuse a swap whose transaction carries Orchard or Ironwood actions
- Security fixes
 
## 3.11.0

- Show the unified address the user entered for an output. The host sends the receivers other
  than the paid one and the device rebuilds and shows the full address, for shielded and
  transparent outputs (output extension tag `0x02`)
- Warn before the review when a shielded output carries no user address, since its address
  cannot be matched to the one entered in the wallet
- Move `zcash_primitives`, `zcash_protocol`, `zcash_transparent` and `zcash_address` from their
  pre-releases to their final releases
- Update `ctutils` to fix RUSTSEC-2026-0385 (non-constant-time mask generation)
- Shrink the binary by about 90 kB: F4Jumble hashes with the SDK BLAKE2b, Orchard diversifiers
  are derived with the SDK AES, parser error details are kept in debug builds only, release
  builds use a single codegen unit, and the Pallas field arithmetic is no longer inlined

## 3.10.0

Performance and hardening release.

- Accept the NU7 consensus branch id, and refuse a transaction version its consensus branch
  cannot carry
- Refuse, from NU6.3, a transaction that moves value into the Orchard pool (ZIP 258)
- Accept a shielded change split across several notes of the account being spent
- Recognize a shielded transfer to another account of the same seed, declared by the host and
  shown only if the output decrypts under that account's keys
- Add a testnet build variant (`variant_testnet`)
- Speed up shielded validation by reusing the keys and note material already derived for the
  transaction
- Use the SDK's new I/O path (`io_new`, SDK 1.41.0): a reply leaves as soon as its command
  completes, and a locked device or an ongoing review refuses other commands
- Reject an APDU whose payload length differs from its declared length
- Refuse with `NotEnoughMemorySpace`, instead of exiting the app, a transaction the heap cannot
  hold
- Require each signing path to have the shape of the key it names: BIP-44 for a transparent
  signature, ZIP-32 for an Orchard or Ironwood spend authorization
- Harden the swap flow: an Exchange value or reference address that does not fit its buffer is
  refused, and every failure returns to Exchange
- Wipe more of the secrets a note decryption handles, and drop the viewing keys once validation
  is over
- Move to the `zcash_protocol` 0.11 crate set and re-base the vendored `orchard`,
  `sapling-crypto` and `reddsa` onto 0.16, 0.9 and 0.6.1
- Security fixes

## 3.9.4

- Initialize the BLAKE2b context that hashes a shielded output's memo for the review. A memo
  holding any byte outside printable ASCII is shown as a digest rather than as text, and that
  digest was computed with a context the app never initialized

## 3.9.3

Security release addressing the findings of an external code security scan of 3.9.2.

- Draw the randomness of nonces and blinding factors through a syscall whose failure can be
  checked, and refuse to sign when it reports one, instead of signing over a buffer the device
  never filled
- Zeroize RedPallas signing keys and the secret intermediates of a signature, and redact them
  from debug formatting
- Zeroize the Orchard spending key, through a regenerated vendor patch so the change survives the
  next dependency refresh
- Stop logging the randomized spend authorizing key and the Orchard viewing key
- Refuse a `HASH_INPUT_START` continuation sent before the transaction has been reviewed or after
  it has completed, and refuse any legacy round that would resume a completed transaction
- Bind one Exchange approval to one signed transaction, so a partial signature on a multi-input
  transaction can no longer be followed by a second transaction under the same approval
- Cover `locktime` and `expiry_height` by the transaction review, which now runs on the header
  `HASH_SIGN` carries rather than at the end of the output stream
- Display the outputs of a transaction that pays only itself, which the change filter would
  otherwise have left with no visible destination and no visible amount
- Require the hardening BIP-44 mandates on a change path, and the app's own hardened prefixes on
  an exported derivation path
- Refuse to sign when a change output returns to a different account than the one being spent,
  on both the legacy and the PCZT paths, and whether that output is transparent or a shielded
  note the review never shows
- Refuse a transparent input whose scriptPubKey is not the 25-byte P2PKH shape, the only one the
  app can sign for, rather than signing over a script no key it derives can spend
- Raise the transparent input bound to a count measured on the smallest device, which pinning that
  shape makes affordable by fixing what each input retains
- Bound the input script size the legacy signing parser will allocate for
- Bound the Orchard derivations of one run, which the Secure Element does not reclaim before the
  next power cycle
- Refuse a swap amount or fee that Zcash cannot represent, rather than keeping its low 64 bits
- Refuse a swap whose destination carries an extra ID, which a transparent Zcash output has
  nowhere to hold
- Show each memo with the output it belongs to, under a label carrying that output's index
- Bound what a transaction's memos may claim on the heap, and allocate what is kept fallibly
- Refuse a request to display an address in the mode that has no displayable form
- Name the exported account on the viewing-key confirmation screen
- Move the Ledger SDK to 1.37.0, which refuses an APDU arriving while a command is still being
  processed

## 3.9.2

- Accept a P2SH (t3) `scriptPubKey` on a transparent output, displaying it for review instead of
  refusing the transaction outright
- Require a five-component BIP-44 path for a change output, so a ZIP-32 account path can no longer
  be accepted as change and remove an output from the review screen
- Restrict the derivation paths accepted by public-key and viewing-key export to the app's own
  prefixes, and answer with a status word where the derivation syscall aborted
- Include the Ironwood node in the signature digest of every V6 transaction, with its empty-input
  value when the bundle carries no action, and accept an empty Ironwood bundle (ZIP 229)
- Reject an Ironwood bundle on a transaction that declared V5
- Accept only the documented P1 values for `GET_TRUSTED_INPUT`
- Refuse a trusted input for an output index the transaction does not contain
- Refuse a V4 transaction carrying shielded components, whose txid this parser does not cover
- Bound the legacy parser's shielded component counts and the PCZT transparent script size
- Build `pasta_curves` with `repr-c`, which the point conversion in `ledger_zcash_crypto` relies on,
  and enforce the layout with a compile-time assertion
- Stop the reply to an unsupported instruction from varying with P1/P2
- Bound the Ironwood PCZT parser's stack usage to the Orchard path's, and keep the Orchard and
  Ironwood note ciphertexts off the action-finalisation frame
- Reject a V2 note plaintext version byte in an Ironwood bundle
- Refuse to sign when a shielded output address cannot be encoded, instead of displaying raw bytes
- Zeroize the account's Orchard viewing keys along with the transaction context
- Return an error instead of panicking when the spend authorizing key derives to zero
- Run the `ledger_zcash_crypto` unit tests under the SDK test harness
- Update the vendored `orchard` to 0.15.5 and `zcash_primitives` to 0.30.0

## 3.9.1

- Recompute the Ironwood spend nullifier from the V3 note commitment
- Verify the recomputed `cmx` for V3 dummy outputs
- Restrict V3 note plaintext acceptance to the Ironwood pool

## 3.9.0

- Add PCZT v2 support (Ironwood NoteVersion::V3 outputs)

## 3.8.0

- Extend private address flow with public address

## 3.7.0

- Various security fixes

## 3.6.0

- Add PCZT support

## 3.5.0

- Add clear signing support for Orchard transactions

## 3.4.0

- Add support for the NU6.2 branch ID (0x5437f330).

## 3.3.0

- Add support for Orchard shielded transactions

## 3.2.0

- Always prompt the user on the `GET_VK` command.

## 3.1.0

### Added

- Added the `GET_VK` and `GET_SHIELD_ADDR` commands.

## 3.0.0

### Changed

- Ported the application to Rust with full feature parity with the original implementation.
