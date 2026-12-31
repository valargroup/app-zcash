# Integrating NU8 with the Ledger Zcash app

Use this guide to evaluate the experimental V7 signing flow. The wallet selects coins, builds a partially created Zcash transaction (PCZT), supplies proofs, checks signatures and submits the finished transaction. The app reviews the effects and signs the approved inputs. An approval alone does not establish that a transaction reached the network.

## What to review

Read the changes against [LedgerHQ main at the fork point](https://github.com/LedgerHQ/app-zcash/tree/f62d3c700525ef061d653da67f89a6886fea872e) in order. Use the last revision for integration.

| Change | Review focus |
| --- | --- |
| [V7 transactions](https://github.com/valargroup/app-zcash/pull/34) | PCZT revision 3, ZIP 248 transaction effects, existing transparent signatures |
| [PQ transparent keys](https://github.com/valargroup/app-zcash/pull/35) | ZIP 333 path registration, setup and key recovery |
| [Bonsai signing](https://github.com/valargroup/app-zcash/pull/36) | Input approval, device progress, signature completion and interruption |
| [Shielded bundles](https://github.com/valargroup/app-zcash/pull/37) | Orchard and Ironwood restrictions, cross-pool amounts, review and proof fixtures |

Ledger maintainers should review the additional Mainnet derivation prefix `333'/133'` in [app database #498](https://github.com/LedgerHQ/ledger-app-database/pull/498) alongside the key change. Keep the install parameters check enabled. Use the [Testnet build](../README.md#testnet-build) for physical trials. It requests `333'/1'`. Both builds write the same output path. Record the source commit, binary checksum, build variant, SDK, device model and OS before switching builds. The version string alone cannot distinguish the revisions.

## Receive and recover

Use regular external keys (scope 0). For each network, account and index, call setup once, read 43 leaf replies and obtain the key. Store the 512 live leaves, seven upper siblings, 40-byte public key and 32-byte tag together. Follow the [key setup encoding](BONSAI_APDU.md#key-setup). Treat the cache as private wallet metadata. Receiving requires no transaction signature.

If the cache is lost, repeat setup for the same seed, network, account and index. Check the resulting key and address against the original before reuse. Preserve the account and index range for rescanning. The device cannot tell the wallet which indices were previously issued.

## Build and review one payment

1. Use V7 under NU8 and PCZT version 3. Send the header, legacy input section and legacy output section, including zero counts.
2. For PQ transparent to Ironwood, send an empty Orchard section and every Ironwood action, including padding. For a transparent-only payment omit both shielded sections.
3. Supply PQ inputs when present. Always finish with PQ outputs, even if the count is zero. The final packet starts one review. See the [PCZT wire format](PCZT_APDU.md) for packet boundaries and byte order.
4. Check the recipient, amount and fee. The app hides PQ transparent change only when the transaction spends the same external receiver at key index zero. Like other transparent change, it appears by amount and account when the transaction spends shielded funds or pays only itself.
5. After approval, request each PQ input by index. Return the selected leaf's 16 siblings in order. Read chunks through the **empty reply** for each signature, even after collecting all 7,812 bytes. Verify the signature against that input's ZIP 248 digest with context `ZcashT`. Store by input index, independently of request order. See [Bonsai signing](BONSAI_APDU.md#signing).
6. Complete dummy spends, proofs and binding signatures as required by the wallet library. Verify the final transaction against the reviewed effects. Persist the signed transaction before submission and reconcile an ambiguous receipt by transaction ID before attempting another payment.

Keep one device operation active. Allow progress per input during long signing. A version query preserves the stream. A replacement header abandons the transaction. On rejection, disconnect or failed path, discard incomplete responses and restart review before collecting new signatures. Never broadcast a partial transaction.

### Limits and pool rules

The app accepts up to 32 PQ inputs. Preflight the entire transaction against device memory, review limits and network policy. A 32-input payment with a recipient and change does not establish a maximum for every combination of outputs and shielded actions. Reject 33 required PQ inputs before review.

V7 Orchard actions require matching spend and output receivers. Nonzero Orchard outputs must be internal change. Ironwood also requires matching receivers when flag bit 2 is clear. Use the permitted Ironwood mode for external shielding. The Ledger swap interface refuses nonempty shielded bundles. Wallet support for individual routes may be narrower than the device protocol.

## Fees and acceptance

The wallet chooses the fee and the device displays the difference between incoming and outgoing value across pools. For the pinned Common standard rule at NU8, one Bonsai input occupies 7,903 bytes. With two PQ outputs, input size dominates. One input costs 50 actions at 5,000 zatoshis each. For 32, round once after adding all input sizes. The result is 1,581 actions and 7,905,000 zatoshis.

A wallet using a 150-byte input divisor and 1,000 zatoshis per action instead gets 53,000 and 1,686,000 zatoshis for those same shapes. Record the wallet revision, fee parameters and node policy when comparing results. Do not infer relay acceptance from a correct device display.

## Reproducing and qualifying the integration

- Follow the [Speculos and offline verification procedure](../tests/README.md#proving-v7-payments-signed-by-speculos). Keep the two variants separate. Use a fresh signature directory. The offline check uses synthetic previous outputs and anchors. It supplies no evidence of live confirmations.
- On a disposable Testnet account, derive and verify a receive address. Rebuild the cache in a fresh wallet profile and compare the address. Re-scan and test a spend with the regenerated path. Keep any recovery phrase off the host.
- On a Nano S Plus, record setup time, review screens, fee, signing duration and completion for one input and for 32 inputs with change. Exercise navigation during signing, rejection and disconnect. Check that a fresh review works after each interruption and that 33 inputs fail before approval.
- With an authorized Testnet payment, compare the wallet quote with the device, record the transaction ID and check confirmation and balances. Repeat for an Ironwood recipient and self-shielding. Record the exact network and endpoint since distinct forks may share address formats.

Review the derivation prefix, signing UX, memory headroom and device coverage with Ledger before distribution. Treat cryptographic review, hardware qualification and live network acceptance as separate evidence.
