#!/usr/bin/env bash
# Supply a local Zakura clone, the release vector binary and the emulator signature directory.
set -euo pipefail
node=$(cd "${1:?path to Zakura}" && pwd)
vectors=$(realpath "${2:?path to ledger-bonsai-vectors}")
signatures=$(cd "${3:?path to V7_SIGNATURE_DIR}" && pwd)
pin=2993e029dadc9b9438304f3d020191cda77d6f71
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cd "$(dirname "$0")/.."
python3 -m standalone.test_pczt_v7 > "$scratch/cases.json"
"$vectors" --shielded < "$scratch/cases.json" > "$scratch/digests.json"
diff -u standalone/v7_digests.json "$scratch/digests.json"
"$vectors" --pq-32 > "$scratch/pq_32.json"
diff -u testnet/pq_32.json "$scratch/pq_32.json"

# The real node checkout and chain state are never modified.
git -C "$node" archive "$pin" | tar -xf - -C "$scratch"
cd "$scratch"
"$vectors" --prove "$signatures" < cases.json
cat >> crates/zakura-consensus/src/transaction/tests/v7.rs <<'RS'

#[tokio::test]
async fn ledger_v7_payments() {
    use zakura_chain::transaction::{zip317, UnminedTx};
    use transparent::{OrderedUtxo, PqLock, PqOutput};
    let _guard = zakura_test::init();
    let directory = std::path::PathBuf::from(std::env::var_os("LEDGER_V7_DIR").unwrap());
    for name in ["orchard_to_pq", "orchard_change", "ironwood_restricted", "testnet",
                 "ironwood_to_pq", "legacy_to_ironwood", "pq_to_ironwood", "orchard_to_ironwood",
                 "private", "padded", "mixed", "pq_spend", "pq_change", "legacy_pq", "mainnet_pq", "pq_32"] {
        let read = |suffix| std::fs::read(directory.join(format!("{name}.{suffix}"))).unwrap();
        let bytes = read("tx");
        let mut reader = bytes.as_slice();
        let tx: Transaction = (&mut reader).zcash_deserialize_into().unwrap();
        assert!(reader.is_empty());
        assert!(matches!(tx, Transaction::V7 { .. }));

        let previous = read("prev");
        let mut coins = previous.as_slice();
        let mut known = HashMap::new();
        for input in tx.inputs() {
            let output: transparent::Output = (&mut coins).zcash_deserialize_into().unwrap();
            known.insert(input.outpoint().unwrap(), OrderedUtxo::new(output, Height(1), 1));
        }
        let mut spent_pq = Vec::new();
        for input in tx.pq_inputs() {
            let (coin, rest) = coins.split_at(PqOutput::SERIALIZED_SIZE as usize);
            coins = rest;
            let output = PqOutput {
                value: u64::from_le_bytes(coin[..8].try_into().unwrap()).try_into().unwrap(),
                lock: PqLock::from_lookup_key(coin[8..].try_into().unwrap()).unwrap(),
            };
            known.insert(input.outpoint, OrderedUtxo::new_pq(output, Height(1), 1));
            spent_pq.push(output);
        }
        assert!(coins.is_empty());
        let fee: Amount<NonNegative> = u64::from_le_bytes(read("fee").try_into().unwrap()).try_into().unwrap();
        assert_eq!(verify_in_block(tx.clone(), known, NU8_HEIGHT).await, Ok(Some(fee)), "{name}");
        check::mempool_standard_pq_inputs(&tx, &spent_pq).unwrap();
        let unmined = UnminedTx::from(tx);
        zip317::mempool_checks(zip317::unpaid_actions(&unmined, fee), fee, bytes.len())
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        if !spent_pq.is_empty() {
            let low = 10_000u64.try_into().unwrap();
            assert!(zip317::mempool_checks(zip317::unpaid_actions(&unmined, low), low, bytes.len()).is_err());
        }
    }
}
RS
export LEDGER_V7_DIR="$PWD"
cargo test --locked -p zakura-consensus --lib transaction::tests::v7::ledger_v7_payments -- --exact | tee result.log
grep -q '1 passed; 0 failed' result.log
