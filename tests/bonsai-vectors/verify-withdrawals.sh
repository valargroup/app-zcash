#!/usr/bin/env bash
# Run with a local Zakura clone, the release vector binary and the emulator signature directory.
set -euo pipefail
node=${1:?path to Zakura}
vectors=${2:?path to ledger-bonsai-vectors}
signatures=${3:?path to V7_SIGNATURE_DIR}
pin=2993e029dadc9b9438304f3d020191cda77d6f71
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

for name in orchard_to_pq orchard_change ironwood_restricted testnet; do
    "$vectors" --prove "$name" < "$signatures/$name.json" > "$scratch/$name.tx"
done

# Build in an isolated source snapshot. The real node checkout and chain state are never modified.
git -C "$node" archive "$pin" | tar -xf - -C "$scratch"
cd "$scratch"
cat >> crates/zakura-consensus/src/transaction/tests/v7.rs <<'RS'

// Uses the same transaction verifier and NU8 network as Zakura's other V7 tests.
#[tokio::test]
async fn ledger_v7_withdrawal() {
    let _guard = zakura_test::init();
    let directory = std::path::PathBuf::from(std::env::var_os("LEDGER_V7_DIR").unwrap());
    for name in ["orchard_to_pq", "orchard_change", "ironwood_restricted", "testnet"] {
        let bytes = std::fs::read(directory.join(format!("{name}.tx"))).unwrap();
        let mut reader = bytes.as_slice();
        let tx: Transaction = (&mut reader).zcash_deserialize_into().unwrap();
        assert!(reader.is_empty());
        assert!(matches!(tx, Transaction::V7 { .. }));
        assert_eq!(tx.pq_outputs().len(), 1);
        assert_eq!(
            verify_in_block(tx, HashMap::new(), NU8_HEIGHT).await,
            Ok(Some(15_000.try_into().unwrap())),
            "{name}"
        );
    }
}
RS
export LEDGER_V7_DIR="$PWD"
cargo test --locked -p zakura-consensus --lib transaction::tests::v7::ledger_v7_withdrawal -- --exact | tee result.log
grep -q '1 passed; 0 failed' result.log
