//! Feed the JSON produced by tests/standalone/test_pczt_v7.py on stdin.
use super::*;
use nonempty::NonEmpty;
use orchard::{
    Action, Anchor,
    bundle::{Bundle, BundleVersion, EffectsOnly, Flags},
    note::{ExtractedNoteCommitment, Nullifier, TransmittedNoteCiphertext},
    primitives::redpallas::{SpendAuth, VerificationKey},
    value::ValueCommitment,
};
use std::collections::BTreeMap;
use zcash_address::unified::{Address, Encoding, PqReceiver, PqScheme, Receiver, Revision, Uitem};
use zcash_primitives::transaction::{TxVersion, txid::to_txid, v7::ShieldedBundleType};

#[derive(Deserialize)]
struct BundleFields {
    flags: u8,
    value_balance: i64,
    anchor: String,
    actions: Vec<ActionFields>,
}

#[derive(Deserialize)]
struct ActionFields {
    recipient: String,
    value: u64,
    cv_net: String,
    nullifier: String,
    rk: String,
    cmx: String,
    ephemeral_key: String,
    enc_ciphertext: String,
    out_ciphertext: String,
}

fn bundle(fields: &BundleFields, version: BundleVersion) -> Bundle<EffectsOnly, ZatBalance> {
    let actions: Vec<_> = fields
        .actions
        .iter()
        .map(|action| {
            Action::from_parts(
                Nullifier::from_bytes(&bytes(&action.nullifier)).unwrap(),
                VerificationKey::<SpendAuth>::try_from(bytes::<32>(&action.rk)).unwrap(),
                ExtractedNoteCommitment::from_bytes(&bytes(&action.cmx)).unwrap(),
                TransmittedNoteCiphertext {
                    epk_bytes: bytes(&action.ephemeral_key),
                    enc_ciphertext: bytes(&action.enc_ciphertext),
                    out_ciphertext: bytes(&action.out_ciphertext),
                },
                ValueCommitment::from_bytes(&bytes(&action.cv_net)).unwrap(),
                (),
            )
            .unwrap()
        })
        .collect();
    Bundle::from_parts(
        NonEmpty::from_vec(actions).unwrap(),
        Flags::from_byte(fields.flags, version).unwrap(),
        ZatBalance::from_i64(fields.value_balance).unwrap(),
        Anchor::from_bytes(bytes(&fields.anchor)).unwrap(),
        EffectsOnly,
        version,
    )
    .unwrap()
}

#[derive(Deserialize)]
pub(super) struct Case {
    #[serde(flatten)]
    legacy: Fixture,
    orchard: Option<BundleFields>,
    ironwood: Option<BundleFields>,
    pub(super) pq_key: Option<String>,
    pq_commitment: Option<String>,
}

pub(super) fn transaction(case: &Case) -> (TransactionData<Unsigned>, Vec<PqTxOut>, u64) {
    let legacy = &case.legacy;
    let coins: Vec<_> = case.pq_key.as_deref().map(pq_coin).into_iter().collect();
    let inputs: Vec<_> = coins
        .iter()
        .map(|_| PqTxIn::from_parts(OutPoint::new(PQ_PREVOUT_TXID, 1), (), u32::MAX))
        .collect();
    let expected = conventional_fee(
        !legacy.transparent_inputs.is_empty(),
        !coins.is_empty(),
        !legacy.transparent_outputs.is_empty(),
        case.pq_commitment.is_some(),
        case.orchard.as_ref().map_or(0, |b| b.actions.len()),
        case.ironwood.as_ref().map_or(0, |b| b.actions.len()),
    );
    let spent = legacy
        .transparent_inputs
        .iter()
        .map(|i| i.value)
        .sum::<u64>()
        + PQ_COIN_VALUE * coins.len() as u64;
    let paid = legacy
        .transparent_outputs
        .iter()
        .map(|o| o.value)
        .sum::<u64>();
    let shielded = case.orchard.as_ref().map_or(0, |b| b.value_balance)
        + case.ironwood.as_ref().map_or(0, |b| b.value_balance);
    let delta = i64::try_from(expected).unwrap() - shielded;
    let remainder = i64::try_from(spent).unwrap() - i64::try_from(paid).unwrap() - delta;
    let outputs: Vec<_> = case
        .pq_commitment
        .as_ref()
        .map(|commitment| {
            PqTxOut::new(
                Zatoshis::from_u64(u64::try_from(remainder).unwrap()).unwrap(),
                ParameterSet::Bonsai,
                bytes(commitment),
            )
        })
        .into_iter()
        .collect();
    assert!(
        remainder == 0 || !outputs.is_empty(),
        "all unallocated value must be paid"
    );
    let pq =
        (!inputs.is_empty() || !outputs.is_empty()).then(|| PqParts::from_parts(inputs, outputs));
    let mut fields = V7Fields::default();
    fields.value_deltas.transparent = ZatBalance::from_i64(delta).unwrap();
    fields.value_deltas.fee = ZatBalance::from_i64(-i64::try_from(expected).unwrap()).unwrap();
    let tx = TransactionData::<Unsigned>::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        BlockHeight::from_u32(0),
        transparent_bundle(legacy),
        None,
        case.orchard
            .as_ref()
            .map(|b| bundle(b, BundleVersion::orchard_v3())),
        case.ironwood
            .as_ref()
            .map(|b| bundle(b, BundleVersion::ironwood_v3())),
        fields,
        pq,
    )
    .unwrap();
    tx.check_v7_transaction_rules().unwrap();
    (tx, coins, expected)
}

fn digests(case: Case, testnet: bool) -> serde_json::Value {
    let (tx, coins, fee) = transaction(&case);
    let legacy = &case.legacy;
    let txid = to_txid(TxVersion::V7, BranchId::Nu8, &tx.digest(TxIdDigester));
    let hashes = V7SignatureHashes::new(&tx, &coins).unwrap();
    let spends = |pool| {
        hashes
            .shielded_sighashes(pool)
            .unwrap()
            .spend_auth()
            .iter()
            .map(hex::encode)
            .collect::<Vec<_>>()
    };
    let network = if testnet {
        zcash_protocol::consensus::NetworkType::Test
    } else {
        zcash_protocol::consensus::NetworkType::Main
    };
    let encode = |revision, receiver| {
        Address::try_from_items(revision, vec![Uitem::Data(receiver)])
            .unwrap()
            .encode(&network)
    };
    // Only external Ironwood notes and public PQ payments are displayed in these cases.
    let mut review = vec![];
    if let Some(b) = &case.ironwood {
        for a in &b.actions {
            if a.value > 0 && b.flags & 4 != 0 {
                let address = encode(Revision::R0, Receiver::Orchard(bytes(&a.recipient)));
                review.push(serde_json::json!({"address":address, "amount":a.value}));
            }
        }
    }
    let pq_output = tx.pq_parts().and_then(|p| p.outputs().first());
    if let Some(output) = pq_output {
        let receiver = PqReceiver::new(PqScheme::Bonsai, *output.commitment());
        let address = encode(Revision::R2, Receiver::PqTransparent(receiver));
        review.push(serde_json::json!({"address":address, "amount":output.value().into_u64()}));
    }
    serde_json::json!({
        "review": review,
        "pq_amount": pq_output.map_or(0, |o| o.value().into_u64()),
        "fee": fee,
        "txid": hex::encode(txid.as_ref()),
        "orchard": case.orchard.map(|_| spends(ShieldedBundleType::Orchard)),
        "ironwood": case.ironwood.map(|_| spends(ShieldedBundleType::Ironwood)),
        "legacy": legacy.transparent_inputs.first().map(|i| hex::encode(first_input_sighash(&tx, &script(&i.script), i.value, &coins))),
        "pq": case.pq_key.map(|_| hex::encode(hashes.pq_signature_hash(0).unwrap().as_ref())),
    })
}

pub(super) fn generate() {
    let cases: BTreeMap<String, Case> = serde_json::from_reader(std::io::stdin()).unwrap();
    let vectors = cases
        .into_iter()
        .map(|(name, case)| {
            let vector = digests(case, name == "testnet");
            (name, vector)
        })
        .collect::<BTreeMap<_, _>>();
    println!("{}", serde_json::to_string_pretty(&vectors).unwrap());
}
