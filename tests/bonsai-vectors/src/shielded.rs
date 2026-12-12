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
struct Case {
    #[serde(flatten)]
    legacy: Fixture,
    orchard: Option<BundleFields>,
    ironwood: Option<BundleFields>,
    pq_key: Option<String>,
    pq_payment: Option<(u64, String)>,
}

fn digests(case: Case) -> serde_json::Value {
    let legacy = &case.legacy;
    let coins: Vec<_> = case.pq_key.as_deref().map(pq_coin).into_iter().collect();
    let inputs: Vec<_> = coins
        .iter()
        .map(|_| PqTxIn::from_parts(OutPoint::new(PQ_PREVOUT_TXID, 1), (), u32::MAX))
        .collect();
    let outputs: Vec<_> = case
        .pq_payment
        .as_ref()
        .map(|(value, commitment)| {
            PqTxOut::new(
                Zatoshis::from_u64(*value).unwrap(),
                ParameterSet::Bonsai,
                bytes(commitment),
            )
        })
        .into_iter()
        .collect();
    let pq =
        (!inputs.is_empty() || !outputs.is_empty()).then(|| PqParts::from_parts(inputs, outputs));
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
        .sum::<u64>()
        + case.pq_payment.map_or(0, |p| p.0);
    let delta = i64::try_from(spent).unwrap() - i64::try_from(paid).unwrap();
    let fee = delta
        + case.orchard.as_ref().map_or(0, |b| b.value_balance)
        + case.ironwood.as_ref().map_or(0, |b| b.value_balance);
    let mut fields = V7Fields::default();
    fields.value_deltas.transparent = ZatBalance::from_i64(delta).unwrap();
    fields.value_deltas.fee = ZatBalance::from_i64(-fee).unwrap();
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
    serde_json::json!({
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
        .map(|(name, case)| (name, digests(case)))
        .collect::<BTreeMap<_, _>>();
    println!("{}", serde_json::to_string_pretty(&vectors).unwrap());
}
