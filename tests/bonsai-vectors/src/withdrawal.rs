//! Rebuild the Speculos PCZT with its witness, then prove the exact effects signed by Ledger.
use super::*;
use incrementalmerkletree::Hashable;
use orchard::{
    Note, ValuePool,
    builder::{Builder, BundleType},
    bundle::{BundleVersion, Flags},
    circuit::{OrchardCircuitVersion, ProvingKey},
    keys::{FullViewingKey, Scope, SpendingKey},
    note::{RandomSeed, Rho},
    pczt,
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
};
use rand::{SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use std::io::Write;
use zcash_primitives::transaction::Authorized;

const FEE: i64 = 15_000;
const CASES: [&str; 4] = [
    "orchard_to_pq",
    "orchard_change",
    "testnet",
    "ironwood_restricted",
];

fn build(name: &str) -> pczt::Bundle {
    let index = CASES
        .iter()
        .position(|&case| case == name)
        .expect("known withdrawal");
    // Deterministic randomness is exclusively for these public emulator fixtures.
    let mut rng = StdRng::seed_from_u64(326 + index as u64);
    let version = if name == "ironwood_restricted" {
        BundleVersion::ironwood_v3()
    } else {
        BundleVersion::orchard_v3()
    };
    let coin_type = if name == "testnet" { 1 } else { 133 };
    let sk = SpendingKey::from_zip32_seed(
        &bip39_seed(SPECULOS_DEFAULT_MNEMONIC),
        coin_type,
        zip32_02::AccountId::ZERO,
    )
    .unwrap();
    let fvk = FullViewingKey::from(&sk);
    let rho = Rho::from_bytes(&[1; 32]).unwrap();
    let note = Note::from_parts(
        fvk.address_at(0u32, Scope::External),
        NoteValue::from_raw(300_000),
        rho,
        RandomSeed::from_bytes([2; 32], &rho).unwrap(),
        version.note_version(),
    )
    .unwrap();
    // The spent note is leaf zero in an otherwise empty tree.
    let path = MerklePath::from_parts(
        0,
        std::array::from_fn(|level| MerkleHashOrchard::empty_root((level as u8).into())),
    );
    let anchor = path.root(note.commitment().into());
    let mut builder = Builder::new(
        BundleType::UNPADDED,
        version,
        Flags::from_byte(3, version).unwrap(),
        anchor,
    )
    .unwrap();
    builder.add_spend(fvk.clone(), note, path).unwrap();
    if matches!(name, "orchard_change" | "ironwood_restricted") {
        let recipient = fvk.address_at(0u32, Scope::Internal);
        builder
            .add_change_output(fvk, None, recipient, NoteValue::from_raw(10_000), [0; 512])
            .unwrap();
    }
    let (bundle, _) = builder.build_for_pczt(&mut rng).unwrap();
    bundle.verify_cross_address_restriction().unwrap();
    bundle
}

fn fields(a: &pczt::Action) -> Value {
    let s = a.spend();
    let o = a.output();
    let ciphertext = o.encrypted_note();
    json!({
        "cv_net": hex::encode(a.cv_net().to_bytes()),
        "nullifier": hex::encode(s.nullifier().to_bytes()),
        "spend_recipient": hex::encode(s.recipient().unwrap().to_raw_address_bytes()),
        "spend_rho": hex::encode(s.rho().unwrap().to_bytes()),
        "spend_rseed": hex::encode(s.rseed().unwrap().as_bytes()),
        "rk": hex::encode(<[u8;32]>::from(s.rk())),
        "alpha": hex::encode(s.alpha().unwrap().to_bytes()),
        "cmx": hex::encode(o.cmx().to_bytes()),
        "ephemeral_key": hex::encode(ciphertext.epk_bytes),
        "enc_ciphertext": hex::encode(ciphertext.enc_ciphertext),
        "out_ciphertext": hex::encode(ciphertext.out_ciphertext),
        "rcv": hex::encode(a.rcv().as_ref().unwrap().to_bytes()),
        "rseed": hex::encode(o.rseed().unwrap().as_bytes()),
        "spend_value": s.value().unwrap().inner(),
        "value": o.value().unwrap().inner(),
        "recipient": hex::encode(o.recipient().unwrap().to_raw_address_bytes()),
    })
}

fn fixtures() -> Value {
    let fixtures: serde_json::Map<_, _> = CASES
        .into_iter()
        .map(|name| {
            let b = build(name);
            (
                name.to_string(),
                json!({
                    "anchor": hex::encode(b.anchor().to_bytes()), "flags": b.flag_byte(),
                    "value_balance": i64::try_from(*b.value_sum()).unwrap(),
                    "actions": b.actions().iter().map(fields).collect::<Vec<_>>(),
                }),
            )
        })
        .collect();
    Value::Object(fixtures)
}

#[test]
fn checked_in_withdrawals_match_common() {
    let checked_in: Value =
        serde_json::from_str(include_str!("../../v7_withdrawals.json")).unwrap();
    assert_eq!(fixtures(), checked_in);
}

pub(super) fn generate() {
    println!("{}", serde_json::to_string_pretty(&fixtures()).unwrap());
}

fn transaction<A: Authorization>(
    bundle: orchard::Bundle<A::OrchardAuth, ZatBalance>,
) -> TransactionData<A> {
    let value = i64::from(*bundle.value_balance()) - FEE;
    let output = PqTxOut::new(
        Zatoshis::from_u64(value.try_into().unwrap()).unwrap(),
        ParameterSet::Bonsai,
        std::array::from_fn(|i| 0x20 + i as u8),
    );
    let mut fields = V7Fields::default();
    fields.value_deltas.transparent = ZatBalance::from_i64(-value).unwrap();
    fields.value_deltas.fee = ZatBalance::from_i64(-FEE).unwrap();
    let (orchard, ironwood) = match bundle.bundle_version().value_pool() {
        ValuePool::Orchard => (Some(bundle), None),
        ValuePool::Ironwood => (None, Some(bundle)),
    };
    TransactionData::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        BlockHeight::from_u32(0),
        None,
        None,
        orchard,
        ironwood,
        fields,
        Some(PqParts::from_parts(vec![], vec![output])),
    )
    .unwrap()
}

pub(super) fn prove(name: &str) {
    let signatures: Vec<String> = serde_json::from_reader(std::io::stdin()).unwrap();
    let mut b = build(name);
    let pool = b.bundle_version().value_pool();
    let tx = transaction::<Unsigned>(b.extract_effects().unwrap().unwrap());
    let hashes = V7SignatureHashes::new(&tx, &[])
        .unwrap()
        .shielded_sighashes(pool.into())
        .unwrap();
    assert_eq!(signatures.len(), b.actions().len());
    for ((action, sig), hash) in b
        .actions_mut()
        .iter_mut()
        .zip(signatures)
        .zip(hashes.spend_auth())
    {
        action
            .apply_signature(*hash, bytes::<64>(&sig).into())
            .expect("Ledger signature for this action");
    }
    let digests = hashes.into_orchard_digests(pool).unwrap();
    let mut rng = rand::rng();
    b.finalize_io(digests.clone(), &mut rng).unwrap();
    let pk = ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap();
    b.create_proof(&pk, &mut rng).unwrap();
    let signed = b
        .extract::<ZatBalance>()
        .unwrap()
        .unwrap()
        .apply_binding_signature(digests, &mut rng)
        .unwrap();
    signed.verify_proof(&pk.verifying_key()).unwrap();
    let tx = transaction::<Authorized>(signed).freeze().unwrap();
    let mut encoded = Vec::new();
    tx.write(&mut encoded).unwrap();
    std::io::stdout().write_all(&encoded).unwrap();
}
