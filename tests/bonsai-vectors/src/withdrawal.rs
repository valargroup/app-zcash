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
use zcash_primitives::transaction::Authorized;

const CASES: [&str; 10] = [
    "orchard_to_pq",
    "orchard_change",
    "testnet",
    "ironwood_restricted",
    "ironwood_to_pq",
    "legacy_to_ironwood",
    "pq_to_ironwood",
    "orchard_to_ironwood",
    "private",
    "padded",
];

fn build(name: &str) -> pczt::Bundle {
    let index = CASES
        .iter()
        .position(|&case| case == name)
        .expect("known witness");
    // Deterministic randomness is exclusively for these public emulator fixtures.
    let mut rng = StdRng::seed_from_u64(326 + index as u64);
    let orchard = matches!(name, "orchard_to_pq" | "orchard_change" | "testnet");
    let version = if orchard {
        BundleVersion::orchard_v3()
    } else {
        BundleVersion::ironwood_v3()
    };
    let seed = bip39_seed(SPECULOS_DEFAULT_MNEMONIC);
    let coin_type = if name == "testnet" { 1 } else { 133 };
    let account = |i: u32| {
        FullViewingKey::from(
            &SpendingKey::from_zip32_seed(&seed, coin_type, i.try_into().unwrap()).unwrap(),
        )
    };
    let fvk = account(0);
    let deposit = matches!(
        name,
        "legacy_to_ironwood" | "pq_to_ironwood" | "orchard_to_ironwood"
    );
    let flags = if orchard || name == "ironwood_restricted" {
        3
    } else if deposit {
        6
    } else {
        7
    };
    let shape = if name == "padded" {
        BundleType::Transactional {
            bundle_required: false,
            pad_to_minimum: Some(3),
        }
    } else {
        BundleType::UNPADDED
    };

    // Give the two real spends in the padded case a shared anchor and distinct positions.
    let note = |i: u8| {
        let rho = Rho::from_bytes(&[1 + i; 32]).unwrap();
        Note::from_parts(
            fvk.address_at(0u32, Scope::External),
            NoteValue::from_raw(300_000),
            rho,
            RandomSeed::from_bytes([2 + i; 32], &rho).unwrap(),
            version.note_version(),
        )
        .unwrap()
    };
    let path = |i: u32| {
        MerklePath::from_parts(
            i,
            std::array::from_fn(|level| {
                if level == 0 && name == "padded" {
                    MerkleHashOrchard::from_cmx(&note(1 - i as u8).commitment().into())
                } else {
                    MerkleHashOrchard::empty_root((level as u8).into())
                }
            }),
        )
    };
    let anchor = if deposit {
        orchard::Anchor::empty_tree()
    } else {
        path(0).root(note(0).commitment().into())
    };
    let mut builder = Builder::new(
        shape,
        version,
        Flags::from_byte(flags, version).unwrap(),
        anchor,
    )
    .unwrap();
    if !deposit {
        builder.add_spend(fvk.clone(), note(0), path(0)).unwrap();
        if name == "padded" {
            builder.add_spend(fvk.clone(), note(1), path(1)).unwrap();
        }
    }
    if matches!(name, "orchard_change" | "ironwood_restricted") {
        builder
            .add_change_output(
                fvk.clone(),
                None,
                fvk.address_at(0u32, Scope::Internal),
                NoteValue::from_raw(10_000),
                [0; 512],
            )
            .unwrap();
    }
    let payment = match name {
        "legacy_to_ironwood" | "orchard_to_ironwood" | "private" => 290_000,
        "pq_to_ironwood" | "padded" => 90_000,
        _ => 0,
    };
    if payment != 0 {
        let mut memo = [0; 512];
        memo[..7].copy_from_slice(b"Invoice");
        builder
            .add_output(
                Some(fvk.to_ovk(Scope::External)),
                account(1).address_at(0u32, Scope::External),
                NoteValue::from_raw(payment),
                memo,
            )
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

fn authorize(
    mut bundle: pczt::Bundle,
    hashes: &V7SignatureHashes<'_, Unsigned>,
    signatures: &Value,
    pk: &ProvingKey,
) -> orchard::Bundle<orchard::bundle::Authorized, ZatBalance> {
    let pool = bundle.bundle_version().value_pool();
    let hashes = hashes.shielded_sighashes(pool.into()).unwrap();
    let signatures = signatures.as_array().unwrap();
    assert_eq!(signatures.len(), bundle.actions().len());
    for ((action, sig), hash) in bundle
        .actions_mut()
        .iter_mut()
        .zip(signatures)
        .zip(hashes.spend_auth())
    {
        if let Some(sig) = sig.as_str() {
            action
                .apply_signature(*hash, bytes::<64>(sig).into())
                .expect("Ledger signature for this action");
        } else {
            assert!(sig.is_null() && action.spend().value().unwrap().inner() == 0);
        }
    }
    let digests = hashes.into_orchard_digests(pool).unwrap();
    let mut rng = rand::rng();
    // Common supplies the signatures for dummy spends whose keys it generated.
    bundle.finalize_io(digests.clone(), &mut rng).unwrap();
    bundle.create_proof(pk, &mut rng).unwrap();
    let signed = bundle
        .extract::<ZatBalance>()
        .unwrap()
        .unwrap()
        .apply_binding_signature(digests, &mut rng)
        .unwrap();
    signed.verify_proof(&pk.verifying_key()).unwrap();
    signed
}

fn pq_script(key: &str, sig: &str) -> Script {
    let body = single_key::body(ParameterSet::Bonsai, &hex::decode(key).unwrap())
        .unwrap()
        .0;
    let signature = hex::decode(sig).unwrap();
    assert_eq!(signature.len(), ParameterSet::Bonsai.signature_bytes());
    // Minimal PUSHDATA2 for the Bonsai signature and a direct push for the single-key script.
    let mut script = Script::default();
    let code = &mut script.0.0;
    code.push(0x4d);
    code.extend(u16::try_from(signature.len()).unwrap().to_le_bytes());
    code.extend(signature);
    code.push(u8::try_from(body.len()).unwrap());
    code.extend(body);
    script
}

/// Mirror the two PQ outputs and indexed outpoints of the maximum-input Testnet review.
fn full_payment(key: &str) -> (TransactionData<Unsigned>, Vec<PqTxOut>, u64) {
    use zcash_primitives::transaction::{
        fees::{FeeRule, transparent::InputSize, zip317},
        pq::{pq_input_size, single_key_script_sig_len},
    };
    use zcash_protocol::consensus::{NetworkUpgrade, Parameters, TEST_NETWORK};

    let scheme = ParameterSet::Bonsai;
    let size = pq_input_size(single_key_script_sig_len(
        scheme,
        scheme.public_key_bytes() + 2,
    ));
    let height = TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).unwrap();
    let fee = zip317::FeeRule::standard()
        .fee_required(
            &TEST_NETWORK,
            height,
            (0..32).map(|_| InputSize::Known(size)),
            [PqTxOut::SERIALIZED_SIZE; 2],
            0,
            0,
            0,
            0,
        )
        .unwrap()
        .into_u64();
    let inputs = (0..32)
        .map(|i| PqTxIn::from_parts(OutPoint::new(PQ_PREVOUT_TXID, i), (), u32::MAX))
        .collect();
    let payment = Zatoshis::from_u64(32 * PQ_COIN_VALUE - PQ_CHANGE_VALUE - fee).unwrap();
    let outputs = vec![
        PqTxOut::new(payment, scheme, [42; 32]),
        pq_output(key, PQ_CHANGE_VALUE),
    ];
    let mut fields = V7Fields::default();
    let delta = i64::try_from(fee).unwrap();
    fields.value_deltas.transparent = ZatBalance::from_i64(delta).unwrap();
    fields.value_deltas.fee = ZatBalance::from_i64(-delta).unwrap();
    let tx = TransactionData::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        BlockHeight::from_u32(0),
        None,
        None,
        None,
        None,
        fields,
        Some(PqParts::from_parts(inputs, outputs)),
    )
    .unwrap();
    (tx, (0..32).map(|_| pq_coin(key)).collect(), fee)
}

pub(super) fn print_full_payment() {
    let seed = bip39_seed(SPECULOS_DEFAULT_MNEMONIC);
    let key = bonsai_public_key(&seed, NetworkType::Test, 0, 0);
    let (tx, coins, fee) = full_payment(&key);
    let hashes = V7SignatureHashes::new(&tx, &coins).unwrap();
    let digests: Vec<_> = (0..coins.len())
        .map(|i| hex::encode(hashes.pq_signature_hash(i).unwrap().as_ref()))
        .collect();
    println!("{:#}", json!({"fee": fee, "digests": digests}));
}

pub(super) fn prove(directory: &str) {
    let cases: std::collections::BTreeMap<String, shielded::Case> =
        serde_json::from_reader(std::io::stdin()).unwrap();
    let vectors: Value =
        serde_json::from_str(include_str!("../../standalone/v7_digests.json")).unwrap();
    assert_eq!(cases.len(), vectors.as_object().unwrap().len());
    let pk = ProvingKey::build(OrchardCircuitVersion::PostNu6_3).unwrap();
    for (name, case) in cases {
        let (tx, coins, fee) = shielded::transaction(&case);
        let id = finalize(
            &name,
            directory,
            tx,
            coins,
            case.pq_key.as_deref(),
            fee,
            &pk,
        );
        assert_eq!(id, vectors[&name]["txid"], "{name}");
    }

    // The transparent-only emulator cases use the same conventional fees and relay checks.
    let seed = bip39_seed(SPECULOS_DEFAULT_MNEMONIC);
    let change_key = bonsai_public_key(&seed, NetworkType::Test, 0, 1);
    let key = bonsai_public_key(&seed, NetworkType::Test, 0, 0);
    let (tx, coins, fee) = full_payment(&key);
    finalize("pq_32", directory, tx, coins, Some(&key), fee, &pk);
    for name in ["pq_spend", "pq_change", "legacy_pq", "mainnet_pq"] {
        let network = if name == "mainnet_pq" {
            NetworkType::Main
        } else {
            NetworkType::Test
        };
        let key = bonsai_public_key(&seed, network, 0, 0);
        let legacy = name == "legacy_pq";
        let change = (name == "pq_change").then_some(change_key.as_str());
        let tx = pq_spend(legacy, change);
        let fee = conventional_fee(legacy, true, true, change.is_some(), 0, 0);
        finalize(
            name,
            directory,
            tx,
            vec![pq_coin(&key)],
            Some(&key),
            fee,
            &pk,
        );
    }
}

fn pq_signatures<'a>(signatures: &'a Value, inputs: usize, name: &str) -> &'a [Value] {
    let ordered = match &signatures["pq"] {
        Value::Null => &[][..],
        Value::Array(values) => values.as_slice(),
        signature => std::slice::from_ref(signature),
    };
    assert_eq!(ordered.len(), inputs, "{name}");
    ordered
}

#[test]
fn pq_signatures_follow_input_count_and_order() {
    assert!(pq_signatures(&json!({}), 0, "output only").is_empty());
    assert!(pq_signatures(&json!({"pq": null}), 0, "output only").is_empty());
    assert_eq!(pq_signatures(&json!({"pq": "a"}), 1, "single"), &["a"]);
    let multiple = json!({"pq": ["b", "a"]});
    assert_eq!(pq_signatures(&multiple, 2, "multiple"), &["b", "a"]);
}

#[test]
#[should_panic(expected = "missing signature")]
fn pq_spend_requires_a_signature() {
    pq_signatures(&json!({}), 1, "missing signature");
}

fn finalize(
    name: &str,
    directory: &str,
    tx: TransactionData<Unsigned>,
    coins: Vec<PqTxOut>,
    pq_key: Option<&str>,
    fee: u64,
    pk: &ProvingKey,
) -> String {
    use zcash_primitives::transaction::{TxVersion, txid::to_txid};
    let txid = to_txid(TxVersion::V7, BranchId::Nu8, &tx.digest(TxIdDigester));
    let path = std::path::Path::new(directory)
        .join(name)
        .with_extension("json");
    let signatures: Value = serde_json::from_slice(
        &fs::read(&path).unwrap_or_else(|_| panic!("missing {name} signatures")),
    )
    .unwrap();
    let hashes = V7SignatureHashes::new(&tx, &coins).unwrap();
    let mut orchard = tx.orchard_bundle().map(|_| {
        let witness = match name {
            "mixed" | "orchard_to_ironwood" => "orchard_to_pq",
            _ => name,
        };
        authorize(build(witness), &hashes, &signatures["orchard"], pk)
    });
    let mut ironwood = tx.ironwood_bundle().map(|_| {
        let witness = if name == "mixed" { "private" } else { name };
        authorize(build(witness), &hashes, &signatures["ironwood"], pk)
    });
    let mut previous = Vec::new();
    let signed = tx
        .map_bundles::<Authorized>(
            |legacy| {
                legacy.map(|bundle| {
                    if bundle.vin.is_empty() {
                        return TransparentBundle {
                            vin: vec![],
                            vout: bundle.vout,
                            authorization: transparent::bundle::Authorized,
                        };
                    }
                    assert_eq!(bundle.vin.len(), 1);
                    bundle.authorization.0[0].write(&mut previous).unwrap();
                    let input = &bundle.vin[0];
                    TransparentBundle {
                        vin: vec![TxIn::from_parts(
                            input.prevout().clone(),
                            script(signatures["legacy"].as_str().unwrap()),
                            input.sequence(),
                        )],
                        vout: bundle.vout,
                        authorization: transparent::bundle::Authorized,
                    }
                })
            },
            |sapling| sapling,
            |bundle| {
                bundle.map(|b| match b.bundle_version().value_pool() {
                    ValuePool::Orchard => orchard.take().unwrap(),
                    ValuePool::Ironwood => ironwood.take().unwrap(),
                })
            },
            |pq| {
                pq.map(|p| {
                    let mut iter = pq_signatures(&signatures, coins.len(), name).iter();
                    p.map_script_sigs(|()| {
                        pq_script(pq_key.unwrap(), iter.next().unwrap().as_str().unwrap())
                    })
                })
            },
        )
        .freeze()
        .unwrap();
    assert_eq!(signed.txid(), txid);
    for coin in coins {
        coin.write(&mut previous).unwrap();
    }
    let mut bytes = Vec::new();
    signed.write(&mut bytes).unwrap();
    fs::write(format!("{name}.tx"), bytes).unwrap();
    fs::write(format!("{name}.prev"), previous).unwrap();
    fs::write(format!("{name}.fee"), fee.to_le_bytes()).unwrap();
    println!("Finalized {name} with fee {fee}");
    hex::encode(txid.as_ref())
}
