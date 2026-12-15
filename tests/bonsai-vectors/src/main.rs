//! Prints the Bonsai test vectors: the Speculos seed's Bonsai public keys, from the wallet's own
//! `zakura_pq_keys::derive_pq_key_material`, and the ZIP 248 digests of v7 transactions that pay a
//! PQ output or spend a PQ coin, computed with Zakura's `zcash_primitives` independently of the
//! firmware.
//!
//! Run outside the repository so its `.cargo/config.toml` (device `core` rebuild) does not apply:
//!
//! ```sh
//! HOST=$(rustc -vV | awk '/^host:/ {print $2}')
//! cd /tmp && cargo run --manifest-path <repo>/tests/bonsai-vectors/Cargo.toml \
//!   --target "$HOST" --target-dir /tmp/bonsai-host -- <repo>/tests/sighash-vectors/fixtures.json
//! ```
//!
//! For mixed V7 vectors run `python -m standalone.test_pczt_v7` from tests/.
//! Pipe its output into the same binary with `--shielded` in place of the fixture path.
//! The result is tests/standalone/v7_digests.json.

mod shielded;
mod withdrawal;

use std::{env, fs};

use zakura_pq_keys::{PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqKeyScope, derive_pq_key_material};
use zpq_blake2_160::{KeyMode, SigningKey};

use serde::Deserialize;
use transparent::pq::{ParameterSet, single_key};
use transparent::{
    address::Script,
    bundle::{
        Authorization as TransparentAuthorization, Bundle as TransparentBundle, OutPoint, TxIn,
        TxOut,
    },
    sighash::{SighashType, SignableInput as TransparentInput, TransparentAuthorizingContext},
};
use zcash_primitives::transaction::{
    Authorization, TransactionData,
    sighash::{SignableInput, V7SignatureHashes, signature_hash},
    txid::TxIdDigester,
    v7::{PqParts, PqTxIn, PqTxOut, V7Fields},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType},
    value::{ZatBalance, Zatoshis},
};

#[derive(Deserialize)]
struct Fixture {
    transparent_inputs: Vec<InputFields>,
    transparent_outputs: Vec<OutputFields>,
}

#[derive(Deserialize)]
struct InputFields {
    txid: String,
    index: u32,
    value: u64,
    script: String,
    sequence: u32,
}

#[derive(Deserialize)]
struct OutputFields {
    value: u64,
    script: String,
}

/// Outputs spent by the transparent inputs, which the transparent digest commits to.
#[derive(Debug)]
struct SpentOutputs(Vec<TxOut>);

impl TransparentAuthorization for SpentOutputs {
    type ScriptSig = ();
}

impl TransparentAuthorizingContext for SpentOutputs {
    fn input_amounts(&self) -> Vec<Zatoshis> {
        self.0.iter().map(|output| output.value()).collect()
    }

    fn input_scriptpubkeys(&self) -> Vec<Script> {
        self.0
            .iter()
            .map(|output| output.script_pubkey().clone())
            .collect()
    }
}

/// Effects only: proofs and signatures enter neither the txid nor the signature digest.
struct Unsigned;

impl Authorization for Unsigned {
    type TransparentAuth = SpentOutputs;
    type SaplingAuth = sapling::bundle::Authorized;
    type OrchardAuth = orchard::bundle::EffectsOnly;
}

const SPECULOS_DEFAULT_MNEMONIC: &str = "glory promote mansion idle axis finger extra february uncover one trip \
     resource lawn turtle enact monster seven myth punch hobby comfort wild raise skin";

fn bip39_seed(mnemonic: &str) -> [u8; 64] {
    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(mnemonic.as_bytes(), b"mnemonic", 2048, &mut seed);
    seed
}

/// The hex public key of the wallet's regular Bonsai key `index` of `account` on `network`.
fn bonsai_public_key(seed: &[u8], network: NetworkType, account: u32, index: u32) -> String {
    let origin = PqKeyOrigin {
        network,
        account: zip32::AccountId::try_from(account).expect("a valid account"),
        policy: PqKeyPolicy::first_slice(),
        scope: PqKeyScope::External,
        index: PqKeyIndex::new(index).expect("a valid index"),
    };
    let material = derive_pq_key_material(&secrecy::SecretVec::new(seed.to_vec()), &origin)
        .expect("the wallet derives the key");
    let material = material.expose_secret();
    let mut secret = material[..40].try_into().unwrap();
    let key = SigningKey::from_seed(
        KeyMode::Regular,
        &mut secret,
        material[40..60].try_into().unwrap(),
    );
    hex::encode(key.public_key())
}

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    hex::decode(hex).unwrap().try_into().unwrap()
}

fn script(hex: &str) -> Script {
    let code = hex::decode(hex).unwrap();
    let mut encoded = vec![u8::try_from(code.len()).unwrap()];
    encoded.extend(code);
    Script::read(&encoded[..]).unwrap()
}

/// The fixture's transparent bundle, carrying the outputs its inputs spend.
fn transparent_bundle(fixture: &Fixture) -> Option<TransparentBundle<SpentOutputs>> {
    let vin = fixture
        .transparent_inputs
        .iter()
        .map(|input| {
            TxIn::from_parts(
                OutPoint::new(bytes(&input.txid), input.index),
                (),
                input.sequence,
            )
        })
        .collect::<Vec<_>>();
    let spent = fixture
        .transparent_inputs
        .iter()
        .map(|input| {
            TxOut::new(
                Zatoshis::from_u64(input.value).unwrap(),
                script(&input.script),
            )
        })
        .collect();
    let vout = fixture
        .transparent_outputs
        .iter()
        .map(|output| {
            TxOut::new(
                Zatoshis::from_u64(output.value).unwrap(),
                script(&output.script),
            )
        })
        .collect::<Vec<_>>();
    (!vin.is_empty() || !vout.is_empty()).then_some(TransparentBundle {
        vin,
        vout,
        authorization: SpentOutputs(spent),
    })
}

/// Build distinct PQ transparent recipients in packet order.
fn v7_transaction(fixture: &Fixture, count: u8, value: u64) -> TransactionData<Unsigned> {
    let spent: i64 = fixture
        .transparent_inputs
        .iter()
        .map(|input| i64::try_from(input.value).unwrap())
        .sum();
    let paid: i64 = fixture
        .transparent_outputs
        .iter()
        .map(|output| i64::try_from(output.value).unwrap())
        .sum();
    let delta = spent - paid - i64::try_from(u64::from(count) * value).unwrap();
    let mut fields = V7Fields::default();
    fields.value_deltas.transparent = ZatBalance::from_i64(delta).unwrap();
    fields.value_deltas.fee = ZatBalance::from_i64(-delta).unwrap();
    let pq = (count > 0).then(|| {
        let outputs = (0..count)
            .map(|index| {
                let commitment = core::array::from_fn(|i| 0x20 + index + u8::try_from(i).unwrap());
                PqTxOut::new(
                    Zatoshis::from_u64(value).unwrap(),
                    ParameterSet::Bonsai,
                    commitment,
                )
            })
            .collect();
        PqParts::from_parts(Vec::new(), outputs)
    });
    TransactionData::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        BlockHeight::from_u32(0),
        transparent_bundle(fixture),
        None,
        None,
        None,
        fields,
        pq,
    )
    .unwrap()
}

/// Hash160 of the Speculos seed's testnet key `m/44'/1'/0'/0/2`, which the testnet test checks.
const TESTNET_INPUT_KEY_HASH: &str = "26c680ec6ac9c0ed760177f92096f1c5571b72ef";
const PQ_PREVOUT_TXID: [u8; 32] = [0x77; 32];
const PQ_COIN_VALUE: u64 = 1_000_000;
const LEGACY_PREVOUT_TXID: &str =
    "58854aa4e2e3b82aa2040c0bc3a6dc9b8ac6acb5e15bf0cfeacd09e77249c18a";
const LEGACY_VALUE: u64 = 81_630_485;

/// Both emulator variants use the same fee rules at NU8 activation.
fn conventional_fee(
    legacy: bool,
    pq: bool,
    legacy_output: bool,
    pq_output: bool,
    orchard: usize,
    ironwood: usize,
) -> u64 {
    use zcash_primitives::transaction::{
        fees::{FeeRule, transparent::InputSize, zip317},
        pq::{pq_input_size, single_key_script_sig_len},
    };
    use zcash_protocol::consensus::{NetworkUpgrade, Parameters, TEST_NETWORK};

    let height = TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).unwrap();
    let inputs = legacy
        .then(|| InputSize::STANDARD_P2PKH.for_legacy_spend_at(&TEST_NETWORK, height))
        .into_iter()
        .chain(pq.then(|| {
            let scheme = ParameterSet::Bonsai;
            let len = single_key_script_sig_len(scheme, scheme.public_key_bytes() + 2);
            InputSize::Known(pq_input_size(len))
        }));
    let outputs = legacy_output
        .then_some(zip317::P2PKH_STANDARD_OUTPUT_SIZE)
        .into_iter()
        .chain(pq_output.then_some(PqTxOut::SERIALIZED_SIZE));
    zip317::FeeRule::standard()
        .fee_required(
            &TEST_NETWORK,
            height,
            inputs,
            outputs,
            0,
            0,
            orchard,
            ironwood,
        )
        .unwrap()
        .into_u64()
}

/// What the change vector returns to the Bonsai key it names.
const PQ_CHANGE_VALUE: u64 = 400_000;

/// A coin of `value` paying the Bonsai key `public_key`.
fn pq_output(public_key: &str, value: u64) -> PqTxOut {
    let public_key = hex::decode(public_key).unwrap();
    PqTxOut::new(
        Zatoshis::from_u64(value).unwrap(),
        ParameterSet::Bonsai,
        single_key::commitment(ParameterSet::Bonsai, &public_key).unwrap(),
    )
}

/// The coin of the Bonsai key `public_key` that the PQ spend vectors spend.
fn pq_coin(public_key: &str) -> PqTxOut {
    pq_output(public_key, PQ_COIN_VALUE)
}

/// A v7 transaction under NU8 spending a PQ coin (output 1 of `PQ_PREVOUT_TXID`) and, if `legacy`,
/// a coin of the testnet key `m/44'/1'/0'/0/2`, paying all but the conventional fee to `42` × 20, less
/// `PQ_CHANGE_VALUE` returned to the Bonsai key `change`, when given. The PQ input does not name its
/// key: only its digest does, through the spent coin.
fn pq_spend(legacy: bool, change: Option<&str>) -> TransactionData<Unsigned> {
    let legacy_value = if legacy { LEGACY_VALUE } else { 0 };
    let spent = legacy
        .then(|| {
            TxOut::new(
                Zatoshis::from_u64(LEGACY_VALUE).unwrap(),
                script(&format!("76a914{TESTNET_INPUT_KEY_HASH}88ac")),
            )
        })
        .into_iter()
        .collect::<Vec<_>>();
    let vin = spent
        .iter()
        .map(|_| TxIn::from_parts(OutPoint::new(bytes(LEGACY_PREVOUT_TXID), 0), (), 0))
        .collect();
    let change = change.map(|public_key| pq_output(public_key, PQ_CHANGE_VALUE));
    let fee = conventional_fee(legacy, true, true, change.is_some(), 0, 0);
    let paid = legacy_value + PQ_COIN_VALUE - fee - change.as_ref().map_or(0, |_| PQ_CHANGE_VALUE);
    let vout = vec![TxOut::new(
        Zatoshis::from_u64(paid).unwrap(),
        script(&format!("76a914{}88ac", "42".repeat(20))),
    )];
    let mut fields = V7Fields::default();
    let fee = i64::try_from(fee).unwrap();
    fields.value_deltas.transparent = ZatBalance::from_i64(fee).unwrap();
    fields.value_deltas.fee = ZatBalance::from_i64(-fee).unwrap();
    let pq_input = PqTxIn::from_parts(OutPoint::new(PQ_PREVOUT_TXID, 1), (), 0xffff_ffff);
    TransactionData::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        BlockHeight::from_u32(0),
        Some(TransparentBundle {
            vin,
            vout,
            authorization: SpentOutputs(spent),
        }),
        None,
        None,
        None,
        fields,
        Some(PqParts::from_parts(
            vec![pq_input],
            change.into_iter().collect(),
        )),
    )
    .unwrap()
}

/// The ZIP 248 digest that PQ input 0 of `tx`, spending the coin of `public_key`, signs.
fn pq_sighash(tx: &TransactionData<Unsigned>, public_key: &str) -> [u8; 32] {
    *V7SignatureHashes::new(tx, &[pq_coin(public_key)])
        .unwrap()
        .pq_signature_hash(0)
        .unwrap()
        .as_ref()
}

fn transparent_sighash(tx: &TransactionData<Unsigned>, fixture: &Fixture) -> [u8; 32] {
    let first = &fixture.transparent_inputs[0];
    first_input_sighash(tx, &script(&first.script), first.value, &[])
}

/// The digest that transparent input 0 of `tx`, spending `value` locked by `script_pubkey`, signs.
/// `pq_spent` are the coins the PQ inputs of a v7 `tx` spend, which every v7 digest commits to.
fn first_input_sighash(
    tx: &TransactionData<Unsigned>,
    script_pubkey: &Script,
    value: u64,
    pq_spent: &[PqTxOut],
) -> [u8; 32] {
    let input = TransparentInput::from_parts(
        tx.transparent_bundle().unwrap(),
        SighashType::ALL,
        0,
        script_pubkey,
        script_pubkey,
        Zatoshis::from_u64(value).unwrap(),
    )
    .unwrap();
    let input = SignableInput::Transparent(input);
    // `signature_hash` refuses a v7 transaction with PQ inputs: it has no PQ coins to commit to.
    let digest = if pq_spent.is_empty() {
        signature_hash(tx, &input, &tx.digest(TxIdDigester))
    } else {
        V7SignatureHashes::new(tx, pq_spent).and_then(|hashes| hashes.signature_hash(&input))
    };
    *digest.unwrap().as_ref()
}

fn main() {
    let path = env::args().nth(1).expect("path to fixtures.json");
    if path == "--withdrawals" {
        return withdrawal::generate();
    }
    if path == "--pq-32" {
        return withdrawal::print_full_payment();
    }
    if path == "--prove" {
        return withdrawal::prove(&env::args().nth(2).expect("signature directory"));
    }
    if path == "--shielded" {
        shielded::generate();
        return;
    }
    let mut fixtures: std::collections::BTreeMap<String, Fixture> =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();

    let seed = bip39_seed(SPECULOS_DEFAULT_MNEMONIC);
    for (name, network) in [
        ("TESTNET", NetworkType::Test),
        ("MAINNET", NetworkType::Main),
    ] {
        let last = PqKeyIndex::MAX.index();
        for (account, index) in [(0, 0), (0, 1), (1, 0), (0, last - 1), (0, last)] {
            let key = bonsai_public_key(&seed, network, account, index);
            println!("{name}_BONSAI_PUBLIC_KEY_{account}_{index} = bytes.fromhex(\"{key}\")");
        }
    }
    let testnet_key_0_0 = bonsai_public_key(&seed, NetworkType::Test, 0, 0);
    let testnet_key_0_1 = bonsai_public_key(&seed, NetworkType::Test, 0, 1);
    let mainnet_key_0_0 = bonsai_public_key(&seed, NetworkType::Main, 0, 0);

    let mut fixture = fixtures.remove("transparent_only").unwrap();
    let output_script = fixture.transparent_outputs[0].script.clone();
    for (name, legacy_count, legacy_value, pq_count, pq_value) in [
        ("PQ_PAYMENT", 1, 299_000, 1, 500),
        ("LEGACY_ONLY", 1, 299_000, 0, 0),
        ("TWO_PACKETS", 0, 0, 6, 49_000),
        ("PQ_LIMIT", 0, 0, 14, 21_000),
        ("MIXED_LIMIT", 10, 29_000, 4, 2_500),
    ] {
        fixture.transparent_outputs = (0..legacy_count)
            .map(|_| OutputFields {
                value: legacy_value,
                script: output_script.clone(),
            })
            .collect();
        let tx = v7_transaction(&fixture, pq_count, pq_value);
        println!(
            "_NU8_V7_{name}_SIGHASH = bytes.fromhex(\"{}\")",
            hex::encode(transparent_sighash(&tx, &fixture))
        );
    }
    println!("FEE = {}", conventional_fee(false, true, true, false, 0, 0));
    println!(
        "MIXED_FEE = {}",
        conventional_fee(true, true, true, false, 0, 0)
    );
    let spend = pq_spend(false, None);
    println!(
        "_NU8_V7_PQ_SPEND_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(pq_sighash(&spend, &testnet_key_0_0))
    );
    println!(
        "_NU8_V7_MAINNET_PQ_SPEND_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(pq_sighash(&spend, &mainnet_key_0_0))
    );
    println!(
        "_NU8_V7_PQ_CHANGE_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(pq_sighash(
            &pq_spend(false, Some(&testnet_key_0_1)),
            &testnet_key_0_0
        ))
    );
    let mixed = pq_spend(true, None);
    println!(
        "_NU8_V7_MIXED_PQ_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(pq_sighash(&mixed, &testnet_key_0_0))
    );
    let legacy_script = script(&format!("76a914{TESTNET_INPUT_KEY_HASH}88ac"));
    println!(
        "_NU8_V7_MIXED_LEGACY_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(first_input_sighash(
            &mixed,
            &legacy_script,
            LEGACY_VALUE,
            &[pq_coin(&testnet_key_0_0)]
        ))
    );
}
