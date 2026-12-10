//! ZIP 244 signature digests of the `fixtures.json` PCZTs under NU8, NU7 and NU6.3, and the ZIP 248
//! digests of v7 transactions that pay a PQ output or spend a PQ coin, computed with Zakura's
//! `zcash_primitives` independently of the firmware.
//!
//! Run outside the repository so its `.cargo/config.toml` (device `core` rebuild) does not apply:
//!
//! ```sh
//! HOST=$(rustc -vV | awk '/^host:/ {print $2}')
//! cd /tmp && cargo run --manifest-path <repo>/tests/sighash-vectors/Cargo.toml \
//!   --target "$HOST" --target-dir /tmp/sighash-host -- <repo>/tests/sighash-vectors/fixtures.json
//! ```

use std::{env, fs};

use nonempty::NonEmpty;
use orchard::{
    Action, Anchor,
    bundle::{Bundle, BundleVersion, EffectsOnly, Flags},
    note::{ExtractedNoteCommitment, Nullifier, TransmittedNoteCiphertext},
    primitives::redpallas::{SpendAuth, VerificationKey},
    value::ValueCommitment,
};
use serde::Deserialize;
use transparent::{
    address::Script,
    bundle::{
        Authorization as TransparentAuthorization, Bundle as TransparentBundle, OutPoint, TxIn,
        TxOut,
    },
    sighash::{SighashType, SignableInput as TransparentInput, TransparentAuthorizingContext},
};
use transparent::pq::{ParameterSet, single_key};
use zcash_primitives::transaction::{
    Authorization, TransactionData,
    sighash::{SignableInput, V7SignatureHashes, signature_hash},
    txid::TxIdDigester,
    v7::{PqParts, PqTxIn, PqTxOut, V7Fields},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::{ZatBalance, Zatoshis},
};

#[derive(Deserialize)]
struct Fixture {
    transparent_inputs: Vec<InputFields>,
    transparent_outputs: Vec<OutputFields>,
    ironwood: Option<BundleFields>,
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
        self.0.iter().map(|output| output.script_pubkey().clone()).collect()
    }
}

/// Effects only: proofs and signatures enter neither the txid nor the signature digest.
struct Unsigned;

impl Authorization for Unsigned {
    type TransparentAuth = SpentOutputs;
    type SaplingAuth = sapling::bundle::Authorized;
    type OrchardAuth = EffectsOnly;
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

fn ironwood_bundle(fields: &BundleFields) -> Bundle<EffectsOnly, ZatBalance> {
    let version = BundleVersion::ironwood_v3();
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

/// The fixture's transparent bundle, carrying the outputs its inputs spend.
fn transparent_bundle(fixture: &Fixture) -> Option<TransparentBundle<SpentOutputs>> {
    let vin = fixture
        .transparent_inputs
        .iter()
        .map(|input| TxIn::from_parts(OutPoint::new(bytes(&input.txid), input.index), (), input.sequence))
        .collect::<Vec<_>>();
    let spent = fixture
        .transparent_inputs
        .iter()
        .map(|input| TxOut::new(Zatoshis::from_u64(input.value).unwrap(), script(&input.script)))
        .collect();
    let vout = fixture
        .transparent_outputs
        .iter()
        .map(|output| TxOut::new(Zatoshis::from_u64(output.value).unwrap(), script(&output.script)))
        .collect::<Vec<_>>();
    (!vin.is_empty() || !vout.is_empty())
        .then(|| TransparentBundle { vin, vout, authorization: SpentOutputs(spent) })
}

fn transaction(fixture: &Fixture, branch: BranchId) -> TransactionData<Unsigned> {
    let transparent = transparent_bundle(fixture);

    TransactionData::from_parts_v6(
        branch,
        0,
        BlockHeight::from_u32(0),
        transparent,
        None,
        None,
        fixture.ironwood.as_ref().map(ironwood_bundle),
    )
}

/// Value of the PQ output the v7 vector adds to `transparent_only`, which leaves a 500 zatoshi fee.
const V7_PQ_OUTPUT_VALUE: u64 = 500;

/// The commitment of the `pq_only` case in Common's PQ address vectors, so the review shows a
/// known address.
fn v7_pq_commitment() -> [u8; 32] {
    core::array::from_fn(|i| 0x20 + u8::try_from(i).unwrap())
}

/// `fixture` as a v7 transaction under NU8 that also pays `V7_PQ_OUTPUT_VALUE` to a Bonsai output.
fn v7_transaction(fixture: &Fixture) -> TransactionData<Unsigned> {
    let spent: i64 = fixture.transparent_inputs.iter().map(|input| i64::try_from(input.value).unwrap()).sum();
    let paid: i64 = fixture.transparent_outputs.iter().map(|output| i64::try_from(output.value).unwrap()).sum();
    let delta = spent - paid - i64::try_from(V7_PQ_OUTPUT_VALUE).unwrap();
    let mut fields = V7Fields::default();
    fields.value_deltas.transparent = ZatBalance::from_i64(delta).unwrap();
    fields.value_deltas.fee = ZatBalance::from_i64(-delta).unwrap();
    let pq_output = PqTxOut::new(
        Zatoshis::from_u64(V7_PQ_OUTPUT_VALUE).unwrap(),
        ParameterSet::Bonsai,
        v7_pq_commitment(),
    );
    TransactionData::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        BlockHeight::from_u32(0),
        transparent_bundle(fixture),
        None,
        None,
        None,
        fields,
        Some(PqParts::from_parts(Vec::new(), vec![pq_output])),
    )
    .unwrap()
}

/// The Speculos seed's Bonsai key (0, 0) on testnet, mainnet and Regtest, from `tests/testnet-vectors`.
const TESTNET_BONSAI_PUBLIC_KEY_0_0: &str = "a780be4c0c6bad1c452fabf05f6fa729ae0733902ae7ee94d2f5bde5f7ca46ac112af12388cc6847";
const MAINNET_BONSAI_PUBLIC_KEY_0_0: &str = "a18af14606efec5d15950c5cf9f02a46cbddfdb6c2a9ddc132d000c5701b0c709f498076147efe56";
const REGTEST_BONSAI_PUBLIC_KEY_0_0: &str = "a780be4c0c6bad1c452fabf05f6fa729ae0733902ae7ee94d2f5bde5f7ca46ac112af12388cc6847";
/// The Speculos seed's testnet Bonsai key (0, 1), which the change vector pays.
const TESTNET_BONSAI_PUBLIC_KEY_0_1: &str = "6b4888e5f0d814a178a0b4995efa4044071fd1f451dc458e133f6ab8d0ccf03114c5af29366de5ec";
/// Hash160 of the Speculos seed's testnet key `m/44'/1'/0'/0/2`, which the testnet test checks.
const TESTNET_INPUT_KEY_HASH: &str = "26c680ec6ac9c0ed760177f92096f1c5571b72ef";
const PQ_PREVOUT_TXID: [u8; 32] = [0x77; 32];
const PQ_COIN_VALUE: u64 = 1_000_000;
const LEGACY_PREVOUT_TXID: &str = "58854aa4e2e3b82aa2040c0bc3a6dc9b8ac6acb5e15bf0cfeacd09e77249c18a";
const LEGACY_VALUE: u64 = 81_630_485;
const PQ_SPEND_FEE: u64 = 10_000;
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
/// a coin of the testnet key `m/44'/1'/0'/0/2`, paying all but `PQ_SPEND_FEE` to `42` × 20, less
/// `PQ_CHANGE_VALUE` returned to the Bonsai key `change`, when given. The PQ input does not name its
/// key: only its digest does, through the spent coin.
fn pq_spend(legacy: bool, change: Option<&str>) -> TransactionData<Unsigned> {
    let legacy_value = if legacy { LEGACY_VALUE } else { 0 };
    let spent = legacy
        .then(|| TxOut::new(Zatoshis::from_u64(LEGACY_VALUE).unwrap(), script(&format!("76a914{TESTNET_INPUT_KEY_HASH}88ac"))))
        .into_iter()
        .collect::<Vec<_>>();
    let vin = spent
        .iter()
        .map(|_| TxIn::from_parts(OutPoint::new(bytes(LEGACY_PREVOUT_TXID), 0), (), 0))
        .collect();
    let change = change.map(|public_key| pq_output(public_key, PQ_CHANGE_VALUE));
    let paid = legacy_value + PQ_COIN_VALUE - PQ_SPEND_FEE - change.as_ref().map_or(0, |_| PQ_CHANGE_VALUE);
    let vout = vec![TxOut::new(Zatoshis::from_u64(paid).unwrap(), script(&format!("76a914{}88ac", "42".repeat(20))))];
    let mut fields = V7Fields::default();
    let fee = i64::try_from(PQ_SPEND_FEE).unwrap();
    fields.value_deltas.transparent = ZatBalance::from_i64(fee).unwrap();
    fields.value_deltas.fee = ZatBalance::from_i64(-fee).unwrap();
    let pq_input = PqTxIn::from_parts(OutPoint::new(PQ_PREVOUT_TXID, 1), (), 0xffff_ffff);
    TransactionData::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        BlockHeight::from_u32(0),
        Some(TransparentBundle { vin, vout, authorization: SpentOutputs(spent) }),
        None,
        None,
        None,
        fields,
        Some(PqParts::from_parts(vec![pq_input], change.into_iter().collect())),
    )
    .unwrap()
}

/// The ZIP 248 digest that PQ input 0 of `tx`, spending the coin of `public_key`, signs.
fn pq_sighash(tx: &TransactionData<Unsigned>, public_key: &str) -> [u8; 32] {
    *V7SignatureHashes::new(tx, &[pq_coin(public_key)]).unwrap().pq_signature_hash(0).unwrap().as_ref()
}

fn shielded_sighash(tx: &TransactionData<Unsigned>) -> [u8; 32] {
    *signature_hash(tx, &SignableInput::Shielded, &tx.digest(TxIdDigester)).unwrap().as_ref()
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
    let fixtures: std::collections::BTreeMap<String, Fixture> =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();

    for (branch_name, branch) in [("NU8", BranchId::Nu8), ("NU7", BranchId::Nu7), ("NU6_3", BranchId::Nu6_3)] {
        let payment = &fixtures["ironwood_payment"];
        println!(
            "_{branch_name}_IRONWOOD_PAYMENT_SIGHASH = bytes.fromhex(\"{}\")",
            hex::encode(shielded_sighash(&transaction(payment, branch)))
        );
        let transparent_only = &fixtures["transparent_only"];
        println!(
            "_{branch_name}_TRANSPARENT_ONLY_SIGHASH = bytes.fromhex(\"{}\")",
            hex::encode(transparent_sighash(&transaction(transparent_only, branch), transparent_only))
        );
    }
    let transparent_only = &fixtures["transparent_only"];
    println!(
        "_NU8_V7_PQ_PAYMENT_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(transparent_sighash(&v7_transaction(transparent_only), transparent_only))
    );
    let spend = pq_spend(false, None);
    println!(
        "_NU8_V7_PQ_SPEND_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(pq_sighash(&spend, TESTNET_BONSAI_PUBLIC_KEY_0_0))
    );
    println!(
        "_NU8_V7_MAINNET_PQ_SPEND_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(pq_sighash(&spend, MAINNET_BONSAI_PUBLIC_KEY_0_0))
    );
    println!(
        "_NU8_V7_REGTEST_PQ_SPEND_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(pq_sighash(&spend, REGTEST_BONSAI_PUBLIC_KEY_0_0))
    );
    println!(
        "_NU8_V7_PQ_CHANGE_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(pq_sighash(&pq_spend(false, Some(TESTNET_BONSAI_PUBLIC_KEY_0_1)), TESTNET_BONSAI_PUBLIC_KEY_0_0))
    );
    let mixed = pq_spend(true, None);
    println!(
        "_NU8_V7_MIXED_PQ_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(pq_sighash(&mixed, TESTNET_BONSAI_PUBLIC_KEY_0_0))
    );
    let legacy_script = script(&format!("76a914{TESTNET_INPUT_KEY_HASH}88ac"));
    println!(
        "_NU8_V7_MIXED_LEGACY_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(first_input_sighash(&mixed, &legacy_script, LEGACY_VALUE, &[pq_coin(TESTNET_BONSAI_PUBLIC_KEY_0_0)]))
    );
}
