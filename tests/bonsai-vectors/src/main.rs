//! Prints the Speculos seed's Bonsai public keys, from the wallet's own
//! `zakura_pq_keys::derive_pq_key_material`, and the ZIP 248 digest of a v7 transaction that pays a
//! PQ output, computed with Zakura's `zcash_primitives` independently of the firmware.
//!
//! Run outside the repository so its `.cargo/config.toml` (device `core` rebuild) does not apply:
//!
//! ```sh
//! HOST=$(rustc -vV | awk '/^host:/ {print $2}')
//! cd /tmp && cargo run --manifest-path <repo>/tests/bonsai-vectors/Cargo.toml \
//!   --target "$HOST" --target-dir /tmp/bonsai-host -- <repo>/tests/sighash-vectors/fixtures.json
//! ```

use std::{env, fs};

use zakura_pq_keys::{PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqKeyScope, derive_pq_key_material};
use zakura_protocol_keys::consensus::NetworkType;
use zpq_blake2_160::{KeyMode, SigningKey};

use serde::Deserialize;
use transparent::{
    address::Script,
    bundle::{
        Authorization as TransparentAuthorization, Bundle as TransparentBundle, OutPoint, TxIn,
        TxOut,
    },
    sighash::{SighashType, SignableInput as TransparentInput, TransparentAuthorizingContext},
};
use transparent::pq::ParameterSet;
use zcash_primitives::transaction::{
    Authorization, TransactionData,
    sighash::{SignableInput, signature_hash},
    txid::TxIdDigester,
    v7::{PqParts, PqTxOut, V7Fields},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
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
        self.0.iter().map(|output| output.script_pubkey().clone()).collect()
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
        account: zip32_02::AccountId::try_from(account).expect("a valid account"),
        policy: PqKeyPolicy::first_slice(),
        scope: PqKeyScope::External,
        index: PqKeyIndex::new(index).expect("a valid index"),
    };
    let material = derive_pq_key_material(&secrecy::SecretVec::new(seed.to_vec()), &origin)
        .expect("the wallet derives the key");
    let material = material.expose_secret();
    let key = SigningKey::from_seed(
        KeyMode::Regular,
        material[..40].try_into().unwrap(),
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

fn transparent_sighash(tx: &TransactionData<Unsigned>, fixture: &Fixture) -> [u8; 32] {
    let first = &fixture.transparent_inputs[0];
    let script_pubkey = script(&first.script);
    let input = TransparentInput::from_parts(
        tx.transparent_bundle().unwrap(),
        SighashType::ALL,
        0,
        &script_pubkey,
        &script_pubkey,
        Zatoshis::from_u64(first.value).unwrap(),
    )
    .unwrap();
    *signature_hash(tx, &SignableInput::Transparent(input), &tx.digest(TxIdDigester)).unwrap().as_ref()
}

fn main() {
    let path = env::args().nth(1).expect("path to fixtures.json");
    let fixtures: std::collections::BTreeMap<String, Fixture> =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();

    let seed = bip39_seed(SPECULOS_DEFAULT_MNEMONIC);
    for (name, network) in [("TESTNET", NetworkType::Test), ("MAINNET", NetworkType::Main)] {
        for (account, index) in [(0, 0), (0, 1), (1, 0)] {
            let key = bonsai_public_key(&seed, network, account, index);
            println!("{name}_BONSAI_PUBLIC_KEY_{account}_{index} = bytes.fromhex(\"{key}\")");
        }
    }

    let transparent_only = &fixtures["transparent_only"];
    println!(
        "_NU8_V7_PQ_PAYMENT_SIGHASH = bytes.fromhex(\"{}\")",
        hex::encode(transparent_sighash(&v7_transaction(transparent_only), transparent_only))
    );
}
