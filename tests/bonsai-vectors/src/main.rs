//! Prints Bonsai public keys derived by the wallet and ZIP 248 digests for V7 output
//! capacity tests computed by Zakura independently of the firmware.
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

/// Build distinct PQ transparent recipients in packet order.
fn v7_transaction(fixture: &Fixture, count: u8, value: u64) -> TransactionData<Unsigned> {
    let spent: i64 = fixture.transparent_inputs.iter().map(|input| i64::try_from(input.value).unwrap()).sum();
    let paid: i64 = fixture.transparent_outputs.iter().map(|output| i64::try_from(output.value).unwrap()).sum();
    let delta = spent - paid - i64::try_from(u64::from(count) * value).unwrap();
    let mut fields = V7Fields::default();
    fields.value_deltas.transparent = ZatBalance::from_i64(delta).unwrap();
    fields.value_deltas.fee = ZatBalance::from_i64(-delta).unwrap();
    let pq = (count > 0).then(|| {
        let outputs = (0..count)
            .map(|index| {
                let commitment = core::array::from_fn(|i| 0x20 + index + u8::try_from(i).unwrap());
                PqTxOut::new(Zatoshis::from_u64(value).unwrap(), ParameterSet::Bonsai, commitment)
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
    let mut fixtures: std::collections::BTreeMap<String, Fixture> =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();

    let seed = bip39_seed(SPECULOS_DEFAULT_MNEMONIC);
    for (name, network) in [("TESTNET", NetworkType::Test), ("MAINNET", NetworkType::Main)] {
        let last = PqKeyIndex::MAX.index();
        for (account, index) in [(0, 0), (0, 1), (1, 0), (0, last - 1), (0, last)] {
            let key = bonsai_public_key(&seed, network, account, index);
            println!("{name}_BONSAI_PUBLIC_KEY_{account}_{index} = bytes.fromhex(\"{key}\")");
        }
    }

    let mut fixture = fixtures.remove("transparent_only").unwrap();
    let script = fixture.transparent_outputs[0].script.clone();
    for (name, legacy_count, legacy_value, pq_count, pq_value) in [
        ("PQ_PAYMENT", 1, 299_000, 1, 500),
        ("LEGACY_ONLY", 1, 299_000, 0, 0),
        ("TWO_PACKETS", 0, 0, 6, 49_000),
        ("PQ_LIMIT", 0, 0, 14, 21_000),
        ("MIXED_LIMIT", 10, 29_000, 4, 2_500),
    ] {
        fixture.transparent_outputs = (0..legacy_count)
            .map(|_| OutputFields { value: legacy_value, script: script.clone() })
            .collect();
        let tx = v7_transaction(&fixture, pq_count, pq_value);
        println!(
            "_NU8_V7_{name}_SIGHASH = bytes.fromhex(\"{}\")",
            hex::encode(transparent_sighash(&tx, &fixture))
        );
    }
}
