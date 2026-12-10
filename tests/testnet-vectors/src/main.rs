//! Prints `tests/testnet/testnet_vectors.py`'s values for account 0 of the Speculos default seed.
//!
//! Usage: `ledger-testnet-vectors [1 | 133 | regtest]` (default 1). Coin type 133 prints the mainnet
//! values `tests/standalone` pins, which ties this generator to the device's derivation. `regtest`
//! prints `tests/regtest/regtest_vectors.py`'s values: coin type 1 under Regtest encodings.
//!
//! The Orchard action mirrors the standalone single-spend fixture, whose anchor is reused as is:
//! the device cannot relate an anchor to a note.
//!
//! It also prints the Bonsai keys the device must set up, from the wallet's own
//! `zakura_pq_keys::derive_pq_key_material`, split into the regular key's secret and public seed.

use orchard::keys::{FullViewingKey, Scope, SpendValidatingKey, SpendingKey};
use orchard::note::{ExtractedNoteCommitment, Note, NoteVersion, RandomSeed, Rho};
use orchard::value::{NoteValue, ValueCommitTrapdoor, ValueCommitment};
use pasta_curves::group::ff::PrimeField;
use pasta_curves::pallas;
use transparent::keys::AccountPrivKey;
use zcash_address::unified::{Address, Encoding, Fvk, Receiver, Revision, Ufvk, Uitem};
use zcash_protocol::consensus::{MAIN_NETWORK, NetworkType, TEST_NETWORK};
use zakura_pq_keys::{
    PROVISIONAL_CONTEXT_STRING, PROVISIONAL_ZIP_NUMBER, PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqKeyScope,
    derive_pq_key_material,
};
use zip32::AccountId;
use zip32::ChildIndex;
use zip32::registered::{self, PathElement};
use zpq_blake2_160::{KeyMode, SigningKey};

const SPECULOS_DEFAULT_MNEMONIC: &str = "glory promote mansion idle axis finger extra february uncover one trip \
     resource lawn turtle enact monster seven myth punch hobby comfort wild raise skin";

const SPEND_VALUE: u64 = 300_000;

fn leading(first: u8) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[0] = first;
    bytes
}

fn bip39_seed(mnemonic: &str) -> [u8; 64] {
    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(mnemonic.as_bytes(), b"mnemonic", 2048, &mut seed);
    seed
}

/// The public key of the wallet's regular Bonsai key `index` of `account` on `network`. The wallet
/// refuses Mainnet keys while ZIP 333's context string is provisional, so a Mainnet key follows the
/// same path, coin type 133, through the ZIP 32 calls the wallet makes.
fn bonsai_public_key(seed: &[u8], network: NetworkType, account: u32, index: u32) -> [u8; 40] {
    let origin = PqKeyOrigin {
        network: match network {
            NetworkType::Main => zakura_protocol::consensus::NetworkType::Main,
            NetworkType::Test => zakura_protocol::consensus::NetworkType::Test,
            NetworkType::Regtest => zakura_protocol::consensus::NetworkType::Regtest,
        },
        account: zip32_02::AccountId::try_from(account).expect("a valid account"),
        policy: PqKeyPolicy::first_slice(),
        scope: PqKeyScope::External,
        index: PqKeyIndex::new(index).expect("a valid index"),
    };
    let material: Vec<u8> = if network == NetworkType::Main {
        let path = [
            PathElement::new(ChildIndex::hardened(133), &[]),
            PathElement::new(ChildIndex::hardened(account), &[]),
            PathElement::new(ChildIndex::hardened(0), &[]),
            PathElement::new(ChildIndex::hardened(index), &[1, 0]),
        ];
        registered::cryptovalue_from_subpath(PROVISIONAL_CONTEXT_STRING, seed, PROVISIONAL_ZIP_NUMBER, &path)
            .expect("ZIP 32 derives the key")
            .to_vec()
    } else {
        derive_pq_key_material(&secrecy::SecretVec::new(seed.to_vec()), &origin)
            .expect("the wallet derives the key")
            .expose_secret()
            .to_vec()
    };
    SigningKey::from_seed(
        KeyMode::Regular,
        material[..40].try_into().unwrap(),
        material[40..60].try_into().unwrap(),
    )
    .public_key()
}

fn py_bytes(name: &str, bytes: &[u8]) {
    println!("{name} = bytes.fromhex(\"{}\")", hex::encode(bytes));
}

fn main() {
    let (coin_type, network) = match std::env::args().nth(1).as_deref() {
        None | Some("1") => (1, NetworkType::Test),
        Some("133") => (133, NetworkType::Main),
        Some("regtest") => (1, NetworkType::Regtest),
        Some(_) => panic!("the argument must be 1, 133 or regtest"),
    };

    let seed = bip39_seed(SPECULOS_DEFAULT_MNEMONIC);
    let sk = SpendingKey::from_zip32_seed(&seed, coin_type, AccountId::ZERO)
        .expect("account 0 derives");
    let fvk = FullViewingKey::from(&sk);
    let external = fvk.address_at(0u32, Scope::External);
    let internal = fvk.address_at(0u32, Scope::Internal);

    // Transparent keys depend on the network only through the coin type.
    let account_pubkey = match coin_type {
        1 => AccountPrivKey::from_seed(&TEST_NETWORK, &seed, AccountId::ZERO),
        _ => AccountPrivKey::from_seed(&MAIN_NETWORK, &seed, AccountId::ZERO),
    }
    .expect("transparent account 0 derives")
    .to_account_pubkey()
    .serialize();
    let ufvk = Ufvk::try_from_items(
        Revision::R0,
        vec![
            Uitem::Data(Fvk::Orchard(fvk.to_bytes())),
            Uitem::Data(Fvk::P2pkh(
                account_pubkey.try_into().expect("an account public key is 65 bytes"),
            )),
        ],
    )
    .expect("valid UFVK items");
    let uaddress = Address::try_from_items(
        Revision::R0,
        vec![Uitem::Data(Receiver::Orchard(external.to_raw_address_bytes()))],
    )
    .expect("valid unified address items");

    println!("UFVK_ACCOUNT_0 = \"{}\"", ufvk.encode(&network));
    println!("UADDRESS_ACCOUNT_0 = \"{}\"", uaddress.encode(&network));
    py_bytes("ORCHARD_RAW_ADDRESS_ACCOUNT_0", &external.to_raw_address_bytes());
    py_bytes("ORCHARD_INTERNAL_RECIPIENT_ACCOUNT_0", &internal.to_raw_address_bytes());
    py_bytes("ORCHARD_FVK_ACCOUNT_0", &fvk.to_bytes());

    let spend_rho = Rho::from_bytes(&leading(0x06)).expect("canonical rho");
    let spend_rseed = RandomSeed::from_bytes(leading(0x1a), &spend_rho).expect("valid rseed");
    let spent = Note::from_parts(external, NoteValue::from_raw(SPEND_VALUE), spend_rho, spend_rseed, NoteVersion::V2)
        .expect("valid note");
    let nullifier = spent.nullifier(&fvk);

    let output_rho = Rho::from_bytes(&nullifier.to_bytes()).expect("a nullifier is a canonical rho");
    let output_rseed = RandomSeed::from_bytes(leading(0x2e), &output_rho).expect("valid rseed");
    let output = Note::from_parts(internal, NoteValue::from_raw(0), output_rho, output_rseed, NoteVersion::V2)
        .expect("valid note");
    let cmx = ExtractedNoteCommitment::from(output.commitment());

    let rcv = ValueCommitTrapdoor::from_bytes(leading(0x42)).expect("canonical rcv");
    let value_balance = NoteValue::from_raw(SPEND_VALUE) - NoteValue::from_raw(0);
    let cv_net = ValueCommitment::derive(value_balance, rcv);

    let alpha = pallas::Scalar::from_repr(leading(0x01)).expect("canonical alpha");
    let rk: [u8; 32] = (&SpendValidatingKey::from(fvk.clone()).randomize(&alpha)).into();

    println!();
    py_bytes("ORCHARD_NULLIFIER", &nullifier.to_bytes());
    py_bytes("ORCHARD_CMX", &cmx.to_bytes());
    py_bytes("ORCHARD_CV_NET", &cv_net.to_bytes());
    py_bytes("ORCHARD_RK_ALPHA_1", &rk);

    println!();
    for (account, index) in [(0, 0), (0, 1), (1, 0)] {
        let public_key = bonsai_public_key(&seed, network, account, index);
        py_bytes(&format!("BONSAI_PUBLIC_KEY_{account}_{index}"), &public_key);
    }
}
