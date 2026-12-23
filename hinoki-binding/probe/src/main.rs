//! The host's side of the prover core, for tests: writes the statement's public files and a
//! witness for a made-up spending key, and checks a proof with the verifier a phone runs.
//!
//!   hinoki-probe export <directory> [key byte]
//!   hinoki-probe verify <proof> [key byte]
//!   hinoki-probe witness <count>
//!   hinoki-probe cells
//!
//! `witness` checks the app's witness.c against the statement for that many spending keys, and
//! `cells` lists the witness cells in the order the prover reads them, for app/order.py.
//!
//! The statement is orchard's key switch authorization. The spending key is the key byte
//! repeated, 0x17 unless given.

use std::{env, fs, path::Path, process::ExitCode};

use ff::PrimeField;
use orchard::circuit::{
    KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor, KeySwitchAuthKey, KeySwitchAuthProof,
};
use orchard::hardware_wallet::{
    device::{FRAMES, KEY},
    DeviceSecrets,
};
use orchard::keys::{FullViewingKey, SpendingKey};
use pasta_curves::pallas::Base;
use plonk::hinoki::DeviceKey;

extern crate alloc;

#[path = "../../core/src/memory.rs"]
mod memory;
#[path = "../../core/src/multicore.rs"]
mod multicore;
#[path = "../../core/src/plonk/mod.rs"]
mod plonk;
mod sdk;

/// What the core's prover takes from the app. The probe never proves, but it works a witness out
/// from the schedule's steps.
mod hinoki {
    use std::sync::OnceLock;

    /// The step stream, once it's expanded.
    pub(crate) static STEPS: OnceLock<Vec<u8>> = OnceLock::new();

    /// The length of the step stream.
    pub(crate) fn steps_len() -> usize {
        STEPS.get().expect("the steps").len()
    }

    /// Fills `bytes` from the step stream, starting at `offset`.
    pub(crate) fn read_steps(offset: usize, bytes: &mut [u8]) {
        bytes.copy_from_slice(&STEPS.get().expect("the steps")[offset..][..bytes.len()]);
    }

    macro_rules! device_only {
        ($($name:ident($($arg:ty),*) $(-> $result:ty)?;)*) => {$(
            pub(crate) fn $name($(_: $arg),*) $(-> $result)? {
                unreachable!("only a device proves")
            }
        )*};
    }
    device_only! {
        fill_random(&mut [u8]) -> bool;
        stage(&str);
        request_weights(&[u8]);
        read_weights(bool, usize, &mut [u8]);
        select16(*const u128, usize) -> u128;
        fq2_mul([u64; 2], [u64; 2]) -> [u64; 2];
        power(u128) -> u128;
    }
}

/// The bytes of the Bonsai public key that a commitment binds.
const EXTRA: usize = 36;

/// Made-up inputs, with a spending key of `byte` repeated: the key, a Bonsai public key and the
/// signed message.
fn inputs(byte: u8) -> ([u8; 32], [u8; EXTRA], [u8; 32]) {
    ([byte; 32], [0x2a; EXTRA], [0x5c; 32])
}

/// The commitment that `key` and `extra` open.
fn commitment(key: [u8; 32], extra: [u8; EXTRA]) -> KeyCommitment {
    let sk = SpendingKey::from_bytes(key).expect("a valid spending key");
    KeyCommitment::derive(
        &FullViewingKey::from(&sk),
        &KeyCommitmentExtra::from_bytes(extra),
        &KeyCommitmentTrapdoor::from_spending_key(&sk),
    )
}

/// Whether the app's witness has orchard's public values and satisfies the statement. No equation
/// covers the message, which only the transcript binds.
fn check_witness(device: &DeviceKey, key: [u8; 32], extra: [u8; EXTRA], message: [u8; 32]) -> bool {
    let [public, bits, cells] = sdk::app_witness(key, extra, message);
    let mut expected: Vec<u8> = commitment(key, extra)
        .to_bytes()
        .chunks(8)
        .flat_map(|word| [word, &[0; 24]].concat())
        .collect();
    for half in message.chunks(16) {
        expected.extend([half, &[0; 16]].concat());
    }
    let values = |bytes: &[u8]| -> Vec<Base> {
        let encodings = bytes.chunks(32).map(|bytes| bytes.try_into().expect("whole elements"));
        encodings.map(|bytes| Base::from_repr(bytes).expect("a field element")).collect()
    };
    let instance = values(&public);
    let (committed, signed) = instance.split_at(8);
    let bits: Vec<bool> = bits.into_iter().map(|bit| bit == 1).collect();
    public == expected && device.satisfied(&[committed, signed], &bits, &values(&cells))
}

/// Whether the app derives the keys orchard does from a spending key.
fn check_keys(key: [u8; 32]) -> bool {
    let sk = SpendingKey::from_bytes(key).expect("a valid spending key");
    let ours = DeviceSecrets::derive(&sk);
    let app = sdk::app_keys(key);
    app.viewing_key == FullViewingKey::from(&sk).to_bytes()
        && app.trapdoor == ours.trapdoor.to_bytes()
        && app.bonsai_secret == ours.bonsai_secret
        && app.bonsai_seed == ours.bonsai_public_seed
}

/// The keys the app hands the wallet module, as it lays them out.
fn derived(key: [u8; 32]) -> Vec<u8> {
    let keys = sdk::app_keys(key);
    [&keys.viewing_key[..], &keys.trapdoor, &keys.bonsai_secret, &keys.bonsai_seed].concat()
}

/// Checks the app's keys and witness for `count` spending keys made from a counter.
fn check_witnesses(count: u32) -> bool {
    let device = device_key();
    hinoki::STEPS.get_or_init(|| device.expand_schedule(FRAMES));
    let part = |name: &[u8], i: u32| {
        let mut bytes = [0; EXTRA];
        blake3::Hasher::new().update(name).update(&i.to_le_bytes()).finalize_xof().fill(&mut bytes);
        bytes
    };
    let half = |name: &[u8], i: u32| -> [u8; 32] { part(name, i)[..32].try_into().expect("32") };
    let keys = (0..).map(|i| (i, half(b"key", i)));
    let valid = keys.filter(|(_, key)| bool::from(SpendingKey::from_bytes(*key).is_some()));
    let good = valid
        .take(count as usize)
        .filter(|&(i, key)| {
            check_keys(key) && check_witness(&device, key, part(b"extra", i), half(b"message", i))
        })
        .count();
    println!("witness.c: {good} of {count} keys match orchard's and satisfy its statement");
    good == count as usize
}

/// The device key orchard ships, unpacked: its bytes, without the schedule's frames.
fn key_bytes() -> Vec<u8> {
    let mut decoder = ruzstd::decoding::FrameDecoder::new();
    decoder.init(KEY).expect("a zstd frame");
    let mut raw = vec![0; decoder.content_size() as usize];
    let written = decoder.decode_all(KEY, &mut raw).expect("the key unpacks");
    assert_eq!(written, raw.len());
    raw
}

/// The device key orchard ships, as the core's copy of the prover reads it.
fn device_key() -> DeviceKey {
    let key = key_bytes();
    DeviceKey::from_bytes(&key, domain(&key)).expect("the key reads back")
}

/// The transcript domain that a device key's bytes name, after their format version.
fn domain(key: &[u8]) -> &'static [u8] {
    let (domain, _): (&[u8], _) = postcard::take_from_bytes(&key[1..]).expect("a device key");
    domain.to_vec().leak()
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let made_up = || {
        inputs(args.get(3).map_or(0x17, |text| {
            u8::from_str_radix(text.trim_start_matches("0x"), 16).expect("a key byte in hex")
        }))
    };
    match args.get(1).map(String::as_str) {
        Some("export") => {
            let (sk, extra, message) = made_up();
            let directory = Path::new(&args[2]);
            let key = key_bytes();
            // The schedule as a stream of steps: a device has no room to unpack the frames.
            let steps = device_key().expand_schedule(FRAMES);
            let witness = sdk::app_witness(sk, extra, message).concat();
            println!(
                "key {} bytes, frames {} bytes, steps {} bytes, witness {} bytes",
                key.len(),
                FRAMES.len(),
                steps.len(),
                witness.len()
            );
            fs::create_dir_all(directory).expect("the directory");
            let keys = derived(sk);
            let files = [("key", key), ("steps", steps), ("witness", witness), ("derived", keys)];
            for (name, bytes) in files {
                fs::write(directory.join(format!("binding_{name}.bin")), bytes).expect("a file");
            }
            ExitCode::SUCCESS
        }
        Some("keys") => {
            // What the wallet module's simulator takes for an emulated device with this seed.
            let seed: Vec<u8> = (0..args[2].len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&args[2][at..at + 2], 16).expect("a seed in hex"))
                .collect();
            let sk = SpendingKey::from_zip32_seed(&seed, 133, zip32::AccountId::ZERO);
            fs::write(&args[3], derived(*sk.expect("a valid seed").to_bytes())).expect("a file");
            ExitCode::SUCCESS
        }
        Some("verify") => {
            let (sk, extra, message) = made_up();
            let proof = fs::read(&args[2]).expect("the proof");
            let bytes = proof.len();
            let phone = KeySwitchAuthKey::new().expect("the statement's key");
            let proof = KeySwitchAuthProof::from_bytes(proof);
            let verifies = phone.verify(&commitment(sk, extra), &message, &proof);
            println!("proof {bytes} bytes, verifies: {verifies}");
            ExitCode::from(u8::from(!verifies))
        }
        Some("witness") => {
            let count = args[2].parse().expect("a count");
            ExitCode::from(u8::from(!check_witnesses(count)))
        }
        Some("cells") => {
            for (column, row) in device_key().advice_cells() {
                println!("{column} {row}");
            }
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: hinoki-probe export <directory> [key byte]");
            eprintln!("       hinoki-probe keys <BIP 39 seed in hex> <output>");
            eprintln!("       hinoki-probe verify <proof> [key byte]");
            eprintln!("       hinoki-probe witness <count>");
            eprintln!("       hinoki-probe cells");
            ExitCode::from(2)
        }
    }
}
