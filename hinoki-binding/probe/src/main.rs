//! The host's side of the prover core, for tests: writes the statement's public files and a
//! witness for a made-up spending key, and checks a proof with the verifier a phone runs.
//!
//!   hinoki-probe export <directory> [key byte]
//!   hinoki-probe verify <proof> [key byte]
//!   hinoki-probe witness <count>
//!   hinoki-probe cells
//!
//! `witness` runs the app's witness.c against orchard's witness for that many spending keys, and
//! `cells` lists the witness cells in the order the prover reads them, for app/order.py.
//!
//! The statement is orchard's key switch authorization. The spending key is the key byte
//! repeated, 0x17 unless given.

use std::{env, fs, path::Path, process::ExitCode};

use ff::PrimeField;
use orchard::circuit::{
    KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor, KeySwitchAuthDeviceKey,
    KeySwitchAuthKey, KeySwitchAuthProof,
};
use orchard::keys::{FullViewingKey, SpendingKey};
use plonk::hinoki::DeviceKey;

extern crate alloc;

#[path = "../../core/src/memory.rs"]
mod memory;
#[path = "../../core/src/multicore.rs"]
mod multicore;
#[path = "../../core/src/plonk/mod.rs"]
mod plonk;
mod sdk;

/// What the core's prover takes from the app. The probe reads a key and never proves.
mod hinoki {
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
        steps_len() -> usize;
        read_steps(usize, &mut [u8]);
        request_weights(&[u8]);
        read_weights(bool, usize, &mut [u8]);
        select16(*const u128, usize) -> u128;
        fq2_mul([u64; 2], [u64; 2]) -> [u64; 2];
        power(u128) -> u128;
    }
}

/// A spending key, a Bonsai key digest, the commitment's trapdoor and the signed message.
type Inputs = (SpendingKey, KeyCommitmentExtra, KeyCommitmentTrapdoor, [u8; 32]);

/// Made-up inputs, with a spending key of `byte` repeated.
fn inputs(byte: u8) -> Inputs {
    let sk = SpendingKey::from_bytes([byte; 32]).expect("a valid spending key");
    let trapdoor = KeyCommitmentTrapdoor::from_spending_key(&sk);
    (sk, KeyCommitmentExtra::from_bytes([0x2a; 32]), trapdoor, [0x5c; 32])
}

/// The witness as the app hands it to the prover: the public values, the hashes' input bits, a
/// byte each, and the cells.
fn witness_bytes(
    device: &KeySwitchAuthDeviceKey,
    (sk, extra, trapdoor, message): &Inputs,
) -> Vec<u8> {
    let (instance, bits, tape) = device.tape(sk, extra, trapdoor, message).expect("the witness");
    let mut bytes = Vec::new();
    bytes.extend(instance.iter().flatten().flat_map(|value| value.to_repr()));
    bytes.extend(bits.into_iter().map(u8::from));
    bytes.extend(tape.iter().flat_map(|value| value.to_repr()));
    bytes
}

/// Checks the app's witness against orchard's for `count` spending keys made from a counter.
fn check_witnesses(count: u32) -> bool {
    let device = KeySwitchAuthDeviceKey::new().expect("the statement's key");
    let part = |name: &[u8], i: u32| -> [u8; 32] {
        *blake3::Hasher::new().update(name).update(&i.to_le_bytes()).finalize().as_bytes()
    };
    let keys = (0..).filter_map(|i| {
        let key = part(b"key", i);
        Some((i, key, Option::<SpendingKey>::from(SpendingKey::from_bytes(key))?))
    });
    let mut good = 0;
    for (i, key, sk) in keys.take(count as usize) {
        let (extra, message) = (part(b"extra", i), part(b"message", i));
        let trapdoor = KeyCommitmentTrapdoor::from_spending_key(&sk);
        let inputs = (sk, KeyCommitmentExtra::from_bytes(extra), trapdoor, message);
        good += u32::from(sdk::app_witness(key, extra, message) == witness_bytes(&device, &inputs));
    }
    println!("witness.c: {good} of {count} the same as orchard's");
    good == count
}

/// The transcript domain that a device key's bytes name, after their format version.
fn domain(key: &[u8]) -> &'static [u8] {
    let (domain, _): (&[u8], _) = postcard::take_from_bytes(&key[1..]).expect("a device key");
    domain.to_vec().leak()
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let byte = args.get(3).map_or(0x17, |text| {
        u8::from_str_radix(text.trim_start_matches("0x"), 16).expect("a key byte in hex")
    });
    let (sk, extra, trapdoor, message) = inputs(byte);
    match args.get(1).map(String::as_str) {
        Some("export") => {
            let directory = Path::new(&args[2]);
            let device = KeySwitchAuthDeviceKey::new().expect("the statement's key");
            let witness = witness_bytes(&device, &(sk, extra, trapdoor, message));
            let (key, frames) = device.into_split();
            let domain = domain(&key);
            // The schedule as a stream of steps: a device has no room to unpack the frames.
            let steps = DeviceKey::from_bytes(&key, domain)
                .expect("the key reads back")
                .expand_schedule(&frames);
            println!(
                "key {} bytes, frames {} bytes, steps {} bytes, witness {} bytes",
                key.len(),
                frames.len(),
                steps.len(),
                witness.len()
            );
            fs::create_dir_all(directory).expect("the directory");
            for (name, bytes) in [("key", key), ("steps", steps), ("witness", witness)] {
                fs::write(directory.join(format!("binding_{name}.bin")), bytes).expect("a file");
            }
            ExitCode::SUCCESS
        }
        Some("verify") => {
            let proof = fs::read(&args[2]).expect("the proof");
            let bytes = proof.len();
            let commitment = KeyCommitment::derive(&FullViewingKey::from(&sk), &extra, &trapdoor);
            let phone = KeySwitchAuthKey::new().expect("the statement's key");
            let verifies =
                phone.verify(&commitment, &message, &KeySwitchAuthProof::from_bytes(proof));
            println!("proof {bytes} bytes, verifies: {verifies}");
            ExitCode::from(u8::from(!verifies))
        }
        Some("witness") => {
            let count = args[2].parse().expect("a count");
            ExitCode::from(u8::from(!check_witnesses(count)))
        }
        Some("cells") => {
            let (key, _) = KeySwitchAuthDeviceKey::new().expect("the statement's key").into_split();
            let key = DeviceKey::from_bytes(&key, domain(&key)).expect("the key reads back");
            for (column, row) in key.advice_cells() {
                println!("{column} {row}");
            }
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: hinoki-probe export <directory> [key byte]");
            eprintln!("       hinoki-probe verify <proof> [key byte]");
            eprintln!("       hinoki-probe witness <count>");
            eprintln!("       hinoki-probe cells");
            ExitCode::from(2)
        }
    }
}
