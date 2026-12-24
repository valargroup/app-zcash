//! The host's side of the prover core, for tests: writes the statement's public files and a
//! witness for a made-up spending key, and checks a proof with the verifier a phone runs.
//!
//!   hinoki-probe export <directory> [key byte]
//!   hinoki-probe verify <proof> [key byte]
//!   hinoki-probe witness <count>
//!   hinoki-probe cells
//!   hinoki-probe sites
//!   hinoki-probe steps
//!   hinoki-probe rows
//!   hinoki-probe commit [count]
//!   hinoki-probe layout
//!   hinoki-probe gates
//!   hinoki-probe program
//!   hinoki-probe stages [count]
//!   hinoki-probe view [directory]
//!   hinoki-probe same [count] [processes]
//!   hinoki-probe upstream [count] [processes]
//!   hinoki-probe hostile [processes]
//!   hinoki-probe glitch
//!   hinoki-probe binary <app build directory> [passes]
//!   hinoki-probe bonsai <count>
//!
//! `witness` checks the app's witness.c, built both ways, against the statement for that many
//! spending keys, and the packed witness its hash_bits.c and cell_bits.c make from it against the
//! prover's. It also
//! runs hash_bits.c against the prover's own bits for that many hash inputs. `cells` lists the
//! witness cells in the order the prover reads them, for app/order.py. `sites` writes the app's
//! hash_sites.h, and `steps` its cell_steps.h. `gates` writes the app's gate_steps.h and `program`
//! its gate_program.h. `stages` runs the prover core on this machine for that many made-up keys
//! and checks the bytes the app's stages after the commitment write against its proofs. `view`
//! checks that what the app's prove.c shows its host does not follow its secrets. `glitch` checks
//! that it stops when a stage's counter has not moved, or a seed was not drawn. `same` checks
//! prove.c's proofs against the core's for that many keys, and `upstream` against the proofs of
//! halo2's own device prover and prove.c's hashing of its seeds. `hostile` runs prove.c on a host
//! that lies. `bonsai` checks the Bonsai public key the app's bonsai.c works out against the Zcash
//! app's code for that many spending keys.
//!
//! The statement is orchard's key switch authorization. The spending key is the key byte
//! repeated, 0x17 unless given.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::Path,
    process::{Command, ExitCode, Stdio},
    sync::atomic::Ordering,
};

use ff::PrimeField;
use orchard::circuit::{
    KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor, KeySwitchAuthKey, KeySwitchAuthProof,
};
use orchard::hardware_wallet::device::{Device, KeySwitchDeviceKey, FRAMES, KEY};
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
mod arm;
mod gates;
mod reference;
mod sdk;

// What the Zcash app's bonsai.rs finds under these names: see reference.rs.
extern crate self as ledger_device_sdk;
use reference::{hash, sys, Error};

/// What the core's prover takes from the app, for a prover that runs on this machine.
mod hinoki {
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, OnceLock,
    };

    /// The schedule's step stream, which a device reads from its host.
    pub(crate) static STEPS: OnceLock<Vec<u8>> = OnceLock::new();

    /// The length of the step stream.
    pub(crate) fn steps_len() -> usize {
        STEPS.get().expect("the step stream").len()
    }

    /// Fills `bytes` from the step stream at `offset`.
    pub(crate) fn read_steps(offset: usize, bytes: &mut [u8]) {
        let steps = STEPS.get().expect("the step stream");
        bytes.copy_from_slice(&steps[offset..offset + bytes.len()]);
    }

    /// How many seeds the prover has drawn.
    pub(crate) static DRAWN: AtomicU64 = AtomicU64::new(0);

    /// Seed `index` of those the prover draws here, made up so that a check can give the
    /// app's code the same ones.
    pub(crate) fn seed(index: u64) -> [u8; 32] {
        *blake3::Hasher::new().update(b"a seed").update(&index.to_le_bytes()).finalize().as_bytes()
    }

    /// Fills `bytes` with the next seed.
    pub(crate) fn fill_random(bytes: &mut [u8]) -> bool {
        bytes.copy_from_slice(&seed(DRAWN.fetch_add(1, Ordering::Relaxed)));
        true
    }

    /// A stage's name, which a device reports for its run's log.
    pub(crate) fn stage(_: &str) {}

    /// The weights the host works out for the prover's request: the slots', then the derived
    /// wires', 16 bytes each, and how many bytes the slots' are.
    static WEIGHTS: Mutex<(Vec<u8>, usize)> = Mutex::new((Vec::new(), 0));

    /// Works out the weights for a request, as a device's host does with host/weights.c.
    pub(crate) fn request_weights(request: &[u8]) {
        let slots = u32::from_le_bytes(request[2..6].try_into().expect("four bytes")) as usize;
        *WEIGHTS.lock().expect("no panic holds it") =
            (crate::sdk::host_weights(STEPS.get().expect("the step stream"), request), 16 * slots);
    }

    /// Fills `bytes` from the slots' weights or the derived wires' at `offset`.
    pub(crate) fn read_weights(derived: bool, offset: usize, bytes: &mut [u8]) {
        let weights = WEIGHTS.lock().expect("no panic holds it");
        let start = offset + if derived { weights.1 } else { 0 };
        bytes.copy_from_slice(&weights.0[start..start + bytes.len()]);
    }

    /// Entry `index` of a table of 16.
    pub(crate) fn select16(table: *const u128, index: usize) -> u128 {
        // SAFETY: the prover passes a table of 16 entries and an index below 16.
        unsafe { *table.add(index) }
    }

    pub(crate) use crate::sdk::{fq2_mul, power};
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

/// The app's witness as the prover takes it: the public values' two columns, the hashes' input
/// bits and the cells.
fn tape([public, bits, cells]: &[Vec<u8>; 3]) -> (Vec<Vec<Base>>, Vec<bool>, Vec<Base>) {
    let values = |bytes: &[u8]| -> Vec<Base> {
        let encodings = bytes.chunks(32).map(|bytes| bytes.try_into().expect("whole elements"));
        encodings.map(|bytes| Base::from_repr(bytes).expect("a field element")).collect()
    };
    let instance = values(public);
    let (committed, signed) = instance.split_at(8);
    let bits = bits.iter().map(|&bit| bit == 1).collect();
    (vec![committed.to_vec(), signed.to_vec()], bits, values(cells))
}

/// Whether the app's witness has orchard's public values and satisfies the statement. No equation
/// covers the message, which only the transcript binds.
fn check_witness(
    device: &DeviceKey,
    key: [u8; 32],
    extra: [u8; EXTRA],
    message: [u8; 32],
    witness: &[Vec<u8>; 3],
) -> bool {
    let mut expected: Vec<u8> = commitment(key, extra)
        .to_bytes()
        .chunks(8)
        .flat_map(|word| [word, &[0; 24]].concat())
        .collect();
    for half in message.chunks(16) {
        expected.extend([half, &[0; 16]].concat());
    }
    let (instance, bits, cells) = tape(witness);
    let instance: Vec<&[_]> = instance.iter().map(Vec::as_slice).collect();
    witness[0] == expected && device.satisfied(&instance, &bits, &cells)
}

/// Made-up spending keys from a counter, each with a Bonsai public key to commit beside it and
/// a message to sign.
fn made_up() -> impl Iterator<Item = ([u8; 32], [u8; EXTRA], [u8; 32])> {
    let part = |name: &[u8], i: u32| {
        let mut bytes = [0; EXTRA];
        blake3::Hasher::new().update(name).update(&i.to_le_bytes()).finalize_xof().fill(&mut bytes);
        bytes
    };
    let half = move |name: &[u8], i: u32| -> [u8; 32] { part(name, i)[..32].try_into().expect("32") };
    let inputs = (0..).map(move |i| (half(b"key", i), part(b"extra", i), half(b"message", i)));
    inputs.filter(|(key, _, _)| bool::from(SpendingKey::from_bytes(*key).is_some()))
}

/// Checks the Bonsai public key that the app's bonsai.c works out for `count` spending keys made
/// from a counter against the Zcash app's code.
fn check_bonsai(count: u32) -> bool {
    // First the Zcash app's code as it runs here, on the root its own test has from Bonsai's crate.
    let secret = std::array::from_fn(|i| i as u8);
    let key = reference::bonsai_public_key(&secret, &std::array::from_fn(|i| 0x80 + i as u8));
    assert_eq!(key[18..], *b"\x6e\xc7\xf4\x4c\x46\xe8\xab\xb8\x2e\x98\xfb\x11\x35\xc4\x94\xd2\x47\xbd");

    let good = made_up()
        .take(count as usize)
        .filter(|(key, _, _)| {
            // PRF^expand under the domains src/key_switch.rs has.
            let expand = |domain: u8| {
                blake2b_simd::Params::new()
                    .hash_length(64)
                    .personal(b"Zcash_ExpandSeed")
                    .to_state()
                    .update(key)
                    .update(&[domain])
                    .finalize()
            };
            let (secret, seed) = (expand(0xf0), expand(0xf1));
            let expected = reference::bonsai_public_key(
                secret.as_bytes()[..36].try_into().expect("36"),
                seed.as_bytes()[..18].try_into().expect("18"),
            );
            sdk::app_bonsai_public_key(*key) == expected
        })
        .count();
    println!("Bonsai public keys: {good} of {count} are the Zcash app's");
    good == count as usize
}

/// Checks the app's witness for `count` spending keys made from a counter: that it satisfies
/// the statement, that witness.c built with the curve table makes the same one, and that the
/// packed witness the app's hash_bits.c and cell_bits.c make from it is the prover's.
fn check_witnesses(count: u32) -> bool {
    let core = core_key();
    let (mut good, mut tabled, mut packed) = (0, 0, 0);
    for (key, extra, message) in made_up().take(count as usize) {
        let made = sdk::app_witness(key, extra, message, false);
        tabled += u32::from(sdk::app_witness(key, extra, message, true) == made);
        good += u32::from(check_witness(&core, key, extra, message, &made));
        let (instance, bits, tape) = tape(&made);
        let instance: Vec<&[_]> = instance.iter().map(Vec::as_slice).collect();
        let expected = core.packed_witness(&instance, &bits, &tape).expect("the witness packs");
        packed += u32::from(sdk::app_packed_witness(&made.concat(), expected.len()) == expected);
    }
    println!(
        "witness.c: {good} of {count} witnesses match orchard's values and satisfy its statement"
    );
    println!("witness.c with the curve table: {tabled} of {count} the same again");
    println!("hash_bits.c and cell_bits.c: {packed} of {count} the same packed witness as the prover's");
    good == count && tabled == count && packed == count
}

/// Whether the app's commit stage makes the prover's root and binding values for `count`
/// made-up keys, each from the six seeds the prover drew.
fn check_commit(count: u32) -> bool {
    let core = core_key();
    let mut good = 0;
    for (key, extra, message) in made_up().take(count as usize) {
        let (instance, bits, tape) = tape(&sdk::app_witness(key, extra, message, false));
        let instance: Vec<&[_]> = instance.iter().map(Vec::as_slice).collect();
        let first = hinoki::DRAWN.load(Ordering::Relaxed);
        let (root, mixer, values) = core.commit_stage(&instance, &bits, &tape).expect("a commitment");
        // The bridge's pads, the Pallas pads, the masks, the mixer, the pads and the salts.
        assert_eq!(hinoki::DRAWN.load(Ordering::Relaxed), first + 6, "one chance in 2^52");
        let seeds = core::array::from_fn(|i| hinoki::seed(first + i as u64));
        let made = sdk::app_commit_stage(key, extra, message, &seeds);
        good += u32::from(seeds[3] == mixer && made == Some((root, values)));
    }
    println!("commit stage: {good} of {count} the same root and binding values as the prover's");
    good == count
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

/// Whether the app's stages after the commitment write the prover's proof for `count` made-up
/// keys, each from the seeds the prover drew and the prover's own root and binding values.
fn check_stages(count: u32) -> bool {
    let phone = KeySwitchAuthKey::new().expect("the statement's key");
    let core = core_key();
    let (mut verified, mut gate, mut bit, mut bitz, mut binary, mut ring) = (0, 0, 0, 0, 0, 0);
    let (mut trace, mut open, mut proofs, mut passes) = (0, 0, 0, [0; 9]);
    let mut spoiled = true;
    for (key, extra, message) in made_up().take(count as usize) {
        let (instance, bits, tape) = tape(&sdk::app_witness(key, extra, message, false));
        let instance: Vec<&[_]> = instance.iter().map(Vec::as_slice).collect();
        let first = hinoki::DRAWN.load(Ordering::Relaxed);
        let proof = core.prove_with_tape(&instance, &bits, tape).expect("a proof").to_bytes();
        let commitment = commitment(key, extra);
        let proved = KeySwitchAuthProof::from_bytes(proof.clone());
        verified += u32::from(phone.verify(&commitment, &message, &proved));
        let seeds = core::array::from_fn(|i| hinoki::seed(first + i as u64));
        // The root, the mixer's seed, the binding values, a nonce, and each stage's bytes,
        // the gate stage's after their length.
        let Some((root, values)) = sdk::app_commit_stage(key, extra, message, &seeds) else {
            continue;
        };
        let mut expected = &proof[96..];
        let Some((nonce, bytes, mut handed)) =
            sdk::app_gate_stage(key, extra, message, &seeds, &root, &values)
        else {
            continue;
        };
        let mut made = nonce.to_le_bytes().to_vec();
        made.extend((bytes.len() as u32).to_le_bytes());
        made.extend(bytes);
        gate += u32::from(expected.starts_with(&made));
        expected = &expected[made.len()..];
        let Some((bytes, claim)) = sdk::app_bit_stage(key, extra, message, &seeds, &mut handed)
        else {
            continue;
        };
        bit += u32::from(expected.starts_with(&bytes));
        expected = &expected[bytes.len()..];
        let steps = hinoki::STEPS.get().expect("the step stream");
        let addresses = core.binary_addresses();
        let mut host = sdk::Host::new(steps, &addresses);
        // The key of the tags on what the app hands its host to read back.
        let tags = [9; 32];
        // The opening's first stream, after its length.
        let mut opening = [0; 128];
        let Some((bytes, bitz_claim)) = sdk::app_bitz_stage(
            key, extra, message, &seeds, &root, &values, &mut handed, &claim, &mut opening,
            &mut host, &tags,
        ) else {
            continue;
        };
        let mut made = (bytes.len() as u32).to_le_bytes().to_vec();
        made.extend(bytes);
        bitz += u32::from(expected.starts_with(&made));
        // The opening's second stream, after its length.
        expected = &expected[made.len() + 4..];
        let Some((bytes, binary_claim)) =
            sdk::app_binary_stage(key, extra, message, &seeds, &mut opening)
        else {
            continue;
        };
        binary += u32::from(expected.starts_with(&bytes));
        expected = &expected[bytes.len()..];
        // A spoiled byte of the schedule or of either file of weights stops the projection
        // stage, which writes nothing: the ring switch's bytes show its claim is right.
        if verified == 1 {
            for (spoil, name) in
                [((0, 200_000), "schedule"), ((1, 1_000_000), "derived weight"), ((2, 1_000_000), "slot weight")]
            {
                host.spoil = Some(spoil);
                let caught =
                    sdk::app_project_stage(&binary_claim, &mut opening.clone(), &mut host, [7; 32]).is_none();
                println!("projection stage, a spoiled {name}: {}", if caught { "stopped" } else { "NOT CAUGHT" });
                spoiled &= caught;
            }
            host.spoil = None;
        }
        let Some(project_claim) =
            sdk::app_project_stage(&binary_claim, &mut opening, &mut host, [7; 32])
        else {
            continue;
        };
        let claims = [&handed.claim[..], &claim, &bitz_claim, &project_claim];
        // A weight spoiled after the projection stage checked it stops the ring switch.
        if verified == 1 {
            host.spoil = Some((2, 2_000_000));
            let caught =
                sdk::app_ring_stage(key, extra, message, &seeds, &mut opening.clone(), claims, &mut host).is_none();
            println!("ring switch stage, a spoiled slot weight: {}", if caught { "stopped" } else { "NOT CAUGHT" });
            spoiled &= caught;
            host.spoil = None;
        }
        let Some((bytes, ring_claim)) =
            sdk::app_ring_stage(key, extra, message, &seeds, &mut opening, claims, &mut host)
        else {
            continue;
        };
        ring += u32::from(bytes.len() == 800 && expected.starts_with(&bytes));
        expected = &expected[bytes.len()..];
        // A weight of the BitZ stage's masks spoiled on the host stops the trace stage.
        if verified == 1 {
            host.spoil = Some((5, 1000));
            let caught = sdk::app_trace_stage(
                key, extra, message, &seeds, &opening, &ring_claim, &binary_claim, &mut host, &tags,
            )
            .is_none();
            println!("trace stage, a spoiled mask weight: {}", if caught { "stopped" } else { "NOT CAUGHT" });
            spoiled &= caught;
            host.spoil = None;
        }
        let Some((bytes, trace_claim)) = sdk::app_trace_stage(
            key, extra, message, &seeds, &opening, &ring_claim, &binary_claim, &mut host, &tags,
        ) else {
            continue;
        };
        trace += u32::from(expected.starts_with(&bytes));
        expected = &expected[bytes.len()..];
        // The prover's seventh seed is for its own check of the host's weights, and its eighth
        // for the salts of the opening's second tree.
        let salts = hinoki::seed(first + 7);
        // A hash beside an opened path spoiled on the host stops the opening.
        if verified == 1 {
            host.spoil = Some((6, 100));
            let caught = sdk::app_open_stage(
                key, extra, message, &seeds, &trace_claim, &root, &values, &salts, &mut host, &tags,
            )
            .is_none();
            println!("opening stage, a spoiled hash: {}", if caught { "stopped" } else { "NOT CAUGHT" });
            spoiled &= caught;
            host.spoil = None;
        }
        let Some(bytes) = sdk::app_open_stage(
            key, extra, message, &seeds, &trace_claim, &root, &values, &salts, &mut host, &tags,
        ) else {
            continue;
        };
        open += u32::from(expected == bytes);
        // prove.c runs the same stages in one block of memory, with a host that starts empty.
        let mut all = [[0; 32]; 9];
        all[..6].copy_from_slice(&seeds);
        all[6..].copy_from_slice(&[salts, [7; 32], tags]);
        let mut host = sdk::Host::new(steps, &addresses);
        if let Some((made, taken)) = sdk::app_prove(key, extra, message, &all, &mut host) {
            let made_proof = KeySwitchAuthProof::from_bytes(made.clone());
            proofs += u32::from(phone.verify(&commitment, &message, &made_proof) && made == proof);
            passes = taken;
        }
    }
    println!("prover core on this machine: {verified} of {count} proofs verify");
    println!("gate stage: {gate} of {count} the same bytes as the prover's proof");
    println!("bit stage: {bit} of {count} the same bytes as the prover's proof");
    println!("BitZ stage: {bitz} of {count} the same bytes as the prover's proof");
    println!("binary stage: {binary} of {count} the same bytes as the prover's proof");
    println!("projection and ring switch stages: {ring} of {count} the same bytes as the prover's proof");
    println!("trace stage: {trace} of {count} the same bytes as the prover's proof");
    println!("opening stage: {open} of {count} the same bytes as the prover's proof");
    println!("prove.c, every stage in one run: {proofs} of {count} proofs the prover's own, and accepted");
    println!("prove.c, the passes of each stage: {passes:?}");
    spoiled && [verified, gate, bit, bitz, binary, ring, trace, open, proofs] == [count; 9]
}

/// Runs this program `jobs` times at once, job `i` with `arguments(i)`, and returns what each
/// printed. A process checks one run of the app's code at a time, since the app's witness
/// keeps its state in a static.
fn fan_out(jobs: usize, arguments: impl Fn(usize) -> Vec<String>) -> Vec<String> {
    let program = env::current_exe().expect("this program's path");
    let children: Vec<_> = (0..jobs)
        .map(|job| {
            Command::new(&program).args(arguments(job)).stdout(Stdio::piped()).spawn().expect("a process")
        })
        .collect();
    let output = |child: std::process::Child| {
        let output = child.wait_with_output().expect("the process ends");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        // A process that found a failure printed it and returned 1. Any other end is a fault.
        match output.status.code() {
            Some(0 | 1) => text,
            _ => text + &format!("FAILED: a process ended with {}\n", output.status),
        }
    };
    children.into_iter().map(output).collect()
}

/// Lends halo2's device prover frame `index` of the schedule: orchard's `FRAMES` are their
/// count, each one's length and then the frames, the lengths in four bytes.
fn schedule_frame(index: usize, visit: &mut dyn FnMut(&[u8])) {
    let word = |at: usize| u32::from_le_bytes(FRAMES[4 * at..][..4].try_into().expect("four bytes")) as usize;
    let start = 4 * (1 + word(0)) + (1..=index).map(word).sum::<usize>();
    visit(&FRAMES[start..][..word(1 + index)]);
}

/// The proof that halo2's own device prover writes for a key, as orchard ships it and with
/// none of the core's changes, and the seeds it made of the seven it drew, in prove.h's order.
///
/// That prover hashes each draw with its number under a key it makes from the key's digest,
/// the public columns, the advice it reads and the hashes' input bits (`seed_key` and
/// `device_seed` in halo2's hinoki/lowmem/mod.rs). This makes the same seeds from the app's
/// own witness, whose `tape` is in the order of `cells`, for prove.c to prove from. Its proof
/// is then the same bytes only if the app's witness is the one halo2 synthesizes.
fn upstream_proof(
    digest: [u8; 32],
    cells: &[(usize, usize)],
    (key, extra, message): ([u8; 32], [u8; EXTRA], [u8; 32]),
    (instance, bits, tape): (&[Vec<Base>], &[bool], &[Base]),
) -> (Vec<u8>, [[u8; 32]; 7]) {
    let device = Device { fill_random: hinoki::fill_random, image_cache_buffers: |_| Vec::new(), schedule_frame };
    let upstream = KeySwitchDeviceKey::decode(KEY).expect("orchard's device key");
    let sk = SpendingKey::from_bytes(key).expect("a valid spending key");
    let trapdoor = KeyCommitmentTrapdoor::from_spending_key(&sk);
    let drawn = hinoki::DRAWN.load(Ordering::Relaxed);
    let witness = upstream
        .synthesize(&sk, &KeyCommitmentExtra::from_bytes(extra), &trapdoor, &message)
        .expect("a witness");
    let proof = witness.prove(&upstream, device).expect("a proof");
    // commit_message.h's six and one for the second tree's salts.
    assert_eq!(hinoki::DRAWN.load(Ordering::Relaxed), drawn + 7, "one chance in 2^52");

    // halo2 keeps its advice in the cells' order, a column after the other.
    let mut order: Vec<usize> = (0..cells.len()).collect();
    order.sort_by_key(|&i| cells[i]);
    let advice: Vec<Base> = order.into_iter().map(|i| tape[i]).collect();
    let mut hasher = blake3::Hasher::new_derive_key("zcash/halo2-hinoki/device-seed/v1");
    hasher.update(&digest);
    for column in instance.iter().map(Vec::as_slice).chain([advice.as_slice()]) {
        hasher.update(&(column.len() as u64).to_le_bytes());
        for value in column {
            hasher.update(value.to_repr().as_ref());
        }
    }
    for &bit in bits {
        hasher.update(&[u8::from(bit)]);
    }
    let seed_key = *hasher.finalize().as_bytes();
    let seeds = core::array::from_fn(|i| {
        let seed = blake3::Hasher::new_keyed(&seed_key)
            .update(&(i as u64).to_le_bytes())
            .update(&hinoki::seed(drawn + i as u64))
            .finalize();
        *seed.as_bytes()
    });
    (proof, seeds)
}

/// Whether prove.c writes a prover's proof, byte for byte, for the made-up keys `first` to
/// `first + count`, each from the seeds that prover drew, which differ for every key. With
/// `edges`, for keys, public keys and messages of all zeros and all ones as well. The prover
/// is the core's, or with `upstream` halo2's own device prover. Prints a line for each proof
/// that differs, then the count of those that are the same.
fn check_same(first: u32, count: u32, edges: bool, upstream: bool) -> bool {
    let phone = KeySwitchAuthKey::new().expect("the statement's key");
    let core = core_key();
    let steps = hinoki::STEPS.get().expect("the step stream");
    let addresses = core.binary_addresses();
    let (digest, cells) = (core.key_digest(), core.advice_cells());
    let named = |i: u32| (format!("key {i}"), made_up().nth(i as usize).expect("a key"));
    let mut inputs: Vec<_> = (first..first + count).map(named).collect();
    if edges {
        for key in [0x00, 0xff, 0x01, 0x80] {
            for (extra, message) in [(0x00, 0x00), (0xff, 0xff), (0x00, 0xff)] {
                let name = format!("key of {key:#04x}, public key of {extra:#04x}, message of {message:#04x}");
                if bool::from(SpendingKey::from_bytes([key; 32]).is_some()) {
                    inputs.push((name, ([key; 32], [extra; EXTRA], [message; 32])));
                }
            }
        }
    }
    let total = inputs.len();
    let mut same = 0;
    for (place, (name, (key, extra, message))) in inputs.into_iter().enumerate() {
        // Seeds no other key of this check or of another process's gets.
        let drawn = (u64::from(first) + place as u64) << 8 | u64::from(edges) << 40;
        hinoki::DRAWN.store(drawn, Ordering::Relaxed);
        let (instance, bits, tape) = tape(&sdk::app_witness(key, extra, message, false));
        // prove.h's nine. The point of the app's own check and the key of its tags are not
        // a prover's, and neither shows in the proof.
        let own = |i: usize| hinoki::seed(drawn + [16, 17][i - 7]);
        let (proof, seeds): (_, [[u8; 32]; 9]) = if upstream {
            let (proof, seeds) =
                upstream_proof(digest, &cells, (key, extra, message), (&instance, &bits, &tape));
            (proof, core::array::from_fn(|i| if i < 7 { seeds[i] } else { own(i) }))
        } else {
            let instance: Vec<&[_]> = instance.iter().map(Vec::as_slice).collect();
            let proof = core.prove_with_tape(&instance, &bits, tape).expect("a proof").to_bytes();
            // The core's eight: commit_message.h's six, one for its check of the host's
            // weights and one for the second tree's salts.
            assert_eq!(hinoki::DRAWN.load(Ordering::Relaxed), drawn + 8, "one chance in 2^52");
            let seeds =
                core::array::from_fn(|i| if i < 7 { hinoki::seed(drawn + [0, 1, 2, 3, 4, 5, 7][i]) } else { own(i) });
            (proof, seeds)
        };
        let accepted =
            phone.verify(&commitment(key, extra), &message, &KeySwitchAuthProof::from_bytes(proof.clone()));
        let mut host = sdk::Host::new(steps, &addresses);
        let made = sdk::app_prove(key, extra, message, &seeds, &mut host).map(|(made, _)| made);
        if accepted && made.as_ref() == Some(&proof) {
            same += 1;
        } else {
            let made = made.map_or("stopped".into(), |made| format!("wrote {} other bytes", made.len()));
            println!("FAILED: {name}: the prover's proof is {}accepted, and prove.c {made}", if accepted { "" } else { "not " });
        }
    }
    println!("same {same} {total}");
    same == total
}

/// Whether prove.c's `prove_seeds` hashes as prove.h says, on a generator that gives the same
/// 32 bytes every time: the mixer's seed is as drawn, and each other seed is the hash of its
/// number and its draw under a key derived from the input. All nine then differ, and the
/// secret ones differ again for another key.
fn check_seeds() -> bool {
    let drawn = [hinoki::seed(0); 9];
    let seeds = |byte: u8| {
        let (key, extra, message) = inputs(byte);
        let input = [&key[..], &extra, &message].concat();
        let hash_key = blake3::derive_key("zcash/ledger-hinoki/device-seed/v1", &input);
        let hashed = |number: u64| {
            *blake3::Hasher::new_keyed(&hash_key).update(&number.to_le_bytes()).update(&drawn[0]).finalize().as_bytes()
        };
        let expected =
            [hashed(0), hashed(1), hashed(2), drawn[3], hashed(3), hashed(4), hashed(5), hashed(6), hashed(7)];
        (sdk::app_seeds(key, extra, message, &drawn), expected)
    };
    let ((one, expected), (other, _)) = (seeds(0x17), seeds(0x18));
    let distinct: BTreeSet<_> = one.iter().chain(&other).collect();
    // The two keys share the mixer's seed alone.
    let good = one == expected && distinct.len() == 17;
    println!("prove_seeds on a generator that repeats itself: {}", if good { "each secret seed its own hash, the mixer's as drawn" } else { "FAILED" });
    good
}

/// `check_same` for `count` keys in `jobs` processes, the edges in the first.
fn check_same_all(count: u32, jobs: usize, upstream: bool) -> bool {
    let share = count.div_ceil(jobs as u32);
    let part = if upstream { "upstream-part" } else { "same-part" };
    let outputs = fan_out(jobs, |job| {
        let first = (job as u32 * share).min(count);
        let edges = if job == 0 { "edges" } else { "" };
        [part.into(), first.to_string(), share.min(count - first).to_string(), edges.into()].into()
    });
    let (mut same, mut total, mut failed) = (0, 0, false);
    for line in outputs.iter().flat_map(|output| output.lines()) {
        match *line.split(' ').collect::<Vec<_>>() {
            ["same", good, of] => {
                same += good.parse::<u32>().expect("a count");
                total += of.parse::<u32>().expect("a count");
            }
            _ => {
                println!("{line}");
                failed = true;
            }
        }
    }
    let prover = if upstream { "halo2's own device prover" } else { "the prover" };
    println!("prove.c against {prover}, each key with its own seeds: {same} of {total} proofs the same bytes, and accepted");
    !failed && same == total && total >= count
}

/// host_data.h's streams.
const STREAMS: [&str; 7] =
    ["schedule", "derived weights", "slot weights", "round records", "layer records", "mask records", "sibling records"];

/// Up to ten places among `count`: the first two, the last two, and six spread between.
fn places(count: usize) -> BTreeSet<usize> {
    let spread = (1..7).map(|i| i * count / 7);
    [0, 1, count.saturating_sub(2), count.saturating_sub(1)].into_iter().chain(spread).filter(|&at| at < count).collect()
}

/// The cases of `check_hostile`: for each, the call it twists, how, and the twists. `honest`
/// is the run they are set against, and `other` an honest run with other seeds.
fn hostile_cases(honest: &sdk::Told, other: &sdk::Told) -> Vec<(String, &'static str, Vec<(usize, sdk::Twist)>)> {
    use sdk::{Sent, Twist};
    let mut cases = Vec::new();
    // The reads of each stream, and the other calls of each kind, by their place in the run.
    let reads = |told: &sdk::Told, stream: u32| -> Vec<usize> {
        let of = |(at, sent): (usize, &Sent)| matches!(sent, Sent::Read(s, ..) if *s == stream).then_some(at);
        told.sent.iter().enumerate().filter_map(of).collect()
    };
    for (stream, name) in STREAMS.iter().enumerate() {
        let (calls, others) = (reads(honest, stream as u32), reads(other, stream as u32));
        for place in places(calls.len()) {
            let at = calls[place];
            let answer = &honest.answers[at];
            let mut add = |twist: &'static str, twists: Vec<(usize, Twist)>| {
                // An answer that is the honest one is no case.
                if !matches!(&twists[0].1, Twist::Bytes(bytes) if bytes == answer) {
                    cases.push((format!("read of the {name}"), twist, twists));
                }
            };
            for bit in [0, 4 * answer.len() + 3, 8 * answer.len() - 1] {
                let mut wrong = answer.clone();
                wrong[bit / 8] ^= 1 << (bit % 8);
                add("a bit flipped", vec![(at, Twist::Bytes(wrong))]);
            }
            add("all zeros", vec![(at, Twist::Bytes(vec![0; answer.len()]))]);
            add("refused", vec![(at, Twist::Refuse)]);
            add("cut short", vec![(at, Twist::Short(answer.len() / 2))]);
            // Another read's answer: the next one's of this stream, or the one's before.
            let same_length = |near: Option<&usize>| near.filter(|&&near| honest.answers[near].len() == answer.len()).copied();
            let next = same_length(calls.get(place + 1));
            let before = same_length(place.checked_sub(1).and_then(|before| calls.get(before)));
            if let Some(near) = next.or(before) {
                add("another read's answer", vec![(at, Twist::Bytes(honest.answers[near].clone()))]);
            }
            if let Some(before) = before {
                add("the answer before, again", vec![(at, Twist::Bytes(honest.answers[before].clone()))]);
            }
            if let Some(next) = next {
                let swapped = vec![
                    (at, Twist::Bytes(honest.answers[next].clone())),
                    (next, Twist::Bytes(answer.clone())),
                ];
                add("two answers in the other order", swapped);
            }
            // What the host of a run with other seeds holds at the same place.
            if let Some(&stale) = others.get(place).filter(|&&stale| other.sent[stale] == honest.sent[at]) {
                add("another run's answer", vec![(at, Twist::Bytes(other.answers[stale].clone()))]);
            }
        }
    }
    // The calls that are not reads, refused.
    let mut kinds: Vec<(String, Vec<usize>)> = vec![
        ("request for the weights".into(), Vec::new()),
        ("proof bytes".into(), Vec::new()),
        ("pass".into(), Vec::new()),
    ];
    kinds.extend(STREAMS.iter().map(|name| (format!("{name} to keep"), Vec::new())));
    for (at, sent) in honest.sent.iter().enumerate() {
        let kind = match sent {
            Sent::Ask(_) => 0,
            Sent::Proof(..) => 1,
            Sent::Pass(_) => 2,
            Sent::Write(stream, ..) => 3 + *stream as usize,
            Sent::Read(..) => continue,
        };
        kinds[kind].1.push(at);
    }
    for (name, calls) in kinds {
        for place in places(calls.len()) {
            cases.push((name.clone(), "refused", vec![(calls[place], Twist::Refuse)]));
        }
    }
    cases
}

/// The seeds of a run of prove.c on a hostile host: prove.h's nine.
fn hostile_seeds(set: u8) -> [[u8; 32]; 9] {
    core::array::from_fn(|i| {
        *blake3::Hasher::new().update(b"a hostile seed").update(&[set, i as u8]).finalize().as_bytes()
    })
}

/// Runs prove.c on a host that lies, for the cases of `hostile_cases` whose number is `part`
/// modulo `parts`, and prints a line for each. A twisted call has to stop the run, in one of
/// two ways. Its calls are the start of the honest run's ("stopped"). Or it read other places
/// than the honest run, and what it worked out and sent, which is every call but its reads
/// and passes, is the start of the honest run's ("read on"). The proof's bytes count as
/// calls where they were sent, so a pass that failed must have sent none of what it wrote.
/// A run that goes on to its end as the honest one ("ignored") took an answer it did not
/// check.
///
/// A run with the same seeds can then only send what the honest run sends, so no host gets a
/// mask or a pad under two values. The honest run must also hand over no record twice.
fn check_hostile(part: usize, parts: usize) -> bool {
    use sdk::Sent;
    let phone = KeySwitchAuthKey::new().expect("the statement's key");
    let core = core_key();
    let steps = hinoki::STEPS.get().expect("the step stream");
    let addresses = core.binary_addresses();
    let (key, extra, message) = made_up().next().expect("a key");
    let run = |set, twists: &[(usize, sdk::Twist)]| {
        sdk::app_hostile(key, extra, message, &hostile_seeds(set), steps, &addresses, twists)
    };
    let (honest, other) = (run(0, &[]), run(1, &[]));
    // The honest run's proof, put together as host/stages.py does.
    let bytes = |second: bool| -> Vec<u8> {
        let of = |sent: &Sent| match sent {
            Sent::Proof(stream, bytes) if *stream == second => bytes.clone(),
            _ => Vec::new(),
        };
        honest.sent.iter().flat_map(of).collect()
    };
    let (mut proof, second) = (bytes(false), bytes(true));
    proof.extend((second.len() as u32).to_le_bytes());
    proof.extend(second);
    let proved = KeySwitchAuthProof::from_bytes(proof);
    let mut good = honest.stopped == 0 && other.stopped == 0 && phone.verify(&commitment(key, extra), &message, &proved);
    if !good {
        println!("FAILED: the honest runs returned {} and {}, or the proof is not accepted", honest.stopped, other.stopped);
    }
    // A record handed over twice would give the host two answers that both pass their tag.
    let mut kept = BTreeSet::new();
    for sent in &honest.sent {
        if let Sent::Write(stream, offset, _) = sent {
            if !kept.insert((*stream, *offset)) {
                good = false;
                println!("FAILED: the honest run hands over byte {offset} of stream {stream} twice");
            }
        }
    }
    // A run's calls without the proof's bytes, those of them the device worked out (a request
    // for the weights, a record), and the bytes of the proof's two streams: a pass that stops
    // hands over the bytes it made before it stopped, so a call can hold fewer.
    let split = |told: &sdk::Told| -> (Vec<Sent>, Vec<Sent>, [Vec<u8>; 2]) {
        let (mut calls, mut made, mut proof) = (Vec::new(), Vec::new(), [Vec::new(), Vec::new()]);
        for sent in &told.sent {
            match sent {
                Sent::Proof(second, bytes) => {
                    proof[usize::from(*second)].extend(bytes);
                    calls.push(sent.clone());
                    made.push(sent.clone());
                }
                Sent::Read(..) | Sent::Pass(_) => calls.push(sent.clone()),
                Sent::Ask(_) | Sent::Write(..) => {
                    calls.push(sent.clone());
                    made.push(sent.clone());
                }
            }
        }
        (calls, made, proof)
    };
    let (honest_calls, honest_made, honest_proof) = split(&honest);
    for (number, (call, twist, twists)) in hostile_cases(&honest, &other).into_iter().enumerate() {
        if number % parts != part {
            continue;
        }
        let told = run(0, &twists);
        let (calls, made, proof) = split(&told);
        let starts = |all: &[Sent], start: &[Sent]| all.starts_with(start);
        let proved = (0..2).all(|stream| honest_proof[stream].starts_with(&proof[stream]));
        let outcome = if told.stopped == 0 {
            if told.sent == honest.sent { "ignored".to_owned() } else { good = false; "FAILED: went on to its end as another run".to_owned() }
        } else if proved && starts(&honest_calls, &calls) {
            "stopped".to_owned()
        } else if proved && starts(&honest_made, &made) {
            // It read other places than the honest run before it stopped.
            "read on".to_owned()
        } else {
            good = false;
            let what = if proved { "a failed pass's proof bytes, or records or a request for weights that the honest run does not" } else { "proof bytes that the honest run does not" };
            format!("FAILED: stopped having sent {what}, {} calls after the twist", told.sent.len() - twists[0].0)
        };
        println!("case\t{call}\t{twist}\t{outcome}");
    }
    good
}

/// `check_hostile` in `jobs` processes, and a table of what the cases did.
fn check_hostile_all(jobs: usize) -> bool {
    let outputs = fan_out(jobs, |job| ["hostile-part".into(), job.to_string(), jobs.to_string()].into());
    let mut table = BTreeMap::<(String, String), [usize; 4]>::new();
    let mut failed = false;
    for line in outputs.iter().flat_map(|output| output.lines()) {
        match *line.split('\t').collect::<Vec<_>>() {
            ["case", call, twist, outcome] => {
                let column = match outcome {
                    "stopped" => 0,
                    "read on" => 1,
                    "ignored" => 2,
                    _ => {
                        println!("{call}, {twist}: {outcome}");
                        3
                    }
                };
                // The projection stage and the opening's reader of the masks' weights look at
                // whether a read failed only at the end of a pass, and read on until then.
                // Where they read follows the schedule's bytes and the layout of the masks'
                // weights, which are public.
                const READ_ON: [&str; 4] = [
                    "request for the weights",
                    "read of the schedule",
                    "read of the derived weights",
                    "read of the mask records",
                ];
                failed |= column == 1 && !READ_ON.contains(&call);
                table.entry((call.to_owned(), twist.to_owned())).or_default()[column] += 1;
            }
            _ => {
                println!("{line}");
                failed = true;
            }
        }
    }
    println!("{:<32} {:<31} {:>7} {:>7} {:>7} {:>6}", "call", "twist", "stopped", "read on", "ignored", "FAILED");
    let mut sums = [0; 4];
    for ((call, twist), counts) in &table {
        println!("{call:<32} {twist:<31} {:>7} {:>7} {:>7} {:>6}", counts[0], counts[1], counts[2], counts[3]);
        (0..4).for_each(|i| sums[i] += counts[i]);
    }
    println!(
        "prove.c on a hostile host: {} cases. {} stopped having made only an honest run's calls, {} stopped having \
         read elsewhere and sent nothing else, {} ran on as the honest run, {} FAILED",
        sums.iter().sum::<usize>(),
        sums[0],
        sums[1],
        sums[2],
        sums[3]
    );
    !failed && sums[2] == 0 && sums[3] == 0 && sums[0] > 0
}

/// The stages of prove.c's run, as prove.h's `prove_stage_t`.
const STAGES: [&str; 9] = [
    "Commitment",
    "Pallas gates",
    "Bit sumcheck",
    "BitZ",
    "Hash circuit",
    "Its weights",
    "Ring switch",
    "Trace packing",
    "Opening of the commitment",
];

/// The key and the set of seeds of each run that `view` and `binary` compare: the first, two
/// with other seeds, two with other keys.
const VIEW_RUNS: [(usize, u8); 5] = [(0, 0), (0, 1), (0, 2), (1, 0), (2, 0)];

/// A set of their seeds: commit_message.h's, with the mixer's fourth, then prove.h's three.
fn view_seeds(set: u8) -> [[u8; 32]; 9] {
    let seed = |i| *blake3::Hasher::new().update(b"a view seed").update(&[set, i as u8]).finalize().as_bytes();
    let mut seeds: [[u8; 32]; 9] = core::array::from_fn(seed);
    seeds[3] = [0x3c; 32];
    seeds
}

/// Checks that prove.c stops after a glitch that would have it use a mask twice, in the stage
/// where it happens and before it sends another byte, and that it does not start with a seed
/// of zeros.
fn check_glitches() -> bool {
    let core = core_key();
    let steps = hinoki::STEPS.get().expect("the step stream");
    let addresses = core.binary_addresses();
    let (key, _, _) = made_up().next().expect("a key");
    let (_, extra, message) = inputs(0);
    let run = |seeds: &_, glitch| {
        sdk::app_run(key, extra, message, seeds, &mut sdk::Host::new(steps, &addresses), glitch)
    };
    let seeds = view_seeds(0);
    let honest = run(&seeds, None);
    let mut good = honest.stopped == 0;
    // glitch.c's, and the stage of each.
    let glitches = [
        ("the column sums' pass again", 2),
        ("the folds again", 3),
        ("a round's masks again", 3),
        ("a layer again", 3),
        ("a round again", 4),
        ("a sweep again", 6),
        ("a fold again", 8),
        ("a fold with no pads", 8),
    ];
    for (which, (name, stage)) in (0..).zip(glitches) {
        let run = run(&seeds, Some(which));
        let sent = run.head.len() + run.second.len();
        let stopped = run.stopped == stage + 1
            && run.glitched == Some(sent)
            && honest.head.starts_with(&run.head)
            && honest.second.starts_with(&run.second);
        let after = run.glitched.map(|before| sent - before);
        println!("{}, {name}: {} sent after it, {}", STAGES[stage as usize], after.map_or("never came,".into(), |n| format!("{n} bytes")),
            if stopped { "stopped" } else { "NOT STOPPED" });
        good &= stopped;
    }
    let refused = (0..seeds.len()).filter(|&zero| {
        let mut seeds = seeds;
        seeds[zero] = [0; 32];
        let run = run(&seeds, None);
        run.stopped == 1 && run.head.is_empty()
    });
    let refused = refused.count();
    println!("a seed of zeros: {refused} of {} refused", seeds.len());
    good && refused == seeds.len()
}

/// Checks that what prove.c shows its host does not follow its secrets. Runs the view build,
/// whose challenges ignore the prover's messages, for one key and set of seeds, for two other
/// sets of secret seeds and for two other spending keys, with the public inputs and the
/// mixer's seed, which the proof carries, the same in all five. For each stage it prints
/// whether the runs made the same calls, and whether the stages' code took the same branches
/// between them, which is what timing would show.
///
/// The calls leave out the bytes that may follow the secrets, which are checked on their own.
/// A record the host keeps has to be, 16 bytes at a time, the same in every run, or in the
/// run's own proof, or what `follows_proof` finds. A record's tag has to be the keyed hash of
/// the record under a key the device keeps. The rest are the proof's bytes.
///
/// With a directory, writes each run's calls there, for a diff between two runs, and each
/// branch that the runs did not take equally often.
fn check_view(calls: Option<&Path>) -> bool {
    let core = core_key();
    let steps = hinoki::STEPS.get().expect("the step stream");
    let addresses = core.binary_addresses();
    let keys: Vec<_> = made_up().map(|(key, _, _)| key).take(3).collect();
    let (_, extra, message) = inputs(0);
    // One at a time: the app's witness keeps its state in a static.
    let runs = VIEW_RUNS;
    let run = |(key, set): (usize, u8)| {
        sdk::app_view(keys[key], extra, message, &view_seeds(set), steps, &addresses)
    };
    let views: Vec<_> = runs.into_iter().map(run).collect();
    let stopped: Vec<_> = views.iter().filter_map(|view| view.as_ref().err()).collect();
    println!(
        "prove.c with the challenges held fixed: {} of {} runs finished",
        runs.len() - stopped.len(),
        runs.len()
    );
    let Ok(views) = <[sdk::View; 5]>::try_from(views.iter().flatten().cloned().collect::<Vec<_>>())
    else {
        println!("prove_run returned {stopped:?}");
        return false;
    };
    if let Some(directory) = calls {
        fs::create_dir_all(directory).expect("a directory");
        for (view, (key, set)) in views.iter().zip(runs) {
            let name = directory.join(format!("key{key}-seeds{set}.txt"));
            fs::write(name, view.calls.join("\n") + "\n").expect("the calls are written");
        }
    }
    // The view build's functions: each one's branches, the first in the code first. A function
    // is entered through its first branch. An inline function has a copy in each file.
    let mut functions = BTreeMap::<(String, usize), Vec<(usize, usize)>>::new();
    for branch in 0..views[0].stages[0].taken.len() {
        if let Some((name, start, offset)) = sdk::view_function(branch) {
            functions.entry((name, start)).or_default().push((offset, branch));
        }
    }
    functions.values_mut().for_each(|branches| branches.sort());
    let mut parted = Vec::new();
    let mut same = true;
    println!("{:<28} {:>19} {:>19}", "", "other secret seeds", "other spending keys");
    println!("{:<28} {:>9} {:>9} {:>9} {:>9}", "stage", "requests", "work", "requests", "work");
    for (stage, name) in STAGES.iter().enumerate() {
        let first = &views[0].stages[stage];
        let mut cells = Vec::new();
        // The functions that a run entered as often as the first run and in which it took a
        // branch more or less often: the runs part there. And the rest that differ, which may
        // only be called from those.
        let (mut branching, mut called) = (BTreeSet::new(), BTreeSet::new());
        for others in [&views[1..3], &views[3..5]] {
            let others = || others.iter().map(|view| &view.stages[stage]);
            let requests = others().all(|other| other.requests == first.requests);
            let work = others().all(|other| other.work == first.work);
            same &= requests && work;
            cells.extend([requests, work].map(|same| if same { "same" } else { "DIFFER" }));
            for other in others() {
                let differs = |&(_, branch): &(usize, usize)| first.taken[branch] != other.taken[branch];
                for ((name, _), branches) in &functions {
                    if branches.iter().any(differs) {
                        if differs(&branches[0]) { &mut called } else { &mut branching }.insert(name.as_str());
                    }
                }
            }
        }
        // For the directory: each branch that parts, and how often each run took it.
        for ((function, _), branches) in &functions {
            for &(offset, branch) in branches {
                let counts: Vec<u64> = views.iter().map(|view| view.stages[stage].taken[branch]).collect();
                if counts.iter().any(|&count| count != counts[0]) {
                    let entry = if offset == branches[0].0 { " (entry)" } else { "" };
                    parted.push(format!("{name}: {function}+{offset}{entry} {counts:?}"));
                }
            }
        }
        println!("{name:<28} {:>9} {:>9} {:>9} {:>9}", cells[0], cells[1], cells[2], cells[3]);
        let list = |names: BTreeSet<&str>| names.into_iter().collect::<Vec<_>>().join(", ");
        if !branching.is_empty() {
            println!("    branches taken more or less often in: {}", list(branching));
        } else if !called.is_empty() {
            println!("    entered more or less often: {}", list(called));
        }
    }
    // The records the host keeps, 16 bytes at a time. The calls, which are the same in every
    // run if the requests are, hold each record's stream and length.
    let windows: Vec<BTreeSet<&[u8]>> =
        views.iter().map(|view| view.proof.windows(16).collect()).collect();
    let proofs: Vec<&[u8]> = views.iter().map(|view| view.proof.as_slice()).collect();
    let (mut values, mut fixed, mut proved, mut lined) = (0, 0, 0, 0);
    let mut other = BTreeMap::<u32, usize>::new();
    for (record, (stream, first)) in views[0].records.iter().enumerate() {
        for word in 0..first.chunks(16).len() {
            let words: Vec<&[u8]> = views
                .iter()
                .filter_map(|view| view.records.get(record)?.1.chunks(16).nth(word))
                .collect();
            values += 1;
            if words.len() < views.len() {
                *other.entry(*stream).or_default() += 1;
            } else if words.iter().all(|bytes| *bytes == words[0]) {
                fixed += 1;
            } else if words.iter().zip(&windows).all(|(bytes, proof)| proof.contains(bytes)) {
                proved += 1;
            } else if follows_proof(&words, &proofs) {
                lined += 1;
            } else {
                *other.entry(*stream).or_default() += 1;
            }
        }
    }
    let others: usize = other.values().sum();
    let bad_tags: usize = views.iter().map(|view| view.bad_tags).sum();
    println!(
        "records the host keeps: {} in a run, of {values} values of 16 bytes: {fixed} the same in every run, {proved} in the run's own proof, {lined} in a straight line with 16 bytes of the proof, {others} other",
        views[0].records.len()
    );
    if others > 0 {
        println!("    the others, by host_data.h's stream: {other:?}");
    }
    println!("records' tags that are not the keyed hash of the record: {bad_tags}");
    if let Some(directory) = calls {
        fs::write(directory.join("branches.txt"), parted.join("\n") + "\n")
            .expect("the branches are written");
    }
    let different: BTreeSet<_> = views.iter().map(|view| &view.proof).collect();
    println!(
        "proofs: {} different ones in {} runs, of {} bytes",
        different.len(),
        views.len(),
        views[0].proof.len()
    );
    same && others == 0 && bad_tags == 0 && different.len() == views.len()
}

/// Checks the app's compiled prover, from the directory app/build.sh leaves it in, as
/// `check_view` checks the C: whether what its timing could follow is the same under other
/// secret seeds and other spending keys. Here that is every branch, condition, address and
/// division of the ARM code, in order. The challenges are the same in these runs and what the
/// proof announces is not, so an instruction that differs may follow either that or a secret.
///
/// Another run takes the real transcript, so its proof has to be the one the C gives on this
/// machine, and follows the secrets through the registers and the memory. It lists each
/// instruction whose branch, condition, address or division took a value that comes from a
/// secret, whether or not the runs showed it. One that differs above and is not listed follows
/// what the proof announces.
fn check_binary(directory: &Path, passes: u32) -> bool {
    let core = core_key();
    let steps = hinoki::STEPS.get().expect("the step stream");
    let addresses = core.binary_addresses();
    let app = arm::App::load(directory);
    let keys: Vec<_> = made_up().map(|(key, _, _)| key).take(3).collect();
    let (_, extra, message) = inputs(0);
    let run = |key: usize, set: u8| {
        let options = arm::Options { deaf: true, passes };
        arm::run::<false>(&app, keys[key], extra, message, &view_seeds(set), steps, &addresses, &options)
    };
    let (runs, real) = std::thread::scope(|scope| {
        let runs = VIEW_RUNS.map(|(key, set)| scope.spawn(move || run(key, set)));
        let options = arm::Options { deaf: false, passes };
        let real = arm::run::<true>(&app, keys[0], extra, message, &view_seeds(0), steps, &addresses, &options);
        (runs.map(|run| run.join().expect("the run ends")), real)
    });
    let mut same = true;
    let follows = |at: &usize| real.tainted.condition[*at] | real.tainted.address[*at] | real.tainted.division[*at] != 0;
    // The instructions that differ and only compute, under a condition: the choices the
    // compiler made of the C's masks. Listed by function, apart from what timing would show.
    let mut choices = BTreeMap::<String, BTreeSet<u32>>::new();
    println!("{:<28} {:>16} {:>19} {:>19}", "stage", "instructions", "other secret seeds", "other spending keys");
    for (stage, first) in runs[0].stages.iter().enumerate() {
        let mut differ = |others: &[arm::Run]| -> BTreeSet<usize> {
            let differs = |at: &usize| others.iter().any(|other| other.stages.get(stage).is_none_or(|other| other.seen[*at] != first.seen[*at]));
            let (computing, rest): (BTreeSet<usize>, _) = (0..first.seen.len()).filter(differs).partition(|at| app.computes(*at));
            for at in computing {
                let (function, offset, _) = app.place(at);
                choices.entry(function).or_default().insert(offset);
            }
            rest
        };
        let (seeds, keys) = (differ(&runs[1..3]), differ(&runs[3..5]));
        let word = |places: &BTreeSet<usize>| match (places.is_empty(), places.iter().any(&follows)) {
            (true, _) => "same",
            (_, false) => "as announced",
            _ => "DIFFER",
        };
        println!("{:<28} {:>16} {:>19} {:>19}", STAGES[stage], first.count, word(&seeds), word(&keys));
        for at in seeds.union(&keys) {
            let (function, offset, text) = app.place(*at);
            println!("    {function}+{offset:#x}: {text}");
        }
        same &= !seeds.union(&keys).any(&follows);
    }
    println!("conditional instructions that only compute, and that some runs skipped and others did not:");
    for (function, places) in &choices {
        println!("    {function}: {}", places.len());
    }
    let stopped: Vec<u32> = runs.iter().map(|run| run.stopped).collect();
    println!("prove_run returned {stopped:?}, and {} with the real transcript", real.stopped);
    let mut host = sdk::Host::new(steps, &addresses);
    let proof = sdk::app_prove(keys[0], extra, message, &view_seeds(0), &mut host).map(|(proof, _)| proof);
    let proved = proof.as_deref() == Some(&real.proof);
    println!(
        "the real transcript's proof: {} bytes, {} the C's on this machine",
        real.proof.len(),
        if proved { "the same as" } else { "NOT" }
    );
    println!("stack: {} bytes", real.stack);
    println!("calls of {}, by stage:", arm::HOOKS.map(|(name, _)| name).join(", "));
    for (name, calls) in STAGES.iter().zip(&real.calls) {
        println!("    {name:<28} {calls:?}");
    }
    for (name, list) in [
        ("branches and conditional accesses", &real.tainted.condition),
        ("addresses", &real.tainted.address),
        ("divisions", &real.tainted.division),
    ] {
        let places: Vec<_> = (0..list.len()).filter(|at| list[*at] != 0).collect();
        let (computing, places): (Vec<_>, Vec<_>) =
            places.into_iter().partition(|at| std::ptr::eq(list, &real.tainted.condition) && app.computes(*at));
        if !computing.is_empty() {
            println!("conditional instructions that only compute and follow a secret: {}", computing.len());
        }
        println!("{name} that take a value from a secret: {}", places.len());
        for at in places {
            let (function, offset, text) = app.place(at);
            println!("    {function}+{offset:#x}: {text} (stages {:#b})", list[at]);
        }
    }
    let products = real.tainted.product.iter().filter(|stages| **stages != 0).count();
    println!("multiplications that take one: {products}");
    same && proved
}

/// Whether 16 bytes of a record follow 16 bytes of the proof in a straight line: whether
/// there are a place in the proof and two values of the binary field, the same in every run,
/// such that the record's bytes are the first value times the proof's bytes there, plus the
/// second. The challenges give such values, and a verifier works the same record out.
/// `words` and `proofs` hold a run each, and the words are not all the same.
fn follows_proof(words: &[&[u8]], proofs: &[&[u8]]) -> bool {
    let value = |bytes: &[u8]| bytes.try_into().map(u128::from_le_bytes).ok();
    let Some(words) = words.iter().map(|bytes| value(bytes)).collect::<Option<Vec<_>>>() else {
        return false;
    };
    // A run whose word is not the first run's. The two give the line, and the rest have to
    // be on it: the words' differences are in the proof's differences' proportion.
    let Some(second) = (1..words.len()).find(|&run| words[run] != words[0]) else { return false };
    let length = proofs.iter().map(|proof| proof.len()).min().unwrap_or(0);
    (0..length.saturating_sub(15)).any(|place| {
        let step = |run: usize| {
            let at = |run: usize| value(&proofs[run][place..place + 16]).unwrap_or(0);
            at(0) ^ at(run)
        };
        step(second) != 0
            && (1..words.len()).all(|run| {
                sdk::field_product(words[0] ^ words[run], step(second))
                    == sdk::field_product(words[0] ^ words[second], step(run))
            })
    })
}

/// The app's opening_layout.h, from the prover's key.
fn opening_layout() -> String {
    let (levels, query_work) = core_key().opening_levels();
    let (trace, dual) = DeviceKey::trace_basis();
    let pair = |of: &dyn Fn(usize) -> usize| format!("{{{}, {}}}", of(0), of(1));
    // The app's opening stage is written for these shapes.
    let samples = levels[0].fold_samples[0];
    assert!(levels.iter().all(|level| level.fold_samples.iter().all(|&count| count == samples)));
    assert!(levels.iter().all(|level| level.positions == 8192 && level.binding_samples == 2));
    let words: Vec<String> = dual
        .iter()
        .map(|word| {
            let (lo, hi) = word.split_at(8);
            let word = |half: &[u8]| u64::from_le_bytes(half.try_into().expect("8 bytes"));
            format!("    {{0x{:016x}, 0x{:016x}}},", word(lo), word(hi))
        })
        .collect();
    format!(
        "\
// What the opening's last stages take from the commitment's policy, and the basis of the trace
// packing. `hinoki-probe opening` writes this from the prover's key.

#ifndef OPENING_LAYOUT_H
#define OPENING_LAYOUT_H

#include <stdint.h>

#include \"rt/gf.h\"

enum {{
  OPENING_QUERY_WORK = {query_work},  // The bits of work before a level's rows are picked.
  OPENING_TRACE_BIT = {},  // The lowest bit of the trace's mask.
  OPENING_FOLD_SAMPLES = {samples},  // The points every fold samples.
  OPENING_QUERIES_MOST = {},  // The most rows a level opens.
}};

// For each of the two levels: the rows it opens, and the bits of work before a fold's
// challenge and before a batch's.
static const uint8_t OPENING_QUERIES[2] = {};
static const uint8_t OPENING_FOLD_WORK[2] = {};
static const uint8_t OPENING_BATCH_WORK[2] = {};

// The dual of the basis of bits under the trace: the trace of a bit's word times a dual word
// is one where the two have the same place and zero elsewhere.
static const gf_t OPENING_DUAL[128] = {{
{}
}};

#endif
",
        trace.trailing_zeros(),
        levels[0].queries.max(levels[1].queries),
        pair(&|i| levels[i].queries),
        pair(&|i| levels[i].fold_work),
        pair(&|i| levels[i].batch_work),
        words.join("\n"),
    )
}

/// The app's commit_layout.h, from the prover's key.
fn commit_layout() -> String {
    let l = core_key().commit_layout();
    let runs = |runs: [(usize, usize); 2]| runs.map(|(a, b)| format!("{{{a}, {b}}}")).join(", ");
    let frame = l.frame.map(|byte| byte.to_string()).join(", ");
    format!(
        "\
// Where the message the prover commits to holds what, for the key switch statement.
// `hinoki-probe layout` writes this from the prover's key.

#ifndef COMMIT_LAYOUT_H
#define COMMIT_LAYOUT_H

#include <stdint.h>

enum {{
  COMMIT_DATA_WORDS = {},  // The words at the message's end that hold data.
  COMMIT_FINAL_LANES = {},  // The mixer's lanes.
  // Of the data's words:
  COMMIT_TAIL = {},  // the first the bridge pads,
  COMMIT_ROUNDS = {},  // the first that pads a round,
  COMMIT_ROUND_COUNT = {},  // and how many do,
  COMMIT_PALLAS = {},  // the first of a Pallas pad, which is two words,
  COMMIT_PALLAS_COUNT = {},  // and how many Pallas pads there are,
  COMMIT_MASKS = {},  // the first mask,
  COMMIT_MASK_COUNT = {},  // and how many masks there are.
  COMMIT_WORK_BYTES = {},  // The bytes of a nonce in the opening's streams.
}};

// The bytes that name the commitment's policy to a transcript.
static const uint8_t COMMIT_FRAME[6] = {{{frame}}};

// The runs of the Pallas pads, and of the masks, whose every third is the product of the two
// before it.
static const uint16_t COMMIT_PALLAS_TRIPLES[2][2] = {{{}}};
static const uint16_t COMMIT_MASK_TRIPLES[2][2] = {{{}}};

#endif
",
        l.data_words,
        l.final_lanes,
        l.tail,
        l.rounds,
        l.round_count,
        l.pallas,
        l.pallas_count,
        l.masks,
        l.mask_count,
        l.work_bytes,
        runs(l.pallas_triples),
        runs(l.mask_triples),
    )
}

/// Whether the app's commit_rows.c makes the prover's rows of the code from a made-up message,
/// taking the message's words out of order.
fn check_rows() -> bool {
    const WORDS: usize = 8192;
    let mut bytes = vec![0u8; WORDS * 16];
    blake3::Hasher::new().update(b"message words").finalize_xof().fill(&mut bytes);
    let message: Vec<[u8; 16]> = bytes.as_chunks().0.to_vec();
    // An odd step visits every word once.
    let order: Vec<usize> = (0..WORDS).map(|i| (i * 5003 + 17) % WORDS).collect();
    let positions: Vec<usize> = (0..WORDS).collect();
    let expected = core_key().code_rows(&message, &positions).expect("the code's rows");
    let made = sdk::app_code_rows(&message, &order, WORDS);
    let same = expected.chunks(16).zip(made.chunks(16)).filter(|(a, b)| a == b).count();
    println!("commit_rows.c: {same} of {WORDS} rows the same as the prover's");
    same == WORDS && made.len() == expected.len()
}

/// The bytes of each of the statement's four hash inputs, and of all of them.
const HASH_BYTES: [usize; 4] = [33, 33, 33, 165];
const INPUT_BYTES: usize = 264;
/// The bytes of a hash block, and the mixes that go through it.
const BLOCK_BYTES: usize = 128;
const MIXES: usize = 96;
/// The widths of the words of half a mix that hash_bits.c can write: the first addition's
/// second operand, its first, its sum with the two bits above, its carries, and the second
/// addition's carries.
const WIDTHS: [usize; 5] = [64, 64, 66, 63, 63];
/// Whether each of those words is among the bits of the word additions, as are a hash's
/// inputs, or among the rest, as is its digest.
const RESTS: [bool; 5] = [false, false, false, true, true];
/// The hash inputs that `sites` learns from. `witness` checks later ones.
const SAMPLES: u32 = 128;

/// Made-up hash inputs, from a counter. Every bit varies, as the circuit allows, where a
/// spending key's inputs repeat their domain bytes.
fn hash_input(i: u32) -> [u8; INPUT_BYTES] {
    let mut input = [0; INPUT_BYTES];
    blake3::Hasher::new().update(b"hash input").update(&i.to_le_bytes()).finalize_xof().fill(&mut input);
    input
}

/// The statement's key as the prover core reads it, with the step stream its walks read.
fn core_key() -> DeviceKey {
    let key = device_key();
    hinoki::STEPS.get_or_init(|| key.expand_schedule(FRAMES));
    key
}

/// The prover's bits for the hashes of `input`, each with its address, in the circuit's order.
fn prover_hash_bits(key: &DeviceKey, input: &[u8; INPUT_BYTES]) -> Vec<(usize, bool)> {
    let bits: Vec<bool> =
        input.iter().flat_map(|byte| (0..8).map(move |bit| byte >> bit & 1 != 0)).collect();
    key.binary_witness(&bits).expect("the circuit's bits")
}

/// The app's cell_steps.h: the witness program of the key, as cell_bits.c follows it.
///
/// A view is left out, because its bits are written by the step it looks at. A value is kept
/// only if a later one reads it, and is then named by how many values were kept since.
fn cell_steps() -> String {
    use plonk::hinoki::WitnessStepKind as Kind;
    const WIDTHS: [usize; 4] = [1, 4, 64, 255];
    let steps = core_key().witness_steps();
    // Where each public value is among those witness.c writes: the instance's columns one
    // after the other.
    let (key, extra, message) = inputs(0x17);
    let (instance, _, _) = tape(&sdk::app_witness(key, extra, message, false));
    let column_start =
        |column: usize| instance[..column].iter().map(Vec::len).sum::<usize>();

    let terms_of = |kind: &Kind| -> Vec<usize> {
        let Kind::Evaluate { linear, products, .. } = kind else { return Vec::new() };
        let products = products.iter().flat_map(|(_, sums)| sums.iter().flatten());
        linear.iter().chain(products).map(|&(step, _)| step).collect()
    };
    let mut read_later = vec![false; steps.len()];
    for step in steps.iter().flat_map(|step| terms_of(&step.kind)) {
        read_later[step] = true;
    }

    let (one, minus_one) = (Base::one().to_repr(), (-Base::one()).to_repr());
    let mut weights = Vec::<[u8; 32]>::new();
    let mut entry = |value: &[u8; 32]| -> u8 {
        weights.iter().position(|known| known == value).unwrap_or_else(|| {
            weights.push(*value);
            weights.len() - 1
        }) as u8
    };
    let (mut program, mut shapes) = (Vec::<u8>::new(), Vec::<Vec<u8>>::new());
    // The address after the last bits, the count byte and head of a run of cells that can
    // grow, how many values are kept and which each step's is, and the furthest one read.
    let (mut address, mut run) = (usize::MAX, None::<(usize, u8)>);
    let (mut kept, mut kept_as, mut furthest) = (0usize, vec![0usize; steps.len()], 0usize);
    for (i, step) in steps.iter().enumerate() {
        if matches!(step.kind, Kind::View) {
            continue;
        }
        if step.bit != address {
            assert!(step.bit < 1 << 24, "an address past three bytes");
            program.extend([0, step.bit as u8, (step.bit >> 8) as u8, (step.bit >> 16) as u8]);
            (address, run) = (step.bit, None);
        }
        let keep = u8::from(read_later[i]);
        match &step.kind {
            Kind::Read => {
                let width = WIDTHS.iter().position(|&width| width == step.width);
                let head = 1 << 6 | keep << 2 | width.expect("a cell of another width") as u8;
                match run {
                    Some((count, same)) if same == head && program[count] < 255 => {
                        program[count] += 1;
                    }
                    _ => {
                        program.extend([head, 1]);
                        run = Some((program.len() - 1, head));
                    }
                }
            }
            Kind::Public { column, row } => {
                let index = column_start(*column) + row;
                assert!(step.width == 64 && keep == 0 && index < 64, "a public value's form");
                program.push(2 << 6 | index as u8);
                run = None;
            }
            Kind::Evaluate { constant, linear, products } => {
                assert_eq!(step.width, 255, "a worked-out value's width");
                let zero = *constant == Base::zero().to_repr();
                let mut shape = vec![if zero { 0 } else { 1 + entry(constant) }];
                let mut weight = |weight: &[u8; 32]| match weight {
                    weight if *weight == one => 0,
                    weight if *weight == minus_one => 1,
                    weight => 2 + entry(weight),
                };
                let of_products: Vec<u8> = products.iter().map(|(value, _)| weight(value)).collect();
                let mut sum = |shape: &mut Vec<u8>, terms: &[(usize, [u8; 32])]| {
                    shape.push(terms.len() as u8);
                    shape.extend(terms.iter().map(|(_, value)| weight(value)));
                };
                sum(&mut shape, linear);
                shape.push(products.len() as u8);
                for ((_, sums), weight) in products.iter().zip(of_products) {
                    shape.extend([weight, sums.len() as u8]);
                    sums.iter().for_each(|terms| sum(&mut shape, terms));
                }
                let index = shapes.iter().position(|known| known == &shape).unwrap_or_else(|| {
                    shapes.push(shape);
                    shapes.len() - 1
                });
                assert!(index < 32, "more shapes than a step's byte names");
                program.push(3 << 6 | keep << 5 | index as u8);
                for term in terms_of(&step.kind) {
                    furthest = furthest.max(kept - kept_as[term]);
                    program.push((kept - kept_as[term]) as u8);
                }
                run = None;
            }
            Kind::View | Kind::Other => panic!("a step cell_bits.c has no rule for"),
        }
        address += step.width;
        if read_later[i] {
            kept += 1;
            kept_as[i] = kept;
        }
    }
    assert!(furthest < 256 && !weights.is_empty(), "the table's form");

    let row = |values: &[String]| format!("    {},\n", values.join(", "));
    let bytes = |out: &mut String, bytes: &[u8]| {
        for bytes in bytes.chunks(24) {
            *out += &row(&bytes.iter().map(u8::to_string).collect::<Vec<_>>());
        }
    };
    let mut out = String::from("// Written by hinoki-probe steps. See cell_bits.h.\n");
    out += &format!("enum {{ CELL_STEPS_KEPT = {} }};\n", furthest + 1);
    out += "_Static_assert(CELL_STEPS_KEPT <= CELL_BITS_KEPT, \"cell_bits.h keeps too few values\");\n";
    out += "static const uint8_t CELL_PROGRAM[] = {\n";
    bytes(&mut out, &program);
    out += "};\nstatic const uint8_t CELL_SHAPES[] = {\n";
    shapes.iter().for_each(|shape| bytes(&mut out, shape));
    out += "};\nstatic const uint8_t CELL_SHAPE_AT[] = {\n";
    let starts: Vec<u8> = shapes
        .iter()
        .scan(0, |at, shape| Some(std::mem::replace(at, *at + shape.len()) as u8))
        .collect();
    bytes(&mut out, &starts);
    out += "};\nstatic const uint64_t CELL_WEIGHTS[][4] = {\n";
    for weight in &weights {
        let words = weight.as_chunks::<8>().0.iter().map(|word| u64::from_le_bytes(*word));
        out += &row(&[format!("{{{}}}", words.map(|word| format!("{word:#018x}")).collect::<Vec<_>>().join(", "))]);
    }
    out += "};\n";
    out
}

/// Checks the app's hash bits against the prover's, bit and address, for `count` hash inputs.
fn check_hash_bits(count: u32) -> bool {
    let key = core_key();
    let good = (SAMPLES..SAMPLES + count)
        .filter(|&i| {
            let input = hash_input(i);
            let mut expected = prover_hash_bits(&key, &input);
            // SAFETY: the app's table is constant.
            let mut made = sdk::app_hash_bits(unsafe { &sdk::HASH_SITES }, &input);
            expected.sort_unstable();
            made.sort_unstable();
            made == expected
        })
        .count();
    println!("hash_bits.c: {good} of {count} the same as the prover's");
    good == count as usize
}

/// The app's hash_sites.h: which bits of the words hash_bits.c works out are in the witness.
///
/// The circuit commits a bit of a word only where it is neither a constant nor already
/// committed, which follows from the hashes' constants and input lengths. This has hash_bits.c
/// write every bit of every word for `SAMPLES` inputs, and keeps the bits that are the
/// circuit's next one on all of them and in the same run of addresses.
fn hash_sites() -> String {
    let key = core_key();
    let blocks: usize = HASH_BYTES.iter().map(|bytes| bytes.div_ceil(BLOCK_BYTES)).sum();
    let (masks, kinds) = ([0u64, !0, !0 >> 1], [[1u8, 1, 1, 2, 2, 1, 1, 1, 2, 2]]);
    let mixes = vec![0u8; blocks * MIXES];
    let every = sdk::HashSites {
        start: [0; 2],
        masks: masks.as_ptr(),
        kinds: kinds.as_ptr(),
        mixes: mixes.as_ptr(),
    };
    // A bit's values over the samples, for the circuit's bits and for the app's.
    let (mut circuit, mut app, mut addresses) = (Vec::new(), Vec::new(), Vec::new());
    for sample in 0..SAMPLES {
        let input = hash_input(sample);
        let expected = prover_hash_bits(&key, &input);
        let made = sdk::app_hash_bits(&every, &input);
        circuit.resize(expected.len(), 0u128);
        app.resize(made.len(), 0u128);
        addresses = expected.iter().map(|&(address, _)| address).collect();
        for (values, (_, bit)) in circuit.iter_mut().zip(expected) {
            *values |= u128::from(bit) << sample;
        }
        for (values, (_, bit)) in app.iter_mut().zip(made) {
            *values |= u128::from(bit) << sample;
        }
    }
    // The next bit of the circuit and of the app, the first address of each run, and the next
    // address of the word additions' run. A bit with another address is in the rest.
    let (mut slot, mut bit) = (0, 0);
    let mut start = [None; 2];
    let mut next_word = addresses[0];
    // Which of the app's next `width` bits are the circuit's, as a mask and a count. The circuit
    // folds a word of constants away, so none of its bits is one of those, whatever bits of the
    // circuit's happen to be as constant on the samples.
    let mut take = |width: usize, rest: bool| -> (u128, usize) {
        let (mut mask, before) = (0, slot);
        let constant = app[bit..bit + width].iter().all(|&values| values == 0 || values == !0);
        for i in 0..width {
            let found = !constant && circuit.get(slot) == Some(&app[bit]);
            if found && (addresses[slot] != next_word) == rest {
                mask |= 1u128.checked_shl(i as u32).unwrap_or(0);
                start[usize::from(rest)].get_or_insert(addresses[slot]);
                next_word += usize::from(!rest);
                slot += 1;
            }
            bit += 1;
        }
        (mask, slot - before)
    };
    let (mut masks, mut kinds, mut mixes) = (vec![0u64], Vec::<[u8; 10]>::new(), Vec::new());
    for bytes in HASH_BYTES {
        assert_eq!(take(bytes * 8, false).1, bytes * 8, "an input bit");
        for _ in 0..bytes.div_ceil(BLOCK_BYTES) * MIXES {
            let mut kind = [0; 10];
            for (word, index) in kind.iter_mut().enumerate() {
                let (width, rest) = (WIDTHS[word % 5], RESTS[word % 5]);
                let (mask, _) = take(width, rest);
                // hash_bits.c writes a sum whole or not at all.
                assert!(width != 66 || mask == 0 || mask == (1 << 66) - 1, "part of a sum");
                let mask = mask as u64;
                *index = masks.iter().position(|&known| known == mask).unwrap_or_else(|| {
                    masks.push(mask);
                    masks.len() - 1
                }) as u8;
            }
            mixes.push(kinds.iter().position(|known| known == &kind).unwrap_or_else(|| {
                kinds.push(kind);
                kinds.len() - 1
            }) as u8);
        }
        assert_eq!(take(512, true).1, 512, "a digest bit");
    }
    assert_eq!(slot, circuit.len(), "the circuit has bits hash_bits.c does not write");
    assert!(masks.len() <= 256 && kinds.len() <= 256, "an index does not fit a byte");

    let row = |values: &[String]| format!("    {},\n", values.join(", "));
    let mut out = String::from("// Written by hinoki-probe sites. See hash_bits.h.\n");
    out += "static const uint64_t SITE_MASKS[] = {\n";
    for masks in masks.chunks(4) {
        out += &row(&masks.iter().map(|mask| format!("{mask:#018x}")).collect::<Vec<_>>());
    }
    out += "};\nstatic const uint8_t SITE_KINDS[][HASH_BITS_WORDS] = {\n";
    for kind in &kinds {
        out += &row(&[format!("{{{}}}", kind.map(|index| index.to_string()).join(", "))]);
    }
    out += "};\nstatic const uint8_t SITE_MIXES[] = {\n";
    for mixes in mixes.chunks(24) {
        out += &row(&mixes.iter().map(u8::to_string).collect::<Vec<_>>());
    }
    let start = start.map(|address| address.expect("a bit in each run"));
    out += &format!(
        "}};\nconst hash_sites_t HASH_SITES = {{{{{}, {}}}, SITE_MASKS, SITE_KINDS, SITE_MIXES}};\n",
        start[0], start[1]
    );
    out
}

/// Whether the product gates hash_bits.c works out for `count` hash inputs are the circuit's:
/// each gate's number and its two operands, in the gates' order.
fn check_products(count: u32) -> bool {
    let key = core_key();
    let good = (SAMPLES..SAMPLES + count)
        .filter(|&i| {
            let input = hash_input(i);
            let bits: Vec<bool> =
                input.iter().flat_map(|byte| (0..8).map(move |bit| byte >> bit & 1 != 0)).collect();
            let expected = key.binary_products(&bits).expect("the circuit's products");
            let made: Vec<(usize, [bool; 2])> = sdk::app_hash_products(&input)
                .into_iter()
                .flat_map(|(gate, left, right, mask)| {
                    (0..64).filter(move |i| mask >> i & 1 != 0).enumerate().map(move |(n, i)| {
                        (gate as usize + n, [left >> i & 1 != 0, right >> i & 1 != 0])
                    })
                })
                .collect();
            made == expected
        })
        .count();
    println!("hash_bits.c: {good} of {count} with the circuit's product gates");
    // The bits come in the order of the circuit's slots, which the opening's weights follow.
    let order: Vec<u32> = sdk::app_hash_bits(unsafe { &sdk::HASH_SITES }, &hash_input(SAMPLES))
        .into_iter()
        .map(|(address, _)| address as u32)
        .collect();
    let slots = order == key.binary_addresses();
    println!("hash_bits.c: bits {}in the order of the circuit's slots", if slots { "" } else { "NOT " });
    good == count as usize && slots
}

/// The app's bindings.h: the equalities that tie the hash circuit's bits to the rest of the
/// witness, as runs. A run's equalities are the same width, their slots follow each other, and
/// their cells are a fixed step apart.
fn bindings() -> String {
    // A run: its first slot's address, its first cell's address or its constant, the step from
    // one cell to the next, the width, and how many equalities it has.
    let mut runs: Vec<(usize, Result<usize, u8>, isize, usize, usize)> = Vec::new();
    for (_, address, width, bits) in core_key().binary_bindings() {
        let bound = match bits {
            Ok((bit, cell)) => {
                assert_eq!(cell, width, "a cell as wide as its slots");
                Ok(bit)
            }
            Err(value) => {
                assert!(width <= 8 && value[1..].iter().all(|&byte| byte == 0), "a small constant");
                Err(value[0])
            }
        };
        if let Some((first, start, step, run_width, count)) = runs.last_mut() {
            if let (Ok(start), Ok(bit)) = (*start, bound) {
                let next = bit as isize - start as isize;
                let fits = if *count == 1 {
                    next.unsigned_abs() == width
                } else {
                    next == *step * *count as isize
                };
                if *run_width == width && *first + *count * width == address && fits && *count < 255 {
                    *step = next / *count as isize;
                    *count += 1;
                    continue;
                }
            }
        }
        runs.push((address, bound, 0, width, 1));
    }
    let mut out = String::from(
        "// The equalities that tie the hash circuit's bits to the rest of the witness, as runs.\n\
         // `hinoki-probe bindings` writes this from the prover's key.\n\n\
         #ifndef BINDINGS_H\n#define BINDINGS_H\n\n#include <stdint.h>\n\n\
         // A run of equalities, each of `width` bits: their slots follow each other from address\n\
         // `slots`, and their cells are `step` bits apart from address `cells`. A run with no\n\
         // step and one equality whose `constant` is set ties its slots to the bits of `cells`.\n\
         typedef struct {\n  uint32_t slots;\n  uint32_t cells;\n  int8_t step;\n  uint8_t width;\n  \
         uint8_t count;\n  uint8_t constant;\n} binding_run_t;\n\n",
    );
    let bits: usize = runs.iter().map(|run| run.3 * run.4).sum();
    out += &format!("enum {{\n  BINDING_RUNS = {},\n  BINDING_BITS = {bits},\n}};\n\n", runs.len());
    out += "static const binding_run_t BINDINGS[BINDING_RUNS] = {\n";
    for (slots, bound, step, width, count) in runs {
        let (cells, constant) = match bound {
            Ok(bit) => (bit, 0),
            Err(value) => (value as usize, 1),
        };
        assert!((-128..128).contains(&step) && count < 256);
        out += &format!("  {{{slots}, {cells}, {step}, {width}, {count}, {constant}}},\n");
    }
    out + "};\n\n#endif\n"
}

/// The app's schedule.h: the hash circuit's counts, and where its slots are in the packed
/// witness. The word additions' slots follow each other, and so do the rest.
fn schedule() -> String {
    let key = core_key();
    let [gates, products, derived] = key.binary_counts().expect("a compact schedule");
    let addresses = key.binary_addresses();
    let rest = 1 << 18;
    let words = addresses.iter().filter(|&&address| address < rest);
    let (first, words_end) = (words.clone().min().expect("slots"), words.max().expect("slots") + 1);
    let end = addresses.iter().max().expect("slots") + 1;
    let runs = (words_end - first + end - rest) as usize;
    assert_eq!(runs, addresses.len(), "two runs of slots");
    format!(
        "// The hash circuit's schedule: its counts, and where its slots are in the packed witness.\n\
         // `hinoki-probe schedule` writes this.\n\n\
         #ifndef SCHEDULE_H\n#define SCHEDULE_H\n\n\
         enum {{\n  \
         STEPS_LENGTH = {},  // The schedule's bytes.\n  \
         STEPS_GATES = {gates},\n  \
         STEPS_PRODUCTS = {products},\n  \
         STEPS_DERIVED = {derived},\n  \
         STEPS_SLOTS = {},\n  \
         // The slots' addresses: the word additions' follow each other, and so do the rest.\n  \
         PROJECT_FIRST = {first},\n  \
         PROJECT_WORDS_END = {words_end},\n  \
         PROJECT_REST = {rest},\n  \
         PROJECT_END = {end},\n\
         }};\n\n#endif\n",
        hinoki::STEPS.get().expect("the step stream").len(),
        addresses.len(),
    )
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
            let witness = sdk::app_witness(sk, extra, message, false).concat();
            println!(
                "key {} bytes, frames {} bytes, steps {} bytes, witness {} bytes",
                key.len(),
                FRAMES.len(),
                steps.len(),
                witness.len()
            );
            fs::create_dir_all(directory).expect("the directory");
            // Where each slot's weight goes in what a host serves the staged prover: see
            // host/stages.py.
            let addresses: Vec<u8> =
                core_key().binary_addresses().into_iter().flat_map(u32::to_le_bytes).collect();
            for (name, bytes) in
                [("key", key), ("steps", steps), ("witness", witness), ("addresses", addresses)]
            {
                fs::write(directory.join(format!("binding_{name}.bin")), bytes).expect("a file");
            }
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
            ExitCode::from(u8::from(
                !(check_witnesses(count) & check_hash_bits(count) & check_products(count.min(64))),
            ))
        }
        Some("bonsai") => {
            ExitCode::from(u8::from(!check_bonsai(args[2].parse().expect("a count"))))
        }
        Some("steps") => {
            print!("{}", cell_steps());
            ExitCode::SUCCESS
        }
        Some("schedule") => {
            print!("{}", schedule());
            ExitCode::SUCCESS
        }
        Some("pin") => {
            core_key();
            let hash = sdk::app_steps_hash(hinoki::STEPS.get().expect("the step stream"));
            let bytes: Vec<String> = hash.iter().map(|byte| format!("0x{byte:02x}")).collect();
            print!(
                "// The hash steps.c takes of the hash circuit's schedule. `hinoki-probe pin` writes this.\n\n\
                 #ifndef STEPS_PIN_H\n#define STEPS_PIN_H\n\n#include <stdint.h>\n\n\
                 static const uint8_t STEPS_PIN[32] = {{\n    {},\n    {},\n}};\n\n#endif\n",
                bytes[..16].join(", "),
                bytes[16..].join(", "),
            );
            ExitCode::SUCCESS
        }
        Some("bindings") => {
            print!("{}", bindings());
            ExitCode::SUCCESS
        }
        Some("sites") => {
            print!("{}", hash_sites());
            ExitCode::SUCCESS
        }
        Some("opening") => {
            print!("{}", opening_layout());
            ExitCode::SUCCESS
        }
        Some("rows") => ExitCode::from(u8::from(!check_rows())),
        Some("commit") => {
            let count = args.get(2).map_or(1, |count| count.parse().expect("a count"));
            ExitCode::from(u8::from(!check_commit(count)))
        }
        Some("layout") => {
            print!("{}", commit_layout());
            ExitCode::SUCCESS
        }
        Some("view") => ExitCode::from(u8::from(!check_view(args.get(2).map(Path::new)))),
        Some("glitch") => ExitCode::from(u8::from(!check_glitches())),
        Some("binary") if args.len() > 2 => {
            let passes = args.get(3).map_or(u32::MAX, |passes| passes.parse().expect("a number of passes"));
            ExitCode::from(u8::from(!check_binary(Path::new(&args[2]), passes)))
        }
        Some("stages") => {
            let count = args.get(2).map_or(1, |count| count.parse().expect("a count"));
            if check_stages(count) { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Some(check @ ("same" | "upstream")) => {
            let count = args.get(2).map_or(1, |count| count.parse().expect("a count"));
            let jobs = args.get(3).map_or(1, |jobs| jobs.parse().expect("a count of processes"));
            let upstream = check == "upstream";
            let seeds = !upstream || check_seeds();
            ExitCode::from(u8::from(!(check_same_all(count, jobs, upstream) && seeds)))
        }
        Some(part @ ("same-part" | "upstream-part")) => {
            let number = |i: usize| args[i].parse().expect("a number");
            let edges = args.get(4).is_some_and(|edges| edges == "edges");
            ExitCode::from(u8::from(!check_same(number(2), number(3), edges, part == "upstream-part")))
        }
        Some("hostile") => {
            let jobs = args.get(2).map_or(1, |jobs| jobs.parse().expect("a count of processes"));
            ExitCode::from(u8::from(!check_hostile_all(jobs)))
        }
        Some("hostile-part") => {
            let number = |i: usize| args[i].parse().expect("a number");
            ExitCode::from(u8::from(!check_hostile(number(2), number(3))))
        }
        Some("program") => {
            print!("{}", gates::gate_program(&core_key()));
            ExitCode::SUCCESS
        }
        Some("gates") => {
            let (key, extra, message) = made_up();
            let (instance, _, _) = tape(&sdk::app_witness(key, extra, message, false));
            let columns: Vec<usize> = instance.iter().map(Vec::len).collect();
            print!("{}", gates::gate_steps(&core_key(), &columns));
            ExitCode::SUCCESS
        }
        Some("cells") => {
            for (column, row) in device_key().advice_cells() {
                println!("{column} {row}");
            }
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: hinoki-probe export <directory> [key byte]");
            eprintln!("       hinoki-probe verify <proof> [key byte]");
            eprintln!("       hinoki-probe witness <count>");
            eprintln!("       hinoki-probe rows");
            eprintln!("       hinoki-probe cells");
            eprintln!("       hinoki-probe sites");
            eprintln!("       hinoki-probe steps");
            eprintln!("       hinoki-probe gates");
            eprintln!("       hinoki-probe program");
            eprintln!("       hinoki-probe stages [count]");
            eprintln!("       hinoki-probe view [directory]");
            eprintln!("       hinoki-probe same [count] [processes]");
            eprintln!("       hinoki-probe upstream [count] [processes]");
            eprintln!("       hinoki-probe hostile [processes]");
            eprintln!("       hinoki-probe glitch");
            eprintln!("       hinoki-probe binary <app build directory> [passes]");
            eprintln!("       hinoki-probe bonsai <count>");
            ExitCode::from(2)
        }
    }
}
