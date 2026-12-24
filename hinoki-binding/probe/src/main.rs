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
//! checks that what the app's prove.c shows its host does not follow its secrets. `bonsai` checks
//! the Bonsai public key the app's bonsai.c works out against the Zcash app's code for that many
//! spending keys.
//!
//! The statement is orchard's key switch authorization. The spending key is the key byte
//! repeated, 0x17 unless given.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::Path,
    process::ExitCode,
    sync::atomic::Ordering,
};

use ff::PrimeField;
use orchard::circuit::{
    KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor, KeySwitchAuthKey, KeySwitchAuthProof,
};
use orchard::hardware_wallet::device::{FRAMES, KEY};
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
    // commit_message.h's seeds, with the mixer's fourth, then prove.h's three.
    let seeds = |set: u8| -> [[u8; 32]; 9] {
        let seed = |i| *blake3::Hasher::new().update(b"a view seed").update(&[set, i as u8]).finalize().as_bytes();
        let mut seeds: [[u8; 32]; 9] = core::array::from_fn(seed);
        seeds[3] = [0x3c; 32];
        seeds
    };
    // The key and the seeds of each run: the first, two with other seeds, two with other keys.
    // One at a time: the app's witness keeps its state in a static.
    let runs = [(0, 0), (0, 1), (0, 2), (1, 0), (2, 0)];
    let run = |(key, set): (usize, u8)| {
        sdk::app_view(keys[key], extra, message, &seeds(set), steps, &addresses)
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
        Some("stages") => {
            let count = args.get(2).map_or(1, |count| count.parse().expect("a count"));
            if check_stages(count) { ExitCode::SUCCESS } else { ExitCode::FAILURE }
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
            eprintln!("       hinoki-probe bonsai <count>");
            ExitCode::from(2)
        }
    }
}
