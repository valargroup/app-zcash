//! Whole proofs of the app's C against those of halo2's own device prover, byte for byte.

use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicU64, Ordering},
};

use ff::PrimeField;
use orchard::circuit::{KeyCommitmentExtra, KeySwitchAuthKey, KeySwitchAuthProof};
use orchard::hardware_wallet::device::{Device, KeySwitchDeviceKey, KEY};
use orchard::keys::SpendingKey;
use pasta_curves::pallas::Base;

use crate::{
    commitment, core_key, fan_out,
    host::Host,
    inputs, made, made_up,
    runs::{app_prove, app_seeds},
    trapdoor,
    witness::{app_witness, tape},
    EXTRA, STEPS,
};

/// How many seeds halo2's prover has drawn.
static DRAWN: AtomicU64 = AtomicU64::new(0);

/// Seed `index` of those the prover draws here, made up so that a check can give the
/// app's code the same ones.
fn seed(index: u64) -> [u8; 32] {
    made(b"a seed", &index.to_le_bytes())
}

/// Fills `bytes` with the next seed.
fn fill_random(bytes: &mut [u8]) -> bool {
    bytes.copy_from_slice(&seed(DRAWN.fetch_add(1, Ordering::Relaxed)));
    true
}

/// The personalization of the prover's labeled hashes, as its suite.rs has it.
const SUITE: &[u8; 8] = b"HinokiS1";

/// The prover's hash for the inputs that `label` names, as its `suite::domain`.
fn suite_domain(label: &str) -> blake2s_simd::State {
    let mut state = blake2s_simd::Params::new().personal(SUITE).to_state();
    state.update(&(label.len() as u64).to_le_bytes()).update(label.as_bytes());
    state
}

/// The proof that halo2's own device prover writes for a key, as orchard ships it and with
/// none of the core's changes, and the seeds it made of the six it drew, in prove.h's order.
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
) -> (Vec<u8>, [[u8; 32]; 6]) {
    let device = Device { fill_random: fill_random, image_cache_buffers: |_| Vec::new() };
    let upstream = KeySwitchDeviceKey::decode(KEY).expect("orchard's device key");
    let sk = SpendingKey::from_bytes(key).expect("a valid spending key");
    let extra = KeyCommitmentExtra::from_bytes(extra);
    let drawn = DRAWN.load(Ordering::Relaxed);
    let witness = upstream.synthesize(&sk, &extra, &trapdoor(&sk, &extra), &message).expect("a witness");
    let proof = witness.prove(&upstream, device).expect("a proof");
    // commit_message.h's five and one for the second tree's salts.
    assert_eq!(DRAWN.load(Ordering::Relaxed), drawn + 6, "one chance in 2^52");

    // halo2 keeps its advice in the cells' order, a column after the other.
    let mut order: Vec<usize> = (0..cells.len()).collect();
    order.sort_by_key(|&i| cells[i]);
    let advice: Vec<Base> = order.into_iter().map(|i| tape[i]).collect();
    let mut hasher = suite_domain("zcash/halo2-hinoki/device-seed/v1");
    hasher.update(&digest);
    hasher.update(&(instance.len() as u64).to_le_bytes());
    for column in instance.iter().map(Vec::as_slice).chain([advice.as_slice()]) {
        hasher.update(&(column.len() as u64).to_le_bytes());
        for value in column {
            hasher.update(value.to_repr().as_ref());
        }
    }
    for &bit in bits {
        hasher.update(&[u8::from(bit)]);
    }
    let seed_key = hasher.finalize();
    let seeds = core::array::from_fn(|i| {
        let mut hasher = blake2s_simd::Params::new().key(seed_key.as_bytes()).personal(SUITE).to_state();
        *hasher.update(&(i as u64).to_le_bytes()).update(&seed(drawn + i as u64)).finalize().as_array()
    });
    (proof, seeds)
}

/// Whether prove.c writes the proof of halo2's own device prover, byte for byte, for the
/// made-up keys `first` to `first + count`, each from the seeds that prover made, which differ
/// for every key. With `edges`, for keys, extras and messages of all zeros and all ones
/// as well. Prints a line for each proof that differs, then the count of those that are the
/// same.
pub fn check_same(first: u32, count: u32, edges: bool) -> bool {
    let phone = KeySwitchAuthKey::new().expect("the statement's key");
    let core = core_key();
    let steps = STEPS.get().expect("the step stream");
    let addresses = core.binary_addresses();
    let (digest, cells) = (core.key_digest(), core.advice_cells());
    let named = |i: u32| (format!("key {i}"), made_up().nth(i as usize).expect("a key"));
    let mut inputs: Vec<_> = (first..first + count).map(named).collect();
    if edges {
        for key in [0x00, 0xff, 0x01, 0x80] {
            for (extra, message) in [(0x00, 0x00), (0xff, 0xff), (0x00, 0xff)] {
                let name = format!("key of {key:#04x}, extra of {extra:#04x}, message of {message:#04x}");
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
        DRAWN.store(drawn, Ordering::Relaxed);
        let (instance, bits, tape) = tape(&app_witness(key, extra, message));
        // prove.h's eight. The point of the app's own check and the key of its tags are not
        // a prover's, and neither shows in the proof.
        let own = |i: usize| seed(drawn + [16, 17][i - 6]);
        let (proof, made) = upstream_proof(digest, &cells, (key, extra, message), (&instance, &bits, &tape));
        let seeds = core::array::from_fn(|i| if i < 6 { made[i] } else { own(i) });
        let accepted = phone.verify(&commitment(key, extra), &message, &KeySwitchAuthProof::from_bytes(proof.clone()));
        let mut host = Host::new(steps, &addresses);
        let made = app_prove(key, extra, message, &seeds, &mut host);
        if accepted && made.as_ref() == Some(&proof) {
            same += 1;
        } else {
            let made = made.map_or("stopped".into(), |made| format!("wrote {} other bytes", made.len()));
            println!(
                "FAILED: {name}: the prover's proof is {}accepted, and prove.c {made}",
                if accepted { "" } else { "not " }
            );
        }
    }
    println!("same {same} {total}");
    same == total
}

/// Whether prove.c's `prove_seeds` hashes as prove.h says, on a generator that gives the same
/// 32 bytes every time: the mixer's seed is as drawn, and each other seed is the hash of its
/// number and its draw under a key derived from the input. All eight then differ, and the
/// secret ones differ again for another key.
pub fn check_seeds() -> bool {
    let drawn = [seed(0); 8];
    let seeds = |byte: u8| {
        let (key, extra, message) = inputs(byte);
        let mut hasher = suite_domain("zcash/ledger-hinoki/device-seed/v1");
        let hash_key = hasher.update(&key).update(&extra).update(&message).finalize();
        let hashed = |number: u64| {
            let mut hasher = blake2s_simd::Params::new().key(hash_key.as_bytes()).to_state();
            *hasher.update(&number.to_le_bytes()).update(&drawn[0]).finalize().as_array()
        };
        let expected = [hashed(0), hashed(1), hashed(2), drawn[3], hashed(3), hashed(4), hashed(5), hashed(6)];
        (app_seeds(key, extra, message, &drawn), expected)
    };
    let ((one, expected), (other, _)) = (seeds(0x17), seeds(0x18));
    let distinct: BTreeSet<_> = one.iter().chain(&other).collect();
    // The two keys share the mixer's seed alone.
    let good = one == expected && distinct.len() == 15;
    println!(
        "prove_seeds on a generator that repeats itself: {}",
        if good { "each secret seed its own hash, the mixer's as drawn" } else { "FAILED" }
    );
    good
}

/// `check_same` for `count` keys in `jobs` processes, the edges in the first.
pub fn check_same_all(count: u32, jobs: usize) -> bool {
    let share = count.div_ceil(jobs as u32);
    let outputs = fan_out(jobs, |job| {
        let first = (job as u32 * share).min(count);
        let edges = if job == 0 { "edges" } else { "" };
        ["same-part".into(), first.to_string(), share.min(count - first).to_string(), edges.into()].into()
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
    println!("prove.c against halo2's own device prover, each key with its own seeds: {same} of {total} proofs the same bytes, and accepted");
    !failed && same == total && total >= count
}
