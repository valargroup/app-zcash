//! What leaves the app: to a host that lies, after a glitch, and under other secrets.

use std::collections::{BTreeMap, BTreeSet};

use orchard::circuit::{KeySwitchAuthKey, KeySwitchAuthProof};

use crate::{
    commitment, core_key, fan_out,
    host::Host,
    inputs, made, made_up,
    runs::{app_hostile, app_run, app_view, Sent, Told, Twist, View},
    STEPS,
};

/// host_data.h's streams.
const STREAMS: [&str; 8] = [
    "schedule",
    "derived weights",
    "slot weights",
    "round records",
    "layer records",
    "mask records",
    "sibling records",
    "opened row records",
];

/// Up to ten places among `count`: the first two, the last two, and six spread between.
fn places(count: usize) -> BTreeSet<usize> {
    let spread = (1..7).map(|i| i * count / 7);
    [0, 1, count.saturating_sub(2), count.saturating_sub(1)]
        .into_iter()
        .chain(spread)
        .filter(|&at| at < count)
        .collect()
}

/// The cases of `check_hostile`: for each, the call it twists, how, and the twists. `honest`
/// is the run they are set against, and `other` an honest run with other seeds.
fn hostile_cases(honest: &Told, other: &Told) -> Vec<(String, &'static str, Vec<(usize, Twist)>)> {
    use {Sent, Twist};
    let mut cases = Vec::new();
    // The reads of each stream, and the other calls of each kind, by their place in the run.
    let reads = |told: &Told, stream: u32| -> Vec<usize> {
        let of = |(at, sent): (usize, &Sent)| matches!(sent, Sent::Read(s, ..) if *s == stream).then_some(at);
        told.sent.iter().enumerate().filter_map(of).collect()
    };
    // Each table of the slots' weights that the host folded is a class of its own: the reads
    // between one request to fold, which starts with a zero, and the next.
    let folds = |told: &Told| -> Vec<usize> {
        let of = |(at, sent): (usize, &Sent)| matches!(sent, Sent::Ask(bytes) if bytes[0] == 0).then_some(at);
        told.sent.iter().enumerate().filter_map(of).collect()
    };
    let folded = |told: &Told, table: usize| -> Vec<usize> {
        let folds = folds(told);
        let end = folds.get(table + 1).copied().unwrap_or(usize::MAX);
        reads(told, 2).into_iter().filter(|at| folds.get(table).is_some_and(|fold| fold < at && *at < end)).collect()
    };
    let streams = STREAMS
        .iter()
        .enumerate()
        .map(|(stream, name)| ((*name).to_owned(), reads(honest, stream as u32), reads(other, stream as u32)));
    let tables = (0..folds(honest).len())
        .map(|table| (format!("slot weights, fold {}", table + 1), folded(honest, table), folded(other, table)));
    for (name, calls, others) in streams.chain(tables) {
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
            let same_length =
                |near: Option<&usize>| near.filter(|&&near| honest.answers[near].len() == answer.len()).copied();
            let next = same_length(calls.get(place + 1));
            let before = same_length(place.checked_sub(1).and_then(|before| calls.get(before)));
            if let Some(near) = next.or(before) {
                add("another read's answer", vec![(at, Twist::Bytes(honest.answers[near].clone()))]);
            }
            if let Some(before) = before {
                add("the answer before, again", vec![(at, Twist::Bytes(honest.answers[before].clone()))]);
            }
            if let Some(next) = next {
                let swapped =
                    vec![(at, Twist::Bytes(honest.answers[next].clone())), (next, Twist::Bytes(answer.clone()))];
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

/// The seeds of a run of prove.c on a hostile host: prove.h's eight.
fn hostile_seeds(set: u8) -> [[u8; 32]; 8] {
    core::array::from_fn(|i| made(b"a hostile seed", &[set, i as u8]))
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
pub fn check_hostile(part: usize, parts: usize) -> bool {
    use Sent;
    let phone = KeySwitchAuthKey::new().expect("the statement's key");
    let core = core_key();
    let steps = STEPS.get().expect("the step stream");
    let addresses = core.binary_addresses();
    let (key, extra, message) = made_up().next().expect("a key");
    let run = |set, twists: &[(usize, Twist)]| {
        app_hostile(key, extra, message, &hostile_seeds(set), steps, &addresses, twists)
    };
    let (honest, other) = (run(0, &[]), run(1, &[]));
    // The honest run's proof, put together as the host does.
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
    let mut good =
        honest.stopped == 0 && other.stopped == 0 && phone.verify(&commitment(key, extra), &message, &proved);
    if !good {
        println!(
            "FAILED: the honest runs returned {} and {}, or the proof is not accepted",
            honest.stopped, other.stopped
        );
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
    let split = |told: &Told| -> (Vec<Sent>, Vec<Sent>, [Vec<u8>; 2]) {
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
            if told.sent == honest.sent {
                "ignored".to_owned()
            } else {
                good = false;
                "FAILED: went on to its end as another run".to_owned()
            }
        } else if proved && starts(&honest_calls, &calls) {
            "stopped".to_owned()
        } else if proved && starts(&honest_made, &made) {
            // It read other places than the honest run before it stopped.
            "read on".to_owned()
        } else {
            good = false;
            let what = if proved {
                "a failed pass's proof bytes, or records or a request for weights that the honest run does not"
            } else {
                "proof bytes that the honest run does not"
            };
            format!("FAILED: stopped having sent {what}, {} calls after the twist", told.sent.len() - twists[0].0)
        };
        println!("case\t{call}\t{twist}\t{outcome}");
    }
    good
}

/// `check_hostile` in `jobs` processes, and a table of what the cases did.
pub fn check_hostile_all(jobs: usize) -> bool {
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
pub const STAGES: [&str; 9] = [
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
pub const VIEW_RUNS: [(usize, u8); 5] = [(0, 0), (0, 1), (0, 2), (1, 0), (2, 0)];

/// A set of their seeds: commit_message.h's, with the mixer's fourth, then prove.h's three.
pub fn view_seeds(set: u8) -> [[u8; 32]; 8] {
    let mut seeds: [[u8; 32]; 8] = core::array::from_fn(|i| made(b"a view seed", &[set, i as u8]));
    seeds[3] = [0x3c; 32];
    seeds
}

/// Checks that prove.c stops after a glitch that would have it use a mask twice, in the stage
/// where it happens and before it sends another byte, and that it does not start with a seed
/// of zeros.
pub fn check_glitches() -> bool {
    let core = core_key();
    let steps = STEPS.get().expect("the step stream");
    let addresses = core.binary_addresses();
    let (key, _, _) = made_up().next().expect("a key");
    let (_, extra, message) = inputs(0);
    let run = |seeds: &_, glitch| app_run(key, extra, message, seeds, &mut Host::new(steps, &addresses), glitch);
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
        println!(
            "{}, {name}: {} sent after it, {}",
            STAGES[stage as usize],
            after.map_or("never came,".into(), |n| format!("{n} bytes")),
            if stopped { "stopped" } else { "NOT STOPPED" }
        );
        good &= stopped;
    }
    // A wrong value leaves under its mask, and the run goes on to where the proof would show how far
    // off it was. The run stops before any of that leaves: BitZ's equations, the trace packing's
    // values, and the message the opening ends with, its step 12.
    let first = glitches.len() as u32;
    let spoiled = [(0, 8, 12), (1, 3, 0), (2, 3, 0), (3, 7, 0), (4, 7, 0), (6, 7, 0), (8, 8, 12)];
    for (which, (stage, by, step)) in (first..).zip(spoiled) {
        let run = run(&seeds, Some(which));
        let sent = run.head.len() + run.second.len();
        let went_on = run.glitched.is_some_and(|before| before < sent)
            && !(honest.head.starts_with(&run.head) && honest.second.starts_with(&run.second));
        let stopped = went_on && run.stopped == by as i32 + 1 && run.last == (step, sent);
        println!(
            "{}, a value worked out wrong: {} by {}",
            STAGES[stage],
            if stopped { "stopped" } else { "NOT STOPPED" },
            STAGES[by]
        );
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
pub fn check_view() -> bool {
    let core = core_key();
    let steps = STEPS.get().expect("the step stream");
    let addresses = core.binary_addresses();
    let keys: Vec<_> = made_up().map(|(key, _, _)| key).take(3).collect();
    let (_, extra, message) = inputs(0);
    // One at a time: the app's witness keeps its state in a static.
    let runs = VIEW_RUNS;
    let run = |(key, set): (usize, u8)| app_view(keys[key], extra, message, &view_seeds(set), steps, &addresses);
    let views: Vec<_> = runs.into_iter().map(run).collect();
    let stopped: Vec<_> = views.iter().filter_map(|view| view.as_ref().err()).collect();
    println!("prove.c with the challenges held fixed: {} of {} runs finished", runs.len() - stopped.len(), runs.len());
    let Ok(views) = <[View; 5]>::try_from(views.iter().flatten().cloned().collect::<Vec<_>>()) else {
        println!("prove_run returned {stopped:?}");
        return false;
    };
    let mut same = true;
    println!("{:<28} {:>19} {:>19}", "", "other secret seeds", "other spending keys");
    println!("{:<28} {:>9} {:>9} {:>9} {:>9}", "stage", "requests", "work", "requests", "work");
    for (stage, name) in STAGES.iter().enumerate() {
        let first = &views[0].stages[stage];
        let mut cells = Vec::new();
        for others in [&views[1..3], &views[3..5]] {
            let others = || others.iter().map(|view| &view.stages[stage]);
            let requests = others().all(|other| other.requests == first.requests);
            let work = others().all(|other| other.work == first.work);
            same &= requests && work;
            cells.extend([requests, work].map(|same| if same { "same" } else { "DIFFER" }));
        }
        println!("{name:<28} {:>9} {:>9} {:>9} {:>9}", cells[0], cells[1], cells[2], cells[3]);
    }
    // The records the host keeps, 16 bytes at a time. The calls, which are the same in every
    // run if the requests are, hold each record's stream and length.
    let windows: Vec<BTreeSet<&[u8]>> = views.iter().map(|view| view.proof.windows(16).collect()).collect();
    let proofs: Vec<&[u8]> = views.iter().map(|view| view.proof.as_slice()).collect();
    let (mut values, mut fixed, mut proved, mut lined) = (0, 0, 0, 0);
    let mut other = BTreeMap::<u32, usize>::new();
    for (record, (stream, first)) in views[0].records.iter().enumerate() {
        for word in 0..first.chunks(16).len() {
            let words: Vec<&[u8]> =
                views.iter().filter_map(|view| view.records.get(record)?.1.chunks(16).nth(word)).collect();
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
    let different: BTreeSet<_> = views.iter().map(|view| &view.proof).collect();
    println!("proofs: {} different ones in {} runs, of {} bytes", different.len(), views.len(), views[0].proof.len());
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
    let Some(second) = (1..words.len()).find(|&run| words[run] != words[0]) else {
        return false;
    };
    let length = proofs.iter().map(|proof| proof.len()).min().unwrap_or(0);
    (0..length.saturating_sub(15)).any(|place| {
        let step = |run: usize| {
            let at = |run: usize| value(&proofs[run][place..place + 16]).unwrap_or(0);
            at(0) ^ at(run)
        };
        step(second) != 0
            && (1..words.len()).all(|run| {
                field_product(words[0] ^ words[run], step(second)) == field_product(words[0] ^ words[second], step(run))
            })
    })
}

/// gf.h's `gf_t`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Gf {
    pub lo: u64,
    pub hi: u64,
}

/// The product of two values of the binary field, each as its 16 bytes read lowest first.
pub fn field_product(a: u128, b: u128) -> u128 {
    let value = |x: u128| Gf { lo: x as u64, hi: (x >> 64) as u64 };
    // SAFETY: gf_mul takes and returns values.
    let product = unsafe { gf_mul(value(a), value(b)) };
    u128::from(product.lo) | u128::from(product.hi) << 64
}

extern "C" {
    /// gf.c's product in the binary field.
    fn gf_mul(a: Gf, b: Gf) -> Gf;
}
