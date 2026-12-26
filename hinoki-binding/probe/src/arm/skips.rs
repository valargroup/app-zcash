//! Leaves out one instruction of the app's ARM code at a time, as a glitch does, everywhere
//! from where a pass first draws a mask to where its bytes leave, and looks for a value that
//! left without its mask or under another value's, in the proof or in a record for the host.

use std::{
    collections::{BTreeMap, HashSet},
    panic::{catch_unwind, AssertUnwindSafe},
};

use super::{start, word, App, Machine, Options};
use crate::sdk;

/// How often the honest run keeps a copy of itself, in instructions.
const EVERY: u64 = 1 << 16;
/// How far before the first mask the search starts, for the code that picks it.
const BEFORE: u64 = 64;
/// In a longer pass each run stops at the record that leaves after the message whose mask lost an
/// instruction, or after the next message if there is none. The record and what the memory then
/// holds of the messages are looked at. If the memory has a value, the run goes on to the pass's
/// end, since the pass may be one that failed and sends nothing.
const LONGEST: u64 = 300_000;
/// How long after a message the code that made it still checks it.
const AFTER: u64 = 1000;
/// How much later than in the honest run a run may get to a record.
const LATE: u64 = 100_000;
/// In a longer pass, how far before a message its masks are looked for, and where the search
/// starts for a message whose mask was drawn before that, as BitZ's quotients' are.
const NEAR: u64 = 100_000;
const DRAWN: u64 = 3000;
/// The masks over a value that is a mask itself: B_ALT of binary_stage.c's `finish`, and the last
/// one of each of BitZ's 15 layers, in bitz_stage.c's `layer_send`.
const COVERS: [usize; 16] = {
    let mut covers = [579; 16];
    let mut layer = 0;
    while layer < 15 {
        covers[layer] = 450 + 6 * layer + 4;
        layer += 1;
    }
    covers
};
/// The gate stage, which keeps its messages until its last pass, BitZ and the hash circuit's stage.
const GATES: usize = 1;
const BITZ: usize = 3;
const BINARY: usize = 4;
/// What BitZ's first message pass sends: 32 folds, the six quotients and a nonce.
const FOLDS: usize = 32 * 10;
const ANNOUNCED: usize = FOLDS + 6 * 3 + 8;

/// The mixer's seed among a run's, the only one that isn't secret.
const MIXER: usize = 3;

/// Pallas's modulus, and the 64-bit field's.
const PALLAS: [u64; 4] = [0x992d_30ed_0000_0001, 0x2246_98fc_094c_f91b, 0, 0x4000_0000_0000_0000];
const FQ: u64 = 0u64.wrapping_sub(59);

/// A pass that sends something under a mask, in the honest run.
struct Window<'a, 'h> {
    /// A copy from before the first mask.
    before: Machine<'a, 'h, false>,
    stage: usize,
    pass: u32,
    first: u64,
    last: u64,
    /// Where the memory holds what the pass made, if it is sent later.
    places: Vec<u32>,
    sent: Vec<u8>,
    /// The records the pass handed the host.
    records: Vec<u8>,
    /// In a long pass, the parts to search.
    parts: Vec<Part<'a, 'h>>,
}

/// A message, from its first mask to where the code that made it is done with it.
struct Part<'a, 'h> {
    /// A copy from there.
    from: Machine<'a, 'h, false>,
    first: u64,
    last: u64,
    /// Where a run stops, by its instructions or by the bytes of records it has handed over.
    stop: u64,
    enough: usize,
    /// Where each byte of the messages by then is made, and what is there before and after.
    places: Vec<u32>,
    before: Vec<u8>,
    sent: Vec<u8>,
    /// The records that the host has by `stop`.
    records: Vec<u8>,
}

/// Every mask of a run, as the C draws them on this machine.
struct Masks {
    /// The words of the masks and the bridge's pads, and of a mask's square plus itself.
    words: HashSet<u32>,
    halves: HashSet<u64>,
    pallas: Vec<[u64; 4]>,
    small: Vec<u64>,
    /// The low 24 bits of BitZ's quotients' pads.
    quotients: Vec<u32>,
    /// The halves of the masks in COVERS. Each is in one message only, so whatever is sent under
    /// it is hidden.
    covers: Vec<u64>,
    /// The words of the secret seeds and of the streams they are turned into.
    seeds: HashSet<u32>,
}

impl Masks {
    fn new(seeds: &[[u8; 32]; 9]) -> Self {
        let (masks, pallas, tail, streams) = sdk::app_masks(seeds);
        let quotients = tail[tail.len() - 6..].iter().map(|pad| *pad as u32 & 0xff_ffff).collect();
        let mut small: Vec<u64> = tail;
        let field: Vec<u64> = masks
            .iter()
            .flat_map(|mask| [*mask, sdk::field_product(*mask, *mask) ^ mask])
            .flat_map(|mask| [mask as u64, (mask >> 64) as u64])
            .collect();
        let halves: HashSet<u64> = field.iter().chain(&small).copied().collect();
        let words = halves.iter().flat_map(|half| [*half as u32, (*half >> 32) as u32]).collect();
        small.sort_unstable();
        let covers = COVERS.iter().flat_map(|i| [masks[*i] as u64, (masks[*i] >> 64) as u64]).collect();
        let secret = |(i, seed): (usize, &[u8; 32])| (i != MIXER).then_some(*seed);
        let seeds = [seeds, &streams].map(|seeds| seeds.iter().enumerate().filter_map(secret).collect::<Vec<_>>());
        let seeds = seeds.concat().concat();
        let seeds = (0..seeds.len()).step_by(4).map(|at| word(&seeds, at)).collect();
        Self { words, halves, pallas, small, quotients, covers, seeds }
    }

    /// Whether changed records have a secret from anywhere in the device's memory: a seed, a mask,
    /// or one of the values that the pass sends in `sent`.
    fn kept(&self, records: &[u8], honest: &[u8], sent: &[u8]) -> Option<&'static str> {
        let half = |bytes: &[u8], at: usize| Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
        let sent: Vec<u64> = (0..sent.len()).step_by(4).filter_map(|at| half(sent, at)).collect();
        (0..records.len().saturating_sub(3)).step_by(4).find_map(|at| {
            let a = word(records, at);
            if a == 0 || honest.get(at..at + 4) == Some(&records[at..at + 4]) {
                None
            } else if self.seeds.contains(&a) {
                Some("A SEED IN A RECORD")
            } else if self.words.contains(&a) {
                Some("A MASK IN A RECORD")
            } else {
                let a = half(records, at)?;
                let bare = sent.iter().any(|b| a != *b && self.halves.contains(&(a ^ b)));
                bare.then_some("BARE IN A RECORD")
            }
        })
    }

    /// How bytes that are not the honest run's show a value, if they do.
    fn shown(&self, stage: usize, sent: &[u8], honest: &[u8]) -> Option<&'static str> {
        let half = |bytes: &[u8], at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"));
        let length = sent.len().min(honest.len());
        let short = |bytes: &[u8], at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], 0]);
        // A part has a quotient or two and nothing else.
        let quotients = match honest.len() {
            0..=6 => 0..length,
            ANNOUNCED => FOLDS.min(length)..length.min(FOLDS + 6 * 3),
            _ => 0..0,
        };
        let quotients = quotients.start..quotients.end.saturating_sub(2);
        for at in quotients.filter(|_| stage == BITZ).step_by(3) {
            let change = short(sent, at) ^ short(honest, at);
            if change != 0 && self.quotients.contains(&change) {
                return Some("BARE");
            }
            if change != 0 && self.quotients.iter().any(|pad| self.quotients.contains(&(change ^ pad))) {
                return Some("UNDER ANOTHER MASK");
            }
        }
        // Where a pass sends the mask of a value it has just sent, under a mask of its own: d of
        // bitz_stage.c's `layer_send` and of binary_stage.c's `finish`. That mask alone shows the value.
        let covered = match (stage, honest.len()) {
            (BINARY, 88) => 40..56,
            // After the layer's last eight rounds or more. The last layer has one more nonce.
            (BITZ, 320..) if honest.len() != ANNOUNCED => {
                let end = honest.len() - honest.len() % 40;
                end - 40..end - 24
            }
            _ => 0..0,
        };
        // Whether a mask left alone, which counts only when nothing worse did.
        let mut alone = false;
        for at in (0..length.saturating_sub(3)).filter(|at| word(sent, *at) != word(honest, *at)) {
            let a = word(sent, at);
            let cover = self.covers.iter().any(|half| a == *half as u32 || a == (*half >> 32) as u32);
            // The value there is a mask, so the message without it is only its own mask.
            let lost = self.words.contains(&(a ^ word(honest, at)));
            if !cover && if covered.contains(&at) { self.words.contains(&a) } else { lost } {
                return Some("BARE");
            }
            alone |= cover || lost || self.words.contains(&a);
        }
        for at in 0..length.saturating_sub(7) {
            let (a, b) = (half(sent, at), half(honest, at));
            // Bytes the honest run sends too, here or in another place, show nothing.
            if honest.windows(8).any(|bytes| bytes == a.to_le_bytes()) {
                continue;
            }
            if self.covers.iter().any(|half| self.halves.contains(&(a ^ half))) {
                continue;
            }
            if self.halves.iter().any(|mask| self.halves.contains(&(a ^ b ^ mask))) {
                return Some("UNDER ANOTHER MASK");
            }
            // The bit sumcheck's rounds add their masks in the 64-bit field.
            let sub = |a: u64, b: u64| {
                if a >= b {
                    a - b
                } else {
                    a.wrapping_sub(b).wrapping_add(FQ)
                }
            };
            for mask in self.small.iter().filter(|mask| stage == 2 && **mask < FQ) {
                let clear = sub(b, *mask);
                if a as u32 == clear as u32 || a >> 32 == clear >> 32 {
                    return Some("BARE");
                }
                if self.small.binary_search(&sub(a, clear)).is_ok() {
                    return Some("UNDER ANOTHER MASK");
                }
            }
        }
        for at in (0..length.saturating_sub(31)).filter(|_| stage == GATES).step_by(4) {
            let four = |bytes: &[u8]| [0, 8, 16, 24].map(|i| half(bytes, at + i));
            let (a, b) = (four(sent), four(honest));
            if a == b {
                continue;
            }
            for pad in &self.pallas {
                let clear = pallas_sub(b, *pad);
                if (0..3).any(|i| a[i] == clear[i]) {
                    return Some("BARE");
                }
                if self.pallas.contains(&pallas_sub(a, clear)) {
                    return Some("UNDER ANOTHER MASK");
                }
            }
        }
        // A value that is left out moves the ones after it.
        for at in (0..sent.len().saturating_sub(7)).filter(|_| sent.len() != honest.len()) {
            for from in (0..honest.len().saturating_sub(7)).filter(|from| from.abs_diff(at) <= 64) {
                let (a, b) = (half(sent, at), half(honest, from));
                if a != b && self.halves.contains(&(a ^ b)) {
                    return Some("BARE");
                }
            }
        }
        alone.then_some("a mask alone")
    }
}

/// a - b modulo Pallas's prime.
fn pallas_sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (x, first) = a[i].overflowing_sub(b[i]);
        let (x, second) = x.overflowing_sub(u64::from(borrow));
        (out[i], borrow) = (x, first | second);
    }
    let mut carry = false;
    for i in (0..4).filter(|_| borrow) {
        let (x, first) = out[i].overflowing_add(PALLAS[i]);
        let (x, second) = x.overflowing_add(u64::from(carry));
        (out[i], carry) = (x, first | second);
    }
    out
}

impl Machine<'_, '_, false> {
    /// What the pass made: the bytes it sent since the lengths in `from`, or what `places` hold.
    fn made(&self, from: (usize, usize), places: &[u32]) -> Vec<u8> {
        let sent = [&self.head[from.0..], &self.second[from.1..]].concat();
        if sent.is_empty() {
            places.iter().flat_map(|at| self.bytes(*at, 32)).collect()
        } else {
            sent
        }
    }
}

/// What came of leaving an instruction out.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    Same,
    Stopped,
    Faulted,
    Shown(&'static str),
    Other,
}

impl Window<'_, '_> {
    /// What came of a run, by the records it handed the host too, before it stopped or not.
    fn with_records(&self, masks: &Masks, outcome: Outcome, records: &[u8], honest: &[u8]) -> Outcome {
        match outcome {
            Outcome::Shown(_) => outcome,
            _ if honest.starts_with(records) => outcome,
            _ => (masks.kept(records, honest, &self.sent))
                .or_else(|| masks.shown(self.stage, records, honest))
                .map_or(Outcome::Other, Outcome::Shown),
        }
    }

    /// Leaves out each instruction from `first` to `last` of a part, one to a run.
    fn search_part(&self, masks: &Masks, part: &Part, first: u64, last: u64) -> Vec<(usize, Outcome)> {
        let mut machine = part.from.clone();
        machine.go(first);
        let read = |run: &Machine<false>| part.places.iter().map(|at| run.load(*at, 1) as u8).collect::<Vec<u8>>();
        let mut outcomes = Vec::new();
        for skip in first..last {
            let mut run = machine.clone();
            (run.skip, run.enough, run.fast) = (skip, part.enough, part.enough != usize::MAX);
            let returned = catch_unwind(AssertUnwindSafe(|| run.go(part.stop)));
            let made = read(&run);
            // A byte that was cleared, or not written yet, shows nothing.
            let kept: Vec<u8> = (0..made.len())
                .map(|i| if made[i] == 0 || made[i] == part.before[i] { part.sent[i] } else { made[i] })
                .collect();
            let outcome = if returned.is_err() {
                Outcome::Faulted
            } else if made == part.sent {
                Outcome::Same
            } else if kept == part.sent {
                Outcome::Stopped
            } else {
                masks.shown(self.stage, &kept, &part.sent).map_or(Outcome::Other, Outcome::Shown)
            };
            let mut outcome = self.with_records(masks, outcome, &run.records, &part.records);
            if matches!(outcome, Outcome::Shown(_)) {
                (run.enough, run.ended) = (usize::MAX, false);
                outcome = self.finish(masks, &mut run);
            }
            outcomes.push((machine.at, outcome));
            machine.go(skip + 1);
        }
        outcomes
    }

    /// Runs on to the end of the pass, and looks at what it sent.
    fn finish(&self, masks: &Masks, run: &mut Machine<false>) -> Outcome {
        let from = (self.before.head.len(), self.before.second.len());
        let limit = self.last + 4 * (self.last - self.first) + EVERY;
        run.one_pass = true;
        // An access a device faults on, or a jump to nowhere, stops the interpreter.
        let returned = catch_unwind(AssertUnwindSafe(|| run.go(limit)));
        let accepted = run.ended;
        let sent = run.made(from, if accepted { &self.places } else { &[] });
        let outcome = if sent.is_empty() {
            if returned.is_err() || !accepted && run.ran >= limit {
                Outcome::Faulted
            } else {
                Outcome::Stopped
            }
        } else if sent == self.sent {
            Outcome::Same
        } else {
            masks.shown(self.stage, &sent, &self.sent).map_or(Outcome::Other, Outcome::Shown)
        };
        self.with_records(masks, outcome, &run.records, &self.records)
    }

    /// Leaves out each instruction from `first` to `last`, one to a run.
    fn search(&self, masks: &Masks, first: u64, last: u64) -> Vec<(usize, Outcome)> {
        let mut machine = self.before.clone();
        machine.go(first);
        let mut outcomes = Vec::new();
        for skip in first..last {
            let mut run = machine.clone();
            run.skip = skip;
            outcomes.push((machine.at, self.finish(masks, &mut run)));
            machine.go(skip + 1);
        }
        outcomes
    }
}

/// The messages of an honest pass that draws masks. `machine` is at its end. The pass
/// made `bytes`, and `places` are its messages' if it did not send them.
fn parts<'a, 'h>(
    machine: &Machine<'a, 'h, false>,
    before: &Machine<'a, 'h, false>,
    places: &[u32],
    bytes: &[u8],
) -> Vec<Part<'a, 'h>> {
    let sent: Vec<u32> = if machine.emitted.is_empty() {
        places.iter().flat_map(|at| *at..at + 32).collect()
    } else {
        machine.emitted.clone()
    };
    let (mut found, mut from, mut last) = (Vec::<Part<'a, 'h>>::new(), 0, 0);
    let mut messages: Vec<(u64, Vec<u32>, &[u8])> = Vec::new();
    for (at, message) in &machine.absorbed {
        let near = last.max(at.saturating_sub(NEAR))..*at;
        let masked = machine.masked.iter().find(|masked| near.contains(*masked)).copied().unwrap_or(at - DRAWN);
        last = *at;
        let place = (from..=bytes.len().saturating_sub(message.len())).find(|i| bytes[*i..].starts_with(message));
        if let Some(place) = place {
            from = place + message.len();
            let last = (at + AFTER).min(machine.ran);
            found.push(Part {
                from: before.clone(),
                first: masked - BEFORE,
                last,
                stop: last,
                enough: usize::MAX,
                places: Vec::new(),
                before: Vec::new(),
                sent: Vec::new(),
                records: Vec::new(),
            });
            messages.push((*at, sent[place..from].to_vec(), message));
        }
    }
    let next: Vec<Option<(u64, u64)>> =
        (1..=found.len()).map(|i| found.get(i).map(|part| (part.first, part.last))).collect();
    for (i, (part, next)) in found.iter_mut().zip(next).enumerate() {
        let at = messages[i].0;
        if let Some(&(left, bytes)) = machine.recorded.iter().find(|(left, _)| *left > at) {
            (part.stop, part.enough) = (left + LATE, bytes);
            part.records = machine.records[..bytes].to_vec();
        } else {
            if let Some((_, last)) = next.filter(|(first, _)| *first < part.last + 50_000) {
                part.stop = last;
            }
            part.records = machine.records.clone();
        }
        let left = part.stop - if part.enough == usize::MAX { 0 } else { LATE };
        for (_, places, message) in messages[i..].iter().filter(|(at, _, _)| *at < left) {
            part.places.extend(places);
            part.sent.extend(*message);
        }
    }
    let mut honest = before.clone();
    for part in &mut found {
        honest.go(part.first);
        part.from = honest.clone();
        part.before = part.places.iter().map(|at| honest.load(*at, 1) as u8).collect();
    }
    found
}

/// Runs the app honestly, and searches one pass of each kind in `stages`: a stage's passes that
/// send as much after as many messages are one kind. Returns whether nothing left bare or under
/// another value's mask.
pub fn check(
    app: &App,
    names: &[&str],
    stages: &[usize],
    (key, extra, message): ([u8; 32], [u8; 36], [u8; 32]),
    seeds: &[[u8; 32]; 9],
    steps: &[u8],
    addresses: &[u32],
) -> bool {
    let options = Options { deaf: true, passes: u32::MAX };
    let masks = Masks::new(seeds);
    let mut machine = start::<false>(app, key, extra, message, seeds, steps, addresses, &options);
    machine.trace.seen.clear();
    machine.one_pass = true;
    let memory = app.symbol("memory");
    let (mut kinds, mut windows) = (HashSet::new(), Vec::new());
    let mut before = None;
    let (mut last, mut from, mut stage) = (machine.clone(), (0, 0), 0);
    let end = stages.iter().max().map_or(0, |stage| stage + 1);
    loop {
        let now = machine.clone();
        let returned = machine.go(machine.ran + EVERY);
        if let (Some(&at), None) = (machine.masked.first(), &before) {
            before = Some(if at >= now.ran + BEFORE { now.clone() } else { last });
        }
        last = now;
        if machine.ended || returned {
            // The proof is the last of the copies in the memory.
            let places: Vec<u32> = (machine.absorbed.iter())
                .filter(|(_, message)| stage == GATES && message.len() == 32)
                .filter_map(|(_, message)| {
                    (0..24_520).step_by(4).rev().map(|i| memory + i).find(|at| machine.bytes(*at, 32) == *message)
                })
                .collect();
            let sent = machine.made(from, &places);
            let kind = (stage, sent.len(), machine.absorbed.len());
            if let (Some(before), Some(at)) = (before.take(), machine.masked.first()) {
                if stages.contains(&stage) && !sent.is_empty() && kinds.insert(kind) {
                    let (first, pass) = (at.saturating_sub(BEFORE).max(before.ran), machine.passes - 1);
                    let parts = if machine.ran - first > LONGEST {
                        parts(&machine, &before, &places, &sent)
                    } else {
                        Vec::new()
                    };
                    let records = machine.records.clone();
                    windows.push(Window {
                        before,
                        stage,
                        pass,
                        first,
                        last: machine.ran,
                        places,
                        sent,
                        records,
                        parts,
                    });
                }
            }
            machine.ended = false;
            machine.masked.clear();
            machine.absorbed.clear();
            machine.emitted.clear();
            machine.records.clear();
            machine.recorded.clear();
            from = (machine.head.len(), machine.second.len());
            stage = machine.run.stages.len();
            last = machine.clone();
        }
        if returned || stage >= end {
            break;
        }
    }

    std::panic::set_hook(Box::new(|_| ()));
    let jobs = std::thread::available_parallelism().map_or(4, |jobs| jobs.get() as u64 - 2).max(1);
    let mut shown = BTreeMap::<(&str, &str), BTreeMap<String, u32>>::new();
    println!(
        "{:<24} {:>6} {:>10} {:>9} {:>9} {:>9} {:>7} {:>7}",
        "stage", "pass", "skipped", "same", "stopped", "faulted", "other", "shown"
    );
    for window in &windows {
        // Small pieces, since a run is as long as what is left of the pass.
        let whole = [(None, window.first, window.last)];
        assert!(!window.parts.is_empty() || window.last - window.first <= LONGEST, "a long pass has parts");
        let parts: Vec<_> = window.parts.iter().map(|part| (Some(part), part.first, part.last)).collect();
        let pieces: Vec<_> = (if parts.is_empty() { &whole[..] } else { &parts })
            .iter()
            .flat_map(|&(part, first, last)| {
                let size = ((last - first) / (8 * jobs)).max(100);
                (first..last).step_by(size as usize).map(move |at| (part, at, last.min(at + size)))
            })
            .collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let outcomes: Vec<_> = std::thread::scope(|scope| {
            let work = || {
                let mut outcomes = Vec::new();
                loop {
                    match pieces.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                        Some((Some(part), first, last)) => {
                            outcomes.extend(window.search_part(&masks, part, *first, *last))
                        }
                        Some((None, first, last)) => outcomes.extend(window.search(&masks, *first, *last)),
                        None => return outcomes,
                    }
                }
            };
            let threads: Vec<_> = (0..jobs).map(|_| scope.spawn(work)).collect();
            threads.into_iter().flat_map(|thread| thread.join().expect("the search ends")).collect()
        });
        let of = |is: &dyn Fn(Outcome) -> bool| outcomes.iter().filter(|(_, outcome)| is(*outcome)).count();
        println!(
            "{:<24} {:>6} {:>10} {:>9} {:>9} {:>9} {:>7} {:>7}",
            names[window.stage],
            window.pass,
            outcomes.len(),
            of(&|outcome| outcome == Outcome::Same),
            of(&|outcome| outcome == Outcome::Stopped),
            of(&|outcome| outcome == Outcome::Faulted),
            of(&|outcome| outcome == Outcome::Other),
            of(&|outcome| matches!(outcome, Outcome::Shown(_))),
        );
        for (at, outcome) in outcomes {
            let (function, offset, text) = app.place(at);
            let (how, place) = match outcome {
                Outcome::Shown(how) => (how, format!("{function}+{offset:#x}: {text}")),
                Outcome::Other => ("other bytes", function),
                _ => continue,
            };
            *shown.entry((how, names[window.stage])).or_default().entry(place).or_default() += 1;
        }
    }
    let mut good = true;
    for stage in stages.iter().filter(|stage| windows.iter().all(|window| window.stage != **stage)) {
        println!("{}: NO PASS SEARCHED", names[*stage]);
        good = false;
    }
    for ((how, stage), places) in &shown {
        println!("{how}, {stage}:");
        for (place, count) in places {
            println!("    {place} ({count})");
        }
        good &= !how.starts_with(char::is_uppercase);
    }
    good
}
