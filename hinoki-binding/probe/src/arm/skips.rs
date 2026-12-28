//! Leaves out one instruction of the app's ARM code at a time, as a glitch does, everywhere
//! from where a pass first draws a mask to where its bytes leave, and looks for a value that
//! left without its mask or under another value's, in the proof or in a record for the host.

use std::{
    collections::{BTreeMap, HashSet},
    ffi::c_char,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
};

use super::{start, word, App, Machine, Op};
use crate::{
    core_key, inputs,
    leaks::{field_product, view_seeds, Gf, STAGES},
    STEPS,
};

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
/// How far before a record or a request leaves the search for it starts: more than what makes a
/// record and its tag. And how far before the first of a pass's bytes of the proof.
const RECORD: u64 = 20_000;
const PROVED: u64 = 2000;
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
/// The stages with values that a mask of their own hides.
const SINGLE: [usize; 7] = [1, 2, 3, 4, 6, 7, 8];
/// The gate stage, which keeps its messages until its last pass, BitZ and the hash circuit's stage.
const GATES: usize = 1;
const BITZ: usize = 3;
const BINARY: usize = 4;
/// What BitZ's first message pass sends: 32 folds, the six quotients and a nonce.
const FOLDS: usize = 32 * 10;
const ANNOUNCED: usize = FOLDS + 6 * 3 + 8;

/// The mixer's seed among a run's, the only one that isn't secret.
const MIXER: usize = 3;
/// The opening of the commitment, and host_data.h's HOST_OPENED: the rows its first level opens.
const OPEN: usize = 8;
const OPENED: u32 = 7;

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
    /// The mask that the pass sends of a value it has just sent, under a mask of its own, if it
    /// does: d of bitz_stage.c's `layer_send` and of binary_stage.c's `finish`.
    covered: Vec<u8>,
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
    /// The words of the spending key, of the secret seeds and of the streams they are turned into.
    seeds: HashSet<u32>,
}

impl Masks {
    fn new(key: [u8; 32], seeds: &[[u8; 32]; 8]) -> Self {
        let (masks, pallas, tail, streams) = app_masks(seeds);
        let quotients = tail[tail.len() - 6..].iter().map(|pad| *pad as u32 & 0xff_ffff).collect();
        let mut small: Vec<u64> = tail;
        let field: Vec<u64> = masks
            .iter()
            .flat_map(|mask| [*mask, field_product(*mask, *mask) ^ mask])
            .flat_map(|mask| [mask as u64, (mask >> 64) as u64])
            .collect();
        let halves: HashSet<u64> = field.iter().chain(&small).copied().collect();
        let words = halves.iter().flat_map(|half| [*half as u32, (*half >> 32) as u32]).collect();
        small.sort_unstable();
        let covers = COVERS.iter().flat_map(|i| [masks[*i] as u64, (masks[*i] >> 64) as u64]).collect();
        let secret = |(i, seed): (usize, &[u8; 32])| (i != MIXER).then_some(*seed);
        let seeds = [seeds, &streams].map(|seeds| seeds.iter().enumerate().filter_map(secret).collect::<Vec<_>>());
        let seeds = [seeds.concat().concat(), key.to_vec()].concat();
        let seeds = (0..seeds.len()).step_by(4).map(|at| word(&seeds, at)).collect();
        Self { words, halves, pallas, small, quotients, covers, seeds }
    }

    /// Whether changed records have a secret from anywhere in the device's memory: a mask, or one of
    /// the values that the pass sends in `sent`. `shown` looks for the seeds and the key.
    fn kept(&self, records: &[u8], honest: &[u8], sent: &[u8]) -> Option<&'static str> {
        let half = |bytes: &[u8], at: usize| Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
        let sent: Vec<u64> = (0..sent.len()).step_by(4).filter_map(|at| half(sent, at)).collect();
        (0..records.len().saturating_sub(3)).step_by(4).find_map(|at| {
            let a = word(records, at);
            if a == 0 || honest.get(at..at + 4) == Some(&records[at..at + 4]) {
                None
            } else if self.words.contains(&a) {
                Some("A MASK IN A RECORD")
            } else {
                let a = half(records, at)?;
                let bare = sent.iter().any(|b| a != *b && self.halves.contains(&(a ^ b)));
                bare.then_some("BARE IN A RECORD")
            }
        })
    }

    /// How bytes that are not the honest run's show a value, if they do. `covered` is a `Window`'s.
    fn shown(&self, stage: usize, sent: &[u8], honest: &[u8], covered: &[u8]) -> Option<&'static str> {
        let half = |bytes: &[u8], at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"));
        let length = sent.len().min(honest.len());
        if (0..sent.len().saturating_sub(3))
            .any(|at| honest.get(at..at + 4) != Some(&sent[at..at + 4]) && self.seeds.contains(&word(sent, at)))
        {
            return Some("A SEED OR THE KEY");
        }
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
        // The covered mask alone shows the value.
        let covered = (honest.windows(16).position(|bytes| bytes == covered)).map_or(0..0, |at| at..at + 16);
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
            // Zeros show nothing, and the last message hides masks, which zeros would look like.
            if a == b || a == [0; 4] {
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
                .or_else(|| masks.shown(self.stage, records, honest, &[]))
                .map_or(Outcome::Other, Outcome::Shown),
        }
    }

    /// Leaves out each instruction from `first` to `last` of a part, one to a run. Returns each
    /// one's number and address, and what came of it.
    fn search_part(&self, masks: &Masks, part: &Part, first: u64, last: u64) -> Vec<(u64, usize, Outcome)> {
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
                masks.shown(self.stage, &kept, &part.sent, &self.covered).map_or(Outcome::Other, Outcome::Shown)
            };
            let mut outcome = self.with_records(masks, outcome, &run.records, &part.records);
            if returned.is_ok() && matches!(outcome, Outcome::Shown(_)) {
                (run.enough, run.ended) = (usize::MAX, false);
                outcome = self.finish(masks, &mut run);
            }
            outcomes.push((skip, machine.at, outcome));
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
            masks.shown(self.stage, &sent, &self.sent, &self.covered).map_or(Outcome::Other, Outcome::Shown)
        };
        self.with_records(masks, outcome, &run.records, &self.records)
    }

    /// The same with no parts.
    fn search(&self, masks: &Masks, first: u64, last: u64) -> Vec<(u64, usize, Outcome)> {
        let mut machine = self.before.clone();
        machine.go(first);
        let mut outcomes = Vec::new();
        for skip in first..last {
            let mut run = machine.clone();
            run.skip = skip;
            outcomes.push((skip, machine.at, self.finish(masks, &mut run)));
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
        if let Some(&(left, bytes, _)) = machine.recorded.iter().find(|(left, ..)| *left > at) {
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

/// Runs the app honestly, and returns one pass of each kind in `stages`: a stage's passes that
/// send as much after as many messages are one kind. Of a pass that is long or has no masks, also
/// returns what sends the proof's bytes, and what leads up to the first record or request of each kind
/// in a stage.
fn windows<'a, 'h>(mut machine: Machine<'a, 'h, false>, memory: u32, stages: &[usize]) -> Vec<Window<'a, 'h>> {
    machine.trace.seen.clear();
    machine.one_pass = true;
    let (mut kinds, mut tails, mut windows) = (HashSet::new(), HashSet::new(), Vec::new());
    let mut before = None;
    let (mut handed, mut copies, mut proved) = (HashSet::new(), Vec::new(), None);
    let (mut last, mut from, mut stage) = (machine.clone(), (0, 0), 0);
    let end = stages.iter().max().map_or(0, |stage| stage + 1);
    loop {
        let now = machine.clone();
        let returned = machine.go(machine.ran + EVERY);
        if let (Some(&at), None) = (machine.masked.first(), &before) {
            before = Some(if at >= now.ran + BEFORE { now.clone() } else { last.clone() });
        }
        let copy = |at: u64, reach: u64| if at >= now.ran + reach { now.clone() } else { last.clone() };
        let mut start = 0;
        for &(at, end, stream) in &machine.recorded {
            if at > now.ran && handed.insert((stage, stream, end - start)) {
                copies.push((copy(at, RECORD), at, end));
            }
            start = end;
        }
        if let (Some((at, _)), None) = (machine.proved, &proved) {
            proved = Some(copy(at, PROVED));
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
            let mut whole = false;
            if let (Some(before), Some(at)) = (before.take(), machine.masked.first()) {
                if SINGLE.contains(&stage) && stages.contains(&stage) && !sent.is_empty() && kinds.insert(kind) {
                    let (first, pass) = (at.saturating_sub(BEFORE).max(before.ran), machine.passes - 1);
                    let parts = if machine.ran - first > LONGEST {
                        parts(&machine, &before, &places, &sent)
                    } else {
                        Vec::new()
                    };
                    whole = parts.is_empty();
                    let records = machine.records.clone();
                    let covered = match (stage, sent.len()) {
                        // After the last rounds, of 40 bytes each, come 88 bytes.
                        (BINARY, length) if length % 40 == 8 => length - 48..length - 32,
                        // After the layer's last eight rounds or more. The last layer has one more nonce.
                        (BITZ, 320..) if sent.len() != ANNOUNCED => {
                            let end = sent.len() - sent.len() % 40;
                            end - 40..end - 24
                        }
                        _ => 0..0,
                    };
                    let covered = sent[covered].to_vec();
                    windows.push(Window {
                        before,
                        stage,
                        pass,
                        first,
                        last: machine.ran,
                        places,
                        sent: sent.clone(),
                        covered,
                        records,
                        parts,
                    });
                }
            }
            let window = |before: Machine<'a, 'h, false>, first, last, parts| Window {
                stage,
                pass: machine.passes - 1,
                first,
                last,
                places: Vec::new(),
                sent: machine.made((before.head.len(), before.second.len()), &[]),
                covered: Vec::new(),
                records: machine.records.clone(),
                parts,
                before,
            };
            for (before, at, enough) in copies.drain(..).filter(|_| stages.contains(&stage)) {
                let first = at.saturating_sub(RECORD).max(before.ran);
                let mut from = before.clone();
                from.go(first);
                let part = Part {
                    from,
                    first,
                    last: (at + AFTER).min(machine.ran),
                    stop: at + LATE,
                    enough,
                    places: Vec::new(),
                    before: Vec::new(),
                    sent: Vec::new(),
                    records: machine.records[..enough].to_vec(),
                };
                windows.push(window(before, first, machine.ran, vec![part]));
            }
            if let (Some(before), Some((at, last))) = (proved.take(), machine.proved) {
                if stages.contains(&stage) && !whole && tails.insert((stage, sent.len(), machine.absorbed.len())) {
                    let first = at.saturating_sub(PROVED).max(before.ran);
                    windows.push(window(before, first, (last + AFTER).min(machine.ran), Vec::new()));
                }
            }
            machine.ended = false;
            machine.proved = None;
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
    windows
}

/// Leaves out the call that writes the message's pads, in the opening's last pass that hands the
/// host a row, and returns whether no row left after it: without the pads a row is the witness's
/// own, unless it is one of the first 128, which have the pads alone. `check` does not get there,
/// since it starts RECORD before a record and the call is millions of instructions before.
fn rows_keep_pads(app: &App, mut machine: Machine<'_, '_, false>) -> bool {
    let writer = app.index(app.symbol("commit_message_write"));
    let call =
        |run: &Machine<'_, '_, false>| app.code[run.at].op == Op::Bl && app.index(app.code[run.at].imm) == writer;
    let rows = |run: &Machine<'_, '_, false>| run.recorded.iter().any(|&(_, _, stream)| stream == OPENED);
    machine.trace.seen.clear();
    machine.one_pass = true;
    // The last such pass, from its start, and where it ends.
    let mut last = None;
    loop {
        let start = machine.clone();
        let returned = machine.go(u64::MAX);
        if rows(&machine) {
            last = Some((start, machine.ran));
        }
        if returned {
            break;
        }
        machine.ended = false;
        machine.masked.clear();
        machine.absorbed.clear();
        machine.emitted.clear();
        machine.records.clear();
        machine.recorded.clear();
    }
    let Some((mut run, end)) = last else {
        return false;
    };
    while !call(&run) && run.ran < end {
        run.go(run.ran + 1);
    }
    assert!(call(&run), "a pass of rows writes the message");
    run.skip = run.ran;
    // An access a device faults on stops the interpreter.
    let _ = catch_unwind(AssertUnwindSafe(|| run.go(end + 4 * (end - run.ran))));
    !rows(&run)
}

/// Searches one pass of each kind in `stages`, as `windows` finds them, with the first of the two
/// sets of seeds, and each find once more with the second. Returns whether nothing left bare or
/// under another value's mask.
pub fn check(
    app: &App,
    names: &[&str],
    stages: &[usize],
    (key, extra, message): ([u8; 32], [u8; 36], [u8; 32]),
    seeds: &[[[u8; 32]; 8]; 2],
    steps: &[u8],
    addresses: &[u32],
) -> bool {
    let masks = [0, 1].map(|i| Masks::new(key, &seeds[i]));
    let windows_of = |seeds| {
        let machine = start::<false>(app, key, extra, message, seeds, steps, addresses, true);
        windows(machine, app.symbol("memory"), stages)
    };
    let windows = windows_of(&seeds[0]);

    std::panic::set_hook(Box::new(|_| ()));
    let jobs = std::thread::available_parallelism().map_or(4, |jobs| jobs.get() as u64 - 2).max(1);
    let mut shown = BTreeMap::<(&str, &str), BTreeMap<String, u32>>::new();
    // The same passes under the second seeds, once there is a find.
    let mut again: Option<Vec<Window>> = None;
    println!(
        "{:<24} {:>6} {:>10} {:>9} {:>9} {:>9} {:>7} {:>7}",
        "stage", "pass", "skipped", "same", "stopped", "faulted", "other", "shown"
    );
    for (number, window) in windows.iter().enumerate() {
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
                            outcomes.extend(window.search_part(&masks[0], part, *first, *last))
                        }
                        Some((None, first, last)) => outcomes.extend(window.search(&masks[0], *first, *last)),
                        None => return outcomes,
                    }
                }
            };
            let threads: Vec<_> = (0..jobs).map(|_| scope.spawn(work)).collect();
            threads.into_iter().flat_map(|thread| thread.join().expect("the search ends")).collect()
        });
        let of = |is: &dyn Fn(Outcome) -> bool| outcomes.iter().filter(|(_, _, outcome)| is(*outcome)).count();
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
        for (skip, at, outcome) in outcomes {
            let (function, offset, text) = app.place(at);
            let (how, place) = match outcome {
                // Four bytes match one of the thousands of masks' words by chance now and then. A
                // value that left without its mask does so under any seeds.
                Outcome::Shown(how) if how.starts_with(char::is_uppercase) => {
                    let again = &again.get_or_insert_with(|| windows_of(&seeds[1]))[number];
                    // The seeds change how long an earlier proof of work took, and no other step.
                    let skip = again.first + (skip - window.first);
                    let part = again.parts.iter().find(|part| (part.first..part.last).contains(&skip));
                    let found = match part {
                        Some(part) => again.search_part(&masks[1], part, skip, skip + 1),
                        None => again.search(&masks[1], skip, skip + 1),
                    };
                    assert!(found[0].1 == at, "the same instruction");
                    let real = matches!(found[0].2, Outcome::Shown(how) if how.starts_with(char::is_uppercase));
                    (if real { how } else { "a match by chance" }, format!("{function}+{offset:#x}: {text}"))
                }
                Outcome::Shown(how) => (how, format!("{function}+{offset:#x}: {text}")),
                Outcome::Other => ("other bytes", function),
                _ => continue,
            };
            *shown.entry((how, names[window.stage])).or_default().entry(place).or_default() += 1;
        }
    }
    let mut good = true;
    if stages.contains(&OPEN) {
        let machine = start::<false>(app, key, extra, message, &seeds[0], steps, addresses, true);
        let kept = rows_keep_pads(app, machine);
        let outcome = if kept { "no row left" } else { "A ROW LEFT WITHOUT ITS PADS" };
        println!("{}, a pass of rows with the call that writes the message left out: {outcome}", names[OPEN]);
        good &= kept;
    }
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

extern "C" {
    fn blake2x_open(seed: *mut [u8; 32], label: *const c_char);
    fn commit_seeds_open(seeds: *mut [[u8; 32]; 8]);
    fn commit_mask(seeds: *const [[u8; 32]; 8], index: u32) -> Gf;
    fn commit_pallas_pad(seeds: *const [[u8; 32]; 8], index: u32, value: *mut u64);
    fn commit_tail(seeds: *const [[u8; 32]; 8], offset: u32, out: *mut u8, length: u32);
}

/// The masks the C draws from a run's seeds: commit_layout.h's 751, its 31 Pallas pads, and
/// the 150 words of the bridge's pads. Then the streams that prove.c turns the seeds into.
#[allow(clippy::type_complexity)]
fn app_masks(seeds: &[[u8; 32]; 8]) -> (Vec<u128>, Vec<[u64; 4]>, Vec<u64>, [[u8; 32]; 8]) {
    let mut seeds = *seeds;
    // SAFETY: a commit_seeds_t is the first five of the seeds, and each buffer is as long as
    // what is written.
    unsafe {
        commit_seeds_open(&mut seeds);
        blake2x_open(&mut seeds[5], c"Hinoki/S1/row-salts".as_ptr());
        let masks =
            (0..751).map(|i| commit_mask(&seeds, i)).map(|mask| u128::from(mask.hi) << 64 | u128::from(mask.lo));
        let pad = |i| {
            let mut pad = [0; 4];
            commit_pallas_pad(&seeds, i, pad.as_mut_ptr());
            pad
        };
        let mut tail = vec![0; 300];
        commit_tail(&seeds, 0, tail.as_mut_ptr().cast(), 2400);
        (masks.collect(), (0..31).map(pad).collect(), tail, seeds)
    }
}

/// Searches the ARM code for a skipped instruction that lets a value out without its mask, a seed
/// or the spending key, in the stages with these numbers, or in all.
pub fn check_skips(directory: &Path, stages: &[usize]) -> bool {
    let core = core_key();
    let steps = STEPS.get().expect("the step stream");
    // Not zeros, which the search would find in any cleared memory.
    let (key, extra, message) = inputs(0x5e);
    let stages = if stages.is_empty() { &[0, 1, 2, 3, 4, 5, 6, 7, 8] } else { stages };
    let app = App::load(directory);
    check(&app, &STAGES, stages, (key, extra, message), &[0, 1].map(view_seeds), steps, &core.binary_addresses())
}
