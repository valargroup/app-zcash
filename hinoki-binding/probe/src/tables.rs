//! The tables the app is built with but for the gates', which are gates.rs's, each as the C header it
//! is in ../../app/src.

use ff::PrimeField;
use pasta_curves::pallas::Base;
use prover::DeviceKey;

use crate::{
    core_key, inputs, made,
    witness::{app_hash_bits, app_witness, tape, HashSites},
};

/// The app's opening_layout.h, from halo2's key.
pub fn opening_layout() -> String {
    let (levels, query_work) = core_key().opening_levels();
    let (trace, dual) = DeviceKey::trace_basis();
    assert_eq!(trace as u64, 0);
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
// packing. `hinoki-probe opening` writes this from halo2's key.

#ifndef OPENING_LAYOUT_H
#define OPENING_LAYOUT_H

#include <stdint.h>

#include \"gf.h\"

enum {{
  OPENING_QUERY_WORK = {query_work},  // The bits of work before a level's rows are picked.
  OPENING_FOLD_SAMPLES = {samples},  // The points every fold samples.
  OPENING_QUERIES_MOST = {},  // The most rows a level opens.
}};

// For each of the two levels: the rows it opens, and the bits of work before a fold's
// challenge and before a batch's.
static const uint8_t OPENING_QUERIES[2] = {};
static const uint8_t OPENING_FOLD_WORK[2] = {};
static const uint8_t OPENING_BATCH_WORK[2] = {};

// The bits of a word's high half that add up to its trace. The low half has none of them.
static const uint64_t OPENING_TRACE = 0x{:016x};

// The dual of the basis of bits under the trace: the trace of a bit's word times a dual word
// is one where the two have the same place and zero elsewhere.
static const gf_t OPENING_DUAL[128] = {{
{}
}};

#endif
",
        levels[0].queries.max(levels[1].queries),
        pair(&|i| levels[i].queries),
        pair(&|i| levels[i].fold_work),
        pair(&|i| levels[i].batch_work),
        trace >> 64,
        words.join("\n"),
    )
}

/// The app's commit_layout.h, from halo2's key.
pub fn commit_layout() -> String {
    let l = core_key().commit_layout();
    let runs = |runs: [(usize, usize); 2]| runs.map(|(a, b)| format!("{{{a}, {b}}}")).join(", ");
    let frame = l.frame.map(|byte| byte.to_string()).join(", ");
    format!(
        "\
// Where the message the prover commits to holds what, for the key switch statement.
// `hinoki-probe layout` writes this from halo2's key.

#ifndef COMMIT_LAYOUT_H
#define COMMIT_LAYOUT_H

#include <stdint.h>

enum {{
  COMMIT_DATA_WORDS = {},  // The words of the message that hold data.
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
    for (part, bytes) in (0u32..).zip(input.chunks_mut(64)) {
        let hash: [u8; 64] = made(b"hash input", &[i.to_le_bytes(), part.to_le_bytes()].concat());
        bytes.copy_from_slice(&hash[..bytes.len()]);
    }
    input
}

/// The prover's bits for the hashes of `input`, each with its address, in the circuit's order.
fn prover_hash_bits(key: &DeviceKey, input: &[u8; INPUT_BYTES]) -> Vec<(usize, bool)> {
    let bits: Vec<bool> = input.iter().flat_map(|byte| (0..8).map(move |bit| byte >> bit & 1 != 0)).collect();
    key.binary_witness(&bits).expect("the circuit's bits")
}

/// The app's cell_steps.h: the witness program of the key, as cell_bits.c follows it.
///
/// A view is left out, because its bits are written by the step it looks at. A value is kept
/// only if a later one reads it, and is then named by how many values were kept since.
pub fn cell_steps() -> String {
    use prover::WitnessStepKind as Kind;
    const WIDTHS: [usize; 4] = [1, 4, 64, 255];
    let steps = core_key().witness_steps();
    // Where each public value is among those witness.c writes: the instance's columns one
    // after the other.
    let (key, extra, message) = inputs(0x17);
    let (instance, _, _) = tape(&app_witness(key, extra, message));
    let column_start = |column: usize| instance[..column].iter().map(Vec::len).sum::<usize>();

    let terms_of = |kind: &Kind| -> Vec<usize> {
        let Kind::Evaluate { linear, products, .. } = kind else {
            return Vec::new();
        };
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
    // The steps whose values are a bit: a cell that wide, or a product of such values alone.
    let mut bit = vec![false; steps.len()];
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
                bit[i] = step.width == 1;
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
                    let and = sums.iter().all(|terms| matches!(terms[..], [(term, by)] if bit[term] && by == one));
                    bit[i] = and && zero && linear.is_empty() && products.len() == 1 && weight == 0;
                    shape.extend([weight, u8::from(and) << 7 | sums.len() as u8]);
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
    let starts: Vec<u8> =
        shapes.iter().scan(0, |at, shape| Some(std::mem::replace(at, *at + shape.len()) as u8)).collect();
    bytes(&mut out, &starts);
    out += "};\nstatic const uint64_t CELL_WEIGHTS[][4] = {\n";
    for weight in &weights {
        let words = weight.as_chunks::<8>().0.iter().map(|word| u64::from_le_bytes(*word));
        out += &row(&[format!("{{{}}}", words.map(|word| format!("{word:#018x}")).collect::<Vec<_>>().join(", "))]);
    }
    out += "};\n";
    out
}

/// The app's hash_sites.h: which bits of the words hash_bits.c works out are in the witness.
///
/// The circuit commits a bit of a word only where it is neither a constant nor already
/// committed, which follows from the hashes' constants and input lengths. This has hash_bits.c
/// write every bit of every word for `SAMPLES` inputs, and keeps the bits that are the
/// circuit's next one on all of them and in the same run of addresses.
pub fn hash_sites() -> String {
    let key = core_key();
    let blocks: usize = HASH_BYTES.iter().map(|bytes| bytes.div_ceil(BLOCK_BYTES)).sum();
    let (masks, kinds) = ([0u64, !0, !0 >> 1], [[1u8, 1, 1, 2, 2, 1, 1, 1, 2, 2]]);
    let mixes = vec![0u8; blocks * MIXES];
    let every = HashSites { start: [0; 2], masks: masks.as_ptr(), kinds: kinds.as_ptr(), mixes: mixes.as_ptr() };
    // A bit's values over the samples, for the circuit's bits and for the app's.
    let (mut circuit, mut app, mut addresses) = (Vec::new(), Vec::new(), Vec::new());
    for sample in 0..SAMPLES {
        let input = hash_input(sample);
        let expected = prover_hash_bits(&key, &input);
        let made = app_hash_bits(&every, &input);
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

/// The app's bindings.h: the equalities that tie the hash circuit's bits to the rest of the
/// witness, as runs. A run's equalities are the same width, their slots follow each other, and
/// their cells are a fixed step apart.
pub fn bindings() -> String {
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
                let fits = if *count == 1 { next.unsigned_abs() == width } else { next == *step * *count as isize };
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
         // `hinoki-probe bindings` writes this from halo2's key.\n\n\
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
pub fn schedule() -> String {
    let key = core_key();
    let [gates, products] = key.binary_counts().expect("a compact schedule");
    let (stream, derived) = key.step_stream();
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
        stream.len(),
        addresses.len(),
    )
}
