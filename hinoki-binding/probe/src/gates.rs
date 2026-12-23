//! The app's gate_program.h and gate_steps.h: the key's gate equations as the tables
//! gate_rounds.c and gate_weights.c follow.

use std::collections::HashMap;

use ff::{Field, PrimeField};
use pasta_curves::pallas::Base;

use crate::plonk::hinoki::{DeviceKey, GateEquation, WitnessStep, WitnessStepKind as Kind};

/// The widths a slot can have, which a slot's record names by its place here.
const WIDTHS: [usize; 9] = [1, 2, 4, 8, 20, 23, 40, 64, 255];
/// The register number that keeps no value.
const NO_REGISTER: u8 = 31;

/// A sum of values, each added or taken away.
type Signed = Vec<(usize, bool)>;

/// A product of the gate equations: its equation, its weight and its two sums of steps.
struct Product {
    equation: usize,
    weight: [u8; 32],
    sums: [Signed; 2],
}

/// The products in the prover's order. Every weight inside a sum is one or minus one.
fn products(equations: &[GateEquation]) -> Vec<Product> {
    let (one, minus_one) = (Base::ONE.to_repr(), (-Base::ONE).to_repr());
    let signed = |form: &Vec<(usize, [u8; 32])>| -> Signed {
        let sign = |weight: &[u8; 32]| {
            assert!(*weight == one || *weight == minus_one, "a product's sum with a weight");
            *weight == minus_one
        };
        form.iter().map(|(step, weight)| (*step, sign(weight))).collect()
    };
    let of = |(equation, e): (usize, &GateEquation)| {
        let product = move |(weight, [left, right]): &([u8; 32], [_; 2])| Product {
            equation,
            weight: *weight,
            sums: [signed(left), signed(right)],
        };
        e.products.iter().map(product).collect::<Vec<_>>()
    };
    equations.iter().enumerate().flat_map(of).collect()
}

/// A table of distinct field values, each written as itself times 2^256.
#[derive(Default)]
struct Weights {
    index: HashMap<[u8; 32], usize>,
    values: Vec<[u8; 32]>,
}

impl Weights {
    /// The place of `value`, which is added if it is new.
    fn entry(&mut self, value: &[u8; 32]) -> usize {
        *self.index.entry(*value).or_insert_with(|| {
            self.values.push(*value);
            self.values.len() - 1
        })
    }

    /// The table as a C array of four words a value.
    fn write(&self, name: &str) -> String {
        let radix = Base::from(2).pow([256]);
        let mut out = format!("static const uint64_t {name}[][4] = {{\n");
        for value in &self.values {
            let value = Option::<Base>::from(Base::from_repr(*value)).expect("a field value");
            let words = (value * radix).to_repr();
            let words = words.as_chunks::<8>().0.iter().map(|word| u64::from_le_bytes(*word));
            let words = words.map(|word| format!("{word:#018x}")).collect::<Vec<_>>();
            out += &format!("    {{{}}},\n", words.join(", "));
        }
        out + "};\n"
    }
}

/// A C array of numbers, 16 to a row.
fn array<T: ToString>(kind: &str, name: &str, values: &[T]) -> String {
    let mut out = format!("static const {kind} {name}[] = {{\n");
    for row in values.chunks(16) {
        out += &format!("    {},\n", row.iter().map(T::to_string).collect::<Vec<_>>().join(", "));
    }
    out + "};\n"
}

/// Each step's place among the values cell_bits.c makes, which a view has none of.
fn value_indices(steps: &[WitnessStep]) -> Vec<Option<usize>> {
    let mut next = 0;
    let index = |step: &WitnessStep| match step.kind {
        Kind::View => None,
        Kind::Other => panic!("a step cell_bits.c has no rule for"),
        _ => {
            next += 1;
            Some(next - 1)
        }
    };
    steps.iter().map(index).collect()
}

/// The app's gate_program.h: for each value cell_bits.c makes, the register that keeps it
/// and the products that can run once it is there.
///
/// A product runs when the last of its values is made, and no sooner than the product before
/// it. A value's register is free again after the last product that reads it.
pub fn gate_program(key: &DeviceKey) -> String {
    let steps = key.witness_steps();
    let equations = key.gate_equations().expect("a relation the app's code follows");
    let products = products(&equations);
    let value_of = value_indices(&steps);
    let values = value_of.iter().flatten().count();
    let value = |step: usize| value_of[step].expect("a product reads no view");

    // When each product runs, and the last run that reads each value.
    let mut runs_at = Vec::with_capacity(products.len());
    let mut last_read = vec![None::<usize>; values];
    let mut at = 0;
    for product in &products {
        let read = product.sums.iter().flatten().map(|&(step, _)| value(step));
        at = at.max(read.clone().max().expect("a product reads a value"));
        runs_at.push(at);
        read.for_each(|value| last_read[value] = Some(at));
    }

    let mut program = Vec::<u8>::new();
    let mut register_of = vec![NO_REGISTER; values];
    // The registers in use, each with the last run that reads it.
    let mut held = Vec::<(u8, usize)>::new();
    let (mut registers, mut next, mut skipped) = (0u8, 0usize, 0usize);
    for made in 0..values {
        held.retain(|&(_, last)| last >= made);
        let count = runs_at[next..].iter().take_while(|&&at| at == made).count();
        if last_read[made].is_none() && count == 0 {
            // A run of values that no product reads is one byte.
            if skipped > 0 && skipped < 128 {
                *program.last_mut().expect("the run's byte") += 1;
            } else {
                program.push(0x80);
                skipped = 0;
            }
            skipped += 1;
            continue;
        }
        skipped = 0;
        if let Some(last) = last_read[made] {
            let free = (0..NO_REGISTER).find(|r| held.iter().all(|(used, _)| used != r));
            register_of[made] = free.expect("more values at once than registers");
            registers = registers.max(register_of[made] + 1);
            held.push((register_of[made], last));
        }
        program.push(register_of[made] | (count.min(3) as u8) << 5);
        if count >= 3 {
            program.push(u8::try_from(count).expect("a byte of products"));
        }
        for product in &products[next..next + count] {
            let [left, right] = &product.sums;
            assert!((1..=4).contains(&left.len()) && (1..=4).contains(&right.len()));
            program.push((left.len() - 1) as u8 | ((right.len() - 1) as u8) << 2);
            for &(step, minus) in left.iter().chain(right) {
                program.push(register_of[value(step)] | u8::from(minus) << 7);
            }
        }
        next += count;
    }
    assert_eq!(next, products.len(), "every product runs");

    let mut out = String::from("// Written by hinoki-probe program. See gate_rounds.h.\n");
    out += &format!("enum {{ GATE_REGISTERS = {registers}, GATE_VALUES = {values} }};\n");
    out + &array("uint8_t", "GATE_PROGRAM", &program)
}

/// The app's gate_steps.h: what the transcript takes from the key, the weights of the gate
/// equations, and for each slot of the witness, in the order of its bits, the equations and
/// products that read it.
///
/// `columns` is how many values each column of the instance has.
pub fn gate_steps(key: &DeviceKey, columns: &[usize]) -> String {
    let steps = key.witness_steps();
    let equations = key.gate_equations().expect("a relation the app's code follows");
    let products = products(&equations);
    let (digest, log_rows) = key.transcript_head();
    let log = |count: usize| count.next_power_of_two().ilog2();
    let column_start = |column: usize| columns[..column].iter().sum::<usize>();

    // What reads each step: an equation with a weight, or a product in one of its sums.
    let (mut linear, mut of_products) = (Weights::default(), Weights::default());
    let minus_one = (-Base::ONE).to_repr();
    for sign in [Base::ONE.to_repr(), minus_one] {
        linear.entry(&sign);
    }
    let mut terms = vec![Vec::<u32>::new(); steps.len()];
    for (equation, e) in equations.iter().enumerate() {
        for (step, weight) in &e.linear {
            terms[*step].push((equation << 11 | linear.entry(weight)) as u32);
        }
    }
    for (index, product) in products.iter().enumerate() {
        for (side, sum) in product.sums.iter().enumerate() {
            for &(step, minus) in sum {
                terms[step].push((1 + side as u32) << 22 | (index as u32) << 11 | u32::from(minus));
            }
        }
    }
    let constants: Vec<u16> = equations
        .iter()
        .enumerate()
        .filter(|(_, e)| e.constant != [0; 32])
        .flat_map(|(equation, e)| [equation as u16, linear.entry(&e.constant) as u16])
        .collect();
    let public: Vec<u16> = equations
        .iter()
        .enumerate()
        .filter_map(|(equation, e)| Some((equation, e.public?)))
        .flat_map(|(equation, (column, row))| [equation as u16, (column_start(column) + row) as u16])
        .collect();
    assert!(equations.len() <= 1 << 11 && products.len() <= 1 << 11 && linear.values.len() <= 1 << 11);

    // The slots that something reads, by address.
    let mut order: Vec<usize> = (0..steps.len()).filter(|&step| !terms[step].is_empty()).collect();
    order.sort_by_key(|&step| (steps[step].bit, steps[step].width, step));
    // The bit stage adds each 20-bit limb of a slot to its bits' weights and then folds the
    // bits that no later limb or slot reaches. This is the most bits it has waiting.
    let (mut reach, mut ahead) = (0, 0);
    for (index, &step) in order.iter().enumerate() {
        let (bit, width) = (steps[step].bit, steps[step].width);
        let next = order.get(index + 1).map_or(usize::MAX, |&next| steps[next].bit);
        let mut cursor = bit;
        for limb in (bit..bit + width).step_by(20) {
            let end = (limb + 20).min(bit + width);
            reach = reach.max(end);
            ahead = ahead.max(reach - cursor);
            cursor = cursor.max(end.min(next));
        }
    }
    let mut records = Vec::<u8>::new();
    let mut address = 0;
    for step in order {
        let (bit, count) = (steps[step].bit, terms[step].len());
        let width = WIDTHS.iter().position(|&width| width == steps[step].width);
        if bit - address < 255 {
            records.push((bit - address) as u8);
        } else {
            assert!(bit < 1 << 24, "an address past three bytes");
            records.extend([255, bit as u8, (bit >> 8) as u8, (bit >> 16) as u8]);
        }
        address = bit;
        records.push(width.expect("a slot of another width") as u8 | ((count - 1).min(15) as u8) << 4);
        if count > 15 {
            records.push(u8::try_from(count).expect("a byte of terms"));
        }
        records.extend(terms[step].iter().flat_map(|term| term.to_le_bytes().into_iter().take(3)));
    }

    let bytes = |values: &[u8]| values.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
    let mut out = String::from("// Written by hinoki-probe gates. See gate_key.h.\n");
    let (log_bits, active_bits, column_bits) = key.bit_layout();
    out += &format!(
        "enum {{\n  GATE_EQUATIONS_LOG = {},\n  GATE_PRODUCTS_LOG = {},\n  GATE_LOG_ROWS = {log_rows},\n  GATE_ARITHMETIC_END = {},\n  GATE_LOG_BITS = {log_bits},\n  GATE_ACTIVE_BITS = {active_bits},\n  GATE_COLUMN_BITS = {column_bits},\n  GATE_AHEAD = {ahead},\n}};\n",
        log(equations.len()),
        log(products.len()),
        steps.iter().map(|step| step.bit + step.width).max().expect("a step"),
    );
    out += &format!("static const uint8_t GATE_DOMAIN[] = {{{}}};\n", bytes(key.domain()));
    out += &format!("static const uint8_t GATE_DIGEST[] = {{{}}};\n", bytes(&digest));
    let columns: Vec<u8> = columns.iter().map(|&count| count as u8).collect();
    out += &format!("static const uint8_t GATE_INSTANCE[] = {{{}}};\n", bytes(&columns));
    let widths: Vec<u8> = WIDTHS.iter().map(|&width| width as u8).collect();
    out += &format!("static const uint8_t GATE_WIDTHS[] = {{{}}};\n", bytes(&widths));
    let equation_of: Vec<u16> = products.iter().map(|product| product.equation as u16).collect();
    let weight_of: Vec<u16> =
        products.iter().map(|product| of_products.entry(&product.weight) as u16).collect();
    out += &array("uint16_t", "GATE_PRODUCT_EQUATION", &equation_of);
    out += &array("uint16_t", "GATE_PRODUCT_WEIGHT", &weight_of);
    out += &of_products.write("GATE_WEIGHTS");
    out += &array("uint8_t", "GATE_TERMS", &records);
    out += &linear.write("GATE_LINEAR");
    out += &array("uint16_t", "GATE_CONSTANTS", &constants);
    out + &array("uint16_t", "GATE_PUBLIC", &public)
}
