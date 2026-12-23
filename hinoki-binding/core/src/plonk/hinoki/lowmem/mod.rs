//! A small-space Hinoki prover for devices with a few megabytes of RAM.
//!
//! [`DeviceKey`] keeps only what the prover needs and regenerates the rest,
//! and its proofs are byte-identical to [`HinokiKey`]'s given the same
//! randomness, so the unmodified verifier accepts them.
//!
//! Ledger: a device proves with [`DeviceKey::prove_with_tape`]. What halo2's
//! prover takes from a `Device` comes from `crate::hinoki`.

pub(in crate::plonk::hinoki) mod compact;
pub(in crate::plonk::hinoki) use compact::CompactBinary;

use alloc::{string::String, vec, vec::Vec};
use pasta_curves::pallas::Base as Fp;

#[cfg(feature = "std")]
use crate::plonk::Circuit;

use super::{binary_field::F128, HinokiKey, HinokiProof};
#[cfg(not(target_arch = "wasm32"))]
use super::{circuit::relation::Packed, pcs::CommittedWitness};
#[cfg(not(target_arch = "wasm32"))]
pub use super::circuit::relation::{GateEquation, WitnessStep, WitnessStepKind};

/// How the current thread proves. Without `std` there is one mode for the
/// whole program, so such a build proves one proof at a time.
#[derive(Clone, Copy)]
struct Mode {
    lowmem: bool,
}

impl Mode {
    const STOCK: Self = Self { lowmem: false };
}

#[cfg(feature = "std")]
thread_local! {
    static MODE: core::cell::Cell<Mode> = const { core::cell::Cell::new(Mode::STOCK) };
}

#[cfg(feature = "std")]
fn mode() -> Mode {
    MODE.with(|mode| mode.get())
}

/// Sets the mode and returns the one it replaces.
#[cfg(feature = "std")]
fn replace_mode(next: Mode) -> Mode {
    MODE.with(|mode| mode.replace(next))
}

#[cfg(not(feature = "std"))]
static MODE: spin::Mutex<Mode> = spin::Mutex::new(Mode::STOCK);

#[cfg(not(feature = "std"))]
fn mode() -> Mode {
    *MODE.lock()
}

/// Sets the mode and returns the one it replaces.
#[cfg(not(feature = "std"))]
fn replace_mode(next: Mode) -> Mode {
    core::mem::replace(&mut *MODE.lock(), next)
}

/// Whether the current thread is proving with a [`DeviceKey`].
pub(in crate::plonk::hinoki) fn active() -> bool {
    // Ledger: this build only ever proves with a `DeviceKey`, and saying so here lets the
    // compiler drop the full-memory prover, which the app's flash has no room for.
    true
}

/// Keeps this thread proving in low memory until dropped, then restores the
/// previous mode, so a panic can't leave the mode set for later proofs on
/// the thread.
struct LowMemory(Mode);

impl LowMemory {
    /// Switches this thread to low-memory proving.
    fn enter() -> Self {
        Self(replace_mode(Mode { lowmem: true }))
    }
}

impl Drop for LowMemory {
    /// Restores the mode from before [`LowMemory::enter`].
    fn drop(&mut self) {
        replace_mode(self.0);
    }
}

/// [`LiveMap`] grows when more than `MAX_LOAD_NUMERATOR /
/// MAX_LOAD_DENOMINATOR` of its buckets hold keys, which keeps its probe runs
/// short.
const MAX_LOAD_NUMERATOR: usize = 3;
/// See [`MAX_LOAD_NUMERATOR`].
const MAX_LOAD_DENOMINATOR: usize = 4;
/// Lines in [`LiveMap`]'s cache.
const CACHE_LINES: usize = 256;

/// Field accumulators for the slots and derived wires that are live during a
/// reverse walk, in an open-addressed table with backward-shift deletion.
///
/// A small direct-mapped cache sits in front of the table. It is held inline,
/// so on a device it lives on the on-chip stack while the table is in PSRAM,
/// and it takes about a third of the binding proof's adds. A key's sum can be
/// split between the cache and the table.
pub(in crate::plonk::hinoki) struct LiveMap {
    keys: Vec<u32>,
    values: Vec<F128>,
    len: usize,
    cache_keys: [u32; CACHE_LINES],
    cache_values: [F128; CACHE_LINES],
}

impl LiveMap {
    const EMPTY: u32 = u32::MAX;

    /// An empty table with the fewest buckets that hold `peak` keys under the
    /// load limit. It grows if a walk holds more.
    pub(in crate::plonk::hinoki) fn new(peak: usize) -> Self {
        let buckets = (peak * MAX_LOAD_DENOMINATOR)
            .div_ceil(MAX_LOAD_NUMERATOR)
            .next_power_of_two();
        Self {
            keys: vec![Self::EMPTY; buckets],
            values: vec![F128::ZERO; buckets],
            len: 0,
            cache_keys: [Self::EMPTY; CACHE_LINES],
            cache_values: [F128::ZERO; CACHE_LINES],
        }
    }

    #[inline]
    fn line(key: u32) -> usize {
        (key ^ key >> 16) as usize & (CACHE_LINES - 1)
    }

    #[inline]
    fn home(&self, key: u32) -> usize {
        (key.wrapping_mul(0x9E37_79B1) as usize) & (self.keys.len() - 1)
    }

    /// Add `value` to the accumulator for `key`.
    #[inline]
    pub(in crate::plonk::hinoki) fn add(&mut self, key: u32, value: F128) {
        let line = Self::line(key);
        let cached = self.cache_keys[line];
        if cached == key {
            self.cache_values[line] += value;
            return;
        }
        let evicted = core::mem::replace(&mut self.cache_values[line], value);
        self.cache_keys[line] = key;
        if cached != Self::EMPTY {
            self.table_add(cached, evicted);
        }
    }

    /// Add `value` to `key`'s entry in the table.
    fn table_add(&mut self, key: u32, value: F128) {
        let mask = self.keys.len() - 1;
        let mut i = self.home(key);
        loop {
            let k = self.keys[i];
            if k == key {
                self.values[i] += value;
                return;
            }
            if k == Self::EMPTY {
                self.keys[i] = key;
                self.values[i] = value;
                self.len += 1;
                if MAX_LOAD_DENOMINATOR * self.len > MAX_LOAD_NUMERATOR * self.keys.len() {
                    self.grow();
                }
                return;
            }
            i = (i + 1) & mask;
        }
    }

    /// Doubles the buckets and reinserts every key.
    fn grow(&mut self) {
        let size = 2 * self.keys.len();
        let keys = core::mem::replace(&mut self.keys, vec![Self::EMPTY; size]);
        let values = core::mem::replace(&mut self.values, vec![F128::ZERO; size]);
        self.len = 0;
        for (k, v) in keys.into_iter().zip(values) {
            if k != Self::EMPTY {
                self.table_add(k, v);
            }
        }
    }

    /// Remove and return the accumulator for `key`, or zero.
    #[inline]
    pub(in crate::plonk::hinoki) fn take(&mut self, key: u32) -> F128 {
        let line = Self::line(key);
        let mut value = F128::ZERO;
        if self.cache_keys[line] == key {
            self.cache_keys[line] = Self::EMPTY;
            value = self.cache_values[line];
        }
        value + self.table_take(key)
    }

    /// Remove and return `key`'s entry in the table, or zero.
    fn table_take(&mut self, key: u32) -> F128 {
        let mask = self.keys.len() - 1;
        let mut i = self.home(key);
        loop {
            let k = self.keys[i];
            if k == Self::EMPTY {
                return F128::ZERO;
            }
            if k == key {
                break;
            }
            i = (i + 1) & mask;
        }
        let value = self.values[i];
        self.len -= 1;
        // Shift later members of the probe run back into the hole.
        let mut hole = i;
        let mut j = i;
        loop {
            j = (j + 1) & mask;
            let k = self.keys[j];
            if k == Self::EMPTY {
                break;
            }
            let home = self.home(k);
            let distance_hole = hole.wrapping_sub(home) & mask;
            let distance_j = j.wrapping_sub(home) & mask;
            if distance_hole <= distance_j {
                self.keys[hole] = k;
                self.values[hole] = self.values[j];
                hole = j;
            }
        }
        self.keys[hole] = Self::EMPTY;
        value
    }

    /// Remove every remaining entry, visiting each key once.
    pub(in crate::plonk::hinoki) fn drain(&mut self, mut visit: impl FnMut(u32, F128)) {
        for line in 0..CACHE_LINES {
            let key = core::mem::replace(&mut self.cache_keys[line], Self::EMPTY);
            if key != Self::EMPTY {
                self.table_add(key, self.cache_values[line]);
            }
        }
        for (k, v) in self.keys.iter_mut().zip(&self.values) {
            if *k != Self::EMPTY {
                visit(*k, *v);
                *k = Self::EMPTY;
            }
        }
        self.len = 0;
    }
}

/// The format version [`DeviceKey::to_bytes`] writes first. A device reads
/// only keys of its own version.
#[cfg(any(feature = "device-key", feature = "device-prover"))]
const DEVICE_KEY_VERSION: u8 = 1;

/// Ledger: where the commitment's message holds what, for `hinoki-probe layout` to write the
/// app's commit_layout.h from. A run of threes is a range of pads or masks whose every third is
/// the product of the two before it.
#[cfg(not(target_arch = "wasm32"))]
pub struct CommitLayout {
    /// The words at the message's end that hold data, and the mixer's lanes.
    pub data_words: usize,
    pub final_lanes: usize,
    /// The bytes that name the commitment's policy to a transcript.
    pub frame: [u8; 6],
    /// Of the data's words: the first the bridge pads, the first that pads a round and how
    /// many do, and the first of a Pallas pad, which is two words.
    pub tail: usize,
    pub rounds: usize,
    pub round_count: usize,
    pub pallas: usize,
    /// The Pallas pads and their runs of threes.
    pub pallas_count: usize,
    pub pallas_triples: [(usize, usize); 2],
    /// The first mask among the data's words, the masks and their runs of threes.
    pub masks: usize,
    pub mask_count: usize,
    pub mask_triples: [(usize, usize); 2],
    /// The bytes of a nonce in the opening's streams.
    pub work_bytes: usize,
}

/// The prover's key in device form.
pub struct DeviceKey {
    key: HinokiKey,
}

impl core::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceKey").finish_non_exhaustive()
    }
}

#[cfg(feature = "device-key")]
impl HinokiKey {
    /// Convert a compiled key into its device form.
    pub fn into_device(self) -> DeviceKey {
        let mut key = self;
        key.relation.binary.compact();
        DeviceKey { key }
    }
}

impl DeviceKey {
    /// Prove as [`HinokiKey::prove_circuit_with_binary`] does, in small space.
    #[cfg(feature = "std")]
    pub fn prove_circuit_with_binary<C: Circuit<Fp>>(
        &self,
        circuit: &C,
        instance: &[&[Fp]],
        inputs: &[bool],
    ) -> Result<HinokiProof, String> {
        let _mode = LowMemory::enter();
        self.key
            .prove_circuit_with_binary(circuit, instance, inputs)
    }

    /// The advice values the prover reads for this circuit, in the order it
    /// reads them, so a device without the circuit's synthesizer can prove
    /// from them with [`DeviceKey::prove_with_tape`].
    #[cfg(feature = "std")]
    pub fn witness_tape<C: Circuit<Fp>>(
        &self,
        circuit: &C,
        instance: &[&[Fp]],
        inputs: &[bool],
    ) -> Result<Vec<Fp>, String> {
        let advice = self
            .key
            .circuit_advice(circuit, instance, &self.key.advice_selection)?;
        let tape = core::cell::RefCell::new(Vec::new());
        self.key
            .relation
            .witness_from_advice(instance, inputs, |cell| {
                let value = advice[self
                    .key
                    .advice_selection
                    .rank(cell)
                    .expect("compiled advice read")];
                tape.borrow_mut().push(value);
                value
            })?;
        Ok(tape.into_inner())
    }

    /// Prove from a [`DeviceKey::witness_tape`]. The proof is the one
    /// [`DeviceKey::prove_circuit_with_binary`] makes with the same randomness.
    /// A tape with more or fewer values than the key reads is an error.
    ///
    /// Ledger: this is how the app proves. halo2's synthesizer takes twice the flash an app may
    /// have, so the build leaves it out.
    pub fn prove_with_tape(
        &self,
        instance: &[&[Fp]],
        inputs: &[bool],
        tape: Vec<Fp>,
    ) -> Result<HinokiProof, String> {
        if tape.len() != self.key.relation.advice_cells().count() {
            return Err("advice tape length differs from the key's advice reads".into());
        }
        let next = core::cell::Cell::new(0);
        let _mode = LowMemory::enter();
        self.key.prove_with_advice(instance, inputs, move |_| {
            let value = tape[next.get()];
            next.set(next.get() + 1);
            value
        })
    }

    /// The key as `DeviceKey::from_bytes` reads it: in postcard, the format
    /// version, the transcript domain the key binds with its length, and the
    /// key. [`DeviceKey::into_bytes_and_frames`] writes it with the schedule
    /// frames apart.
    ///
    /// `from_bytes` checks the version and the domain and that nothing follows
    /// the key. That catches a mismatched or truncated key, not a malicious
    /// one, so a device must authenticate the bytes, for example by checking a
    /// digest pinned in its firmware.
    #[cfg(feature = "device-key")]
    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&(DEVICE_KEY_VERSION, self.key.domain, &self.key))
            .expect("the key serializes")
    }

    /// The advice cells of a [`DeviceKey::witness_tape`] in its order, as columns and rows.
    ///
    /// Ledger: the app writes the tape without the circuit, in an order made from this.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn advice_cells(&self) -> Vec<(usize, usize)> {
        let relation = &self.key.relation;
        relation
            .advice_cells()
            .map(|cell| (cell / relation.rows, cell % relation.rows))
            .collect()
    }

    /// Ledger: the witness program, for `hinoki-probe` to write the app's cell_steps.h from. See
    /// [`WitnessStep`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn witness_steps(&self) -> Vec<WitnessStep> {
        self.key.relation.witness_steps()
    }

    /// Ledger: the gate equations, for `hinoki-probe` to write the app's gate_steps.h from. See
    /// [`GateEquation`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn gate_equations(&self) -> Option<Vec<GateEquation>> {
        self.key.relation.gate_equations()
    }

    /// Ledger: what a proof's transcript takes from the key before the instance: the relation's
    /// digest and the base-two logarithm of the witness grid's rows.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn transcript_head(&self) -> ([u8; 32], usize) {
        (self.key.circuit_digest(), self.key.shape.log_rows())
    }

    /// Ledger: the bit sumcheck's size: the base-two logarithm of the witness grid's bits, how
    /// many of them the arithmetic slots can be in, and the bits of a bridge column's sum.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn bit_layout(&self) -> (usize, usize, usize) {
        let shape = self.key.shape;
        let active = self.key.opening.active_columns() * shape.rows();
        (shape.log_bits(), active, self.key.column_bits())
    }

    /// Ledger: the packed witness of a tape as its 64-bit words, for `hinoki-probe` to check the
    /// app's hash_bits.c and cell_bits.c against.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn packed_witness(
        &self,
        instance: &[&[Fp]],
        inputs: &[bool],
        tape: &[Fp],
    ) -> Result<Vec<u64>, &'static str> {
        if tape.len() != self.key.relation.advice_cells().count() {
            return Err("advice tape length differs from the key's advice reads");
        }
        let next = core::cell::Cell::new(0);
        let (packed, _, _) = self.key.relation.witness_from_advice(instance, inputs, |_| {
            next.set(next.get() + 1);
            tape[next.get() - 1]
        })?;
        Ok(packed.words)
    }

    /// Ledger: rows of the commitment's code for a message, for `hinoki-probe`. See
    /// `Policy::code_rows`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn code_rows(&self, message: &[[u8; 16]], positions: &[usize]) -> Option<Vec<[u8; 16]>> {
        self.key.beep.code_rows(message, positions)
    }

    /// Ledger: the prover's commit stage for a tape, with the seeds its build's `fill_random`
    /// gives: the commitment's root, the mixer's seed and the binding values. `hinoki-probe`
    /// checks the app's commit stage against these.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn commit_stage(
        &self,
        instance: &[&[Fp]],
        inputs: &[bool],
        tape: &[Fp],
    ) -> Result<([u8; 32], [u8; 32], [u8; 32]), &'static str> {
        let mut witness = Packed {
            words: self.packed_witness(instance, inputs, tape)?,
        };
        witness.words.resize((1 << self.key.shape.log_bits()) / 64, 0);
        let padding = self.key.opening.pad(&witness).ok_or("no bridge pads")?;
        let commitment =
            CommittedWitness::new(&self.key.beep, &padding.witness, self.key.binary_masks)
                .ok_or("no commitment")?;
        let binding = commitment.binding(&self.key.beep);
        Ok((commitment.root().0, binding.mixer_seed, binding.values))
    }

    /// Ledger: where the commitment's message holds what. See `CommitLayout`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn commit_layout(&self) -> CommitLayout {
        let (data_words, final_lanes) = self.key.beep.mixer();
        let ([tail, rounds, pallas, masks], pallas_count, pallas_triples) =
            self.key.opening.pads();
        let (mask_count, mask_triples) = self.key.binary_masks.triples();
        CommitLayout {
            data_words,
            final_lanes,
            frame: self.key.beep.frame(),
            tail,
            rounds,
            round_count: 2 * self.key.shape.log_bits(),
            pallas,
            pallas_count,
            pallas_triples,
            masks,
            mask_count,
            mask_triples,
            work_bytes: if self.key.relation.compact_opening_work() { 2 } else { 8 },
        }
    }

    /// Ledger: what the opening takes from the policy at each of its two levels, and the
    /// query work. See `Policy::opening_levels`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn opening_levels(&self) -> ([super::pcs::OpeningLevel; 2], usize) {
        self.key.beep.opening_levels()
    }

    /// Ledger: the trace's mask and the dual basis of the opening's trace packing.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn trace_basis() -> (u128, Vec<[u8; 16]>) {
        let (trace, dual) = super::pcs::trace_basis();
        (trace, dual.iter().map(|word| word.to_bytes()).collect())
    }

    /// The binary circuit's bits for `inputs` in slot order, each with its address in the
    /// packed witness.
    ///
    /// Ledger: `hinoki-probe` checks the app's `hash_bits.c` against these.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn binary_witness(&self, inputs: &[bool]) -> Result<Vec<(usize, bool)>, &'static str> {
        let relation = &self.key.relation;
        let placement = relation
            .separated_binary
            .as_ref()
            .ok_or("the key's binary witness is not separated")?;
        let bits = relation.binary.evaluate(inputs)?;
        Ok(bits
            .into_iter()
            .enumerate()
            .map(|(slot, bit)| (placement.address(slot), bit))
            .collect())
    }

    /// The binary circuit's gates, product gates and derived wires.
    ///
    /// Ledger: `hinoki-probe schedule` writes the app's schedule.h from these.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn binary_counts(&self) -> Option<[usize; 3]> {
        let compact = self.key.relation.binary.compact.as_ref()?;
        Some([compact.gates, compact.products, compact.derived])
    }

    /// The witness address of every slot of the binary circuit, in the slots' order.
    ///
    /// Ledger: `hinoki-probe witness` checks the app's hash bits come in this order.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn binary_addresses(&self) -> Vec<u32> {
        let Some(placement) = self.key.relation.separated_binary.as_ref() else {
            return Vec::new();
        };
        placement
            .address_runs()
            .flat_map(|(start, len)| start as u32..(start + len) as u32)
            .collect()
    }

    /// The equalities that tie the binary circuit's bits to the rest of the witness, in order:
    /// each one's first slot with that slot's address, its width, and what it is tied to, the
    /// address and width of a cell's bits or a constant's bytes.
    ///
    /// Ledger: `hinoki-probe bindings` writes the app's table of them from these.
    #[cfg(not(target_arch = "wasm32"))]
    #[allow(clippy::type_complexity)]
    pub fn binary_bindings(&self) -> Vec<(usize, usize, usize, Result<(usize, usize), [u8; 32]>)> {
        use crate::plonk::hinoki::circuit::relation::BoundBits;
        let Some(placement) = self.key.relation.separated_binary.as_ref() else {
            return Vec::new();
        };
        placement
            .bindings
            .iter()
            .map(|binding| {
                let bits = match &binding.bits {
                    BoundBits::Cell(slot) => Ok((slot.bit, slot.width)),
                    BoundBits::Constant(value) => Err(*value),
                };
                (binding.start, placement.address(binding.start), binding.width, bits)
            })
            .collect()
    }

    /// The binary circuit's product gates for `inputs`, in order: each gate's number and its
    /// two operands.
    ///
    /// Ledger: `hinoki-probe` checks the app's `hash_bits.c` against these.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn binary_products(&self, inputs: &[bool]) -> Result<Vec<(usize, [bool; 2])>, &'static str> {
        let binary = &self.key.relation.binary;
        let compact = binary.compact.as_ref().ok_or("the key's schedule is not compact")?;
        let mut operands = Vec::with_capacity(compact.products);
        binary.evaluate_recording_products(inputs, |pair| operands.push(pair))?;
        Ok(compact.product_gates().zip(operands).collect())
    }

    /// Whether a [`DeviceKey::prove_with_tape`] with these values would prove a true statement.
    ///
    /// Ledger: for checking the tape the app writes.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn satisfied(&self, instance: &[&[Fp]], inputs: &[bool], tape: &[Fp]) -> bool {
        let relation = &self.key.relation;
        let next = core::cell::Cell::new(0);
        let advice = |_| tape[next.replace(next.get() + 1)];
        tape.len() == relation.advice_cells().count()
            && relation
                .witness_from_advice(instance, inputs, advice)
                .is_ok_and(|(_, values, _)| relation.satisfied(&values, instance))
    }

    /// Splits the key into the bytes [`DeviceKey::to_bytes`] writes, with the
    /// binary schedule's zstd frames moved out, and those frames in the form
    /// a device build reads them back in from: the frame count, each frame's
    /// length and the frames, lengths as little-endian `u32`. A device build
    /// takes the frames from its own store rather than the key, so it can
    /// drop them while the prover isn't walking the schedule. The key is
    /// consumed, since it can't prove without its frames.
    ///
    /// A device must authenticate the frames as well as the key bytes, for
    /// example by checking a digest pinned in its firmware, since nothing in
    /// the prover tells a malicious frame from a genuine one.
    #[cfg(feature = "device-key")]
    pub fn into_bytes_and_frames(mut self) -> (Vec<u8>, Vec<u8>) {
        let frames = self
            .key
            .relation
            .binary
            .compact
            .as_mut()
            .expect("a device key's schedule is compact")
            .take_frames();
        (self.to_bytes(), frames)
    }

    /// The binary schedule, from the frames that [`DeviceKey::into_bytes_and_frames`] moved out,
    /// as a stream of steps for a device's walks. See `CompactBinary::expand`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn expand_schedule(&self, frames: &[u8]) -> Vec<u8> {
        self.key
            .relation
            .binary
            .compact
            .as_ref()
            .expect("a device key's schedule is compact")
            .expand(frames)
    }

    /// The transcript domain the key's proofs bind.
    pub fn domain(&self) -> &'static [u8] {
        self.key.domain
    }

    /// [`HinokiKey::key_digest`], which a device checks against the digest
    /// it pins.
    pub fn key_digest(&self) -> [u8; 32] {
        self.key.key_digest()
    }

    /// Read a key [`DeviceKey::to_bytes`] wrote for the transcript domain
    /// `domain`. Returns `None` if the format version differs, the stored
    /// domain isn't `domain`, the key doesn't parse or bytes remain after it.
    ///
    /// These checks catch a mismatched or truncated key, not a malicious one.
    /// A device must authenticate the bytes first, for example by checking a
    /// digest pinned in its firmware.
    #[cfg(any(feature = "device-prover", all(test, feature = "device-key")))]
    pub fn from_bytes(bytes: &[u8], domain: &'static [u8]) -> Option<Self> {
        let (&version, rest) = bytes.split_first()?;
        if version != DEVICE_KEY_VERSION {
            return None;
        }
        let (stored, rest): (&[u8], _) = postcard::take_from_bytes(rest).ok()?;
        if stored != domain {
            return None;
        }
        let (mut key, rest): (HinokiKey, _) = postcard::take_from_bytes(rest).ok()?;
        if !rest.is_empty() {
            return None;
        }
        key.domain = domain;
        Some(Self { key })
    }
}

#[cfg(test)]
mod tests {
    use super::{compact::DERIVED, LiveMap, F128};
    use alloc::collections::BTreeMap;

    /// Distinct key indices the model test draws, so adds and takes meet.
    /// A key and its derived-tagged copy share a home bucket.
    const KEY_INDICES: u64 = 48;
    /// One operation in this many is a take, the rest are adds.
    const TAKE_ONE_IN: u64 = 4;
    /// Operations per table in the model test.
    const OPERATIONS: usize = 20_000;
    /// Peaks the test sizes tables for, from one bucket to four, so they grow.
    const PEAKS: usize = 4;

    // Random adds and takes, then a drain, give each key the sum a plain map
    // keeps for it, and the drain visits each key once.
    #[test]
    fn live_map_matches_a_model() {
        // A xorshift64 sequence.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for peak in 0..PEAKS {
            let mut map = LiveMap::new(peak);
            let mut model = BTreeMap::new();
            for _ in 0..OPERATIONS {
                let index = (next() % KEY_INDICES) as u32;
                let tag = if next() & 1 == 1 { DERIVED } else { 0 };
                let key = index | tag;
                if next() % TAKE_ONE_IN == 0 {
                    assert_eq!(map.take(key), model.remove(&key).unwrap_or(F128::ZERO));
                } else {
                    let bits = (u128::from(next()) << u64::BITS) | u128::from(next());
                    map.add(key, F128::from_bits(bits));
                    *model.entry(key).or_insert(F128::ZERO) += F128::from_bits(bits);
                }
            }
            let mut drained = BTreeMap::new();
            map.drain(|key, value| assert!(drained.insert(key, value).is_none()));
            assert_eq!(drained, model);
        }
    }
}
