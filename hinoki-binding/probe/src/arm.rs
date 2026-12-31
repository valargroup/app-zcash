//! Runs the app's compiled prover, the ARM code a device gets, one instruction at a time, and
//! keeps what its timing could follow: which way each branch went, whether each instruction
//! under a condition ran, the address of each read and write, and a division's operands.
//!
//! It loads what app/build.sh leaves in app/build/<device>: bin/app.elf for the bytes, and
//! dbg/app.asm, the compiler's own listing of them, for what each instruction is. An
//! instruction it does not know stops the run. That it runs the rest right shows in the proof:
//! with the real transcript the bytes are the ones the C gives on this machine.
//!
//! The app runs at another address than it is linked at, as on a device and not as in the
//! emulator. A read through an address that did not go through the SDK's PIC stops the run, and
//! so does an access that is not aligned.

use std::{collections::HashMap, fs, path::Path};

use crate::{host, sdk};

pub mod binary;
pub mod skips;

/// The links' addresses in target/<device>/script.ld.
const FLASH: u32 = 0xc0de_0000;
/// How far from there the app runs.
const MOVED: u32 = 0x0012_3400;
const RAM: u32 = 0xda7a_0000;
const RAM_BYTES: u32 = 0x9000;
/// Where the run's caller and prove.h's `prove_link_t` calls are: nowhere in the app.
const EXIT: u32 = 0x1000_0000;
const LINK: [u32; 5] = [0x1000_0011, 0x1000_0021, 0x1000_0031, 0x1000_0041, 0x1000_0051];
/// What a request for the weights has for a record's stream.
const ASKED: u32 = u32::MAX;

/// Registers past the machine's sixteen: one that reads as zero, and one for results nobody
/// takes.
const ZERO: u8 = 16;
const NOWHERE: u8 = 17;
const SP: usize = 13;
const LR: usize = 14;
const ALWAYS: u8 = 14;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Op {
    Mov,
    Mvn,
    And,
    Orr,
    Eor,
    Bic,
    Orn,
    Add,
    Adc,
    Sub,
    Sbc,
    Rsb,
    Movt,
    Shift,
    Mul,
    Mla,
    Mls,
    Umull,
    Umlal,
    Smull,
    Smlal,
    Udiv,
    Sdiv,
    Ubfx,
    Sbfx,
    Bfi,
    Uxtb,
    Uxth,
    Sxtb,
    Sxth,
    Clz,
    Rbit,
    Rev,
    Load,
    Store,
    LoadPair,
    StorePair,
    LoadMany,
    StoreMany,
    B,
    Bl,
    Blx,
    Bx,
    Cbz,
    Cbnz,
    Mrs,
    Msr,
    Nop,
    Hook,
    Unknown,
}

#[derive(Clone, Copy, PartialEq)]
enum By {
    Lsl,
    Lsr,
    Asr,
    Ror,
    Rrx,
}

#[derive(Clone, Copy)]
struct Insn {
    op: Op,
    cond: u8,
    /// In half words.
    size: u8,
    flags: bool,
    rd: u8,
    rn: u8,
    /// The second operand's register, or ZERO when it is `imm`.
    rm: u8,
    ra: u8,
    by: By,
    amount: u8,
    /// A load's or a store's bytes, and whether it extends a sign.
    bytes: u8,
    signed: bool,
    /// Whether the base moves, and whether it does before the access.
    writes_back: bool,
    before: bool,
    imm: u32,
}

const UNKNOWN: Insn = Insn {
    op: Op::Unknown,
    cond: ALWAYS,
    size: 1,
    flags: false,
    rd: NOWHERE,
    rn: ZERO,
    rm: ZERO,
    ra: NOWHERE,
    by: By::Lsl,
    amount: 0,
    bytes: 4,
    signed: false,
    writes_back: false,
    before: true,
    imm: 0,
};

const CONDITIONS: [&str; 14] = ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le"];

/// What the app calls that is not run as ARM code here.
#[derive(Clone, Copy, PartialEq)]
pub enum Hook {
    HashInit,
    HashUpdate,
    HashFinal,
    Multiply,
    Invert,
    Random,
    Compare,
    Absorb,
    AbsorbOpen,
    AbsorbPart,
    Grind,
    Proof,
    Ask,
}

pub const HOOKS: [(&str, Hook); 13] = [
    ("cx_blake2b_init2_no_throw", Hook::HashInit),
    ("cx_blake2b_update", Hook::HashUpdate),
    ("cx_blake2b_final", Hook::HashFinal),
    ("cx_ecfp_scalar_mult_no_throw", Hook::Multiply),
    ("cx_math_invprimem_no_throw", Hook::Invert),
    ("cx_trng_get_random_data", Hook::Random),
    ("os_secure_memcmp", Hook::Compare),
    ("transcript_absorb", Hook::Absorb),
    ("transcript_absorb_open", Hook::AbsorbOpen),
    ("transcript_absorb_part", Hook::AbsorbPart),
    ("transcript_grind", Hook::Grind),
    ("on_proof", Hook::Proof),
    ("ask", Hook::Ask),
];

/// An app as built.
pub struct App {
    flash: Vec<u8>,
    code: Vec<Insn>,
    /// The first instruction of each hooked function.
    hooked: Vec<(Hook, Insn)>,
    symbols: HashMap<String, u32>,
    /// The functions by address.
    functions: Vec<(u32, String)>,
    /// The listing's text of each instruction.
    text: HashMap<u32, String>,
    /// The first instructions of the functions that draw a mask.
    masks: Vec<usize>,
}

/// The functions that draw a mask or a pad.
const MASKS: [&str; 3] = ["commit_mask", "commit_pallas_pad", "commit_tail"];

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

impl App {
    /// Loads a build's directory.
    pub fn load(directory: &Path) -> Self {
        let elf = fs::read(directory.join("bin/app.elf")).expect("bin/app.elf");
        let listing = fs::read_to_string(directory.join("dbg/app.asm")).expect("dbg/app.asm");
        let half = |at: usize| u16::from_le_bytes(elf[at..at + 2].try_into().expect("two bytes")) as usize;
        // A section's type, address, offset, size and link.
        let sections: Vec<[u32; 5]> = (0..half(48))
            .map(|i| word(&elf, 32) as usize + i * half(46))
            .map(|at| [4, 12, 16, 20, 24].map(|field| word(&elf, at + field)))
            .collect();
        let bytes = |[_, _, offset, size, _]: [u32; 5]| &elf[offset as usize..][..size as usize];
        let text = sections.iter().find(|section| section[1] == FLASH).expect(".text at the flash's start");
        let table = sections.iter().find(|section| section[0] == 2).expect("a symbol table");
        let names = bytes(sections[table[4] as usize]);
        let (mut symbols, mut functions) = (HashMap::new(), Vec::new());
        for entry in bytes(*table).chunks_exact(16) {
            let name = &names[word(entry, 0) as usize..];
            let name = String::from_utf8_lossy(name.split(|&byte| byte == 0).next().expect("a name")).into_owned();
            let address = word(entry, 4) & !u32::from(entry[12] & 15 == 2);
            if entry[12] & 15 == 2 {
                functions.push((address, name.clone()));
            }
            symbols.insert(name, address);
        }
        functions.sort();
        let flash = bytes(*text).to_vec();
        let mut app = Self {
            code: vec![UNKNOWN; flash.len() / 2],
            flash,
            hooked: Vec::new(),
            symbols,
            functions,
            text: HashMap::new(),
            masks: Vec::new(),
        };
        app.read_listing(&listing);
        for (name, hook) in HOOKS {
            let at = app.index(app.symbol(name));
            app.hooked.push((hook, app.code[at]));
            app.code[at] = Insn { op: Op::Hook, imm: app.hooked.len() as u32 - 1, ..UNKNOWN };
        }
        app.masks = MASKS.iter().filter_map(|name| app.symbols.get(*name)).map(|at| app.index(*at)).collect();
        app
    }

    pub fn symbol(&self, name: &str) -> u32 {
        *self.symbols.get(name).unwrap_or_else(|| panic!("the app has no {name}"))
    }

    /// The instruction at an address the app is linked at.
    fn index(&self, address: u32) -> usize {
        ((address & !1).wrapping_sub(FLASH) / 2) as usize
    }

    /// Where an instruction is: its function, how far into it, and the listing's text.
    pub fn place(&self, index: usize) -> (String, u32, String) {
        let address = FLASH + 2 * index as u32;
        let after = self.functions.partition_point(|(start, _)| *start <= address);
        let (start, name) = &self.functions[after - 1];
        (name.clone(), address - start, self.text.get(&address).cloned().unwrap_or_default())
    }

    /// Whether an instruction only computes in registers, in one cycle. Under a condition that
    /// follows a secret it still takes its place in the code and its cycle.
    pub fn computes(&self, index: usize) -> bool {
        use Op::*;
        matches!(
            self.code[index].op,
            Mov | Mvn
                | And
                | Orr
                | Eor
                | Bic
                | Orn
                | Add
                | Adc
                | Sub
                | Sbc
                | Rsb
                | Movt
                | Shift
                | Ubfx
                | Sbfx
                | Bfi
                | Uxtb
                | Uxth
                | Sxtb
                | Sxth
                | Clz
                | Rbit
                | Rev
        )
    }

    /// Takes the instructions from the listing's lines, "address: bytes <tab> name <tab> operands".
    fn read_listing(&mut self, listing: &str) {
        // The conditions of an `it` instruction's next instructions.
        let mut under: Vec<u8> = Vec::new();
        for line in listing.lines() {
            let Some((address, rest)) = line.split_once(": ") else {
                continue;
            };
            let Ok(address) = u32::from_str_radix(address.trim(), 16) else {
                continue;
            };
            let mut parts = rest.splitn(3, '\t');
            let (Some(raw), Some(name)) = (parts.next(), parts.next()) else {
                continue;
            };
            let raw: usize = raw.split_whitespace().map(str::len).sum();
            let index = self.index(address);
            if index >= self.code.len() || raw % 4 != 0 {
                continue;
            }
            let operands = parts.next().unwrap_or("").split(" @").next().unwrap_or("").trim();
            self.text.insert(address, format!("{name} {operands}"));
            let mut name = name.trim().trim_end_matches(".w").to_owned();
            if let Some(kinds) =
                name.strip_prefix("it").filter(|kinds| kinds.chars().all(|kind| kind == 't' || kind == 'e'))
            {
                let first = CONDITIONS.iter().position(|name| *name == operands).expect("a condition") as u8;
                under = kinds.chars().rev().map(|kind| first ^ u8::from(kind == 'e')).collect();
                under.push(first);
                self.code[index] = Insn { op: Op::Nop, imm: under.len() as u32, ..UNKNOWN };
                continue;
            }
            let cond = under.pop().unwrap_or(ALWAYS);
            if cond != ALWAYS {
                name = name.strip_suffix(CONDITIONS[cond as usize]).expect("the condition's name").to_owned();
            }
            if let Some(insn) = decode(&name, operands, address) {
                let cond = if cond == ALWAYS { insn.cond } else { cond };
                self.code[index] = Insn { cond, size: raw as u8 / 4, ..insn };
            }
        }
    }
}

/// An operand as the listing writes it.
enum Operand<'a> {
    Register(u8),
    Number(u32),
    Shift(By, &'a str),
    Memory(&'a str, bool),
    Many(u32),
}

fn register(name: &str) -> Option<u8> {
    match name {
        "sp" => Some(13),
        "lr" => Some(14),
        "pc" => Some(15),
        _ => name.strip_prefix('r')?.parse().ok().filter(|&number| number < 13),
    }
}

fn number(text: &str) -> Option<u32> {
    let text = text.strip_prefix('#').unwrap_or(text);
    let (negative, text) = text.strip_prefix('-').map_or((false, text), |text| (true, text));
    let value = match text.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => text.parse().ok()?,
    };
    Some(if negative { value.wrapping_neg() } else { value })
}

fn shift(name: &str) -> Option<By> {
    Some(match name {
        "lsl" => By::Lsl,
        "lsr" => By::Lsr,
        "asr" => By::Asr,
        "ror" => By::Ror,
        "rrx" => By::Rrx,
        _ => return None,
    })
}

/// Splits operands at the commas outside brackets.
fn split(operands: &str) -> Vec<&str> {
    let (mut parts, mut depth, mut start) = (Vec::new(), 0, 0);
    for (at, letter) in operands.char_indices() {
        match letter {
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(operands[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    if start < operands.len() {
        parts.push(operands[start..].trim());
    }
    parts
}

fn operand(text: &str) -> Option<Operand<'_>> {
    if let Some(inside) = text.strip_prefix('[') {
        let (inside, moves) = inside
            .strip_suffix("]!")
            .map(|inside| (inside, true))
            .or_else(|| Some((inside.strip_suffix(']')?, false)))?;
        return Some(Operand::Memory(inside, moves));
    }
    if let Some(list) = text.strip_prefix('{') {
        let list = list.strip_suffix('}')?;
        return list.split(',').map(|name| Some(1 << register(name.trim())?)).sum::<Option<u32>>().map(Operand::Many);
    }
    if let Some(register) = register(text.trim_end_matches('!')) {
        return Some(Operand::Register(register));
    }
    let mut words = text.split_whitespace();
    let first = words.next()?;
    if let Some(by) = shift(first) {
        return Some(Operand::Shift(by, words.next().unwrap_or("#0")));
    }
    number(first).map(Operand::Number)
}

/// One instruction from its name, without a condition, and its operands. None for one this
/// machine does not run.
fn decode(name: &str, operands: &str, address: u32) -> Option<Insn> {
    use Operand::{Many, Memory, Number, Register, Shift};
    let mut i = UNKNOWN;
    if name == "nop" {
        return Some(Insn { op: Op::Nop, ..i });
    }
    if name == "mrs" {
        return Some(Insn { op: Op::Mrs, rd: register(split(operands).first()?)?, ..i });
    }
    if name == "msr" {
        return Some(Insn { op: Op::Msr, rn: register(split(operands).get(1)?)?, ..i });
    }
    let parts: Vec<Operand> = split(operands)
        .into_iter()
        .map(|part| operand(part.split(" <").next().unwrap_or(part)))
        .collect::<Option<_>>()?;
    // Branches.
    let to = |part: Option<&Operand>| match part {
        Some(Number(to)) => Some(*to),
        _ => None,
    };
    let from = |part: Option<&Operand>| match part {
        Some(Register(from)) => Some(*from),
        _ => None,
    };
    match name {
        "b" => return Some(Insn { op: Op::B, imm: to(parts.first())?, ..i }),
        "bl" => return Some(Insn { op: Op::Bl, imm: to(parts.first())?, ..i }),
        "blx" => return Some(Insn { op: Op::Blx, rn: from(parts.first())?, ..i }),
        "bx" => return Some(Insn { op: Op::Bx, rn: from(parts.first())?, ..i }),
        "cbz" => return Some(Insn { op: Op::Cbz, rn: from(parts.first())?, imm: to(parts.get(1))?, ..i }),
        "cbnz" => return Some(Insn { op: Op::Cbnz, rn: from(parts.first())?, imm: to(parts.get(1))?, ..i }),
        _ => {}
    }
    if let Some(cond) = name.strip_prefix('b').and_then(|cond| CONDITIONS.iter().position(|name| *name == cond)) {
        return Some(Insn { op: Op::B, cond: cond as u8, imm: to(parts.first())?, ..i });
    }
    // Several registers at once.
    let many = match name {
        "push" => Some((Op::StoreMany, true)),
        "pop" => Some((Op::LoadMany, false)),
        "stm" => Some((Op::StoreMany, false)),
        "ldm" => Some((Op::LoadMany, false)),
        "stmdb" => Some((Op::StoreMany, true)),
        "ldmdb" => Some((Op::LoadMany, true)),
        _ => None,
    };
    if let Some((op, before)) = many {
        let Many(list) = parts.last()? else {
            return None;
        };
        let stack = parts.len() == 1;
        let base = if stack { 13 } else { register(split(operands)[0].trim_end_matches('!'))? };
        let writes_back = stack || operands.contains('!');
        return Some(Insn { op, before, rn: base, imm: *list, writes_back, ..i });
    }
    // Loads and stores.
    let (memory, kind) = match name.get(..3) {
        Some("ldr") => (Some(Op::Load), &name[3..]),
        Some("str") => (Some(Op::Store), &name[3..]),
        _ => (None, ""),
    };
    if let Some(op) = memory {
        i.op = op;
        (i.bytes, i.signed) = match kind {
            "" => (4, false),
            "b" => (1, false),
            "h" => (2, false),
            "sb" => (1, true),
            "sh" => (2, true),
            "d" => (4, false),
            _ => return None,
        };
        i.rd = from(parts.first())?;
        let mut at = 1;
        if kind == "d" {
            i.op = if op == Op::Load { Op::LoadPair } else { Op::StorePair };
            i.ra = from(parts.get(1))?;
            at = 2;
        }
        let Memory(inside, moves) = parts.get(at)? else {
            return None;
        };
        let inside = split(inside);
        i.rn = register(inside[0])?;
        i.writes_back = *moves;
        match inside.get(1) {
            Some(offset) => match operand(offset)? {
                Register(rm) => i.rm = rm,
                Number(imm) => i.imm = imm,
                _ => return None,
            },
            None => {
                if let Some(Number(imm)) = parts.get(at + 1) {
                    (i.imm, i.writes_back, i.before) = (*imm, true, false);
                }
            }
        }
        if let Some(by) = inside.get(2) {
            let Shift(By::Lsl, amount) = operand(by)? else {
                return None;
            };
            i.amount = number(amount)? as u8;
        }
        if i.rn == 15 {
            if i.rm != ZERO {
                return None;
            }
            (i.rn, i.imm) = (ZERO, ((address + MOVED + 4) & !3).wrapping_add(i.imm));
        }
        return Some(i);
    }
    // The rest compute. A name may end in the s that sets the flags.
    const PLAIN: [(&str, Op); 14] = [
        ("mov", Op::Mov),
        ("mvn", Op::Mvn),
        ("and", Op::And),
        ("orr", Op::Orr),
        ("eor", Op::Eor),
        ("bic", Op::Bic),
        ("orn", Op::Orn),
        ("add", Op::Add),
        ("adc", Op::Adc),
        ("sub", Op::Sub),
        ("sbc", Op::Sbc),
        ("rsb", Op::Rsb),
        ("mul", Op::Mul),
        ("movw", Op::Mov),
    ];
    const COMPARE: [(&str, Op); 4] = [("cmp", Op::Sub), ("cmn", Op::Add), ("tst", Op::And), ("teq", Op::Eor)];
    const WIDE: [(&str, Op); 18] = [
        ("mla", Op::Mla),
        ("mls", Op::Mls),
        ("umull", Op::Umull),
        ("umlal", Op::Umlal),
        ("smull", Op::Smull),
        ("smlal", Op::Smlal),
        ("udiv", Op::Udiv),
        ("sdiv", Op::Sdiv),
        ("ubfx", Op::Ubfx),
        ("sbfx", Op::Sbfx),
        ("bfi", Op::Bfi),
        ("bfc", Op::Bfi),
        ("clz", Op::Clz),
        ("rbit", Op::Rbit),
        ("rev", Op::Rev),
        ("uxtb", Op::Uxtb),
        ("uxth", Op::Uxth),
        ("movt", Op::Movt),
    ];
    let find = |list: &[(&str, Op)], name: &str| list.iter().find(|(known, _)| *known == name).map(|(_, op)| *op);
    if let Some(op) = find(&WIDE, name) {
        i.op = op;
        i.rd = from(parts.first())?;
        let register = |at: usize| from(parts.get(at));
        let number = |at: usize| to(parts.get(at));
        match op {
            Op::Mla | Op::Mls => (i.rn, i.rm, i.ra) = (register(1)?, register(2)?, register(3)?),
            Op::Umull | Op::Umlal | Op::Smull | Op::Smlal => {
                (i.ra, i.rn, i.rm) = (register(1)?, register(2)?, register(3)?);
            }
            Op::Udiv | Op::Sdiv => (i.rn, i.rm) = (register(1)?, register(2)?),
            // The field's lowest bit and its width.
            Op::Ubfx | Op::Sbfx => (i.rn, i.amount, i.imm) = (register(1)?, number(2)? as u8, number(3)?),
            Op::Bfi if name == "bfc" => (i.rn, i.amount, i.imm) = (ZERO, number(1)? as u8, number(2)?),
            Op::Bfi => (i.rn, i.amount, i.imm) = (register(1)?, number(2)? as u8, number(3)?),
            Op::Movt => i.imm = number(1)?,
            _ => {
                i.rn = register(1)?;
                if parts.len() > 2 {
                    return None;
                }
            }
        }
        return Some(i);
    }
    if let Some(op) = match name {
        "sxtb" => Some(Op::Sxtb),
        "sxth" => Some(Op::Sxth),
        _ => None,
    } {
        return Some(Insn { op, rd: from(parts.first())?, rn: from(parts.get(1))?, ..i });
    }
    // Shifts as instructions of their own.
    let (bare, flags) = match name.strip_suffix('s') {
        Some(bare) if shift(bare).is_some() || find(&PLAIN, bare).is_some() => (bare, true),
        _ => (name, false),
    };
    i.flags = flags;
    if let Some(by) = shift(bare) {
        i.rd = from(parts.first())?;
        i.by = by;
        let (value, amount) =
            if parts.len() == 3 || by == By::Rrx { (from(parts.get(1))?, parts.get(2)) } else { (i.rd, parts.get(1)) };
        match amount {
            Some(Register(amount)) => (i.op, i.rn, i.rm) = (Op::Shift, value, *amount),
            Some(Number(amount)) => (i.op, i.rm, i.amount) = (Op::Mov, value, *amount as u8),
            None => (i.op, i.rm) = (Op::Mov, value),
            _ => return None,
        }
        return Some(i);
    }
    let mut rest = &parts[..];
    if let Some(op) = find(&COMPARE, name) {
        (i.op, i.flags, i.rn) = (op, true, from(rest.first())?);
        rest = &rest[1..];
    } else {
        // `addw` and `subw` are the forms with a 12-bit number.
        i.op = find(&PLAIN, bare).or_else(|| find(&PLAIN, bare.strip_suffix('w')?))?;
        i.rd = from(rest.first())?;
        rest = &rest[1..];
        if !matches!(i.op, Op::Mov | Op::Mvn) {
            i.rn = i.rd;
            if rest.len() > 1 && !matches!(rest[1], Shift(..)) {
                i.rn = from(rest.first())?;
                rest = &rest[1..];
            }
        }
    }
    match rest.first()? {
        // The program counter reads as this instruction's address and four.
        Register(15) => i.imm = address + MOVED + 4,
        Register(rm) => i.rm = *rm,
        Number(imm) => i.imm = *imm,
        _ => return None,
    }
    match rest.get(1) {
        Some(Shift(by, amount)) => (i.by, i.amount) = (*by, number(amount)? as u8),
        None => {}
        _ => return None,
    }
    if i.rd == 15 || i.rn == 15 {
        None
    } else {
        Some(i)
    }
}

/// What a stage of a run did, by instruction.
#[derive(Clone, Default)]
pub struct Trace {
    /// For each instruction, a running hash of what its timing could follow.
    pub seen: Vec<u64>,
    /// How many instructions ran.
    pub count: u64,
}

/// Which instructions met a value that follows a secret, as a bit for each stage.
#[derive(Clone, Default)]
pub struct Tainted {
    /// In the flags or the register that a branch or a condition reads.
    pub condition: Vec<u16>,
    /// In an address.
    pub address: Vec<u16>,
    /// In a division.
    pub division: Vec<u16>,
}

/// A run of the app's `prove_run`.
#[derive(Clone)]
pub struct Run {
    pub stages: Vec<Trace>,
    pub tainted: Tainted,
    pub proof: Vec<u8>,
    /// What `prove_run` returned.
    pub stopped: u32,
    /// The deepest the stack went, in bytes.
    pub stack: u32,
}

/// With `TAINT`, follows which bits of memory and registers come from a secret, a byte or a
/// register at a time, and leaves out the hashes.
#[derive(Clone)]
struct Machine<'a, 'h, const TAINT: bool> {
    app: &'a App,
    /// The next instruction, how many ran, and which one is left out, if any.
    at: usize,
    ran: u64,
    skip: u64,
    /// How many of the next instructions lost their `it` to the one left out.
    loose: u32,
    /// Of the pass so far: when it called a function of MASKS, what it gave the transcript and
    /// when, and where the bytes were that it sent.
    masked: Vec<u64>,
    absorbed: Vec<(u64, Vec<u8>)>,
    emitted: Vec<u32>,
    /// And the records and requests it handed the host, with when each one left, how many bytes that
    /// made, and its stream or ASKED.
    records: Vec<u8>,
    recorded: Vec<(u64, usize, u32)>,
    /// When the first and the last of the proof's bytes left.
    proved: Option<(u64, u64)>,
    /// The parts so far of a request for the weights.
    asking: Vec<u8>,
    /// To stop at once that many bytes of records have left.
    enough: usize,
    /// Whether this machine's own code does the proof of work that comes after the instruction
    /// left out.
    fast: bool,
    /// Whether to stop at the next pass, and whether it has come.
    one_pass: bool,
    ended: bool,
    r: [u32; 18],
    negative: bool,
    zero: bool,
    carry: bool,
    overflow: bool,
    ram: Vec<u8>,
    trace: Trace,
    /// Whether the transcript ignores the prover's messages, as in the view build, so that every run
    /// gets the same challenges.
    deaf: bool,
    host: host::Host<'h>,
    hashing: Vec<u8>,
    head: Vec<u8>,
    second: Vec<u8>,
    passes: u32,
    run: Run,
    // Which registers, flags and bytes of memory follow a secret.
    rt: [bool; 18],
    ft: bool,
    mt: Vec<u8>,
}

/// Shifts a value, and gives the bit that falls out last.
#[inline(always)]
fn shifted(by: By, x: u32, n: u32, carry: bool) -> (u32, bool) {
    match by {
        By::Rrx => (x >> 1 | u32::from(carry) << 31, x & 1 != 0),
        _ if n == 0 => (x, carry),
        By::Lsl if n < 32 => (x << n, x >> (32 - n) & 1 != 0),
        By::Lsl => (0, n == 32 && x & 1 != 0),
        By::Lsr if n < 32 => (x >> n, x >> (n - 1) & 1 != 0),
        By::Lsr => (0, n == 32 && x >> 31 != 0),
        By::Asr if n < 32 => (((x as i32) >> n) as u32, x >> (n - 1) & 1 != 0),
        By::Asr => (((x as i32) >> 31) as u32, x >> 31 != 0),
        By::Ror => (x.rotate_right(n & 31), x.rotate_right(n & 31) >> 31 != 0),
    }
}

/// Whether an immediate is one the encoding makes by a rotation, which also sets the carry.
fn rotated(imm: u32) -> bool {
    let low = imm & 0xff;
    let second = imm >> 8 & 0xff;
    !(imm < 256 || imm == low * 0x0001_0001 || imm == second * 0x0100_0100 || imm == low * 0x0101_0101)
}

impl<const TAINT: bool> Machine<'_, '_, TAINT> {
    /// Notes what instruction `at` did that its timing could follow.
    #[inline(always)]
    fn see(&mut self, at: usize, what: u32) {
        if let Some(seen) = self.trace.seen.get_mut(at) {
            *seen = (*seen ^ u64::from(what)).wrapping_add(0x9e37_79b9_7f4a_7c15).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            *seen ^= *seen >> 29;
        }
    }

    /// Stops at an access that is not aligned. A device faults on one of more than a word, and
    /// the app is compiled to make none.
    #[inline(always)]
    fn aligned(&self, at: usize, address: u32, bytes: u32) {
        if address % bytes != 0 {
            let (function, offset, text) = self.app.place(at);
            panic!("{function}+{offset}: {text}: {address:#x} is not aligned");
        }
    }

    #[inline(always)]
    fn note(list: &mut [u16], at: usize, tainted: bool, stage: usize) {
        if TAINT && tainted {
            list[at] |= 1 << stage;
        }
    }

    #[inline(always)]
    fn load(&self, address: u32, bytes: u32) -> u32 {
        let at = address.wrapping_sub(RAM);
        let (memory, at) =
            if at < RAM_BYTES { (&self.ram, at) } else { (&self.app.flash, address.wrapping_sub(FLASH + MOVED)) };
        let at = at as usize;
        match bytes {
            1 => u32::from(memory[at]),
            2 => u32::from(u16::from_le_bytes(memory[at..at + 2].try_into().expect("two bytes"))),
            _ => u32::from_le_bytes(memory[at..at + 4].try_into().expect("four bytes")),
        }
    }

    #[inline(always)]
    fn store(&mut self, address: u32, bytes: u32, value: u32) {
        let at = address.wrapping_sub(RAM) as usize;
        self.ram[at..at + bytes as usize].copy_from_slice(&value.to_le_bytes()[..bytes as usize]);
    }

    /// Whether any of four bytes or fewer follows a secret.
    #[inline(always)]
    fn memory_tainted(&self, address: u32, bytes: u32) -> bool {
        let at = address.wrapping_sub(RAM);
        at < RAM_BYTES && {
            let four = u32::from_le_bytes(self.mt[at as usize..at as usize + 4].try_into().expect("four bytes"));
            four << (32 - 8 * bytes) != 0
        }
    }

    #[inline(always)]
    fn taint(&mut self, address: u32, bytes: u32, tainted: bool) {
        let at = address.wrapping_sub(RAM) as usize;
        if TAINT && at < RAM_BYTES as usize {
            if bytes == 4 {
                self.mt[at..at + 4].copy_from_slice(&[u8::from(tainted); 4]);
            } else {
                self.mt[at..at + bytes as usize].fill(u8::from(tainted));
            }
        }
    }

    /// The app sent these bytes, so they are no secret any more, and neither is another copy
    /// of them. A short message's words are cleared wherever a register or the memory has them.
    /// A word that is too small to know again is only cleared after the one before it.
    fn sent(&mut self, address: u32, length: u32) {
        self.taint(address, length, false);
        if !TAINT || length > 32 {
            return;
        }
        let mut message = self.bytes(address, length);
        message.resize(message.len().next_multiple_of(8), 0);
        let words: Vec<u32> = message.chunks_exact(4).map(|bytes| word(bytes, 0)).collect();
        for first in (0..words.len()).filter(|i| words[*i] > 0xff) {
            for (value, tainted) in self.r.iter().zip(&mut self.rt) {
                *tainted &= *value != words[first];
            }
            for at in (0..self.ram.len()).step_by(4) {
                for (i, sent) in words[first..].iter().enumerate() {
                    let at = at + 4 * i;
                    if at == self.ram.len() || word(&self.ram, at) != *sent {
                        break;
                    }
                    self.mt[at..at + 4].fill(0);
                }
            }
        }
    }

    fn bytes(&self, address: u32, length: u32) -> Vec<u8> {
        (0..length).map(|i| self.load(address + i, 1) as u8).collect()
    }

    fn write(&mut self, address: u32, bytes: &[u8]) {
        let at = address.wrapping_sub(RAM) as usize;
        self.ram[at..at + bytes.len()].copy_from_slice(bytes);
    }

    #[inline(always)]
    fn holds(&self, cond: u8) -> bool {
        let holds = match cond >> 1 {
            0 => self.zero,
            1 => self.carry,
            2 => self.negative,
            3 => self.overflow,
            4 => self.carry && !self.zero,
            5 => self.negative == self.overflow,
            6 => self.negative == self.overflow && !self.zero,
            _ => return true,
        };
        holds != (cond & 1 != 0)
    }

    #[inline(always)]
    fn sum(&mut self, a: u32, b: u32, carry: bool, flags: bool) -> u32 {
        let wide = u64::from(a) + u64::from(b) + u64::from(carry);
        let sum = wide as u32;
        if flags {
            (self.negative, self.zero) = (sum >> 31 != 0, sum == 0);
            self.carry = wide >> 32 != 0;
            self.overflow = ((a ^ sum) & (b ^ sum)) >> 31 != 0;
        }
        sum
    }

    /// A call out of the app through prove.h's link: what the host sees.
    fn link(&mut self, call: u32) -> u32 {
        let [_, a, b, c] = [self.r[0], self.r[1], self.r[2], self.r[3]];
        let last = self.load(self.r[SP], 4);
        let to = (&mut self.host as *mut host::Host).cast();
        match call {
            0 => {
                self.sent(a, b);
                let request = self.bytes(a, b);
                host::host_ask(to, request.as_ptr(), b) as u32
            }
            1 => {
                let mut out = vec![0; last as usize];
                let failed = host::host_read(to, a, b, out.as_mut_ptr(), last);
                self.write(c, &out);
                self.taint(c, last, false);
                failed as u32
            }
            2 => {
                let record = self.bytes(c, last - c);
                self.sent(c, last - c);
                host::host_write(to, a, b, record.as_ptr(), record.as_ptr_range().end) as u32
            }
            3 => {
                let bytes = self.bytes(b, c);
                self.sent(b, c);
                if a == 0 { &mut self.head } else { &mut self.second }.extend(bytes);
                0
            }
            _ => {
                // A run with an instruction left out can name any stage.
                while self.run.stages.len() < (a as usize).min(crate::leaks::STAGES.len()) {
                    self.stage_end();
                }
                self.passes += 1;
                self.ended = self.one_pass;
                0
            }
        }
    }

    /// A request of prove_session.c's to the host, whose calls the machine that leaves out an
    /// instruction runs too. Returns what `ask` does, for a host that answers with nothing.
    fn request(&mut self, length: u32) -> i32 {
        let request = self.bytes(self.app.symbol("request"), length);
        let to = (&mut self.host as *mut host::Host).cast();
        match request[0] {
            5 | 9 => {
                self.proved.get_or_insert((self.ran, 0)).1 = self.ran;
                if request[0] == 5 { &mut self.head } else { &mut self.second }.extend(&request[1..]);
                0
            }
            7 => {
                self.record(&request[2..], ASKED);
                self.asking.extend(&request[2..]);
                if self.ended || request[1] != 0 {
                    return 0;
                }
                let asked = std::mem::take(&mut self.asking);
                host::host_ask(to, asked.as_ptr(), asked.len() as u32)
            }
            8 => {
                let (stream, record) = (u32::from(request[1]), &request[6..]);
                self.record(record, stream);
                assert!(word(&request, 2) < 1 << 24, "a host keeps no more");
                host::host_write(to, stream, word(&request, 2), record.as_ptr(), record.as_ptr_range().end)
            }
            _ => {
                self.record(&request, ASKED);
                -1
            }
        }
    }

    /// Notes what a pass hands the host beside the proof.
    fn record(&mut self, bytes: &[u8], stream: u32) {
        if self.one_pass {
            self.records.extend(bytes);
            self.recorded.push((self.ran, self.records.len(), stream));
            self.ended |= self.records.len() >= self.enough;
        }
    }

    fn stage_end(&mut self) {
        let next = Trace { seen: vec![0; self.trace.seen.len()], count: 0 };
        self.run.stages.push(std::mem::replace(&mut self.trace, next));
    }

    /// A call of a hooked function. Returns whether it is done, or runs as the app's code.
    fn hook(&mut self, id: usize) -> bool {
        let [a, b, c, d] = [self.r[0], self.r[1], self.r[2], self.r[3]];
        let hook = self.app.hooked[id].0;
        match hook {
            Hook::HashInit => self.hashing.clear(),
            Hook::HashUpdate => {
                let more = self.bytes(b, c);
                self.hashing.extend(more);
            }
            Hook::HashFinal => {
                let digest = sdk::prf_hash(&self.hashing);
                self.write(b, &digest);
                self.taint(b, 64, true);
            }
            Hook::Multiply => {
                let (mut point, scalar) = (self.bytes(b, 65), self.bytes(c, d));
                // SAFETY: the buffers are a point's and a scalar's.
                unsafe { sdk::cx_ecfp_scalar_mult_no_throw(0, point.as_mut_ptr(), scalar.as_ptr(), scalar.len()) };
                self.write(b, &point);
                self.taint(b, 65, true);
            }
            Hook::Invert => {
                let (mut out, value) = ([0; 32], self.bytes(b, 32));
                // SAFETY: the buffers are values of the field.
                unsafe { sdk::cx_math_invprimem_no_throw(out.as_mut_ptr(), value.as_ptr(), std::ptr::null(), 32) };
                self.write(a, &out);
                self.taint(a, 32, true);
            }
            Hook::Random => {
                let mut out = vec![0; b as usize];
                // SAFETY: the buffer is `out`'s.
                unsafe { sdk::cx_trng_get_random_data(out.as_mut_ptr(), out.len()) };
                self.write(a, &out);
                self.taint(a, b, true);
            }
            Hook::Compare => {
                // A run goes on or stops by whether two values are the same, so that is no
                // secret. Only the machine that follows secrets leaves the app's code out.
                if !TAINT {
                    return false;
                }
                let differ = self.bytes(a, c) != self.bytes(b, c);
                self.r[1..4].fill(0xdead_beef);
                self.r[12] = 0xdead_beef;
                self.rt[..4].fill(false);
                self.r[0] = u32::from(differ);
                return true;
            }
            Hook::Grind => {
                if !self.fast || self.ran <= self.skip {
                    return false;
                }
                let Some(nonce) = app_grind(&mut self.ram, a.wrapping_sub(RAM) as usize, b) else {
                    return false;
                };
                self.r[1..4].fill(0xdead_beef);
                self.r[12] = 0xdead_beef;
                (self.r[0], self.r[1]) = (nonce as u32, (nonce >> 32) as u32);
                return true;
            }
            Hook::Proof => {
                if self.skip == u64::MAX {
                    self.emitted.extend(c..c + d);
                }
                return false;
            }
            Hook::Ask => {
                let answer = self.request(a);
                self.r[1..4].fill(0xdead_beef);
                self.r[12] = 0xdead_beef;
                self.r[0] = answer as u32;
                return true;
            }
            Hook::Absorb | Hook::AbsorbOpen | Hook::AbsorbPart => {
                // What a transcript takes is in the proof, or a hash of it is.
                if hook != Hook::AbsorbOpen {
                    self.sent(b, c);
                }
                // The transcript's own calls are heard, and so is the schedule's hash, from whichever
                // of steps.c's functions the compiler left whole.
                let (caller, _, _) = self.app.place(self.app.index(self.r[LR] - MOVED));
                let readers = ["byte", "number", "addition", "steps_next", "project_stage_run"];
                let schedule = hook != Hook::Absorb && readers.contains(&caller.as_ref());
                if !self.deaf || caller.starts_with("transcript_") || schedule {
                    return false;
                }
                if hook == Hook::Absorb {
                    let message = self.bytes(b, c);
                    self.absorbed.push((self.ran, message));
                }
            }
        }
        // As a call may leave them.
        self.r[1..4].fill(0xdead_beef);
        self.r[12] = 0xdead_beef;
        self.rt[..4].fill(false);
        self.r[0] = 0;
        true
    }

    /// Runs until the call it is in returns to EXIT, or until `until` instructions ran, or to a
    /// pass if it stops there. Returns whether the call returned.
    fn go(&mut self, until: u64) -> bool {
        let app = self.app;
        let mut at = self.at;
        loop {
            if self.ran >= until || self.ended {
                self.at = at;
                return false;
            }
            let mut i = app.code[at];
            self.ran += 1;
            self.trace.count += 1;
            if self.ran - 1 == self.skip {
                at += if i.op == Op::Hook { app.hooked[i.imm as usize].1.size } else { i.size } as usize;
                // Without its `it`, an instruction runs whatever the flags are.
                self.loose = if i.op == Op::Nop { i.imm } else { 0 };
                continue;
            }
            if self.loose != 0 {
                self.loose -= 1;
                // The short forms of these set the flags outside of one.
                let computes = matches!(i.op, Op::And | Op::Orr | Op::Eor | Op::Bic | Op::Mvn | Op::Shift | Op::Mul)
                    || matches!(i.op, Op::Mov | Op::Add | Op::Sub) && i.rm == ZERO && i.rd < 8 && i.rn != SP as u8;
                (i.cond, i.flags) = (ALWAYS, i.flags || i.size == 1 && computes);
            }
            let stage = self.run.stages.len();
            let mut next = at + i.size as usize;
            let mut under = false;
            if i.op == Op::Hook {
                if self.hook(i.imm as usize) {
                    at = app.index(self.r[LR] - MOVED);
                    continue;
                }
                i = app.hooked[i.imm as usize].1;
                next = at + i.size as usize;
            }
            if i.cond != ALWAYS {
                let holds = self.holds(i.cond);
                self.see(at, u32::from(holds));
                Self::note(&mut self.run.tainted.condition, at, self.ft, stage);
                under = TAINT && self.ft;
                if !holds {
                    if under {
                        // Whether the result is the old value says what the flags were.
                        self.rt[i.rd as usize] = true;
                        self.rt[i.ra as usize] |= matches!(i.op, Op::LoadPair | Op::Umull | Op::Umlal);
                    }
                    at = next;
                    continue;
                }
            }
            let (rd, rn, rm, ra) = (i.rd as usize, i.rn as usize, i.rm as usize, i.ra as usize);
            // Where a branch goes.
            let mut target = None;
            match i.op {
                Op::Mov | Op::Mvn | Op::And | Op::Orr | Op::Eor | Op::Bic | Op::Orn | Op::Shift => {
                    let (b, carry) = if i.op == Op::Shift {
                        shifted(i.by, self.r[rn], self.r[rm] & 0xff, self.carry)
                    } else if i.rm == ZERO {
                        (i.imm, if i.flags && rotated(i.imm) { i.imm >> 31 != 0 } else { self.carry })
                    } else {
                        shifted(i.by, self.r[rm], u32::from(i.amount), self.carry)
                    };
                    let a = self.r[rn];
                    let value = match i.op {
                        Op::Mvn => !b,
                        Op::And => a & b,
                        Op::Orr => a | b,
                        Op::Eor => a ^ b,
                        Op::Bic => a & !b,
                        Op::Orn => a | !b,
                        _ => b,
                    };
                    if i.flags {
                        (self.negative, self.zero, self.carry) = (value >> 31 != 0, value == 0, carry);
                    }
                    self.r[rd] = value;
                    if TAINT {
                        let alone = matches!(i.op, Op::Mov | Op::Mvn);
                        let clears = i.op == Op::Eor && rn == rm && i.amount == 0;
                        let t = !clears && ((!alone && self.rt[rn]) || self.rt[rm] || (i.by == By::Rrx && self.ft));
                        self.rt[rd] = t || under;
                        if i.flags {
                            self.ft = t;
                        }
                    }
                }
                Op::Add | Op::Adc | Op::Sub | Op::Sbc | Op::Rsb => {
                    let a = self.r[rn];
                    let b =
                        if i.rm == ZERO { i.imm } else { shifted(i.by, self.r[rm], u32::from(i.amount), self.carry).0 };
                    let carried = self.carry;
                    let value = match i.op {
                        Op::Add => self.sum(a, b, false, i.flags),
                        Op::Adc => self.sum(a, b, carried, i.flags),
                        Op::Sub => self.sum(a, !b, true, i.flags),
                        Op::Sbc => self.sum(a, !b, carried, i.flags),
                        _ => self.sum(!a, b, true, i.flags),
                    };
                    self.r[rd] = value;
                    if TAINT {
                        let t = self.rt[rn] || self.rt[rm] || (matches!(i.op, Op::Adc | Op::Sbc) && self.ft);
                        self.rt[rd] = t || under;
                        if i.flags {
                            self.ft = t;
                        }
                    }
                }
                Op::Movt => {
                    self.r[rd] = self.r[rd] & 0xffff | i.imm << 16;
                    self.rt[rd] |= under;
                }
                Op::Mul | Op::Mla | Op::Mls | Op::Umull | Op::Umlal | Op::Smull | Op::Smlal => {
                    let (a, b) = (self.r[rn], self.r[rm]);
                    let both = u64::from(self.r[ra]) << 32 | u64::from(self.r[rd]);
                    let wide = match i.op {
                        Op::Smull | Op::Smlal => (i64::from(a as i32) * i64::from(b as i32)) as u64,
                        _ => u64::from(a) * u64::from(b),
                    };
                    let mut t = self.rt[rn] || self.rt[rm];
                    let mut long = None;
                    let value = match i.op {
                        Op::Mul => wide as u32,
                        Op::Mla => self.r[ra].wrapping_add(wide as u32),
                        Op::Mls => self.r[ra].wrapping_sub(wide as u32),
                        Op::Umlal | Op::Smlal => *long.insert(both.wrapping_add(wide)) as u32,
                        _ => *long.insert(wide) as u32,
                    };
                    if TAINT {
                        t |= matches!(i.op, Op::Mla | Op::Mls | Op::Umlal | Op::Smlal) && self.rt[ra];
                        t |= matches!(i.op, Op::Umlal | Op::Smlal) && self.rt[rd];
                        self.rt[rd] = t || under;
                        if long.is_some() {
                            self.rt[ra] = t || under;
                        }
                        if i.flags {
                            self.ft = t;
                        }
                    }
                    self.r[rd] = value;
                    if let Some(long) = long {
                        self.r[ra] = (long >> 32) as u32;
                    }
                    if i.flags {
                        (self.negative, self.zero) = (value >> 31 != 0, value == 0);
                    }
                }
                Op::Udiv | Op::Sdiv => {
                    let (a, b) = (self.r[rn], self.r[rm]);
                    self.see(at, a);
                    self.see(at, b);
                    let t = self.rt[rn] || self.rt[rm];
                    Self::note(&mut self.run.tainted.division, at, t, stage);
                    self.r[rd] = match (b, i.op) {
                        (0, _) => 0,
                        (_, Op::Udiv) => a / b,
                        _ => (a as i32).wrapping_div(b as i32) as u32,
                    };
                    self.rt[rd] = t || under;
                }
                Op::Ubfx
                | Op::Sbfx
                | Op::Bfi
                | Op::Uxtb
                | Op::Uxth
                | Op::Sxtb
                | Op::Sxth
                | Op::Clz
                | Op::Rbit
                | Op::Rev => {
                    let a = self.r[rn];
                    let mask = if i.imm >= 32 { !0 } else { (1u32 << i.imm) - 1 };
                    self.r[rd] = match i.op {
                        Op::Ubfx => a >> i.amount & mask,
                        Op::Sbfx => ((a << (32 - i.imm - u32::from(i.amount))) as i32 >> (32 - i.imm)) as u32,
                        Op::Bfi => self.r[rd] & !(mask << i.amount) | (a & mask) << i.amount,
                        Op::Uxtb => a & 0xff,
                        Op::Uxth => a & 0xffff,
                        Op::Sxtb => a as i8 as u32,
                        Op::Sxth => a as i16 as u32,
                        Op::Clz => a.leading_zeros(),
                        Op::Rbit => a.reverse_bits(),
                        _ => a.swap_bytes(),
                    };
                    self.rt[rd] = self.rt[rn] || (i.op == Op::Bfi && self.rt[rd]) || under;
                }
                Op::Load | Op::Store | Op::LoadPair | Op::StorePair => {
                    let base = self.r[rn];
                    let offset = if i.rm == ZERO { i.imm } else { self.r[rm] << i.amount };
                    let moved = base.wrapping_add(offset);
                    let address = if i.before { moved } else { base };
                    self.see(at, address);
                    Self::note(&mut self.run.tainted.address, at, self.rt[rn] || self.rt[rm], stage);
                    let bytes = u32::from(i.bytes);
                    let pair = matches!(i.op, Op::LoadPair | Op::StorePair);
                    self.aligned(at, address, bytes);
                    if matches!(i.op, Op::Load | Op::LoadPair) {
                        let value = self.load(address, bytes);
                        let second = if pair { self.load(address + 4, 4) } else { 0 };
                        if TAINT {
                            let t = self.rt[rn] || self.rt[rm] || under;
                            let (first, other) =
                                (self.memory_tainted(address, bytes), pair && self.memory_tainted(address + 4, 4));
                            self.rt[rd] = t || first;
                            if pair {
                                self.rt[ra] = t || other;
                            }
                        }
                        let value = match (i.signed, bytes) {
                            (true, 1) => value as i8 as u32,
                            (true, _) => value as i16 as u32,
                            _ => value,
                        };
                        if i.writes_back {
                            self.r[rn] = moved;
                        }
                        if pair {
                            self.r[ra] = second;
                        }
                        if rd == 15 {
                            target = Some(value)
                        } else {
                            self.r[rd] = value
                        }
                    } else {
                        self.store(address, bytes, self.r[rd]);
                        self.taint(address, bytes, self.rt[rd] || under);
                        if pair {
                            self.store(address + 4, 4, self.r[ra]);
                            self.taint(address + 4, 4, self.rt[ra] || under);
                        }
                        if i.writes_back {
                            self.r[rn] = moved;
                        }
                    }
                }
                Op::LoadMany | Op::StoreMany => {
                    let bytes = 4 * i.imm.count_ones();
                    let base = self.r[rn];
                    let mut address = if i.before { base - bytes } else { base };
                    let moved = if i.before { address } else { base + bytes };
                    self.aligned(at, address, 4);
                    self.see(at, address);
                    Self::note(&mut self.run.tainted.address, at, self.rt[rn], stage);
                    if i.writes_back {
                        self.r[rn] = moved;
                    }
                    for number in (0..16).filter(|number| i.imm >> number & 1 != 0) {
                        if i.op == Op::StoreMany {
                            let value = if number == rn { base } else { self.r[number] };
                            self.store(address, 4, value);
                            self.taint(address, 4, self.rt[number] || under);
                        } else {
                            let value = self.load(address, 4);
                            if number == 15 {
                                target = Some(value)
                            } else {
                                self.r[number] = value
                            }
                            self.rt[number] = TAINT && (self.memory_tainted(address, 4) || under);
                        }
                        address += 4;
                    }
                }
                Op::B => next = app.index(i.imm),
                Op::Bl => {
                    (self.r[LR], self.rt[LR]) = (FLASH + MOVED + 2 * next as u32 + 1, false);
                    next = app.index(i.imm);
                    if app.masks.contains(&next) {
                        self.masked.push(self.ran);
                    }
                }
                Op::Blx => {
                    Self::note(&mut self.run.tainted.condition, at, self.rt[rn], stage);
                    target = Some(self.r[rn]);
                    (self.r[LR], self.rt[LR]) = (FLASH + MOVED + 2 * next as u32 + 1, false);
                }
                Op::Bx => {
                    Self::note(&mut self.run.tainted.condition, at, self.rt[rn], stage);
                    target = Some(self.r[rn])
                }
                Op::Cbz | Op::Cbnz => {
                    let goes = (self.r[rn] == 0) == (i.op == Op::Cbz);
                    self.see(at, u32::from(goes));
                    Self::note(&mut self.run.tainted.condition, at, self.rt[rn], stage);
                    if goes {
                        next = app.index(i.imm);
                    }
                }
                Op::Mrs => {
                    self.r[rd] = u32::from(self.negative) << 31
                        | u32::from(self.zero) << 30
                        | u32::from(self.carry) << 29
                        | u32::from(self.overflow) << 28;
                    self.rt[rd] = self.ft || under;
                }
                Op::Msr => {
                    let flags = self.r[rn];
                    [self.negative, self.zero, self.carry, self.overflow] =
                        [31, 30, 29, 28].map(|bit| flags >> bit & 1 != 0);
                    self.ft = self.rt[rn];
                }
                Op::Nop => {}
                Op::Hook | Op::Unknown => {
                    let (function, offset, text) = app.place(at);
                    panic!("{function}+{offset}: {text}: not an instruction this runs");
                }
            }
            if let Some(mut to) = target {
                self.see(at, to);
                if to == EXIT {
                    return true;
                }
                if let Some(call) = LINK.iter().position(|call| *call == to) {
                    self.r[0] = self.link(call as u32);
                    self.r[1..4].fill(0xdead_beef);
                    self.rt[..4].fill(false);
                    to = self.r[LR];
                }
                next = app.index(to.wrapping_sub(MOVED));
            }
            at = next;
        }
    }
}

/// Runs the app's `prove_run` for a key and prove.h's nine seeds, with the schedule and the
/// slots' addresses for its host. With `TAINT` it follows the secrets instead of the timing:
/// the key and every seed but the mixer's, which the proof carries. See `Machine` for `deaf`.
pub fn run<const TAINT: bool>(
    app: &App,
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 8],
    steps: &[u8],
    addresses: &[u32],
    deaf: bool,
) -> Run {
    let mut machine = start::<TAINT>(app, key, extra, signed_message, seeds, steps, addresses, deaf);
    machine.go(u64::MAX);
    machine.stage_end();
    let (bottom, stack) = (app.symbol("_stack"), app.symbol("_estack") - 32);
    let untouched = machine.ram[(bottom - RAM) as usize..].iter().take_while(|&&byte| byte == 0xa5).count();
    let Machine { mut run, mut head, second, r, .. } = machine;
    head.extend((second.len() as u32).to_le_bytes());
    head.extend(second);
    run.proof = head;
    run.stopped = r[0];
    run.stack = stack - bottom - untouched as u32;
    run
}

/// A machine about to run `prove_run`, with `witness_start` done, as the session does it. The
/// first stage's count has both.
fn start<'a, 'h, const TAINT: bool>(
    app: &'a App,
    key: [u8; 32],
    extra: [u8; 36],
    signed_message: [u8; 32],
    seeds: &[[u8; 32]; 8],
    steps: &'h [u8],
    addresses: &'h [u32],
    deaf: bool,
) -> Machine<'a, 'h, TAINT> {
    let instructions = app.code.len();
    let shadow = if TAINT { instructions } else { 0 };
    let mut machine = Machine::<TAINT> {
        app,
        at: 0,
        ran: 0,
        skip: u64::MAX,
        loose: 0,
        masked: Vec::new(),
        absorbed: Vec::new(),
        emitted: Vec::new(),
        records: Vec::new(),
        recorded: Vec::new(),
        proved: None,
        asking: Vec::new(),
        enough: usize::MAX,
        fast: false,
        one_pass: false,
        ended: false,
        r: [0; 18],
        negative: false,
        zero: false,
        carry: false,
        overflow: false,
        ram: vec![0; RAM_BYTES as usize],
        trace: Trace { seen: vec![0; instructions], count: 0 },
        deaf,
        host: host::Host::new(steps, addresses),
        hashing: Vec::new(),
        head: Vec::new(),
        second: Vec::new(),
        passes: 0,
        run: Run {
            stages: Vec::new(),
            tainted: Tainted { condition: vec![0; shadow], address: vec![0; shadow], division: vec![0; shadow] },
            proof: Vec::new(),
            stopped: 0,
            stack: 0,
        },
        rt: [false; 18],
        ft: false,
        mt: vec![0; RAM_BYTES as usize + 4],
    };
    // The session's own places for them.
    let [memory, input, at] = ["memory", "input", "seeds"].map(|name| app.symbol(name));
    machine.write(input, &[&key[..], &extra, &signed_message].concat());
    machine.write(at, &seeds.concat());
    machine.taint(input, 32, true);
    machine.taint(at, 9 * 32, true);
    machine.taint(at + 3 * 32, 32, false);
    let (bottom, top) = (app.symbol("_stack"), app.symbol("_estack"));
    machine.ram[(bottom - RAM) as usize..].fill(0xa5);
    // prove.h's `prove_link_t`: ask, read, write, to, the bytes of a read over USB, proof, pass, to.
    let own = |name| app.symbol(name) + MOVED + 1;
    let link = if TAINT {
        [LINK[0], LINK[1], LINK[2], 0, 224, LINK[3], LINK[4], 0]
    } else {
        [own("host_ask"), LINK[1], own("host_write"), 0, 224, own("on_proof"), LINK[4], 0]
    };
    let stack = top - 32;
    machine.write(stack, &link.map(u32::to_le_bytes).concat());
    machine.r[9] = RAM;
    machine.r[SP] = stack;
    for (function, arguments) in [("witness_start", [input, 0, 0, 0]), ("prove_run", [memory, input, at, stack])] {
        machine.r[..4].copy_from_slice(&arguments);
        machine.rt[..4].fill(false);
        machine.r[LR] = EXIT;
        machine.at = app.index(app.symbol(function));
        if function == "witness_start" {
            machine.go(u64::MAX);
        }
    }
    machine
}

/// The C's transcript_grind on the transcript at `at` in a copy of the device's memory. Returns
/// `None` if what is there cannot be one.
fn app_grind(ram: &mut [u8], at: usize, bits: u32) -> Option<u64> {
    /// blake2s.h's `blake2s_t`, which has the same layout there.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Transcript {
        chain: [u32; 8],
        block: [u8; 64],
        filled: u32,
        before: u32,
    }
    extern "C" {
        fn transcript_grind(transcript: *mut Transcript, bits: u32) -> u64;
    }
    let bytes = ram.get_mut(at..at.checked_add(size_of::<Transcript>())?)?;
    // SAFETY: any bytes are a `Transcript`, and these are as many.
    let mut transcript: Transcript = unsafe { bytes.as_ptr().cast::<Transcript>().read_unaligned() };
    if transcript.filled > 64 || !(1..=20).contains(&bits) {
        return None;
    }
    // SAFETY: the counts are in range, so the C stays inside the transcript.
    let nonce = unsafe { transcript_grind(&mut transcript, bits) };
    // SAFETY: as above.
    unsafe { bytes.as_mut_ptr().cast::<Transcript>().write_unaligned(transcript) };
    Some(nonce)
}
