//! Checks the app's C on this machine, against halo2's own Hinoki prover and the statement orchard
//! pins, and writes the tables the app is built with. `USAGE` lists the commands.

use std::{
    env, fs,
    path::Path,
    process::{Command, ExitCode, Stdio},
    sync::OnceLock,
};

use orchard::circuit::{KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor};
use orchard::hardware_wallet::{
    device::{FRAMES, KEY},
    TrapdoorSecret,
};
use orchard::keys::{FullViewingKey, SpendingKey};
use prover::DeviceKey;

mod arm;
mod gates;
mod host;
mod leaks;
mod runs;
mod same;
mod sdk;
mod tables;
mod witness;

/// The schedule's step stream, which the app reads from its host. `core_key` sets it.
static STEPS: OnceLock<Vec<u8>> = OnceLock::new();

/// `N` made-up bytes, 64 at most, which follow from `name` and `number` alone.
fn made<const N: usize>(name: &[u8], number: &[u8]) -> [u8; N] {
    let hash = blake2b_simd::State::new().update(name).update(number).finalize();
    hash.as_bytes()[..N].try_into().expect("64 bytes at most")
}

/// The bytes that a commitment binds beside the keys: a key switch's first nullifier and zeros.
/// The statement takes any, and so do the checks.
const EXTRA: usize = 36;

/// Made-up inputs, with a spending key of `byte` repeated: the key, what is committed beside
/// it and the signed message.
fn inputs(byte: u8) -> ([u8; 32], [u8; EXTRA], [u8; 32]) {
    ([byte; 32], [0x2a; EXTRA], [0x5c; 32])
}

/// The commitment that `key` and `extra` open.
fn commitment(key: [u8; 32], extra: [u8; EXTRA]) -> KeyCommitment {
    let sk = SpendingKey::from_bytes(key).expect("a valid spending key");
    let extra = KeyCommitmentExtra::from_bytes(extra);
    KeyCommitment::derive(&FullViewingKey::from(&sk), &extra, &trapdoor(&sk, &extra))
}

/// The trapdoor of the commitment that `sk` makes for `extra`.
fn trapdoor(sk: &SpendingKey, extra: &KeyCommitmentExtra) -> KeyCommitmentTrapdoor {
    TrapdoorSecret::from_spending_key(sk).trapdoor(extra)
}

/// Made-up spending keys from a counter, each with bytes to commit beside it and a message to
/// sign.
fn made_up() -> impl Iterator<Item = ([u8; 32], [u8; EXTRA], [u8; 32])> {
    let inputs =
        (0u32..).map(|i| i.to_le_bytes()).map(|i| (made(b"key", &i), made(b"extra", &i), made(b"message", &i)));
    inputs.filter(|(key, _, _)| bool::from(SpendingKey::from_bytes(*key).is_some()))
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

/// The device key orchard ships, with its schedule, as the copy of halo2 that shows its insides
/// reads it.
fn device_key() -> DeviceKey {
    let key = key_bytes();
    DeviceKey::from_bytes(&key, domain(&key)).expect("the key reads back").with_frames(FRAMES)
}

/// `device_key`, with the step stream the app reads.
fn core_key() -> DeviceKey {
    let key = device_key();
    STEPS.get_or_init(|| key.step_stream().0);
    key
}

/// The transcript domain that a device key's bytes name, after their format version.
fn domain(key: &[u8]) -> &'static [u8] {
    let (domain, _): (&[u8], _) = postcard::take_from_bytes(&key[1..]).expect("a device key");
    domain.to_vec().leak()
}

/// Runs this program `jobs` times at once, job `i` with `arguments(i)`, and returns what each
/// printed. A process checks one run of the app's code at a time, since the app's witness
/// keeps its state in a static.
fn fan_out(jobs: usize, arguments: impl Fn(usize) -> Vec<String>) -> Vec<String> {
    let program = env::current_exe().expect("this program's path");
    let children: Vec<_> = (0..jobs)
        .map(|job| Command::new(&program).args(arguments(job)).stdout(Stdio::piped()).spawn().expect("a process"))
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

const USAGE: &str = "usage: hinoki-probe <command>
Files:
  export <directory>           what a host serves the app: the schedule and its slots' addresses
  gates, program, layout, sites, steps, schedule, pin, bindings, opening
                               one of the app's tables, in C
  cells                        the witness cells in the prover's order, for app/order.py
Checks against halo2 and orchard:
  witness <count>              the witness and its bits, for made-up keys
  same [count] [processes]     whole proofs, one key to a process, and keys and seeds at the edges
Checks of what leaves the app:
  view                         what a host sees under other secrets
  hostile [processes]          a host that lies
  glitch                       a run after a glitch that repeats a mask
  binary <app build>           the Flex binary's branches and addresses under other secrets
  skips <app build> [stage]... the Flex binary with one instruction left out near each mask";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("export") => {
            let directory = Path::new(&args[2]);
            let key = core_key();
            let addresses = key.binary_addresses().into_iter().flat_map(u32::to_le_bytes).collect();
            fs::create_dir_all(directory).expect("the directory");
            for (name, bytes) in [("steps", key.step_stream().0), ("addresses", addresses)] {
                fs::write(directory.join(format!("binding_{name}.bin")), bytes).expect("a file");
            }
            ExitCode::SUCCESS
        }
        Some("witness") => {
            let count = args[2].parse().expect("a count");
            ExitCode::from(u8::from(!witness::check_witnesses(count)))
        }
        Some("steps") => {
            print!("{}", tables::cell_steps());
            ExitCode::SUCCESS
        }
        Some("schedule") => {
            print!("{}", tables::schedule());
            ExitCode::SUCCESS
        }
        Some("pin") => {
            core_key();
            let hash = host::app_steps_hash(STEPS.get().expect("the step stream"));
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
            print!("{}", tables::bindings());
            ExitCode::SUCCESS
        }
        Some("sites") => {
            print!("{}", tables::hash_sites());
            ExitCode::SUCCESS
        }
        Some("opening") => {
            print!("{}", tables::opening_layout());
            ExitCode::SUCCESS
        }
        Some("layout") => {
            print!("{}", tables::commit_layout());
            ExitCode::SUCCESS
        }
        Some("view") => ExitCode::from(u8::from(!leaks::check_view())),
        Some("skips") if args.len() > 2 => {
            let stages: Vec<usize> =
                args.iter().skip(3).map(|stage| stage.parse().expect("a stage's number")).collect();
            ExitCode::from(u8::from(!arm::skips::check_skips(Path::new(&args[2]), &stages)))
        }
        Some("glitch") => ExitCode::from(u8::from(!leaks::check_glitches())),
        Some("binary") if args.len() > 2 => ExitCode::from(u8::from(!arm::binary::check_binary(Path::new(&args[2])))),
        Some("same") => {
            let count = args.get(2).map_or(1, |count| count.parse().expect("a count"));
            let jobs = args.get(3).map_or(1, |jobs| jobs.parse().expect("a count of processes"));
            let seeds = same::check_seeds();
            ExitCode::from(u8::from(!(same::check_same_all(count, jobs) && seeds)))
        }
        Some("same-part") => {
            let number = |i: usize| args[i].parse().expect("a number");
            let edges = args.get(4).is_some_and(|edges| edges == "edges");
            ExitCode::from(u8::from(!same::check_same(number(2), number(3), edges)))
        }
        Some("hostile") => {
            let jobs = args.get(2).map_or(1, |jobs| jobs.parse().expect("a count of processes"));
            ExitCode::from(u8::from(!leaks::check_hostile_all(jobs)))
        }
        Some("hostile-part") => {
            let number = |i: usize| args[i].parse().expect("a number");
            ExitCode::from(u8::from(!leaks::check_hostile(number(2), number(3))))
        }
        Some("program") => {
            print!("{}", gates::gate_program(&core_key()));
            ExitCode::SUCCESS
        }
        Some("gates") => {
            let (key, extra, message) = inputs(0x17);
            let (instance, _, _) = witness::tape(&witness::app_witness(key, extra, message));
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
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
