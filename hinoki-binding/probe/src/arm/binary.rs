//! What the timing of the app's compiled prover could follow, under other secrets.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use super::{run as run_app, App, Run};
use crate::{
    core_key,
    host::Host,
    inputs,
    leaks::{view_seeds, STAGES, VIEW_RUNS},
    made_up,
    runs::app_prove,
    STEPS,
};

/// Checks the app's compiled prover, from the directory app/build.sh leaves it in, as
/// `check_view` checks the C: whether what its timing could follow is the same under other
/// secret seeds and other spending keys. Here that is every branch, condition, address and
/// division of the ARM code, in order. The challenges are the same in these runs and what the
/// proof announces is not, so an instruction that differs may follow either that or a secret.
///
/// Another run takes the real transcript, so its proof has to be the one the C gives on this
/// machine, and follows the secrets through the registers and the memory. It lists each
/// instruction whose branch, condition, address or division took a value that comes from a
/// secret, whether or not the runs showed it. One that differs above and is not listed follows
/// what the proof announces.
pub fn check_binary(directory: &Path) -> bool {
    let core = core_key();
    let steps = STEPS.get().expect("the step stream");
    let addresses = core.binary_addresses();
    let app = App::load(directory);
    let keys: Vec<_> = made_up().map(|(key, _, _)| key).take(3).collect();
    let (_, extra, message) = inputs(0);
    let run = |key: usize, set: u8| {
        run_app::<false>(&app, keys[key], extra, message, &view_seeds(set), steps, &addresses, true)
    };
    let (runs, real) = std::thread::scope(|scope| {
        let runs = VIEW_RUNS.map(|(key, set)| scope.spawn(move || run(key, set)));
        let real = run_app::<true>(&app, keys[0], extra, message, &view_seeds(0), steps, &addresses, false);
        (runs.map(|run| run.join().expect("the run ends")), real)
    });
    let mut same = true;
    let follows =
        |at: &usize| real.tainted.condition[*at] | real.tainted.address[*at] | real.tainted.division[*at] != 0;
    // The instructions that differ and only compute, under a condition: the choices the
    // compiler made of the C's masks. Listed by function, apart from what timing would show.
    let mut choices = BTreeMap::<String, BTreeSet<u32>>::new();
    println!("{:<28} {:>16} {:>19} {:>19}", "stage", "instructions", "other secret seeds", "other spending keys");
    for (stage, first) in runs[0].stages.iter().enumerate() {
        let mut differ = |others: &[Run]| -> BTreeSet<usize> {
            let differs = |at: &usize| {
                others
                    .iter()
                    .any(|other| other.stages.get(stage).is_none_or(|other| other.seen[*at] != first.seen[*at]))
            };
            let (computing, rest): (BTreeSet<usize>, _) =
                (0..first.seen.len()).filter(differs).partition(|at| app.computes(*at));
            for at in computing {
                let (function, offset, _) = app.place(at);
                choices.entry(function).or_default().insert(offset);
            }
            rest
        };
        let (seeds, keys) = (differ(&runs[1..3]), differ(&runs[3..5]));
        let word = |places: &BTreeSet<usize>| match (places.is_empty(), places.iter().any(&follows)) {
            (true, _) => "same",
            (_, false) => "as announced",
            _ => "DIFFER",
        };
        println!("{:<28} {:>16} {:>19} {:>19}", STAGES[stage], first.count, word(&seeds), word(&keys));
        for at in seeds.union(&keys) {
            let (function, offset, text) = app.place(*at);
            println!("    {function}+{offset:#x}: {text}");
        }
        same &= !seeds.union(&keys).any(&follows);
    }
    println!("conditional instructions that only compute, and that some runs skipped and others did not:");
    for (function, places) in &choices {
        println!("    {function}: {}", places.len());
    }
    let stopped: Vec<u32> = runs.iter().map(|run| run.stopped).collect();
    println!("prove_run returned {stopped:?}, and {} with the real transcript", real.stopped);
    let ended = stopped.iter().all(|stopped| *stopped == 0);
    let mut host = Host::new(steps, &addresses);
    let proof = app_prove(keys[0], extra, message, &view_seeds(0), &mut host);
    let proved = proof.as_deref() == Some(&real.proof);
    println!(
        "the real transcript's proof: {} bytes, {} the C's on this machine",
        real.proof.len(),
        if proved { "the same as" } else { "NOT" }
    );
    println!("stack: {} bytes", real.stack);
    for (name, list) in [
        ("branches and conditional accesses", &real.tainted.condition),
        ("addresses", &real.tainted.address),
        ("divisions", &real.tainted.division),
    ] {
        let places: Vec<_> = (0..list.len()).filter(|at| list[*at] != 0).collect();
        let (computing, places): (Vec<_>, Vec<_>) =
            places.into_iter().partition(|at| std::ptr::eq(list, &real.tainted.condition) && app.computes(*at));
        if !computing.is_empty() {
            println!("conditional instructions that only compute and follow a secret: {}", computing.len());
        }
        println!("{name} that take a value from a secret: {}", places.len());
        for at in places {
            let (function, offset, text) = app.place(at);
            println!("    {function}+{offset:#x}: {text} (stages {:#b})", list[at]);
        }
    }
    let none = |list: &[u16]| list.iter().all(|stages| *stages == 0);
    ended && same && proved && none(&real.tainted.address) && none(&real.tainted.division)
}
