//! Builds the app's witness.c, the two bit generators, field.c and the stages' files for
//! this machine, on the SDK calls in src/sdk.rs.

use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=../app/src");
    println!("cargo:rerun-if-changed=../app/curve_table.py");
    println!("cargo:rerun-if-changed=../app/bitz_table.py");
    println!("cargo:rerun-if-changed=../app/gf_tables.py");
    println!("cargo:rerun-if-changed=sdk");
    println!("cargo:rerun-if-changed=../host/weights.c");
    let out = PathBuf::from(env::var("OUT_DIR").expect("cargo sets it"));
    for (script, header) in [("curve_table.py", "curve_table.h"), ("bitz_table.py", "bitz_powers.h")] {
        let table = Command::new("python3").arg(format!("../app/{script}")).output().expect("python3");
        assert!(table.status.success(), "{script} failed");
        fs::write(out.join(header), table.stdout).expect("the table is written");
    }
    let powers =
        Command::new("python3").arg("../app/gf_tables.py").arg(out.join("gf_powers.h")).status().expect("python3");
    assert!(powers.success(), "gf_tables.py failed");
    // The stages' files.
    let stages = [
        "../app/src/prf.c",
        "../app/src/witness.c",
        "../app/src/hash_bits.c",
        "../app/src/cell_bits.c",
        "../app/src/field.c",
        "../app/src/commit_rows.c",
        "../app/src/commit_root.c",
        "../app/src/commit_message.c",
        "../app/src/commit_bind.c",
        "../app/src/commit_stage.c",
        "../app/src/witness_bits.c",
        "../app/src/blake2s.c",
        "../app/src/transcript.c",
        "../app/src/witness_window.c",
        "../app/src/gate_key.c",
        "../app/src/gate_stage.c",
        "../app/src/bit_stage.c",
        "../app/src/gf_ops.c",
        "../app/src/exchange.c",
        "../app/src/bitz_checks.c",
        "../app/src/bitz_stage.c",
        "../app/src/binary_stage.c",
        "../app/src/host_data.c",
        "../app/src/steps.c",
        "../app/src/weight_check.c",
        "../app/src/project_stage.c",
        "../app/src/ring_stage.c",
        "../app/src/trace_stage.c",
        "../app/src/open_weights.c",
        "../app/src/open_stage.c",
        "../app/src/prove.c",
        "../app/src/gf.c",
    ];
    cc::Build::new()
        .files(stages)
        // The host's part of the ring switch.
        .file("../host/weights.c")
        .include("sdk")
        .include("../app/src")
        .include("..")
        .include(&out)
        .compile("witness");
}
