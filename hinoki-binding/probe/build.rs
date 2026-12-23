//! Builds the app's witness.c, hash_bits.c, cell_bits.c, field.c and commit_rows.c for this machine,
//! on the SDK calls in src/sdk.rs.

use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=../app/src");
    println!("cargo:rerun-if-changed=../app/curve_table.py");
    println!("cargo:rerun-if-changed=sdk");
    // witness.c a second time, with its curve points from the table.
    let out = PathBuf::from(env::var("OUT_DIR").expect("cargo sets it"));
    let table = Command::new("../app/curve_table.py").output().expect("python3");
    assert!(table.status.success(), "curve_table.py failed");
    fs::write(out.join("curve_table.h"), table.stdout).expect("the table is written");
    cc::Build::new()
        .file("../app/src/witness.c")
        .define("WITNESS_TABLE", None)
        .define("witness_write", "witness_write_table")
        .include("sdk")
        .include(&out)
        .compile("witness_table");
    cc::Build::new()
        .files([
            "../app/src/witness.c",
            "../app/src/hash_bits.c",
            "../app/src/cell_bits.c",
            "../app/src/field.c",
            "../app/src/commit_rows.c",
            "../app/src/rt/gf.c",
        ])
        .include("sdk")
        .compile("witness");
}
