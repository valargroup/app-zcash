//! Builds the app's witness.c, hash_bits.c, cell_bits.c and commit_rows.c for this machine, on the
//! SDK calls in src/sdk.rs.

fn main() {
    println!("cargo:rerun-if-changed=../app/src");
    println!("cargo:rerun-if-changed=sdk");
    cc::Build::new()
        .files([
            "../app/src/witness.c",
            "../app/src/hash_bits.c",
            "../app/src/cell_bits.c",
            "../app/src/commit_rows.c",
            "../app/src/rt/gf.c",
        ])
        .include("sdk")
        .compile("witness");
}
