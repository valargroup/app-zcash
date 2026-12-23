//! Builds the app's witness.c, hash_bits.c and cell_bits.c for this machine, on the SDK calls in
//! src/sdk.rs.

fn main() {
    println!("cargo:rerun-if-changed=../app/src");
    println!("cargo:rerun-if-changed=sdk");
    cc::Build::new()
        .files(["../app/src/witness.c", "../app/src/hash_bits.c", "../app/src/cell_bits.c"])
        .include("sdk")
        .compile("witness");
}
