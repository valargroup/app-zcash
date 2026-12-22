//! Builds the app's witness.c for this machine, on the SDK calls in src/sdk.rs.

fn main() {
    println!("cargo:rerun-if-changed=../app/src");
    println!("cargo:rerun-if-changed=sdk");
    cc::Build::new().file("../app/src/witness.c").include("sdk").compile("witness");
}
