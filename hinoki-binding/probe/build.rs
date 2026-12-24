//! Builds the app's witness.c, the two bit generators, field.c and the stages' files for
//! this machine, on the SDK calls in src/sdk.rs. Builds the stages a second time for
//! `hinoki-probe view`, which compares what runs with other secrets hand their host.

use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=../app/src");
    println!("cargo:rerun-if-changed=../app/curve_table.py");
    println!("cargo:rerun-if-changed=../rt");
    println!("cargo:rerun-if-changed=sdk");
    println!("cargo:rerun-if-changed=../host/weights.c");
    // witness.c as the default build has it, which multiplies for its curve points. The stages'
    // takes them from the table.
    let out = PathBuf::from(env::var("OUT_DIR").expect("cargo sets it"));
    let table = Command::new("../app/curve_table.py").output().expect("python3");
    assert!(table.status.success(), "curve_table.py failed");
    fs::write(out.join("curve_table.h"), table.stdout).expect("the table is written");
    // The binary field is ../rt's, with the table of powers the app's build writes for it.
    let powers = Command::new("python3").arg("../rt/gf_tables.py").arg(out.join("gf_powers.h")).status().expect("python3");
    assert!(powers.success(), "gf_tables.py failed");
    // HINOKI_SANITIZE builds the app's C with the address and undefined behavior sanitizers,
    // which stop the program at the first fault they see. sim/hostile.sh sets it.
    println!("cargo:rerun-if-env-changed=HINOKI_SANITIZE");
    let sanitize = env::var_os("HINOKI_SANITIZE").is_some();
    if sanitize {
        // rustc links without the compiler's own libraries, so the sanitizers' runtime is
        // named here: on a Mac one library has both.
        let runtime = Command::new("cc")
            .arg("-print-file-name=libclang_rt.asan_osx_dynamic.dylib")
            .output()
            .expect("cc");
        let runtime = PathBuf::from(String::from_utf8(runtime.stdout).expect("a path").trim());
        println!("cargo:rustc-link-arg={}", runtime.display());
        println!("cargo:rustc-link-arg=-Wl,-rpath,{}", runtime.parent().expect("a folder").display());
    }
    let build = || {
        let mut build = cc::Build::new();
        if sanitize {
            build.flag("-fsanitize=address,undefined").flag("-fno-sanitize-recover=all").flag("-fno-omit-frame-pointer");
        }
        build
    };
    build()
        .file("../app/src/witness.c")
        .define("witness_write", "witness_write_plain")
        .include("sdk")
        .compile("witness_plain");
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
        "../app/src/blake3_chunk.c",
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
        "../rt/gf.c",
    ];
    build()
        .files(stages)
        .define("WITNESS_TABLE", None)
        // The host's part of the ring switch, for the prover the checks compare against.
        .file("../host/weights.c")
        // The check of a caller's Bonsai public key, which is no part of a proof.
        .file("../app/src/bonsai.c")
        .include("sdk")
        .include("..")
        .include("../rt")
        .include(&out)
        .compile("witness");
    // The view build. Every name the first build defines gets a prefix, so that both link.
    // Its transcripts ignore their messages, but for the one that hashes the schedule. It is built
    // with no optimization, which keeps every branch the source has, and with a call at each branch
    // (view/edges.c).
    println!("cargo:rerun-if-changed=glitch.c");
    cc::Build::new()
        .file("glitch.c")
        .define("WITNESS_TABLE", None)
        .include("sdk")
        .include("..")
        .include("../rt")
        .compile("glitch");
    println!("cargo:rerun-if-changed=view");
    let names = Command::new("nm")
        .args(["--extern-only", "--defined-only"])
        .arg(out.join("libwitness.a"))
        .output()
        .expect("nm");
    assert!(names.status.success(), "nm failed");
    let underscore = env::var("CARGO_CFG_TARGET_VENDOR").is_ok_and(|vendor| vendor == "apple");
    let mut names: Vec<_> = String::from_utf8(names.stdout)
        .expect("names are ASCII")
        .lines()
        .filter_map(|line| match *line.split_whitespace().collect::<Vec<_>>() {
            [_, _, name] => Some(name.strip_prefix('_').filter(|_| underscore).unwrap_or(name).to_owned()),
            _ => None,
        })
        .collect();
    names.sort();
    names.dedup();
    let rename: String =
        names.iter().map(|name| format!("#define {name} view_{name}\n")).collect();
    fs::write(out.join("view_rename.h"), rename).expect("the names are written");
    build()
        .files(stages.iter().filter(|file| !["transcript.c", "steps.c"].iter().any(|own| file.ends_with(own))))
        .files(["view/transcript.c", "view/steps.c"])
        .define("WITNESS_TABLE", None)
        .flag("-include")
        .flag(out.join("view_rename.h"))
        .flag("-fsanitize-coverage=trace-pc-guard")
        .opt_level(0)
        .include("sdk")
        .include("../app/src")
        .include("..")
        .include("../rt")
        .include(&out)
        .compile("view");
    cc::Build::new().file("view/edges.c").compile("view_edges");
}
