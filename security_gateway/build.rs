use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const EBPF_PACKAGE: &str = "gw-ebpf";
const EBPF_TOOLCHAIN: &str = "nightly-2026-11-13";
const EBPF_TARGET: &str = "bpfel-unknown-none";

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by cargo"));
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));
    println!("cargo::rerun-if-changed={}", manifest_dir.join(EBPF_PACKAGE).display());
    println!("cargo::rerun-if-changed={}", manifest_dir.join("gw-common").display());
    println!("cargo::rerun-if-changed={}", manifest_dir.join("Cargo.lock").display());

    build(&manifest_dir, &out_dir, EBPF_PACKAGE, EBPF_PACKAGE, &[], "-Cdebuginfo=2\x1f-Clink-arg=--btf");
    // The connection records of feature specs, loaded only when a spec asks for them.
    build(&manifest_dir, &out_dir, "gw-ebpf-conn", "gw-ebpf-conn", &[], "-Cdebuginfo=2\x1f-Clink-arg=--btf");
    // The same core with the hand-over to the program generated from feature specs (DECISIONS.md §26).
    build(&manifest_dir, &out_dir, "gw-ebpf-features", EBPF_PACKAGE, &["--features", "feature-specs"], "-Cdebuginfo=2\x1f-Clink-arg=--btf");
}

fn build(manifest_dir: &Path, out_dir: &Path, output_name: &str, bin: &str, extra: &[&str], rustflags: &str) {
    let target_dir = out_dir.join(format!("{output_name}-target"));
    let output = Command::new("rustup")
        .args(["run", EBPF_TOOLCHAIN, "cargo", "build", "--quiet", "--release"])
        .args(["--package", EBPF_PACKAGE, "--bin", bin, "--target", EBPF_TARGET, "-Z", "build-std=core"])
        .args(extra)
        .arg("--target-dir")
        .arg(&target_dir)
        .current_dir(manifest_dir)
        .env_remove("RUSTC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env("CARGO_ENCODED_RUSTFLAGS", rustflags)
        .output();
    let output = match output {
        Ok(output) => output,
        Err(e) => panic!("cannot run rustup to build {EBPF_PACKAGE}: {e}"),
    };
    if !output.status.success() {
        panic!(
            "building {EBPF_PACKAGE} failed ({}); it needs the {EBPF_TOOLCHAIN} toolchain with rust-src and \
             bpf-linker in PATH:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let built = target_dir.join(EBPF_TARGET).join("release").join(bin);
    if let Err(e) = fs::copy(&built, out_dir.join(output_name)) {
        panic!("cannot copy {}: {e}", built.display());
    }
}
