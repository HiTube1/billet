#![allow(clippy::indexing_slicing)]

mod anvil_fuzz;
mod audit;
mod audit_anvil_seal;
mod cov;
mod ffi_matrix;
mod fuzz;
mod png_codec;
mod stdlib_test;
mod test_examples;
mod util;
mod verify_bin;
mod verify_release;
mod version_check;

use std::env;
use std::process::{Command, ExitCode};

fn run_cargo(args: &[&str]) -> bool {
    let status = Command::new("cargo").args(args).status();
    match status {
        Ok(s) => s.success(),
        Err(err) => {
            eprintln!("xtask: failed to spawn cargo: {err}");
            false
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("ci") => {
            let steps: [&[&str]; 3] = [
                &["fmt", "--all", "--", "--check"],
                &[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "-j",
                    "2",
                    "--",
                    "-D",
                    "warnings",
                ],
                &["test", "--workspace", "-j", "2"],
            ];
            for step in steps {
                if !run_cargo(step) {
                    return ExitCode::FAILURE;
                }
            }
            for step_rc in [
                audit::run_audit(),
                verify_bin::run_verify_bin(),
                fuzz::run_fuzz(42, 1000),
                stdlib_test::run_stdlib_test(),
                anvil_fuzz::run_anvil_fuzz(),
                ffi_matrix::run_ffi_matrix(),
                test_examples::run_test_examples(),
                version_check::run_version_check(),
                audit_anvil_seal::run_audit_anvil_seal(),
                verify_release::run_verify_release(None),
            ] {
                if step_rc != ExitCode::SUCCESS {
                    return ExitCode::FAILURE;
                }
            }
            ExitCode::SUCCESS
        }
        Some("audit") => audit::run_audit(),
        Some("coverage") => cov::run_coverage(),
        Some("verify-bin") => verify_bin::run_verify_bin(),
        Some("stdlib-test") => stdlib_test::run_stdlib_test(),
        Some("anvil-fuzz") => anvil_fuzz::run_anvil_fuzz(),
        Some("ffi-matrix") => ffi_matrix::run_ffi_matrix(),
        Some("test-examples") => test_examples::run_test_examples(),
        Some("version-check") => version_check::run_version_check(),
        Some("audit-anvil-seal") => audit_anvil_seal::run_audit_anvil_seal(),
        Some("gen-ico") => verify_release::run_gen_ico(),
        Some("verify-release") => {
            let mut dist_dir: Option<&str> = None;
            let mut i = 2usize;
            while i < args.len() {
                if args[i] == "--dir" {
                    i += 1;
                    dist_dir = args.get(i).map(String::as_str);
                }
                i += 1;
            }
            verify_release::run_verify_release(dist_dir)
        }
        Some("fuzz") => {
            let mut seed: u64 = 42;
            let mut iters: usize = 1000;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--seed" => {
                        i += 1;
                        let Some(val) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                            eprintln!("xtask fuzz: invalid --seed value");
                            return ExitCode::FAILURE;
                        };
                        seed = val;
                    }
                    "--iters" | "--seeds" => {
                        i += 1;
                        let Some(val) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                            eprintln!("xtask fuzz: invalid --iters/--seeds value");
                            return ExitCode::FAILURE;
                        };
                        iters = val;
                    }
                    other => {
                        eprintln!("xtask fuzz: unknown flag `{other}`");
                        return ExitCode::FAILURE;
                    }
                }
                i += 1;
            }
            fuzz::run_fuzz(seed, iters)
        }
        _ => {
            eprintln!("usage: cargo xtask <ci|audit|coverage|verify-bin|fuzz|stdlib-test|anvil-fuzz|ffi-matrix|verify-release [--dir DIR]|gen-ico>");
            ExitCode::FAILURE
        }
    }
}
