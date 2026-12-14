#![allow(clippy::indexing_slicing)]

mod audit;
mod cov;
mod fuzz;
mod verify_bin;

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
            if audit::run_audit() != ExitCode::SUCCESS {
                return ExitCode::FAILURE;
            }
            if verify_bin::run_verify_bin() != ExitCode::SUCCESS {
                return ExitCode::FAILURE;
            }
            fuzz::run_fuzz(42, 1000)
        }
        Some("audit") => audit::run_audit(),
        Some("coverage") => cov::run_coverage(),
        Some("verify-bin") => verify_bin::run_verify_bin(),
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
            eprintln!("usage: cargo xtask <ci|audit|coverage|verify-bin|fuzz [--seed N] [--iters|--seeds N]>");
            ExitCode::FAILURE
        }
    }
}
