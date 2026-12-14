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
    let cmd = env::args().nth(1);
    match cmd.as_deref() {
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
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: cargo xtask ci");
            ExitCode::FAILURE
        }
    }
}
