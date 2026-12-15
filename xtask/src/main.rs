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
mod verify_compiler;
mod verify_packaging;
mod verify_release;
mod verify_runtime_anvil;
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

type VerifyStep = (&'static str, fn() -> ExitCode);

fn run_verify_all() -> ExitCode {
    let steps: [VerifyStep; 24] = [
        ("audit", audit::run_audit),
        ("self-check", verify_packaging::run_self_check),
        ("sync-version --check", || {
            verify_packaging::run_sync_version(true)
        }),
        ("verify-bin", verify_bin::run_verify_bin),
        ("diff-ints", verify_compiler::run_diff_ints),
        ("sema-matrix", verify_compiler::run_sema_matrix),
        ("bltl-scope", verify_compiler::run_bltl_scope),
        ("link-audit", verify_compiler::run_link_audit),
        ("rt-boundary", verify_runtime_anvil::run_rt_boundary),
        (
            "anvil-archive-fuzz",
            verify_runtime_anvil::run_anvil_archive_fuzz,
        ),
        (
            "anvil-seal-mutate",
            verify_runtime_anvil::run_anvil_seal_mutate,
        ),
        ("anvil-e2e-names", verify_runtime_anvil::run_anvil_e2e_names),
        ("verify-arch-matrix", || {
            verify_packaging::run_verify_arch_matrix(None)
        }),
        ("verify-installers", verify_packaging::run_verify_installers),
        ("opt-trap-preserve", verify_compiler::run_opt_trap_preserve),
        ("win64-stack-probe", verify_compiler::run_win64_stack_probe),
        ("bltl-graph-stress", verify_compiler::run_bltl_graph_stress),
        (
            "manifest-roundtrip",
            verify_runtime_anvil::run_manifest_roundtrip,
        ),
        (
            "repro-determinism",
            verify_runtime_anvil::run_repro_determinism,
        ),
        ("examples-gate", verify_runtime_anvil::run_examples_gate),
        ("pkg-fhs-lint", verify_packaging::run_pkg_fhs_lint),
        ("release-truth-gate", || {
            verify_packaging::run_release_truth_gate(None)
        }),
        ("test-examples", test_examples::run_test_examples),
        ("verify-release --strict", || {
            verify_release::run_verify_release(None)
        }),
    ];
    for (name, f) in steps {
        println!("=== xtask verify-all: {name} ===");
        if f() != ExitCode::SUCCESS {
            eprintln!("verify-all FAILED at step `{name}`");
            return ExitCode::FAILURE;
        }
    }
    println!("verify-all PASS: all 24 verification gates succeeded!");
    ExitCode::SUCCESS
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
                run_verify_all(),
            ] {
                if step_rc != ExitCode::SUCCESS {
                    return ExitCode::FAILURE;
                }
            }
            ExitCode::SUCCESS
        }
        Some("verify-all") => run_verify_all(),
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
        Some("diff-ints") => verify_compiler::run_diff_ints(),
        Some("sema-matrix") => verify_compiler::run_sema_matrix(),
        Some("bltl-scope") => verify_compiler::run_bltl_scope(),
        Some("link-audit") => verify_compiler::run_link_audit(),
        Some("rt-boundary") => verify_runtime_anvil::run_rt_boundary(),
        Some("anvil-archive-fuzz") => verify_runtime_anvil::run_anvil_archive_fuzz(),
        Some("anvil-seal-mutate") => verify_runtime_anvil::run_anvil_seal_mutate(),
        Some("anvil-e2e-names") => verify_runtime_anvil::run_anvil_e2e_names(),
        Some("opt-trap-preserve") => verify_compiler::run_opt_trap_preserve(),
        Some("win64-stack-probe") => verify_compiler::run_win64_stack_probe(),
        Some("bltl-graph-stress") => verify_compiler::run_bltl_graph_stress(),
        Some("manifest-roundtrip") => verify_runtime_anvil::run_manifest_roundtrip(),
        Some("repro-determinism") => verify_runtime_anvil::run_repro_determinism(),
        Some("examples-gate") => verify_runtime_anvil::run_examples_gate(),
        Some("verify-installers") => verify_packaging::run_verify_installers(),
        Some("self-check") => verify_packaging::run_self_check(),
        Some("pkg-fhs-lint") => verify_packaging::run_pkg_fhs_lint(),
        Some("sync-version") => {
            let check_only = args.iter().skip(2).any(|a| a == "--check");
            verify_packaging::run_sync_version(check_only)
        }
        Some("verify-arch-matrix") => {
            let dist_dir = parse_dir_flag(&args);
            verify_packaging::run_verify_arch_matrix(dist_dir)
        }
        Some("release-truth-gate") => {
            let dist_dir = parse_dir_flag(&args);
            verify_packaging::run_release_truth_gate(dist_dir)
        }
        Some("verify-release") => {
            let dist_dir = parse_dir_flag(&args);
            let strict = args.iter().skip(2).any(|a| a == "--strict");
            let rc1 = verify_release::run_verify_release(dist_dir);
            if rc1 != ExitCode::SUCCESS {
                return rc1;
            }
            if strict {
                for rc in [
                    verify_packaging::run_verify_arch_matrix(dist_dir),
                    verify_packaging::run_verify_installers(),
                    verify_packaging::run_pkg_fhs_lint(),
                    verify_packaging::run_release_truth_gate(dist_dir),
                ] {
                    if rc != ExitCode::SUCCESS {
                        return rc;
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Some("fuzz") => {
            let mut seed: u64 = 42;
            let mut iters: usize = 1000;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--seed" => {
                        i += 1;
                        if let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) {
                            seed = v;
                        }
                    }
                    "--iters" => {
                        i += 1;
                        if let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                            iters = v;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            fuzz::run_fuzz(seed, iters)
        }
        _ => {
            eprintln!(
                "Usage: cargo xtask <ci|verify-all|audit|self-check|sync-version [--check]|diff-ints|sema-matrix|bltl-scope|link-audit|rt-boundary|anvil-archive-fuzz|anvil-seal-mutate|anvil-e2e-names|verify-arch-matrix|verify-installers|opt-trap-preserve|win64-stack-probe|bltl-graph-stress|manifest-roundtrip|repro-determinism|examples-gate|pkg-fhs-lint|release-truth-gate|verify-bin|stdlib-test|anvil-fuzz|ffi-matrix|test-examples|version-check|audit-anvil-seal|gen-ico|verify-release [--strict] [--dir <path>]|coverage|fuzz>"
            );
            ExitCode::FAILURE
        }
    }
}

fn parse_dir_flag(args: &[String]) -> Option<&str> {
    let mut i = 2usize;
    while i < args.len() {
        if args[i] == "--dir" {
            return args.get(i + 1).map(String::as_str);
        }
        i += 1;
    }
    None
}
