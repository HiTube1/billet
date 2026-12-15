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
mod verify_anvil_ext;
mod verify_bin;
mod verify_bltl_ext;
mod verify_codegen_ext;
mod verify_compiler;
mod verify_compiler_ext;
mod verify_packaging;
mod verify_pkg_ext;
mod verify_release;
mod verify_runtime_anvil;
mod verify_runtime_ext;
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
    let steps: [VerifyStep; 74] = [
        // Existing 24 gates (covering algorithms #1-#51)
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
        // 50 new specialized verification algorithms (#52-#101)
        // Group 1: Compiler (#52-#61)
        (
            "keyword-sync-gate",
            verify_compiler_ext::run_keyword_sync_gate,
        ),
        (
            "cast-literal-matrix",
            verify_compiler_ext::run_cast_literal_matrix,
        ),
        (
            "void-zst-lattice",
            verify_compiler_ext::run_void_zst_lattice,
        ),
        (
            "lexer-parser-adversarial",
            verify_compiler_ext::run_lexer_parser_adversarial,
        ),
        (
            "at-ret-cfg-torture",
            verify_compiler_ext::run_at_ret_cfg_torture,
        ),
        (
            "cmp-exhaustiveness-matrix",
            verify_compiler_ext::run_cmp_exhaustiveness_matrix,
        ),
        (
            "raw-boundary-audit",
            verify_compiler_ext::run_raw_boundary_audit,
        ),
        (
            "const-eval-boundary",
            verify_compiler_ext::run_const_eval_boundary,
        ),
        (
            "type-cycle-stress",
            verify_compiler_ext::run_type_cycle_stress,
        ),
        (
            "error-code-completeness",
            verify_compiler_ext::run_error_code_completeness,
        ),
        // Group 2: bltL (#62-#68)
        (
            "bltl-transitive-alias-matrix",
            verify_bltl_ext::run_bltl_transitive_alias_matrix,
        ),
        (
            "bltl-multihop-shadowing",
            verify_bltl_ext::run_bltl_multihop_shadowing,
        ),
        (
            "bltl-signature-drift",
            verify_bltl_ext::run_bltl_signature_drift,
        ),
        (
            "bltl-path-header-fuzz",
            verify_bltl_ext::run_bltl_path_header_fuzz,
        ),
        (
            "bltl-graph-cycle-diamond",
            verify_bltl_ext::run_bltl_graph_cycle_diamond,
        ),
        (
            "ffi-extern-type-matrix",
            verify_bltl_ext::run_ffi_extern_type_matrix,
        ),
        (
            "bltl-order-determinism",
            verify_bltl_ext::run_bltl_order_determinism,
        ),
        // Group 3: IR/Opt/Interp/Codegen/Linker (#69-#80)
        (
            "oracle-3way-extended",
            verify_codegen_ext::run_oracle_3way_extended,
        ),
        (
            "ir-verifier-mutation",
            verify_codegen_ext::run_ir_verifier_mutation,
        ),
        (
            "interp-sandbox-containment",
            verify_codegen_ext::run_interp_sandbox_containment,
        ),
        (
            "regalloc-spill-torture",
            verify_codegen_ext::run_regalloc_spill_torture,
        ),
        (
            "abi-align-unwind-verify",
            verify_codegen_ext::run_abi_align_unwind_verify,
        ),
        (
            "win64-chkstk-matrix",
            verify_codegen_ext::run_win64_chkstk_matrix,
        ),
        (
            "ieee754-special-oracle",
            verify_codegen_ext::run_ieee754_special_oracle,
        ),
        (
            "mem-slice-bounds-torture",
            verify_codegen_ext::run_mem_slice_bounds_torture,
        ),
        (
            "linker-hardening-audit",
            verify_codegen_ext::run_linker_hardening_audit,
        ),
        (
            "sharedlib-runtime-smoke",
            verify_codegen_ext::run_sharedlib_runtime_smoke,
        ),
        (
            "opt-trap-volatile-preserve",
            verify_codegen_ext::run_opt_trap_volatile_preserve,
        ),
        (
            "cross-target-link-matrix",
            verify_codegen_ext::run_cross_target_link_matrix,
        ),
        // Group 4: Runtime/Stdlib/CLI (#81-#87)
        (
            "stdio-byte-fidelity",
            verify_runtime_ext::run_stdio_byte_fidelity,
        ),
        (
            "rt-buffer-matrix-large",
            verify_runtime_ext::run_rt_buffer_matrix_large,
        ),
        (
            "linux-so-large-env-stream",
            verify_runtime_ext::run_linux_so_large_env_stream,
        ),
        (
            "cli-epipe-enospc-sweep",
            verify_runtime_ext::run_cli_epipe_enospc_sweep,
        ),
        (
            "stdlib-math-str-edges",
            verify_runtime_ext::run_stdlib_math_str_edges,
        ),
        (
            "syscall-eintr-audit",
            verify_runtime_ext::run_syscall_eintr_audit,
        ),
        (
            "fs-err-path-matrix",
            verify_runtime_ext::run_fs_err_path_matrix,
        ),
        // Group 5: Anvil/Archives/Supply Chain (#88-#94)
        (
            "manifest-injection-fuzz",
            verify_anvil_ext::run_manifest_injection_fuzz,
        ),
        (
            "archive-polyglot-35",
            verify_anvil_ext::run_archive_polyglot_35,
        ),
        (
            "anvil-atomic-rollback",
            verify_anvil_ext::run_anvil_atomic_rollback,
        ),
        (
            "seal-tamper-matrix",
            verify_anvil_ext::run_seal_tamper_matrix,
        ),
        (
            "anvil-name-kind-matrix",
            verify_anvil_ext::run_anvil_name_kind_matrix,
        ),
        (
            "anvil-pkg-determinism",
            verify_anvil_ext::run_anvil_pkg_determinism,
        ),
        (
            "anvil-zero-hook-net-audit",
            verify_anvil_ext::run_anvil_zero_hook_net_audit,
        ),
        // Group 6: Packaging/Installers/Meta-audit (#95-#101)
        ("arch-matrix-all-5-formats", || {
            verify_pkg_ext::run_arch_matrix_all_5_formats(None)
        }),
        (
            "install-sh-adversarial",
            verify_pkg_ext::run_install_sh_adversarial,
        ),
        ("deb-rpm-fhs-failclosed", || {
            verify_pkg_ext::run_deb_rpm_fhs_failclosed(None)
        }),
        ("wix-msi-audit", verify_pkg_ext::run_wix_msi_audit),
        (
            "version-docs-full-sync",
            verify_pkg_ext::run_version_docs_full_sync,
        ),
        (
            "xtask-anti-fake-meta-audit",
            verify_pkg_ext::run_xtask_anti_fake_meta_audit,
        ),
        ("release-truth-final-gate", || {
            verify_pkg_ext::run_release_truth_final_gate(None)
        }),
    ];
    for (name, f) in steps {
        println!("=== xtask verify-all: {name} ===");
        if f() != ExitCode::SUCCESS {
            eprintln!("verify-all FAILED at step `{name}`");
            return ExitCode::FAILURE;
        }
    }
    println!(
        "verify-all PASS: all {} verification gates (101/101 algorithms #1-#101) succeeded!",
        steps.len()
    );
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
        // 50 new subcommands (#52-#101)
        Some("keyword-sync-gate") => verify_compiler_ext::run_keyword_sync_gate(),
        Some("cast-literal-matrix") => verify_compiler_ext::run_cast_literal_matrix(),
        Some("void-zst-lattice") => verify_compiler_ext::run_void_zst_lattice(),
        Some("lexer-parser-adversarial") => verify_compiler_ext::run_lexer_parser_adversarial(),
        Some("at-ret-cfg-torture") => verify_compiler_ext::run_at_ret_cfg_torture(),
        Some("cmp-exhaustiveness-matrix") => verify_compiler_ext::run_cmp_exhaustiveness_matrix(),
        Some("raw-boundary-audit") => verify_compiler_ext::run_raw_boundary_audit(),
        Some("const-eval-boundary") => verify_compiler_ext::run_const_eval_boundary(),
        Some("type-cycle-stress") => verify_compiler_ext::run_type_cycle_stress(),
        Some("error-code-completeness") => verify_compiler_ext::run_error_code_completeness(),
        Some("bltl-transitive-alias-matrix") => verify_bltl_ext::run_bltl_transitive_alias_matrix(),
        Some("bltl-multihop-shadowing") => verify_bltl_ext::run_bltl_multihop_shadowing(),
        Some("bltl-signature-drift") => verify_bltl_ext::run_bltl_signature_drift(),
        Some("bltl-path-header-fuzz") => verify_bltl_ext::run_bltl_path_header_fuzz(),
        Some("bltl-graph-cycle-diamond") => verify_bltl_ext::run_bltl_graph_cycle_diamond(),
        Some("ffi-extern-type-matrix") => verify_bltl_ext::run_ffi_extern_type_matrix(),
        Some("bltl-order-determinism") => verify_bltl_ext::run_bltl_order_determinism(),
        Some("oracle-3way-extended") => verify_codegen_ext::run_oracle_3way_extended(),
        Some("ir-verifier-mutation") => verify_codegen_ext::run_ir_verifier_mutation(),
        Some("interp-sandbox-containment") => verify_codegen_ext::run_interp_sandbox_containment(),
        Some("regalloc-spill-torture") => verify_codegen_ext::run_regalloc_spill_torture(),
        Some("abi-align-unwind-verify") => verify_codegen_ext::run_abi_align_unwind_verify(),
        Some("win64-chkstk-matrix") => verify_codegen_ext::run_win64_chkstk_matrix(),
        Some("ieee754-special-oracle") => verify_codegen_ext::run_ieee754_special_oracle(),
        Some("mem-slice-bounds-torture") => verify_codegen_ext::run_mem_slice_bounds_torture(),
        Some("linker-hardening-audit") => verify_codegen_ext::run_linker_hardening_audit(),
        Some("sharedlib-runtime-smoke") => verify_codegen_ext::run_sharedlib_runtime_smoke(),
        Some("opt-trap-volatile-preserve") => verify_codegen_ext::run_opt_trap_volatile_preserve(),
        Some("cross-target-link-matrix") => verify_codegen_ext::run_cross_target_link_matrix(),
        Some("stdio-byte-fidelity") => verify_runtime_ext::run_stdio_byte_fidelity(),
        Some("rt-buffer-matrix-large") => verify_runtime_ext::run_rt_buffer_matrix_large(),
        Some("linux-so-large-env-stream") => verify_runtime_ext::run_linux_so_large_env_stream(),
        Some("cli-epipe-enospc-sweep") => verify_runtime_ext::run_cli_epipe_enospc_sweep(),
        Some("stdlib-math-str-edges") => verify_runtime_ext::run_stdlib_math_str_edges(),
        Some("syscall-eintr-audit") => verify_runtime_ext::run_syscall_eintr_audit(),
        Some("fs-err-path-matrix") => verify_runtime_ext::run_fs_err_path_matrix(),
        Some("manifest-injection-fuzz") => verify_anvil_ext::run_manifest_injection_fuzz(),
        Some("archive-polyglot-35") => verify_anvil_ext::run_archive_polyglot_35(),
        Some("anvil-atomic-rollback") => verify_anvil_ext::run_anvil_atomic_rollback(),
        Some("seal-tamper-matrix") => verify_anvil_ext::run_seal_tamper_matrix(),
        Some("anvil-name-kind-matrix") => verify_anvil_ext::run_anvil_name_kind_matrix(),
        Some("anvil-pkg-determinism") => verify_anvil_ext::run_anvil_pkg_determinism(),
        Some("anvil-zero-hook-net-audit") => verify_anvil_ext::run_anvil_zero_hook_net_audit(),
        Some("arch-matrix-all-5-formats") => {
            verify_pkg_ext::run_arch_matrix_all_5_formats(parse_dir_flag(&args))
        }
        Some("install-sh-adversarial") => verify_pkg_ext::run_install_sh_adversarial(),
        Some("deb-rpm-fhs-failclosed") => {
            verify_pkg_ext::run_deb_rpm_fhs_failclosed(parse_dir_flag(&args))
        }
        Some("wix-msi-audit") => verify_pkg_ext::run_wix_msi_audit(),
        Some("version-docs-full-sync") => verify_pkg_ext::run_version_docs_full_sync(),
        Some("xtask-anti-fake-meta-audit") => verify_pkg_ext::run_xtask_anti_fake_meta_audit(),
        Some("release-truth-final-gate") => {
            verify_pkg_ext::run_release_truth_final_gate(parse_dir_flag(&args))
        }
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
            eprintln!("Usage: cargo xtask <ci|verify-all|audit|self-check|sync-version [--check]|verify-release [--strict] [--dir <path>]|...>");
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
