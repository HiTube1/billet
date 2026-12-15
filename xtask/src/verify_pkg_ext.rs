//! Algorithms #95-#101:
//! Packaging, installers, WiX MSI audit, version/docs full sync,
//! xtask anti-fake meta-audit, and release truth final gate.

use crate::{verify_packaging, verify_release, version_check};
use std::fs;
use std::path::Path;
use std::process::ExitCode;

/// Algorithm #95 (`arch-matrix-all-5-formats`)
pub fn run_arch_matrix_all_5_formats(dist_dir: Option<&str>) -> ExitCode {
    verify_packaging::run_verify_arch_matrix(dist_dir)
}

/// Algorithm #96 (`install-sh-adversarial`)
pub fn run_install_sh_adversarial() -> ExitCode {
    let sh = match fs::read_to_string("packaging/linux/install.sh") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("install-sh-adversarial FAIL: cannot read install.sh: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures: Vec<String> = Vec::new();
    if !sh.contains("\\\\") && !sh.contains("'\\'") {
        failures.push("install.sh validate_prefix does not reject backslash `\\`".into());
    }
    if !sh.contains("awk -v f=") {
        failures.push("install.sh does not use exact `awk -v f=...` SHA256SUMS matching".into());
    }
    let rc = verify_packaging::run_verify_installers();
    if rc != ExitCode::SUCCESS {
        failures.push("verify-installers failed".into());
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("install-sh-adversarial FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "install-sh-adversarial PASS: backslash guard + exact awk SHA256 + lifecycle verified"
    );
    ExitCode::SUCCESS
}

/// Algorithm #97 (`deb-rpm-fhs-failclosed`)
pub fn run_deb_rpm_fhs_failclosed(dist_dir: Option<&str>) -> ExitCode {
    let rc1 = verify_packaging::run_pkg_fhs_lint();
    if rc1 != ExitCode::SUCCESS {
        return rc1;
    }
    verify_release::run_verify_release(dist_dir)
}

/// Algorithm #98 (`wix-msi-audit`)
pub fn run_wix_msi_audit() -> ExitCode {
    let wxs = match fs::read_to_string("packaging/windows/billet.wxs") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("wix-msi-audit FAIL: cannot read billet.wxs: {e}");
            return ExitCode::FAILURE;
        }
    };
    let ver = match fs::read_to_string("VERSION") {
        Ok(v) => v.trim().to_owned(),
        Err(e) => {
            eprintln!("wix-msi-audit FAIL: cannot read VERSION: {e}");
            return ExitCode::FAILURE;
        }
    };
    let msi_ver: String = ver.split('.').take(3).collect::<Vec<_>>().join(".");
    let mut failures = Vec::new();
    if !wxs.contains(&format!("Version=\"{msi_ver}")) {
        failures.push(format!("billet.wxs missing Version=\"{msi_ver}...\""));
    }
    if !wxs.contains("KeyPath=\"yes\"") {
        failures.push("billet.wxs missing KeyPath=\"yes\"".into());
    }
    if !wxs.contains("LaunchDevPrompt") || !wxs.contains("DevPromptShortcut") {
        failures.push("billet.wxs missing LaunchDevPrompt or DevPromptShortcut".into());
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("wix-msi-audit FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("wix-msi-audit PASS: billet.wxs Version={msi_ver}, KeyPath, and shortcuts verified");
    ExitCode::SUCCESS
}

/// Algorithm #99 (`version-docs-full-sync`)
pub fn run_version_docs_full_sync() -> ExitCode {
    let rc1 = verify_packaging::run_sync_version(true);
    if rc1 != ExitCode::SUCCESS {
        return rc1;
    }
    version_check::run_version_check()
}

/// Algorithm #100 (`xtask-anti-fake-meta-audit`)
pub fn run_xtask_anti_fake_meta_audit() -> ExitCode {
    let mut failures = Vec::new();
    let entries = match fs::read_dir(Path::new("xtask/src")) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("xtask-anti-fake-meta-audit FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                failures.push(format!("dir entry: {e}"));
                continue;
            }
        };
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let text = match fs::read_to_string(&p) {
            Ok(t) => t,
            Err(e) => {
                failures.push(format!("read {}: {e}", p.display()));
                continue;
            }
        };
        let prod = text.split("#[cfg(test)]").next().unwrap_or(text.as_str());
        for (idx, line) in prod.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains(".unwrap()")
                || trimmed.contains(".expect(")
                || trimmed.contains("todo!(")
                || trimmed.contains("unimplemented!(")
            {
                failures.push(format!(
                    "{}:{}: forbidden `.unwrap()`/`.expect()`/`todo!`/`unimplemented!`",
                    p.display(),
                    idx + 1
                ));
            }
        }
    }
    let rc = verify_packaging::run_self_check();
    if rc != ExitCode::SUCCESS {
        failures.push("self-check failed".into());
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("xtask-anti-fake-meta-audit FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("xtask-anti-fake-meta-audit PASS: 0 unwrap/expect/todo/fail-open in xtask/src/*.rs");
    ExitCode::SUCCESS
}

/// Algorithm #101 (`release-truth-final-gate`)
pub fn run_release_truth_final_gate(dist_dir: Option<&str>) -> ExitCode {
    verify_packaging::run_release_truth_gate(dist_dir)
}
