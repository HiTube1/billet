//! Algorithms #95-#101:
//! Packaging, installers, WiX MSI audit, version/docs full sync,
//! xtask anti-fake meta-audit, and release truth final gate.

use crate::{verify_packaging, verify_release, version_check};
use std::fs;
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
    let mut failures = Vec::new();
    if let Err(e) = audit_installer(&sh) {
        failures.push(e);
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
    let mut failures: Vec<String> = Vec::new();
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

fn audit_installer(src: &str) -> Result<(), String> {
    use std::process::Command;
    let src = src.replace("\r\n", "\n");
    let (defs, _) = src
        .split_once("\nwhile [[ $#")
        .ok_or("missing argument parser")?;
    let (checksum, prefix) = defs
        .split_once("validate_prefix() {")
        .ok_or("missing validate_prefix")?;
    if !checksum.lines().any(|s| s == "set -euo pipefail")
        || !checksum.contains("awk -v f=")
        || !checksum.contains(r#"$2 == f || $2 == "*" f"#)
        || !checksum.contains("if (c != 1) exit 1")
        || !src.contains(r#"if ! MATCH_LINE="$(match_checksum "$ARCHIVE_NAME" < "${TMP_DIR}/SHA256SUMS.txt")"; then"#)
        || !src.contains("sha256sum -c expected.sha256")
    {
 return Err("expected strict Bash and exact, unique checksum verification".into());
 }
    for guard in [
        r"*'`'*", r"*'$'*", r#"*'"'*"#, r#"*"'"*"#, "*';'*", "*'|'*", "*'&'*", r"*'\'*", "*'>'*",
        "*'<'*", r"*$'\n'*", r"*$'\r'*", r"*$'\t'*",
    ] {
        if !prefix.contains(guard) {
            return Err(format!("missing prefix guard {guard}"));
        }
    }
    let bash =
        if cfg!(windows) && std::path::Path::new(r"C:\Program Files\Git\bin\bash.exe").is_file() {
            r"C:\Program Files\Git\bin\bash.exe"
        } else {
            "bash"
        };
    let syntax = match Command::new(bash)
        .args(["-n", "packaging/linux/install.sh"])
        .output()
    {
        Ok(o) => o,
        Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::NotFound => {
            println!("Bash unavailable, checked installer source only");
            return Ok(());
        }
        Err(e) => return Err(e.to_string()),
    };
    if !syntax.status.success() {
        return Err(String::from_utf8_lossy(&syntax.stderr).into_owned());
    }
    // Run only the installer definitions. Never enter installation or uninstall logic.
    let tests = r#"
validate_prefix "/tmp/billet test"
for bad in ';' '&' '|' '`' '$' '\' '<' '>' '"' "'" $'\n' $'\r' $'\t'; do
    if (validate_prefix "/tmp/test$bad") 2>/dev/null; then exit 31; fi
done
for name in a.tar '*a.tar'; do
    printf 'digest  %s\n' "$name" | match_checksum a.tar >/dev/null
done
for name in a.tar.sig xa.tar aXtar; do
    if printf 'digest  %s\n' "$name" | match_checksum a.tar; then exit 32; fi
done
if printf 'one  a.tar\ntwo  a.tar\n' | match_checksum a.tar; then exit 33; fi
exit 0
"#;
    let out = Command::new(bash)
        .arg("-c")
        .arg(format!("{defs}\n{tests}"))
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "Bash checks {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

#[test]
fn v024_bug4_install_guard_rejects_weak_matches() {
    let sh = include_str!("../../packaging/linux/install.sh");
    assert!(audit_installer(&sh.replace("$2 == f", "$2 ~ f")).is_err());
    assert!(audit_installer(&sh.replace("*';'*", "")).is_err());
}
