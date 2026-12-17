#![forbid(unsafe_code)]

//! Algorithm #2: Single-source `VERSION` synchronization check (`xtask version-check`).
//!
//! Ensures `VERSION` at repository root matches all 14+ versioned surfaces across
//! Cargo manifests, build scripts, packaging scripts, workflows, docs, and examples.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

pub fn read_canonical_version() -> Result<String, String> {
    let raw = fs::read_to_string(Path::new("VERSION"))
        .map_err(|e| format!("failed to read root VERSION file: {e}"))?;
    let v = raw.trim().to_string();
    if v.is_empty() {
        return Err("root VERSION file is empty".to_string());
    }
    Ok(v)
}

pub fn is_prerelease_version(ver: &str) -> bool {
    ver.contains('-') || ver.split('.').count() >= 4
}

pub fn cargo_semver_for(ver: &str) -> String {
    let parts: Vec<&str> = ver.split('.').collect();
    if parts.len() == 4 {
        format!("{}.{}.{}-beta.{}", parts[0], parts[1], parts[2], parts[3])
    } else {
        ver.to_string()
    }
}

pub fn msi_version_for(ver: &str) -> String {
    let core = ver.split('-').next().unwrap_or(ver);
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() == 3 {
        format!("{}.{}.{}.0", parts[0], parts[1], parts[2])
    } else {
        core.to_string()
    }
}

fn check_contains(path: &str, needle: &str, failures: &mut Vec<String>) {
    match fs::read_to_string(Path::new(path)) {
        Ok(text) => {
            if !text.contains(needle) {
                failures.push(format!("{path} does not contain expected `{needle}`"));
            }
        }
        Err(e) => failures.push(format!("cannot read {path}: {e}")),
    }
}

pub fn run_version_check() -> ExitCode {
    let ver = match read_canonical_version() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("xtask version-check FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cargo_ver = cargo_semver_for(&ver);
    let msi_ver = msi_version_for(&ver);

    let mut failures: Vec<String> = Vec::new();

    // 1. Cargo.toml workspace version
    check_contains(
        "Cargo.toml",
        &format!("version = \"{cargo_ver}\""),
        &mut failures,
    );
    // 2-3. CLI & Anvil read version from env!("BILLET_VERSION") set by build.rs from VERSION
    check_contains(
        "crates/billet_cli/src/main.rs",
        "env!(\"BILLET_VERSION\")",
        &mut failures,
    );
    check_contains(
        "anvil/src/main.rs",
        "env!(\"BILLET_VERSION\")",
        &mut failures,
    );
    // 4-5. build.rs scripts read ../../VERSION and ../VERSION
    check_contains(
        "crates/billet_cli/build.rs",
        "cargo:rustc-env=BILLET_VERSION=",
        &mut failures,
    );
    check_contains(
        "anvil/build.rs",
        "cargo:rustc-env=BILLET_VERSION=",
        &mut failures,
    );
    // 6. packaging/linux/install.sh
    check_contains(
        "packaging/linux/install.sh",
        &format!("VERSION=\"{ver}\""),
        &mut failures,
    );
    // 7. packaging/linux/deb/build-deb.sh
    check_contains(
        "packaging/linux/deb/build-deb.sh",
        &format!("VERSION=\"${{1:-{ver}}}\""),
        &mut failures,
    );
    // 8. packaging/linux/rpm/billet.spec
    check_contains(
        "packaging/linux/rpm/billet.spec",
        &format!("Version:        {ver}"),
        &mut failures,
    );
    // 9. packaging/windows/billet.wxs
    check_contains(
        "packaging/windows/billet.wxs",
        &format!("Version=\"{msi_ver}\""),
        &mut failures,
    );
    check_contains(
        "packaging/windows/billet.wxs",
        &format!("title Billet {ver}"),
        &mut failures,
    );
    // 10-11. GitHub workflows read VERSION dynamically for release checks
    check_contains(
        ".github/workflows/ci.yml",
        "tr -d '\\r\\n' < VERSION",
        &mut failures,
    );
    check_contains(
        ".github/workflows/release.yml",
        "tr -d '\\r\\n' < VERSION",
        &mut failures,
    );
    // 12-16. Docs & examples
    check_contains("README.md", &format!("v{ver}"), &mut failures);
    check_contains("CHANGELOG.md", &format!("## [{ver}]"), &mut failures);
    check_contains("docs/GETTING_STARTED.md", &format!("v{ver}"), &mut failures);
    check_contains("docs/ANVIL.md", &format!("v{ver}"), &mut failures);
    check_contains("docs/bltL.md", &format!("v{ver}"), &mut failures);
    check_contains(
        "examples/file_io/src/main.blt",
        &format!("v{ver}"),
        &mut failures,
    );

    if failures.is_empty() {
        let kind = if ver == "0.2.4" {
            "nearly stable"
        } else if is_prerelease_version(&ver) {
            "prerelease"
        } else {
            "release"
        };
        println!(
            "xtask version-check: PASS (VERSION={ver}, cargo={cargo_ver}, msi={msi_ver}, channel={kind}, 14+ surfaces synchronized)"
        );
        ExitCode::SUCCESS
    } else {
        for f in &failures {
            eprintln!("xtask version-check FAIL: {f}");
        }
        ExitCode::FAILURE
    }
}
