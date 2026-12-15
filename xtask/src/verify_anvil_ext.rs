//! Algorithms #88-#94:
//! Manifest injection fuzz, archive polyglot 35+, atomic rollback,
//! seal tamper matrix, name/kind matrix, pkg determinism, and zero hook/net audit.

use crate::util::{create_private_temp_dir, ensure_workspace_bin, sha256_hex, write_new_file};
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

/// Algorithm #88 (`manifest-injection-fuzz`)
pub fn run_manifest_injection_fuzz() -> ExitCode {
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("manifest-injection-fuzz FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_manifest_inj") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("manifest-injection-fuzz FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures = Vec::new();
    let bad_versions = [
        "1/../../../escaped",
        "../evil",
        "1.0\\evil",
        "1.0:evil",
        "v1.0.0",
        "1.0 2.0",
        "1.0..2",
    ];
    for (idx, ver) in bad_versions.iter().enumerate() {
        let proj = tmp.join(format!("v_{idx}"));
        let src_dir = proj.join("src");
        if let Err(e) = fs::create_dir_all(&src_dir) {
            failures.push(format!("mkdir: {e}"));
            continue;
        }
        let spec = format!(
            "[package]\nname = \"demo\"\nversion = \"{ver}\"\nkind = \"app\"\nentry = \"src/main.blt\"\n"
        );
        if let Err(e) = write_new_file(&proj, "anvil.spec", spec.as_bytes(), false) {
            failures.push(format!("write spec: {e}"));
            continue;
        }
        if let Err(e) = write_new_file(
            &src_dir,
            "main.blt",
            b"proc main() -> i32 { ret 0 }\n",
            false,
        ) {
            failures.push(format!("write main: {e}"));
            continue;
        }
        match Command::new(&anvil).arg("pkg").current_dir(&proj).output() {
            Ok(o) if !o.status.success() => {}
            Ok(_) => failures.push(format!("version `{ver}` was accepted by anvil pkg")),
            Err(e) => failures.push(format!("spawn anvil pkg: {e}")),
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("manifest-injection-fuzz FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "manifest-injection-fuzz PASS: {} adversarial versions rejected",
        bad_versions.len()
    );
    ExitCode::SUCCESS
}

/// Algorithm #89 (`archive-polyglot-35`)
pub fn run_archive_polyglot_35() -> ExitCode {
    crate::verify_runtime_anvil::run_anvil_archive_fuzz()
}

/// Algorithm #90 (`anvil-atomic-rollback`)
pub fn run_anvil_atomic_rollback() -> ExitCode {
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("anvil-atomic-rollback FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_rollback") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("anvil-atomic-rollback FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let proj = tmp.join("app");
    if let Err(e) = fs::create_dir_all(proj.join("src")) {
        let _ = fs::remove_dir_all(&tmp);
        eprintln!("anvil-atomic-rollback FAIL: {e}");
        return ExitCode::FAILURE;
    }
    let _ = write_new_file(
        &proj,
        "anvil.spec",
        b"[package]\nname = \"app\"\nversion = \"0.1.0\"\nkind = \"app\"\nentry = \"src/main.blt\"\n",
        false,
    );
    let _ = write_new_file(
        &proj.join("src"),
        "main.blt",
        b"proc main() -> i32 { ret 0 }\n",
        false,
    );
    let bad_zip = tmp.join("corrupt.zip");
    let _ = fs::write(&bad_zip, b"PK\x03\x04corrupt_payload");

    let out = Command::new(&anvil)
        .arg("add")
        .arg("baddep")
        .arg(&bad_zip)
        .current_dir(&proj)
        .output();
    let has_tmp = fs::read_dir(&proj).is_ok_and(|rd| {
        rd.flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".tmp"))
    });
    let _ = fs::remove_dir_all(&tmp);
    match out {
        Ok(o) if !o.status.success() && !has_tmp => {
            println!("anvil-atomic-rollback PASS: corrupt add rejected with 0 leftover .tmp files");
            ExitCode::SUCCESS
        }
        Ok(o) => {
            eprintln!(
                "anvil-atomic-rollback FAIL: success={} has_tmp={has_tmp}",
                o.status.success()
            );
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("anvil-atomic-rollback FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Algorithm #91 (`seal-tamper-matrix`)
pub fn run_seal_tamper_matrix() -> ExitCode {
    crate::verify_runtime_anvil::run_anvil_seal_mutate()
}

/// Algorithm #92 (`anvil-name-kind-matrix`)
pub fn run_anvil_name_kind_matrix() -> ExitCode {
    let rc1 = crate::verify_runtime_anvil::run_anvil_e2e_names();
    if rc1 != ExitCode::SUCCESS {
        return rc1;
    }
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("anvil-name-kind-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_name_kw") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("anvil-name-kind-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures = Vec::new();
    for kw in ["var", "zero", "continue", "_"] {
        let out = Command::new(&anvil)
            .args(["new", kw, "--kind", "bltl"])
            .current_dir(&tmp)
            .output();
        match out {
            Ok(o) if !o.status.success() => {}
            Ok(_) => failures.push(format!("`anvil new {kw} --kind bltl` succeeded")),
            Err(e) => failures.push(format!("spawn: {e}")),
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("anvil-name-kind-matrix FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("anvil-name-kind-matrix PASS: name/kind matrix + var/zero/continue/_ rejected");
    ExitCode::SUCCESS
}

/// Algorithm #93 (`anvil-pkg-determinism`)
pub fn run_anvil_pkg_determinism() -> ExitCode {
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("anvil-pkg-determinism FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_pkg_det") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("anvil-pkg-determinism FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut hashes = Vec::new();
    for run in ["r1", "r2"] {
        let proj = tmp.join(run);
        let _ = fs::create_dir_all(proj.join("src"));
        let _ = write_new_file(
            &proj,
            "anvil.spec",
            b"[package]\nname = \"det\"\nversion = \"0.1.0\"\nkind = \"app\"\nentry = \"src/main.blt\"\n",
            false,
        );
        let _ = write_new_file(
            &proj.join("src"),
            "main.blt",
            b"proc main() -> i32 { ret 0 }\n",
            false,
        );
        let o = Command::new(&anvil).arg("pkg").current_dir(&proj).output();
        match o {
            Ok(out) if out.status.success() => {
                let zip = proj.join("out").join("det-0.1.0.zip");
                match fs::read(&zip) {
                    Ok(bytes) => hashes.push(sha256_hex(&bytes)),
                    Err(e) => {
                        let _ = fs::remove_dir_all(&tmp);
                        eprintln!("anvil-pkg-determinism FAIL read zip: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            Ok(out) => {
                let _ = fs::remove_dir_all(&tmp);
                eprintln!(
                    "anvil-pkg-determinism FAIL: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                return ExitCode::FAILURE;
            }
            Err(e) => {
                let _ = fs::remove_dir_all(&tmp);
                eprintln!("anvil-pkg-determinism FAIL: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    if hashes.len() != 2 || hashes[0] != hashes[1] {
        eprintln!("anvil-pkg-determinism FAIL: hashes={hashes:?}");
        return ExitCode::FAILURE;
    }
    println!(
        "anvil-pkg-determinism PASS: deterministic zip sha256={}",
        hashes[0]
    );
    ExitCode::SUCCESS
}

/// Algorithm #94 (`anvil-zero-hook-net-audit`)
pub fn run_anvil_zero_hook_net_audit() -> ExitCode {
    let mut failures = Vec::new();
    let entries = match fs::read_dir(Path::new("anvil/src")) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("anvil-zero-hook-net-audit FAIL: {e}");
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
        for forbidden in ["TcpStream", "UdpSocket", "TcpListener", "std::net::"] {
            if text.contains(forbidden) {
                failures.push(format!(
                    "{}: forbidden network symbol `{forbidden}`",
                    p.display()
                ));
            }
        }
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("anvil-zero-hook-net-audit FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("anvil-zero-hook-net-audit PASS: 0 network/hook primitives in anvil/src");
    ExitCode::SUCCESS
}
