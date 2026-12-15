use std::path::PathBuf;
use std::process::{Command, ExitCode};

fn find_llvm_tool(name: &str) -> Option<PathBuf> {
    // 1. Try PATH directly
    if Command::new(name).arg("--version").output().is_ok() {
        return Some(PathBuf::from(name));
    }
    // 2. Probe active rustup sysroot lib/rustlib/<host>/bin/
    let out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let rustlib = PathBuf::from(sysroot).join("lib").join("rustlib");
    let entries = std::fs::read_dir(&rustlib).ok()?;
    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    for entry in entries.flatten() {
        let candidate = entry.path().join("bin").join(&exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn run_coverage() -> ExitCode {
    let profdata = find_llvm_tool("llvm-profdata");
    let llvm_cov = find_llvm_tool("llvm-cov");

    let (Some(profdata_bin), Some(cov_bin)) = (profdata, llvm_cov) else {
        println!("coverage: llvm-profdata / llvm-cov not found in PATH or active rustup sysroot.");
        println!("To enable Layer 3 LLVM source-based coverage, run:");
        println!("  rustup component add llvm-tools-preview");
        println!("Then re-run: cargo xtask coverage");
        return ExitCode::SUCCESS;
    };

    let cov_dir = match crate::util::create_private_temp_dir("billet_cov") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("coverage: {e}");
            return ExitCode::FAILURE;
        }
    };
    let profile_pattern = cov_dir.join("billet-%p-%m.profraw");

    println!("coverage: running workspace tests with -C instrument-coverage (-j 2)...");
    let status = Command::new("cargo")
        .args(["test", "--workspace", "-j", "2"])
        .env("RUSTFLAGS", "-C instrument-coverage")
        .env("LLVM_PROFILE_FILE", &profile_pattern)
        .status();

    let ok = match status {
        Ok(s) => s.success(),
        Err(e) => {
            eprintln!("coverage: failed to invoke cargo test: {e}");
            let _ = std::fs::remove_dir_all(&cov_dir);
            return ExitCode::FAILURE;
        }
    };
    if !ok {
        eprintln!("coverage: cargo test failed under instrumentation");
        let _ = std::fs::remove_dir_all(&cov_dir);
        return ExitCode::FAILURE;
    }

    let profraws: Vec<PathBuf> = std::fs::read_dir(&cov_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("profraw"))
        .collect();

    if profraws.is_empty() {
        eprintln!("coverage: no .profraw files produced");
        let _ = std::fs::remove_dir_all(&cov_dir);
        return ExitCode::FAILURE;
    }

    let out_dir = PathBuf::from("target/coverage");
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        eprintln!("coverage: failed to create {}: {e}", out_dir.display());
        let _ = std::fs::remove_dir_all(&cov_dir);
        return ExitCode::FAILURE;
    }
    let merged = out_dir.join("billet.profdata");
    let mut merge_cmd = Command::new(&profdata_bin);
    merge_cmd.args(["merge", "-sparse"]);
    for p in &profraws {
        merge_cmd.arg(p);
    }
    merge_cmd.arg("-o").arg(&merged);

    match merge_cmd.status() {
        Ok(s) if s.success() => {}
        _ => {
            eprintln!("coverage: llvm-profdata merge failed");
            let _ = std::fs::remove_dir_all(&cov_dir);
            return ExitCode::FAILURE;
        }
    }

    let _ = std::fs::remove_dir_all(&cov_dir);
    println!(
        "coverage: merged {} profraw files into {} (preserved; use `{}` to inspect specific binaries)",
        profraws.len(),
        merged.display(),
        cov_bin.display()
    );
    ExitCode::SUCCESS
}
