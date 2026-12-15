use crate::util::{create_private_temp_dir, ensure_workspace_bin};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Algorithm #12: Examples Build & Lint Gate (`xtask test-examples`).
/// Discovers every standalone `.blt` file and every Anvil project under `examples/`,
/// forbids legacy `billet.toml` files, and compiles (and runs safe ones) with both
/// `billet` and `anvil`.
pub fn run_test_examples() -> ExitCode {
    let billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("xtask test-examples FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("xtask test-examples FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let Ok(repo_root) = env::current_dir() else {
        eprintln!("xtask test-examples FAIL: failed to get cwd");
        return ExitCode::FAILURE;
    };
    let examples_dir = repo_root.join("examples");
    if !examples_dir.is_dir() {
        eprintln!("xtask test-examples FAIL: examples/ directory not found");
        return ExitCode::FAILURE;
    }

    let tmp = match create_private_temp_dir("billet_examples_gate") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("xtask test-examples FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut failures: Vec<String> = Vec::new();
    let mut checked_standalone = 0usize;
    let mut checked_projects = 0usize;

    // 1. Forbid any legacy `billet.toml` anywhere under `examples/`.
    check_no_legacy_manifests(&examples_dir, &mut failures);

    // 2. Discover top-level entries in `examples/`.
    let mut entries: Vec<PathBuf> = fs::read_dir(&examples_dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();

    for entry in entries {
        if entry.is_file() && entry.extension().and_then(|s| s.to_str()) == Some("blt") {
            checked_standalone += 1;
            let stem = entry
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("example");
            let out_bin = tmp.join(if cfg!(windows) {
                format!("{stem}.exe")
            } else {
                stem.to_owned()
            });
            let build = Command::new(&billet)
                .args(["build", "-O2"])
                .arg(&entry)
                .arg("-o")
                .arg(&out_bin)
                .env("BILLET_HOME", &repo_root)
                .output();
            match build {
                Ok(o) if o.status.success() => {
                    let run = Command::new(&out_bin).current_dir(&tmp).output();
                    match run {
                        Ok(r) if r.status.success() => {}
                        Ok(r) => failures.push(format!(
                            "standalone example {} exited with {:?}: {}",
                            entry.display(),
                            r.status.code(),
                            String::from_utf8_lossy(&r.stderr)
                        )),
                        Err(e) => failures.push(format!(
                            "failed to run standalone example {}: {e}",
                            entry.display()
                        )),
                    }
                }
                Ok(o) => failures.push(format!(
                    "standalone example {} failed to compile:\n{}",
                    entry.display(),
                    String::from_utf8_lossy(&o.stderr)
                )),
                Err(e) => failures.push(format!(
                    "failed to spawn billet for {}: {e}",
                    entry.display()
                )),
            }
        } else if entry.is_dir() {
            let spec_path = entry.join("anvil.spec");
            let main_blt = entry.join("main.blt");
            if spec_path.is_file() {
                checked_projects += 1;
                let dir_name = entry
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("project");
                // Copy project into temp dir so `out/` artifacts never dirty the git tree.
                let proj_copy = tmp.join(dir_name);
                if let Err(e) = copy_dir_recursive(&entry, &proj_copy) {
                    failures.push(format!("copy example project {dir_name}: {e}"));
                    continue;
                }
                let mut cmd = Command::new(&anvil);
                cmd.args(["run"])
                    .env("BILLET_BIN", &billet)
                    .env("BILLET_HOME", &repo_root)
                    .current_dir(&proj_copy);
                if dir_name == "ffi_demo" {
                    let rt_out_dir = tmp.join("rt_lib");
                    let _ = fs::create_dir_all(&rt_out_dir);
                    let rt_lib_name = if cfg!(windows) {
                        "billet_rt.dll"
                    } else {
                        "libbillet_rt.so"
                    };
                    let rt_lib_path = rt_out_dir.join(rt_lib_name);
                    let rt_build = Command::new(&billet)
                        .args(["build", "--emit", "shared"])
                        .arg(repo_root.join("lib").join("runtime").join("billet_rt.blt"))
                        .arg("-o")
                        .arg(&rt_lib_path)
                        .env("BILLET_HOME", &repo_root)
                        .output();
                    if !rt_build.as_ref().is_ok_and(|o| o.status.success()) {
                        failures
                            .push("failed to build billet_rt shared library for ffi_demo".into());
                    }
                    if cfg!(windows) {
                        let cur_path = env::var("PATH").unwrap_or_default();
                        cmd.env("PATH", format!("{};{cur_path}", rt_out_dir.display()));
                    } else {
                        let cur_ld = env::var("LD_LIBRARY_PATH").unwrap_or_default();
                        cmd.env(
                            "LD_LIBRARY_PATH",
                            format!("{}:{cur_ld}", rt_out_dir.display()),
                        );
                    }
                }
                let out = cmd.output();
                match out {
                    Ok(o) => {
                        let stderr = String::from_utf8_lossy(&o.stderr);
                        if stderr.contains("using legacy billet.toml") {
                            failures.push(format!(
                                "example project {dir_name} emitted legacy billet.toml warning"
                            ));
                        }
                        if !o.status.success() {
                            failures.push(format!(
                                "example project {dir_name} (`anvil run`) failed:\nstdout={}\nstderr={}",
                                String::from_utf8_lossy(&o.stdout),
                                stderr
                            ));
                        }
                    }
                    Err(e) => {
                        failures.push(format!("failed to spawn anvil run for {dir_name}: {e}"))
                    }
                }
            } else if main_blt.is_file() {
                checked_standalone += 1;
                let rt_dir = repo_root.join("lib").join("runtime");
                let chk = Command::new(&billet)
                    .args(["check", "-I"])
                    .arg(&rt_dir)
                    .arg(&main_blt)
                    .env("BILLET_HOME", &repo_root)
                    .output();
                match chk {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => failures.push(format!(
                        "example {} failed `billet check`:\n{}",
                        main_blt.display(),
                        String::from_utf8_lossy(&o.stderr)
                    )),
                    Err(e) => failures.push(format!(
                        "failed to spawn billet check for {}: {e}",
                        main_blt.display()
                    )),
                }
            }
        }
    }

    let _ = fs::remove_dir_all(&tmp);
    if failures.is_empty() {
        println!(
            "xtask test-examples: PASS ({checked_standalone} standalone .blt + {checked_projects} Anvil projects verified, 0 legacy billet.toml)"
        );
        ExitCode::SUCCESS
    } else {
        for f in &failures {
            eprintln!("xtask test-examples FAIL: {f}");
        }
        ExitCode::FAILURE
    }
}

fn check_no_legacy_manifests(dir: &Path, failures: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            check_no_legacy_manifests(&p, failures);
        } else if p.file_name().and_then(|s| s.to_str()) == Some("billet.toml") {
            failures.push(format!(
                "legacy manifest `{}` must be migrated to `anvil.spec`",
                p.display()
            ));
        }
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    let entries = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name() else {
            continue;
        };
        if name == "out" {
            continue;
        }
        let target = dst.join(name);
        if p.is_dir() {
            copy_dir_recursive(&p, &target)?;
        } else if p.is_file() {
            fs::copy(&p, &target)
                .map_err(|e| format!("copy {} -> {}: {e}", p.display(), target.display()))?;
        }
    }
    Ok(())
}
