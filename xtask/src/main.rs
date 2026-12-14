use std::env;
use std::fs;
use std::path::{Path, PathBuf};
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

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if p.file_name().and_then(|s| s.to_str()) == Some("tests") {
                continue;
            }
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn run_audit() -> ExitCode {
    let mut violations: Vec<String> = Vec::new();
    let mut rs_files: Vec<PathBuf> = Vec::new();
    collect_rs_files(Path::new("crates"), &mut rs_files);
    rs_files.sort();

    for path in &rs_files {
        let Ok(content) = fs::read_to_string(path) else {
            violations.push(format!("failed to read {}", path.display()));
            continue;
        };
        let mut in_test_mod = false;
        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.starts_with("#[cfg(test)]") {
                in_test_mod = true;
            }
            if in_test_mod || trimmed.starts_with("//") {
                continue;
            }
            // Strip inline comments and quoted string literals for token checks
            let no_comment = trimmed.split("//").next().unwrap_or("");
            let mut code = String::with_capacity(no_comment.len());
            let mut in_str = false;
            let mut prev_bs = false;
            for ch in no_comment.chars() {
                if in_str {
                    if ch == '"' && !prev_bs {
                        in_str = false;
                    }
                    prev_bs = ch == '\\' && !prev_bs;
                } else if ch == '"' {
                    in_str = true;
                    prev_bs = false;
                } else {
                    code.push(ch);
                }
            }
            if code.contains("unsafe ") || code.contains("unsafe{") {
                violations.push(format!(
                    "{}:{line_no}: forbidden `unsafe` in compiler code",
                    path.display()
                ));
            }
            if code.contains("todo!(") || code.contains("unimplemented!(") {
                violations.push(format!(
                    "{}:{line_no}: forbidden `todo!`/`unimplemented!`",
                    path.display()
                ));
            }
            if code.contains(".unwrap()") {
                violations.push(format!(
                    "{}:{line_no}: forbidden `.unwrap()` in non-test code",
                    path.display()
                ));
            }
        }
    }

    // Check zero external crates.io dependencies across all workspace manifests
    let Ok(crate_dirs) = fs::read_dir("crates") else {
        eprintln!("xtask audit: cannot read crates/ directory");
        return ExitCode::FAILURE;
    };
    let mut manifests: Vec<PathBuf> = crate_dirs
        .flatten()
        .map(|e| e.path().join("Cargo.toml"))
        .filter(|p| p.is_file())
        .collect();
    manifests.sort();
    for mf in &manifests {
        let Ok(text) = fs::read_to_string(mf) else {
            violations.push(format!("failed to read {}", mf.display()));
            continue;
        };
        let mut in_deps = false;
        for (idx, raw_line) in text.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.starts_with('[') {
                in_deps = trimmed == "[dependencies]" || trimmed == "[dev-dependencies]";
                continue;
            }
            if !in_deps || trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !trimmed.contains("path =") {
                violations.push(format!(
                    "{}:{}: external dependency forbidden in cleanroom build: {trimmed}",
                    mf.display(),
                    idx + 1
                ));
            }
        }
    }

    if violations.is_empty() {
        println!(
            "xtask audit: PASS ({} source files, {} manifests checked — 0 unsafe, 0 todo!/unimplemented!, 0 non-test .unwrap(), 0 external deps)",
            rs_files.len(),
            manifests.len()
        );
        ExitCode::SUCCESS
    } else {
        for v in &violations {
            eprintln!("xtask audit FAIL: {v}");
        }
        eprintln!("xtask audit: {} violation(s) found", violations.len());
        ExitCode::FAILURE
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
            run_audit()
        }
        Some("audit") => run_audit(),
        _ => {
            eprintln!("usage: cargo xtask <ci|audit>");
            ExitCode::FAILURE
        }
    }
}
