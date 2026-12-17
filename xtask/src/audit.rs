use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(std::io::Error::other(format!(
            "expected source directory {}",
            dir.display()
        )));
    }
    for item in fs::read_dir(dir)? {
        let entry = item?;
        let p = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            if entry.file_name() != "tests" {
                collect_rs_files(&p, out)?;
            }
        } else if !kind.is_file() {
            return Err(std::io::Error::other(format!(
                "unexpected source entry {}",
                p.display()
            )));
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
    Ok(())
}

#[test]
fn audit_rejects_missing_source_directory() {
    assert!(collect_rs_files(Path::new("Cargo.toml/missing"), &mut Vec::new()).is_err());
}

/// Strips `//` line comments and string/char literals while preserving `"https://..."` safety.
/// Returns `(code_without_strings_or_comments, string_literals_extracted)`.
pub(crate) fn strip_comments_and_strings(line: &str) -> (String, Vec<String>) {
    let bytes = line.as_bytes();
    let mut code = String::with_capacity(line.len());
    let mut strings = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        // Line comment outside string
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        // Raw string literal r#"..."# or r"..."
        if bytes[i] == b'r' && (bytes.get(i + 1) == Some(&b'"') || bytes.get(i + 1) == Some(&b'#'))
        {
            let mut hashes = 0usize;
            let mut j = i + 1;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                j += 1;
                let start = j;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut end_h = 0usize;
                        while end_h < hashes && bytes.get(j + 1 + end_h) == Some(&b'#') {
                            end_h += 1;
                        }
                        if end_h == hashes {
                            strings.push(String::from_utf8_lossy(&bytes[start..j]).into_owned());
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        // Regular string literal "..."
        if bytes[i] == b'"' {
            i += 1;
            let start = i;
            let mut prev_bs = false;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'"' && !prev_bs {
                    strings.push(String::from_utf8_lossy(&bytes[start..i]).into_owned());
                    i += 1;
                    break;
                }
                prev_bs = b == b'\\' && !prev_bs;
                i += 1;
            }
            continue;
        }
        // Char literal 'x' (avoid matching lifetimes like 'a)
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\\') {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j] != b'\'' {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'\'') {
                    i = j + 1;
                    continue;
                }
            } else if bytes.get(i + 2) == Some(&b'\'') {
                i += 3;
                continue;
            }
        }
        if let Some(ch) = line[i..].chars().next() {
            code.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (code, strings)
}

fn is_error_code(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 5
        && b[0] == b'E'
        && b[1] == b'0'
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4].is_ascii_digit()
}

pub fn run_audit() -> ExitCode {
    let mut violations: Vec<String> = Vec::new();
    let mut rs_files: Vec<PathBuf> = Vec::new();
    for root in ["crates", "bltl", "anvil", "xtask"] {
        if let Err(e) = collect_rs_files(Path::new(root), &mut rs_files) {
            violations.push(format!("cannot enumerate {root}: {e}"));
        }
    }
    rs_files.sort();

    let mut active_error_codes: BTreeSet<String> = BTreeSet::new();

    for path in &rs_files {
        let Ok(content) = fs::read_to_string(path) else {
            violations.push(format!("failed to read {}", path.display()));
            continue;
        };
        let path_str = path.to_string_lossy().replace('\\', "/");
        let strict_fail_closed = path_str.contains("crates/billet_codegen_x64/")
            || path_str.contains("crates/billet_linker/")
            || path_str.contains("crates/billet_lexer/")
            || path_str.contains("crates/billet_ir/src/lower/")
            || path_str.contains("crates/billet_ir/src/opt.rs")
            || path_str.contains("crates/billet_sema/src/ty.rs");
        let strict_no_sat_add = path_str.contains("crates/billet_codegen_x64/")
            || path_str.contains("crates/billet_linker/");
        let strict_no_unreachable = path_str.contains("crates/billet_ir/src/lower/");

        // Brace-tracked #[cfg(test)] state
        let mut pending_cfg_test = false;
        let mut test_brace_depth: usize = 0;

        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.starts_with("#[cfg(test)]") {
                pending_cfg_test = true;
                continue;
            }
            let (code, strings) = strip_comments_and_strings(raw_line);
            let opens = code.chars().filter(|&c| c == '{').count();
            let closes = code.chars().filter(|&c| c == '}').count();

            if pending_cfg_test {
                if opens > 0 {
                    test_brace_depth = opens.saturating_sub(closes);
                    pending_cfg_test = false;
                } else if trimmed.ends_with(';') {
                    pending_cfg_test = false;
                }
                continue;
            }

            if test_brace_depth > 0 {
                test_brace_depth = test_brace_depth
                    .saturating_add(opens)
                    .saturating_sub(closes);
                continue;
            }

            for s in &strings {
                if is_error_code(s) {
                    active_error_codes.insert(s.clone());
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
            if code.contains(".expect(") && !code.contains("self.expect(") {
                violations.push(format!(
                    "{}:{line_no}: forbidden `.expect(...)` in non-test code",
                    path.display()
                ));
            }
            if strict_fail_closed
                && (code.contains(".unwrap_or(0)")
                    || code.contains(".unwrap_or(255)")
                    || (code.contains("align_up(") && code.contains(".unwrap_or(")))
            {
                violations.push(format!(
                    "{}:{line_no}: forbidden fail-open `.unwrap_or(...)` in critical compiler pass",
                    path.display()
                ));
            }
            if strict_no_sat_add && code.contains("saturating_add(") {
                violations.push(format!(
                    "{}:{line_no}: forbidden `saturating_add` in codegen/linker (use checked_add)",
                    path.display()
                ));
            }
            if strict_no_unreachable && code.contains("unreachable!(") {
                violations.push(format!(
                    "{}:{line_no}: forbidden `unreachable!()` in IR lowering (fail closed instead)",
                    path.display()
                ));
            }
            if code.contains("let _ = fs::set_permissions")
                || code.contains("let _ = std::fs::set_permissions")
            {
                violations.push(format!(
                    "{}:{line_no}: forbidden ignored `fs::set_permissions` error (propagate instead)",
                    path.display()
                ));
            }
        }
    }

    // Check that temp-executable helpers (`write_unique_temp_exe`, `run_native`) never use `0o755`.
    for temp_exe_path in [
        Path::new("bltl/src/safe_path.rs"),
        Path::new("xtask/src/fuzz.rs"),
    ] {
        match fs::read_to_string(temp_exe_path) {
            Ok(text) => {
                let mut in_temp_fn = false;
                let mut brace_depth: usize = 0;
                let mut seen_open = false;
                for (idx, raw_line) in text.lines().enumerate() {
                    let line_no = idx + 1;
                    let (code, _) = strip_comments_and_strings(raw_line);
                    if !in_temp_fn
                        && (code.contains("fn write_unique_temp_exe(")
                            || code.contains("let run_native =")
                            || code.contains("fn run_native("))
                    {
                        in_temp_fn = true;
                        brace_depth = 0;
                        seen_open = false;
                    }
                    if in_temp_fn {
                        let opens = code.chars().filter(|&c| c == '{').count();
                        let closes = code.chars().filter(|&c| c == '}').count();
                        if opens > 0 {
                            seen_open = true;
                        }
                        if code.contains("0o755") {
                            violations.push(format!(
                                "{}:{line_no}: forbidden `0o755` on temporary executable (use `0o700`)",
                                temp_exe_path.display()
                            ));
                        }
                        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
                        if seen_open && brace_depth == 0 {
                            in_temp_fn = false;
                        }
                    }
                }
            }
            Err(e) => {
                violations.push(format!(
                    "audit fail-closed: cannot read `{}` for 0o755 temp-exe check: {e}",
                    temp_exe_path.display()
                ));
            }
        }
    }

    // Architectural check: the 7 Sema AST-analysis functions must be 100% exhaustive (0 `_ =>` wildcards).
    let exhaustive_sema_fns = [
        "fn stmt_contains_break(",
        "fn expr_contains_break(",
        "fn expr_is_stack_derived(",
        "fn expr_is_caller_escaping(",
        "fn expr_backing_locals(",
        "fn stmt_always_returns(",
        "fn stmt_always_diverges(",
    ];
    let mut sema_files = Vec::new();
    if let Err(e) = collect_rs_files(Path::new("crates/billet_sema/src"), &mut sema_files) {
        violations.push(format!("cannot enumerate sema: {e}"));
    }
    sema_files.sort();
    for sp in &sema_files {
        let Ok(text) = fs::read_to_string(sp) else {
            violations.push(format!("failed to read {}", sp.display()));
            continue;
        };
        let mut active_fn: Option<&str> = None;
        let mut brace_depth: usize = 0;
        let mut seen_open = false;
        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let (code, _) = strip_comments_and_strings(raw_line);
            if active_fn.is_none() {
                for &sig in &exhaustive_sema_fns {
                    if code.contains(sig) {
                        active_fn = Some(sig);
                        brace_depth = 0;
                        seen_open = false;
                        break;
                    }
                }
            }
            if let Some(sig) = active_fn {
                let opens = code.chars().filter(|&c| c == '{').count();
                let closes = code.chars().filter(|&c| c == '}').count();
                if opens > 0 {
                    seen_open = true;
                }
                if code.contains("_ =>") {
                    violations.push(format!(
                        "{}:{line_no}: forbidden `_ =>` wildcard inside exhaustive Sema AST function `{sig}`",
                        sp.display()
                    ));
                }
                brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
                if seen_open && brace_depth == 0 {
                    active_fn = None;
                }
            }
        }
    }

    // Documentation & diagnostic freshness check: ban stale hardcoded older release versions in active docs & sema.
    let mut stale_check_paths: Vec<PathBuf> =
        vec![PathBuf::from("README.md"), PathBuf::from("docs/SPEC.md")];
    stale_check_paths.extend(sema_files);
    for p in &stale_check_paths {
        match fs::read_to_string(p) {
            Ok(text) => {
                for (idx, line) in text.lines().enumerate() {
                    if line.contains("v0.1.1") || line.contains("v0.1.2") {
                        violations.push(format!(
                            "{}:{}: stale hardcoded version (`v0.1.1`/`v0.1.2`) found — update to current release or version-neutral wording",
                            p.display(),
                            idx + 1
                        ));
                    }
                }
            }
            Err(e) => violations.push(format!("failed to read {}: {e}", p.display())),
        }
    }

    // Check zero external crates.io dependencies across crates/, bltl/, anvil/, and xtask/
    let mut manifests: Vec<PathBuf> = Vec::new();
    match fs::read_dir("crates") {
        Ok(crate_dirs) => {
            for item in crate_dirs {
                let e = match item {
                    Ok(entry) => entry,
                    Err(e) => {
                        violations.push(format!("failed to enumerate crates: {e}"));
                        continue;
                    }
                };
                let mf = e.path().join("Cargo.toml");
                if mf.is_file() {
                    manifests.push(mf);
                }
            }
        }
        Err(e) => violations.push(format!("failed to read `crates` directory: {e}")),
    }
    for extra_mf in ["bltl/Cargo.toml", "anvil/Cargo.toml", "xtask/Cargo.toml"] {
        let p = PathBuf::from(extra_mf);
        manifests.push(p);
    }
    manifests.sort();

    for mf in &manifests {
        let Ok(text) = fs::read_to_string(mf) else {
            violations.push(format!("failed to read {}", mf.display()));
            continue;
        };
        let mut in_deps = false;
        for (idx, raw_line) in text.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                let header = &trimmed[1..trimmed.len() - 1];
                in_deps = header == "dependencies"
                    || header == "dev-dependencies"
                    || header == "build-dependencies"
                    || header.ends_with(".dependencies")
                    || header.ends_with(".dev-dependencies")
                    || header.ends_with(".build-dependencies");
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

    // Verify negative-test coverage in tests/fail/ for every active E0xxx error code
    let mut covered_codes: BTreeSet<String> = BTreeSet::new();
    let fail_dir = Path::new("tests/fail");
    match fs::read_dir(fail_dir) {
        Ok(entries) => {
            for item in entries {
                let entry = match item {
                    Ok(entry) => entry,
                    Err(e) => {
                        violations.push(format!("failed to enumerate audit input: {e}"));
                        continue;
                    }
                };
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("blt") {
                    match fs::read_to_string(&p) {
                        Ok(text) => {
                            for line in text.lines() {
                                if let Some(rest) = line.trim().strip_prefix("// expect-error:") {
                                    let code = rest.trim();
                                    if is_error_code(code) {
                                        covered_codes.insert(code.to_owned());
                                    }
                                }
                            }
                        }
                        Err(e) => violations.push(format!("failed to read {}: {e}", p.display())),
                    }
                }
            }
        }
        Err(e) => violations.push(format!("failed to read `tests/fail`: {e}")),
    }
    // Capacity/binary-encoding guards impractical as small UTF-8 .blt files are unit-tested directly
    let exempt: [&str; 3] = ["E0010", "E0011", "E0115"];
    for code in &active_error_codes {
        if exempt.contains(&code.as_str()) {
            continue;
        }
        if !covered_codes.contains(code) {
            violations.push(format!(
                "missing negative test in tests/fail/ with `// expect-error: {code}`"
            ));
        }
    }

    // Forbid `inc sys.` anywhere inside lib/std/ (must use `use sys.*` via bltL).
    match fs::read_dir("lib/std") {
        Ok(entries) => {
            for item in entries {
                let entry = match item {
                    Ok(entry) => entry,
                    Err(e) => {
                        violations.push(format!("failed to enumerate audit input: {e}"));
                        continue;
                    }
                };
                let p = entry.path();
                if p.is_file() {
                    match fs::read_to_string(&p) {
                        Ok(text) => {
                            for (idx, line) in text.lines().enumerate() {
                                if line.trim_start().starts_with("inc sys.") {
                                    violations.push(format!(
                                        "{}:{}: forbidden `inc sys.` in lib/std/ (use `use sys.*` instead)",
                                        p.display(),
                                        idx + 1
                                    ));
                                }
                            }
                        }
                        Err(e) => violations.push(format!("failed to read {}: {e}", p.display())),
                    }
                }
            }
        }
        Err(e) => violations.push(format!("failed to read `lib/std`: {e}")),
    }

    // Dual-license hygiene: LICENSE-MIT present, LICENSE-APACHE >= 10,000 bytes, no redundant root LICENSE.
    if Path::new("LICENSE").exists() {
        violations.push(
            "redundant root `LICENSE` file must be removed (use LICENSE-MIT + LICENSE-APACHE)"
                .into(),
        );
    }
    if !Path::new("LICENSE-MIT").is_file() {
        violations.push("missing required `LICENSE-MIT` file".into());
    }
    match fs::metadata("LICENSE-APACHE") {
        Ok(m) if m.len() >= 10_000 => {}
        Ok(m) => violations.push(format!(
            "`LICENSE-APACHE` is truncated ({} bytes; full Apache-2.0 text must be >= 10,000 bytes)",
            m.len()
        )),
        Err(_) => violations.push("missing required `LICENSE-APACHE` file".into()),
    }

    // Verify billet CLI `--help` documents all primary flags.
    match crate::util::ensure_workspace_bin("billet") {
        Ok(billet_bin) => match std::process::Command::new(&billet_bin)
            .arg("--help")
            .output()
        {
            Ok(out) => {
                let help = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                for flag in [
                    "--emit",
                    "--target",
                    "--soname",
                    "--version",
                    "-I",
                    "-O0",
                    "-O2",
                ] {
                    if !help.contains(flag) {
                        violations
                            .push(format!("billet --help is missing documented flag `{flag}`"));
                    }
                }
            }
            Err(e) => violations.push(format!("failed to execute `billet --help`: {e}")),
        },
        Err(e) => violations.push(format!(
            "failed to build/locate `billet` binary for --help audit: {e}"
        )),
    }

    // Verify all 6 official visual assets exist (valid PNGs) and every HTML/Markdown link resolves on disk
    for asset in [
        "assets/billet-icon.png",
        "assets/billet-banner.png",
        "assets/bltl-icon.png",
        "assets/bltl-banner.png",
        "assets/anvil-icon.png",
        "assets/anvil-banner.png",
    ] {
        match fs::read(asset) {
            Ok(bytes) if bytes.len() >= 24 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" => {}
            Ok(_) => violations.push(format!("asset `{asset}` is not a valid PNG file")),
            Err(_) => violations.push(format!("missing required visual asset `{asset}`")),
        }
    }
    let mut md_files = vec![PathBuf::from("README.md")];
    match fs::read_dir("docs") {
        Ok(entries) => {
            for item in entries {
                let entry = match item {
                    Ok(entry) => entry,
                    Err(e) => {
                        violations.push(format!("failed to enumerate audit input: {e}"));
                        continue;
                    }
                };
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("md") {
                    md_files.push(p);
                }
            }
        }
        Err(e) => violations.push(format!("failed to read `docs` directory: {e}")),
    }
    for md in &md_files {
        let Ok(text) = fs::read_to_string(md) else {
            continue;
        };
        let base_dir = md.parent().unwrap_or_else(|| Path::new("."));
        // Check HTML <img src="..."> and <a href="..."> relative links
        for token in text.split('"') {
            if (token.starts_with("assets/") || token.starts_with("../assets/"))
                && token.ends_with(".png")
            {
                let resolved = base_dir.join(token);
                if !resolved.is_file() {
                    violations.push(format!(
                        "{}: broken relative image link `{token}` (resolved `{}` does not exist)",
                        md.display(),
                        resolved.display()
                    ));
                }
            }
        }
        // Check Markdown ![alt](path) and [label](path) relative links
        let mut rest = text.as_str();
        while let Some(pos) = rest.find("](") {
            rest = &rest[pos + 2..];
            if let Some(end) = rest.find(')') {
                let raw_target = rest[..end].trim();
                let target = raw_target.split('#').next().unwrap_or(raw_target).trim();
                if !target.is_empty()
                    && !target.starts_with("http://")
                    && !target.starts_with("https://")
                    && !target.starts_with("mailto:")
                    && !target.starts_with('#')
                {
                    let resolved = base_dir.join(target);
                    if !resolved.exists() {
                        violations.push(format!(
                            "{}: broken relative Markdown link `{target}` (resolved `{}` does not exist)",
                            md.display(),
                            resolved.display()
                        ));
                    }
                }
            }
        }
    }

    if violations.is_empty() {
        println!(
            "xtask audit: PASS ({} source files, {} manifests, {}/{} active error codes covered — 0 unsafe, 0 todo!, 0 .unwrap(), 0 fail-open unwrap_or, 0 external deps)",
            rs_files.len(),
            manifests.len(),
            covered_codes.len(),
            active_error_codes.len()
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
