//! Algorithms #40, #41, #42, #43, #50, #51:
//! Archive architecture matrix, VERSION Single Source of Truth sync/check,
//! installer dry-run/static verification, xtask meta self-check,
//! RPM/DEB FHS lint, and release-truth gate.

use crate::png_codec::{decode_png, encode_png_rgba, RgbaImage};
use crate::util::create_private_temp_dir;
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

/// Algorithm #40: `verify-arch-matrix` — Inspects archives in `--dir <dist>` (or validates workflow rules)
/// so every binary/DLL/SO matches the target architecture in the archive filename.
pub fn run_verify_arch_matrix(dist_dir: Option<&str>) -> ExitCode {
    let mut failures: Vec<String> = Vec::new();

    // Always verify release.yml enforces x86_64-only billet_rt.dll & libbillet_rt.so
    match fs::read_to_string(".github/workflows/release.yml") {
        Ok(yml) => {
            if !yml.contains("if ($ArchSlug -eq \"x86_64\")") {
                failures.push(
                    "release.yml must gate billet_rt.dll staging strictly on ArchSlug == x86_64"
                        .into(),
                );
            }
            if !yml.contains("must NOT ship x86_64 billet_rt.dll!") {
                failures.push(
                    "release.yml must assert billet_rt.dll absence on non-x86_64 Windows archives"
                        .into(),
                );
            }
        }
        Err(e) => failures.push(format!("cannot read .github/workflows/release.yml: {e}")),
    }

    if let Some(dir_str) = dist_dir {
        let dir = Path::new(dir_str);
        if !dir.is_dir() {
            failures.push(format!("dist directory `{dir_str}` does not exist"));
        } else {
            match fs::read_dir(dir) {
                Ok(entries) => {
                    for item in entries {
                        let entry = match item {
                            Ok(entry) => entry,
                            Err(e) => {
                                failures.push(format!("cannot enumerate {dir_str}: {e}"));
                                continue;
                            }
                        };
                        let p = entry.path();
                        if !p.is_file() {
                            continue;
                        }
                        let name = p
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or_default()
                            .to_owned();
                        if name.ends_with(".zip") && name.contains("windows-") {
                            verify_windows_zip_arch(&p, &name, &mut failures);
                        } else if name.ends_with(".msi") {
                            verify_msi_arch(&p, &name, &mut failures);
                        } else if name.ends_with(".tar.gz") && name.contains("linux-") {
                            verify_linux_tar_arch(&p, &name, &mut failures);
                        } else if name.ends_with(".deb") {
                            verify_linux_deb_arch(&p, &name, &mut failures);
                        } else if name.ends_with(".rpm") {
                            verify_linux_rpm_arch(&p, &name, &mut failures);
                        }
                    }
                }
                Err(e) => failures.push(format!("cannot read dist dir `{dir_str}`: {e}")),
            }
        }
    }

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("verify-arch-matrix FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("verify-arch-matrix PASS: archive binary/DLL/SO architecture matrix verified");
    ExitCode::SUCCESS
}

fn archive_entry(
    item: std::io::Result<fs::DirEntry>,
) -> std::io::Result<(std::path::PathBuf, bool)> {
    let entry = item?;
    let kind = entry.file_type()?;
    if !kind.is_file() && !kind.is_dir() {
        return Err(std::io::Error::other(format!(
            "unexpected link or special file {}",
            entry.path().display()
        )));
    }
    Ok((entry.path(), kind.is_dir()))
}

fn verify_windows_zip_arch(zip_path: &Path, name: &str, failures: &mut Vec<String>) {
    let want_machine: u16 = if name.contains("x86_64") {
        0x8664
    } else if name.contains("arm64") {
        0xAA64
    } else if name.contains("x86") {
        0x014C
    } else {
        return;
    };
    let tmp = match create_private_temp_dir("billet_arch_zip") {
        Ok(d) => d,
        Err(e) => {
            failures.push(format!("{name}: {e}"));
            return;
        }
    };
    let extracted = if cfg!(windows) {
        Command::new("tar")
            .args([
                "-xf",
                &zip_path.to_string_lossy(),
                "-C",
                &tmp.to_string_lossy(),
            ])
            .status()
            .is_ok_and(|s| s.success())
    } else {
        Command::new("unzip")
            .args([
                "-q",
                &zip_path.to_string_lossy(),
                "-d",
                &tmp.to_string_lossy(),
            ])
            .status()
            .is_ok_and(|s| s.success())
    };
    if !extracted {
        failures.push(format!(
            "{name}: failed to extract zip for arch verification"
        ));
        let _ = fs::remove_dir_all(&tmp);
        return;
    }

    let mut stack = vec![tmp.clone()];
    let mut saw_dll = false;
    let (mut billet, mut anvil) = (false, false);
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                failures.push(format!("{name}: cannot read {}: {e}", dir.display()));
                continue;
            }
        };
        for item in entries {
            let (ep, is_dir) = match archive_entry(item) {
                Ok(value) => value,
                Err(e) => {
                    failures.push(format!("{name}: invalid archive entry: {e}"));
                    continue;
                }
            };
            if is_dir {
                stack.push(ep);
                continue;
            }
            let fname = ep.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if fname.eq_ignore_ascii_case("billet_rt.dll") {
                saw_dll = true;
                if want_machine != 0x8664 {
                    failures.push(format!(
                        "{name}: forbidden x86_64 billet_rt.dll found in non-x86_64 Windows archive"
                    ));
                }
            }
            billet |= ep.ends_with("bin/billet.exe");
            anvil |= ep.ends_with("bin/anvil.exe");
            if fname.ends_with(".exe") || fname.ends_with(".dll") {
                match fs::read(&ep) {
                    Ok(bytes) => {
                        if let Some(m) = read_pe_machine(&bytes) {
                            if m != want_machine {
                                failures.push(format!(
                                    "{name}: {fname} COFF Machine={m:#06x}, expected {want_machine:#06x}"
                                ));
                            }
                        } else {
                            failures.push(format!("{name}: {fname} is not a valid PE binary"));
                        }
                    }
                    Err(e) => failures.push(format!("{name}: failed to read {fname}: {e}")),
                }
            }
        }
    }
    if !billet || !anvil {
        failures.push(format!(
            "{name}: both bin/billet.exe and bin/anvil.exe are required"
        ));
    }
    if want_machine == 0x8664 && !saw_dll {
        failures.push(format!(
            "{name}: missing billet_rt.dll in windows-x86_64 archive"
        ));
    }
    let _ = fs::remove_dir_all(&tmp);
}

fn read_pe_machine(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    let header = bytes.get(pe_off..)?.get(..6)?;
    let sig = &header[..4];
    if sig != b"PE\0\0" {
        return None;
    }
    let m = &header[4..];
    Some(u16::from_le_bytes([m[0], m[1]]))
}

fn read_elf_machine(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 20 || &bytes[0..4] != b"\x7FELF" {
        return None;
    }
    Some(u16::from_le_bytes([bytes[18], bytes[19]]))
}

fn verify_msi_arch(msi_path: &Path, name: &str, failures: &mut Vec<String>) {
    match fs::read(msi_path) {
        Ok(bytes) => {
            if bytes.len() < 512 || &bytes[0..8] != b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" {
                failures.push(format!("{name}: invalid MSI OLE2 compound header"));
            }
            if !name.contains("x64") && !name.contains("x86_64") && !name.contains("x86") {
                failures.push(format!(
                    "{name}: MSI filename missing architecture tag (x64/x86)"
                ));
            }
        }
        Err(e) => failures.push(format!("{name}: cannot read MSI: {e}")),
    }
}

fn verify_extracted_linux_tree(
    root: &Path,
    name: &str,
    want_em: u16,
    is_x86_64: bool,
    is_musl: bool,
    failures: &mut Vec<String>,
) {
    let mut stack = vec![root.to_path_buf()];
    let mut saw_rt_so = false;
    let (mut billet, mut anvil) = (false, false);
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                failures.push(format!(
                    "{name}: cannot read extracted dir {}: {e}",
                    dir.display()
                ));
                continue;
            }
        };
        for item in entries {
            let (ep, is_dir) = match archive_entry(item) {
                Ok(value) => value,
                Err(e) => {
                    failures.push(format!("{name}: invalid archive entry: {e}"));
                    continue;
                }
            };
            if is_dir {
                let dname = ep.file_name().and_then(|s| s.to_str()).unwrap_or_default();
                if dname == "assets" {
                    failures.push(format!(
                        "{name}: forbidden `assets/` directory leaked into archive"
                    ));
                }
                stack.push(ep);
                continue;
            }
            let fname = ep.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if fname == "libbillet_rt.so" {
                saw_rt_so = true;
                if !is_x86_64 {
                    failures.push(format!(
                        "{name}: forbidden x86_64 libbillet_rt.so in non-x86_64 archive"
                    ));
                }
            }
            if fname == "billet" || fname == "anvil" || fname.ends_with(".so") {
                billet |= ep.ends_with("bin/billet");
                anvil |= ep.ends_with("bin/anvil");
                match fs::read(&ep) {
                    Ok(bytes) => {
                        if let Some(em) = read_elf_machine(&bytes) {
                            if em != want_em {
                                failures.push(format!(
                                    "{name}: {fname} ELF e_machine={em}, expected {want_em}"
                                ));
                            }
                            if is_musl && bytes.windows(6).any(|w| w == b"GLIBC_") {
                                failures.push(format!(
                                    "{name}: {fname} musl binary contains forbidden `GLIBC_` symbol"
                                ));
                            }
                        } else {
                            failures.push(format!("{name}: {fname} is not a valid ELF binary"));
                        }
                    }
                    Err(e) => failures.push(format!("{name}: failed to read {fname}: {e}")),
                }
            }
        }
    }
    if !billet || !anvil {
        failures.push(format!("{name}: missing billet/anvil binary in archive"));
    }
    if is_x86_64 && !saw_rt_so {
        failures.push(format!(
            "{name}: missing libbillet_rt.so in x86_64 Linux archive"
        ));
    }
}

fn verify_linux_tar_arch(tar_path: &Path, name: &str, failures: &mut Vec<String>) {
    let want_em: u16 = if name.contains("x86_64") {
        62
    } else if name.contains("arm64") || name.contains("aarch64") {
        183
    } else if name.contains("x86") || name.contains("i386") || name.contains("i686") {
        3
    } else {
        failures.push(format!("{name}: unknown Linux tar.gz architecture"));
        return;
    };
    let tmp = match create_private_temp_dir("billet_arch_tar") {
        Ok(d) => d,
        Err(e) => {
            failures.push(format!("{name}: {e}"));
            return;
        }
    };
    let ok = Command::new("tar")
        .args([
            "-xzf",
            &tar_path.to_string_lossy(),
            "-C",
            &tmp.to_string_lossy(),
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        failures.push(format!(
            "{name}: failed to extract tar.gz for arch verification"
        ));
        let _ = fs::remove_dir_all(&tmp);
        return;
    }
    verify_extracted_linux_tree(
        &tmp,
        name,
        want_em,
        want_em == 62,
        name.contains("musl"),
        failures,
    );
    let _ = fs::remove_dir_all(&tmp);
}

fn verify_linux_deb_arch(deb_path: &Path, name: &str, failures: &mut Vec<String>) {
    let want_em: u16 = if name.contains("amd64") {
        62
    } else if name.contains("arm64") {
        183
    } else if name.contains("i386") {
        3
    } else {
        failures.push(format!("{name}: unknown .deb architecture"));
        return;
    };
    let tmp = match create_private_temp_dir("billet_arch_deb") {
        Ok(d) => d,
        Err(e) => {
            failures.push(format!("{name}: {e}"));
            return;
        }
    };
    match Command::new("dpkg-deb")
        .arg("-x")
        .arg(deb_path)
        .arg(&tmp)
        .status()
    {
        Ok(st) if st.success() => {
            verify_extracted_linux_tree(&tmp, name, want_em, want_em == 62, true, failures);
        }
        Ok(st) => failures.push(format!("{name}: dpkg-deb -x failed with {st}")),
        Err(e) => {
            if cfg!(target_os = "linux") {
                failures.push(format!("{name}: dpkg-deb required on Linux: {e}"));
            }
        }
    }
    let _ = fs::remove_dir_all(&tmp);
}

fn verify_linux_rpm_arch(rpm_path: &Path, name: &str, failures: &mut Vec<String>) {
    match fs::read(rpm_path) {
        Ok(bytes) => {
            if bytes.len() < 96 || &bytes[0..4] != b"\xED\xAB\xEE\xDB" {
                failures.push(format!("{name}: invalid RPM magic header"));
                return;
            }
        }
        Err(e) => {
            failures.push(format!("{name}: cannot read RPM: {e}"));
            return;
        }
    }
    let is_x86_64 = name.contains("x86_64");
    match Command::new("rpm").args(["-qlp"]).arg(rpm_path).output() {
        Ok(out) if out.status.success() => {
            let listing = String::from_utf8_lossy(&out.stdout);
            if listing.contains("/usr/lib/billet/assets") {
                failures.push(format!("{name}: forbidden assets/ leaked into RPM"));
            }
            if !is_x86_64 && listing.contains("libbillet_rt.so") {
                failures.push(format!("{name}: non-x86_64 RPM ships libbillet_rt.so"));
            }
            if is_x86_64 && !listing.contains("libbillet_rt.so") {
                failures.push(format!("{name}: x86_64 RPM missing libbillet_rt.so"));
            }
        }
        Ok(out) => failures.push(format!(
            "{name}: rpm -qlp failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )),
        Err(e) => {
            if cfg!(target_os = "linux") {
                failures.push(format!("{name}: rpm required on Linux: {e}"));
            }
        }
    }
}

/// Algorithm #41: `sync-version` — Single Source of Truth from `VERSION` across all templates.
pub fn run_sync_version(check_only: bool) -> ExitCode {
    let ver = match fs::read_to_string("VERSION") {
        Ok(s) => s.trim().to_owned(),
        Err(e) => {
            eprintln!("sync-version FAIL: cannot read VERSION: {e}");
            return ExitCode::FAILURE;
        }
    };
    if ver.is_empty() {
        eprintln!("sync-version FAIL: VERSION file is empty");
        return ExitCode::FAILURE;
    }

    let mut failures: Vec<String> = Vec::new();
    let mut updated = 0usize;

    // 1. Cargo.toml ([workspace.package] version = "...")
    sync_line_prefix(
        "Cargo.toml",
        "version = \"",
        &format!("version = \"{ver}\""),
        check_only,
        &mut updated,
        &mut failures,
    );
    // 2. packaging/linux/deb/control (Version: ...)
    sync_line_prefix(
        "packaging/linux/deb/control",
        "Version:",
        &format!("Version: {ver}"),
        check_only,
        &mut updated,
        &mut failures,
    );
    // 3. packaging/linux/rpm/billet.spec (Version:        ...)
    sync_line_prefix(
        "packaging/linux/rpm/billet.spec",
        "Version:",
        &format!("Version:        {ver}"),
        check_only,
        &mut updated,
        &mut failures,
    );
    // 4. packaging/windows/license.rtf
    sync_line_prefix(
        "packaging/windows/license.rtf",
        "\\fs20\\b Billet Systems Programming Language v",
        &format!("\\fs20\\b Billet Systems Programming Language v{ver}\\b0\\par"),
        check_only,
        &mut updated,
        &mut failures,
    );
    // 5. docs/ANVIL.md & docs/bltL.md
    sync_line_prefix(
        "docs/ANVIL.md",
        "# `Anvil` — Billet Package Manager (`v",
        &format!("# `Anvil` — Billet Package Manager (`v{ver}`)"),
        check_only,
        &mut updated,
        &mut failures,
    );
    sync_line_prefix(
        "docs/bltL.md",
        "# `bltL` — Billet Library Interface Specification (`v",
        &format!("# `bltL` — Billet Library Interface Specification (`v{ver}`)"),
        check_only,
        &mut updated,
        &mut failures,
    );

    // 6. Verify packaging/windows/billet.wxs and packaging/linux/install.sh match VERSION and have no stale versions
    let msi_ver = ver.split('.').take(3).collect::<Vec<_>>().join(".");
    for p in ["packaging/windows/billet.wxs", "packaging/linux/install.sh"] {
        match fs::read_to_string(p) {
            Ok(text) => {
                if p.ends_with(".wxs") {
                    if !text.contains(&format!("Version=\"{msi_ver}")) {
                        failures.push(format!("{p}: missing `Version=\"{msi_ver}...\"`"));
                    }
                    if !text.contains(&format!("title Billet {ver}")) {
                        failures.push(format!("{p}: missing `title Billet {ver}`"));
                    }
                } else if !text.contains(&format!("VERSION=\"{ver}\"")) {
                    failures.push(format!("{p}: missing `VERSION=\"{ver}\"`"));
                }
                for stale in ["0.2.0", "0.2.1", "0.2.2", "0.2.3"] {
                    if ver != stale && text.contains(stale) {
                        failures.push(format!("{p}: contains stale hardcoded version `{stale}`"));
                    }
                }
            }
            Err(e) => failures.push(format!("cannot read {p}: {e}")),
        }
    }

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("sync-version FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    if check_only {
        println!("sync-version PASS: all templates match VERSION ({ver})");
    } else {
        println!("sync-version PASS: synced {updated} file(s) to VERSION ({ver})");
    }
    ExitCode::SUCCESS
}

fn sync_line_prefix(
    path: &str,
    prefix: &str,
    expected_line: &str,
    check_only: bool,
    updated: &mut usize,
    failures: &mut Vec<String>,
) {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            failures.push(format!("cannot read {path}: {e}"));
            return;
        }
    };
    let newline = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut found = false;
    let mut changed = false;
    let mut out_lines: Vec<String> = Vec::new();
    for line in content.lines() {
        if !found && line.starts_with(prefix) {
            found = true;
            if line != expected_line {
                if check_only {
                    failures.push(format!(
                        "{path}: stale version line `{line}`, expected `{expected_line}`"
                    ));
                } else {
                    changed = true;
                }
                out_lines.push(expected_line.to_owned());
            } else {
                out_lines.push(line.to_owned());
            }
        } else {
            out_lines.push(line.to_owned());
        }
    }
    if !found {
        failures.push(format!("{path}: missing line starting with `{prefix}`"));
        return;
    }
    if changed {
        let mut rebuilt = out_lines.join(newline);
        if content.ends_with('\n') {
            rebuilt.push_str(newline);
        }
        if let Err(e) = fs::write(path, rebuilt) {
            failures.push(format!("failed to write {path}: {e}"));
        } else {
            *updated += 1;
        }
    }
}

/// Algorithm #42: `verify-installers` — Static + dry-run verification of `install.sh` and `billet.wxs`.
pub fn run_verify_installers() -> ExitCode {
    let mut failures: Vec<String> = Vec::new();

    // 1. Check packaging/windows/billet.wxs
    match fs::read_to_string("packaging/windows/billet.wxs") {
        Ok(wxs) => {
            if wxs.contains("Scope=\"perMachine\"") && wxs.contains("Root=\"HKCU\"") {
                failures.push("billet.wxs: ICE57 violation (Root=HKCU in perMachine)".into());
            }
            if !wxs.contains("set &quot;PATH=[INSTALLFOLDER]bin;%PATH%&quot;") {
                failures.push(
                    "billet.wxs: missing quoted set \"PATH=[INSTALLFOLDER]bin;%PATH%\"".into(),
                );
            }
            if !wxs.contains("set &quot;BILLET_HOME=[INSTALLFOLDER]&quot;") {
                failures.push("billet.wxs: missing set \"BILLET_HOME=[INSTALLFOLDER]\"".into());
            }
        }
        Err(e) => failures.push(format!("cannot read packaging/windows/billet.wxs: {e}")),
    }

    // 2. Check packaging/linux/install.sh
    match fs::read_to_string("packaging/linux/install.sh") {
        Ok(sh) => {
            if !sh.contains("export PATH=\"%s/bin:${PATH}\"")
                && !sh.contains("export PATH=\"${PREFIX}/bin:${PATH}\"")
            {
                failures.push(
                    "install.sh: PATH_BLOCK must quote export PATH=\".../bin:${PATH}\"".into(),
                );
            }
            if !sh.contains("export BILLET_HOME=\"%s\"")
                && !sh.contains("export BILLET_HOME=\"${PREFIX}\"")
            {
                failures
                    .push("install.sh: PATH_BLOCK must quote export BILLET_HOME=\"...\"".into());
            }
            if !sh.contains("ARCHIVE_NAME=\"$(basename -- \"$ARCHIVE_PATH\")\"")
                && !sh.contains("ARCHIVE_NAME=\"$(basename \"$LOCAL_ARCHIVE\")\"")
            {
                failures
                    .push("install.sh: --archive must preserve basename for SHA256SUMS.txt".into());
            }
            // Run `bash -n` on Unix (or when a working bash is installed, skipping broken WSL stubs)
            if Command::new("bash")
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
            {
                match Command::new("bash")
                    .args(["-n", "packaging/linux/install.sh"])
                    .status()
                {
                    Ok(st) if st.success() => {}
                    _ => failures.push("install.sh: failed `bash -n` syntax check".into()),
                }
            }
        }
        Err(e) => failures.push(format!("cannot read packaging/linux/install.sh: {e}")),
    }

    // 3. Check .github/workflows/ci.yml install.sh lifecycle order (Bug #23 / Bug #17)
    match fs::read_to_string(".github/workflows/ci.yml") {
        Ok(ci) => {
            match (
                ci.find("--uninstall --prefix \"$TMP_T/inst\""),
                ci.find("test -x \"$TMP_T/inst/bin/anvil\""),
            ) {
                (Some(u_pos), Some(c_pos)) => {
                    if c_pos > u_pos {
                        failures.push(
                            "ci.yml: `test -x .../anvil` runs AFTER `--uninstall` (Bug #23 regression)"
                                .into(),
                        );
                    }
                }
                (None, _) => failures.push(
                    "ci.yml: missing `--uninstall --prefix` step in install.sh lifecycle test"
                        .into(),
                ),
                (_, None) => failures.push(
                    "ci.yml: missing `test -x \"$TMP_T/inst/bin/anvil\"` check in install.sh lifecycle test"
                        .into(),
                ),
            }
        }
        Err(e) => failures.push(format!("cannot read .github/workflows/ci.yml: {e}")),
    }

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("verify-installers FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("verify-installers PASS: billet.wxs, install.sh, and ci.yml lifecycle verified");
    ExitCode::SUCCESS
}

/// Algorithm #43: `self-check` — Meta-audit of `xtask/src/` + 1-bit flip CRC-32/Adler-32 test.
pub fn run_self_check() -> ExitCode {
    let mut failures: Vec<String> = Vec::new();
    let xtask_src = Path::new("xtask/src");
    let mut scanned = 0usize;

    match fs::read_dir(xtask_src) {
        Ok(entries) => {
            for entry in entries {
                let p = match entry {
                    Ok(e) => e.path(),
                    Err(e) => {
                        failures.push(format!("xtask/src: {e}"));
                        continue;
                    }
                };
                if p.extension().and_then(|s| s.to_str()) != Some("rs") {
                    continue;
                }
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
                scanned += 1;
                match fs::read_to_string(&p) {
                    Ok(text) => {
                        if let Err(e) = audit_gate_source(&text) {
                            failures.push(format!("xtask/src/{fname}: {e}"));
                        }
                        for (idx, line) in text.lines().enumerate() {
                            let line_no = idx + 1;
                            let trimmed = line.trim();
                            if trimmed.starts_with("//") {
                                continue;
                            }
                            // Forbid direct temp-dir join outside util.rs
                            let needle = concat!("temp_dir()", ".join(");
                            if fname != "util.rs" && trimmed.contains(needle) {
                                failures.push(format!(
                                    "xtask/src/{fname}:{line_no}: forbidden direct temp_dir join (use create_private_temp_dir)"
                                ));
                            }
                        }
                    }
                    Err(e) => failures.push(format!("cannot read {}: {e}", p.display())),
                }
            }
        }
        Err(e) => failures.push(format!("cannot read xtask/src: {e}")),
    }
    if scanned == 0 {
        failures.push("self-check scanned 0 files in xtask/src".into());
    }

    // Verify audited target files in audit.rs actually exist (prevent dead checks like Bug #25)
    for req_file in ["bltl/src/safe_path.rs", "xtask/src/fuzz.rs"] {
        if !Path::new(req_file).is_file() {
            failures.push(format!(
                "self-check: audited file `{req_file}` does not exist"
            ));
        }
    }

    // Negative 1-bit flip tests on png_codec.rs (CRC-32 & Adler-32 MUST reject corruption!)
    let img = RgbaImage {
        width: 4,
        height: 4,
        pixels: vec![0x42u8; 4 * 4 * 4],
    };
    let png = encode_png_rgba(&img);
    if let Err(e) = decode_png(&png) {
        failures.push(format!("png_codec roundtrip failed on valid PNG: {e}"));
    } else {
        // Flip 1 bit in IHDR CRC-32 (offset 8 + 4 + 4 + 13 = 29..33)
        let mut bad_crc = png.clone();
        if let Some(b) = bad_crc.get_mut(30) {
            *b ^= 0x01;
        }
        if decode_png(&bad_crc).is_ok() {
            failures.push("png_codec did NOT reject 1-bit flip in chunk CRC-32".into());
        }

        // Flip 1 bit in IDAT zlib Adler-32 (last 4 bytes of IDAT payload) AND recompute IDAT chunk CRC
        // so ONLY the Adler-32 check can catch it!
        if let Some(idat_pos) = png.windows(4).position(|w| w == b"IDAT") {
            let len_pos = idat_pos - 4;
            let len = u32::from_be_bytes([
                png[len_pos],
                png[len_pos + 1],
                png[len_pos + 2],
                png[len_pos + 3],
            ]) as usize;
            let data_end = idat_pos + 4 + len;
            let mut bad_adler = png;
            if let Some(b) = bad_adler.get_mut(data_end - 1) {
                *b ^= 0x01;
            }
            // Recompute valid chunk CRC so chunk CRC passes and ONLY Adler-32 catches it
            let mut crc = 0xFFFF_FFFF_u32;
            for &b in &bad_adler[idat_pos..data_end] {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    crc = if (crc & 1) != 0 {
                        (crc >> 1) ^ 0xEDB8_8320
                    } else {
                        crc >> 1
                    };
                }
            }
            let new_crc = (!crc).to_be_bytes();
            bad_adler[data_end..data_end + 4].copy_from_slice(&new_crc);
            if decode_png(&bad_adler).is_ok() {
                failures.push("png_codec did NOT reject 1-bit flip in zlib Adler-32".into());
            }
        }
    }

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("self-check FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("self-check PASS: {scanned} xtask files audited, temp_dir hygiene + CRC-32/Adler-32 negative tests OK");
    ExitCode::SUCCESS
}

/// Algorithm #50: `pkg-fhs-lint` — Verify RPM `%dir`/`%config(noreplace)` & DEB `DEBIAN/conffiles`.
pub fn run_pkg_fhs_lint() -> ExitCode {
    let mut failures: Vec<String> = Vec::new();
    match fs::read_to_string("packaging/linux/rpm/billet.spec") {
        Ok(spec) => {
            if !spec.contains("%dir /usr/lib/billet") {
                failures.push("billet.spec missing `%dir /usr/lib/billet` ownership".into());
            }
            if !spec.contains("%config(noreplace) /etc/ld.so.conf.d/billet.conf") {
                failures.push(
                    "billet.spec missing `%config(noreplace) /etc/ld.so.conf.d/billet.conf`".into(),
                );
            }
        }
        Err(e) => failures.push(format!("cannot read billet.spec: {e}")),
    }
    match fs::read_to_string("packaging/linux/deb/build-deb.sh") {
        Ok(sh) => {
            if !sh.contains("DEBIAN/conffiles") {
                failures.push(
                    "build-deb.sh missing DEBIAN/conffiles registration for /etc/ld.so.conf.d/billet.conf"
                        .into(),
                );
            }
        }
        Err(e) => failures.push(format!("cannot read build-deb.sh: {e}")),
    }

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("pkg-fhs-lint FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("pkg-fhs-lint PASS: RPM %dir/%config(noreplace) and DEB conffiles verified");
    ExitCode::SUCCESS
}

/// Algorithm #51: `release-truth-gate` — Prevent false `Verified Stable Release` or `?include_prereleases` badge.
pub fn run_release_truth_gate(dist_dir: Option<&str>) -> ExitCode {
    let mut failures: Vec<String> = Vec::new();
    let ver = match fs::read_to_string("VERSION") {
        Ok(s) => s.trim().to_owned(),
        Err(e) => {
            failures.push(format!("cannot read VERSION: {e}"));
            String::new()
        }
    };
    match fs::read_to_string("README.md") {
        Ok(readme) => {
            if readme.contains("?include_prereleases") {
                failures
                    .push("README.md stable badge must NOT contain `?include_prereleases`".into());
            }
            let label = format!("Nearly Stable Release: [`v{ver}`](https://github.com/HiTube1/billet/releases/tag/v{ver})");
            if ver.is_empty()
                || !readme.contains(&label)
                || readme.matches("Nearly Stable Release:").count() != 1
                || readme.contains("Latest Stable Release:")
                || readme.contains("Verified Stable Release:")
                || !readme.contains("> [!CAUTION]")
                || !readme.contains("except `v0.1.5.848`")
            {
                failures.push(format!(
                    "README.md must show {label} and the legacy exception"
                ));
            }
        }
        Err(e) => failures.push(format!("cannot read README.md: {e}")),
    }

    match fs::read_to_string(".github/workflows/release.yml") {
        Ok(yml) => {
            if !yml.contains("billet-${VER}-1.x86_64.rpm") {
                failures.push(
                    "release.yml must verify presence of billet-${VER}-1.x86_64.rpm in release artifacts"
                        .into(),
                );
            }
            if !yml.contains("Nearly Stable")
                || !yml.contains("--prerelease=false --latest")
                || !yml.contains("> [!CAUTION]")
                || yml.contains("Verified Stable Release")
            {
                failures.push("release.yml must publish the nearly stable channel and warn on unstable releases".into());
            }
        }
        Err(e) => failures.push(format!("cannot read .github/workflows/release.yml: {e}")),
    }

    if let Some(dir_str) = dist_dir {
        let sums_path = Path::new(dir_str).join("SHA256SUMS.txt");
        if !sums_path.is_file() {
            failures.push(format!(
                "dist directory `{dir_str}` is missing required `SHA256SUMS.txt` (fail-closed)"
            ));
        } else {
            match fs::read_to_string(&sums_path) {
                Ok(sums) => {
                    if !sums.contains(".rpm") {
                        failures.push("SHA256SUMS.txt is missing .rpm release artifact".into());
                    }
                }
                Err(e) => failures.push(format!("cannot read {}: {e}", sums_path.display())),
            }
        }
    }

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("release-truth-gate FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "release-truth-gate PASS: README.md, release.yml, and RPM artifact truth invariants OK"
    );
    ExitCode::SUCCESS
}

// Inspect code rather than the diagnostic strings describing these rules.
fn audit_gate_source(text: &str) -> Result<(), String> {
    let mut code = String::new();
    for line in text.lines() {
        let stripped = crate::audit::strip_comments_and_strings(line).0;
        code.extend(stripped.split_whitespace());
    }
    for pattern in [
        "ifletOk(",
        ".unwrap_or(true)",
        ".unwrap()",
        ".expect(",
        "todo!(",
        "unimplemented!(",
        "assert!(true)",
        "assert_eq!(1,1)",
    ] {
        if code.contains(pattern) {
            return Err(format!("forbidden verification pattern {pattern}"));
        }
    }
    for gate in code.split("fnrun_").skip(1) {
        if let Some((name, body)) = gate.split_once('{') {
            if body.starts_with('}')
                || body.starts_with("ExitCode::SUCCESS}")
                || body.starts_with("returnExitCode::SUCCESS;}")
                || body.starts_with("Ok(())}")
            {
                return Err(format!("empty verification function run_{name}"));
            }
        }
    }
    Ok(())
}

#[test]
fn sdk_needs_both_binaries() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = create_private_temp_dir("billet_sdk_test")?;
    let bin = tmp.join("bin");
    fs::create_dir(&bin)?;
    let mut elf = [0u8; 20];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[18] = 3;
    fs::write(bin.join("billet"), elf)?;
    let check = || {
        let mut failures = Vec::new();
        verify_extracted_linux_tree(&tmp, "sdk", 3, false, true, &mut failures);
        failures
    };
    let incomplete = check();
    fs::write(bin.join("anvil"), elf)?;
    let complete = check();
    fs::remove_dir_all(&tmp)?;
    assert!(incomplete
        .iter()
        .any(|e| e.contains("missing billet/anvil")));
    assert!(complete.is_empty(), "{complete:?}");
    Ok(())
}

#[test]
fn v024_bug5_meta_audit_rejects_silent_skips_and_stubs() {
    for src in [
        "if let Ok(x) = read() {}",
        "ok.unwrap_or(true)",
        "fn run_fake() -> ExitCode { ExitCode::SUCCESS }",
        "fn run_empty() {}",
        "todo!()",
    ] {
        assert!(audit_gate_source(src).is_err(), "{src}");
    }
    assert!(audit_gate_source("let _ = fs::remove_file(p);").is_ok());
}
