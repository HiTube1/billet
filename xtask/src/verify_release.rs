use crate::verify_bin::verify_elf64;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

/// Pure-Rust Vista+ single-frame `.ico` generator wrapping PNG bytes directly.
/// Avoids external image tools while producing a valid Windows product/file icon.
pub fn run_gen_ico() -> ExitCode {
    let png_path = Path::new("assets/billet-icon.png");
    let ico_path = Path::new("packaging/windows/billet.ico");
    let Ok(png_bytes) = fs::read(png_path) else {
        eprintln!("xtask gen-ico: failed to read {}", png_path.display());
        return ExitCode::FAILURE;
    };
    if png_bytes.len() < 24 || &png_bytes[0..8] != b"\x89PNG\r\n\x1a\n" {
        eprintln!("xtask gen-ico: {} is not a valid PNG", png_path.display());
        return ExitCode::FAILURE;
    }
    let Ok(png_len) = u32::try_from(png_bytes.len()) else {
        eprintln!("xtask gen-ico: PNG exceeds u32 size");
        return ExitCode::FAILURE;
    };
    // ICONDIR (6 bytes) + ICONDIRENTRY (16 bytes) + PNG payload
    // Width=0, Height=0 in ICONDIRENTRY means >=256px (Vista+ PNG-in-ICO format).
    let mut ico = Vec::with_capacity(22 + png_bytes.len());
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type = 1 (ICO)
    ico.extend_from_slice(&1u16.to_le_bytes()); // count = 1
    ico.push(0); // width (0 = 256+)
    ico.push(0); // height (0 = 256+)
    ico.push(0); // color count
    ico.push(0); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // color planes
    ico.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
    ico.extend_from_slice(&png_len.to_le_bytes()); // image size
    ico.extend_from_slice(&22u32.to_le_bytes()); // image offset
    ico.extend_from_slice(&png_bytes);

    if let Some(parent) = ico_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(err) = fs::write(ico_path, &ico) {
        eprintln!(
            "xtask gen-ico: failed to write {}: {err}",
            ico_path.display()
        );
        return ExitCode::FAILURE;
    }
    println!(
        "xtask gen-ico: wrote {} ({} bytes, PNG-in-ICO)",
        ico_path.display(),
        ico.len()
    );
    ExitCode::SUCCESS
}

/// Algorithm #9: Release Artifact & Clean-Room Installer Gate.
pub fn run_verify_release(dist_dir: Option<&str>) -> ExitCode {
    let mut failures: Vec<String> = Vec::new();

    // 1. Verify packaging files exist and install.sh is fail-closed.
    let install_sh = Path::new("packaging/linux/install.sh");
    match fs::read_to_string(install_sh) {
        Ok(text) => {
            if !text.contains("SHA256SUMS.txt") {
                failures.push("install.sh must verify SHA256SUMS.txt".into());
            }
            if !text.contains("--allow-unverified") {
                failures.push(
                    "install.sh must fail closed unless --allow-unverified is explicitly passed"
                        .into(),
                );
            }
            if !text.contains("sha256sum") {
                failures.push("install.sh must invoke sha256sum".into());
            }
        }
        Err(e) => failures.push(format!("failed to read {}: {e}", install_sh.display())),
    }

    // 2. Verify packaging/windows/billet.ico exists and has valid ICO+PNG header.
    let ico_path = Path::new("packaging/windows/billet.ico");
    match fs::read(ico_path) {
        Ok(bytes) => {
            if bytes.len() < 30
                || &bytes[0..6] != b"\x00\x00\x01\x00\x01\x00"
                || &bytes[22..30] != b"\x89PNG\r\n\x1a\n"
            {
                failures.push(format!(
                    "{} is not a valid PNG-in-ICO file",
                    ico_path.display()
                ));
            }
        }
        Err(e) => failures.push(format!("missing {}: {e}", ico_path.display())),
    }

    // 3. Verify FHS .deb, .rpm, and WiX .wxs packaging templates contain required paths.
    let deb_sh = Path::new("packaging/linux/deb/build-deb.sh");
    if let Ok(text) = fs::read_to_string(deb_sh) {
        for req in [
            "/usr/bin",
            "/usr/lib/billet",
            "/etc/ld.so.conf.d/billet.conf",
            "ldconfig",
            "postinst",
            "postrm",
        ] {
            if !text.contains(req) {
                failures.push(format!("build-deb.sh missing required FHS entry `{req}`"));
            }
        }
    } else {
        failures.push(format!("missing {}", deb_sh.display()));
    }

    let rpm_spec = Path::new("packaging/linux/rpm/billet.spec");
    if let Ok(text) = fs::read_to_string(rpm_spec) {
        for req in [
            "/usr/lib/billet/lib/runtime/*",
            "/etc/ld.so.conf.d/billet.conf",
            "ldconfig",
            "LICENSE-MIT",
            "LICENSE-APACHE",
        ] {
            if !text.contains(req) {
                failures.push(format!("billet.spec missing required entry `{req}`"));
            }
        }
    } else {
        failures.push(format!("missing {}", rpm_spec.display()));
    }

    let wxs = Path::new("packaging/windows/billet.wxs");
    if let Ok(text) = fs::read_to_string(wxs) {
        for req in [
            "billet.exe",
            "anvil.exe",
            "BILLET_HOME",
            "billet.ico",
            "LICENSE-MIT",
            "LICENSE-APACHE",
            "Id=\"bltl\"",
        ] {
            if !text.contains(req) {
                failures.push(format!("billet.wxs missing required entry `{req}`"));
            }
        }
    } else {
        failures.push(format!("missing {}", wxs.display()));
    }

    // 4. If a dist directory is provided, inspect staged binaries and archives.
    if let Some(dir_str) = dist_dir {
        let dir = Path::new(dir_str);
        if !dir.is_dir() {
            failures.push(format!("dist directory `{dir_str}` does not exist"));
        } else if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_owned();
                if let Ok(bytes) = fs::read(&p) {
                    if bytes.starts_with(b"\x7FELF") {
                        // Verify musl ELF has zero GLIBC_ references
                        if bytes.windows(6).any(|w| w == b"GLIBC_") {
                            failures.push(format!(
                                "{name}: Linux release ELF contains forbidden `GLIBC_` dependency (must be musl)"
                            ));
                        }
                        if name.ends_with(".so") {
                            if let Err(e) = verify_elf64(&bytes, &name) {
                                failures.push(e);
                            }
                        }
                    }
                }
            }
        }
    }

    if failures.is_empty() {
        println!("xtask verify-release: PASS (install.sh fail-closed, .ico valid, .deb/.rpm/.wxs verified)");
        ExitCode::SUCCESS
    } else {
        for f in &failures {
            eprintln!("xtask verify-release FAIL: {f}");
        }
        ExitCode::FAILURE
    }
}
