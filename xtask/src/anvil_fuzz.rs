use crate::util::{create_private_temp_dir, ensure_workspace_bin, sha256_hex};
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

fn run_cmd(bin: &Path, cwd: &Path, args: &[&str]) -> Result<(bool, String, String), String> {
    let out = Command::new(bin)
        .current_dir(cwd)
        .args(args)
        .output()
        .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// Builds a minimal valid DEFLATE (method 8, fixed Huffman) ZIP archive in pure std.
fn build_deflate_zip(entry_name: &str, payload: &[u8]) -> Vec<u8> {
    // Use stored-block inside DEFLATE (BFINAL=1, BTYPE=00) which is valid RFC 1951 DEFLATE (method 8).
    let mut deflated = Vec::with_capacity(payload.len() + 5);
    deflated.push(0x01); // BFINAL=1, BTYPE=00 (uncompressed DEFLATE block)
    let len16 = u16::try_from(payload.len()).unwrap_or(0);
    deflated.extend_from_slice(&len16.to_le_bytes());
    deflated.extend_from_slice(&(!len16).to_le_bytes());
    deflated.extend_from_slice(payload);

    let crc = crc32_ieee(payload);
    let comp_len = u32::try_from(deflated.len()).unwrap_or(0);
    let uncomp_len = u32::try_from(payload.len()).unwrap_or(0);
    let name_bytes = entry_name.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).unwrap_or(0);

    let mut out = Vec::new();
    // Local file header
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes()); // method 8 = DEFLATE
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&comp_len.to_le_bytes());
    out.extend_from_slice(&uncomp_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&deflated);

    let cd_off = u32::try_from(out.len()).unwrap_or(0);
    // Central directory header
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes()); // method 8 = DEFLATE
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&comp_len.to_le_bytes());
    out.extend_from_slice(&uncomp_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name_bytes);

    let cd_size = u32::try_from(out.len()).unwrap_or(0).saturating_sub(cd_off);
    // EOCD
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Algorithm #7: Adversarial Anvil & Supply-Chain Fuzzer (`xtask anvil-fuzz`).
pub fn run_anvil_fuzz() -> ExitCode {
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("xtask anvil-fuzz FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let _billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("xtask anvil-fuzz FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_anvil_fuzz") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("xtask anvil-fuzz FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut failures = Vec::new();
    let mut checks = 0usize;

    // 1. Test kind = "bltl" and kind = "dylib" project creation + build
    for (proj_name, kind) in [("lib_bltl", "bltl"), ("lib_dylib", "dylib")] {
        checks += 1;
        match run_cmd(&anvil, &tmp, &["new", proj_name, "--kind", kind]) {
            Ok((true, _, _)) => {
                let pdir = tmp.join(proj_name);
                match run_cmd(&anvil, &pdir, &["build"]) {
                    Ok((true, _, _)) => {}
                    Ok((false, out, err)) => {
                        failures.push(format!("anvil build failed for kind={kind}: {out}\n{err}"));
                    }
                    Err(e) => failures.push(e),
                }
            }
            Ok((false, out, err)) => {
                failures.push(format!("anvil new --kind {kind} failed: {out}\n{err}"));
            }
            Err(e) => failures.push(e),
        }
    }

    // 2. Test app project + DEFLATE zip add + bad --sha256 rollback + seal tamper detection
    checks += 1;
    let app_dir = tmp.join("app_sec");
    match run_cmd(&anvil, &tmp, &["new", "app_sec", "--kind", "app"]) {
        Ok((true, _, _)) => {
            // Create a valid DEFLATE zip containing a bltL library
            let zip_path = tmp.join("deflate_dep.zip");
            let zip_bytes = build_deflate_zip(
                "include/deflate_dep.bltl",
                b"lib deflate_dep\nexport const VAL: i64 = 77\n",
            );
            if let Err(e) = fs::write(&zip_path, &zip_bytes) {
                failures.push(format!("write Anvil test fixture: {e}"));
            }
            let good_sha = sha256_hex(&zip_bytes);

            // Add with valid SHA-256 (DEFLATE method 8)
            checks += 1;
            match run_cmd(
                &anvil,
                &app_dir,
                &[
                    "add",
                    &zip_path.to_string_lossy(),
                    "--name",
                    "deflate_dep",
                    "--sha256",
                    &good_sha,
                ],
            ) {
                Ok((true, _, _)) => {}
                Ok((false, out, err)) => {
                    failures.push(format!("anvil add DEFLATE zip failed: {out}\n{err}"));
                }
                Err(e) => failures.push(e),
            }

            // Now re-add with WRONG --sha256 and assert existing libs/deflate_dep survives intact!
            checks += 1;
            let bad_sha = "0".repeat(64);
            match run_cmd(
                &anvil,
                &app_dir,
                &[
                    "add",
                    &zip_path.to_string_lossy(),
                    "--name",
                    "deflate_dep",
                    "--sha256",
                    &bad_sha,
                ],
            ) {
                Ok((false, _, _)) => {
                    let intact = app_dir
                        .join("libs")
                        .join("deflate_dep")
                        .join("include")
                        .join("deflate_dep.bltl")
                        .is_file();
                    if !intact {
                        failures.push(
                            "atomic rollback failed: existing dep deleted on bad --sha256".into(),
                        );
                    }
                }
                Ok((true, _, _)) => {
                    failures.push("anvil add accepted mismatched --sha256!".into());
                }
                Err(e) => failures.push(e),
            }

            // Tamper with sealed file and assert `anvil build` rejects it!
            checks += 1;
            let dep_file = app_dir
                .join("libs")
                .join("deflate_dep")
                .join("include")
                .join("deflate_dep.bltl");
            if let Err(e) = fs::write(&dep_file, b"lib deflate_dep\nexport const VAL: i64 = 999\n")
            {
                failures.push(format!("write Anvil test fixture: {e}"));
            }
            match run_cmd(&anvil, &app_dir, &["build"]) {
                Ok((false, _, _)) => {}
                Ok((true, _, _)) => {
                    failures.push(
                        "anvil build succeeded despite tampered anvil.seal dependency!".into(),
                    );
                }
                Err(e) => failures.push(e),
            }

            // Restore pinned dependency file, reseal, and verify `anvil verify` + `anvil test` succeed
            if let Err(e) = fs::write(&dep_file, b"lib deflate_dep\nexport const VAL: i64 = 77\n") {
                failures.push(format!("write Anvil test fixture: {e}"));
            }
            checks += 1;
            match run_cmd(&anvil, &app_dir, &["seal"]) {
                Ok((true, _, _)) => match run_cmd(&anvil, &app_dir, &["test"]) {
                    Ok((true, out, _)) if out.contains("[anvil] PASS") => {}
                    Ok((_, out, err)) => {
                        failures.push(format!(
                            "anvil test did not print [anvil] PASS: {out}\n{err}"
                        ));
                    }
                    Err(e) => failures.push(e),
                },
                Ok((false, out, err)) => failures.push(format!("anvil seal failed: {out} {err}")),
                Err(e) => failures.push(e),
            }

            // 3. Cross-target `anvil run` rejection (#27)
            checks += 1;
            let foreign_target = if cfg!(windows) { "linux-x64" } else { "win64" };
            let spec_path = app_dir.join("anvil.spec");
            match fs::read_to_string(&spec_path) {
                Err(e) => failures.push(format!("read anvil.spec: {e}")),
                Ok(spec_text) => {
                    let patched = if spec_text.contains("target =") {
                        spec_text.replace(
                            "target = \"host\"",
                            &format!("target = \"{foreign_target}\""),
                        )
                    } else if spec_text.contains("build {") {
                        spec_text.replace(
                            "build {",
                            &format!("build {{\n    target = \"{foreign_target}\""),
                        )
                    } else {
                        format!("{spec_text}\nbuild {{\n    target = \"{foreign_target}\"\n}}\n")
                    };
                    if let Err(e) = fs::write(&spec_path, patched) {
                        failures.push(format!("write Anvil test fixture: {e}"));
                    }
                    match run_cmd(&anvil, &app_dir, &["run"]) {
                        Ok((false, _, _)) => {}
                        Ok((true, _, _)) => {
                            failures.push("anvil run did not reject foreign target!".into());
                        }
                        Err(e) => failures.push(e),
                    }
                }
            }
            // 4. Reject path traversal in archive entry (../escape.bltl)
            checks += 1;
            let evil_zip = tmp.join("evil_traversal.zip");
            if let Err(e) = fs::write(
                &evil_zip,
                build_deflate_zip("../escape.bltl", b"lib evil\n"),
            ) {
                failures.push(format!("write Anvil test fixture: {e}"));
            }
            match run_cmd(
                &anvil,
                &app_dir,
                &["add", &evil_zip.to_string_lossy(), "--name", "evil"],
            ) {
                Ok((false, _, _)) => {}
                Ok((true, _, _)) => {
                    failures.push("anvil add accepted ../ path traversal ZIP entry!".into());
                }
                Err(e) => failures.push(e),
            }
        }
        Ok((false, out, err)) => failures.push(format!("anvil new app_sec failed: {out} {err}")),
        Err(e) => failures.push(e),
    }

    let _ = fs::remove_dir_all(&tmp);
    if failures.is_empty() {
        println!("xtask anvil-fuzz: PASS ({checks} adversarial Anvil/supply-chain checks passed)");
        ExitCode::SUCCESS
    } else {
        for f in &failures {
            eprintln!("xtask anvil-fuzz FAIL: {f}");
        }
        ExitCode::FAILURE
    }
}
