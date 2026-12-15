//! Algorithms #27 & #28: `anvil.seal` / `anvil.spec` adversarial mutator
//! and archive-to-seal digest consistency gate.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn anvil_bin() -> Result<PathBuf, String> {
    let exe = if cfg!(windows) { "anvil.exe" } else { "anvil" };
    let debug = PathBuf::from("target/debug").join(exe);
    if debug.is_file() {
        return Ok(debug);
    }
    let release = PathBuf::from("target/release").join(exe);
    if release.is_file() {
        return Ok(release);
    }
    let st = Command::new("cargo")
        .args(["build", "-p", "anvil_cli", "-j", "2"])
        .status()
        .map_err(|e| format!("failed to build anvil_cli: {e}"))?;
    if !st.success() {
        return Err("cargo build -p anvil_cli failed".into());
    }
    if debug.is_file() {
        Ok(debug)
    } else {
        Err("anvil binary not found after build".into())
    }
}

fn billet_bin() -> Result<PathBuf, String> {
    let exe = if cfg!(windows) {
        "billet.exe"
    } else {
        "billet"
    };
    let debug = PathBuf::from("target/debug").join(exe);
    if debug.is_file() {
        return Ok(debug);
    }
    let release = PathBuf::from("target/release").join(exe);
    if release.is_file() {
        return Ok(release);
    }
    let st = Command::new("cargo")
        .args(["build", "-p", "billet_cli", "-j", "2"])
        .status()
        .map_err(|e| format!("failed to build billet_cli: {e}"))?;
    if !st.success() {
        return Err("cargo build -p billet_cli failed".into());
    }
    if debug.is_file() {
        Ok(debug)
    } else {
        Err("billet binary not found after build".into())
    }
}

fn run_anvil(anvil: &Path, cwd: &Path, args: &[&str]) -> Result<(bool, String), String> {
    let out = Command::new(anvil)
        .current_dir(cwd)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run anvil {args:?}: {e}"))?;
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok((out.status.success(), combined))
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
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

/// Builds a minimal valid stored (method 0) ZIP archive with EOCD.
fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data) in entries {
        let local_off = u32::try_from(out.len()).unwrap_or(0);
        let nb = name.as_bytes();
        let nlen = u16::try_from(nb.len()).unwrap_or(0);
        let dlen = u32::try_from(data.len()).unwrap_or(0);
        let c = crc32(data);

        // Local file header
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method = stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&c.to_le_bytes());
        out.extend_from_slice(&dlen.to_le_bytes());
        out.extend_from_slice(&dlen.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(nb);
        out.extend_from_slice(data);

        // Central directory header
        cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by (DOS)
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&0u16.to_le_bytes()); // method
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
        cd.extend_from_slice(&c.to_le_bytes());
        cd.extend_from_slice(&dlen.to_le_bytes());
        cd.extend_from_slice(&dlen.to_le_bytes());
        cd.extend_from_slice(&nlen.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk
        cd.extend_from_slice(&0u16.to_le_bytes()); // int attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(nb);
    }
    let cd_off = u32::try_from(out.len()).unwrap_or(0);
    let cd_len = u32::try_from(cd.len()).unwrap_or(0);
    let count = u16::try_from(entries.len()).unwrap_or(0);
    out.extend_from_slice(&cd);
    // EOCD
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let b = &chunk[i * 4..i * 4 + 4];
            w[i] = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(out, "{word:08x}");
    }
    out
}

pub fn run_audit_anvil_seal() -> ExitCode {
    match run_inner() {
        Ok(()) => {
            println!("xtask audit-anvil-seal: PASS (Algorithms #27 & #28 verified)");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xtask audit-anvil-seal: FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_inner() -> Result<(), String> {
    let anvil = fs::canonicalize(anvil_bin()?).map_err(|e| format!("canonicalize anvil: {e}"))?;
    let _billet = billet_bin()?;

    let tmp = std::env::temp_dir().join(format!("billet_audit_seal_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).map_err(|e| format!("mkdir tmp: {e}"))?;

    let result = run_tests(&anvil, &tmp);
    let _ = fs::remove_dir_all(&tmp);
    result
}

fn run_tests(anvil: &Path, tmp: &Path) -> Result<(), String> {
    let proj = tmp.join("app");
    fs::create_dir_all(&proj).map_err(|e| format!("mkdir app: {e}"))?;
    let (ok, out) = run_anvil(anvil, &proj, &["init"])?;
    if !ok {
        return Err(format!("anvil init failed: {out}"));
    }

    // Build a valid library archive (Algorithm #28: Archive-to-Seal Digest Consistency Gate)
    let zip_bytes = build_stored_zip(&[
        (
            "include/mylib.bltl",
            b"lib mylib\n\nexport proc add42(x: i64) -> i64\n",
        ),
        (
            "src/mylib.blt",
            b"export proc add42(x: i64) -> i64 {\n    ret x + 42\n}\n",
        ),
    ]);
    let zip_path = tmp.join("mylib.zip");
    fs::write(&zip_path, &zip_bytes).map_err(|e| format!("write zip: {e}"))?;
    let zip_hash = sha256_hex(&zip_bytes);

    let zip_str = zip_path
        .to_str()
        .ok_or_else(|| "non-utf8 zip path".to_owned())?;
    let (ok, out) = run_anvil(
        anvil,
        &proj,
        &["add", "mylib", "--archive", zip_str, "--sha256", &zip_hash],
    )?;
    if !ok {
        return Err(format!("Algorithm #28: anvil add --archive failed: {out}"));
    }

    // Use mylib from main.blt and verify `anvil verify` + `anvil build`
    fs::write(
        proj.join("src/main.blt"),
        "use mylib\nuse sys.io\n\nproc main() -> i32 {\n    val v: i64 = mylib.add42(8)\n    if v != 50 {\n        ret 1\n    }\n    ret 0\n}\n",
    )
    .map_err(|e| format!("write main.blt: {e}"))?;

    let (ok, out) = run_anvil(anvil, &proj, &["verify"])?;
    if !ok {
        return Err(format!(
            "Algorithm #28: anvil verify failed after add --archive: {out}"
        ));
    }
    let (ok, out) = run_anvil(anvil, &proj, &["build"])?;
    if !ok {
        return Err(format!(
            "Algorithm #28: anvil build failed after add --archive: {out}"
        ));
    }

    // Save clean baseline of anvil.spec & anvil.seal
    let orig_spec =
        fs::read_to_string(proj.join("anvil.spec")).map_err(|e| format!("read spec: {e}"))?;
    let orig_seal =
        fs::read_to_string(proj.join("anvil.seal")).map_err(|e| format!("read seal: {e}"))?;

    // Ensure archive_sha256 is recorded in anvil.spec and tree sha256 matches anvil.seal
    if !orig_spec.contains(&format!("archive_sha256 = \"{zip_hash}\"")) {
        return Err(format!(
            "Algorithm #28: anvil.spec missing archive_sha256 = \"{zip_hash}\":\n{orig_spec}"
        ));
    }
    let tree_sha = orig_seal
        .lines()
        .find_map(|l| {
            let t = l.trim();
            t.strip_prefix("sha256 = \"")
                .and_then(|r| r.strip_suffix('"'))
                .map(str::to_owned)
        })
        .ok_or_else(|| format!("Algorithm #28: missing sha256 in anvil.seal:\n{orig_seal}"))?;
    if !orig_spec.contains(&format!("sha256 = \"{tree_sha}\"")) {
        return Err(format!(
            "Algorithm #28: anvil.spec sha256 does not match anvil.seal tree sha256 `{tree_sha}`:\n{orig_spec}"
        ));
    }

    // === Algorithm #27: Adversarial Mutator ===

    // Mutation 1: Remove `files` lines from anvil.seal -> must FAIL
    let no_files_seal: String = orig_seal
        .lines()
        .filter(|l| !l.trim_start().starts_with("files"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(proj.join("anvil.seal"), &no_files_seal).map_err(|e| format!("write mut1: {e}"))?;
    let (ok, _) = run_anvil(anvil, &proj, &["verify"])?;
    if ok {
        return Err("Algorithm #27 (mut1): anvil verify accepted seal without `files`!".into());
    }
    fs::write(proj.join("anvil.seal"), &orig_seal).map_err(|e| format!("restore seal: {e}"))?;

    // Mutation 2: Corrupt `spec.sha256` -> must FAIL
    let bad_spec_sha = orig_spec.replace(&tree_sha, &"0".repeat(64));
    fs::write(proj.join("anvil.spec"), &bad_spec_sha).map_err(|e| format!("write mut2: {e}"))?;
    let (ok, _) = run_anvil(anvil, &proj, &["verify"])?;
    if ok {
        return Err("Algorithm #27 (mut2): anvil verify ignored mismatched spec.sha256!".into());
    }
    fs::write(proj.join("anvil.spec"), &orig_spec).map_err(|e| format!("restore spec: {e}"))?;

    // Mutation 3: Plant unsealed payload inside libs/mylib/out/ -> must FAIL
    let out_dir = proj.join("libs/mylib/out");
    fs::create_dir_all(&out_dir).map_err(|e| format!("mkdir out: {e}"))?;
    fs::write(out_dir.join("evil.blt"), "export proc pwn() -> void {}\n")
        .map_err(|e| format!("write evil.blt: {e}"))?;
    let (ok, _) = run_anvil(anvil, &proj, &["verify"])?;
    let _ = fs::remove_dir_all(&out_dir);
    if ok {
        return Err("Algorithm #27 (mut3): anvil verify ignored planted libs/mylib/out/!".into());
    }

    // Mutation 4: Plant unsealed payload inside libs/mylib/.staging-evil -> must FAIL
    let staging_dir = proj.join("libs/mylib/.staging-evil");
    fs::create_dir_all(&staging_dir).map_err(|e| format!("mkdir staging: {e}"))?;
    fs::write(staging_dir.join("sneaky.txt"), "payload")
        .map_err(|e| format!("write sneaky: {e}"))?;
    let (ok, _) = run_anvil(anvil, &proj, &["verify"])?;
    let _ = fs::remove_dir_all(&staging_dir);
    if ok {
        return Err(
            "Algorithm #27 (mut4): anvil verify ignored planted libs/mylib/.staging-evil/!".into(),
        );
    }

    // Mutation 5: Duplicate dep key in anvil.spec -> must FAIL
    let dup_spec = format!("{orig_spec}\n[deps]\nmylib = {{ path = \"libs/mylib\" }}\n");
    fs::write(proj.join("anvil.spec"), &dup_spec).map_err(|e| format!("write mut5: {e}"))?;
    let (ok, _) = run_anvil(anvil, &proj, &["verify"])?;
    if ok {
        return Err(
            "Algorithm #27 (mut5): anvil verify accepted duplicate dep in anvil.spec!".into(),
        );
    }
    fs::write(proj.join("anvil.spec"), &orig_spec).map_err(|e| format!("restore spec: {e}"))?;

    // Mutation 6: Simultaneous `path` and `archive` in anvil.spec -> must FAIL
    let both_spec = orig_spec.replace(
        "path = \"libs/mylib\"",
        "path = \"libs/mylib\", archive = \"mylib.zip\"",
    );
    if both_spec == orig_spec {
        return Err("Algorithm #27 (mut6): failed to mutate anvil.spec".into());
    }
    fs::write(proj.join("anvil.spec"), &both_spec).map_err(|e| format!("write mut6: {e}"))?;
    let (ok, _) = run_anvil(anvil, &proj, &["verify"])?;
    if ok {
        return Err(
            "Algorithm #27 (mut6): anvil verify accepted both `path` and `archive`!".into(),
        );
    }
    fs::write(proj.join("anvil.spec"), &orig_spec).map_err(|e| format!("restore spec: {e}"))?;

    // Baseline still passes after restore
    let (ok, out) = run_anvil(anvil, &proj, &["verify"])?;
    if !ok {
        return Err(format!("baseline verify failed after restore: {out}"));
    }
    Ok(())
}
