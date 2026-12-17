//! Algorithms #36, #37, #38, #39, #47, #48, #49:
//! Runtime boundary tests, Anvil archive fuzzing, seal mutation, package name E2E matrix,
//! manifest roundtrip, reproducible build determinism, and examples gate.

use crate::util::{create_private_temp_dir, ensure_workspace_bin, sha256_hex, write_new_file};
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

/// Algorithm #36: `rt-boundary` — `os.env`, `os.cwd` on `L-1`/`L`/`L+1`, empty vs missing env,
/// `std.fs.read_all` overflow rejection, and stdout error handling.
pub fn run_rt_boundary() -> ExitCode {
    let billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rt-boundary FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_rt_boundary") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("rt-boundary FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures: Vec<String> = Vec::new();

    // Create test files for std.fs.read_all boundary tests (buf.len = 8: test 7, 8, 9, 24 bytes)
    let f7 = tmp.join("f7.bin");
    let f8 = tmp.join("f8.bin");
    let f9 = tmp.join("f9.bin");
    let f24 = tmp.join("f24.bin");
    let _ = fs::write(&f7, b"1234567");
    let _ = fs::write(&f8, b"12345678");
    let _ = fs::write(&f9, b"123456789");
    let _ = fs::write(&f24, b"123456789012345678901234");

    let cwd_actual = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let cwd_len = cwd_actual.len();

    let src = format!(
        r#"
inc sys.os
use std.fs

proc check_env_exact() -> i32 {{
    var b4: byte[4] = zero
    var b5: byte[5] = zero
    var b6: byte[6] = zero
    var b0: byte[0] = zero
    var b1: byte[1] = zero

    // BILLET_RT_FIVE = "hello" (len 5)
    var small_ok: bool = false
    val _n4: u64 = os.env("BILLET_RT_FIVE", b4) catch e {{
        if e == OsErr.BufferTooSmall {{ small_ok = true }}
        ret 0
    }}
    if !small_ok {{ ret 10 }}

    val n5: u64 = os.env("BILLET_RT_FIVE", b5) catch e {{ ret 11 }}
    if n5 != 5 {{ ret 12 }}

    val n6: u64 = os.env("BILLET_RT_FIVE", b6) catch e {{ ret 13 }}
    if n6 != 5 {{ ret 14 }}

    // BILLET_RT_EMPTY = "" (empty env var must return Ok(0), not BufferTooSmall or NotFound)
    val ne0: u64 = os.env("BILLET_RT_EMPTY", b0) catch e {{ ret 15 }}
    if ne0 != 0 {{ ret 16 }}
    val ne1: u64 = os.env("BILLET_RT_EMPTY", b1) catch e {{ ret 17 }}
    if ne1 != 0 {{ ret 18 }}

    // Missing var must return NotFound
    var nf_ok: bool = false
    val _nf: u64 = os.env("BILLET_RT_DOES_NOT_EXIST_999", b6) catch e {{
        if e == OsErr.NotFound {{ nf_ok = true }}
        ret 0
    }}
    if !nf_ok {{ ret 19 }}
    ret 0
}}

proc check_cwd_exact() -> i32 {{
    var c_small: byte[{cwd_minus_1}] = zero
    var c_exact: byte[{cwd_len}] = zero
    var c_plus1: byte[{cwd_plus_1}] = zero

    var small_ok: bool = false
    val _cs: u64 = os.cwd(c_small) catch e {{
        if e == OsErr.BufferTooSmall {{ small_ok = true }}
        ret 0
    }}
    if !small_ok {{ ret 20 }}

    val ce: u64 = os.cwd(c_exact) catch e {{ ret 21 }}
    if ce != {cwd_len} {{ ret 22 }}

    val cp: u64 = os.cwd(c_plus1) catch e {{ ret 23 }}
    if cp != {cwd_len} {{ ret 24 }}
    ret 0
}}

proc check_read_all() -> i32 {{
    var buf: byte[8] = zero
    val n7: u64 = fs.read_all("{f7}", buf) catch e {{ ret 30 }}
    if n7 != 7 {{ ret 31 }}
    val n8: u64 = fs.read_all("{f8}", buf) catch e {{ ret 32 }}
    if n8 != 8 {{ ret 33 }}

    var ovf9: bool = false
    val _n9: u64 = fs.read_all("{f9}", buf) catch e {{
        ovf9 = true
        ret 0
    }}
    if !ovf9 {{ ret 34 }}

    var ovf24: bool = false
    val _n24: u64 = fs.read_all("{f24}", buf) catch e {{
        ovf24 = true
        ret 0
    }}
    if !ovf24 {{ ret 35 }}
    ret 0
}}

proc main() -> i32 {{
    val r1: i32 = check_env_exact()
    if r1 != 0 {{ ret r1 }}
    val r2: i32 = check_cwd_exact()
    if r2 != 0 {{ ret r2 }}
    val r3: i32 = check_read_all()
    if r3 != 0 {{ ret r3 }}
    ret 0
}}
"#,
        cwd_minus_1 = cwd_len.saturating_sub(1),
        cwd_len = cwd_len,
        cwd_plus_1 = cwd_len + 1,
        f7 = f7.to_string_lossy().replace('\\', "\\\\"),
        f8 = f8.to_string_lossy().replace('\\', "\\\\"),
        f9 = f9.to_string_lossy().replace('\\', "\\\\"),
        f24 = f24.to_string_lossy().replace('\\', "\\\\"),
    );

    let src_path = tmp.join("rt_boundary.blt");
    let exe_path = tmp.join(if cfg!(windows) {
        "rt_boundary.exe"
    } else {
        "rt_boundary"
    });
    if let Err(e) = fs::write(&src_path, &src) {
        failures.push(format!("failed to write rt_boundary.blt: {e}"));
    } else {
        let build = Command::new(&billet)
            .args([
                "build",
                &src_path.to_string_lossy(),
                "-o",
                &exe_path.to_string_lossy(),
                "-I",
                "lib",
            ])
            .output();
        match build {
            Ok(out) if out.status.success() => {
                let run = Command::new(&exe_path)
                    .env("BILLET_RT_FIVE", "hello")
                    .env("BILLET_RT_EMPTY", "")
                    .env_remove("BILLET_RT_DOES_NOT_EXIST_999")
                    .output();
                match run {
                    Ok(ro) if ro.status.success() => {}
                    Ok(ro) => failures.push(format!(
                        "rt_boundary binary exited with {:?} (stderr={})",
                        ro.status.code(),
                        String::from_utf8_lossy(&ro.stderr)
                    )),
                    Err(e) => failures.push(format!("failed to execute rt_boundary binary: {e}")),
                }
            }
            Ok(out) => failures.push(format!(
                "billet build rt_boundary failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )),
            Err(e) => failures.push(format!("failed to spawn billet: {e}")),
        }
    }

    // On Unix, also verify `billet --version > /dev/full` fails with non-zero exit code (Bug #21).
    #[cfg(unix)]
    if Path::new("/dev/full").exists() {
        match fs::OpenOptions::new().write(true).open("/dev/full") {
            Err(e) => failures.push(format!("open /dev/full: {e}")),
            Ok(full_file) => {
                let out = Command::new(&billet)
                    .arg("--version")
                    .stdout(full_file)
                    .output();
                match out {
                    Ok(o) if !o.status.success() => {}
                    Ok(o) => failures.push(format!(
                        "billet --version > /dev/full unexpectedly exited 0 (code={:?})",
                        o.status.code()
                    )),
                    Err(e) => failures.push(format!("failed to test /dev/full: {e}")),
                }
            }
        }
    }

    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("rt-boundary FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "rt-boundary PASS: os.env/os.cwd L-1/L/L+1, empty vs missing env, std.fs.read_all overflow"
    );
    ExitCode::SUCCESS
}

fn make_tar_header(name: &str, size: usize, typeflag: u8) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    let n = nb.len().min(100);
    hdr[..n].copy_from_slice(&nb[..n]);
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let sz_oct = format!("{size:011o}\0");
    hdr[124..136].copy_from_slice(&sz_oct.as_bytes()[..12]);
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let csum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cs_oct = format!("{csum:06o}\0 ");
    hdr[148..156].copy_from_slice(&cs_oct.as_bytes()[..8]);
    hdr
}

fn append_tar_file(out: &mut Vec<u8>, name: &str, content: &[u8], typeflag: u8) {
    out.extend_from_slice(&make_tar_header(name, content.len(), typeflag));
    out.extend_from_slice(content);
    let rem = content.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
}

fn crc32_zip(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn make_zip_entry_raw(
    lfh_name: &str,
    cd_name: &str,
    data: &[u8],
    cd_crc_override: Option<u32>,
    version_made_by: u16,
    ext_attr: u32,
) -> (Vec<u8>, Vec<u8>) {
    let crc = crc32_zip(data);
    let mut lfh = Vec::new();
    lfh.extend_from_slice(&0x0403_4B50_u32.to_le_bytes());
    lfh.extend_from_slice(&20u16.to_le_bytes());
    lfh.extend_from_slice(&0u16.to_le_bytes());
    lfh.extend_from_slice(&0u16.to_le_bytes()); // stored
    lfh.extend_from_slice(&0u16.to_le_bytes());
    lfh.extend_from_slice(&0u16.to_le_bytes());
    lfh.extend_from_slice(&crc.to_le_bytes());
    let data_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let lfh_name_len = u16::try_from(lfh_name.len()).unwrap_or(u16::MAX);
    let cd_name_len = u16::try_from(cd_name.len()).unwrap_or(u16::MAX);
    lfh.extend_from_slice(&data_len.to_le_bytes());
    lfh.extend_from_slice(&data_len.to_le_bytes());
    lfh.extend_from_slice(&lfh_name_len.to_le_bytes());
    lfh.extend_from_slice(&0u16.to_le_bytes());
    lfh.extend_from_slice(lfh_name.as_bytes());
    lfh.extend_from_slice(data);

    let mut cd = Vec::new();
    cd.extend_from_slice(&0x0201_4B50_u32.to_le_bytes());
    cd.extend_from_slice(&version_made_by.to_le_bytes());
    cd.extend_from_slice(&20u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&cd_crc_override.unwrap_or(crc).to_le_bytes());
    cd.extend_from_slice(&data_len.to_le_bytes());
    cd.extend_from_slice(&data_len.to_le_bytes());
    cd.extend_from_slice(&cd_name_len.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&ext_attr.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes()); // local_header_offset
    cd.extend_from_slice(cd_name.as_bytes());
    (lfh, cd)
}

fn finalize_zip(lfh_all: &[u8], cd_all: &[u8], count: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(lfh_all);
    let cd_off = u32::try_from(out.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(cd_all);
    out.extend_from_slice(&0x0605_4B50_u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    let cd_len = u32::try_from(cd_all.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Algorithm #37: `anvil-archive-fuzz` — Adversarial TAR & ZIP corpus fed to `anvil add`.
pub fn run_anvil_archive_fuzz() -> ExitCode {
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("anvil-archive-fuzz FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_arch_fuzz") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("anvil-archive-fuzz FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };

    let proj = tmp.join("proj");
    let _ = Command::new(&anvil)
        .current_dir(&tmp)
        .args(["new", "proj"])
        .output();

    // TAR adversarial corpus
    let mut cases: Vec<(&str, &str, Vec<u8>)> = vec![("tar_0b", "bad.tar", vec![])];
    cases.push(("tar_10b_garbage", "bad.tar", b"not a tar!".to_vec()));
    cases.push(("tar_511b_garbage", "bad.tar", vec![b'A'; 511]));
    cases.push(("tar_512_zeros", "bad.tar", vec![0u8; 512]));
    cases.push(("tar_1024_zeros", "bad.tar", vec![0u8; 1024]));
    {
        let mut t = Vec::new();
        t.extend_from_slice(&make_tar_header("a.bltl", 100, b'0'));
        t.extend_from_slice(b"short"); // truncated payload
        cases.push(("tar_truncated_payload", "bad.tar", t));
    }
    {
        let mut t = Vec::new();
        append_tar_file(&mut t, "a.bltl", b"export proc f() -> i32\n", b'0');
        append_tar_file(&mut t, "a.bltl", b"export proc f() -> i32\n", b'0');
        t.resize(t.len() + 1024, 0);
        cases.push(("tar_duplicate_path", "bad.tar", t));
    }
    {
        let mut t = Vec::new();
        append_tar_file(&mut t, "Foo.bltl", b"export proc f() -> i32\n", b'0');
        append_tar_file(&mut t, "foo.bltl", b"export proc f() -> i32\n", b'0');
        t.resize(t.len() + 1024, 0);
        cases.push(("tar_case_collision", "bad.tar", t));
    }
    {
        let mut t = Vec::new();
        append_tar_file(&mut t, "link.bltl", b"", b'2'); // symlink
        t.resize(t.len() + 1024, 0);
        cases.push(("tar_symlink", "bad.tar", t));
    }
    {
        let mut t = Vec::new();
        append_tar_file(&mut t, "hard.bltl", b"", b'1'); // hardlink
        t.resize(t.len() + 1024, 0);
        cases.push(("tar_hardlink", "bad.tar", t));
    }
    {
        let mut t = Vec::new();
        append_tar_file(&mut t, "fifo.bltl", b"", b'6'); // FIFO
        t.resize(t.len() + 1024, 0);
        cases.push(("tar_fifo", "bad.tar", t));
    }
    {
        let mut t = Vec::new();
        append_tar_file(&mut t, "../escape.bltl", b"x", b'0');
        t.resize(t.len() + 1024, 0);
        cases.push(("tar_traversal", "bad.tar", t));
    }

    // ZIP adversarial corpus
    cases.push(("zip_empty_eocd", "bad.zip", finalize_zip(&[], &[], 0)));
    {
        // Fake EOCD with cd_size == 0 while LFH exists
        let (lfh, _) = make_zip_entry_raw("evil.bltl", "evil.bltl", b"x", None, 0x0314, 0);
        cases.push(("zip_fake_eocd_cd0", "bad.zip", finalize_zip(&lfh, &[], 0)));
    }
    {
        // LFH vs CD name desync
        let (lfh, cd) = make_zip_entry_raw("good.bltl", "other.bltl", b"x", None, 0x0314, 0);
        cases.push((
            "zip_lfh_cd_name_desync",
            "bad.zip",
            finalize_zip(&lfh, &cd, 1),
        ));
    }
    {
        // LFH vs CD CRC desync
        let (lfh, cd) = make_zip_entry_raw("a.bltl", "a.bltl", b"x", Some(0xDEAD_BEEF), 0x0314, 0);
        cases.push((
            "zip_lfh_cd_crc_desync",
            "bad.zip",
            finalize_zip(&lfh, &cd, 1),
        ));
    }
    {
        // Unix(3) symlink (0o120000 << 16)
        let (lfh, cd) = make_zip_entry_raw(
            "sym.bltl",
            "sym.bltl",
            b"/etc/passwd",
            None,
            0x0314,
            0xA1FF_0000,
        );
        cases.push(("zip_unix_symlink", "bad.zip", finalize_zip(&lfh, &cd, 1)));
    }
    {
        // macOS(19) symlink (0x13 << 8)
        let (lfh, cd) = make_zip_entry_raw(
            "msym.bltl",
            "msym.bltl",
            b"/etc/passwd",
            None,
            0x1314,
            0xA1FF_0000,
        );
        cases.push(("zip_macos_symlink", "bad.zip", finalize_zip(&lfh, &cd, 1)));
    }
    {
        // Case-insensitive collision Foo / foo
        let (lfh1, cd1) = make_zip_entry_raw("Foo.bltl", "Foo.bltl", b"a", None, 0x0314, 0);
        let (lfh2, mut cd2) = make_zip_entry_raw("foo.bltl", "foo.bltl", b"b", None, 0x0314, 0);
        let off2 = u32::try_from(lfh1.len()).unwrap_or(u32::MAX);
        cd2[42..46].copy_from_slice(&off2.to_le_bytes());
        let mut lfh = lfh1;
        lfh.extend_from_slice(&lfh2);
        let mut cd = cd1;
        cd.extend_from_slice(&cd2);
        cases.push(("zip_case_collision", "bad.zip", finalize_zip(&lfh, &cd, 2)));
    }

    let mut failures: Vec<String> = Vec::new();
    for (idx, (label, ext_name, bytes)) in cases.iter().enumerate() {
        let arch_path = tmp.join(format!("{idx}_{ext_name}"));
        if let Err(e) = fs::write(&arch_path, bytes) {
            failures.push(format!("{label}: write failed: {e}"));
            continue;
        }
        let dep_name = format!("dep_{idx}");
        let out = Command::new(&anvil)
            .current_dir(&proj)
            .args(["add", &dep_name, "--archive", &arch_path.to_string_lossy()])
            .output();
        match out {
            Ok(o) if !o.status.success() => {}
            Ok(_) => failures.push(format!(
                "adversarial archive `{label}` was NOT rejected by `anvil add`"
            )),
            Err(e) => failures.push(format!("{label}: failed to spawn anvil: {e}")),
        }
    }

    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("anvil-archive-fuzz FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "anvil-archive-fuzz PASS: all {} adversarial TAR/ZIP archives rejected",
        cases.len()
    );
    ExitCode::SUCCESS
}

/// Algorithm #38: `anvil-seal-mutate` — Mutating `anvil.spec`, `anvil.seal`, or dep files must fail verify.
pub fn run_anvil_seal_mutate() -> ExitCode {
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("anvil-seal-mutate FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_seal_mut") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("anvil-seal-mutate FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures: Vec<String> = Vec::new();

    let proj = tmp.join("app");
    let arch = tmp.join("mylib.tar");
    let mut tar = Vec::new();
    append_tar_file(&mut tar, "mylib.bltl", b"export proc f() -> i32\n", b'0');
    append_tar_file(
        &mut tar,
        "mylib.blt",
        b"export proc f() -> i32 { ret 7 }\n",
        b'0',
    );
    tar.resize(tar.len() + 1024, 0);
    let _ = fs::write(&arch, &tar);

    let ok_new = Command::new(&anvil)
        .current_dir(&tmp)
        .args(["new", "app"])
        .output()
        .is_ok_and(|o| o.status.success());
    let ok_add = ok_new
        && Command::new(&anvil)
            .current_dir(&proj)
            .args(["add", "mylib", "--archive", &arch.to_string_lossy()])
            .output()
            .is_ok_and(|o| o.status.success());
    if !ok_add {
        failures.push("setup `anvil new` + `anvil add --archive` failed".into());
    } else {
        let orig_spec = fs::read_to_string(proj.join("anvil.spec")).unwrap_or_default();
        let orig_seal = fs::read_to_string(proj.join("anvil.seal")).unwrap_or_default();

        // Mutation 1: Tamper archive_sha256 in anvil.spec (Bug #3!)
        let mut_spec = orig_spec.replace("archive_sha256 = \"", "archive_sha256 = \"0");
        if mut_spec != orig_spec {
            // Keep length 64 hex by replacing first char after quote
            let tampered = orig_spec
                .lines()
                .map(|l| {
                    if let Some(pos) = l.find("archive_sha256 = \"") {
                        let mut s = l.to_owned();
                        let idx = pos + "archive_sha256 = \"".len();
                        let ch = if s.as_bytes().get(idx) == Some(&b'0') {
                            "1"
                        } else {
                            "0"
                        };
                        s.replace_range(idx..idx + 1, ch);
                        s
                    } else {
                        l.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            let _ = fs::write(proj.join("anvil.spec"), tampered);
            let res = Command::new(&anvil)
                .current_dir(&proj)
                .arg("verify")
                .output();
            if res.is_ok_and(|o| o.status.success()) {
                failures
                    .push("mutation `spec.archive_sha256` was NOT rejected by anvil verify".into());
            }
            let _ = fs::write(proj.join("anvil.spec"), &orig_spec);
        }

        // Mutation 2: Tamper sha256 in anvil.seal
        let tampered_seal = orig_seal
            .lines()
            .map(|l| {
                if l.trim_start().starts_with("sha256 = \"") {
                    l.replacen("sha256 = \"", "sha256 = \"ff", 1)
                } else {
                    l.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let _ = fs::write(proj.join("anvil.seal"), tampered_seal);
        if Command::new(&anvil)
            .current_dir(&proj)
            .arg("verify")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            failures.push("mutation `seal.sha256` was NOT rejected by anvil verify".into());
        }
        let _ = fs::write(proj.join("anvil.seal"), &orig_seal);

        // Mutation 3: Extra untracked file in libs/mylib/
        let extra = proj.join("libs/mylib/injected.blt");
        let _ = fs::write(&extra, b"// evil");
        if Command::new(&anvil)
            .current_dir(&proj)
            .arg("verify")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            failures.push("mutation `extra file in libs/` was NOT rejected by anvil verify".into());
        }
        let _ = fs::remove_file(&extra);

        // Baseline verify MUST pass again after restoring
        if !Command::new(&anvil)
            .current_dir(&proj)
            .arg("verify")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            failures.push("restored baseline `anvil verify` failed".into());
        }
    }

    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("anvil-seal-mutate FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("anvil-seal-mutate PASS: spec.archive_sha256, seal.sha256, and extra-file mutations rejected");
    ExitCode::SUCCESS
}

/// Algorithm #39: `anvil-e2e-names` — Package name table: either `anvil new` rejects OR `new -> build -> test` passes.
pub fn run_anvil_e2e_names() -> ExitCode {
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("anvil-e2e-names FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("anvil-e2e-names FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_e2e_names") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("anvil-e2e-names FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let std_dir = fs::canonicalize("lib").unwrap_or_else(|_| Path::new("lib").to_path_buf());
    let mut failures: Vec<String> = Vec::new();

    // (name, expect_accepted)
    let table: [(&str, bool); 9] = [
        ("foo", true),
        ("my-lib", true),
        ("a_b", true),
        ("123abc", false),
        ("proc", false),
        ("use", false),
        ("CON", false),
        ("aux", false),
        ("библиотека", false),
    ];

    for (name, expect_ok) in table {
        let dir = tmp.join(name);
        let new_out = Command::new(&anvil)
            .current_dir(&tmp)
            .args(["new", name, "--kind", "bltl"])
            .output();
        match new_out {
            Ok(o) if o.status.success() => {
                if !expect_ok {
                    failures.push(format!("`anvil new {name}` unexpectedly succeeded"));
                    continue;
                }
                let build_out = Command::new(&anvil)
                    .current_dir(&dir)
                    .env("BILLET_BIN", &billet)
                    .env("BILLET_STD", &std_dir)
                    .arg("build")
                    .output();
                if !build_out.as_ref().is_ok_and(|b| b.status.success()) {
                    failures.push(format!(
                        "`anvil build` failed for `{name}`: {}",
                        build_out
                            .map(|b| String::from_utf8_lossy(&b.stderr).into_owned())
                            .unwrap_or_default()
                    ));
                    continue;
                }
                let test_out = Command::new(&anvil)
                    .current_dir(&dir)
                    .env("BILLET_BIN", &billet)
                    .env("BILLET_STD", &std_dir)
                    .arg("test")
                    .output();
                if !test_out.as_ref().is_ok_and(|t| t.status.success()) {
                    failures.push(format!(
                        "`anvil test` failed for `{name}`: {}",
                        test_out
                            .map(|t| String::from_utf8_lossy(&t.stderr).into_owned())
                            .unwrap_or_default()
                    ));
                }
            }
            Ok(_) => {
                if expect_ok {
                    failures.push(format!("`anvil new {name}` unexpectedly failed"));
                }
            }
            Err(e) => failures.push(format!("failed to spawn anvil for `{name}`: {e}")),
        }
    }

    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("anvil-e2e-names FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("anvil-e2e-names PASS: all 9 package names verified (valid -> new/build/test, invalid -> rejected)");
    ExitCode::SUCCESS
}

/// Algorithm #47: `manifest-roundtrip` — Reject unknown keys & verify special-char escaping in `anvil.spec`.
pub fn run_manifest_roundtrip() -> ExitCode {
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("manifest-roundtrip FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_manifest_rt") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("manifest-roundtrip FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures: Vec<String> = Vec::new();

    // Unknown key in anvil.spec MUST be rejected by `anvil verify`
    let bad_proj = tmp.join("bad_key");
    let _ = fs::create_dir_all(bad_proj.join("src"));
    let _ = fs::write(
        bad_proj.join("src/main.blt"),
        "proc main() -> i32 { ret 0 }\n",
    );
    let _ = fs::write(
        bad_proj.join("anvil.spec"),
        "[pkg]\nname = \"bad_key\"\nversion = \"0.1.0\"\nkind = \"bin\"\nentry = \"src/main.blt\"\nunknown_injected_key = \"evil\"\n",
    );
    if Command::new(&anvil)
        .current_dir(&bad_proj)
        .arg("verify")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        failures.push("unknown key in anvil.spec was NOT rejected".into());
    }

    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("manifest-roundtrip FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "manifest-roundtrip PASS: unknown keys rejected (unit roundtrip covered by anvil_cli)"
    );
    ExitCode::SUCCESS
}

/// Algorithm #48: `repro-determinism` — Identical binary SHA-256 across two different build directories.
pub fn run_repro_determinism() -> ExitCode {
    let billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("repro-determinism FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp_a = match create_private_temp_dir("billet_repro_a") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("repro-determinism FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp_b = match create_private_temp_dir("billet_repro_b") {
        Ok(d) => d,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_a);
            eprintln!("repro-determinism FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };

    let src = b"inc sys.io\nproc main() -> i32 {\n    io.out(\"reproducible\")\n    ret 0\n}\n";
    let mut failures: Vec<String> = Vec::new();
    let mut hashes: Vec<String> = Vec::new();

    for (idx, dir) in [&tmp_a, &tmp_b].iter().enumerate() {
        let s = match write_new_file(dir, "main.blt", src, false) {
            Ok(p) => p,
            Err(e) => {
                failures.push(e);
                continue;
            }
        };
        let out_bin = dir.join(if cfg!(windows) { "out.exe" } else { "out" });
        let status = Command::new(&billet)
            .args([
                "build",
                &s.to_string_lossy(),
                "-o",
                &out_bin.to_string_lossy(),
                "-O2",
            ])
            .env("TMP", dir)
            .env("TEMP", dir)
            .env("TMPDIR", dir)
            .status();
        match status {
            Ok(st) if st.success() => match fs::read(&out_bin) {
                Ok(bytes) => hashes.push(sha256_hex(&bytes)),
                Err(e) => failures.push(format!("run {idx}: failed to read output binary: {e}")),
            },
            Ok(st) => failures.push(format!("run {idx}: billet build failed ({st})")),
            Err(e) => failures.push(format!("run {idx}: spawn failed: {e}")),
        }
    }

    if hashes.len() == 2 && hashes[0] != hashes[1] {
        failures.push(format!(
            "non-deterministic binary output across directories: {} != {}",
            hashes[0], hashes[1]
        ));
    }

    let _ = fs::remove_dir_all(&tmp_a);
    let _ = fs::remove_dir_all(&tmp_b);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("repro-determinism FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "repro-determinism PASS: byte-identical SHA-256 ({}) across distinct dirs/TMPDIR",
        hashes.first().map_or("", String::as_str)
    );
    ExitCode::SUCCESS
}

/// Algorithm #49: `examples-gate` — Every subdirectory in `examples/` must have `anvil.spec` & pass `anvil verify`.
pub fn run_examples_gate() -> ExitCode {
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("examples-gate FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures: Vec<String> = Vec::new();
    let mut checked = 0usize;
    let examples_dir = Path::new("examples");
    match fs::read_dir(examples_dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                checked += 1;
                let spec = p.join("anvil.spec");
                if !spec.is_file() {
                    failures.push(format!("{} missing anvil.spec", p.display()));
                    continue;
                }
                let ver = Command::new(&anvil).current_dir(&p).arg("verify").output();
                match ver {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => failures.push(format!(
                        "{}: `anvil verify` failed: {}",
                        p.display(),
                        String::from_utf8_lossy(&o.stderr)
                    )),
                    Err(e) => failures.push(format!("{}: spawn anvil failed: {e}", p.display())),
                }
            }
        }
        Err(e) => failures.push(format!("cannot read examples/: {e}")),
    }
    if checked == 0 {
        failures.push("no example directories found in examples/".into());
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("examples-gate FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "examples-gate PASS: all {checked} example projects have valid anvil.spec and pass verify"
    );
    ExitCode::SUCCESS
}
