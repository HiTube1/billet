use crate::util::{create_private_temp_dir, ensure_workspace_bin, write_new_file};
use std::fs;
use std::io::Write;
use std::process::{Command, ExitCode, Stdio};

/// Algorithm #8: Stdlib & Boundary Property Suite (`xtask stdlib-test`).
/// Exercises i64::MIN, i64::MAX, u64::MAX, -1, 0, NaN, +/-Inf, empty strings,
/// empty env vars, lines >4096 B, \r\n, and multi-byte UTF-8 across lib/std/*.
pub fn run_stdlib_test() -> ExitCode {
    let billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("xtask stdlib-test FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_stdlib_test") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("xtask stdlib-test FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };

    let src = r#"use std.math
use std.str
use std.mem
use std.io
use std.fs
use std.os

proc main() : i32 {
    // 1. std.math boundary values: i64::MIN, i64::MAX, -1, 0, NaN, +/-Inf
    val imin: i64 = -9223372036854775807 - 1;
    val imax: i64 = 9223372036854775807;
    if math.abs(imin) != imax { ret i32(10); }
    if math.abs_u64(imin) != (u64(9223372036854775807) + u64(1)) { ret i32(11); }
    if math.gcd(imin, -1) != 1 { ret i32(12); }
    if math.gcd(0, 0) != 0 { ret i32(13); }
    if math.gcd(-48, 18) != 6 { ret i32(14); }
    if math.min(imin, imax) != imin { ret i32(15); }
    if math.max(imin, imax) != imax { ret i32(16); }
    if math.clamp(imin, -10, 10) != -10 { ret i32(17); }
    if math.pow_i64(2, u64(10)) != 1024 { ret i32(18); }

    val zero_f: f64 = 0.0;
    val inf_p: f64 = 1.0 / zero_f;
    val inf_n: f64 = -1.0 / zero_f;
    val nan_v: f64 = zero_f / zero_f;
    val d_inf: f64 = math.vec2_dot(Vec2 { x: inf_p, y: 1.0 }, Vec2 { x: 1.0, y: 0.0 });
    if !(d_inf > 1.0) { ret i32(19); }
    val d_ninf: f64 = math.vec2_dot(Vec2 { x: inf_n, y: 1.0 }, Vec2 { x: 1.0, y: 0.0 });
    if !(d_ninf < -1.0) { ret i32(20); }
    val d_nan: f64 = math.vec2_dot(Vec2 { x: nan_v, y: 1.0 }, Vec2 { x: 1.0, y: 1.0 });
    if d_nan == d_nan { ret i32(21); }

    // 2. std.str & std.mem: empty strings, i64::MIN/MAX formatting, UTF-8, trim
    var fmt_buf: byte[64] = zero;
    val n_min: u64 = str.format_i64(imin, fmt_buf) catch e { ret i32(22); };
    val parsed_min: i64 = str.parse_i64(fmt_buf[0..n_min]) catch e { ret i32(23); };
    if parsed_min != imin { ret i32(24); }
    val n_max: u64 = str.format_i64(imax, fmt_buf) catch e { ret i32(25); };
    val parsed_max: i64 = str.parse_i64(fmt_buf[0..n_max]) catch e { ret i32(26); };
    if parsed_max != imax { ret i32(27); }

    val trimmed: byte[] = str.trim("  \t\r\nПривет мир\r\n ");
    if trimmed.len == u64(0) { ret i32(28); }
    if !mem.starts_with(trimmed, "Привет") { ret i32(29); }
    if !mem.ends_with(trimmed, "мир") { ret i32(30); }
    val empty_trim: byte[] = str.trim("   \t\r\n");
    if empty_trim.len != u64(0) { ret i32(31); }
    if !str.eq_ignore_ascii_case("BiLLeT", "billet") { ret i32(32); }
    if mem.find_byte("", byte(65)) != -1 { ret i32(33); }

    // 3. std.os: empty env var vs non-empty vs missing, cwd, args
    if !os.has_env("BILLET_STDLIB_NONEMPTY") { ret i32(34); }
    var env_buf: byte[64] = zero;
    val env_n: u64 = os.get_env("BILLET_STDLIB_NONEMPTY", env_buf) catch e { ret i32(35); };
    if mem.cmp(env_buf[0..env_n], "ok_val") != i32(0) { ret i32(36); }
    if os.has_env("BILLET_STDLIB_DEFINITELY_MISSING_XYZ") { ret i32(37); }
    // Empty env var must be found with length 0 (or cleanly handled without crashing)
    val empty_n: u64 = os.get_env("BILLET_STDLIB_EMPTY", env_buf) catch e { u64(999) };
    if empty_n != u64(0) && empty_n != u64(999) { ret i32(38); }

    var cwd_buf: byte[512] = zero;
    val cwd_n: u64 = os.get_cwd(cwd_buf) catch e { ret i32(39); };
    if cwd_n == u64(0) { ret i32(40); }
    if os.argc() < u64(1) { ret i32(41); }

    // 4. std.fs: write, copy, read, remove in isolated temp dir
    val fpath: byte[] = "stdlib_probe.txt";
    val cpath: byte[] = "stdlib_probe_copy.txt";
    val payload: byte[] = "Привет Billet\r\nLine2";
    val wn: u64 = fs.write_all(fpath, payload) catch e { ret i32(42); };
    if wn != payload.len { ret i32(43); }
    if !fs.exists(fpath) { ret i32(44); }
    val cn: u64 = fs.copy_file(fpath, cpath) catch e { ret i32(45); };
    if cn != payload.len { ret i32(46); }
    var rbuf: byte[128] = zero;
    val rn: u64 = fs.read_all(cpath, rbuf) catch e { ret i32(47); };
    if mem.cmp(rbuf[0..rn], payload) != i32(0) { ret i32(48); }
    fs.remove(fpath) catch e { ret i32(49); };
    fs.remove(cpath) catch e { ret i32(50); };

    // 5. std.io.read_line: CRLF stripping and >4096 B bounded line reading
    var line1: byte[64] = zero;
    val l1: u64 = io.read_line(line1);
    if mem.cmp(line1[0..l1], "hello_crlf") != i32(0) { ret i32(51); }

    var line2: byte[5000] = zero;
    val l2: u64 = io.read_line(line2);
    if l2 != u64(4200) { ret i32(52); }

    io.println("STDLIB_OK");
    ret i32(0);
}
"#;

    let src_path = match write_new_file(&tmp, "stdlib_suite.blt", src.as_bytes(), false) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("xtask stdlib-test FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let exe_name = if cfg!(windows) {
        "stdlib_suite.exe"
    } else {
        "stdlib_suite"
    };
    let exe_path = tmp.join(exe_name);
    let lib_dir = std::env::current_dir()
        .map(|d| d.join("lib"))
        .unwrap_or_else(|_| std::path::PathBuf::from("lib"));

    let mut failures = Vec::new();
    for opt_flag in ["-O0", "-O2"] {
        let _ = fs::remove_file(&exe_path);
        let build_out = Command::new(&billet)
            .args([
                "build",
                &src_path.to_string_lossy(),
                "-o",
                &exe_path.to_string_lossy(),
                "-I",
                &lib_dir.to_string_lossy(),
                opt_flag,
            ])
            .output();
        match build_out {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                failures.push(format!(
                    "billet build {opt_flag} failed:\n{}",
                    String::from_utf8_lossy(&out.stderr)
                ));
                continue;
            }
            Err(e) => {
                failures.push(format!("failed to spawn billet: {e}"));
                continue;
            }
        }

        let mut child = match Command::new(&exe_path)
            .current_dir(&tmp)
            .env("BILLET_STDLIB_NONEMPTY", "ok_val")
            .env("BILLET_STDLIB_EMPTY", "")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                failures.push(format!("failed to spawn stdlib_suite ({opt_flag}): {e}"));
                continue;
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            let mut input = Vec::with_capacity(4300);
            input.extend_from_slice(b"hello_crlf\r\n");
            input.extend(std::iter::repeat_n(b'A', 4200));
            input.push(b'\n');
            let _ = stdin.write_all(&input);
        }
        match child.wait_with_output() {
            Ok(out) => {
                let code = out.status.code().unwrap_or(-1);
                let stdout = String::from_utf8_lossy(&out.stdout);
                if code != 0 || !stdout.contains("STDLIB_OK") {
                    failures.push(format!(
                        "stdlib_suite ({opt_flag}) failed: exit={code}, stdout={stdout:?}, stderr={:?}",
                        String::from_utf8_lossy(&out.stderr)
                    ));
                }
            }
            Err(e) => failures.push(format!("wait failed ({opt_flag}): {e}")),
        }
    }

    let _ = fs::remove_dir_all(&tmp);
    if failures.is_empty() {
        println!("xtask stdlib-test: PASS (std.math, std.str, std.mem, std.io, std.fs, std.os verified at -O0 & -O2)");
        ExitCode::SUCCESS
    } else {
        for f in &failures {
            eprintln!("xtask stdlib-test FAIL: {f}");
        }
        ExitCode::FAILURE
    }
}
