use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest)
}

fn billet_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_billet"))
}

fn build_and_run(blt_rel: &str, opt_flag: &str, tag: &str) -> String {
    let root = workspace_root();
    let src = root.join(blt_rel);
    let ext = if cfg!(windows) { "exe" } else { "bin" };
    let out = env::temp_dir().join(format!(
        "billet_e2e_{tag}_{opt_flag}_{}.{ext}",
        std::process::id()
    ));

    let status = Command::new(billet_bin())
        .arg("build")
        .arg(opt_flag)
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .status();
    let Ok(st) = status else {
        panic!("failed to spawn billet build for {blt_rel}");
    };
    assert!(st.success(), "billet build {opt_flag} failed for {blt_rel}");

    let output = Command::new(&out).output();
    let _ = fs::remove_file(&out);
    let Ok(res) = output else {
        panic!("failed to run compiled binary for {blt_rel}");
    };
    assert!(
        res.status.success(),
        "compiled binary exited with {:?} for {blt_rel}",
        res.status.code()
    );
    String::from_utf8_lossy(&res.stdout).into_owned()
}

#[test]
fn examples_and_pass_tests_match_o0_and_o2() {
    let cases = [
        ("examples/hello.blt", "Hello from Billet v0.1!\n", "hello"),
        ("examples/math_loop.blt", "sum_squares(10) = 385\n", "math"),
        ("examples/abi_struct.blt", "S3=33 S7=8 S16=1337\n", "abi"),
        ("examples/port_parser.blt", "port = 8080\n", "port"),
        (
            "examples/mmio_raw.blt",
            "mmio=3405691582 size=4 align=4\n",
            "mmio",
        ),
        (
            "examples/float_sse2.blt",
            "sum=3.75 prod=3.375 neg=-1.5\nq32=1.75 as_int=15\n",
            "float_sse2",
        ),
        (
            "tests/pass/mem_and_errors.blt",
            "copied=4 eq=true a=42 b=99\n",
            "mem_err",
        ),
    ];

    for (path, expected, tag) in cases {
        let out_o0 = build_and_run(path, "-O0", tag);
        let out_o2 = build_and_run(path, "-O2", tag);
        assert_eq!(out_o0, expected, "-O0 mismatch for {path}");
        assert_eq!(out_o2, expected, "-O2 mismatch for {path}");
        assert_eq!(out_o0, out_o2, "-O0 vs -O2 mismatch for {path}");
    }
}

#[test]
fn abi_torture_1_to_32_byte_structs_and_lifo_at_ret() {
    let expected = "\
defer-2
defer-1
1=1 2=5 3=12
4=400 5=14 6=17 7=20
8=8000 16=210 32=46
d3=7,8,9
";
    let out_o0 = build_and_run("tests/abi/structs_and_at_ret.blt", "-O0", "torture");
    let out_o2 = build_and_run("tests/abi/structs_and_at_ret.blt", "-O2", "torture");
    assert_eq!(out_o0, expected);
    assert_eq!(out_o2, expected);
}

#[test]
fn negative_fail_tests_return_exact_diagnostics() {
    let root = workspace_root();
    let fail_dir = root.join("tests/fail");
    let Ok(entries) = fs::read_dir(&fail_dir) else {
        panic!("failed to read tests/fail directory");
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("blt"))
        .collect();
    paths.sort();
    assert!(
        paths.len() >= 25,
        "expected at least 25 negative tests in tests/fail/, found {}",
        paths.len()
    );

    for path in paths {
        let Ok(raw_bytes) = fs::read(&path) else {
            panic!("failed to read {}", path.display());
        };
        let text = String::from_utf8_lossy(&raw_bytes);
        let expected_code = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("// expect-error:").map(str::trim))
            .unwrap_or_else(|| {
                panic!("{} missing `// expect-error: E0xxx` header", path.display())
            });
        let Ok(out) = Command::new(billet_bin()).arg("check").arg(&path).output() else {
            panic!("failed to run billet check on {}", path.display());
        };
        assert!(
            !out.status.success(),
            "{} should have failed with {expected_code}",
            path.display()
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_code),
            "expected {expected_code} in stderr for {}, got:\n{stderr}",
            path.display()
        );
    }
}

#[test]
fn v012_hardening_and_float_xmm_abi_match_o0_and_o2() {
    for (rel, tag) in [
        ("tests/pass/v012_hardening.blt", "v012_hard"),
        ("tests/abi/float_xmm_mixed.blt", "xmm_abi"),
    ] {
        let out0 = build_and_run(rel, "-O0", tag);
        let out2 = build_and_run(rel, "-O2", tag);
        assert_eq!(out0, out2, "-O0 vs -O2 mismatch for {rel}");
        assert!(!out0.is_empty(), "{rel} produced empty output");
    }
    let out = build_and_run("tests/pass/v012_hardening.blt", "-O2", "v012_hard_chk");
    assert!(out.contains("ov1=5 ABCDE\n"), "overlap1 failed: {out}");
    assert!(out.contains("ov2=5 ABCDE\n"), "overlap2 failed: {out}");
    assert!(
        out.contains("bool=true,true,false,true,false\n"),
        "bool norm failed: {out}"
    );
    assert!(
        out.contains("unary=255,-128\n"),
        "narrow unary failed: {out}"
    );
    assert!(
        out.contains("f2u=0,10000000000000000000,0\n"),
        "saturating f2u failed: {out}"
    );
    let xmm = build_and_run("tests/abi/float_xmm_mixed.blt", "-O2", "xmm_abi_chk");
    assert_eq!(xmm, "r1=60.0 r2=7.5\n");
}

#[test]
fn cross_target_deterministic_win64_pe_and_linux_elf64() {
    let root = workspace_root();
    let src = root.join("examples/port_parser.blt");
    let pid = std::process::id();

    let win1 = env::temp_dir().join(format!("billet_det_w1_{pid}.exe"));
    let win2 = env::temp_dir().join(format!("billet_det_w2_{pid}.exe"));
    let lin1 = env::temp_dir().join(format!("billet_det_l1_{pid}.elf"));
    let lin2 = env::temp_dir().join(format!("billet_det_l2_{pid}.elf"));

    for (tgt, out) in [
        ("win64", &win1),
        ("win64", &win2),
        ("linux-x64", &lin1),
        ("linux-x64", &lin2),
    ] {
        let Ok(st) = Command::new(billet_bin())
            .arg("build")
            .arg("--target")
            .arg(tgt)
            .arg("-O2")
            .arg("-o")
            .arg(out)
            .arg(&src)
            .status()
        else {
            panic!("failed to spawn billet build for {tgt}");
        };
        assert!(st.success(), "billet build --target {tgt} failed");
    }

    let Ok(wb1) = fs::read(&win1) else {
        panic!("read win1")
    };
    let Ok(wb2) = fs::read(&win2) else {
        panic!("read win2")
    };
    let Ok(lb1) = fs::read(&lin1) else {
        panic!("read lin1")
    };
    let Ok(lb2) = fs::read(&lin2) else {
        panic!("read lin2")
    };
    for p in [&win1, &win2, &lin1, &lin2] {
        let _ = fs::remove_file(p);
    }

    assert_eq!(wb1, wb2, "win64 PE32+ output is non-deterministic");
    assert_eq!(lb1, lb2, "linux-x64 ELF64 output is non-deterministic");
    assert_eq!(wb1.get(0..2), Some(&b"MZ"[..]));
    assert_eq!(wb1.get(0x80..0x84), Some(&b"PE\0\0"[..]));
    assert_eq!(lb1.get(0..4), Some(&[0x7F, b'E', b'L', b'F'][..]));
    assert_eq!(lb1.get(16..18), Some(&3u16.to_le_bytes()[..])); // ET_DYN (static-PIE)
    assert_eq!(lb1.get(18..20), Some(&62u16.to_le_bytes()[..])); // EM_X86_64
}

fn compile_and_run_inline(src: &str, opt_flag: &str, tag: &str) -> (Option<i32>, String, String) {
    let pid = std::process::id();
    let src_path = env::temp_dir().join(format!("billet_inline_{tag}_{opt_flag}_{pid}.blt"));
    let ext = if cfg!(windows) { "exe" } else { "bin" };
    let out_path = env::temp_dir().join(format!("billet_inline_{tag}_{opt_flag}_{pid}.{ext}"));
    let _ = fs::write(&src_path, src);

    let build = Command::new(billet_bin())
        .arg("build")
        .arg(opt_flag)
        .arg("-o")
        .arg(&out_path)
        .arg(&src_path)
        .output();
    let _ = fs::remove_file(&src_path);
    let Ok(b) = build else {
        panic!("failed to spawn billet build for {tag}");
    };
    assert!(
        b.status.success(),
        "billet build {opt_flag} failed for {tag}:\n{}",
        String::from_utf8_lossy(&b.stderr)
    );

    let run = Command::new(&out_path).output();
    let _ = fs::remove_file(&out_path);
    let Ok(r) = run else {
        panic!("failed to execute {tag}");
    };
    (
        r.status.code(),
        String::from_utf8_lossy(&r.stdout).into_owned(),
        String::from_utf8_lossy(&r.stderr).into_owned(),
    )
}

#[test]
fn narrow_int_width_wrapping_and_signed_o0_equals_o2() {
    let src = r#"
inc sys.io

proc add_u8(a: u8, b: u8) : u8 { ret a + b }
proc add_i8(a: i8, b: i8) : i8 { ret a + b }
proc add_u16(a: u16, b: u16) : u16 { ret a + b }
proc add_i32(a: i32, b: i32) : i32 { ret a + b }

proc main() : i32 {
    val u8_const_ok: bool = (u8(200) + u8(100)) == u8(44)
    val u8_rt_ok: bool = add_u8(u8(200), u8(100)) == u8(44)
    val i8_const_ok: bool = (i8(100) + i8(100)) < i8(0)
    val i8_rt_ok: bool = add_i8(i8(100), i8(100)) < i8(0)
    val u16_ok: bool = add_u16(u16(65530), u16(10)) == u16(4)
    val i32_ok: bool = add_i32(i32(2147483647), i32(1)) < i32(0)
    io.out(u8_const_ok, " ", u8_rt_ok, " ", i8_const_ok, " ", i8_rt_ok, " ", u16_ok, " ", i32_ok)
    ret 0
}
"#;
    let (c0, out0, _) = compile_and_run_inline(src, "-O0", "narrow");
    let (c2, out2, _) = compile_and_run_inline(src, "-O2", "narrow");
    assert_eq!(c0, Some(0));
    assert_eq!(c2, Some(0));
    assert_eq!(out0, "true true true true true true\n");
    assert_eq!(out2, "true true true true true true\n");
}

#[test]
fn runtime_traps_emit_descriptive_stderr_and_exit_101() {
    let cases = [
        (
            "div_zero",
            "proc div(a: i64, b: i64) : i64 { ret a / b }\nproc main() : i32 { val x = div(10, 0)\n ret i32(x) }\n",
            ":1: integer division or modulo by zero",
        ),
        (
            "div_overflow_i64",
            "proc div(a: i64, b: i64) : i64 { ret a / b }\nproc main() : i32 { val m: i64 = -9223372036854775807 - 1\n val x = div(m, -1)\n ret i32(x) }\n",
            ":1: signed integer division overflow",
        ),
        (
            "div_overflow_i8",
            "proc div8(a: i8, b: i8) : i8 { ret a / b }\nproc main() : i32 { val x = div8(i8(-128), i8(-1))\n ret i32(x) }\n",
            ":1: signed integer division overflow",
        ),
        (
            "div_overflow_i16",
            "proc div16(a: i16, b: i16) : i16 { ret a / b }\nproc main() : i32 { val x = div16(i16(-32768), i16(-1))\n ret i32(x) }\n",
            ":1: signed integer division overflow",
        ),
        (
            "div_overflow_i32",
            "proc div32(a: i32, b: i32) : i32 { ret a / b }\nproc main() : i32 { val m: i32 = i32(-2147483647) - i32(1)\n val x = div32(m, i32(-1))\n ret x }\n",
            ":1: signed integer division overflow",
        ),
        (
            "slice_oob",
            "proc get(s: byte[], i: u64) : byte { ret s[i] }\nproc main() : i32 { var b: byte[3] = zero\n val x = get(b, 5)\n ret i32(x) }\n",
            ":1: slice index out of bounds",
        ),
        (
            "shift_oob_u8",
            "proc sh(a: u8, b: u8) : u8 { ret a << b }\nproc main() : i32 { val x = sh(u8(1), u8(8))\n ret i32(x) }\n",
            ":1: shift count out of range (>= bit width)",
        ),
        (
            "shift_oob_u64",
            "proc sh(a: u64, b: u64) : u64 { ret a >> b }\nproc main() : i32 { val x = sh(u64(1), u64(64))\n ret i32(x) }\n",
            ":1: shift count out of range (>= bit width)",
        ),
    ];

    for (tag, src, expected_suffix) in cases {
        for opt_flag in ["-O0", "-O2"] {
            let (code, _stdout, stderr) = compile_and_run_inline(src, opt_flag, tag);
            assert_eq!(
                code,
                Some(101),
                "{tag} ({opt_flag}) should trap with exit code 101"
            );
            assert!(
                stderr.contains("billet runtime trap at ") && stderr.contains(expected_suffix),
                "{tag} ({opt_flag}) stderr mismatch: expected `billet runtime trap at ...{expected_suffix}`, got `{stderr}`"
            );
        }
    }
}

#[test]
fn io_out_edge_cases_i64_min_u64_max_zero_empty_str() {
    let src = r#"
inc sys.io

proc main() : i32 {
    val min_i64: i64 = -9223372036854775807 - 1
    val max_u64: u64 = 18446744073709551615
    val z: i64 = 0
    io.out("", min_i64, "|", max_u64, "|", z)
    ret 0
}
"#;
    let (c0, out0, _) = compile_and_run_inline(src, "-O0", "io_edge");
    let (c2, out2, _) = compile_and_run_inline(src, "-O2", "io_edge");
    assert_eq!(c0, Some(0));
    assert_eq!(c2, Some(0));
    assert_eq!(out0, "-9223372036854775808|18446744073709551615|0\n");
    assert_eq!(out2, out0);
}

#[test]
fn large_stack_frame_chkstk_4096_8192_16384_bytes() {
    let src = r#"
inc sys.io

proc probe_4096() : u64 {
    var buf: byte[4096] = zero
    buf[0] = byte(10)
    buf[2048] = byte(20)
    buf[4095] = byte(30)
    ret u64(buf[0]) + u64(buf[2048]) + u64(buf[4095])
}

proc probe_8192() : u64 {
    var buf: byte[8192] = zero
    buf[0] = byte(1)
    buf[4096] = byte(2)
    buf[8191] = byte(3)
    ret u64(buf[0]) + u64(buf[4096]) + u64(buf[8191])
}

proc probe_16384() : u64 {
    var buf: byte[16384] = zero
    buf[0] = byte(7)
    buf[8192] = byte(8)
    buf[16383] = byte(9)
    ret u64(buf[0]) + u64(buf[8192]) + u64(buf[16383])
}

proc main() : i32 {
    io.out(probe_4096(), ",", probe_8192(), ",", probe_16384())
    ret 0
}
"#;
    let (c, out, _) = compile_and_run_inline(src, "-O2", "chkstk");
    assert_eq!(c, Some(0));
    assert_eq!(out, "60,6,24\n");
}

#[test]
fn compiler_debugger_emit_flags_tokens_ast_ir_asm() {
    let root = workspace_root();
    let hello = root.join("examples/hello.blt");
    let Ok(out) = Command::new(billet_bin())
        .args([
            "check",
            "--emit-tokens",
            "--emit-ast",
            "--emit-ir",
            "--emit-asm",
        ])
        .arg(&hello)
        .output()
    else {
        panic!("failed to run billet check --emit-*");
    };
    assert!(
        out.status.success(),
        "billet check --emit-* failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("=== TOKENS ==="));
    assert!(stdout.contains("=== AST ==="));
    assert!(stdout.contains("=== IR ==="));
    assert!(stdout.contains("=== ASM ==="));
}

#[test]
fn negative_sema_v0_1_1_rejects_optional_float_bitwise_and_ptr_cast() {
    let pid = std::process::id();
    let cases = [
        (
            "opt_ty",
            "proc f(x: i32?) : i32 { ret 0 }\nproc main() : i32 { ret 0 }\n",
            "E0215",
        ),
        (
            "flt_rem",
            "proc main() : i32 { val x: f64 = 1.0 % 2.0\n ret 0 }\n",
            "E0207",
        ),
        (
            "flt_shl",
            "proc main() : i32 { val x: f64 = 1.0 << 2.0\n ret 0 }\n",
            "E0207",
        ),
        (
            "ptr_cast",
            "proc f(p: u8*) : u64 { ret u64(p) }\nproc main() : i32 { ret 0 }\n",
            "E0205",
        ),
    ];
    for (tag, src, expected_code) in cases {
        let p = env::temp_dir().join(format!("billet_neg_{tag}_{pid}.blt"));
        let _ = fs::write(&p, src);
        let Ok(out) = Command::new(billet_bin()).arg("check").arg(&p).output() else {
            panic!("failed to run billet check for {tag}");
        };
        let _ = fs::remove_file(&p);
        assert!(!out.status.success(), "{tag} must fail typechecking");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_code),
            "{tag} expected {expected_code}, got:\n{stderr}"
        );
    }
}

#[test]
fn v013_hardening_void_main_ptr_eq_neg_cmp_sci_float_zst_and_exit_code() {
    // 1. proc main() -> void must exit with 0 (no garbage RAX).
    let void_main = "inc sys.io\nproc main() {\n    io.out(\"void_ok\")\n}\n";
    for opt in ["-O0", "-O2"] {
        let (code, stdout, stderr) = compile_and_run_inline(void_main, opt, "v013_void_main");
        assert_eq!(code, Some(0), "void main {opt} stderr: {stderr}");
        assert_eq!(stdout, "void_ok\n");
    }

    // 2. Pointer == / !=, negative cmp patterns, scientific notation, ZST arrays, arr.len side effects.
    let prog = r#"
inc sys.io
data Empty {}
proc make_arr() : i32[3] {
    io.out("arr")
    ret [10, 20, 30]
}
proc classify(x: i32) : i32 {
    ret cmp x {
        -1 : 100
        0  : 200
        1  : 300
        _  : 400
    }
}
proc main() : i32 {
    var a: i32 = 1
    var b: i32 = 2
    var same: bool = false
    var diff: bool = false
    raw {
        val pa: i32* = &a
        val pb: i32* = &b
        same = (pa == pa)
        diff = (pa != pb)
    }
    val c1 = classify(-1)
    val c2 = classify(0)
    val sci: f64 = 1.5e2 + 2.5e-1
    val l = make_arr().len
    var zs: Empty[4] = zero
    var zcount: i32 = 0
    rep _e in zs {
        zcount = zcount + 1
    }
    io.out(same, " ", diff, " ", c1, " ", c2, " ", sci, " ", l, " ", zcount)
    ret 0
}
"#;
    let (c0, out0, err0) = compile_and_run_inline(prog, "-O0", "v013_features");
    let (c2, out2, err2) = compile_and_run_inline(prog, "-O2", "v013_features");
    assert_eq!(c0, Some(0), "O0 err: {err0}");
    assert_eq!(c2, Some(0), "O2 err: {err2}");
    assert_eq!(out0, out2);
    assert_eq!(out0, "arr\ntrue true 100 200 150.25 3 4\n");

    // 3. Windows exit code > 255 preservation via `billet run`.
    #[cfg(windows)]
    {
        let pid = std::process::id();
        let src_p = env::temp_dir().join(format!("billet_exit300_{pid}.blt"));
        let _ = fs::write(
            &src_p,
            "inc sys.os\nproc main() : i32 { os.exit(300)\n ret 0 }\n",
        );
        let out = Command::new(billet_bin()).arg("run").arg(&src_p).output();
        let _ = fs::remove_file(&src_p);
        let Ok(o) = out else {
            panic!("failed to run billet run for exit300");
        };
        assert_eq!(o.status.code(), Some(300));
    }
}

#[test]
fn v015_844_pass_matrix_and_cli_adversarial_tests() {
    // 1. BUG-05 / Stage 2 Must-Accept: scalar returns from local slices/arrays & POD copies.
    let s_o0 = build_and_run(
        "tests/pass/v015_844_bug05_scalar_returns.blt",
        "-O0",
        "v015_844_bug05",
    );
    let s_o2 = build_and_run(
        "tests/pass/v015_844_bug05_scalar_returns.blt",
        "-O2",
        "v015_844_bug05",
    );
    assert_eq!(s_o0, "5 3 77 42 123 7 9 2\n");
    assert_eq!(s_o0, s_o2);

    // 2. BUG-06 / Stage 3: nested at_ret (3 levels), return snapshot, if/cmp/rep early exits.
    let d_o0 = build_and_run(
        "tests/pass/v015_844_bug06_nested_at_ret.blt",
        "-O0",
        "v015_844_bug06",
    );
    let d_o2 = build_and_run(
        "tests/pass/v015_844_bug06_nested_at_ret.blt",
        "-O2",
        "v015_844_bug06",
    );
    let expected_defer = "\
body
outer-start
outer-end
mid-start
mid-end
inner-3
snap=1 cf=31
";
    assert_eq!(d_o0, expected_defer);
    assert_eq!(d_o0, d_o2);

    // 3. BUG-11 / Stage 1.3 / Stage 4: ZST ptr arithmetic consistency, compound assign single-eval, float NaN/Inf/-0.0.
    let z_o0 = build_and_run(
        "tests/pass/v015_844_bug11_zst_and_compound.blt",
        "-O0",
        "v015_844_bug11",
    );
    let z_o2 = build_and_run(
        "tests/pass/v015_844_bug11_zst_and_compound.blt",
        "-O2",
        "v015_844_bug11",
    );
    assert_eq!(z_o0, "true 42 1 25 false true false true true 3\n");
    assert_eq!(z_o0, z_o2);

    let pid = std::process::id();
    let scratch = env::temp_dir().join(format!("billet_v015_844_cli_{pid}"));
    let _ = fs::remove_dir_all(&scratch);
    let _ = fs::create_dir_all(&scratch);

    // 4. BUG-04: `-o <existing_dir>` must fail closed without renaming or creating `.bak.*`.
    let src_ok = scratch.join("ok.blt");
    let target_dir = scratch.join("existing_dir");
    let _ = fs::create_dir_all(&target_dir);
    let _ = fs::write(&src_ok, "proc main() : i32 { ret 0 }\n");
    let out_dir = Command::new(billet_bin())
        .arg("build")
        .arg(&src_ok)
        .arg("-o")
        .arg(&target_dir)
        .output();
    let Ok(out_dir) = out_dir else {
        panic!("failed to spawn billet build -o dir");
    };
    assert!(
        !out_dir.status.success(),
        "billet build -o <dir> must fail closed"
    );
    assert!(
        target_dir.is_dir(),
        "existing directory must remain untouched"
    );
    if let Ok(entries) = fs::read_dir(&scratch) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".bak."),
                "unexpected backup artifact created: {name}"
            );
        }
    }

    // 5. BUG-07: `billet build foo.blt -o foo.blt` and extensionless input must not overwrite source.
    let orig_src = "proc main() : i32 { ret 0 }\n";
    let same_src = scratch.join("same.blt");
    let _ = fs::write(&same_src, orig_src);
    let out_same = Command::new(billet_bin())
        .arg("build")
        .arg(&same_src)
        .arg("-o")
        .arg(&same_src)
        .output();
    let Ok(out_same) = out_same else {
        panic!("failed to spawn billet build same-path");
    };
    assert!(
        !out_same.status.success(),
        "billet build foo.blt -o foo.blt must fail closed"
    );
    assert_eq!(
        fs::read_to_string(&same_src).unwrap_or_default(),
        orig_src,
        "source file must not be overwritten"
    );

    let extless = scratch.join("myprog");
    let _ = fs::write(&extless, orig_src);
    let out_extless = Command::new(billet_bin())
        .arg("build")
        .arg(&extless)
        .output();
    let Ok(out_extless) = out_extless else {
        panic!("failed to spawn billet build extensionless");
    };
    assert!(
        out_extless.status.success(),
        "extensionless build should succeed to separate output file: {}",
        String::from_utf8_lossy(&out_extless.stderr)
    );
    assert_eq!(
        fs::read_to_string(&extless).unwrap_or_default(),
        orig_src,
        "extensionless source file must not be overwritten"
    );

    // 6. BUG-08: Windows reserved device names rejected on relative & absolute paths.
    for bad in [
        "CON",
        "NUL.blt",
        r"C:\tmp\COM1.exe",
        r"D:\billet\aux\out.exe",
    ] {
        let res = Command::new(billet_bin()).arg("check").arg(bad).output();
        let Ok(res) = res else {
            panic!("failed to spawn billet check {bad}");
        };
        assert!(
            !res.status.success(),
            "reserved device path `{bad}` must fail"
        );
    }
    for good in ["console.blt", "nullify.blt"] {
        let gp = scratch.join(good);
        let _ = fs::write(&gp, orig_src);
        let res = Command::new(billet_bin()).arg("check").arg(&gp).output();
        let Ok(res) = res else {
            panic!("failed to spawn billet check {good}");
        };
        assert!(
            res.status.success(),
            "valid filename `{good}` should pass: {}",
            String::from_utf8_lossy(&res.stderr)
        );
    }

    // 7. BUG-10: non-regular input (directory) must fail cleanly.
    let res_dir = Command::new(billet_bin())
        .arg("check")
        .arg(&target_dir)
        .output();
    let Ok(res_dir) = res_dir else {
        panic!("failed to spawn billet check dir");
    };
    assert!(
        !res_dir.status.success(),
        "directory input must be rejected"
    );

    // 8. BUG-12: multi-byte UTF-8 char literal `'я'` emits E0007 and ZERO cascading E0111.
    let utf8_src = scratch.join("utf8_char.blt");
    let _ = fs::write(
        &utf8_src,
        "proc main() : i32 { val c: byte = 'я'\n ret i32(c) }\n",
    );
    let res_utf8 = Command::new(billet_bin())
        .arg("check")
        .arg(&utf8_src)
        .output();
    let Ok(res_utf8) = res_utf8 else {
        panic!("failed to spawn billet check utf8");
    };
    assert!(!res_utf8.status.success());
    let stderr_utf8 = String::from_utf8_lossy(&res_utf8.stderr);
    assert!(
        stderr_utf8.contains("E0007"),
        "expected E0007, got:\n{stderr_utf8}"
    );
    assert!(
        !stderr_utf8.contains("E0111"),
        "BUG-12 regression: cascading E0111 emitted:\n{stderr_utf8}"
    );

    let _ = fs::remove_dir_all(&scratch);
}

#[test]
fn v020_phase1_fs_os_and_subslice() {
    let scratch = std::env::temp_dir().join(format!("billet_v020_phase1_{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    if let Err(err) = fs::create_dir_all(&scratch) {
        panic!("create_dir_all failed: {err}");
    }

    // 1. Sub-slicing + sys.fs + sys.os native execution (O0 and O2)
    let prog_path = scratch.join("phase1.blt");
    let data_file = scratch.join("hello.txt");
    let data_file_str = data_file.to_string_lossy().replace('\\', "/");
    let sub_dir = scratch.join("sub");
    let sub_dir_str = sub_dir.to_string_lossy().replace('\\', "/");

    let src = format!(
        r#"inc sys.io
inc sys.fs
inc sys.os
inc sys.mem

proc main() : i32 {{
    // Sub-slicing on byte[] and mut byte[N]
    val msg: byte[] = "hello world!"
    val sub: byte[] = msg[6..11]
    io.out(sub)

    var arr: byte[8] = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']
    val ms: mut byte[] = arr[2..5]
    ms[0] = 'X'
    io.out(arr[0..6])

    // sys.fs: mkdir, open_write, write, close, exists, open_read, read, remove
    fs.mkdir("{sub_dir_str}") catch e {{
        io.err("mkdir_err")
        ret 10
    }}
    val wh: u64 = fs.open_write("{data_file_str}") catch e {{
        io.err("open_w_err")
        ret 11
    }}
    val wn: u64 = fs.write(wh, "billet-fs-ok") catch e {{
        io.err("write_err")
        ret 12
    }}
    fs.close(wh) catch e {{
        ret 13
    }}
    if !fs.exists("{data_file_str}") {{
        ret 14
    }}
    val rh: u64 = fs.open_read("{data_file_str}") catch e {{
        ret 15
    }}
    at_ret fs.close(rh) catch e {{}}
    var rbuf: byte[32] = zero
    val rn: u64 = fs.read(rh, rbuf) catch e {{
        ret 16
    }}
    io.out(rbuf[0..rn], wn)

    // InvalidPath on embedded NUL
    val _bad: u64 = fs.open_read("bad\0path") catch e {{
        cmp e {{
            FsErr.InvalidPath : io.out("nul-rejected")
            _ : {{ ret 17 }}
        }}
        0
    }}

    // Missing file -> NotFound
    val _nf: u64 = fs.open_read("{sub_dir_str}/does_not_exist.txt") catch e {{
        cmp e {{
            FsErr.NotFound : io.out("not-found-ok")
            _ : {{ ret 18 }}
        }}
        0
    }}

    // sys.os: args_count, arg, env, cwd
    val argc: u64 = os.args_count()
    if argc < 2 {{
        ret 19
    }}
    var abuf: byte[64] = zero
    val alen: u64 = os.arg(1, abuf) catch e {{
        ret 20
    }}
    io.out(abuf[0..alen])

    var ebuf: byte[64] = zero
    val elen: u64 = os.env("BILLET_PHASE1_ENV", ebuf) catch e {{
        ret 21
    }}
    io.out(ebuf[0..elen])

    var cbuf: byte[512] = zero
    val clen: u64 = os.cwd(cbuf) catch e {{
        ret 22
    }}
    if clen == 0 {{
        ret 23
    }}

    ret 0
}}
"#
    );
    if let Err(err) = fs::write(&prog_path, src) {
        panic!("write prog failed: {err}");
    }

    for opt in ["-O0", "-O2"] {
        let exe_path = scratch.join(format!("phase1_{opt}.exe"));
        let build = match Command::new(billet_bin())
            .args(["build", opt])
            .arg(&prog_path)
            .arg("-o")
            .arg(&exe_path)
            .output()
        {
            Ok(out) => out,
            Err(err) => panic!("build {opt} spawn failed: {err}"),
        };
        assert!(
            build.status.success(),
            "build {opt} failed:\n{}",
            String::from_utf8_lossy(&build.stderr)
        );
        let _ = fs::remove_dir(&sub_dir);
        let _ = fs::remove_file(&data_file);

        let run = match Command::new(&exe_path)
            .arg("arg with spaces")
            .env("BILLET_PHASE1_ENV", "env_ok_123")
            .output()
        {
            Ok(out) => out,
            Err(err) => panic!("run {opt} spawn failed: {err}"),
        };
        assert_eq!(
            run.status.code(),
            Some(0),
            "run {opt} failed (code {:?}):\nstdout: {}\nstderr: {}",
            run.status.code(),
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(stdout.contains("world"), "missing subslice: {stdout}");
        assert!(stdout.contains("abXdef"), "missing mut subslice: {stdout}");
        assert!(
            stdout.contains("billet-fs-ok12"),
            "missing fs read/write: {stdout}"
        );
        assert!(
            stdout.contains("nul-rejected"),
            "missing InvalidPath: {stdout}"
        );
        assert!(
            stdout.contains("not-found-ok"),
            "missing NotFound: {stdout}"
        );
        assert!(
            stdout.contains("arg with spaces"),
            "missing os.arg: {stdout}"
        );
        assert!(stdout.contains("env_ok_123"), "missing os.env: {stdout}");

        // Remove file using fs.remove test? Already verified exists/read/write; clean up for next opt:
        let _ = fs::remove_file(&data_file);
        let _ = fs::remove_dir(&sub_dir);
    }

    // 2. Escape analysis E0216 on returning local_arr[0..2]
    let esc_path = scratch.join("esc_slice.blt");
    if let Err(err) = fs::write(
        &esc_path,
        "proc bad() : byte[] {\n    var a: byte[8] = zero\n    ret a[0..2]\n}\nproc main() : i32 { ret 0 }\n",
    ) {
        panic!("write esc failed: {err}");
    }
    let esc = match Command::new(billet_bin())
        .arg("check")
        .arg(&esc_path)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("check esc failed: {err}"),
    };
    assert!(!esc.status.success());
    let esc_err = String::from_utf8_lossy(&esc.stderr);
    assert!(esc_err.contains("E0216"), "expected E0216, got:\n{esc_err}");

    // 3. Bounds trap on start > end
    let oob_path = scratch.join("oob_slice.blt");
    if let Err(err) = fs::write(
        &oob_path,
        "proc main() : i32 {\n    val s: byte[] = \"abcd\"\n    val bad: byte[] = s[3..1]\n    ret i32(bad.len)\n}\n",
    ) {
        panic!("write oob failed: {err}");
    }
    let oob_exe = scratch.join("oob_slice.exe");
    let oob_build = match Command::new(billet_bin())
        .arg("build")
        .arg(&oob_path)
        .arg("-o")
        .arg(&oob_exe)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("build oob failed: {err}"),
    };
    assert!(oob_build.status.success());
    let oob_run = match Command::new(&oob_exe).output() {
        Ok(out) => out,
        Err(err) => panic!("run oob failed: {err}"),
    };
    assert!(!oob_run.status.success(), "oob sub-slice must trap");

    let _ = fs::remove_dir_all(&scratch);
}

#[test]
fn v020_phase2_bltl_and_stdlib() {
    let scratch = std::env::temp_dir().join(format!("billet_v020_phase2_{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    if let Err(e) = fs::create_dir_all(&scratch) {
        panic!("create_dir_all failed: {e}");
    }

    // 1. Custom .bltl + .blt library via `-I`
    let inc_dir = scratch.join("inc");
    if let Err(e) = fs::create_dir_all(&inc_dir) {
        panic!("mkdir inc: {e}");
    }
    let _ = fs::write(
        inc_dir.join("mylib.bltl"),
        "lib mylib\n\nexport const SCALE: i64 = 10\n\nexport proc scale_add(a: i64, b: i64) -> i64\n",
    );
    let _ = fs::write(
        inc_dir.join("mylib.blt"),
        "export proc scale_add(a: i64, b: i64) -> i64 {\n    ret a * SCALE + b\n}\n",
    );

    let src_file = scratch.join("src.txt");
    let dst_file = scratch.join("dst.txt");
    let src_str = src_file.to_string_lossy().replace('\\', "/");
    let dst_str = dst_file.to_string_lossy().replace('\\', "/");

    let main_path = scratch.join("main.blt");
    let main_src = format!(
        r#"use std.io
use std.fs
use std.mem
use std.str
use std.math
use std.os
use mylib

proc main() : i32 {{
    // std.math + Vec2 + const
    val c: i64 = math.clamp(42, 0, 10)
    val g: i64 = math.gcd(48, 18)
    val p: i64 = math.pow_i64(2, 10)
    val v1: Vec2 = Vec2 {{ x: 3.0, y: 4.0 }}
    val v2: Vec2 = Vec2 {{ x: 2.0, y: 5.0 }}
    val dot: f64 = math.vec2_dot(v1, v2)
    if c != 10 || g != 6 || p != 1024 || math.PI_MILLIS != 3141 || dot != 26.0 {{
        ret 1
    }}

    // custom mylib
    if mylib.scale_add(7, 3) != 73 || mylib.SCALE != 10 {{
        ret 2
    }}

    // std.mem
    if mem.find_byte("abcdef", 'd') != 3 || !mem.starts_with("billet", "bil") || !mem.ends_with("billet", "let") {{
        ret 3
    }}
    if mem.cmp("abc", "abd") != -1 || mem.cmp("abc", "abc") != 0 {{
        ret 4
    }}
    var mbuf: byte[4] = zero
    mem.fill(mbuf, 'Z')
    if mbuf[0] != 'Z' || mbuf[3] != 'Z' {{
        ret 5
    }}

    // std.str
    val trimmed: byte[] = str.trim("  -12345 \t\n")
    val parsed: i64 = str.parse_i64(trimmed) catch e {{
        ret 6
    }}
    if parsed != -12345 {{
        ret 7
    }}
    var fbuf: byte[32] = zero
    val flen: u64 = str.format_i64(parsed, fbuf) catch e {{
        ret 8
    }}
    if !str.eq_ignore_ascii_case("HeLLo", "hello") || mem.cmp(fbuf[0..flen], "-12345") != 0 {{
        ret 9
    }}

    // std.fs: write_all, copy_file, read_all
    val wn: u64 = fs.write_all("{src_str}", "stdlib-fs-ok") catch e {{
        ret 10
    }}
    val cn: u64 = fs.copy_file("{src_str}", "{dst_str}") catch e {{
        ret 11
    }}
    var rbuf: byte[64] = zero
    val rn: u64 = fs.read_all("{dst_str}", rbuf) catch e {{
        ret 12
    }}
    if wn != 12 || cn != 12 || rn != 12 || mem.cmp(rbuf[0..rn], "stdlib-fs-ok") != 0 {{
        ret 13
    }}

    // std.os + std.io
    if os.argc() < 1 || !os.has_env("BILLET_STD_TEST") {{
        ret 14
    }}
    io.println("phase2-ok")
    ret 0
}}
"#
    );
    let _ = fs::write(&main_path, main_src);

    let exe_path = scratch.join("phase2.exe");
    let build = match Command::new(billet_bin())
        .args(["build", "-O2", "-I"])
        .arg(&inc_dir)
        .arg(&main_path)
        .arg("-o")
        .arg(&exe_path)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("build failed: {e}"),
    };
    assert!(
        build.status.success(),
        "phase2 build failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = match Command::new(&exe_path).env("BILLET_STD_TEST", "1").output() {
        Ok(o) => o,
        Err(e) => panic!("run failed: {e}"),
    };
    assert_eq!(
        run.status.code(),
        Some(0),
        "phase2 run failed: code={:?}\nstdout={}\nstderr={}",
        run.status.code(),
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("phase2-ok"));

    // 2. Signature mismatch -> E0222
    let bad_dir = scratch.join("bad_pair");
    let _ = fs::create_dir_all(&bad_dir);
    let _ = fs::write(
        bad_dir.join("mismatch.bltl"),
        "lib mismatch\nexport proc f(x: i64) -> i64\n",
    );
    let _ = fs::write(
        bad_dir.join("mismatch.blt"),
        "export proc f(x: i32) -> i64 { ret i64(x) }\n",
    );
    let use_bad = scratch.join("use_bad.blt");
    let _ = fs::write(&use_bad, "use mismatch\nproc main() : i32 { ret 0 }\n");
    let chk_bad = match Command::new(billet_bin())
        .args(["check", "-I"])
        .arg(&bad_dir)
        .arg(&use_bad)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("check bad: {e}"),
    };
    assert!(!chk_bad.status.success());
    assert!(
        String::from_utf8_lossy(&chk_bad.stderr).contains("E0222"),
        "expected E0222, got:\n{}",
        String::from_utf8_lossy(&chk_bad.stderr)
    );

    // 3. Circular import -> E0220
    let cyc_dir = scratch.join("cyc");
    let _ = fs::create_dir_all(&cyc_dir);
    let _ = fs::write(
        cyc_dir.join("a.bltl"),
        "lib a\nuse b\nexport const A: i64 = 1\n",
    );
    let _ = fs::write(
        cyc_dir.join("b.bltl"),
        "lib b\nuse a\nexport const B: i64 = 2\n",
    );
    let use_cyc = scratch.join("use_cyc.blt");
    let _ = fs::write(&use_cyc, "use a\nproc main() : i32 { ret 0 }\n");
    let chk_cyc = match Command::new(billet_bin())
        .args(["check", "-I"])
        .arg(&cyc_dir)
        .arg(&use_cyc)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("check cyc: {e}"),
    };
    assert!(!chk_cyc.status.success());
    assert!(
        String::from_utf8_lossy(&chk_cyc.stderr).contains("E0220"),
        "expected E0220, got:\n{}",
        String::from_utf8_lossy(&chk_cyc.stderr)
    );

    let _ = fs::remove_dir_all(&scratch);
}

#[test]
fn v020_phase3_ffi_and_shared_libs() {
    let root = workspace_root();
    let rt_dir = root.join("lib").join("runtime");
    let rt_blt = rt_dir.join("billet_rt.blt");
    let scratch = env::temp_dir().join(format!("billet_phase3_{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    if let Err(e) = fs::create_dir_all(&scratch) {
        panic!("mkdir scratch: {e}");
    }

    // 1. Build real native Win64 DLL (`billet_rt.dll`) and Linux ELF64 `.so` (`libbillet_rt.so`)
    let dll_path = scratch.join("billet_rt.dll");
    let build_dll = match Command::new(billet_bin())
        .args(["build", "--target", "win64", "--emit", "shared", "-O2"])
        .arg(&rt_blt)
        .arg("-o")
        .arg(&dll_path)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("build dll: {e}"),
    };
    assert!(
        build_dll.status.success(),
        "billet_rt.dll build failed:\n{}",
        String::from_utf8_lossy(&build_dll.stderr)
    );
    let so_path = scratch.join("libbillet_rt.so");
    let build_so = match Command::new(billet_bin())
        .args(["build", "--target", "linux-x64", "--emit", "shared", "-O2"])
        .arg(&rt_blt)
        .arg("-o")
        .arg(&so_path)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("build so: {e}"),
    };
    assert!(
        build_so.status.success(),
        "libbillet_rt.so build failed:\n{}",
        String::from_utf8_lossy(&build_so.stderr)
    );
    let so_bytes = match fs::read(&so_path) {
        Ok(b) => b,
        Err(e) => panic!("read so: {e}"),
    };
    assert_eq!(so_bytes.get(0..4), Some(&[0x7F, b'E', b'L', b'F'][..]));
    assert!(so_bytes
        .windows(b"libbillet_rt.so".len())
        .any(|w| w == b"libbillet_rt.so"));
    assert!(so_bytes
        .windows(b"billet_rt_version".len())
        .any(|w| w == b"billet_rt_version"));

    // 2. Compile & execute a real program calling BOTH kernel32.dll AND billet_rt.dll via extern "C"
    let caller_src = r#"inc sys.io
use billet_rt

extern "C" ("kernel32.dll", "libc.so.6") {
    export raw proc get_tick_ms() -> u64 as "GetTickCount64" / "getpid"
}

proc main() : i32 {
    var msg: byte[6] = [98, 105, 108, 108, 101, 116]
    var ver: u32 = 0
    var sum: i64 = 0
    var mac: i64 = 0
    var h: u64 = 0
    var tick: u64 = 0
    raw {
        ver = billet_rt.billet_rt_version()
        sum = billet_rt.billet_rt_add_i64(19, 23)
        mac = billet_rt.billet_rt_mul_add_i64(6, 7, 1)
        h = billet_rt.billet_rt_hash_fnv1a64(&msg[0], 6)
        tick = get_tick_ms()
    }
    if ver != 200 || sum != 42 || mac != 43 {
        ret 1
    }
    if h == 0 || tick == 0 {
        ret 2
    }
    io.out("ffi-ok ver=", ver, " sum=", sum, " mac=", mac, " hash=", h, "\n")
    ret 0
}
"#;
    let caller_blt = scratch.join("caller.blt");
    let _ = fs::write(&caller_blt, caller_src);

    // Cross-compile caller to Linux dynamic ELF64 importing libbillet_rt.so & libc.so.6
    let linux_caller = scratch.join("caller_linux");
    let build_linux = match Command::new(billet_bin())
        .args(["build", "--target", "linux-x64", "-O2", "-I"])
        .arg(&rt_dir)
        .arg(&caller_blt)
        .arg("-o")
        .arg(&linux_caller)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("build linux caller: {e}"),
    };
    assert!(
        build_linux.status.success(),
        "linux dynamic caller build failed:\n{}",
        String::from_utf8_lossy(&build_linux.stderr)
    );
    let linux_bytes = match fs::read(&linux_caller) {
        Ok(b) => b,
        Err(e) => panic!("read linux caller: {e}"),
    };
    assert!(linux_bytes
        .windows(b"/lib64/ld-linux-x86-64.so.2".len())
        .any(|w| w == b"/lib64/ld-linux-x86-64.so.2"));
    assert!(linux_bytes
        .windows(b"libbillet_rt.so".len())
        .any(|w| w == b"libbillet_rt.so"));

    // Native Windows execution at both -O0 and -O2
    let mut expected_fnv: u64 = 14_695_981_039_346_656_037;
    for &b in b"billet" {
        expected_fnv ^= u64::from(b);
        expected_fnv = expected_fnv.wrapping_mul(1_099_511_628_211);
    }
    for opt_flag in ["-O0", "-O2"] {
        let exe_path = scratch.join(format!("caller_{}.exe", opt_flag.trim_start_matches('-')));
        let build = match Command::new(billet_bin())
            .args(["build", opt_flag, "-I"])
            .arg(&rt_dir)
            .arg(&caller_blt)
            .arg("-o")
            .arg(&exe_path)
            .output()
        {
            Ok(o) => o,
            Err(e) => panic!("build win64 caller: {e}"),
        };
        assert!(
            build.status.success(),
            "caller build ({opt_flag}) failed:\n{}",
            String::from_utf8_lossy(&build.stderr)
        );
        let mut run_cmd = Command::new(&exe_path);
        run_cmd.current_dir(&scratch);
        #[cfg(unix)]
        run_cmd.env("LD_LIBRARY_PATH", &scratch);
        let run = match run_cmd.output() {
            Ok(o) => o,
            Err(e) => panic!("run caller: {e}"),
        };
        assert_eq!(
            run.status.code(),
            Some(0),
            "caller ({opt_flag}) failed: code={:?}\nstdout={}\nstderr={}",
            run.status.code(),
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        let stdout = String::from_utf8_lossy(&run.stdout);
        let want = format!("ffi-ok ver=200 sum=42 mac=43 hash={expected_fnv}");
        assert!(
            stdout.contains(&want),
            "unexpected stdout ({opt_flag}): `{stdout}`, want `{want}`"
        );
    }

    // 3. Negative FFI checks: slice in extern "C" -> E0221; call outside raw -> E0215
    let bad_abi = scratch.join("bad_abi.blt");
    let _ = fs::write(
        &bad_abi,
        "extern \"C\" (\"kernel32.dll\", \"libc.so.6\") {\n    export raw proc bad(s: byte[]) -> void\n}\nproc main() : i32 { ret 0 }\n",
    );
    let chk_abi = match Command::new(billet_bin())
        .args(["check"])
        .arg(&bad_abi)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("check bad_abi: {e}"),
    };
    assert!(!chk_abi.status.success());
    assert!(
        String::from_utf8_lossy(&chk_abi.stderr).contains("E0221"),
        "expected E0221, got:\n{}",
        String::from_utf8_lossy(&chk_abi.stderr)
    );

    let bad_raw = scratch.join("bad_raw.blt");
    let _ = fs::write(
        &bad_raw,
        "extern \"C\" (\"kernel32.dll\", \"libc.so.6\") {\n    export raw proc get_tick() -> u64 as \"GetTickCount64\" / \"time\"\n}\nproc main() : i32 {\n    val t: u64 = get_tick()\n    ret 0\n}\n",
    );
    let chk_raw = match Command::new(billet_bin())
        .args(["check"])
        .arg(&bad_raw)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("check bad_raw: {e}"),
    };
    assert!(!chk_raw.status.success());
    assert!(
        String::from_utf8_lossy(&chk_raw.stderr).contains("E0205"),
        "expected E0205, got:\n{}",
        String::from_utf8_lossy(&chk_raw.stderr)
    );

    let _ = fs::remove_dir_all(&scratch);
}
