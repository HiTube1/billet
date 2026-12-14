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
        let Ok(text) = fs::read_to_string(&path) else {
            panic!("failed to read {}", path.display());
        };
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
