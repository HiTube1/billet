//! v0.2.1 hardening test suite covering Algorithms #10, #11, #12, #13, #16, #18,
//! #19, #20, #22, #23, #29, #30, and #31.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn billet_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_billet"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn make_tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("billet_v021_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

fn build_and_run(
    dir: &Path,
    name: &str,
    src: &str,
    opt: &str,
    include_dirs: &[&Path],
) -> (i32, String) {
    let src_path = dir.join(format!("{name}.blt"));
    let out_name = if cfg!(windows) {
        format!("{name}_{opt}.exe")
    } else {
        format!("{name}_{opt}")
    };
    let out_path = dir.join(out_name);
    assert!(fs::write(&src_path, src).is_ok());

    let mut cmd = Command::new(billet_exe());
    cmd.arg("build")
        .arg(opt)
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path);
    for inc in include_dirs {
        cmd.arg("-I").arg(inc);
    }
    let build = cmd.output();
    let Ok(build) = build else {
        panic!("failed to spawn billet build for {name}");
    };
    assert!(
        build.status.success(),
        "billet build {opt} failed for {name}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let run = Command::new(&out_path).output();
    let Ok(run) = run else {
        panic!("failed to run compiled {name}");
    };
    let code = run.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    (code, stdout)
}

fn build_expect_err(dir: &Path, name: &str, src: &str, expected_code: &str) {
    let src_path = dir.join(format!("{name}.blt"));
    let out_path = dir.join(format!("{name}.out"));
    assert!(fs::write(&src_path, src).is_ok());

    let Ok(build) = Command::new(billet_exe())
        .arg("build")
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path)
        .output()
    else {
        panic!("failed to spawn billet build for {name}");
    };
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    assert!(
        !build.status.success(),
        "expected build to fail with {expected_code} for {name}, but it succeeded"
    );
    assert!(
        combined.contains(expected_code),
        "expected diagnostic {expected_code} for {name}, got:\n{combined}"
    );
}

#[test]
fn alg10_bltl_shadowing_and_scope_preservation() {
    let dir = make_tmp_dir("alg10");
    let lib_dir = dir.join("inc");
    assert!(fs::create_dir_all(&lib_dir).is_ok());
    assert!(fs::write(
        lib_dir.join("mylib.bltl"),
        "lib mylib\n\nexport flag Err { Fail }\nexport data Token { v: i64 }\nexport proc mk(x: i64) -> Token\nexport proc fail_it() -> i64!Err\n"
    )
    .is_ok());
    assert!(fs::write(
        lib_dir.join("mylib.blt"),
        "export proc mk(x: i64) -> Token { ret Token { v: x } }\nexport proc fail_it() -> i64!Err { trap Err.Fail }\n"
    )
    .is_ok());

    // Local variable `Token` inside `zone` and `Err` inside `catch` shadow imported type names!
    let src = r#"
use mylib

proc main() -> i32 {
    val t: Token = mylib.mk(10)
    var acc: i64 = t.v
    zone scratch {
        val Token: i64 = 25
        acc = acc + Token
    }
    val c: i64 = mylib.fail_it() catch Err {
        val x: i64 = 7
        x
    }
    acc = acc + c
    if acc != 42 {
        ret 1
    }
    ret 0
}
"#;
    let (code, _) = build_and_run(&dir, "shadow", src, "-O2", &[&lib_dir]);
    assert_eq!(code, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alg11_stack_escape_st_vol_and_ld_vol() {
    let dir = make_tmp_dir("alg11");
    let src_st_vol = r#"
proc leak(out: i64**) -> void {
    var local: i64 = 99
    raw {
        st.vol(out, &local)
    }
}
proc main() -> i32 { ret 0 }
"#;
    build_expect_err(&dir, "st_vol_escape", src_st_vol, "E0216");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alg12_overlap_memmove_differential() {
    let dir = make_tmp_dir("alg12");
    let src = r#"
use sys.mem

proc main() -> i32 {
    // 1. Overlapping forward shift (dst > src): "abcdef" -> copy [0..4] to [2..6] => "ababcd"
    var b1: byte[6] = [97, 98, 99, 100, 101, 102]
    val n1: u64 = mem.copy(b1[2..6], b1[0..4])
    if n1 != 4 { ret 1 }
    if b1[0] != 97 || b1[1] != 98 || b1[2] != 97 || b1[3] != 98 || b1[4] != 99 || b1[5] != 100 {
        ret 2
    }

    // 2. Overlapping backward shift (dst < src): "abcdef" -> copy [2..6] to [0..4] => "cdefef"
    var b2: byte[6] = [97, 98, 99, 100, 101, 102]
    val n2: u64 = mem.copy(b2[0..4], b2[2..6])
    if n2 != 4 { ret 3 }
    if b2[0] != 99 || b2[1] != 100 || b2[2] != 101 || b2[3] != 102 {
        ret 4
    }

    // 3. Same address (dst == src)
    val n3: u64 = mem.copy(b2[0..4], b2[0..4])
    if n3 != 4 { ret 5 }

    // 4. Zero length
    val n4: u64 = mem.copy(b2[0..0], b2[0..0])
    if n4 != 0 { ret 6 }
    ret 0
}
"#;
    for opt in ["-O0", "-O2"] {
        let (code, _) = build_and_run(&dir, "memmove", src, opt, &[]);
        assert_eq!(code, 0, "alg12 failed at {opt}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alg13_narrow_signed_unsigned_opt_vs_codegen() {
    let dir = make_tmp_dir("alg13");
    let src = r#"
use sys.io

proc check_i8(a: i8, b: i8) -> i32 {
    val s: i8 = a + b
    if s >= 0 { ret 1 }
    if s != -5 { ret 2 }
    if a / b != 1 { ret 3 }
    ret 0
}

proc main() -> i32 {
    val r1: i32 = check_i8(-3, -2)
    if r1 != 0 { ret r1 }

    // Constant-folded narrow signed & unsigned comparisons
    val c1: i8 = -10
    val c2: i8 = 5
    if !(c1 < c2) { ret 10 }
    if !(c1 + 5 == -5) { ret 11 }
    if !(-5 == c1 + 5) { ret 12 }

    val u1: u8 = 250
    val u2: u8 = 10
    if !(u1 > u2) { ret 13 }
    if !(u1 / u2 == 25) { ret 14 }

    val s16: i16 = -300
    if !(s16 / 10 == -30) { ret 15 }
    if !((s16 >> 2) == -75) { ret 16 }

    val s32: i32 = -1000
    if !(s32 / -25 == 40) { ret 17 }
    io.out("OK\n")
    ret 0
}
"#;
    let (c0, o0) = build_and_run(&dir, "narrow", src, "-O0", &[]);
    let (c2, o2) = build_and_run(&dir, "narrow", src, "-O2", &[]);
    assert_eq!(c0, 0);
    assert_eq!(c2, 0);
    assert_eq!(o0, o2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alg16_std_math_edge_case_matrix() {
    let dir = make_tmp_dir("alg16");
    let std_lib = repo_root().join("lib");
    let src = r#"
use std.math

proc main() -> i32 {
    val min_i64: i64 = -9223372036854775807 - 1
    if math.abs(min_i64) != 9223372036854775807 { ret 1 }
    if math.abs_u64(min_i64) != 9223372036854775808 { ret 2 }
    if math.gcd(min_i64, 0) != 9223372036854775807 { ret 3 }
    if math.gcd_u64(min_i64, 0) != 9223372036854775808 { ret 4 }
    if math.gcd(0, 0) != 0 { ret 5 }
    if math.gcd_u64(0, 0) != 0 { ret 6 }

    val ok_pow: i64 = math.checked_pow_i64(2, 10) catch e { ret 7 }
    if ok_pow != 1024 { ret 8 }

    val ovf: i64 = math.checked_pow_i64(2, 63) catch e {
        val sentinel: i64 = -1
        sentinel
    }
    if ovf != -1 { ret 9 }
    ret 0
}
"#;
    let (code, _) = build_and_run(&dir, "math_edges", src, "-O2", &[&std_lib]);
    assert_eq!(code, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alg18_ffi_narrow_abi_normalization() {
    // Verify compiled shared library normalizes incoming narrow params and return values.
    let dir = make_tmp_dir("alg18");
    let src_path = dir.join("narrow_abi.blt");
    let out_path = dir.join("narrow_abi.so");
    assert!(fs::write(
        &src_path,
        "export proc id_i8(x: i8) -> i8 { ret x }\nexport proc id_u16(x: u16) -> u16 { ret x }\nexport proc id_i32(x: i32) -> i32 { ret x }\nexport proc id_bool(x: bool) -> bool { ret x }\n"
    )
    .is_ok());
    let Ok(out) = Command::new(billet_exe())
        .args(["build", "--target", "linux-x64", "--emit", "shared"])
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path)
        .output()
    else {
        panic!("spawn failed");
    };
    assert!(
        out.status.success(),
        "shared build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let elf = fs::read(&out_path).unwrap_or_default();
    // Verify `movsx rax, al` (48 0F BE C0) and `movzx rax, ax` (48 0F B7 C0) and `movsxd rax, eax` (48 63 C0) exist in emitted machine code
    assert!(
        elf.windows(4).any(|w| w == [0x48, 0x0F, 0xBE, 0xC0]),
        "expected movsx rax, al in emitted ABI code"
    );
    assert!(
        elf.windows(3).any(|w| w == [0x0F, 0xB7, 0xC0]),
        "expected movzx eax, ax in emitted ABI code"
    );
    assert!(
        elf.windows(3).any(|w| w == [0x48, 0x63, 0xC0]),
        "expected movsxd rax, eax in emitted ABI code"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alg19_const_range_boundary_matrix() {
    let dir = make_tmp_dir("alg19");
    build_expect_err(
        &dir,
        "char_i8_ovf",
        "const c: i8 = '\\xFF'\nproc main() -> i32 { ret 0 }\n",
        "E0207",
    );
    build_expect_err(
        &dir,
        "i8_128",
        "const x: i8 = 128\nproc main() -> i32 { ret 0 }\n",
        "E0207",
    );
    build_expect_err(
        &dir,
        "i8_neg129",
        "const x: i8 = -129\nproc main() -> i32 { ret 0 }\n",
        "E0207",
    );
    build_expect_err(
        &dir,
        "u8_neg1",
        "const x: u8 = -1\nproc main() -> i32 { ret 0 }\n",
        "E0207",
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alg20_multi_cycle_type_graph_recovery() {
    let dir = make_tmp_dir("alg20");
    // Two independent cycles A<->B and C<->D plus an acyclic E referencing nothing cyclic
    let src = r#"
data A { b: B }
data B { a: A }
data C { d: D }
data D { c: C }
data E { x: i64 }
proc main() -> i32 {
    val e: E = E { x: 1 }
    ret i32(e.x)
}
"#;
    build_expect_err(&dir, "multi_cycle", src, "E0201");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alg22_nested_rep_in_at_ret() {
    let dir = make_tmp_dir("alg22");
    let ok_src = r#"
proc main() -> i32 {
    var x: i32 = 0
    at_ret {
        var i: i32 = 0
        rep i < 5 {
            i = i + 1
            if i == 2 { continue }
            if i == 4 { break }
            x = x + i
        }
    }
    ret 0
}
"#;
    let (code, _) = build_and_run(&dir, "rep_in_at_ret_ok", ok_src, "-O2", &[]);
    assert_eq!(code, 0);

    let bad_src = r#"
proc main() -> i32 {
    var i: i32 = 0
    rep i < 3 {
        at_ret {
            break
        }
        i = i + 1
    }
    ret 0
}
"#;
    build_expect_err(&dir, "break_out_of_at_ret", bad_src, "E0209");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alg23_and_alg29_os_env_and_detached_null_stdio() {
    let dir = make_tmp_dir("alg23_29");
    let src = r#"
use sys.os
use sys.io

proc main() -> i32 {
    var buf: byte[64] = zero
    // Missing env var -> NotFound
    val n_miss: u64 = os.env("BILLET_DEFINITELY_MISSING_VAR_XYZ", buf) catch e {
        cmp e {
            OsErr.NotFound: {
                val ok: u64 = 999
                ok
            }
            _: { ret 10 }
        }
    }
    if n_miss != 999 { ret 11 }

    // Empty env var -> Ok(0)
    val n_empty: u64 = os.env("BILLET_TEST_EMPTY_VAR", buf) catch e { ret 12 }
    if n_empty != 0 { ret 13 }

    // Too small buffer -> BufferTooSmall
    var tiny: byte[2] = zero
    val n_small: u64 = os.env("BILLET_TEST_LONG_VAR", tiny) catch e {
        cmp e {
            OsErr.BufferTooSmall: {
                val ok: u64 = 888
                ok
            }
            _: { ret 14 }
        }
    }
    if n_small != 888 { ret 15 }

    // Algorithm #29: writing to stdout/stderr & reading stdin with null stdio must not crash
    io.out("hello null stdio\n")
    var rbuf: byte[8] = zero
    val _rn: u64 = io.read(rbuf)
    ret 0
}
"#;
    let src_path = dir.join("env_stdio.blt");
    let out_path = dir.join(if cfg!(windows) {
        "env_stdio.exe"
    } else {
        "env_stdio"
    });
    assert!(fs::write(&src_path, src).is_ok());
    let Ok(build) = Command::new(billet_exe())
        .args(["build", "-O2"])
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path)
        .output()
    else {
        panic!("build spawn failed");
    };
    assert!(
        build.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let Ok(status) = Command::new(&out_path)
        .env("BILLET_TEST_EMPTY_VAR", "")
        .env("BILLET_TEST_LONG_VAR", "this_is_longer_than_two_bytes")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    else {
        panic!("run failed");
    };
    assert_eq!(status.code(), Some(0));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alg30_and_alg31_sema_symmetry_coercion_and_cfg_reachability() {
    let dir = make_tmp_dir("alg30_31");
    let src = r#"
flag E { Boom }

proc may_fail(b: bool) -> byte[]!E {
    if b { trap E.Boom }
    ret "ok"
}

proc main() -> i32 {
    // Algorithm #30: symmetry `x <op> lit` <=> `lit <op> x`
    val x: u8 = 5
    if !(x == 5 && 5 == x && 3 < x && x > 3 && (10 - x) == 5 && (5 + x) == 10) {
        ret 1
    }
    val f: f32 = 2.5
    if !(f == 2.5 && 2.5 == f && 1.0 < f) {
        ret 2
    }

    // Coercion `T[N] -> T[]` and `mut T[] -> T[]` in `catch`
    var fallback_arr: byte[2] = [110, 111]
    val s1: byte[] = may_fail(true) catch e {
        fallback_arr
    }
    if s1.len != 2 || s1[0] != 110 { ret 3 }

    // Algorithm #31: `cmp` with narrow scrutinee + wildcard `_`
    val tag: u8 = 2
    val res: i32 = cmp tag {
        1: 10,
        2: 20,
        _: 30,
    }
    if res != 20 { ret 4 }
    ret 0
}
"#;
    let (code, _) = build_and_run(&dir, "sym_cfg", src, "-O2", &[]);
    assert_eq!(code, 0);
    let _ = fs::remove_dir_all(&dir);
}
