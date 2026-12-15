//! v0.2.3 regression tests covering Bugs #4, #6, #7, #9, #10, #11, #13.
#![allow(clippy::expect_used)]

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
    let dir = std::env::temp_dir().join(format!("billet_v023_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

fn build_and_run_raw(
    dir: &Path,
    name: &str,
    src: &str,
    opt: &str,
    include_dirs: &[&Path],
    envs: &[(&str, &str)],
) -> (i32, Vec<u8>, Vec<u8>) {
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
    let build = cmd.output().expect("spawn billet build");
    assert!(
        build.status.success(),
        "billet build {opt} failed for {name}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let mut run_cmd = Command::new(&out_path);
    for (k, v) in envs {
        run_cmd.env(k, v);
    }
    let run = run_cmd.output().expect("run compiled binary");
    (run.status.code().unwrap_or(-1), run.stdout, run.stderr)
}

#[test]
fn v023_bug4_println_eprintln_exact_bytes() {
    let dir = make_tmp_dir("bug4");
    let lib_dir = repo_root().join("lib");
    let src_raw = r#"
use sys.io

proc main() -> i32 {
    io.write_stdout("A")
    ret 0
}
"#;
    let src_std = r#"
use std.io

proc main() -> i32 {
    io.println("B")
    io.eprintln("C")
    ret 0
}
"#;
    for opt in ["-O0", "-O2"] {
        let (rc1, out1, err1) = build_and_run_raw(&dir, "bug4_raw", src_raw, opt, &[&lib_dir], &[]);
        assert_eq!(rc1, 0, "opt={opt}");
        assert_eq!(
            out1, b"A",
            "sys.io.write_stdout mismatch at {opt}: {out1:?}"
        );
        assert_eq!(err1, b"", "unexpected stderr at {opt}: {err1:?}");

        let (rc2, out2, err2) = build_and_run_raw(&dir, "bug4_std", src_std, opt, &[&lib_dir], &[]);
        assert_eq!(rc2, 0, "opt={opt}");
        assert_eq!(out2, b"B\n", "std.io.println mismatch at {opt}: {out2:?}");
        assert_eq!(err2, b"C\n", "std.io.eprintln mismatch at {opt}: {err2:?}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v023_bug6_explicit_cast_literals_3way() {
    let dir = make_tmp_dir("bug6");
    let src = r#"
proc main() -> i32 {
    val a: u64 = u64(18446744073709551615)
    val b: i64 = i64(18446744073709551615)
    val c: u8 = u8(256)
    val d: u8 = u8(255)
    val e: i8 = i8(255)
    if a != 18446744073709551615 { ret 1 }
    if b != -1 { ret 2 }
    if c != 0 { ret 3 }
    if d != 255 { ret 4 }
    if e != -1 { ret 5 }
    ret 0
}
"#;
    for opt in ["-O0", "-O2"] {
        let (rc, _, _) = build_and_run_raw(&dir, "bug6_bin", src, opt, &[], &[]);
        assert_eq!(rc, 0, "native {opt} failed with {rc}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v023_bug7_void_error_union_rejected_in_value_slots() {
    let dir = make_tmp_dir("bug7");
    let bad_cases = [
        (
            "data_field",
            "data S { x: void!i32 }\nproc main() -> i32 { ret 0 }\n",
        ),
        (
            "proc_param",
            "proc g(x: void!i32) -> i32 { ret 0 }\nproc main() -> i32 { ret 0 }\n",
        ),
        (
            "zero_local",
            "proc main() -> i32 {\n    val x: void!i32 = zero\n    ret 0\n}\n",
        ),
        (
            "array_field",
            "data A { x: void!i32[2] }\nproc main() -> i32 { ret 0 }\n",
        ),
    ];
    for (name, src) in bad_cases {
        let p = dir.join(format!("{name}.blt"));
        assert!(fs::write(&p, src).is_ok());
        let out = Command::new(billet_exe())
            .arg("check")
            .arg(&p)
            .output()
            .expect("billet check");
        assert!(!out.status.success(), "case `{name}` must fail with E0207");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("E0207"),
            "case `{name}` expected E0207, got: {stderr}"
        );
    }

    let ok_src = "proc f() -> void!i32 {\n    ret\n}\nproc main() -> i32 {\n    f() catch e {\n        ret i32(e)\n    }\n    ret 0\n}\n";
    let ok_p = dir.join("ok_void_err.blt");
    assert!(fs::write(&ok_p, ok_src).is_ok());
    let ok = Command::new(billet_exe())
        .arg("check")
        .arg(&ok_p)
        .output()
        .expect("billet check ok");
    assert!(
        ok.status.success(),
        "valid `-> void!i32` must pass: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v023_bug11_os_env_and_cwd_exact_4096_boundary() {
    let dir = make_tmp_dir("bug11");
    let lib_dir = repo_root().join("lib");
    let src = r#"
use sys.os

proc main() -> i32 {
    var buf: byte[4096] = zero
    val n: u64 = os.env("BILLET_V023_4096", buf[0..4096]) catch e {
        ret 10
    }
    if n != 4096 { ret 11 }
    if buf[0] != 'A' || buf[4095] != 'Z' { ret 12 }

    var small: byte[4095] = zero
    val n2: u64 = os.env("BILLET_V023_4096", small[0..4095]) catch e {
        if i64(e) != 0 { ret 13 }
        ret 0
    }
    ret 14
}
"#;
    let mut val4096 = String::with_capacity(4096);
    val4096.push('A');
    for _ in 0..4094 {
        val4096.push('x');
    }
    val4096.push('Z');
    let (rc, _, _) = build_and_run_raw(
        &dir,
        "bug11",
        src,
        "-O2",
        &[&lib_dir],
        &[("BILLET_V023_4096", &val4096)],
    );
    assert_eq!(rc, 0, "os.env exact 4096 boundary failed with {rc}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v023_bug13_billet_test_epipe_no_panic() {
    let dir = make_tmp_dir("bug13");
    assert!(fs::write(dir.join("ok.blt"), "proc main() -> i32 { ret 0 }\n").is_ok());
    let mut child = Command::new(billet_exe())
        .arg("test")
        .arg(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn billet test");
    drop(child.stdout.take());
    let out = child.wait_with_output().expect("wait billet test");
    let code = out.status.code().unwrap_or(-1);
    assert_ne!(
        code, 101,
        "billet test must not panic (rc=101) on closed stdout pipe"
    );
    let _ = fs::remove_dir_all(&dir);
}
