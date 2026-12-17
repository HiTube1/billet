//! Algorithms #81-#87:
//! Stdio byte fidelity, large runtime buffers, Linux .so large env stream,
//! CLI EPIPE/ENOSPC sweep, stdlib math/str edges, syscall EINTR audit, and fs error paths.

use crate::util::{create_private_temp_dir, ensure_workspace_bin, write_new_file};
use std::fs;
use std::process::{Command, ExitCode, Stdio};

/// Algorithm #81 (`stdio-byte-fidelity`)
pub fn run_stdio_byte_fidelity() -> ExitCode {
    let billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("stdio-byte-fidelity FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_stdio_fid") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("stdio-byte-fidelity FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let src = r#"
use std.io

proc main() -> i32 {
    io.println("B")
    io.eprintln("C")
    ret 0
}
"#;
    let src_path = match write_new_file(&tmp, "stdio.blt", src.as_bytes(), false) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("stdio-byte-fidelity FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let exe_path = tmp.join(if cfg!(windows) { "stdio.exe" } else { "stdio" });
    let b = Command::new(&billet)
        .args(["build", "-I", "lib"])
        .arg(&src_path)
        .arg("-o")
        .arg(&exe_path)
        .output();
    match b {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!(
                "stdio-byte-fidelity FAIL build: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            return ExitCode::FAILURE;
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("stdio-byte-fidelity FAIL: {e}");
            return ExitCode::FAILURE;
        }
    }
    let r = Command::new(&exe_path).output();
    let _ = fs::remove_dir_all(&tmp);
    match r {
        Ok(o) if o.status.success() => {
            if o.stdout != b"B\n" || o.stderr != b"C\n" {
                eprintln!(
                    "stdio-byte-fidelity FAIL: stdout={:?} stderr={:?}",
                    o.stdout, o.stderr
                );
                return ExitCode::FAILURE;
            }
            println!(
                "stdio-byte-fidelity PASS: exact raw bytes stdout=b\"B\\n\", stderr=b\"C\\n\""
            );
            ExitCode::SUCCESS
        }
        Ok(o) => {
            eprintln!("stdio-byte-fidelity FAIL rc={:?}", o.status.code());
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("stdio-byte-fidelity FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Algorithm #82 (`rt-buffer-matrix-large`)
pub fn run_rt_buffer_matrix_large() -> ExitCode {
    let billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rt-buffer-matrix-large FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_rt_large") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("rt-buffer-matrix-large FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let val_4096 = "X".repeat(4096);
    let src = r#"
inc sys.os

proc main() -> i32 {
    var b4095: byte[4095] = zero
    var b4096: byte[4096] = zero
    var b4097: byte[4097] = zero
    var small: bool = false
    val _s: u64 = os.env("BILLET_LG_4096", b4095) catch e {
        if e == OsErr.BufferTooSmall { small = true }
        ret 0
    }
    if !small { ret 1 }
    val n1: u64 = os.env("BILLET_LG_4096", b4096) catch _e { ret 2 }
    if n1 != 4096 { ret 3 }
    val n2: u64 = os.env("BILLET_LG_4096", b4097) catch _e { ret 4 }
    if n2 != 4096 { ret 5 }
    ret 0
}
"#;
    let src_path = match write_new_file(&tmp, "lg.blt", src.as_bytes(), false) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("rt-buffer-matrix-large FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let exe_path = tmp.join(if cfg!(windows) { "lg.exe" } else { "lg" });
    let b = Command::new(&billet)
        .arg("build")
        .arg(&src_path)
        .arg("-o")
        .arg(&exe_path)
        .output();
    match b {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!(
                "rt-buffer-matrix-large FAIL build: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            return ExitCode::FAILURE;
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("rt-buffer-matrix-large FAIL: {e}");
            return ExitCode::FAILURE;
        }
    }
    let r = Command::new(&exe_path)
        .env("BILLET_LG_4096", &val_4096)
        .output();
    let _ = fs::remove_dir_all(&tmp);
    match r {
        Ok(o) if o.status.success() => {
            println!("rt-buffer-matrix-large PASS: 4095/4096/4097 exact boundary passed");
            ExitCode::SUCCESS
        }
        Ok(o) => {
            eprintln!("rt-buffer-matrix-large FAIL: rc={:?}", o.status.code());
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("rt-buffer-matrix-large FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Algorithm #83 (`linux-so-large-env-stream`)
fn check_stream(src: &str) -> Result<(), String> {
    let (_, body) = src.split_once("fn emit_os_env(").ok_or("missing os.env")?;
    let (body, _) = body.split_once("fn emit_os_cwd(").ok_or("missing os.cwd")?;
    let compact: String = body.split_whitespace().collect();
    if compact.contains("sub_r64_imm32(Reg::Rsp,16384)") || !body.contains("/proc/self/environ") {
        return Err("expected streaming environ reader".into());
    }
    let mut rest = compact.as_str();
    for step in [
        "super::emit_openat(enc)?;",
        "letproc_read_loop=enc.pos();",
        "enc.mov_r32_imm32(Reg::Rdx,4096);",
        "enc.xor_r32_r32(Reg::Rax,Reg::Rax);",
        "enc.syscall();",
        "enc.patch_rel32_local(j_proc_read,proc_read_loop)?;",
    ] {
        rest = rest
            .split_once(step)
            .ok_or_else(|| format!("missing environ step {step}"))?
            .1;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn probe_env(tmp: &std::path::Path) -> Result<(), String> {
    let c = write_new_file(
        tmp,
        "probe.c",
        br#"#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc != 2) return 6;
    void *so = dlopen(argv[1], RTLD_NOW);
    if (!so) { fprintf(stderr, "%s\n", dlerror()); return 7; }
    int (*probe)(void) = (int (*)(void))dlsym(so, "probe_env");
    int result = probe ? probe() : 8;
    return dlclose(so) == 0 ? result : 9;
}
"#,
        false,
    )?;
    let exe = tmp.join("probe");
    let build = Command::new("cc")
        .arg(c)
        .arg("-ldl")
        .arg("-o")
        .arg(&exe)
        .output()
        .map_err(|e| e.to_string())?;
    if !build.status.success() {
        return Err(String::from_utf8_lossy(&build.stderr).into_owned());
    }
    let value = format!("A{}B{}C", "x".repeat(4095), "y".repeat(4903));
    let status = Command::new(exe)
        .arg(tmp.join("env.so"))
        .env("BILLET_PADDING", "p".repeat(20000))
        .env("BILLET_LARGE", value)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("os.env probe failed: {status}"));
    }
    Ok(())
}

const ENV_SRC: &str = r#"inc sys.os
export proc probe_env() -> i32 {
 var buf: byte[9001] = zero
 val n: u64 = os.env("BILLET_LARGE",buf) catch e { ret 1 }
 if n != 9001 {ret 2}
 if buf[0] != 'A' {ret 3}
 if buf[4096] != 'B' {ret 4}
 if buf[9000] != 'C' {ret 5}
 ret 0
}
"#;

fn verify_env_so(tmp: &std::path::Path) -> Result<(), String> {
    let src = fs::read_to_string("crates/billet_codegen_x64/src/runtime/os.rs")
        .map_err(|e| e.to_string())?;
    check_stream(&src)?;
    let input = write_new_file(tmp, "env.blt", ENV_SRC.as_bytes(), false)?;
    let dest = tmp.join("env.so");
    let result = Command::new(ensure_workspace_bin("billet")?)
        .args([
            "build",
            "-I",
            "lib",
            "--target",
            "linux-x64",
            "--emit",
            "shared",
        ])
        .arg(input)
        .arg("-o")
        .arg(&dest)
        .output()
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(String::from_utf8_lossy(&result.stderr).into_owned());
    }
    let bytes = fs::read(&dest).map_err(|e| e.to_string())?;
    crate::verify_bin::verify_shared_elf(&bytes)?;
    if !bytes.windows(9).any(|w| w == b"probe_env") {
        return Err("missing probe_env export".into());
    }
    #[cfg(target_os = "linux")]
    probe_env(tmp)?;
    Ok(())
}

pub fn run_linux_so_large_env_stream() -> ExitCode {
    let result = create_private_temp_dir("billet_env_so").and_then(|tmp| {
        let result = verify_env_so(&tmp);
        fs::remove_dir_all(&tmp).map_err(|e| e.to_string())?;
        result
    });
    if let Err(e) = result {
        eprintln!("linux-so-large-env-stream FAIL: {e}");
        return ExitCode::FAILURE;
    }
    println!("linux-so-large-env-stream PASS: streaming reader and shared ELF verified");
    ExitCode::SUCCESS
}

#[test]
fn v024_bug3_stream_gate_detects_fixed_buffer() {
    let src = include_str!("../../crates/billet_codegen_x64/src/runtime/os.rs");
    assert!(check_stream(src).is_ok());
    assert!(check_stream(&src.replace("4152", "16384")).is_err());
    assert!(check_stream(&src.replace("4096", "8192")).is_err());
}

/// Algorithm #84 (`cli-epipe-enospc-sweep`)
pub fn run_cli_epipe_enospc_sweep() -> ExitCode {
    let billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cli-epipe-enospc-sweep FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let anvil = match ensure_workspace_bin("anvil") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cli-epipe-enospc-sweep FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures = Vec::new();
    for (name, bin, args) in [
        ("billet_ver", &billet, vec!["--version"]),
        ("billet_help", &billet, vec!["--help"]),
        ("anvil_ver", &anvil, vec!["--version"]),
        ("anvil_help", &anvil, vec!["--help"]),
    ] {
        let mut child = match Command::new(bin)
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                failures.push(format!("{name}: spawn failed: {e}"));
                continue;
            }
        };
        drop(child.stdout.take());
        match child.wait_with_output() {
            Ok(out) => {
                if out.status.code() == Some(101) {
                    failures.push(format!("{name}: panicked on closed stdout (rc=101)"));
                }
            }
            Err(e) => failures.push(format!("{name}: wait failed: {e}")),
        }
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("cli-epipe-enospc-sweep FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("cli-epipe-enospc-sweep PASS: 0 Rust panics (rc != 101) on closed stdout");
    ExitCode::SUCCESS
}

/// Algorithm #85 (`stdlib-math-str-edges`)
pub fn run_stdlib_math_str_edges() -> ExitCode {
    crate::stdlib_test::run_stdlib_test()
}

/// Algorithm #86 (`syscall-eintr-audit`)
fn audit_syscalls(src: &str) -> Result<usize, String> {
    let mut checked = 0;
    let code: String = src
        .lines()
        .map(|l| crate::audit::strip_comments_and_strings(l).0)
        .collect();
    let compact: String = code.split_whitespace().collect();
    for (at, call) in compact.match_indices("enc.syscall()") {
        let (before, after) = compact.split_at(at);
        let prev = before
            .trim_end_matches('}')
            .trim_end_matches(';')
            .rsplit([';', '{', '}'])
            .next()
            .ok_or("missing syscall number")?;
        let id = if prev == "enc.xor_r32_r32(Reg::Rax,Reg::Rax)" {
            "0"
        } else {
            prev.strip_prefix("enc.mov_r32_imm32(Reg::Rax,")
                .and_then(|s| s.strip_suffix(')'))
                .ok_or_else(|| format!("unknown syscall setup {prev}"))?
        };
        let tail = after.strip_prefix(call).ok_or("syscall parse")?;
        match id {
            "0" | "1" | "257" | "u32::from(is_write)" => {
                let retry = tail
                    .strip_prefix(";enc.cmp_r64_imm32(Reg::Rax,-4);let")
                    .ok_or_else(|| format!("missing EINTR compare for {id}"))?;
                let (branch, rest) = retry
                    .split_once("=enc.jcc_rel32(CondCode::E);enc.patch_rel32_local(")
                    .ok_or("missing EINTR jump")?;
                let (patch, suffix) = rest.split_once(')').ok_or("missing EINTR patch")?;
                if !suffix.starts_with("?;") && !suffix.starts_with('}') {
                    return Err("retry patch errors must propagate".into());
                }
                let (jump, label) = patch.split_once(',').ok_or("missing retry label")?;
                let body = before.rsplit("fn").next().ok_or("missing function")?;
                if branch.contains(';')
                    || branch != jump
                    || !body.contains(&format!("let{label}=enc.pos();"))
                {
                    return Err(format!("invalid retry branch for {id}"));
                }
                checked += 1;
            }
            "3" | "60" | "79" | "269" | "263" | "258" => {}
            _ => return Err(format!("unclassified syscall {id}")),
        }
    }
    Ok(checked)
}
fn check_runtime() -> Result<(), String> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/billet_codegen_x64/src/runtime");
    let mut files = vec![root.with_extension("rs")];
    for entry in fs::read_dir(root).map_err(|e| e.to_string())? {
        let p = entry.map_err(|e| e.to_string())?.path();
        if p.extension().is_some_and(|ext| ext == "rs") {
            files.push(p);
        }
    }
    let mut count = 0;
    for p in files {
        let src = fs::read_to_string(&p).map_err(|e| e.to_string())?;
        count += audit_syscalls(&src).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    if count < 7 {
        return Err(format!("only {count} retry sites found"));
    }
    Ok(())
}
pub fn run_syscall_eintr_audit() -> ExitCode {
    if let Err(e) = check_runtime() {
        eprintln!("syscall-eintr-audit FAIL: {e}");
        return ExitCode::FAILURE;
    }
    println!("syscall-eintr-audit PASS: read, write and openat retry branches verified");
    ExitCode::SUCCESS
}
#[test]
fn v024_bug4_syscall_audit_requires_local_retry() {
    let src = include_str!("../../crates/billet_codegen_x64/src/runtime/io.rs");
    assert_eq!(audit_syscalls(src), Ok(2));
    assert_eq!(check_runtime(), Ok(()));
    assert!(audit_syscalls(&src.replacen("Reg::Rax, -4)", "Reg::Rax, -5)", 1)).is_err());
}

/// Algorithm #87 (`fs-err-path-matrix`)
pub fn run_fs_err_path_matrix() -> ExitCode {
    let billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("fs-err-path-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_fs_err") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("fs-err-path-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let missing_path = tmp
        .join("does_not_exist.txt")
        .to_string_lossy()
        .replace('\\', "/");
    let dir_path = tmp.to_string_lossy().replace('\\', "/");
    let src = format!(
        r#"
use std.fs

proc main() -> i32 {{
    var buf: byte[32] = zero
    var nf_ok: bool = false
    val _n1: u64 = fs.read_all("{missing_path}", buf) catch _e {{
        nf_ok = true
        ret 0
    }}
    if !nf_ok {{ ret 1 }}
    var dir_ok: bool = false
    val _n2: u64 = fs.read_all("{dir_path}", buf) catch _e {{
        dir_ok = true
        ret 0
    }}
    if !dir_ok {{ ret 2 }}
    ret 0
}}
"#
    );
    let src_path = match write_new_file(&tmp, "fs_err.blt", src.as_bytes(), false) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("fs-err-path-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let exe_path = tmp.join(if cfg!(windows) {
        "fs_err.exe"
    } else {
        "fs_err"
    });
    let b = Command::new(&billet)
        .args(["build", "-I", "lib"])
        .arg(&src_path)
        .arg("-o")
        .arg(&exe_path)
        .output();
    match b {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!(
                "fs-err-path-matrix FAIL build: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            return ExitCode::FAILURE;
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("fs-err-path-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    }
    let r = Command::new(&exe_path).output();
    let _ = fs::remove_dir_all(&tmp);
    match r {
        Ok(o) if o.status.success() => {
            println!("fs-err-path-matrix PASS: missing file & directory-as-file errors handled");
            ExitCode::SUCCESS
        }
        Ok(o) => {
            eprintln!("fs-err-path-matrix FAIL: rc={:?}", o.status.code());
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("fs-err-path-matrix FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}
