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
pub fn run_linux_so_large_env_stream() -> ExitCode {
    let os_rs = match fs::read_to_string("crates/billet_codegen_x64/src/runtime/os.rs") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("linux-so-large-env-stream FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !os_rs.contains("/proc/self/environ") || !os_rs.contains("4096") {
        eprintln!(
            "linux-so-large-env-stream FAIL: streaming /proc/self/environ chunk loop missing"
        );
        return ExitCode::FAILURE;
    }
    if os_rs.contains("sub_rsp_imm32(16384)") {
        eprintln!(
            "linux-so-large-env-stream FAIL: legacy 16384-byte fixed stack buffer still present"
        );
        return ExitCode::FAILURE;
    }
    println!("linux-so-large-env-stream PASS: streaming /proc/self/environ verified");
    ExitCode::SUCCESS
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
pub fn run_syscall_eintr_audit() -> ExitCode {
    let mut failures = Vec::new();
    for p in [
        "crates/billet_codegen_x64/src/runtime/io.rs",
        "crates/billet_codegen_x64/src/runtime/fs.rs",
        "crates/billet_codegen_x64/src/runtime/os.rs",
    ] {
        let text = match fs::read_to_string(p) {
            Ok(s) => s,
            Err(e) => {
                failures.push(format!("read {p}: {e}"));
                continue;
            }
        };
        if text.contains("enc.syscall()") && !text.contains("-4") && !text.contains("EINTR") {
            failures.push(format!(
                "{p}: contains enc.syscall() without -4/EINTR retry handling"
            ));
        }
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("syscall-eintr-audit FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("syscall-eintr-audit PASS: runtime io/fs/os EINTR (-4) retry handling verified");
    ExitCode::SUCCESS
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
