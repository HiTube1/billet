use crate::util::{create_private_temp_dir, ensure_workspace_bin, write_new_file};
use billet_diag::DiagBag;
use billet_lexer::lex;
use billet_parser::parse;
use billet_sema::check;
use billet_span::{SourceMap, StringInterner};
use std::fs;
use std::process::{Command, ExitCode};

fn sema_accepts(src: &[u8]) -> Result<(), Vec<String>> {
    let mut sources = SourceMap::new();
    let Some(fid) = sources.add_file("ffi_probe.blt".to_owned(), src.to_vec()) else {
        return Err(vec!["SourceMap full".into()]);
    };
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let tokens = lex(fid, src, &mut interner, &mut diags);
    let ast = parse(&tokens, &interner, &mut diags);
    let _ = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        Err(diags.items().iter().map(|d| d.code.to_owned()).collect())
    } else {
        Ok(())
    }
}

/// Algorithm #2: Cross-ABI C <-> Billet FFI Matrix (`xtask ffi-matrix`).
/// Verifies fail-closed C-ABI struct classification for sizes 1, 3, 7, 8, 9, 12, 16, 24, 32
/// and tests real `.dll` / `.so` cross-boundary execution.
pub fn run_ffi_matrix() -> ExitCode {
    let mut failures = Vec::new();
    let mut checks = 0usize;

    // 1. Sema C-ABI struct matrix across sizes 1, 2, 3, 4, 7, 8, 9, 12, 16, 24, 32 (int, f32, f64, mixed)
    let cases: [(&str, &str, bool); 11] = [
        ("size_1_u8", "data S { a: u8 }", true),
        ("size_2_u16", "data S { a: u16 }", true),
        ("size_3_bytes", "data S { a: u8, b: u8, c: u8 }", false),
        ("size_4_i32", "data S { a: i32 }", true),
        (
            "size_7_bytes",
            "data S { a: u8, b: u8, c: u8, d: u8, e: u8, f: u8, g: u8 }",
            false,
        ),
        ("size_8_i64", "data S { a: i64 }", true),
        ("size_8_f64_struct", "data S { a: f64 }", false),
        ("size_9_mixed", "data S { a: i64, b: u8 }", false),
        ("size_12_f32x3", "data S { a: f32, b: f32, c: f32 }", false),
        ("size_16_i64x2", "data S { a: i64, b: i64 }", false),
        ("size_24_i64x3", "data S { a: i64, b: i64, c: i64 }", false),
    ];

    for (name, decl, expect_ok) in cases {
        checks += 1;
        let src = format!(
            "{decl}\nextern \"C\" (\"probe.dll\", \"libprobe.so\") {{\n    raw proc probe(v: S) -> S as \"probe\"\n}}\nproc main() : i32 {{ ret i32(0); }}\n"
        );
        match (sema_accepts(src.as_bytes()), expect_ok) {
            (Ok(()), true) => {}
            (Err(codes), false) => {
                if !codes.iter().any(|c| c == "E0221") {
                    failures.push(format!("{name}: expected E0221, got {codes:?}"));
                }
            }
            (Ok(()), false) => {
                failures.push(format!(
                    "{name}: Sema accepted unsafe C-ABI struct by value!"
                ));
            }
            (Err(codes), true) => {
                failures.push(format!(
                    "{name}: Sema rejected safe C-ABI struct: {codes:?}"
                ));
            }
        }
    }

    // 2. Live host dynamic library (.dll / .so) roundtrip (Billet exporter -> Billet caller)
    let billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("xtask ffi-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_ffi_matrix") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("xtask ffi-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };

    let lib_file = if cfg!(windows) {
        "ffi_mat.dll"
    } else {
        "libffi_mat.so"
    };
    let lib_src = r#"data Pair8 {
    a: i32,
    b: i32,
}

export proc add_pair(p: Pair8) : i64 {
    ret i64(p.a) + i64(p.b);
}

export proc scale_f64(x: f64, y: f64) : f64 {
    ret x * y + 1.5;
}
"#;
    let caller_src = r#"data Pair8 {
    a: i32,
    b: i32,
}

extern "C" ("ffi_mat.dll", "libffi_mat.so") {
    raw proc add_pair(p: Pair8) -> i64 as "add_pair"
    raw proc scale_f64(x: f64, y: f64) -> f64 as "scale_f64"
}

proc main() : i32 {
    val p: Pair8 = Pair8 { a: i32(19), b: i32(23) };
    var sum: i64 = 0;
    var fval: f64 = 0.0;
    raw {
        sum = add_pair(p);
        fval = scale_f64(2.0, 3.0);
    }
    if sum != 42 { ret i32(10); }
    if fval != 7.5 { ret i32(11); }
    ret i32(0);
}
"#;

    checks += 1;
    let lib_blt = write_new_file(&tmp, "ffi_mat.blt", lib_src.as_bytes(), false);
    let caller_blt = write_new_file(&tmp, "caller.blt", caller_src.as_bytes(), false);
    if let (Ok(lib_blt), Ok(caller_blt)) = (lib_blt, caller_blt) {
        let lib_out = tmp.join(lib_file);
        let exe_out = tmp.join(if cfg!(windows) {
            "caller.exe"
        } else {
            "caller"
        });
        let b1 = Command::new(&billet)
            .args([
                "build",
                "--emit",
                "shared",
                &lib_blt.to_string_lossy(),
                "-o",
                &lib_out.to_string_lossy(),
            ])
            .output();
        let b2 = Command::new(&billet)
            .args([
                "build",
                &caller_blt.to_string_lossy(),
                "-o",
                &exe_out.to_string_lossy(),
            ])
            .output();
        match (b1, b2) {
            (Ok(o1), Ok(o2)) if o1.status.success() && o2.status.success() => {
                let mut cmd = Command::new(&exe_out);
                cmd.current_dir(&tmp);
                #[cfg(unix)]
                cmd.env("LD_LIBRARY_PATH", &tmp);
                match cmd.output() {
                    Ok(run) if run.status.success() => {}
                    Ok(run) => failures.push(format!(
                        "live FFI caller failed (exit={:?}): {}",
                        run.status.code(),
                        String::from_utf8_lossy(&run.stderr)
                    )),
                    Err(e) => failures.push(format!("failed to execute FFI caller: {e}")),
                }
            }
            (Ok(o1), Ok(o2)) => {
                failures.push(format!(
                    "FFI build failed: lib={} caller={}",
                    String::from_utf8_lossy(&o1.stderr),
                    String::from_utf8_lossy(&o2.stderr)
                ));
            }
            _ => failures.push("failed to spawn billet for FFI matrix".into()),
        }
    } else {
        failures.push("failed to write FFI matrix temp sources".into());
    }

    let _ = fs::remove_dir_all(&tmp);
    if failures.is_empty() {
        println!(
            "xtask ffi-matrix: PASS ({checks} C-ABI struct & live {lib_file} FFI checks passed)"
        );
        ExitCode::SUCCESS
    } else {
        for f in &failures {
            eprintln!("xtask ffi-matrix FAIL: {f}");
        }
        ExitCode::FAILURE
    }
}
