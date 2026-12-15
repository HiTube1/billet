//! Algorithms #32, #33, #34, #35, #44, #45, #46:
//! Compiler differential, sema matrix, bltl scope/graph stress, linker audit,
//! optimizer trap preservation, and Win64 stack probe verification.

use crate::util::{create_private_temp_dir, write_new_file};
use billet_bltl::ModuleLoader;
use billet_codegen_x64::{
    compile_with_kind, EmitKind, ObjModule, Reloc, RelocKind, Target, UnwindOp,
};
use billet_diag::DiagBag;
use billet_ir::interp::{interpret_with_config, InterpConfig};
use billet_ir::lower::lower_with_sources;
use billet_ir::opt::optimize;
use billet_ir::verify::verify_ir;
use billet_ir::OptLevel;
use billet_lexer::lex;
use billet_linker::{link, LinkError};
use billet_parser::parse;
use billet_sema::check;
use billet_span::{SourceMap, StringInterner};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

fn host_target() -> Target {
    if cfg!(windows) {
        Target::Win64
    } else {
        Target::LinuxX64
    }
}

fn compile_and_run_native(
    src: &str,
    opt_level: OptLevel,
    tmp_dir: &Path,
    tag: &str,
) -> Result<(i32, String), String> {
    let mut sm = SourceMap::new();
    let Some(fid) = sm.add_file(tag, src.as_bytes().to_vec()) else {
        return Err("SourceMap::add_file failed".into());
    };
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, src.as_bytes(), &mut interner, &mut diags);
    let ast = parse(&ts, &interner, &mut diags);
    let typed = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    let ir = lower_with_sources(&ast, &typed, &interner, Some(&sm));
    let verified = verify_ir(ir).map_err(|e| format!("IR verify failed: {e:?}"))?;
    let opt_ir =
        optimize(verified, opt_level).map_err(|e| format!("IR opt/verify failed: {e:?}"))?;
    let target = host_target();
    let obj = compile_with_kind(&opt_ir, target, EmitKind::Executable)?;
    let bin = link(&obj).map_err(|e| format!("link failed: {e}"))?;
    let exe_name = if cfg!(windows) {
        format!("{tag}.exe")
    } else {
        tag.to_owned()
    };
    let exe_path = write_new_file(tmp_dir, &exe_name, &bin, true)?;
    let out = Command::new(&exe_path)
        .output()
        .map_err(|e| format!("failed to run {}: {e}", exe_path.display()))?;
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok((code, stdout))
}

fn run_interp_oracle(src: &str, tag: &str) -> Result<(i32, String), String> {
    let mut sm = SourceMap::new();
    let Some(fid) = sm.add_file(tag, src.as_bytes().to_vec()) else {
        return Err("SourceMap::add_file failed".into());
    };
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, src.as_bytes(), &mut interner, &mut diags);
    let ast = parse(&ts, &interner, &mut diags);
    let typed = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    let ir = lower_with_sources(&ast, &typed, &interner, Some(&sm));
    let verified = verify_ir(ir).map_err(|e| format!("IR verify failed: {e:?}"))?;
    match interpret_with_config(&verified, InterpConfig::default()) {
        Ok(outcome) => Ok((outcome.exit_code, outcome.stdout)),
        Err(e) => Err(format!("interp error: {e:?}")),
    }
}

fn check_sema_only(src: &str, tag: &str) -> Result<(), String> {
    let mut sm = SourceMap::new();
    let Some(fid) = sm.add_file(tag, src.as_bytes().to_vec()) else {
        return Err("SourceMap::add_file failed".into());
    };
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, src.as_bytes(), &mut interner, &mut diags);
    let ast = parse(&ts, &interner, &mut diags);
    let _ = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        Err(diags.render(&sm))
    } else {
        Ok(())
    }
}

/// Algorithm #32: `diff-ints` — 3-oracle differential matrix (interp, -O0, -O2) for narrow & wide ints.
pub fn run_diff_ints() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_diff_ints") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("diff-ints FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };

    let program = r#"
inc sys.io

proc test_i8(a: i8, b: i8) -> void {
    io.out(i64(a + b))
    io.out(i64(a - b))
    io.out(i64(a * b))
    io.out(i64(a & b))
    io.out(i64(a | b))
    io.out(i64(a ^ b))
    io.out(a == b)
    io.out(a < b)
    io.out(a <= b)
    io.out(u64(a))
    io.out(i64(a))
}

proc test_u8(a: u8, b: u8) -> void {
    io.out(u64(a + b))
    io.out(u64(a - b))
    io.out(u64(a * b))
    io.out(u64(a & b))
    io.out(u64(a | b))
    io.out(u64(a ^ b))
    io.out(a == b)
    io.out(a < b)
    io.out(a > b)
    io.out(i64(a))
    io.out(u64(a))
}

proc test_i16(a: i16, b: i16) -> void {
    io.out(i64(a + b))
    io.out(i64(a - b))
    io.out(i64(a * b))
    io.out(a < b)
    io.out(u64(a))
}

proc test_u16(a: u16, b: u16) -> void {
    io.out(u64(a + b))
    io.out(u64(a - b))
    io.out(u64(a * b))
    io.out(a < b)
    io.out(i64(a))
}

proc test_u32(a: u32, b: u32) -> void {
    io.out(u64(a + b))
    io.out(u64(a - b))
    io.out(a < b)
    io.out(i64(a))
}

proc main() -> i32 {
    test_i8(i8(-128), i8(1))
    test_i8(i8(127), i8(1))
    test_i8(i8(-1), i8(0))
    test_u8(u8(0), u8(1))
    test_u8(u8(255), u8(1))
    test_u8(u8(254), u8(255))
    test_i16(i16(-32768), i16(1))
    test_i16(i16(32767), i16(2))
    test_u16(u16(65535), u16(1))
    test_u32(u32(4294967295), u32(1))
    val big1: u64 = u64(9223372036854775808)
    val big2: u64 = u64(18446744073709551615)
    io.out(big1)
    io.out(big2)
    io.out(big1 < big2)
    val s1: u8 = u8(1) << u8(7)
    io.out(u64(s1))
    val s2: u8 = s1 + s1
    io.out(u64(s2))
    io.out(s2 == u8(0))
    ret 0
}
"#;

    let mut failures: Vec<String> = Vec::new();
    let interp_res = run_interp_oracle(program, "diff_ints_interp");
    let o0_res = compile_and_run_native(program, OptLevel::O0, &tmp, "diff_ints_o0");
    let o2_res = compile_and_run_native(program, OptLevel::O2, &tmp, "diff_ints_o2");

    match (interp_res, o0_res, o2_res) {
        (Ok(r_i), Ok(r_0), Ok(r_2)) => {
            if r_i != r_0 {
                failures.push(format!(
                    "interp vs -O0 mismatch:\ninterp={r_i:?}\n-O0={r_0:?}"
                ));
            }
            if r_0 != r_2 {
                failures.push(format!("-O0 vs -O2 mismatch:\n-O0={r_0:?}\n-O2={r_2:?}"));
            }
            if r_0.0 != 0 {
                failures.push(format!("expected exit 0, got {}", r_0.0));
            }
        }
        (a, b, c) => {
            if let Err(e) = a {
                failures.push(format!("interp failed: {e}"));
            }
            if let Err(e) = b {
                failures.push(format!("-O0 failed: {e}"));
            }
            if let Err(e) = c {
                failures.push(format!("-O2 failed: {e}"));
            }
        }
    }

    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("diff-ints FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "diff-ints PASS: interp == -O0 == -O2 across narrow/wide integer matrix + u64(>i64::MAX)"
    );
    ExitCode::SUCCESS
}

/// Algorithm #33: `sema-matrix` — Type-Slot Matrix (`void` in all value slots) & Declaration-Pair Matrix.
pub fn run_sema_matrix() -> ExitCode {
    let mut failures: Vec<String> = Vec::new();

    // 1. Type-Slot Matrix: `void` MUST be rejected in every value position, including `T!void`.
    let void_cases: [(&str, &str); 7] = [
        (
            "err_union_void_err",
            "proc f() -> i32!void { ret 1 }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "void_array",
            "proc main() -> i32 { var a: void[4] = zero\n ret 0 }",
        ),
        (
            "void_slice",
            "proc f(s: void[]) -> void { ret }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "void_data_field",
            "data Bad { x: void }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "void_param",
            "proc f(x: void) -> void { ret }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "void_const",
            "const X: void = 0\nproc main() -> i32 { ret 0 }",
        ),
        (
            "void_local",
            "proc main() -> i32 { val x: void = 0\n ret 0 }",
        ),
    ];
    for (name, src) in void_cases {
        if check_sema_only(src, name).is_ok() {
            failures.push(format!(
                "Type-Slot Matrix `{name}` unexpectedly passed sema"
            ));
        }
    }

    // Valid `void!Err` MUST still pass sema!
    let valid_void_ok = "flag E { Fail }\nproc f() -> void!E { ret }\nproc main() -> i32 { ret 0 }";
    if let Err(e) = check_sema_only(valid_void_ok, "valid_void_ok") {
        failures.push(format!("valid `void!E` failed sema: {e}"));
    }

    // 2. Declaration-Pair Matrix: all conflicting pairs of {const, proc, data, flag, extern} in BOTH orders.
    let decls: [(&str, &str); 5] = [
        ("const", "const X: i32 = 1"),
        ("proc", "proc X() -> i32 { ret 1 }"),
        ("data", "data X { a: i32 }"),
        ("flag", "flag X { A }"),
        (
            "extern",
            "extern \"C\" \"kernel32.dll\" \"libc.so.6\" { proc X() -> i32 }",
        ),
    ];
    for (n1, d1) in decls {
        for (n2, d2) in decls {
            let src = format!("{d1}\n{d2}\nproc main() -> i32 {{ ret 0 }}");
            let tag = format!("decl_pair_{n1}_{n2}");
            if check_sema_only(&src, &tag).is_ok() {
                failures.push(format!(
                    "Declaration-Pair Matrix `{n1}` + `{n2}` unexpectedly passed sema"
                ));
            }
        }
    }

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("sema-matrix FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "sema-matrix PASS: 7 void value-slot rejections + 25 declaration-pair collision rejections"
    );
    ExitCode::SUCCESS
}

fn run_bltl_project(
    root: &Path,
    entry_rel: &str,
    expect_ok: bool,
) -> Result<Option<String>, String> {
    let entry_path = root.join(entry_rel);
    let src = fs::read(&entry_path)
        .map_err(|e| format!("failed to read {}: {e}", entry_path.display()))?;
    let mut sm = SourceMap::new();
    let Some(fid) = sm.add_file(entry_path.to_string_lossy().into_owned(), src.clone()) else {
        return Err("SourceMap::add_file failed".into());
    };
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, &src, &mut interner, &mut diags);
    let mut ast = parse(&ts, &interner, &mut diags);
    let mut loader = ModuleLoader::new(Some(&entry_path), &[root.to_path_buf()]);
    loader.resolve_and_merge(&mut ast, &mut sm, &mut interner, &mut diags);
    let typed = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        let rendered = diags.render(&sm);
        if expect_ok {
            return Err(format!("unexpected errors:\n{rendered}"));
        }
        return Ok(Some(rendered));
    }
    if !expect_ok {
        return Err("expected compile error, but succeeded".into());
    }
    let ir = lower_with_sources(&ast, &typed, &interner, Some(&sm));
    let verified = verify_ir(ir).map_err(|e| format!("IR verify failed: {e:?}"))?;
    match interpret_with_config(&verified, InterpConfig::default()) {
        Ok(outcome) if outcome.exit_code == 0 => Ok(None),
        Ok(other) => Err(format!("unexpected interp exit_code: {}", other.exit_code)),
        Err(e) => Err(format!("interp error: {e:?}")),
    }
}

/// Algorithm #34: `bltl-scope` — Lexical shadowing in `bltl` + conflicting `use` alias rejection.
pub fn run_bltl_scope() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_bltl_scope") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bltl-scope FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures: Vec<String> = Vec::new();

    // Case 1: param & sibling-block shadowing of module const & module alias
    let case1 = tmp.join("case1");
    if let Err(e) = fs::create_dir_all(&case1) {
        failures.push(e.to_string());
    } else {
        let _ = fs::write(
            case1.join("util.bltl"),
            "export const K: i32 = 99\nexport proc get_k(K: i32) -> i32\nexport proc add1(x: i32) -> i32\n",
        );
        let _ = fs::write(
            case1.join("util.blt"),
            "export const K: i32 = 99\nexport proc get_k(K: i32) -> i32 { ret K }\nexport proc add1(x: i32) -> i32 { ret x + 1 }\n",
        );
        let _ = fs::write(
            case1.join("main.blt"),
            r#"
use util

data Boxed { add1: i32 }

proc main() -> i32 {
    if util.get_k(7) != 7 { ret 1 }
    if util.K != 99 { ret 2 }
    if true {
        val util: Boxed = Boxed { add1: 42 }
        if util.add1 != 42 { ret 3 }
    }
    if util.add1(10) != 11 { ret 4 }
    ret 0
}
"#,
        );
        if let Err(e) = run_bltl_project(&case1, "main.blt", true) {
            failures.push(format!("case1 lexical shadowing failed: {e}"));
        }
    }

    // Case 2: conflicting `use a.util` + `use b.util` MUST fail with E0220
    let case2 = tmp.join("case2");
    let _ = fs::create_dir_all(case2.join("a"));
    let _ = fs::create_dir_all(case2.join("b"));
    let _ = fs::write(case2.join("a/util.bltl"), "export proc f() -> i32\n");
    let _ = fs::write(
        case2.join("a/util.blt"),
        "export proc f() -> i32 { ret 1 }\n",
    );
    let _ = fs::write(case2.join("b/util.bltl"), "export proc f() -> i32\n");
    let _ = fs::write(
        case2.join("b/util.blt"),
        "export proc f() -> i32 { ret 2 }\n",
    );
    let _ = fs::write(
        case2.join("main.blt"),
        "use a.util\nuse b.util\nproc main() -> i32 { ret util.f() }\n",
    );
    if let Err(e) = run_bltl_project(&case2, "main.blt", false) {
        failures.push(format!(
            "case2 conflicting `use` alias was not rejected: {e}"
        ));
    }

    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("bltl-scope FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "bltl-scope PASS: param/sibling shadowing preserved & conflicting `use` aliases rejected"
    );
    ExitCode::SUCCESS
}

/// Algorithm #35: `link-audit` — Exhaustive `RelocKind` audit, NUL/dup negative tests, PE `.bss`.
pub fn run_link_audit() -> ExitCode {
    let mut failures: Vec<String> = Vec::new();

    // 1. Exhaustive match over every RelocKind variant (compile-time exhaustiveness check).
    let variants = [
        RelocKind::TextRel32 {
            target_sym: "f".into(),
        },
        RelocKind::RodataRipRel32 { rodata_off: 0 },
        RelocKind::BssRipRel32 { bss_off: 0 },
        RelocKind::Win64ImportRipRel32 {
            dll: "kernel32.dll".into(),
            func: "ExitProcess".into(),
        },
        RelocKind::LinuxPltRel32 {
            lib: "libc.so.6".into(),
            func: "puts".into(),
        },
    ];
    for v in &variants {
        match v {
            RelocKind::TextRel32 { .. }
            | RelocKind::RodataRipRel32 { .. }
            | RelocKind::BssRipRel32 { .. }
            | RelocKind::Win64ImportRipRel32 { .. }
            | RelocKind::LinuxPltRel32 { .. } => {}
        }
    }

    // 2. PE32+ with RelocKind::BssRipRel32 MUST succeed and emit 4 sections including `.bss`.
    let mut pe_bss_syms = BTreeMap::new();
    pe_bss_syms.insert("main".into(), 0u32);
    let pe_bss_obj = ObjModule {
        target: Target::Win64,
        emit_kind: EmitKind::Executable,
        text: vec![0x48, 0x8D, 0x05, 0, 0, 0, 0, 0xC3], // lea rax, [rip+0]; ret
        rodata: Vec::new(),
        bss_size: 32,
        symbols: pe_bss_syms,
        exports: Vec::new(),
        soname: None,
        relocs: vec![
            Reloc {
                patch_off: 3,
                kind: RelocKind::BssRipRel32 { bss_off: 8 },
            },
            Reloc {
                patch_off: 3,
                kind: RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "ExitProcess".into(),
                },
            },
        ],
        entry_sym: "main".into(),
        pdata: Vec::new(),
    };
    match link(&pe_bss_obj) {
        Ok(bytes) => {
            let num_sec = u16::from_le_bytes([
                bytes.get(0x86).copied().unwrap_or(0),
                bytes.get(0x87).copied().unwrap_or(0),
            ]);
            if num_sec != 4 {
                failures.push(format!("PE BssRipRel32 expected 4 sections, got {num_sec}"));
            }
        }
        Err(e) => failures.push(format!("PE BssRipRel32 link failed: {e}")),
    }

    // 3. Negative test: embedded NUL in PE import symbol MUST return InvalidSymbolName.
    let mut bad_pe = pe_bss_obj.clone();
    bad_pe.relocs = vec![Reloc {
        patch_off: 3,
        kind: RelocKind::Win64ImportRipRel32 {
            dll: "kernel32.dll".into(),
            func: "Exit\0Process".into(),
        },
    }];
    if !matches!(link(&bad_pe), Err(LinkError::InvalidSymbolName(_))) {
        failures.push("PE linker did not reject embedded NUL in import symbol".into());
    }

    // 4. Negative test: ELF duplicate dynamic symbol (both PLT import and export) MUST fail.
    let mut elf_syms = BTreeMap::new();
    elf_syms.insert("dup_fn".into(), 0u32);
    let bad_elf_dup = ObjModule {
        target: Target::LinuxX64,
        emit_kind: EmitKind::SharedLib,
        text: vec![0xE8, 0, 0, 0, 0, 0xC3],
        rodata: Vec::new(),
        bss_size: 24,
        symbols: elf_syms.clone(),
        exports: vec!["dup_fn".into()],
        soname: Some("libtest.so".into()),
        relocs: vec![Reloc {
            patch_off: 1,
            kind: RelocKind::LinuxPltRel32 {
                lib: "libc.so.6".into(),
                func: "dup_fn".into(),
            },
        }],
        entry_sym: "dup_fn".into(),
        pdata: Vec::new(),
    };
    if !matches!(link(&bad_elf_dup), Err(LinkError::InvalidSymbolName(_))) {
        failures.push("ELF linker did not reject duplicate import+export symbol".into());
    }

    // 5. Negative test: ELF embedded NUL in soname MUST fail.
    let mut bad_elf_nul = bad_elf_dup;
    bad_elf_nul.relocs.clear();
    bad_elf_nul.soname = Some("lib\0bad.so".into());
    if !matches!(link(&bad_elf_nul), Err(LinkError::InvalidSymbolName(_))) {
        failures.push("ELF linker did not reject embedded NUL in soname".into());
    }

    // 6. Smoke test: compile a Linux SharedLib (.so) using `os.env` + `os.cwd` and verify valid ELF64.
    let so_src = r#"
inc sys.os
export proc check_env_cwd() -> i32 {
    var buf: byte[256] = zero
    val _n1: u64 = os.cwd(buf) catch e { ret 1 }
    val _n2: u64 = os.env("PATH", buf) catch e { ret 2 }
    ret 0
}
"#;
    let mut sm = SourceMap::new();
    if let Some(fid) = sm.add_file("so_env_cwd.blt", so_src.as_bytes().to_vec()) {
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, so_src.as_bytes(), &mut interner, &mut diags);
        let ast = parse(&ts, &interner, &mut diags);
        let typed = check(&ast, &interner, &mut diags);
        if diags.has_errors() {
            failures.push(format!(
                "Linux .so os.env/cwd sema failed: {}",
                diags.render(&sm)
            ));
        } else {
            let ir = lower_with_sources(&ast, &typed, &interner, Some(&sm));
            match verify_ir(ir)
                .map_err(|e| format!("{e:?}"))
                .and_then(|v| compile_with_kind(&v, Target::LinuxX64, EmitKind::SharedLib))
                .and_then(|o| link(&o).map_err(|e| e.to_string()))
            {
                Ok(so_bytes) => {
                    if so_bytes.get(0..4) != Some(&[0x7F, b'E', b'L', b'F'])
                        || so_bytes.get(16..18) != Some(&3u16.to_le_bytes())
                        || so_bytes.get(24..32) != Some(&0u64.to_le_bytes())
                    {
                        failures.push(
                            "Linux .so ELF64 header invalid (expected ET_DYN with e_entry == 0)"
                                .into(),
                        );
                    }
                    // Stack-built path `"/proc/se"` + `"lf/envir"` + `"on\0"` via movabs immediates
                    let needle = b"/proc/se";
                    if !so_bytes.windows(needle.len()).any(|w| w == needle) {
                        failures.push(
                            "Linux .so os.env missing /proc/self/environ fallback path".into(),
                        );
                    }
                }
                Err(e) => failures.push(format!("Linux .so compile/link failed: {e}")),
            }
        }
    }

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("link-audit FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "link-audit PASS: RelocKind exhaustive, PE .bss, NUL/dup rejections, Linux .so os.env/cwd"
    );
    ExitCode::SUCCESS
}

/// Algorithm #44: `opt-trap-preserve` — Dead trapping expressions must trap identically at -O0 and -O2.
pub fn run_opt_trap_preserve() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_opt_trap") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("opt-trap-preserve FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures: Vec<String> = Vec::new();
    let cases: [(&str, &str); 3] = [
        (
            "dead_div_zero",
            "proc f(z: i64) -> i32 {\n    val _dead: i64 = 10 / z\n    ret 0\n}\nproc main() -> i32 { ret f(0) }\n",
        ),
        (
            "dead_shift_oob",
            "proc f(s: u64) -> i32 {\n    val _dead: u64 = u64(1) << s\n    ret 0\n}\nproc main() -> i32 { ret f(u64(64)) }\n",
        ),
        (
            "dead_bounds_oob",
            "proc f(idx: u64) -> i32 {\n    var arr: i32[2] = [1, 2]\n    val _dead: i32 = arr[idx]\n    ret 0\n}\nproc main() -> i32 { ret f(u64(5)) }\n",
        ),
    ];

    for (name, src) in cases {
        let o0 = compile_and_run_native(src, OptLevel::O0, &tmp, &format!("{name}_o0"));
        let o2 = compile_and_run_native(src, OptLevel::O2, &tmp, &format!("{name}_o2"));
        match (o0, o2) {
            (Ok((c0, _)), Ok((c2, _))) => {
                if c0 != 101 || c2 != 101 {
                    failures.push(format!(
                        "`{name}`: expected trap exit 101 at both -O0 and -O2, got -O0={c0}, -O2={c2}"
                    ));
                }
            }
            (a, b) => {
                if let Err(e) = a {
                    failures.push(format!("`{name}` -O0 error: {e}"));
                }
                if let Err(e) = b {
                    failures.push(format!("`{name}` -O2 error: {e}"));
                }
            }
        }
    }

    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("opt-trap-preserve FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("opt-trap-preserve PASS: dead div0/shift/bounds traps preserved at -O0 and -O2");
    ExitCode::SUCCESS
}

/// Algorithm #45: `win64-stack-probe` — Verify 4096/8192/16384/65536-byte stack frames + `.pdata`.
pub fn run_win64_stack_probe() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_stack_probe") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("win64-stack-probe FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let src = r#"
proc frame_4k() -> i32 {
    var b: byte[4096] = zero
    b[0] = byte(1)
    b[4095] = byte(2)
    ret i32(b[0]) + i32(b[4095])
}
proc frame_8k() -> i32 {
    var b: byte[8192] = zero
    b[0] = byte(3)
    b[8191] = byte(4)
    ret i32(b[0]) + i32(b[8191])
}
proc frame_16k() -> i32 {
    var b: byte[16384] = zero
    b[0] = byte(5)
    b[16383] = byte(6)
    ret i32(b[0]) + i32(b[16383])
}
proc frame_64k() -> i32 {
    var b: byte[65536] = zero
    b[0] = byte(7)
    b[65535] = byte(8)
    ret i32(b[0]) + i32(b[65535])
}
proc main() -> i32 {
    if frame_4k() != 3 { ret 1 }
    if frame_8k() != 7 { ret 2 }
    if frame_16k() != 11 { ret 3 }
    if frame_64k() != 15 { ret 4 }
    ret 0
}
"#;
    let mut failures: Vec<String> = Vec::new();
    // Always verify Win64 PE32+ .pdata generation even on Linux hosts
    let mut sm = SourceMap::new();
    if let Some(fid) = sm.add_file("stack_probe.blt", src.as_bytes().to_vec()) {
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, src.as_bytes(), &mut interner, &mut diags);
        let ast = parse(&ts, &interner, &mut diags);
        let typed = check(&ast, &interner, &mut diags);
        if diags.has_errors() {
            failures.push(diags.render(&sm));
        } else {
            let ir = lower_with_sources(&ast, &typed, &interner, Some(&sm));
            match verify_ir(ir)
                .map_err(|e| format!("{e:?}"))
                .and_then(|v| compile_with_kind(&v, Target::Win64, EmitKind::Executable))
            {
                Ok(obj) => {
                    let has_64k_unwind = obj.pdata.iter().any(|u| {
                        u.ops
                            .iter()
                            .any(|op| matches!(op, UnwindOp::Alloc { size, .. } if *size >= 65536))
                    });
                    if !has_64k_unwind {
                        failures.push("Win64 .pdata missing >=65536-byte UnwindOp::Alloc".into());
                    }
                    if let Err(e) = link(&obj) {
                        failures.push(format!("Win64 PE link failed: {e}"));
                    }
                }
                Err(e) => failures.push(format!("Win64 compile failed: {e}")),
            }
        }
    }

    // Native execution check on host OS
    match compile_and_run_native(src, OptLevel::O2, &tmp, "stack_probe_run") {
        Ok((0, _)) => {}
        Ok((c, _)) => failures.push(format!("native stack probe exited with {c}")),
        Err(e) => failures.push(format!("native stack probe failed: {e}")),
    }

    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("win64-stack-probe FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "win64-stack-probe PASS: 4K/8K/16K/64K frames executed cleanly & Win64 .pdata verified"
    );
    ExitCode::SUCCESS
}

/// Algorithm #46: `bltl-graph-stress` — Diamond deps, 16-level chain, cycles, injective mangling.
pub fn run_bltl_graph_stress() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_bltl_graph") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bltl-graph-stress FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures: Vec<String> = Vec::new();

    // 1. Diamond: main -> b, c; both b and c -> d (shared data Point)
    let dia = tmp.join("diamond");
    let _ = fs::create_dir_all(&dia);
    let _ = fs::write(
        dia.join("d.bltl"),
        "export data Point { x: i32, y: i32 }\nexport proc mk(x: i32, y: i32) -> Point\n",
    );
    let _ = fs::write(
        dia.join("d.blt"),
        "export data Point { x: i32, y: i32 }\nexport proc mk(x: i32, y: i32) -> Point { ret Point { x: x, y: y } }\n",
    );
    let _ = fs::write(dia.join("b.bltl"), "use d\nexport proc make_b() -> Point\n");
    let _ = fs::write(
        dia.join("b.blt"),
        "use d\nexport proc make_b() -> Point { ret d.mk(10, 20) }\n",
    );
    let _ = fs::write(
        dia.join("c.bltl"),
        "use d\nexport proc sum_p(p: Point) -> i32\n",
    );
    let _ = fs::write(
        dia.join("c.blt"),
        "use d\nexport proc sum_p(p: Point) -> i32 { ret p.x + p.y }\n",
    );
    let _ = fs::write(
        dia.join("main.blt"),
        "use b\nuse c\nproc main() -> i32 {\n    val p = b.make_b()\n    if c.sum_p(p) != 30 { ret 1 }\n    ret 0\n}\n",
    );
    if let Err(e) = run_bltl_project(&dia, "main.blt", true) {
        failures.push(format!("diamond dependency failed: {e}"));
    }

    // 2. Deep 16-level chain: m0 -> m1 -> ... -> m15
    let chain = tmp.join("chain");
    let _ = fs::create_dir_all(&chain);
    for i in (0..16).rev() {
        if i == 15 {
            let _ = fs::write(chain.join("m15.bltl"), "export proc v() -> i32\n");
            let _ = fs::write(chain.join("m15.blt"), "export proc v() -> i32 { ret 1 }\n");
        } else {
            let next = i + 1;
            let _ = fs::write(
                chain.join(format!("m{i}.bltl")),
                format!("use m{next}\nexport proc v() -> i32\n"),
            );
            let _ = fs::write(
                chain.join(format!("m{i}.blt")),
                format!("use m{next}\nexport proc v() -> i32 {{ ret m{next}.v() + 1 }}\n"),
            );
        }
    }
    let _ = fs::write(
        chain.join("main.blt"),
        "use m0\nproc main() -> i32 { if m0.v() != 16 { ret 1 }\n ret 0 }\n",
    );
    if let Err(e) = run_bltl_project(&chain, "main.blt", true) {
        failures.push(format!("16-level chain failed: {e}"));
    }

    // 3. Indirect 3-cycle: cyc_a -> cyc_b -> cyc_c -> cyc_a MUST fail
    let cyc = tmp.join("cycle");
    let _ = fs::create_dir_all(&cyc);
    let _ = fs::write(
        cyc.join("cyc_a.bltl"),
        "use cyc_b\nexport proc f() -> i32\n",
    );
    let _ = fs::write(
        cyc.join("cyc_a.blt"),
        "use cyc_b\nexport proc f() -> i32 { ret cyc_b.f() }\n",
    );
    let _ = fs::write(
        cyc.join("cyc_b.bltl"),
        "use cyc_c\nexport proc f() -> i32\n",
    );
    let _ = fs::write(
        cyc.join("cyc_b.blt"),
        "use cyc_c\nexport proc f() -> i32 { ret cyc_c.f() }\n",
    );
    let _ = fs::write(
        cyc.join("cyc_c.bltl"),
        "use cyc_a\nexport proc f() -> i32\n",
    );
    let _ = fs::write(
        cyc.join("cyc_c.blt"),
        "use cyc_a\nexport proc f() -> i32 { ret cyc_a.f() }\n",
    );
    let _ = fs::write(
        cyc.join("main.blt"),
        "use cyc_a\nproc main() -> i32 { ret cyc_a.f() }\n",
    );
    if let Err(e) = run_bltl_project(&cyc, "main.blt", false) {
        failures.push(format!("3-module cycle was not rejected: {e}"));
    }

    // 4. Injective mangling: `a_b.c` vs `a.b_c` MUST NOT collide!
    let inj = tmp.join("injective");
    let _ = fs::create_dir_all(inj.join("a_b"));
    let _ = fs::create_dir_all(inj.join("a"));
    let _ = fs::write(inj.join("a_b/c.bltl"), "export proc v() -> i32\n");
    let _ = fs::write(inj.join("a_b/c.blt"), "export proc v() -> i32 { ret 10 }\n");
    let _ = fs::write(inj.join("a/b_c.bltl"), "export proc v() -> i32\n");
    let _ = fs::write(inj.join("a/b_c.blt"), "export proc v() -> i32 { ret 20 }\n");
    let _ = fs::write(
        inj.join("main.blt"),
        "use a_b.c\nuse a.b_c\nproc main() -> i32 { if c.v() + b_c.v() != 30 { ret 1 }\n ret 0 }\n",
    );
    if let Err(e) = run_bltl_project(&inj, "main.blt", true) {
        failures.push(format!("injective mangling `a_b.c` vs `a.b_c` failed: {e}"));
    }

    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("bltl-graph-stress FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("bltl-graph-stress PASS: diamond TypeId, 16-level chain, 3-cycle rejection, injective mangling");
    ExitCode::SUCCESS
}
