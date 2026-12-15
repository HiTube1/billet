//! Algorithms #52-#61:
//! Compiler lexer, parser, semantics, type system, CFG, and error-code completeness gates.

use crate::util::{create_private_temp_dir, write_new_file};
use billet_bltl::ModuleLoader;
use billet_codegen_x64::{compile_with_kind, EmitKind, Target};
use billet_diag::DiagBag;
use billet_ir::interp::{interpret_with_config, InterpConfig};
use billet_ir::lower::lower_with_sources;
use billet_ir::opt::optimize;
use billet_ir::verify::verify_ir;
use billet_ir::OptLevel;
use billet_lexer::{lex, TokenKind};
use billet_linker::link;
use billet_parser::parse;
use billet_sema::check;
use billet_span::{SourceMap, StringInterner};
use std::collections::BTreeSet;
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

fn check_source(src: &str, tag: &str) -> Result<(), String> {
    let mut sm = SourceMap::new();
    let Some(fid) = sm.add_file(tag, src.as_bytes().to_vec()) else {
        return Err("SourceMap::add_file failed".into());
    };
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, src.as_bytes(), &mut interner, &mut diags);
    let ast = parse(&ts, &interner, &mut diags);
    let _typed = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        return Err(diags.render(&sm));
    }
    Ok(())
}

fn compile_and_run(
    src: &str,
    opt: OptLevel,
    tmp: &Path,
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
    let opt_ir = optimize(verified, opt).map_err(|e| format!("IR opt failed: {e:?}"))?;
    let obj = compile_with_kind(&opt_ir, host_target(), EmitKind::Executable)?;
    let bin = link(&obj).map_err(|e| format!("link failed: {e}"))?;
    let exe_name = if cfg!(windows) {
        format!("{tag}.exe")
    } else {
        tag.to_owned()
    };
    let exe = write_new_file(tmp, &exe_name, &bin, true)?;
    let out = Command::new(&exe)
        .output()
        .map_err(|e| format!("run failed: {e}"))?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    ))
}

fn run_interp(src: &str, tag: &str) -> Result<(i32, String), String> {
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
    let res = interpret_with_config(&verified, InterpConfig::default())
        .map_err(|e| format!("interp trap: {e:?}"))?;
    Ok((res.exit_code, res.stdout))
}

fn extract_quoted_words(block: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = block.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'"' {
                j += 1;
            }
            if j < bytes.len() {
                let s = String::from_utf8_lossy(&bytes[start..j]).into_owned();
                out.insert(s);
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Algorithm #52 (`keyword-sync-gate`)
pub fn run_keyword_sync_gate() -> ExitCode {
    let lexer_src = match fs::read_to_string("crates/billet_lexer/src/lib.rs") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("keyword-sync-gate FAIL: cannot read billet_lexer: {e}");
            return ExitCode::FAILURE;
        }
    };
    let safe_path_src = match fs::read_to_string("anvil/src/safe_path.rs") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("keyword-sync-gate FAIL: cannot read safe_path.rs: {e}");
            return ExitCode::FAILURE;
        }
    };

    let Some(lex_start) = lexer_src.find("let kw = match text {") else {
        eprintln!("keyword-sync-gate FAIL: keyword match block not found in billet_lexer");
        return ExitCode::FAILURE;
    };
    let Some(lex_end) = lexer_src[lex_start..].find("};") else {
        eprintln!("keyword-sync-gate FAIL: keyword match end not found in billet_lexer");
        return ExitCode::FAILURE;
    };
    let lexer_kws = extract_quoted_words(&lexer_src[lex_start..lex_start + lex_end]);

    let Some(sp_start) = safe_path_src.find("pub fn is_billet_keyword") else {
        eprintln!("keyword-sync-gate FAIL: is_billet_keyword not found in safe_path.rs");
        return ExitCode::FAILURE;
    };
    let Some(sp_end) = safe_path_src[sp_start..].find("\n}") else {
        eprintln!("keyword-sync-gate FAIL: is_billet_keyword end not found in safe_path.rs");
        return ExitCode::FAILURE;
    };
    let anvil_kws = extract_quoted_words(&safe_path_src[sp_start..sp_start + sp_end]);

    if lexer_kws.is_empty() || anvil_kws.is_empty() {
        eprintln!("keyword-sync-gate FAIL: extracted keyword set is empty");
        return ExitCode::FAILURE;
    }

    let missing_in_anvil: Vec<&String> = lexer_kws.difference(&anvil_kws).collect();
    let extra_in_anvil: Vec<&String> = anvil_kws.difference(&lexer_kws).collect();
    if !missing_in_anvil.is_empty() || !extra_in_anvil.is_empty() {
        eprintln!(
            "keyword-sync-gate FAIL: missing_in_anvil={missing_in_anvil:?}, extra_in_anvil={extra_in_anvil:?}"
        );
        return ExitCode::FAILURE;
    }

    // Verify each keyword lexes as non-Ident in billet_lexer
    let mut sm = SourceMap::new();
    for kw in &lexer_kws {
        let Some(fid) = sm.add_file("kw", kw.as_bytes().to_vec()) else {
            eprintln!("keyword-sync-gate FAIL: SourceMap::add_file failed");
            return ExitCode::FAILURE;
        };
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, kw.as_bytes(), &mut interner, &mut diags);
        let Some(tok) = ts.tokens.first() else {
            eprintln!("keyword-sync-gate FAIL: `{kw}` produced no token");
            return ExitCode::FAILURE;
        };
        if matches!(tok.kind, TokenKind::Ident | TokenKind::Eof) {
            eprintln!("keyword-sync-gate FAIL: `{kw}` lexed as {:?}", tok.kind);
            return ExitCode::FAILURE;
        }
    }

    println!(
        "keyword-sync-gate PASS: {} keywords synced 1-to-1 between billet_lexer and anvil",
        lexer_kws.len()
    );
    ExitCode::SUCCESS
}

/// Algorithm #53 (`cast-literal-matrix`)
pub fn run_cast_literal_matrix() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_cast_lit") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cast-literal-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let src = r#"
inc sys.io

proc main() -> i32 {
    if u8(256) != u8(0) { ret 1 }
    if u8(255) != u8(255) { ret 2 }
    if i8(255) != i8(-1) { ret 3 }
    if i8(-128) != i8(-128) { ret 4 }
    if u64(-1) != u64(18446744073709551615) { ret 5 }
    if i64(18446744073709551615) != -1 { ret 6 }
    val f_big: f32 = f32(1e30)
    val f_small: f32 = f32(1e29)
    if !(f_big > f_small) { ret 7 }
    val nz: f64 = f64(-0.0)
    val pz: f64 = f64(0.0)
    if !(nz == pz) { ret 8 }
    io.write_raw("CAST_OK")
    ret 0
}
"#;
    let interp = match run_interp(src, "cast_interp.blt") {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("cast-literal-matrix FAIL (interp): {e}");
            return ExitCode::FAILURE;
        }
    };
    let o0 = match compile_and_run(src, OptLevel::O0, &tmp, "cast_o0") {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("cast-literal-matrix FAIL (-O0): {e}");
            return ExitCode::FAILURE;
        }
    };
    let o2 = match compile_and_run(src, OptLevel::O2, &tmp, "cast_o2") {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("cast-literal-matrix FAIL (-O2): {e}");
            return ExitCode::FAILURE;
        }
    };
    let _ = fs::remove_dir_all(&tmp);

    if interp != (0, "CAST_OK".to_owned()) || interp != o0 || interp != o2 {
        eprintln!("cast-literal-matrix FAIL: mismatch interp={interp:?} o0={o0:?} o2={o2:?}");
        return ExitCode::FAILURE;
    }
    println!("cast-literal-matrix PASS: interp/-O0/-O2 matched across 8 literal cast cases");
    ExitCode::SUCCESS
}

/// Algorithm #54 (`void-zst-lattice`)
pub fn run_void_zst_lattice() -> ExitCode {
    let invalid_cases: [(&str, &str); 10] = [
        (
            "data_void",
            "data S { x: void }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "data_void_err",
            "data S { x: void!i32 }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "param_void",
            "proc f(x: void) -> i32 { ret 0 }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "param_void_err",
            "proc f(x: void!i32) -> i32 { ret 0 }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "local_void",
            "proc main() -> i32 { val x: void = zero\nret 0 }",
        ),
        (
            "local_void_err",
            "proc main() -> i32 { val x: void!i32 = zero\nret 0 }",
        ),
        (
            "const_void",
            "const C: void = zero\nproc main() -> i32 { ret 0 }",
        ),
        (
            "array_void",
            "proc main() -> i32 { var a: void[4] = zero\nret 0 }",
        ),
        (
            "slice_void",
            "proc f(s: void[]) -> i32 { ret 0 }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "err_is_void",
            "proc f() -> i32!void { ret 1 }\nproc main() -> i32 { ret 0 }",
        ),
    ];

    let mut failures: Vec<String> = Vec::new();
    for (name, src) in invalid_cases {
        match check_source(src, name) {
            Ok(()) => failures.push(format!("{name}: unexpectedly accepted")),
            Err(err) => {
                if !err.contains("E0207") {
                    failures.push(format!("{name}: expected E0207, got:\n{err}"));
                }
            }
        }
    }

    let valid_cases: [(&str, &str); 3] = [
        ("ret_void", "proc f() -> void { ret }\nproc main() -> i32 { f()\nret 0 }"),
        (
            "ret_void_err",
            "proc f(ok: bool) -> void!i32 { if !ok { trap 7 }\nret }\nproc main() -> i32 { f(true) catch _e { ret 1 }\nret 0 }",
        ),
        (
            "raw_ptr_void",
            "proc f(p: void*) -> i32 { raw { if p == zero { ret 0 } }\nret 1 }\nproc main() -> i32 { ret f(zero) }",
        ),
    ];
    for (name, src) in valid_cases {
        if let Err(e) = check_source(src, name) {
            failures.push(format!("{name}: valid void slot rejected:\n{e}"));
        }
    }

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("void-zst-lattice FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "void-zst-lattice PASS: {} invalid rejected with E0207, {} valid accepted",
        invalid_cases.len(),
        valid_cases.len()
    );
    ExitCode::SUCCESS
}

/// Algorithm #55 (`lexer-parser-adversarial`)
pub fn run_lexer_parser_adversarial() -> ExitCode {
    let mut inputs: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"   \t\r\n  ".to_vec(),
        b"\"unterminated".to_vec(),
        b"'\\x'".to_vec(),
        b"/* unterminated".to_vec(),
        b"proc main() -> i32 { val x: u64 = 99999999999999999999999999999999\nret 0 }".to_vec(),
        b"proc main() -> i32 { val x: u64 = 0x_\nret 0 }".to_vec(),
        b"proc main() -> i32 { val x: f64 = 1e999999\nret 0 }".to_vec(),
        b"\xff\xfe\xfd".to_vec(),
        b"\"abc\x00def\"".to_vec(),
        b"// comment \x00 nul\nproc main() -> i32 { ret 0 }".to_vec(),
        b"proc id\x00ent() -> i32 { ret 0 }".to_vec(),
        b"proc main() -> i32 { ret 0 }\r".to_vec(),
    ];
    // Nesting depths 95, 96, 97 for parens and blocks
    for depth in [95usize, 96, 97] {
        let mut parens = String::from("proc main() -> i32 { val x: i32 = ");
        for _ in 0..depth {
            parens.push('(');
        }
        parens.push('1');
        for _ in 0..depth {
            parens.push(')');
        }
        parens.push_str("\nret x }");
        inputs.push(parens.into_bytes());

        let mut blocks = String::from("proc main() -> i32 { ");
        for _ in 0..depth {
            blocks.push_str("if true { ");
        }
        blocks.push_str("ret 0 ");
        for _ in 0..depth {
            blocks.push('}');
        }
        blocks.push('}');
        inputs.push(blocks.into_bytes());
    }
    // Pad up to 40+ adversarial variants
    let extra = [
        "\"",
        "'",
        "''",
        "'\\u{}'",
        "'\\u{110000}'",
        "\"\\q\"",
        "0b",
        "0o",
        "0x",
        "1..2",
        "...",
        ":::",
        "===",
        "proc",
        "proc ()",
        "data {",
        "flag {",
        "cmp 1 {",
        "at_ret",
        "catch",
        "trap",
        "raw {",
        "extern \"C\"",
        "\"line1\nline2\"",
        "/* /* nested */",
    ];
    for e in extra {
        inputs.push(e.as_bytes().to_vec());
    }

    let total = inputs.len();
    let handle = match std::thread::Builder::new()
        .name("adv-lex-parse".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            for (idx, bytes) in inputs.into_iter().enumerate() {
                let mut sm = SourceMap::new();
                if let Some(fid) = sm.add_file(format!("adv_{idx}.blt"), bytes.clone()) {
                    let mut interner = StringInterner::new();
                    let mut diags = DiagBag::new();
                    let ts = lex(fid, &bytes, &mut interner, &mut diags);
                    let ast = parse(&ts, &interner, &mut diags);
                    let _ = check(&ast, &interner, &mut diags);
                }
            }
        }) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("lexer-parser-adversarial FAIL: thread spawn failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = handle.join() {
        eprintln!("lexer-parser-adversarial FAIL: worker panicked: {e:?}");
        return ExitCode::FAILURE;
    }

    println!("lexer-parser-adversarial PASS: {total} adversarial inputs handled with 0 panics");
    ExitCode::SUCCESS
}

/// Algorithm #56 (`at-ret-cfg-torture`)
pub fn run_at_ret_cfg_torture() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_at_ret") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("at-ret-cfg-torture FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let src = r#"
inc sys.io

proc helper_lifo() -> void {
    at_ret { io.write_raw("1") }
    at_ret { io.write_raw("2") }
    if false {
        at_ret { io.write_raw("BAD") }
    }
    if true {
        at_ret { io.write_raw("3") }
    }
    ret
}

proc helper_loop() -> i32 {
    var i: i32 = 0
    rep {
        at_ret { io.write_raw("L") }
        i = i + 1
        if i == 2 { break }
        continue
    }
    ret i
}

proc helper_trap(do_trap: bool) -> i32!i32 {
    at_ret { io.write_raw("T") }
    if do_trap { trap 9 }
    ret 42
}

proc main() -> i32 {
    helper_lifo()
    io.write_raw("|")
    val n: i32 = helper_loop()
    if n != 2 { ret 10 }
    io.write_raw("|")
    val v: i32 = helper_trap(true) catch _e { ret 99 }
    if v != 99 { ret 11 }
    ret 0
}
"#;
    let interp = match run_interp(src, "at_ret_interp.blt") {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("at-ret-cfg-torture FAIL (interp): {e}");
            return ExitCode::FAILURE;
        }
    };
    let o0 = match compile_and_run(src, OptLevel::O0, &tmp, "at_ret_o0") {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("at-ret-cfg-torture FAIL (-O0): {e}");
            return ExitCode::FAILURE;
        }
    };
    let o2 = match compile_and_run(src, OptLevel::O2, &tmp, "at_ret_o2") {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("at-ret-cfg-torture FAIL (-O2): {e}");
            return ExitCode::FAILURE;
        }
    };
    let _ = fs::remove_dir_all(&tmp);

    if interp != o0 || interp != o2 || interp.0 != 99 || interp.1 != "321|LL|T" {
        eprintln!("at-ret-cfg-torture FAIL: interp={interp:?} o0={o0:?} o2={o2:?}");
        return ExitCode::FAILURE;
    }
    println!(
        "at-ret-cfg-torture PASS: interp/-O0/-O2 matched stdout={:?}",
        interp.1
    );
    ExitCode::SUCCESS
}

/// Algorithm #57 (`cmp-exhaustiveness-matrix`)
pub fn run_cmp_exhaustiveness_matrix() -> ExitCode {
    let invalid: [(&str, &str); 5] = [
        (
            "bool_non_exh",
            "proc main() -> i32 { val b: bool = true\nret cmp b { true : 1 } }",
        ),
        (
            "flag_non_exh",
            "flag Color { Red, Green, Blue }\nproc main() -> i32 { val c: Color = Color.Red\nret cmp c { Color.Red : 1, Color.Green : 2 } }",
        ),
        (
            "dup_arm",
            "proc main() -> i32 { val x: u8 = 1\nret cmp x { 1 : 10, 1 : 20, _ : 30 } }",
        ),
        (
            "unreachable_after_wild",
            "proc main() -> i32 { val x: i64 = 1\nret cmp x { _ : 0, 1 : 1 } }",
        ),
        (
            "type_mismatch_arm",
            "proc main() -> i32 { val b: bool = true\nret cmp b { 1 : 1, _ : 0 } }",
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for (name, src) in invalid {
        if check_source(src, name).is_ok() {
            failures.push(format!("{name}: invalid cmp was accepted"));
        }
    }
    let valid = r#"
flag Mode { A, B }
proc main() -> i32 {
    val b: bool = false
    val x: i8 = -5
    val m: Mode = Mode.B
    val r1: i32 = cmp b { true : 1, false : 2 }
    val r2: i32 = cmp x { -5 : 10, _ : 0 }
    val r3: i32 = cmp m { Mode.A : 1, Mode.B : 2 }
    ret r1 + r2 + r3 - 14
}
"#;
    if let Err(e) = check_source(valid, "cmp_valid") {
        failures.push(format!("cmp_valid rejected: {e}"));
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("cmp-exhaustiveness-matrix FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("cmp-exhaustiveness-matrix PASS: 5 invalid rejected, negative/flag/bool valid");
    ExitCode::SUCCESS
}

/// Algorithm #58 (`raw-boundary-audit`)
pub fn run_raw_boundary_audit() -> ExitCode {
    let cases: [(&str, &str); 6] = [
        (
            "deref_in_arg",
            "proc f(x: i32) -> i32 { ret x }\nproc main() -> i32 { var a: i32 = 1\nval p: i32* = &a\nret f(*p) }",
        ),
        (
            "ptr_index_outside_raw",
            "proc main() -> i32 { var a: i32 = 1\nval p: i32* = &a\nret p[0] }",
        ),
        (
            "st_vol_outside_raw",
            "proc main() -> i32 { var a: i32 = 1\nval p: i32* = &a\nst.vol(p, 2)\nret 0 }",
        ),
        (
            "ld_vol_outside_raw",
            "proc main() -> i32 { var a: i32 = 1\nval p: i32* = &a\nret ld.vol(p) }",
        ),
        (
            "raw_proc_outside_raw",
            "raw proc secret() -> i32 { ret 1 }\nproc main() -> i32 { ret secret() }",
        ),
        (
            "return_local_ptr",
            "proc leak() -> i32* { var x: i32 = 1\nret &x }\nproc main() -> i32 { ret 0 }",
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for (name, src) in cases {
        if check_source(src, name).is_ok() {
            failures.push(format!("{name}: unsafe op outside raw was accepted"));
        }
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("raw-boundary-audit FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "raw-boundary-audit PASS: {} unsafe boundaries enforced",
        cases.len()
    );
    ExitCode::SUCCESS
}

/// Algorithm #59 (`const-eval-boundary`)
pub fn run_const_eval_boundary() -> ExitCode {
    let invalid: [(&str, &str); 6] = [
        (
            "neg_i64_min",
            "const C: i64 = -(-9223372036854775807 - 1)\nproc main() -> i32 { ret 0 }",
        ),
        (
            "u64_max_plus_1",
            "const C: u64 = 18446744073709551615 + 1\nproc main() -> i32 { ret 0 }",
        ),
        (
            "div_zero",
            "const C: i64 = 10 / 0\nproc main() -> i32 { ret 0 }",
        ),
        (
            "shift_overflow",
            "const C: u64 = 1 << 64\nproc main() -> i32 { ret 0 }",
        ),
        (
            "u8_overflow",
            "const C: u8 = 256\nproc main() -> i32 { ret 0 }",
        ),
        (
            "cyclic_const",
            "const A: i64 = B\nconst B: i64 = A\nproc main() -> i32 { ret 0 }",
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for (name, src) in invalid {
        if check_source(src, name).is_ok() {
            failures.push(format!("{name}: invalid const eval was accepted"));
        }
    }
    let valid = "const MIN_I64: i64 = -9223372036854775808\nproc main() -> i32 { if MIN_I64 < 0 { ret 0 }\nret 1 }";
    if let Err(e) = check_source(valid, "const_valid") {
        failures.push(format!("const_valid rejected: {e}"));
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("const-eval-boundary FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("const-eval-boundary PASS: 6 invalid const boundaries rejected, i64::MIN valid");
    ExitCode::SUCCESS
}

/// Algorithm #60 (`type-cycle-stress`)
pub fn run_type_cycle_stress() -> ExitCode {
    let invalid: [(&str, &str); 3] = [
        (
            "self_cycle",
            "data A { a: A }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "mutual_cycle",
            "data A { b: B }\ndata B { c: C }\ndata C { a: A }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "array_cycle",
            "data A { arr: A[2] }\nproc main() -> i32 { ret 0 }",
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for (name, src) in invalid {
        if check_source(src, name).is_ok() {
            failures.push(format!("{name}: cyclic value type was accepted"));
        }
    }
    let valid = "data Node { next: Node*, children: Node[] }\nproc main() -> i32 { ret 0 }";
    if let Err(e) = check_source(valid, "cycle_broken_ptr_slice") {
        failures.push(format!("cycle_broken_ptr_slice rejected: {e}"));
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("type-cycle-stress FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "type-cycle-stress PASS: 3 cyclic value types rejected, *T / T[] cycle-breaking valid"
    );
    ExitCode::SUCCESS
}

fn collect_crate_error_codes(dir: &Path, out: &mut BTreeSet<String>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let p = entry.path();
        if p.is_dir() {
            collect_crate_error_codes(&p, out)?;
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            let bytes = fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
            let text = String::from_utf8_lossy(&bytes);
            let b = text.as_bytes();
            let mut i = 0usize;
            while i + 6 <= b.len() {
                if b[i] == b'"'
                    && b[i + 1] == b'E'
                    && b[i + 2] == b'0'
                    && b[i + 3].is_ascii_digit()
                    && b[i + 4].is_ascii_digit()
                    && b[i + 5].is_ascii_digit()
                    && i + 6 < b.len()
                    && b[i + 6] == b'"'
                {
                    let code = String::from_utf8_lossy(&b[i + 1..i + 6]).into_owned();
                    out.insert(code);
                    i += 7;
                    continue;
                }
                i += 1;
            }
        }
    }
    Ok(())
}

/// Algorithm #61 (`error-code-completeness`)
pub fn run_error_code_completeness() -> ExitCode {
    let mut crate_codes = BTreeSet::new();
    if let Err(e) = collect_crate_error_codes(Path::new("crates"), &mut crate_codes) {
        eprintln!("error-code-completeness FAIL: {e}");
        return ExitCode::FAILURE;
    }
    let fail_dir = Path::new("tests/fail");
    let entries = match fs::read_dir(fail_dir) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("error-code-completeness FAIL: cannot read tests/fail: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut test_codes = BTreeSet::new();
    let mut failures: Vec<String> = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                failures.push(format!("dir entry error: {e}"));
                continue;
            }
        };
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("blt") {
            continue;
        }
        let raw = match fs::read(&p) {
            Ok(b) => b,
            Err(e) => {
                failures.push(format!("read {}: {e}", p.display()));
                continue;
            }
        };
        let text = String::from_utf8_lossy(&raw);
        let Some(expected) = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("// expect-error:").map(str::trim))
        else {
            failures.push(format!("{}: missing `// expect-error:`", p.display()));
            continue;
        };
        test_codes.insert(expected.to_owned());

        let mut sm = SourceMap::new();
        let Some(fid) = sm.add_file(p.to_string_lossy().into_owned(), raw.clone()) else {
            failures.push(format!("{}: SourceMap::add_file failed", p.display()));
            continue;
        };
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, &raw, &mut interner, &mut diags);
        let mut ast = parse(&ts, &interner, &mut diags);
        let mut loader = ModuleLoader::new(
            Some(&p),
            &[fail_dir.to_path_buf(), Path::new("lib").to_path_buf()],
        );
        loader.resolve_and_merge(&mut ast, &mut sm, &mut interner, &mut diags);
        let _ = check(&ast, &interner, &mut diags);
        let rendered = diags.render(&sm);
        if !diags.has_errors() || !rendered.contains(expected) {
            failures.push(format!(
                "{}: expected `{expected}`, got:\n{rendered}",
                p.display()
            ));
        }
    }

    // E0010 is strictly a u32::MAX internal table-capacity overflow guard (untriggerable in finite RAM).
    crate_codes.remove("E0010");
    let missing: Vec<&String> = crate_codes.difference(&test_codes).collect();
    if !missing.is_empty() {
        failures.push(format!(
            "error codes in crates/ without tests/fail/ coverage: {missing:?}"
        ));
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("error-code-completeness FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "error-code-completeness PASS: all {} E0xxx codes in crates/ reproduced in tests/fail/",
        crate_codes.len()
    );
    ExitCode::SUCCESS
}
