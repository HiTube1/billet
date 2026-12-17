#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    reason = "test fixture failures must abort the test with context"
)]
use billet_diag::DiagBag;
use billet_ir::interp::{interpret_with_config, InterpConfig};
use billet_ir::lower::lower_with_sources;
use billet_ir::verify::verify_ir;
use billet_lexer::lex;
use billet_parser::parse;
use billet_sema::check;
use billet_span::{SourceMap, StringInterner};
use std::{fs, path::PathBuf, process::Command};

struct Fixture(PathBuf);
impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("repo")
            .join("target")
            .join(format!("v024-{tag}-{}", std::process::id()));
        fs::create_dir(&dir).expect("create test directory");
        Self(dir)
    }
    fn check(&self, src: &str, code: &str) -> String {
        fs::write(self.0.join("main.blt"), src).expect("write source");
        let result = Command::new(env!("CARGO_BIN_EXE_billet"))
            .current_dir(&self.0)
            .args(["check", "main.blt", "-I"])
            .arg(&self.0)
            .output()
            .expect("billet check");
        let err = String::from_utf8_lossy(&result.stderr).into_owned();
        assert_eq!(result.status.success(), code.is_empty(), "{src}\n{err}");
        assert!(err.contains(code), "{src}\n{err}");
        err
    }
    fn pair(&self, header: &str, body: &str, code: &str) -> String {
        fs::write(
            self.0.join("demo.bltl"),
            format!("\u{feff}lib demo\n{header}\nexport proc answer() -> i32\n"),
        )
        .expect("interface");
        fs::write(
            self.0.join("demo.blt"),
            format!("\u{feff}{body}\nexport proc answer() -> i32 {{ ret 42 }}\n"),
        )
        .expect("impl");
        self.check(
            "\u{feff}use demo\nproc main() -> i32 { ret demo.answer() }\n",
            code,
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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

#[test]
fn v024_bug1_float_cast_u64_max_literal_3way() {
    let dir = Fixture::new("float");
    let src = r"
proc main() -> i32 {
 val a: f64 = f64(18446744073709551615)
 val b: f32 = f32(18446744073709551615)
 if a != 18446744073709551616.0 { ret 1 }
 if b != 18446744073709551616.0 { ret 2 }
 ret 42
}
";
    assert_three_way(&dir, src, 42);
}

fn assert_three_way(dir: &Fixture, src: &str, exit: i32) {
    let expected = run_interp(src, "main.blt").expect("interpret");
    assert_eq!(expected, (exit, String::new()));
    dir.check(src, "");
    for opt in ["-O0", "-O2"] {
        let exe = dir
            .0
            .join(format!("program{opt}{}", std::env::consts::EXE_SUFFIX));
        let build = Command::new(env!("CARGO_BIN_EXE_billet"))
            .current_dir(&dir.0)
            .args(["build", opt, "main.blt", "-o"])
            .arg(&exe)
            .output()
            .expect("build");
        assert!(
            build.status.success(),
            "{}",
            String::from_utf8_lossy(&build.stderr)
        );
        let run = Command::new(exe).output().expect("run");
        assert_eq!(run.status.code(), Some(expected.0));
        assert_eq!(run.stdout, expected.1.as_bytes());
        assert!(run.stderr.is_empty());
    }
}

#[test]
fn v024_bug6_bltl_rejects_export_const_value_mismatch() {
    let dir = Fixture::new("const");
    for (ty, lhs, rhs) in [
        ("i32", "100", "999"),
        ("i32", "-1", "1"),
        ("bool", "true", "false"),
        ("f64", "-0.0", "0.0"),
        ("byte", "'A'", "'B'"),
        ("byte[]", "\"a\"", "\"b\""),
    ] {
        let decl = |value: &str| format!("export const X: {ty} = {value}");
        assert!(dir
            .pair(&decl(lhs), &decl(rhs), "E0222")
            .contains("value mismatch"));
        if ty != "byte[]" {
            dir.pair(&decl(lhs), &decl(lhs), "");
        }
    }
}

#[test]
fn v024_bug7_bltl_rejects_unlisted_export_const_data_flag() {
    let dir = Fixture::new("exports");
    for decl in ["const X: i32 = 1", "data X { a: i32 }", "flag X { A, }"] {
        dir.pair("", &format!("export {decl}"), "E0222");
        dir.pair("", decl, "");
    }
}

#[test]
fn v024_bug8_lexer_accepts_utf8_bom_blt_and_bltl() {
    let dir = Fixture::new("bom");
    dir.pair("", "", "");
    let err = dir.check("\u{feff}$", "E0011");
    assert!(err.contains(":1:1"), "{err}");
}

#[test]
fn v024_bug12_rejects_chained_error_union() {
    let dir = Fixture::new("union");
    for ty in ["i32", "void"] {
        let src =
            format!("proc f() -> {ty}!i32!i32 {{ trap 1 }}\nproc main() -> i32 {{ ret 0 }}\n");
        assert!(dir.check(&src, "E0207").contains("chained error unions"));
    }
}

#[test]
fn v024_bug13_e0215_no_stale_v02_message() {
    let err = Fixture::new("opt").check(
        "proc main() -> i32 {\nval x: i32? = zero\nret 0\n}\n",
        "E0215",
    );
    assert!(err.contains("not yet supported") && !err.contains("planned for v0.2"));
}

#[test]
fn v024_bug15_rejects_f32_literal_overflow_in_val_and_const() {
    let dir = Fixture::new("overflow");
    for num in ["1e50", "-1e50"] {
        for src in [
            format!("const X: f32 = {num}\nproc main() -> i32 {{ ret 0 }}\n"),
            format!("proc main() -> i32 {{\nval x: f32 = {num}\nret 0\n}}\n"),
        ] {
            assert!(dir.check(&src, "E0207").contains("overflows f32"));
        }
    }
    dir.check(
        "proc main() -> i32 {\nval x: f64 = 1e50\nval y: f32 = f32(x)\nret 0\n}\n",
        "",
    );
}

#[test]
fn safety_mutable_out_parameter_tracks_local_borrows() {
    let dir = Fixture::new("borrow");
    for dest in ["slots", "slots[0..1]", "alias"] {
        let src = format!(
            r#"
proc store(out: mut byte[][], value: byte[]) {{
    out[0] = value
}}
proc select_value() -> byte[] {{
    var slots: byte[][1] = ["default"]
    val alias: mut byte[][] = slots
    var local: byte[2] = [1,2]
    store({dest},local)
    ret slots[0]
}}
proc main() -> i32 {{ ret 0 }}
"#
        );
        dir.check(&src, "E0216");
    }
}

#[test]
fn safety_mutable_out_parameter_accepts_caller_data_3way() {
    let dir = Fixture::new("borrow_ok");
    let src = r#"
proc store(out: mut byte[][], value: byte[]) {
    out[0] = value
}
proc select_value(input: byte[]) -> byte[] {
    var slots: byte[][1] = ["default"]
    store(slots,input)
    ret slots[0]
}
proc main() -> i32 {
    val text: byte[] = select_value("ok")
    if text.len != 2 { ret 1 }
    if text[0] != 'o' { ret 2 }
    ret 42
}
"#;
    assert_three_way(&dir, src, 42);
}
