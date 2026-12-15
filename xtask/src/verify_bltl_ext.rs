//! Algorithms #62-#68:
//! bltL transitive alias collisions, multihop shadowing, signature drift,
//! path/header fuzzing, cycles/diamonds, FFI extern types, and order determinism.

use crate::util::{create_private_temp_dir, sha256_hex};
use billet_bltl::ModuleLoader;
use billet_codegen_x64::{compile_with_kind, EmitKind, Target};
use billet_diag::DiagBag;
use billet_ir::interp::{interpret_with_config, InterpConfig};
use billet_ir::lower::lower_with_sources;
use billet_ir::opt::optimize;
use billet_ir::verify::verify_ir;
use billet_ir::OptLevel;
use billet_lexer::lex;
use billet_linker::link;
use billet_parser::parse;
use billet_sema::check;
use billet_span::{SourceMap, StringInterner};
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn write_files(root: &Path, files: &[(&str, &str)]) -> Result<(), String> {
    for (rel, content) in files {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::write(&p, content).map_err(|e| format!("write {}: {e}", p.display()))?;
    }
    Ok(())
}

fn compile_project(root: &Path, entry_rel: &str, expect_ok: bool) -> Result<Vec<u8>, String> {
    let entry_path = root.join(entry_rel);
    let src = fs::read(&entry_path).map_err(|e| format!("read {}: {e}", entry_path.display()))?;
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
        return Ok(Vec::new());
    }
    if !expect_ok {
        return Err("expected compile error, but succeeded".into());
    }
    let ir = lower_with_sources(&ast, &typed, &interner, Some(&sm));
    let verified = verify_ir(ir).map_err(|e| format!("IR verify failed: {e:?}"))?;
    let res = interpret_with_config(&verified, InterpConfig::default())
        .map_err(|e| format!("interp error: {e:?}"))?;
    if res.exit_code != 0 {
        return Err(format!("unexpected exit_code={}", res.exit_code));
    }
    let opt = optimize(verified, OptLevel::O0).map_err(|e| format!("opt failed: {e:?}"))?;
    let target = if cfg!(windows) {
        Target::Win64
    } else {
        Target::LinuxX64
    };
    let obj = compile_with_kind(&opt, target, EmitKind::Executable)?;
    link(&obj).map_err(|e| format!("link failed: {e}"))
}

/// Algorithm #62 (`bltl-transitive-alias-matrix`)
pub fn run_bltl_transitive_alias_matrix() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_bltl_alias") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bltl-transitive-alias-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures = Vec::new();
    for depth in 0..=3usize {
        let sub = tmp.join(format!("d{depth}"));
        let mut files: Vec<(String, String)> = vec![
            (
                "a/util.bltl".into(),
                "lib a.util\nexport proc f() -> i32\n".into(),
            ),
            (
                "a/util.blt".into(),
                "lib a.util\nexport proc f() -> i32 { ret 1 }\n".into(),
            ),
            (
                "b/util.bltl".into(),
                "lib b.util\nexport proc g() -> i32\n".into(),
            ),
            (
                "b/util.blt".into(),
                "lib b.util\nexport proc g() -> i32 { ret 2 }\n".into(),
            ),
        ];
        if depth == 0 {
            files.push((
                "main.blt".into(),
                "use a.util\nuse b.util\nproc main() -> i32 { ret util.f() }\n".into(),
            ));
        } else {
            files.push((
                "main.blt".into(),
                "use hop1\nproc main() -> i32 { ret hop1.run() }\n".into(),
            ));
            for h in 1..=depth {
                if h < depth {
                    let next = h + 1;
                    files.push((
                        format!("hop{h}.bltl"),
                        format!("lib hop{h}\nexport proc run() -> i32\n"),
                    ));
                    files.push((
                        format!("hop{h}.blt"),
                        format!(
                            "lib hop{h}\nuse hop{next}\nexport proc run() -> i32 {{ ret hop{next}.run() }}\n"
                        ),
                    ));
                } else {
                    files.push((
                        format!("hop{h}.bltl"),
                        format!("lib hop{h}\nexport proc run() -> i32\n"),
                    ));
                    files.push((
                        format!("hop{h}.blt"),
                        format!(
                            "lib hop{h}\nuse a.util\nuse b.util\nexport proc run() -> i32 {{ ret util.f() }}\n"
                        ),
                    ));
                }
            }
        }
        let refs: Vec<(&str, &str)> = files
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        if let Err(e) = write_files(&sub, &refs) {
            failures.push(format!("depth {depth}: {e}"));
            continue;
        }
        if let Err(e) = compile_project(&sub, "main.blt", false) {
            failures.push(format!("depth {depth}: {e}"));
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("bltl-transitive-alias-matrix FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("bltl-transitive-alias-matrix PASS: depths 0..=3 alias collisions rejected");
    ExitCode::SUCCESS
}

/// Algorithm #63 (`bltl-multihop-shadowing`)
pub fn run_bltl_multihop_shadowing() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_bltl_shadow") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bltl-multihop-shadowing FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let files = [
        (
            "leaf.bltl",
            "lib leaf\nexport const C: i32 = 7\nexport data Box { v: i32 }\nexport flag F { A, B }\nexport proc val_fn() -> i32\n",
        ),
        (
            "leaf.blt",
            "lib leaf\nexport const C: i32 = 7\nexport data Box { v: i32 }\nexport flag F { A, B }\nexport proc val_fn() -> i32 { ret 42 }\n",
        ),
        ("mid.bltl", "lib mid\nexport proc check(leaf: i32) -> i32\n"),
        (
            "mid.blt",
            "lib mid\nuse leaf\nexport proc check(leaf: i32) -> i32 {\n  val val_fn: i32 = leaf + 1\n  if true { val C: i32 = 10\n    if val_fn + C != 21 { ret 1 }\n  }\n  ret 0\n}\n",
        ),
        (
            "main.blt",
            "use mid\nuse leaf\nproc main() -> i32 {\n  if mid.check(10) != 0 { ret 1 }\n  if leaf.C != 7 { ret 2 }\n  if leaf.val_fn() != 42 { ret 3 }\n  ret 0\n}\n",
        ),
    ];
    let res = write_files(&tmp, &files).and_then(|()| compile_project(&tmp, "main.blt", true));
    let _ = fs::remove_dir_all(&tmp);
    match res {
        Ok(_) => {
            println!("bltl-multihop-shadowing PASS: multihop shadowing verified");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("bltl-multihop-shadowing FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Algorithm #64 (`bltl-signature-drift`)
pub fn run_bltl_signature_drift() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_bltl_drift") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bltl-signature-drift FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cases: [(&str, &str, &str); 12] = [
        (
            "param_ty",
            "lib m\nexport proc f(x: i32) -> i32\n",
            "lib m\nexport proc f(x: i64) -> i32 { ret 0 }\n",
        ),
        (
            "ret_ty",
            "lib m\nexport proc f() -> i32\n",
            "lib m\nexport proc f() -> i64 { ret 0 }\n",
        ),
        (
            "raw_mismatch",
            "lib m\nexport raw proc f() -> i32\n",
            "lib m\nexport proc f() -> i32 { ret 0 }\n",
        ),
        (
            "mut_slice",
            "lib m\nexport proc f(s: mut byte[]) -> i32\n",
            "lib m\nexport proc f(s: byte[]) -> i32 { ret 0 }\n",
        ),
        (
            "extra_export_bltl",
            "lib m\nexport proc f() -> i32\nexport proc g() -> i32\n",
            "lib m\nexport proc f() -> i32 { ret 0 }\n",
        ),
        (
            "missing_export_bltl",
            "lib m\nexport proc f() -> i32\n",
            "lib m\nexport proc f() -> i32 { ret 0 }\nexport proc g() -> i32 { ret 1 }\n",
        ),
        (
            "data_field_order",
            "lib m\nexport data S { a: i32, b: i64 }\n",
            "lib m\nexport data S { b: i64, a: i32 }\n",
        ),
        (
            "data_field_ty",
            "lib m\nexport data S { a: i32 }\n",
            "lib m\nexport data S { a: u32 }\n",
        ),
        (
            "flag_count",
            "lib m\nexport flag E { A, B }\n",
            "lib m\nexport flag E { A, B, C }\n",
        ),
        (
            "flag_name",
            "lib m\nexport flag E { A, B }\n",
            "lib m\nexport flag E { A, X }\n",
        ),
        (
            "const_ty",
            "lib m\nexport const K: i32 = 1\n",
            "lib m\nexport const K: i64 = 1\n",
        ),
        (
            "proc_arity",
            "lib m\nexport proc f(a: i32, b: i32) -> i32\n",
            "lib m\nexport proc f(a: i32) -> i32 { ret a }\n",
        ),
    ];

    let mut failures = Vec::new();
    for (name, bltl, blt) in cases {
        let sub = tmp.join(name);
        let files = [
            ("m.bltl", bltl),
            ("m.blt", blt),
            ("main.blt", "use m\nproc main() -> i32 { ret 0 }\n"),
        ];
        if let Err(e) =
            write_files(&sub, &files).and_then(|()| compile_project(&sub, "main.blt", false))
        {
            failures.push(format!("{name}: {e}"));
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("bltl-signature-drift FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("bltl-signature-drift PASS: all 12 .bltl/.blt mismatches rejected");
    ExitCode::SUCCESS
}

/// Algorithm #65 (`bltl-path-header-fuzz`)
pub fn run_bltl_path_header_fuzz() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_bltl_hdr") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bltl-path-header-fuzz FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cases: [(&str, [(&str, &str); 3]); 4] = [
        (
            "header_mismatch",
            [
                ("a/b.bltl", "lib a.wrong\nexport proc f() -> i32\n"),
                ("a/b.blt", "lib a.wrong\nexport proc f() -> i32 { ret 0 }\n"),
                ("main.blt", "use a.b\nproc main() -> i32 { ret b.f() }\n"),
            ],
        ),
        (
            "missing_impl_blt",
            [
                ("m.bltl", "lib m\nexport proc f() -> i32\n"),
                ("unused.txt", "no companion .blt\n"),
                ("main.blt", "use m\nproc main() -> i32 { ret m.f() }\n"),
            ],
        ),
        (
            "dup_export",
            [
                (
                    "m.bltl",
                    "lib m\nexport proc f() -> i32\nexport proc f() -> i32\n",
                ),
                ("m.blt", "lib m\nexport proc f() -> i32 { ret 0 }\n"),
                ("main.blt", "use m\nproc main() -> i32 { ret m.f() }\n"),
            ],
        ),
        (
            "case_mismatch",
            [
                ("m.bltl", "lib M\nexport proc f() -> i32\n"),
                ("m.blt", "lib M\nexport proc f() -> i32 { ret 0 }\n"),
                ("main.blt", "use m\nproc main() -> i32 { ret m.f() }\n"),
            ],
        ),
    ];
    let mut failures = Vec::new();
    for (name, files) in cases {
        let sub = tmp.join(name);
        if let Err(e) =
            write_files(&sub, &files).and_then(|()| compile_project(&sub, "main.blt", false))
        {
            failures.push(format!("{name}: {e}"));
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("bltl-path-header-fuzz FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("bltl-path-header-fuzz PASS: 4 header/path anomalies rejected");
    ExitCode::SUCCESS
}

/// Algorithm #66 (`bltl-graph-cycle-diamond`)
pub fn run_bltl_graph_cycle_diamond() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_bltl_diamond") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bltl-graph-cycle-diamond FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failures = Vec::new();
    let self_dir = tmp.join("self_imp");
    if let Err(e) = write_files(
        &self_dir,
        &[
            ("a.bltl", "lib a\nexport proc f() -> i32\n"),
            ("a.blt", "lib a\nuse a\nexport proc f() -> i32 { ret 1 }\n"),
            ("main.blt", "use a\nproc main() -> i32 { ret a.f() }\n"),
        ],
    )
    .and_then(|()| compile_project(&self_dir, "main.blt", false))
    {
        failures.push(format!("self_imp: {e}"));
    }

    let cyc_dir = tmp.join("cyc3");
    if let Err(e) = write_files(
        &cyc_dir,
        &[
            ("a.bltl", "lib a\nexport proc f() -> i32\n"),
            (
                "a.blt",
                "lib a\nuse b\nexport proc f() -> i32 { ret b.f() }\n",
            ),
            ("b.bltl", "lib b\nexport proc f() -> i32\n"),
            (
                "b.blt",
                "lib b\nuse c\nexport proc f() -> i32 { ret c.f() }\n",
            ),
            ("c.bltl", "lib c\nexport proc f() -> i32\n"),
            (
                "c.blt",
                "lib c\nuse a\nexport proc f() -> i32 { ret a.f() }\n",
            ),
            ("main.blt", "use a\nproc main() -> i32 { ret a.f() }\n"),
        ],
    )
    .and_then(|()| compile_project(&cyc_dir, "main.blt", false))
    {
        failures.push(format!("cyc3: {e}"));
    }

    let dia_dir = tmp.join("diamond");
    if let Err(e) = write_files(
        &dia_dir,
        &[
            (
                "shared.bltl",
                "lib shared\nexport data Pair { x: i32, y: i32 }\nexport flag Tag { One, Two }\n",
            ),
            (
                "shared.blt",
                "lib shared\nexport data Pair { x: i32, y: i32 }\nexport flag Tag { One, Two }\n",
            ),
            (
                "left.bltl",
                "lib left\nuse shared\nexport proc make() -> Pair\n",
            ),
            (
                "left.blt",
                "lib left\nuse shared\nexport proc make() -> Pair { ret Pair { x: 10, y: 20 } }\n",
            ),
            (
                "right.bltl",
                "lib right\nuse shared\nexport proc sum(p: Pair, t: Tag) -> i32\n",
            ),
            (
                "right.blt",
                "lib right\nuse shared\nexport proc sum(p: Pair, t: Tag) -> i32 { val k: i32 = cmp t { Tag.One : 1, Tag.Two : 2 }\nret p.x + p.y + k }\n",
            ),
            (
                "main.blt",
                "use shared\nuse left\nuse right\nproc main() -> i32 { val p: Pair = left.make()\nif right.sum(p, Tag.Two) != 32 { ret 1 }\nret 0 }\n",
            ),
        ],
    )
    .and_then(|()| compile_project(&dia_dir, "main.blt", true))
    {
        failures.push(format!("diamond: {e}"));
    }

    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("bltl-graph-cycle-diamond FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("bltl-graph-cycle-diamond PASS: self/3-cycle rejected, diamond data/flag passed");
    ExitCode::SUCCESS
}

/// Algorithm #67 (`ffi-extern-type-matrix`)
pub fn run_ffi_extern_type_matrix() -> ExitCode {
    let invalid: [(&str, &str); 6] = [
        (
            "slice_param",
            "extern \"C\" (\"k.dll\", \"libc.so.6\") { proc c_fn(s: byte[]) -> i32 }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "slice_ret",
            "extern \"C\" (\"k.dll\", \"libc.so.6\") { proc c_fn() -> byte[] }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "err_union_ret",
            "extern \"C\" (\"k.dll\", \"libc.so.6\") { proc c_fn() -> i32!i32 }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "array_param",
            "extern \"C\" (\"k.dll\", \"libc.so.6\") { proc c_fn(a: i32[4]) -> i32 }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "big_data_param",
            "data Big { a: i64, b: i64 }\nextern \"C\" (\"k.dll\", \"libc.so.6\") { proc c_fn(s: Big) -> i32 }\nproc main() -> i32 { ret 0 }",
        ),
        (
            "float_data_param",
            "data Flt { x: f64 }\nextern \"C\" (\"k.dll\", \"libc.so.6\") { proc c_fn(s: Flt) -> i32 }\nproc main() -> i32 { ret 0 }",
        ),
    ];
    let mut failures = Vec::new();
    for (name, src) in invalid {
        let mut sm = SourceMap::new();
        let Some(fid) = sm.add_file(name, src.as_bytes().to_vec()) else {
            failures.push(format!("{name}: SourceMap failed"));
            continue;
        };
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, src.as_bytes(), &mut interner, &mut diags);
        let ast = parse(&ts, &interner, &mut diags);
        let _ = check(&ast, &interner, &mut diags);
        let rendered = diags.render(&sm);
        if !diags.has_errors() || !rendered.contains("E0221") {
            failures.push(format!("{name}: expected E0221, got:\n{rendered}"));
        }
    }

    let valid = "extern \"C\" (\"k.dll\", \"libc.so.6\") { proc c_ok(a: i32, b: u64, c: f64, p: byte*) -> void }\nproc main() -> i32 { ret 0 }";
    let mut sm = SourceMap::new();
    if let Some(fid) = sm.add_file("valid_extern", valid.as_bytes().to_vec()) {
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, valid.as_bytes(), &mut interner, &mut diags);
        let ast = parse(&ts, &interner, &mut diags);
        let _ = check(&ast, &interner, &mut diags);
        if diags.has_errors() {
            failures.push(format!("valid_extern failed:\n{}", diags.render(&sm)));
        }
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("ffi-extern-type-matrix FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "ffi-extern-type-matrix PASS: 6 unsafe FFI types rejected (E0221), scalars/ptr/void valid"
    );
    ExitCode::SUCCESS
}

/// Algorithm #68 (`bltl-order-determinism`)
pub fn run_bltl_order_determinism() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_bltl_det") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("bltl-order-determinism FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let a = tmp.join("order_a");
    let b = tmp.join("order_b");
    let res_a = write_files(
        &a,
        &[
            ("m1.bltl", "lib m1\nexport proc f1() -> i32\n"),
            ("m1.blt", "lib m1\nexport proc f1() -> i32 { ret 10 }\n"),
            ("m2.bltl", "lib m2\nexport proc f2() -> i32\n"),
            ("m2.blt", "lib m2\nexport proc f2() -> i32 { ret 20 }\n"),
            (
                "main.blt",
                "use m1\nuse m2\nproc main() -> i32 { if m1.f1() + m2.f2() != 30 { ret 1 }\nret 0 }\n",
            ),
        ],
    )
    .and_then(|()| compile_project(&a, "main.blt", true));

    let res_b = write_files(
        &b,
        &[
            ("m2.bltl", "lib m2\nexport proc f2() -> i32\n"),
            ("m2.blt", "lib m2\nexport proc f2() -> i32 { ret 20 }\n"),
            ("m1.bltl", "lib m1\nexport proc f1() -> i32\n"),
            ("m1.blt", "lib m1\nexport proc f1() -> i32 { ret 10 }\n"),
            (
                "main.blt",
                "use m2\nuse m1\nproc main() -> i32 { if m1.f1() + m2.f2() != 30 { ret 1 }\nret 0 }\n",
            ),
        ],
    )
    .and_then(|()| compile_project(&b, "main.blt", true));

    let _ = fs::remove_dir_all(&tmp);
    match (res_a, res_b) {
        (Ok(ba), Ok(bb)) => {
            let ha = sha256_hex(&ba);
            let hb = sha256_hex(&bb);
            if ha != hb {
                eprintln!("bltl-order-determinism FAIL: sha256 mismatch {ha} != {hb}");
                return ExitCode::FAILURE;
            }
            println!("bltl-order-determinism PASS: bit-identical output sha256={ha}");
            ExitCode::SUCCESS
        }
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("bltl-order-determinism FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}
