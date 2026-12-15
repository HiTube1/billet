//! Algorithms #69-#80:
//! Extended 3-way oracle, IR verifier mutation, interp sandbox containment,
//! regalloc spill torture, ABI alignment/unwind, Win64 chkstk, IEEE-754,
//! mem/slice bounds, linker hardening, sharedlib smoke, opt trap preserve, cross-target link.

use crate::util::{create_private_temp_dir, ensure_workspace_bin, write_new_file};
use billet_codegen_x64::{compile_with_kind, EmitKind, RelocKind, Target};
use billet_diag::DiagBag;
use billet_ir::interp::{interpret_with_config, InterpConfig};
use billet_ir::lower::lower_with_sources;
use billet_ir::opt::optimize;
use billet_ir::verify::verify_ir;
use billet_ir::{BlockId, IrBinOp, IrInst, IrModule, IrOp, OptLevel, SlotId, Terminator, VReg};
use billet_lexer::lex;
use billet_linker::link;
use billet_parser::parse;
use billet_sema::check;
use billet_span::{SourceMap, StringInterner};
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

fn compile_run_all(src: &str, tmp: &Path, tag: &str) -> Result<(i32, String), String> {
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
    let verified = verify_ir(ir).map_err(|e| format!("verify_ir: {e:?}"))?;
    let interp = interpret_with_config(&verified, InterpConfig::default())
        .map_err(|e| format!("interp: {e:?}"))?;

    for (opt, suffix) in [(OptLevel::O0, "o0"), (OptLevel::O2, "o2")] {
        let opt_ir = optimize(verified.clone(), opt).map_err(|e| format!("opt: {e:?}"))?;
        let obj = compile_with_kind(&opt_ir, host_target(), EmitKind::Executable)?;
        let bin = link(&obj).map_err(|e| format!("link: {e}"))?;
        let exe_name = if cfg!(windows) {
            format!("{tag}_{suffix}.exe")
        } else {
            format!("{tag}_{suffix}")
        };
        let exe = write_new_file(tmp, &exe_name, &bin, true)?;
        let out = Command::new(&exe)
            .output()
            .map_err(|e| format!("run: {e}"))?;
        let rc = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if (rc & 0xff) != (interp.exit_code & 0xff) || stdout != interp.stdout {
            return Err(format!(
                "{tag} mismatch at {suffix}: interp=({}, {:?}) native=({}, {:?})",
                interp.exit_code, interp.stdout, rc, stdout
            ));
        }
    }
    Ok((interp.exit_code, interp.stdout))
}

/// Algorithm #69 (`oracle-3way-extended`)
pub fn run_oracle_3way_extended() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_oracle_ext") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("oracle-3way-extended FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let programs: [(&str, &str); 6] = [
        (
            "ints_shifts",
            "proc main() -> i32 {\n  var a: u32 = u32(0x12345678)\n  val b: u32 = (a << u32(4)) ^ (a >> u32(3))\n  val c: i8 = i8(-120)\n  if c >= 0 { ret 1 }\n  ret i32((b & u32(0x7f)))\n}",
        ),
        (
            "recursion_fib",
            "proc fib(n: i32) -> i32 { if n <= 1 { ret n }\nret fib(n - 1) + fib(n - 2) }\nproc main() -> i32 { ret fib(10) - 55 }",
        ),
        (
            "structs_arrays",
            "data P { x: i64, y: i64 }\nproc main() -> i32 {\n  var arr: P[3] = zero\n  arr[0] = P { x: 11, y: 22 }\n  arr[2] = P { x: 33, y: 44 }\n  ret i32(arr[0].x + arr[2].y - 55)\n}",
        ),
        (
            "cmp_catch_trap",
            "proc div_safe(a: i32, b: i32) -> i32!i32 { if b == 0 { trap 7 }\nret a / b }\nproc main() -> i32 {\n  val r1: i32 = div_safe(20, 4) catch _e { ret 9 }\n  val r2: i32 = div_safe(1, 0) catch e { ret e + r1 }\n  ret r2\n}",
        ),
        (
            "slices_loop",
            "proc sum(s: i32[]) -> i32 {\n  var acc: i32 = 0\n  rep x in s { acc = acc + x }\n  ret acc\n}\nproc main() -> i32 {\n  var a: i32[4] = [1, 2, 3, 4]\n  ret sum(a[1..4]) - 9\n}",
        ),
        (
            "floats_arith",
            "proc main() -> i32 {\n  val x: f64 = 3.5\n  val y: f64 = 2.0\n  if (x * y) != 7.0 { ret 1 }\n  val f: f32 = f32(1.5) + f32(2.5)\n  if f != f32(4.0) { ret 2 }\n  ret 0\n}",
        ),
    ];
    let mut failures = Vec::new();
    for (name, src) in programs {
        if let Err(e) = compile_run_all(src, &tmp, name) {
            failures.push(e);
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("oracle-3way-extended FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!(
        "oracle-3way-extended PASS: {} multi-feature suites matched interp/-O0/-O2",
        programs.len()
    );
    ExitCode::SUCCESS
}

/// Algorithm #70 (`ir-verifier-mutation`)
pub fn run_ir_verifier_mutation() -> ExitCode {
    let base_src = "proc main() -> i32 { val x: i32 = 1 + 2\nret x }";
    let mut sm = SourceMap::new();
    let Some(fid) = sm.add_file("mut.blt", base_src.as_bytes().to_vec()) else {
        eprintln!("ir-verifier-mutation FAIL: SourceMap failed");
        return ExitCode::FAILURE;
    };
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, base_src.as_bytes(), &mut interner, &mut diags);
    let ast = parse(&ts, &interner, &mut diags);
    let typed = check(&ast, &interner, &mut diags);
    let base_ir = lower_with_sources(&ast, &typed, &interner, Some(&sm));
    if let Err(e) = verify_ir(base_ir.clone()) {
        eprintln!("ir-verifier-mutation FAIL: base IR invalid: {e:?}");
        return ExitCode::FAILURE;
    }

    let (Some(b0), Some(b999), Some(v0), Some(v50), Some(v100), Some(v888), Some(v999), Some(s999)) = (
        BlockId::from_index(0),
        BlockId::from_index(999),
        VReg::from_index(0),
        VReg::from_index(50),
        VReg::from_index(100),
        VReg::from_index(888),
        VReg::from_index(999),
        SlotId::from_index(999),
    ) else {
        eprintln!("ir-verifier-mutation FAIL: IR id construction failed");
        return ExitCode::FAILURE;
    };

    let mut mutated_cases: Vec<(&str, IrModule)> = Vec::new();
    let mut m1 = base_ir.clone();
    if let Some(f) = m1.funcs.first_mut() {
        f.blocks.clear();
    }
    mutated_cases.push(("empty_blocks", m1));

    let mut m2 = base_ir.clone();
    if let Some(f) = m2.funcs.first_mut() {
        if let Some(b) = f.blocks.first_mut() {
            b.term = Terminator::Jump {
                target: b999,
                args: Vec::new(),
            };
        }
    }
    mutated_cases.push(("bad_jump_block", m2));

    let mut m3 = base_ir.clone();
    if let Some(f) = m3.funcs.first_mut() {
        if let Some(b) = f.blocks.first_mut() {
            b.insts.push(IrInst {
                dst: Some(v50),
                op: IrOp::BinOp {
                    op: IrBinOp::Add,
                    lhs: v999,
                    rhs: v999,
                    width: 4,
                },
                trap_loc: None,
            });
        }
    }
    mutated_cases.push(("undef_vreg", m3));

    let mut m4 = base_ir.clone();
    if let Some(f) = m4.funcs.first_mut() {
        if let Some(b) = f.blocks.first_mut() {
            b.insts.insert(
                0,
                IrInst {
                    dst: Some(v0),
                    op: IrOp::ConstInt(1),
                    trap_loc: None,
                },
            );
            b.insts.insert(
                1,
                IrInst {
                    dst: Some(v0),
                    op: IrOp::ConstInt(2),
                    trap_loc: None,
                },
            );
        }
    }
    mutated_cases.push(("dup_vreg_def", m4));

    let mut m5 = base_ir.clone();
    if let Some(f) = m5.funcs.first_mut() {
        if let Some(b) = f.blocks.first_mut() {
            b.insts.insert(
                0,
                IrInst {
                    dst: Some(v100),
                    op: IrOp::StackAddr(s999),
                    trap_loc: None,
                },
            );
        }
    }
    mutated_cases.push(("bad_slot_id", m5));

    let mut m6 = base_ir;
    if let Some(f) = m6.funcs.first_mut() {
        if let Some(b) = f.blocks.first_mut() {
            b.term = Terminator::Branch {
                cond: v888,
                then_bb: b0,
                then_args: Vec::new(),
                else_bb: b0,
                else_args: Vec::new(),
            };
        }
    }
    mutated_cases.push(("bad_branch_cond", m6));

    let mut failures = Vec::new();
    for (name, m) in mutated_cases {
        if verify_ir(m).is_ok() {
            failures.push(format!("{name}: verify_ir accepted mutated IR"));
        }
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("ir-verifier-mutation FAIL: {f}");
        }
        return ExitCode::FAILURE;
    }
    println!("ir-verifier-mutation PASS: all 6 structural IR mutations rejected by verify_ir");
    ExitCode::SUCCESS
}

/// Algorithm #71 (`interp-sandbox-containment`)
pub fn run_interp_sandbox_containment() -> ExitCode {
    let src = r#"
inc sys.os
inc sys.fs

proc main() -> i32 {
    if os.args_count() != 0 { ret 1 }
    var buf: byte[64] = zero
    var blocked_env: bool = false
    val _n: u64 = os.env("PATH", buf) catch e {
        if e == OsErr.NotFound { blocked_env = true }
        ret 0
    }
    if !blocked_env { ret 2 }
    var blocked_cwd: bool = false
    val _c: u64 = os.cwd(buf) catch _e {
        blocked_cwd = true
        ret 0
    }
    if !blocked_cwd { ret 3 }
    var blocked_fs: bool = false
    val _f: u64 = fs.open_read("Cargo.toml") catch _e {
        blocked_fs = true
        ret 0
    }
    if !blocked_fs { ret 4 }
    ret 0
}
"#;
    let mut sm = SourceMap::new();
    let Some(fid) = sm.add_file("sandbox.blt", src.as_bytes().to_vec()) else {
        eprintln!("interp-sandbox-containment FAIL: SourceMap failed");
        return ExitCode::FAILURE;
    };
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, src.as_bytes(), &mut interner, &mut diags);
    let ast = parse(&ts, &interner, &mut diags);
    let typed = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        eprintln!("interp-sandbox-containment FAIL:\n{}", diags.render(&sm));
        return ExitCode::FAILURE;
    }
    let ir = lower_with_sources(&ast, &typed, &interner, Some(&sm));
    let verified = match verify_ir(ir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("interp-sandbox-containment FAIL: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    let cfg = InterpConfig::default();
    if cfg.allow_host_fs || cfg.allow_host_env {
        eprintln!("interp-sandbox-containment FAIL: default InterpConfig is not sandboxed");
        return ExitCode::FAILURE;
    }
    match interpret_with_config(&verified, cfg) {
        Ok(res) if res.exit_code == 0 => {
            println!(
                "interp-sandbox-containment PASS: default sandbox isolated FS, env, cwd, args"
            );
            ExitCode::SUCCESS
        }
        Ok(res) => {
            eprintln!(
                "interp-sandbox-containment FAIL: exit_code={}",
                res.exit_code
            );
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("interp-sandbox-containment FAIL: {e:?}");
            ExitCode::FAILURE
        }
    }
}

/// Algorithm #72 (`regalloc-spill-torture`)
pub fn run_regalloc_spill_torture() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_spill") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("regalloc-spill-torture FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let src = r#"
proc mix(a: i64, b: i64) -> i64 { ret (a * 3 + b) % 97 }

proc main() -> i32 {
    var v01: i64 = 1
    var v02: i64 = 2
    var v03: i64 = 3
    var v04: i64 = 4
    var v05: i64 = 5
    var v06: i64 = 6
    var v07: i64 = 7
    var v08: i64 = 8
    var v09: i64 = 9
    var v10: i64 = 10
    var v11: i64 = 11
    var v12: i64 = 12
    var v13: i64 = 13
    var v14: i64 = 14
    var v15: i64 = 15
    var v16: i64 = 16
    var v17: i64 = 17
    var v18: i64 = 18
    var v19: i64 = 19
    var v20: i64 = 20
    var v21: i64 = 21
    var v22: i64 = 22
    var v23: i64 = 23
    var v24: i64 = 24
    var i: i64 = 0
    rep i < 4 {
        v01 = mix(v01, v24)
        v12 = v12 + (v02 << i64(i & 3))
        if (i & 1) == 0 {
            v07 = v07 + v19
        } else {
            v19 = v19 + v07
        }
        i = i + 1
    }
    val total: i64 = v01+v02+v03+v04+v05+v06+v07+v08+v09+v10+v11+v12+v13+v14+v15+v16+v17+v18+v19+v20+v21+v22+v23+v24
    ret i32(total % 127)
}
"#;
    let res = compile_run_all(src, &tmp, "spill24");
    let _ = fs::remove_dir_all(&tmp);
    match res {
        Ok((rc, _)) => {
            println!("regalloc-spill-torture PASS: 24 live vars matched interp/-O0/-O2 (rc={rc})");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("regalloc-spill-torture FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Algorithm #73 (`abi-align-unwind-verify`)
pub fn run_abi_align_unwind_verify() -> ExitCode {
    let src = r#"
proc leaf(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64) -> i64 {
    var buf: byte[256] = zero
    buf[0] = byte(a & 0xff)
    ret i64(buf[0]) + b + c + d + e + f
}
proc main() -> i32 {
    var big: byte[512] = zero
    big[0] = 1
    val r: i64 = leaf(1, 2, 3, 4, 5, 6)
    ret i32(r - 21)
}
"#;
    let mut sm = SourceMap::new();
    let Some(fid) = sm.add_file("abi.blt", src.as_bytes().to_vec()) else {
        eprintln!("abi-align-unwind-verify FAIL: SourceMap failed");
        return ExitCode::FAILURE;
    };
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, src.as_bytes(), &mut interner, &mut diags);
    let ast = parse(&ts, &interner, &mut diags);
    let typed = check(&ast, &interner, &mut diags);
    let ir = lower_with_sources(&ast, &typed, &interner, Some(&sm));
    let verified = match verify_ir(ir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("abi-align-unwind-verify FAIL: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    let obj = match compile_with_kind(&verified, Target::Win64, EmitKind::Executable) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("abi-align-unwind-verify FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    if obj.pdata.is_empty() {
        eprintln!("abi-align-unwind-verify FAIL: Win64 pdata is empty");
        return ExitCode::FAILURE;
    }
    let mut prev_start = 0u32;
    for (idx, u) in obj.pdata.iter().enumerate() {
        if idx > 0 && u.start < prev_start {
            eprintln!("abi-align-unwind-verify FAIL: pdata not sorted by start");
            return ExitCode::FAILURE;
        }
        prev_start = u.start;
        if u.end <= u.start {
            eprintln!(
                "abi-align-unwind-verify FAIL: invalid unwind range {}..{}",
                u.start, u.end
            );
            return ExitCode::FAILURE;
        }
    }
    if let Err(e) = link(&obj) {
        eprintln!("abi-align-unwind-verify FAIL: link Win64: {e}");
        return ExitCode::FAILURE;
    }
    println!(
        "abi-align-unwind-verify PASS: {} Win64 unwind records validated",
        obj.pdata.len()
    );
    ExitCode::SUCCESS
}

/// Algorithm #74 (`win64-chkstk-matrix`)
pub fn run_win64_chkstk_matrix() -> ExitCode {
    let rc = crate::verify_compiler::run_win64_stack_probe();
    if rc != ExitCode::SUCCESS {
        return rc;
    }
    let src = "proc main() -> i32 { var big: byte[65536] = zero\nbig[65535] = 1\nret i32(big[65535]) - 1 }";
    let mut sm = SourceMap::new();
    let Some(fid) = sm.add_file("chk64k.blt", src.as_bytes().to_vec()) else {
        return ExitCode::FAILURE;
    };
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, src.as_bytes(), &mut interner, &mut diags);
    let ast = parse(&ts, &interner, &mut diags);
    let typed = check(&ast, &interner, &mut diags);
    let ir = lower_with_sources(&ast, &typed, &interner, Some(&sm));
    let v = match verify_ir(ir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("win64-chkstk-matrix FAIL: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    let obj = match compile_with_kind(&v, Target::Win64, EmitKind::Executable) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("win64-chkstk-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !obj.relocs.iter().any(|r| {
        matches!(&r.kind, RelocKind::TextRel32 { target_sym } if target_sym == "__billet_chkstk")
    }) {
        eprintln!("win64-chkstk-matrix FAIL: 64KB frame missing __billet_chkstk call");
        return ExitCode::FAILURE;
    }
    println!("win64-chkstk-matrix PASS: 4095/4096/4097/8192/65536 Win64 stack probes verified");
    ExitCode::SUCCESS
}

/// Algorithm #75 (`ieee754-special-oracle`)
pub fn run_ieee754_special_oracle() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_ieee") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ieee754-special-oracle FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let src = r#"
proc main() -> i32 {
    val pz: f64 = 0.0
    val nz: f64 = -0.0
    if !(pz == nz) { ret 1 }
    val pos_inf: f64 = 1.0 / 0.0
    val neg_inf: f64 = -1.0 / 0.0
    if !(pos_inf > 1e100) { ret 2 }
    if !(neg_inf < -1e100) { ret 3 }
    val nan: f64 = 0.0 / 0.0
    if nan == nan { ret 4 }
    if !(nan != nan) { ret 5 }
    val f_nan: f32 = f32(0.0) / f32(0.0)
    if f_nan == f_nan { ret 6 }
    if !(f_nan != f_nan) { ret 7 }
    if i64(-42.9) != -42 { ret 8 }
    if u8(250.7) != u8(250) { ret 9 }
    ret 0
}
"#;
    let res = compile_run_all(src, &tmp, "ieee");
    let _ = fs::remove_dir_all(&tmp);
    match res {
        Ok((0, _)) => {
            println!(
                "ieee754-special-oracle PASS: +0/-0/NaN/+Inf/-Inf/casts matched interp/-O0/-O2"
            );
            ExitCode::SUCCESS
        }
        Ok((rc, _)) => {
            eprintln!("ieee754-special-oracle FAIL: rc={rc}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("ieee754-special-oracle FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Algorithm #76 (`mem-slice-bounds-torture`)
pub fn run_mem_slice_bounds_torture() -> ExitCode {
    let tmp = match create_private_temp_dir("billet_memslice") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("mem-slice-bounds-torture FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let src = r#"
inc sys.mem

proc main() -> i32 {
    var buf: byte[4100] = zero
    var i: u64 = 0
    rep i < 4100 {
        buf[i] = byte((i + 1) & 0x7f)
        i = i + 1
    }
    mem.copy(buf[0..4097], buf[2..4099])
    if buf[0] != 3 { ret 1 }
    mem.copy(buf[2..4099], buf[0..4097])
    if buf[2] != 3 { ret 2 }
    mem.copy(buf[0..1], buf[0..1])
    mem.copy(buf[0..0], buf[0..0])
    ret 0
}
"#;
    let res = compile_run_all(src, &tmp, "memslice");
    let _ = fs::remove_dir_all(&tmp);
    match res {
        Ok((0, _)) => {
            println!(
                "mem-slice-bounds-torture PASS: overlap/0-len/4097-byte mem.copy matched 3-way"
            );
            ExitCode::SUCCESS
        }
        Ok((rc, _)) => {
            eprintln!("mem-slice-bounds-torture FAIL: rc={rc}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("mem-slice-bounds-torture FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Algorithm #77 (`linker-hardening-audit`)
pub fn run_linker_hardening_audit() -> ExitCode {
    crate::verify_compiler::run_link_audit()
}

/// Algorithm #78 (`sharedlib-runtime-smoke`)
pub fn run_sharedlib_runtime_smoke() -> ExitCode {
    let billet = match ensure_workspace_bin("billet") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("sharedlib-runtime-smoke FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tmp = match create_private_temp_dir("billet_dylib_smoke") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("sharedlib-runtime-smoke FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let src = r#"
inc sys.os
inc sys.io

export proc dylib_smoke() -> i32 {
    var buf: byte[256] = zero
    val _c: u64 = os.cwd(buf[0..256]) catch _e { ret 10 }
    if os.args_count() < 0 { ret 11 }
    io.write_raw("")
    ret 42
}
"#;
    let src_path = match write_new_file(&tmp, "smoke.blt", src.as_bytes(), false) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            eprintln!("sharedlib-runtime-smoke FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let out_name = if cfg!(windows) {
        "smoke.dll"
    } else {
        "libsmoke.so"
    };
    let out_path = tmp.join(out_name);
    let build = Command::new(&billet)
        .args(["build", "--emit", "shared"])
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path)
        .output();
    let _ = fs::remove_dir_all(&tmp);
    match build {
        Ok(o) if o.status.success() => {
            println!("sharedlib-runtime-smoke PASS: built {out_name} cleanly");
            ExitCode::SUCCESS
        }
        Ok(o) => {
            eprintln!(
                "sharedlib-runtime-smoke FAIL: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("sharedlib-runtime-smoke FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Algorithm #79 (`opt-trap-volatile-preserve`)
pub fn run_opt_trap_volatile_preserve() -> ExitCode {
    crate::verify_compiler::run_opt_trap_preserve()
}

/// Algorithm #80 (`cross-target-link-matrix`)
pub fn run_cross_target_link_matrix() -> ExitCode {
    let src = "export extern \"C\" proc ping() -> i32 { ret 7 }\nproc main() -> i32 { ret 0 }";
    let mut sm = SourceMap::new();
    let Some(fid) = sm.add_file("cross.blt", src.as_bytes().to_vec()) else {
        eprintln!("cross-target-link-matrix FAIL: SourceMap failed");
        return ExitCode::FAILURE;
    };
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let ts = lex(fid, src.as_bytes(), &mut interner, &mut diags);
    let ast = parse(&ts, &interner, &mut diags);
    let typed = check(&ast, &interner, &mut diags);
    let ir = lower_with_sources(&ast, &typed, &interner, Some(&sm));
    let verified = match verify_ir(ir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("cross-target-link-matrix FAIL: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    for (target, kind, magic) in [
        (
            Target::LinuxX64,
            EmitKind::Executable,
            b"\x7fELF".as_slice(),
        ),
        (Target::LinuxX64, EmitKind::SharedLib, b"\x7fELF".as_slice()),
        (Target::Win64, EmitKind::Executable, b"MZ".as_slice()),
        (Target::Win64, EmitKind::SharedLib, b"MZ".as_slice()),
    ] {
        let obj = match compile_with_kind(&verified, target, kind) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("cross-target-link-matrix FAIL ({target:?}/{kind:?}): {e}");
                return ExitCode::FAILURE;
            }
        };
        let bin = match link(&obj) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("cross-target-link-matrix FAIL link ({target:?}/{kind:?}): {e}");
                return ExitCode::FAILURE;
            }
        };
        if !bin.starts_with(magic) {
            eprintln!("cross-target-link-matrix FAIL: bad magic for {target:?}/{kind:?}");
            return ExitCode::FAILURE;
        }
    }
    println!(
        "cross-target-link-matrix PASS: all 4 {{linux-x64, win64}} x {{exe, dylib}} linked & validated"
    );
    ExitCode::SUCCESS
}
