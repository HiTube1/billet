use crate::verify_bin::{verify_elf64, verify_pe32_plus};
use billet_codegen_x64::{compile, Target};
use billet_diag::DiagBag;
use billet_ir::interp::{interpret_with_limit, InterpOutcome};
use billet_ir::{lower, opt, verify, OptLevel};
use billet_lexer::lex;
use billet_linker::link;
use billet_parser::parse;
use billet_sema::check;
use billet_span::{SourceMap, StringInterner};
use std::fmt::Write as _;
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::{Command, ExitCode};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        usize::try_from(self.next_u64() % u64::try_from(bound).unwrap_or(1)).unwrap_or(0)
    }

    fn gen_i64_range(&mut self, lo: i64, hi: i64) -> i64 {
        let span = u64::try_from(hi - lo + 1).unwrap_or(1);
        lo + i64::try_from(self.next_u64() % span).unwrap_or(0)
    }
}

fn host_target() -> Target {
    if cfg!(windows) {
        Target::Win64
    } else {
        Target::LinuxX64
    }
}

fn corpus_files(dir: &str) -> std::io::Result<Vec<PathBuf>> {
    let mut files = fs::read_dir(dir)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    files.sort();
    Ok(files)
}
fn collect_seeds() -> std::io::Result<Vec<Vec<u8>>> {
    let mut seeds = Vec::new();
    for dir in [
        "examples",
        "tests/pass",
        "tests/abi",
        "tests/fail",
        "lib/std",
        "lib/runtime",
    ] {
        for p in corpus_files(dir)? {
            let ext = p.extension().and_then(|s| s.to_str());
            if ext == Some("blt") || ext == Some("bltl") {
                seeds.push(fs::read(&p)?);
            }
        }
    }
    // Adversarial edge-case seeds.
    let extra: [&[u8]; 8] = [
        b"proc main() : i32 { val s: byte[] = \"a\" + \"b\"; ret i32(0); }",
        b"data P { x: i32 }\nproc main() : i32 { val b: bool = P{x:1} < P{x:2}; ret i32(0); }",
        b"proc main() : i32 { val b: bool = true + true; ret i32(0); }",
        b"proc main() : i32 { raw { val p = &42; } ret i32(0); }",
        b"proc main() : i32 { val x: i64 = 99999999999999999999999999999; ret i32(0); }",
        b"proc main() : i32 { val s: byte[] = \"hello\"; s[0] = byte(65); ret i32(0); }",
        b"proc main() : i32 { val x: i32 = ((((((((((((((((((((((1)))))))))))))))))))))); ret x; }",
        "proc main() : i32 { val s: byte[] = \"Привет мир\"; ret i32(0); }".as_bytes(),
    ];
    for s in extra {
        seeds.push(s.to_vec());
    }
    Ok(seeds)
}

fn mutate_bytes(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut buf = seed.to_vec();
    if buf.is_empty() {
        return b"proc main() : i32 { ret i32(0); }".to_vec();
    }
    let ops = 1 + rng.gen_range(5);
    for _ in 0..ops {
        if buf.is_empty() {
            break;
        }
        if buf.len() > 8192 {
            buf.truncate(4096);
        }
        match rng.gen_range(7) {
            0 => {
                // Single byte flip
                let idx = rng.gen_range(buf.len());
                buf[idx] ^= 1u8 << (rng.gen_range(8));
            }
            1 => {
                // Delete slice
                if buf.len() > 4 {
                    let start = rng.gen_range(buf.len() - 1);
                    let len = 1 + rng.gen_range((buf.len() - start).min(24));
                    buf.drain(start..start + len);
                }
            }
            2 => {
                // Duplicate slice
                let start = rng.gen_range(buf.len());
                let len = 1 + rng.gen_range((buf.len() - start).min(20));
                let copy = buf[start..start + len].to_vec();
                let ins = rng.gen_range(buf.len() + 1);
                buf.splice(ins..ins, copy);
            }
            3 => {
                // Insert interesting Billet token
                let toks: [&[u8]; 14] = [
                    b" + ",
                    b" / 0 ",
                    b" raw { ",
                    b" } ",
                    b" at_ret ",
                    b" trap ",
                    b" catch ",
                    b" &42 ",
                    b" \"hi\" ",
                    b" 1e308 ",
                    b" byte[999999999] ",
                    b" << 64 ",
                    b" \xD0\x9F ",
                    b" ~ ",
                ];
                let tok = toks[rng.gen_range(toks.len())];
                let ins = rng.gen_range(buf.len() + 1);
                buf.splice(ins..ins, tok.iter().copied());
            }
            4 => {
                // Truncate randomly
                let new_len = rng.gen_range(buf.len());
                buf.truncate(new_len);
            }
            5 => {
                // Random byte overwrite
                let idx = rng.gen_range(buf.len());
                buf[idx] = u8::try_from(rng.gen_range(256)).unwrap_or(0);
            }
            _ => {
                // Deep paren/brace nesting
                let ins = rng.gen_range(buf.len() + 1);
                let depth = 4 + rng.gen_range(16);
                let mut nest = Vec::with_capacity(depth * 2);
                nest.resize(depth, b'(');
                nest.resize(depth * 2, b')');
                buf.splice(ins..ins, nest);
            }
        }
    }
    buf
}

fn run_pipeline_no_panic(src: &[u8]) -> Result<(), String> {
    let res = panic::catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        let mut sources = SourceMap::new();
        let Some(fid) = sources.add_file("fuzz.blt".to_owned(), src.to_vec()) else {
            return Ok(());
        };
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let tokens = lex(fid, src, &mut interner, &mut diags);
        if diags.has_errors() {
            return Ok(());
        }
        let ast = parse(&tokens, &interner, &mut diags);
        if diags.has_errors() {
            return Ok(());
        }
        let sema = check(&ast, &interner, &mut diags);
        if diags.has_errors() {
            return Ok(());
        }
        let raw_ir = lower::lower_with_sources(&ast, &sema, &interner, Some(&sources));
        let verified = verify::verify_ir(raw_ir)
            .map_err(|e| format!("verify_ir(pre-opt) failed on valid sema output: {e:?}"))?;
        let verified_opt = opt::optimize(verified, OptLevel::O2)
            .map_err(|e| format!("opt/verify_ir(post-opt) failed: {e:?}"))?;
        for target in [Target::Win64, Target::LinuxX64] {
            // A valid library has no executable entry. Use the shared linker in that case.
            let kind = if verified_opt.module().entry_proc.is_some() {
                billet_codegen_x64::EmitKind::Executable
            } else {
                billet_codegen_x64::EmitKind::SharedLib
            };
            let obj = billet_codegen_x64::compile_with_kind(&verified_opt, target, kind)?;
            link(&obj).map_err(|e| format!("link {target:?}: {e}"))?;
        }
        Ok(())
    }));

    match res {
        Ok(inner) => inner,
        Err(payload) => {
            let msg = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("unknown panic payload");
            Err(format!("PANIC in compiler pipeline: {msg}"))
        }
    }
}

/// Generate a typed valid Billet program (Mini-Csmith) covering:
/// - 1..=10 mixed parameters (scalars, narrow ints, f32/f64, structs 1..32 bytes)
/// - nested if/else, rep loops, cmp on flag, at_ret, trap/catch
/// - narrow integer arithmetic & shifts, float arithmetic/casts/comparisons, arrays & slices
fn generate_mini_csmith(rng: &mut Rng) -> String {
    let mut s = String::with_capacity(2048);
    let _ = writeln!(s, "inc sys.io");
    let _ = writeln!(s, "inc sys.mem");
    let _ = writeln!(s, "flag Mode {{ Add, Sub, Mul, Xor }}");
    let _ = writeln!(s, "data Empty {{}}");
    let _ = writeln!(s, "data S1 {{ a: u8 }}");
    let _ = writeln!(s, "data S3 {{ a: u8, b: u8, c: u8 }}");
    let _ = writeln!(s, "data S7 {{ a: u8, b: u16, c: u32 }}");
    let _ = writeln!(s, "data S12 {{ a: i32, b: i32, c: i32 }}");
    let _ = writeln!(s, "data S16 {{ a: i64, b: i64 }}");
    let _ = writeln!(s, "data S24 {{ a: i64, b: i64, c: i64 }}");
    let _ = writeln!(s, "data S32 {{ a: i64, b: i64, c: i64, d: i64 }}");

    // 1. Helper with 1..=10 mixed parameters (ints, floats, structs)
    let param_count = 1 + rng.gen_range(10);
    let param_pool: [(&str, &str, &str); 10] = [
        ("p0", "i64", "p0"),
        ("p1", "f64", "i64(p1)"),
        ("p2", "u8", "i64(p2)"),
        ("p3", "f32", "i64(p3)"),
        ("p4", "S3", "i64(p4.a) + i64(p4.b) + i64(p4.c)"),
        ("p5", "i16", "i64(p5)"),
        ("p6", "S16", "p6.a + p6.b"),
        ("p7", "S7", "i64(p7.a) + i64(p7.b) + i64(p7.c)"),
        ("p8", "S12", "i64(p8.a) + i64(p8.b) + i64(p8.c)"),
        ("p9", "S32", "p9.a + p9.b + p9.c + p9.d"),
    ];

    let _ = write!(s, "\nproc mix(");
    for (idx, (pname, pty, _)) in param_pool.iter().take(param_count).enumerate() {
        if idx > 0 {
            let _ = write!(s, ", ");
        }
        let _ = write!(s, "{pname}: {pty}");
    }
    let _ = writeln!(s, ") : i64 {{");
    let _ = writeln!(s, "    var acc: i64 = 0;");
    for (_, _, expr) in param_pool.iter().take(param_count) {
        let _ = writeln!(s, "    acc = acc + ({expr});");
    }
    let _ = writeln!(s, "    ret acc;");
    let _ = writeln!(s, "}}");

    // 2. Helper using flag + cmp + at_ret + trap/catch
    let _ = writeln!(
        s,
        "\nproc compute(m: Mode, a: i64, b: i64) : i64!i32 {{
    at_ret {{ io.out(\"c\") }}
    if b == 0 {{ trap i32(7) }}
    cmp m {{
        Mode.Add : {{ ret a + b }}
        Mode.Sub : {{ ret a - b }}
        Mode.Mul : {{ ret a * b }}
        Mode.Xor : {{ ret a ^ b }}
    }}
}}"
    );

    // 3. Helper returning f64
    let _ = writeln!(
        s,
        "\nproc mix_float(x: f64, y: f32, k: i32) : f64 {{
    val yd: f64 = f64(y);
    if k > 0 {{
        ret (x + yd) * 1.5;
    }} else {{
        ret (x - yd) * 0.5;
    }}
}}"
    );

    // 4. main() exercising random combinations
    let _ = writeln!(s, "\nproc main() : i32 {{");
    let a = rng.gen_i64_range(-50, 50);
    let b = rng.gen_i64_range(1, 25);
    let shift = rng.gen_range(7);
    let u8_a = rng.gen_range(250);
    let u8_b = rng.gen_range(250);
    let i8_a = rng.gen_i64_range(-100, 100);
    let i16_a = rng.gen_i64_range(-500, 500);
    let f_a = rng.gen_i64_range(-20, 20);
    let f_b = rng.gen_i64_range(1, 10);
    let loop_n = 1 + rng.gen_range(8);
    let mode_idx = rng.gen_range(4);
    let mode_name = ["Mode.Add", "Mode.Sub", "Mode.Mul", "Mode.Xor"][mode_idx];
    let trigger_trap = rng.gen_range(4) == 0;
    let cmp_b = if trigger_trap { 0 } else { b };

    let _ = writeln!(s, "    val ua: u8 = u8({u8_a});");
    let _ = writeln!(s, "    val ub: u8 = u8({u8_b});");
    let _ = writeln!(s, "    val nu: u8 = (~ua) ^ ub;");
    let _ = writeln!(s, "    val ia: i8 = i8({i8_a});");
    let _ = writeln!(s, "    val ib: i8 = -ia;");
    let _ = writeln!(s, "    val s16v: i16 = i16({i16_a});");
    let _ = writeln!(s, "    val sh: u8 = ua << u8({shift});");
    let _ = writeln!(s, "    val bnorm: bool = bool({u8_a});");

    // Array & slice operations
    let _ = writeln!(s, "    var arr: byte[8] = zero");
    let _ = writeln!(s, "    val cp: u64 = mem.copy(arr, \"ABCDEFGH\")");

    // Call mix(...)
    let arg_vals: [&str; 10] = [
        &format!("{a}"),
        &format!("{f_a}.25"),
        &format!("u8({u8_a})"),
        &format!("f32({f_b}.5)"),
        "S3 { a: u8(1), b: u8(2), c: u8(3) }",
        "s16v",
        "S16 { a: 10, b: 20 }",
        "S7 { a: u8(4), b: u16(5), c: u32(6) }",
        "S12 { a: i32(7), b: i32(8), c: i32(9) }",
        "S32 { a: 1, b: 2, c: 3, d: 4 }",
    ];
    let _ = write!(s, "    val mv: i64 = mix(");
    for (idx, val) in arg_vals.iter().take(param_count).enumerate() {
        if idx > 0 {
            let _ = write!(s, ", ");
        }
        let _ = write!(s, "{val}");
    }
    let _ = writeln!(s, ");");

    // Loop with nested if/else
    let _ = writeln!(
        s,
        "    var total: i64 = mv + i64(nu) + i64(ib) + i64(sh) + i64(cp);"
    );
    let _ = writeln!(s, "    var i: i64 = 0;");
    let _ = writeln!(s, "    rep i < {loop_n} {{");
    let _ = writeln!(s, "        if (i % 2) == 0 {{");
    let _ = writeln!(s, "            total = total + i * {b};");
    let _ = writeln!(s, "        }} else {{");
    let _ = writeln!(s, "            total = total - i;");
    let _ = writeln!(s, "        }}");
    let _ = writeln!(s, "        i += 1;");
    let _ = writeln!(s, "    }}");

    // Float + saturating/CVTT*2SI cast + scientific notation
    let _ = writeln!(
        s,
        "    val fv: f64 = mix_float({f_a}.5, f32({f_b}.25), i32({b})) + 1.5e2 - 2.5e-1;"
    );
    let _ = writeln!(s, "    val fu: u64 = u64(fv);");
    let _ = writeln!(s, "    val fcmp: bool = fv > 0.0;");
    let _ = writeln!(s, "    val zf: f64 = 0.0;");
    let _ = writeln!(s, "    val nan_i: i64 = i64(zf / zf);");
    let _ = writeln!(s, "    val inf_i: i64 = i64(1.0 / zf);");

    // ArrayLit + rep x in + negative cmp expression + ZST + raw ld.vol/st.vol + ptr eq
    let _ = writeln!(s, "    val nums: i64[3] = [{a}, {b}, -1];");
    let _ = writeln!(s, "    var nsum: i64 = 0;");
    let _ = writeln!(s, "    rep x in nums {{ nsum = nsum + x; }}");
    let _ = writeln!(
        s,
        "    val neg_c: i64 = cmp i32(-1) {{ -1 : {{ 11 }} 0 : {{ 22 }} _ : {{ 33 }} }};"
    );
    let _ = writeln!(s, "    val zs: Empty[4] = zero;");
    let _ = writeln!(s, "    val zlen: u64 = zs.len;");
    let _ = writeln!(s, "    var vslot: i64 = {b};");
    let _ = writeln!(s, "    var vout: i64 = 0;");
    let _ = writeln!(s, "    var peq: bool = false;");
    let _ = writeln!(s, "    raw {{");
    let _ = writeln!(s, "        val vp: i64* = &vslot;");
    let _ = writeln!(s, "        st.vol(vp, i64({a}));");
    let _ = writeln!(s, "        vout = ld.vol(vp);");
    let _ = writeln!(s, "        peq = (vp == vp);");
    let _ = writeln!(s, "    }}");

    // Error union catch
    let _ = writeln!(
        s,
        "    val cv: i64 = compute({mode_name}, {a}, {cmp_b}) catch e {{ i64(e) * 100 }}"
    );

    let _ = writeln!(
        s,
        "    io.out(total, \" \", fu, \" \", cv, \" \", bnorm, \" \", fcmp, \" \", arr[1], \" \", nsum, \" \", neg_c, \" \", zlen, \" \", vout, \" \", peq, \" \", nan_i, \" \", inf_i)"
    );
    let _ = writeln!(s, "    ret i32(0);");
    let _ = writeln!(s, "}}");
    s
}

pub fn run_differential_source(name: &str, src: &[u8]) -> Result<(), String> {
    let _ = run_differential_source_outcome(name, src)?;
    Ok(())
}

fn run_differential_source_outcome(name: &str, src: &[u8]) -> Result<InterpOutcome, String> {
    let mut sources = SourceMap::new();
    let fid = sources
        .add_file(name.to_owned(), src.to_vec())
        .ok_or_else(|| format!("{name}: SourceMap full"))?;
    let mut interner = StringInterner::new();
    let mut diags = DiagBag::new();
    let tokens = lex(fid, src, &mut interner, &mut diags);
    if diags.has_errors() {
        return Err(format!("{name}: lex failed"));
    }
    let ast = parse(&tokens, &interner, &mut diags);
    if diags.has_errors() {
        return Err(format!("{name}: parse failed"));
    }
    let sema = check(&ast, &interner, &mut diags);
    if diags.has_errors() {
        return Err(format!("{name}: sema failed"));
    }
    let raw_ir = lower::lower_with_sources(&ast, &sema, &interner, Some(&sources));
    let raw_ir_for_o2 = raw_ir.clone();
    let verified_o0 =
        verify::verify_ir(raw_ir).map_err(|e| format!("{name}: verify_ir(O0) failed: {e:?}"))?;

    let interp_o0 = interpret_with_limit(&verified_o0, 2_000_000)
        .map_err(|e| format!("{name}: interp(O0) error: {e:?}"))?;

    let verified_pre_o2 = verify::verify_ir(raw_ir_for_o2)
        .map_err(|e| format!("{name}: verify_ir(pre-O2) failed: {e:?}"))?;
    let verified_o2 = opt::optimize(verified_pre_o2, OptLevel::O2)
        .map_err(|e| format!("{name}: opt/verify_ir(O2) failed: {e:?}"))?;
    let interp_o2 = interpret_with_limit(&verified_o2, 2_000_000)
        .map_err(|e| format!("{name}: interp(O2) error: {e:?}"))?;
    if interp_o0 != interp_o2 {
        return Err(format!(
            "{name}: interp(O0) != interp(O2)\n  O0: {interp_o0:?}\n  O2: {interp_o2:?}"
        ));
    }

    let target = host_target();
    let obj_o0 =
        compile(&verified_o0, target).map_err(|e| format!("{name}: codegen(O0) failed: {e}"))?;
    let bin_o0 = link(&obj_o0).map_err(|e| format!("{name}: link(O0) failed: {e}"))?;
    let obj_o2 =
        compile(&verified_o2, target).map_err(|e| format!("{name}: codegen(O2) failed: {e}"))?;
    let bin_o2 = link(&obj_o2).map_err(|e| format!("{name}: link(O2) failed: {e}"))?;

    match target {
        Target::Win64 => {
            verify_pe32_plus(&bin_o0, &format!("{name}[O0]"))?;
            verify_pe32_plus(&bin_o2, &format!("{name}[O2]"))?;
        }
        Target::LinuxX64 => {
            verify_elf64(&bin_o0, &format!("{name}[O0]"))?;
            verify_elf64(&bin_o2, &format!("{name}[O2]"))?;
        }
    }

    let run_native = |bin: &[u8], tag: &str| -> Result<InterpOutcome, String> {
        let ext = if cfg!(windows) { "exe" } else { "bin" };
        let priv_dir = crate::util::create_private_temp_dir("billet_diff")?;
        let path = crate::util::write_new_file(&priv_dir, &format!("diff_{tag}.{ext}"), bin, true)?;
        let out = Command::new(&path).output();
        let _ = fs::remove_dir_all(&priv_dir);
        let out = out.map_err(|e| format!("run native {tag}: {e}"))?;
        let Some(code) = out.status.code() else {
            return Err(format!(
                "{name}: HARD SAFETY ORACLE VIOLATION — native {tag} terminated by OS signal (e.g. SIGSEGV/SIGILL)"
            ));
        };
        if code < 0 {
            return Err(format!(
                "{name}: HARD SAFETY ORACLE VIOLATION — native {tag} crashed with NTSTATUS/negative exit 0x{:08X} ({code})",
                u32::from_ne_bytes(code.to_ne_bytes())
            ));
        }
        Ok(InterpOutcome {
            exit_code: code,
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    };

    let nat_o0 = run_native(&bin_o0, "O0")?;
    let nat_o2 = run_native(&bin_o2, "O2")?;

    if interp_o0 != nat_o0 {
        return Err(format!(
            "{name}: Interp != Native -O0\n  Interp: {interp_o0:?}\n  -O0:    {nat_o0:?}"
        ));
    }
    if interp_o0 != nat_o2 {
        return Err(format!(
            "{name}: Interp != Native -O2\n  Interp: {interp_o0:?}\n  -O2:    {nat_o2:?}"
        ));
    }
    Ok(interp_o0)
}

fn run_metamorphic_checks() -> Result<usize, String> {
    let mut checked = 0usize;

    // 1. Verify `proc main() : void` yields exit code 0 across Interp, Native -O0, Native -O2.
    let void_main = b"inc sys.io\nproc main() : void { io.out(\"void_ok\"); }\n";
    let void_out = run_differential_source_outcome("meta_void_main.blt", void_main)?;
    if void_out.exit_code != 0 || void_out.stdout != "void_ok\n" {
        return Err(format!("meta_void_main unexpected outcome: {void_out:?}"));
    }
    checked += 1;

    // 2. Metamorphic equivalence: base vs (at_ret + dead if false + cmp wrapper).
    for k in [-5i64, 0, 7, 42] {
        let base = format!(
            "inc sys.io\nproc calc(x: i64) : i64 {{ ret (x * 3) + 1; }}\nproc main() : i32 {{\n    val r: i64 = calc({k});\n    io.out(r);\n    ret i32(0);\n}}\n"
        );
        let transformed = format!(
            "inc sys.io\nproc calc(x: i64) : i64 {{\n    at_ret {{ val _noop: i64 = x + 1; }}\n    if false {{ io.out(\"DEAD\"); ret 999; }}\n    ret cmp i32(0) {{ -1 : {{ 888 }} 0 : {{ (x * 3) + 1 }} _ : {{ 777 }} }};\n}}\nproc main() : i32 {{\n    val r: i64 = calc({k});\n    if false {{ ret i32(99); }}\n    io.out(r);\n    ret i32(0);\n}}\n"
        );
        let o_base =
            run_differential_source_outcome(&format!("meta_base_{k}.blt"), base.as_bytes())?;
        let o_trans = run_differential_source_outcome(
            &format!("meta_trans_{k}.blt"),
            transformed.as_bytes(),
        )?;
        if o_base != o_trans {
            return Err(format!(
                "metamorphic mismatch for k={k}:\n  base:  {o_base:?}\n  trans: {o_trans:?}"
            ));
        }
        checked += 1;
    }
    Ok(checked)
}

fn run_negative_security_fuzz() -> Result<usize, String> {
    let adversarial_cases: [(&str, &str); 14] = [
        (
            "neg_catch_void_tail",
            "proc f() : i64!i32 { trap i32(1); }\nproc main() : i32 { val x: i64 = f() catch e { val y: i32 = e; }; ret i32(0); }",
        ),
        (
            "neg_cast_struct",
            "data S { a: i64 }\nproc main() : i32 { val s: S = S { a: 1 }; val x: u64 = u64(s); ret i32(0); }",
        ),
        (
            "neg_ld_vol_struct",
            "data S { a: i64, b: i64 }\nproc main() : i32 { var s: S = zero; raw { val p: S* = &s; val v: S = ld.vol(p); } ret i32(0); }",
        ),
        (
            "neg_cmp_arm_mismatch",
            "proc main() : i32 { val x: i32 = cmp i32(1) { 1 : { i32(2) } _ : { true } }; ret x; }",
        ),
        (
            "neg_cmp_non_exhaustive_ret",
            "proc f(x: i32) : i32 { cmp x { 1 : { ret i32(1); } } }\nproc main() : i32 { ret f(1); }",
        ),
        (
            "neg_forin_ro_slice",
            "proc main() : i32 { val arr: byte[][1] = [\"ro\"]; rep s in arr { s[0] = byte(65); } ret i32(0); }",
        ),
        (
            "neg_branch_ro_slice",
            "proc main() : i32 { var buf: byte[2] = zero; var s: byte[] = buf; if true { s = \"ro\"; } s[0] = byte(65); ret i32(0); }",
        ),
        (
            "neg_field_escape",
            "data Box { s: byte[] }\nproc bad() : Box { var buf: byte[4] = zero; var b: Box = Box { s: \"ok\" }; b.s = buf; ret b; }\nproc main() : i32 { ret i32(0); }",
        ),
        (
            "neg_trap_escape",
            "proc bad() : i32!byte[] { var buf: byte[4] = zero; trap buf; }\nproc main() : i32 { ret i32(0); }",
        ),
        (
            "neg_arraylit_ro_slice",
            "proc main() : i32 { val a: byte[][1] = [\"ro\"]; val s: byte[] = a[0]; s[0] = byte(65); ret i32(0); }",
        ),
        (
            "neg_intlit_overflow",
            "proc main() : i32 { val x: i8 = 128; ret i32(x); }",
        ),
        (
            "neg_huge_zst_array",
            "data Empty {}\nproc main() : i32 { val a: Empty[18446744073709551615] = zero; ret i32(0); }",
        ),
        (
            "neg_void_local",
            "proc noop() : void {}\nproc main() : i32 { val v: void = noop(); ret i32(0); }",
        ),
        (
            "neg_dup_cmp_arm",
            "proc main() : i32 { cmp i32(1) { 1 : { ret i32(1); } 1 : { ret i32(2); } _ : { ret i32(0); } } }",
        ),
    ];

    for (name, src) in adversarial_cases {
        let res = panic::catch_unwind(AssertUnwindSafe(|| {
            let mut sources = SourceMap::new();
            let Some(fid) = sources.add_file(name.to_owned(), src.as_bytes().to_vec()) else {
                return false;
            };
            let mut interner = StringInterner::new();
            let mut diags = DiagBag::new();
            let tokens = lex(fid, src.as_bytes(), &mut interner, &mut diags);
            if diags.has_errors() {
                return true;
            }
            let ast = parse(&tokens, &interner, &mut diags);
            if diags.has_errors() {
                return true;
            }
            let _sema = check(&ast, &interner, &mut diags);
            diags.has_errors()
        }));
        match res {
            Ok(true) => {}
            Ok(false) => {
                return Err(format!(
                    "negative security fuzz case `{name}` was ACCEPTED instead of rejected!"
                ));
            }
            Err(_) => {
                return Err(format!(
                    "negative security fuzz case `{name}` PANICKED in compiler pipeline!"
                ));
            }
        }
    }
    Ok(adversarial_cases.len())
}

fn delta_shrink_source(name: &str, src: &str) -> String {
    let mut lines: Vec<&str> = src.lines().collect();
    let mut improved = true;
    while improved && lines.len() > 2 {
        improved = false;
        let mut i = 0usize;
        while i < lines.len() {
            let mut candidate_lines = Vec::with_capacity(lines.len().saturating_sub(1));
            for (idx, &l) in lines.iter().enumerate() {
                if idx != i {
                    candidate_lines.push(l);
                }
            }
            let candidate = candidate_lines.join("\n");
            let still_fails = matches!(
                panic::catch_unwind(AssertUnwindSafe(|| {
                    run_differential_source(name, candidate.as_bytes())
                })),
                Ok(Err(_)) | Err(_)
            );
            if still_fails {
                lines = candidate_lines;
                improved = true;
                break;
            }
            i += 1;
        }
    }
    lines.join("\n")
}

/// Checks a generated non-`raw` program against the Hard Safety Oracle:
/// - Must never panic in any compiler stage.
/// - If Sema rejects it, returns `Ok(false)` (safely rejected).
/// - If Sema accepts it, MUST pass `verify_ir`, `Interp(O0) == Interp(O2) == Native -O0 == Native -O2`
///   with zero native crashes, zero `UninitRead`, and zero `PointerLeak`.
fn check_matrix_program(name: &str, src: &str) -> Result<bool, String> {
    let bytes = src.as_bytes();
    let accepted = panic::catch_unwind(AssertUnwindSafe(|| {
        let mut sources = SourceMap::new();
        let Some(fid) = sources.add_file(name.to_owned(), bytes.to_vec()) else {
            return false;
        };
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let tokens = lex(fid, bytes, &mut interner, &mut diags);
        if diags.has_errors() {
            return false;
        }
        let ast = parse(&tokens, &interner, &mut diags);
        if diags.has_errors() {
            return false;
        }
        let _sema = check(&ast, &interner, &mut diags);
        !diags.has_errors()
    }))
    .map_err(|_| format!("{name}: PANIC in frontend/sema"))?;

    if !accepted {
        return Ok(false);
    }
    match run_differential_source(name, bytes) {
        Ok(()) => Ok(true),
        Err(e) => {
            let shrunk = delta_shrink_source(name, src);
            Err(format!(
                "{e}\n--- MINIMIZED REPRODUCER ({name}) ---\n{shrunk}\n--- END MINIMIZED REPRODUCER ---"
            ))
        }
    }
}

fn run_cartesian_matrix_fuzz() -> Result<(usize, usize), String> {
    let prelude = concat!(
        "data Empty {}\n",
        "data S3 { a: u8, b: u8, c: u8 }\n",
        "data S8 { a: i64 }\n",
        "data S16 { a: i64, b: i64 }\n",
        "flag F { A, B }\n",
    );
    let types: [&str; 17] = [
        "void", "bool", "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64",
        "byte[]", "Empty", "S3", "S8", "S16",
    ];

    let mut total = 0usize;
    let mut executed = 0usize;

    // 1. Type x Context matrix: local `zero`, `data` field, `T[2]` array, `proc` param + return.
    for ty in types {
        let cases = [
            (
                format!("mat_local_{ty}.blt"),
                format!("{prelude}proc main() : i32 {{ val x: {ty} = zero; ret i32(0); }}\n"),
            ),
            (
                format!("mat_field_{ty}.blt"),
                format!("{prelude}data Wrap {{ f: {ty} }}\nproc main() : i32 {{ val w: Wrap = zero; ret i32(0); }}\n"),
            ),
            (
                format!("mat_arr_{ty}.blt"),
                format!("{prelude}proc main() : i32 {{ var a: {ty}[2] = zero; ret i32(0); }}\n"),
            ),
            (
                format!("mat_proc_{ty}.blt"),
                format!("{prelude}proc id(x: {ty}) : {ty} {{ ret x; }}\nproc main() : i32 {{ var v: {ty} = zero; val r: {ty} = id(v); ret i32(0); }}\n"),
            ),
            (
                format!("mat_sizeof_{ty}.blt"),
                format!("{prelude}proc main() : i32 {{ val s: u64 = @size_of({ty}); ret i32(s & 0x7F); }}\n"),
            ),
        ];
        for (name, src) in cases {
            total += 1;
            if check_matrix_program(&name, &src)? {
                executed += 1;
            }
        }
    }

    // 2. Narrow-width signedness & folding matrix (`i8`/`u8`/`i16`/`u16` arithmetic + casts + cmp).
    let narrow_cases: [(&str, &str); 10] = [
        (
            "mat_narrow_i8_add.blt",
            "inc sys.io\nproc main() : i32 {\n    val a: i8 = i8(100);\n    val b: i8 = i8(50);\n    val c: i8 = a + b;\n    io.out(i64(c));\n    ret i32(0);\n}\n",
        ),
        (
            "mat_narrow_u8_sub.blt",
            "inc sys.io\nproc main() : i32 {\n    val a: u8 = u8(10);\n    val b: u8 = u8(20);\n    val c: u8 = a - b;\n    io.out(u64(c));\n    ret i32(0);\n}\n",
        ),
        (
            "mat_narrow_i16_mul.blt",
            "inc sys.io\nproc main() : i32 {\n    val a: i16 = i16(200);\n    val b: i16 = i16(200);\n    val c: i16 = a * b;\n    io.out(i64(c));\n    ret i32(0);\n}\n",
        ),
        (
            "mat_narrow_u16_shl.blt",
            "inc sys.io\nproc main() : i32 {\n    val a: u16 = u16(1);\n    val c: u16 = a << u16(15);\n    io.out(u64(c));\n    ret i32(0);\n}\n",
        ),
        (
            "mat_narrow_const_i8_neg.blt",
            "inc sys.io\nproc main() : i32 {\n    val x: i8 = i8(-120) + i8(-20);\n    io.out(i64(x));\n    ret i32(0);\n}\n",
        ),
        (
            "mat_catch_ro_slice_reject.blt",
            "inc sys.mem\nproc fail_str() : i32!byte[] { trap \"immutable\"; }\nproc main() : i32 {\n    val r: i32 = fail_str() catch e { var m: byte[] = e; mem.copy(m, \"XXXXX\"); i32(0) };\n    ret r;\n}\n",
        ),
        (
            "mat_param_ro_slice_reject.blt",
            "proc bad(s: byte[]) : i32 { s[0] = byte(65); ret i32(0); }\nproc main() : i32 { ret bad(\"ro\"); }\n",
        ),
        (
            "mat_rep_catch_break_ret_reject.blt",
            "proc fail() : i32!i32 { trap i32(1); }\nproc f() : i32 { rep { val x: i32 = fail() catch _e { break }; } }\nproc main() : i32 { ret f(); }\n",
        ),
        (
            "mat_flag_cmp.blt",
            "inc sys.io\nflag F { A, B }\nproc main() : i32 {\n    val f: F = F.B;\n    val r: i32 = cmp f { F.A : { i32(1) } F.B : { i32(2) } };\n    io.out(r);\n    ret i32(0);\n}\n",
        ),
        (
            "mat_charlit_u8_ok.blt",
            "inc sys.io\nproc main() : i32 {\n    val c: u8 = 'Z';\n    io.out(u64(c));\n    ret i32(0);\n}\n",
        ),
    ];
    for (name, src) in narrow_cases {
        total += 1;
        if check_matrix_program(name, src)? {
            executed += 1;
        }
    }

    Ok((total, executed))
}

fn run_v015_adversarial_suites(rng: &mut Rng) -> Result<usize, String> {
    let mut checked = 0usize;

    // 1. Control-flow + aliasing generator (`rep` loops, `at_ret` LIFO, `Wrap[]`, `byte[][]`, `i64*[]`, `T[]` vs `mut T[]`).
    let cf_alias_cases: [(&str, &str); 6] = [
        (
            "adv_mut_slice_loop_ok.blt",
            "inc sys.io\nproc main() : i32 {\n    var buf: byte[4] = [byte(65), byte(66), byte(67), byte(68)];\n    var s: mut byte[] = buf;\n    var i: u64 = 0;\n    rep i < s.len {\n        s[i] = byte(65 + i);\n        i = i + 1;\n    }\n    val ro: byte[] = s;\n    io.out(ro);\n    ret i32(0);\n}\n",
        ),
        (
            "adv_lifo_at_ret_mut_slice_ok.blt",
            "inc sys.io\nproc main() : i32 {\n    var buf: byte[3] = [byte(48), byte(49), byte(50)];\n    var s: mut byte[] = buf;\n    at_ret { io.out(s); }\n    at_ret { s[0] = byte(57); }\n    s[1] = byte(56);\n    ret i32(0);\n}\n",
        ),
        (
            "adv_loop_ro_slice_reject.blt",
            "proc main() : i32 { var buf: byte[4] = zero; var s: byte[] = buf; var i: i32 = 0; rep i < 2 { if i == 1 { s[0] = byte(88); } s = \"ro\"; i = i + 1; } ret i32(0); }\n",
        ),
        (
            "adv_wrap_slice_alias_reject.blt",
            "data Wrap { s: mut byte[] }\nproc main() : i32 { var buf: byte[4] = zero; var arr: Wrap[1] = [Wrap { s: buf }]; var ws: mut Wrap[] = arr; ws[0].s = \"ro\"; ret i32(0); }\n",
        ),
        (
            "adv_slice_of_slices_reject.blt",
            "proc main() : i32 { var buf: byte[4] = zero; var arr: byte[][1] = [buf]; var ss: mut byte[][] = arr; ss[0] = \"ro\"; arr[0][0] = byte(88); ret i32(0); }\n",
        ),
        (
            "adv_ptr_slice_alias_escape_reject.blt",
            "proc leak() : i64* { var x: i64 = 7; var out: i64*[1] = [zero]; var ps: mut i64*[] = out; raw { ps[0] = &x; } ret out[0]; }\nproc main() : i32 { val _p: i64* = leak(); ret i32(0); }\n",
        ),
    ];
    for (name, src) in cf_alias_cases {
        let _ = check_matrix_program(name, src)?;
        checked += 1;
    }

    // 2. Aggregate + `at_ret` differential generator (`S3`, `S5`, `S24`, `byte[4]`, `S16!E16` in `cmp`/`catch`).
    let agg_at_ret_cases: [(&str, &str); 4] = [
        (
            "adv_cmp_s3_at_ret.blt",
            "inc sys.io\ndata S3 { a: u8, b: u8, c: u8 }\nproc main() : i32 {\n    val r: S3 = cmp i32(1) {\n        1 : { var s: S3 = S3 { a: u8(11), b: u8(22), c: u8(33) }; at_ret { s.a = u8(99); s.b = u8(99); s.c = u8(99); } s }\n        _ : { S3 { a: u8(0), b: u8(0), c: u8(0) } }\n    };\n    io.out(u64(r.a), \" \", u64(r.b), \" \", u64(r.c));\n    ret i32(0);\n}\n",
        ),
        (
            "adv_cmp_s5_at_ret.blt",
            "inc sys.io\ndata S5 { a: u8, b: u8, c: u8, d: u8, e: u8 }\nproc main() : i32 {\n    val r: S5 = cmp i32(2) {\n        2 : { var s: S5 = S5 { a: u8(1), b: u8(2), c: u8(3), d: u8(4), e: u8(5) }; at_ret { s.e = u8(255); } s }\n        _ : { zero }\n    };\n    io.out(u64(r.a), \" \", u64(r.e));\n    ret i32(0);\n}\n",
        ),
        (
            "adv_catch_arr4_at_ret.blt",
            "inc sys.io\nproc fail_arr() : byte[4]!i32 { trap i32(1); }\nproc main() : i32 {\n    val r: byte[4] = fail_arr() catch _e {\n        var a: byte[4] = [byte(10), byte(20), byte(30), byte(40)];\n        at_ret { a[0] = byte(99); a[3] = byte(99); }\n        a\n    };\n    io.out(u64(r[0]), \" \", u64(r[3]));\n    ret i32(0);\n}\n",
        ),
        (
            "adv_catch_s16_err_at_ret.blt",
            "inc sys.io\ndata S16 { x: i64, y: i64 }\ndata E16 { code: i64, aux: i64 }\nproc fail_eu() : S16!E16 { trap E16 { code: 7, aux: 9 }; }\nproc main() : i32 {\n    val r: S16 = fail_eu() catch e {\n        var s: S16 = S16 { x: e.code * 10, y: e.aux * 10 };\n        at_ret { s.x = -1; s.y = -1; }\n        s\n    };\n    io.out(r.x, \" \", r.y);\n    ret i32(0);\n}\n",
        ),
    ];
    for (name, src) in agg_at_ret_cases {
        run_differential_source(name, src.as_bytes())?;
        checked += 1;
    }

    // 3. Struct ABI & self-aliasing generator (`S3`/`S5`/`S7` inside `Outer`, `sret` self-aliasing `x = rotate(x)`, float structs, `u16` flags, nested `at_ret`, scalar slice returns).
    let abi_cases: [(&str, &str); 6] = [
        (
            "adv_abi_outer_s3_s7.blt",
            "inc sys.io\ndata S3 { a: u8, b: u8, c: u8 }\ndata S7 { a: u8, b: u8, c: u8, d: u8, e: u8, f: u8, g: u8 }\ndata Outer { s3: S3, guard: u64, s7: S7 }\nproc make_outer() : Outer {\n    ret Outer { s3: S3 { a: u8(3), b: u8(4), c: u8(5) }, guard: u64(0x11223344), s7: S7 { a: u8(1), b: u8(2), c: u8(3), d: u8(4), e: u8(5), f: u8(6), g: u8(7) } };\n}\nproc main() : i32 {\n    val o: Outer = make_outer();\n    io.out(u64(o.s3.c), \" \", o.guard, \" \", u64(o.s7.g));\n    ret i32(0);\n}\n",
        ),
        (
            "adv_abi_sret_self_alias.blt",
            "inc sys.io\ndata S24 { a: i64, b: i64, c: i64 }\nproc rotate(x: S24) : S24 { ret S24 { a: x.b, b: x.c, c: x.a }; }\nproc main() : i32 {\n    var v: S24 = S24 { a: 1, b: 2, c: 3 };\n    v = rotate(v);\n    v = rotate(v);\n    io.out(v.a, \" \", v.b, \" \", v.c);\n    ret i32(0);\n}\n",
        ),
        (
            "adv_abi_float_struct.blt",
            "inc sys.io\ndata Vec2 { x: f64, y: f32 }\nproc add_v(a: Vec2, b: Vec2) : Vec2 { ret Vec2 { x: a.x + b.x, y: a.y + b.y }; }\nproc main() : i32 {\n    val r: Vec2 = add_v(Vec2 { x: 1.5, y: f32(2.25) }, Vec2 { x: 2.5, y: f32(3.75) });\n    io.out(i64(r.x), \" \", i64(r.y));\n    ret i32(0);\n}\n",
        ),
        (
            "adv_v015_844_nested_at_ret.blt",
            "inc sys.io\nproc run() : i32 {\n    var x: i32 = 1;\n    at_ret {\n        io.out(\"a\");\n        at_ret { io.out(\"b\"); at_ret { io.out(\"c\"); } }\n        x = 99;\n    }\n    ret x;\n}\nproc main() : i32 {\n    val v: i32 = run();\n    io.out(v);\n    ret i32(0);\n}\n",
        ),
        (
            "adv_v015_844_scalar_slice_ret.blt",
            "inc sys.io\ndata Entry { n: i32, s: byte[] }\nproc get_len() : u64 { var b: byte[4] = [byte(1), byte(2), byte(3), byte(4)]; val s: byte[] = b; ret s.len; }\nproc get_elem() : byte { var b: byte[3] = [byte(7), byte(8), byte(9)]; val s: byte[] = b; ret s[1]; }\nproc main() : i32 {\n    val e: Entry = Entry { n: i32(get_len()), s: \"hi\" };\n    val k: i32 = cmp e.n { 4 : 40, _ : 0 };\n    io.out(k, \" \", u64(get_elem()), \" \", e.s.len);\n    ret i32(0);\n}\n",
        ),
        (
            "adv_v015_844_zst_ptr_stride.blt",
            "inc sys.io\ndata Empty {}\nproc main() : i32 {\n    var e: Empty = zero;\n    var ok: bool = false;\n    raw {\n        val p: Empty* = &e;\n        ok = ((p + 1) == p) && (&p[1] == p);\n    }\n    io.out(ok);\n    ret i32(0);\n}\n",
        ),
    ];
    for (name, src) in abi_cases {
        run_differential_source(name, src.as_bytes())?;
        checked += 1;
    }

    // 4. UTF-8 / Lexer-Parser adversarial fuzz generator (random UTF-8, surrogates, invalid bytes, deep nesting).
    let utf8_samples: [&[u8]; 6] = [
        "proc main() : i32 { val c: byte = 'я'; ret i32(0); }".as_bytes(),
        "proc main() : i32 { val c: byte = '😀'; ret i32(0); }".as_bytes(),
        b"proc main() : i32 { val s: byte[] = \"\\u{D800}\\u{110000}\\xZZ\"; ret i32(0); }",
        b"\xFF\xFE\xFDproc main() : i32 { ret 0; }",
        b"proc main() : i32 { val x: mut mut i32 = 0; ret x; }",
        b"flag Empty {} proc main() : i32 { ret 0; }",
    ];
    for sample in utf8_samples {
        run_pipeline_no_panic(sample)?;
        checked += 1;
    }
    for _ in 0..16 {
        let len = 8 + rng.gen_range(96);
        let mut raw = Vec::with_capacity(len);
        for _ in 0..len {
            let b = match rng.gen_range(8) {
                0 => b'\'',
                1 => b'"',
                2 => b'\\',
                3 => b'(',
                4 => b'{',
                5 => b'[',
                6 => 0xC0u8.wrapping_add(u8::try_from(rng.gen_range(64)).unwrap_or(0)),
                _ => u8::try_from(rng.gen_range(256)).unwrap_or(0),
            };
            raw.push(b);
        }
        run_pipeline_no_panic(&raw)?;
        checked += 1;
    }

    Ok(checked)
}

pub fn run_fuzz(seed: u64, iters: usize) -> ExitCode {
    let mut rng = Rng::new(seed);
    let seeds = match collect_seeds() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("read seeds: {e}");
            return ExitCode::FAILURE;
        }
    };
    if seeds.is_empty() {
        eprintln!("fuzz: no seed .blt files found");
        return ExitCode::FAILURE;
    }

    // 1. First verify Differential Oracle on all existing examples + tests/pass + tests/abi.
    for dir in ["examples", "tests/pass", "tests/abi"] {
        let paths = match corpus_files(dir) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("read {dir}: {e}");
                return ExitCode::FAILURE;
            }
        };
        for p in paths {
            if p.extension().and_then(|s| s.to_str()) == Some("blt") {
                let src = match fs::read(&p) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("read {}: {e}", p.display());
                        return ExitCode::FAILURE;
                    }
                };
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("test.blt");
                if let Err(e) = run_differential_source(name, &src) {
                    eprintln!("fuzz corpus oracle FAIL: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
    }

    // 2. Run metamorphic equivalence checks, negative security fuzzer & Cartesian Grammar-Matrix.
    let meta_count = match run_metamorphic_checks() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("fuzz metamorphic FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let neg_sec_count = match run_negative_security_fuzz() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("fuzz negative-security FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (matrix_total, matrix_exec) = match run_cartesian_matrix_fuzz() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("fuzz cartesian-matrix FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let adv_count = match run_v015_adversarial_suites(&mut rng) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("fuzz v015-adversarial FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };
    let esc_count = match run_v020_54_escape_and_diff_oracle() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("fuzz v020.54 escape+diff oracle FAIL: {e}");
            return ExitCode::FAILURE;
        }
    };

    // 3. Run mutation fuzzing + Mini-Csmith differential oracle.
    let csmith_every = (iters / 60).max(20);
    let mut mutation_count = 0usize;
    let mut csmith_count = 0usize;

    for i in 0..iters {
        if i % csmith_every == 0 {
            let prog = generate_mini_csmith(&mut rng);
            let name = format!("csmith_{seed}_{i}.blt");
            if let Err(e) = run_differential_source(&name, prog.as_bytes()) {
                let shrunk = delta_shrink_source(&name, &prog);
                eprintln!("fuzz Mini-Csmith FAIL at seed={seed} iter={i}:\n{e}");
                eprintln!(
                    "--- MINIMIZED REPRODUCER ({name}) ---\n{shrunk}\n--- END REPRODUCER ---"
                );
                return ExitCode::FAILURE;
            }
            csmith_count += 1;
        } else {
            let base = &seeds[rng.gen_range(seeds.len())];
            let mutated = mutate_bytes(base, &mut rng);
            if let Err(e) = run_pipeline_no_panic(&mutated) {
                eprintln!("fuzz mutation FAIL at seed={seed} iter={i}: {e}");
                eprintln!(
                    "--- MUTATED INPUT ({} bytes) ---\n{}\n--- END ---",
                    mutated.len(),
                    String::from_utf8_lossy(&mutated)
                );
                return ExitCode::FAILURE;
            }
            mutation_count += 1;
        }
    }

    println!(
        "fuzz: PASSED seed={seed} total={iters} (mutations={mutation_count}, mini-csmith={csmith_count}, matrix={matrix_total}/{matrix_exec} exec, adv={adv_count}, v020.54-oracle={esc_count}, metamorphic={meta_count}, negative-security={neg_sec_count}, 0 failures)"
    );
    ExitCode::SUCCESS
}

/// Algorithm #3 & #4 additions: Combinatorial Escape-Analysis Fuzzer + Stack Poison Oracle
/// and targeted v0.2.0.54 differential tests (narrow int folding, slice bounds trap, raw loads).
fn run_v020_54_escape_and_diff_oracle() -> Result<usize, String> {
    let mut count = 0usize;

    // 1. Combinatorial escaping rvalue/struct-field/branch slices MUST be rejected by Sema (E0215)
    let bad_escapes: [(&str, &str); 4] = [
        (
            "esc_rvalue_lit",
            "proc bad() : i64[] { ret [10, 20, 30][0..2]; }\nproc main() : i32 { ret i32(0); }\n",
        ),
        (
            "esc_if_branch",
            "proc bad(c: bool) : i64[] {\n    var a: i64[3] = [1, 2, 3];\n    if c { ret a[0..2]; }\n    ret [4, 5, 6][0..2];\n}\nproc main() : i32 { ret i32(0); }\n",
        ),
        (
            "esc_struct_arr",
            "data Box { arr: i64[4] }\nproc bad() : i64[] {\n    val b: Box = Box { arr: [1, 2, 3, 4] };\n    ret b.arr[1..3];\n}\nproc main() : i32 { ret i32(0); }\n",
        ),
        (
            "esc_addr_of_val",
            "proc main() : i32 {\n    val x: i64 = 1;\n    raw { val p: i64* = &x; }\n    ret i32(0);\n}\n",
        ),
    ];
    for (name, src) in bad_escapes {
        count += 1;
        let mut sources = SourceMap::new();
        let fid = sources
            .add_file(name.to_owned(), src.as_bytes().to_vec())
            .ok_or_else(|| format!("{name}: SourceMap full"))?;
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let tokens = lex(fid, src.as_bytes(), &mut interner, &mut diags);
        let ast = parse(&tokens, &interner, &mut diags);
        let _ = check(&ast, &interner, &mut diags);
        if !diags.has_errors() {
            return Err(format!(
                "{name}: Sema failed to reject escaping/unsafe program!"
            ));
        }
    }

    // 2. Stack-poison oracle (4 KB 0xAA fill) on valid non-escaping sub-slicing + narrow int folding + raw load
    let safe_diff_cases: [(&str, &str); 3] = [
        (
            "stack_poison_safe_slice.blt",
            r#"proc poison_stack() : i64 {
    var junk: byte[4096] = zero;
    var i: u64 = u64(0);
    rep i < u64(4096) {
        junk[i] = byte(170);
        i = i + u64(1);
    }
    ret i64(junk[0]) + i64(junk[4095]);
}
proc sum_slice(s: i64[]) : i64 {
    var acc: i64 = 0;
    var i: u64 = u64(0);
    rep i < s.len {
        acc = acc + s[i];
        i = i + u64(1);
    }
    ret acc;
}
proc main() : i32 {
    val arr: i64[5] = [10, 20, 30, 40, 50];
    val sub: i64[] = arr[1..4];
    val p: i64 = poison_stack();
    val s: i64 = sum_slice(sub);
    if p != 340 { ret i32(1); }
    if s != 90 { ret i32(2); }
    ret i32(0);
}
"#,
        ),
        (
            "narrow_int_fold_v020_54.blt",
            r#"proc main() : i32 {
    val a: u8 = u8(250) + u8(10);
    val b: u8 = u8(4) - u8(10);
    val c: u16 = u16(40000) + u16(30000);
    val d: i8 = i8(120) + i8(20);
    if a != u8(4) { ret i32(1); }
    if b != u8(250) { ret i32(2); }
    if c != u16(4464) { ret i32(3); }
    if d != i8(-116) { ret i32(4); }
    ret i32(0);
}
"#,
        ),
        (
            "raw_load_o2_preserve.blt",
            r#"proc main() : i32 {
    var x: i64 = 77;
    var y: i64 = 0;
    raw {
        val p: i64* = &x;
        val _unused_read: i64 = *p;
        y = *p;
    }
    if y != 77 { ret i32(1); }
    ret i32(0);
}
"#,
        ),
    ];

    for (name, src) in safe_diff_cases {
        count += 1;
        run_differential_source(name, src.as_bytes())?;
    }

    Ok(count)
}
