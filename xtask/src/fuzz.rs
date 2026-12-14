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

fn collect_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for dir in ["examples", "tests/pass", "tests/abi", "tests/fail"] {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.extension().and_then(|s| s.to_str()) == Some("blt") {
                if let Ok(b) = fs::read(&p) {
                    seeds.push(b);
                }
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
    seeds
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
        if let Ok(obj_w) = compile(&verified_opt, Target::Win64) {
            let _ = link(&obj_w);
        }
        if let Ok(obj_l) = compile(&verified_opt, Target::LinuxX64) {
            let _ = link(&obj_l);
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

    // Float + saturating cast to u64
    let _ = writeln!(
        s,
        "    val fv: f64 = mix_float({f_a}.5, f32({f_b}.25), i32({b}));"
    );
    let _ = writeln!(s, "    val fu: u64 = u64(fv);");
    let _ = writeln!(s, "    val fcmp: bool = fv > 0.0;");

    // Error union catch
    let _ = writeln!(
        s,
        "    val cv: i64 = compute({mode_name}, {a}, {cmp_b}) catch e {{ i64(e) * 100 }}"
    );

    let _ = writeln!(
        s,
        "    io.out(total, \" \", fu, \" \", cv, \" \", bnorm, \" \", fcmp, \" \", arr[1])"
    );
    let _ = writeln!(s, "    ret i32(0);");
    let _ = writeln!(s, "}}");
    s
}

pub fn run_differential_source(name: &str, src: &[u8]) -> Result<(), String> {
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
        let path =
            std::env::temp_dir().join(format!("billet_diff_{}_{tag}.{ext}", std::process::id()));
        fs::write(&path, bin).map_err(|e| format!("write temp bin: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o755));
        }
        let out = Command::new(&path).output();
        let _ = fs::remove_file(&path);
        let out = out.map_err(|e| format!("run native {tag}: {e}"))?;
        Ok(InterpOutcome {
            exit_code: out.status.code().unwrap_or(-1),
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
    Ok(())
}

pub fn run_fuzz(seed: u64, iters: usize) -> ExitCode {
    let mut rng = Rng::new(seed);
    let seeds = collect_seeds();
    if seeds.is_empty() {
        eprintln!("fuzz: no seed .blt files found");
        return ExitCode::FAILURE;
    }

    // 1. First verify Differential Oracle on all existing examples + tests/pass + tests/abi.
    for dir in ["examples", "tests/pass", "tests/abi"] {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.extension().and_then(|s| s.to_str()) == Some("blt") {
                if let Ok(src) = fs::read(&p) {
                    let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("test.blt");
                    if let Err(e) = run_differential_source(name, &src) {
                        eprintln!("fuzz corpus oracle FAIL: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
        }
    }

    // 2. Run mutation fuzzing + Mini-Csmith differential oracle.
    let csmith_every = (iters / 60).max(20);
    let mut mutation_count = 0usize;
    let mut csmith_count = 0usize;

    for i in 0..iters {
        if i % csmith_every == 0 {
            let prog = generate_mini_csmith(&mut rng);
            let name = format!("csmith_{seed}_{i}.blt");
            if let Err(e) = run_differential_source(&name, prog.as_bytes()) {
                eprintln!("fuzz Mini-Csmith FAIL at seed={seed} iter={i}:\n{e}");
                eprintln!("--- REPRODUCER ({name}) ---\n{prog}\n--- END REPRODUCER ---");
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
        "fuzz: PASSED seed={seed} total={iters} (mutations={mutation_count}, mini-csmith native differential={csmith_count}, 0 failures)"
    );
    ExitCode::SUCCESS
}
