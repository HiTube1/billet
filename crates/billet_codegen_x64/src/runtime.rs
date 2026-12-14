use crate::encode::{CondCode, Encoder, Reg};
use crate::{Reloc, RelocKind, Target, UnwindOp, UnwindRecord};
use std::collections::BTreeMap;

pub struct RuntimeRodata {
    pub true_off: u32,
    pub false_off: u32,
    pub nl_off: u32,
    pub nan_off: u32,
    pub inf_off: u32,
    pub minus_off: u32,
    pub dot_off: u32,
    pub trap_div_zero: (u32, u32),
    pub trap_div_overflow: (u32, u32),
    pub trap_bounds: (u32, u32),
    pub trap_shift_oob: (u32, u32),
    pub trap_abort: (u32, u32),
}

fn push_rodata(rodata: &mut Vec<u8>, s: &[u8]) -> (u32, u32) {
    let off = u32::try_from(rodata.len()).unwrap_or(0);
    rodata.extend_from_slice(s);
    let len = u32::try_from(s.len()).unwrap_or(0);
    (off, len)
}

pub fn emit_runtime_rodata(rodata: &mut Vec<u8>) -> RuntimeRodata {
    let (true_off, _) = push_rodata(rodata, b"true");
    let (false_off, _) = push_rodata(rodata, b"false");
    let (nl_off, _) = push_rodata(rodata, b"\n");
    let (nan_off, _) = push_rodata(rodata, b"NaN");
    let (inf_off, _) = push_rodata(rodata, b"Inf");
    let (minus_off, _) = push_rodata(rodata, b"-");
    let (dot_off, _) = push_rodata(rodata, b".");
    let trap_div_zero = push_rodata(
        rodata,
        b"billet runtime trap: integer division or modulo by zero\n",
    );
    let trap_div_overflow = push_rodata(
        rodata,
        b"billet runtime trap: signed integer division overflow (i64::MIN / -1)\n",
    );
    let trap_bounds = push_rodata(rodata, b"billet runtime trap: slice index out of bounds\n");
    let trap_shift_oob = push_rodata(
        rodata,
        b"billet runtime trap: shift count out of range (>= bit width)\n",
    );
    let trap_abort = push_rodata(rodata, b"billet runtime trap: explicit trap\n");
    RuntimeRodata {
        true_off,
        false_off,
        nl_off,
        nan_off,
        inf_off,
        minus_off,
        dot_off,
        trap_div_zero,
        trap_div_overflow,
        trap_bounds,
        trap_shift_oob,
        trap_abort,
    }
}

pub fn emit_runtime_helpers(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
    rt_ro: &RuntimeRodata,
    entry_fn_name: &str,
) -> Result<(), String> {
    emit_start(target, enc, symbols, relocs, entry_fn_name)?;
    emit_os_exit(target, enc, symbols, relocs);
    emit_trap_helper(
        target,
        enc,
        symbols,
        relocs,
        "__billet_trap_abort",
        rt_ro.trap_abort,
    );
    emit_trap_helper(
        target,
        enc,
        symbols,
        relocs,
        "__billet_trap_div_zero",
        rt_ro.trap_div_zero,
    );
    emit_trap_helper(
        target,
        enc,
        symbols,
        relocs,
        "__billet_trap_div_overflow",
        rt_ro.trap_div_overflow,
    );
    emit_trap_helper(
        target,
        enc,
        symbols,
        relocs,
        "__billet_trap_bounds",
        rt_ro.trap_bounds,
    );
    emit_trap_helper(
        target,
        enc,
        symbols,
        relocs,
        "__billet_trap_shift_oob",
        rt_ro.trap_shift_oob,
    );
    emit_write_bytes(target, enc, symbols, relocs, pdata)?;
    emit_read_bytes(target, enc, symbols, relocs, pdata)?;
    emit_write_int(target, enc, symbols, relocs, pdata)?;
    emit_write_float(target, enc, symbols, relocs, pdata, rt_ro)?;
    emit_write_bool(target, enc, symbols, relocs, rt_ro);
    emit_write_newline(target, enc, symbols, relocs, rt_ro);
    emit_mem_zero(target, enc, symbols)?;
    emit_mem_copy(target, enc, symbols)?;
    emit_mem_eq(target, enc, symbols)?;
    Ok(())
}

fn sym_pos(enc: &Encoder) -> u32 {
    u32::try_from(enc.pos()).unwrap_or(0)
}

fn emit_start(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    entry_fn_name: &str,
) -> Result<(), String> {
    symbols.insert("_start".into(), sym_pos(enc));
    enc.cld();
    match target {
        Target::Win64 => {
            enc.sub_r64_imm32(Reg::Rsp, 40);
            let call_patch = enc.call_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(call_patch).unwrap_or(0),
                kind: RelocKind::TextRel32 {
                    target_sym: entry_fn_name.to_owned(),
                },
            });
            enc.mov_r32_r32(Reg::Rcx, Reg::Rax);
            let exit_patch = enc.call_rip_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(exit_patch).unwrap_or(0),
                kind: RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "ExitProcess".into(),
                },
            });
            enc.ud2();
        }
        Target::LinuxX64 => {
            enc.and_r64_imm32(Reg::Rsp, -16);
            let call_patch = enc.call_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(call_patch).unwrap_or(0),
                kind: RelocKind::TextRel32 {
                    target_sym: entry_fn_name.to_owned(),
                },
            });
            enc.mov_r32_r32(Reg::Rdi, Reg::Rax);
            enc.mov_r32_imm32(Reg::Rax, 60);
            enc.syscall();
            enc.ud2();
        }
    }
    Ok(())
}

fn emit_os_exit(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
) {
    symbols.insert("__billet_os_exit".into(), sym_pos(enc));
    match target {
        Target::Win64 => {
            enc.sub_r64_imm32(Reg::Rsp, 40);
            let patch = enc.call_rip_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(patch).unwrap_or(0),
                kind: RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "ExitProcess".into(),
                },
            });
            enc.ud2();
        }
        Target::LinuxX64 => {
            enc.mov_r32_imm32(Reg::Rax, 60);
            enc.syscall();
            enc.ud2();
        }
    }
}

fn emit_trap_helper(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    sym_name: &str,
    msg: (u32, u32),
) {
    symbols.insert(sym_name.to_owned(), sym_pos(enc));
    let (a0, a1, a2) = match target {
        Target::Win64 => {
            enc.sub_r64_imm32(Reg::Rsp, 40);
            (Reg::Rcx, Reg::Rdx, Reg::R8)
        }
        Target::LinuxX64 => {
            enc.and_r64_imm32(Reg::Rsp, -16);
            (Reg::Rdi, Reg::Rsi, Reg::Rdx)
        }
    };
    enc.mov_r32_imm32(a0, 1); // stderr = true
    let p_msg = enc.lea_r64_rip_rel32(a1);
    relocs.push(Reloc {
        patch_off: u32::try_from(p_msg).unwrap_or(0),
        kind: RelocKind::RodataRipRel32 { rodata_off: msg.0 },
    });
    enc.mov_r32_imm32(a2, msg.1);
    let p_wr = enc.call_rel32();
    relocs.push(Reloc {
        patch_off: u32::try_from(p_wr).unwrap_or(0),
        kind: RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    });
    match target {
        Target::Win64 => {
            enc.mov_r32_imm32(Reg::Rcx, 101);
            let patch = enc.call_rip_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(patch).unwrap_or(0),
                kind: RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "ExitProcess".into(),
                },
            });
            enc.ud2();
        }
        Target::LinuxX64 => {
            enc.mov_r32_imm32(Reg::Rdi, 101);
            enc.mov_r32_imm32(Reg::Rax, 60);
            enc.syscall();
            enc.ud2();
        }
    }
}

fn emit_write_bytes(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc);
    symbols.insert("__billet_write_bytes".into(), start);
    match target {
        Target::Win64 => {
            // rcx = is_stderr, rdx = ptr, r8 = len
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rbp);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
                reg: Reg::Rbp,
            });
            enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
            ops.push(UnwindOp::SetFpreg {
                prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
            });
            enc.push_r64(Reg::R12);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
                reg: Reg::R12,
            });
            enc.push_r64(Reg::R13);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
                reg: Reg::R13,
            });
            enc.push_r64(Reg::R14);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
                reg: Reg::R14,
            });
            enc.sub_r64_imm32(Reg::Rsp, 72); // 3*8 + 72 = 96 (16B aligned)
            let prolog_end = sym_pos(enc);
            ops.push(UnwindOp::Alloc {
                prolog_off: u8::try_from(prolog_end.saturating_sub(start)).unwrap_or(255),
                size: 72,
            });

            enc.mov_r64_r64(Reg::R12, Reg::Rdx);
            enc.mov_r64_r64(Reg::R13, Reg::R8);
            enc.test_r64_r64(Reg::R13, Reg::R13);
            let jz_done = enc.jcc_rel32(CondCode::E);

            enc.mov_r32_imm32(Reg::Rax, 0xFFFF_FFF5); // STD_OUTPUT_HANDLE (-11)
            enc.test_r64_r64(Reg::Rcx, Reg::Rcx);
            let jz_out = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_imm32(Reg::Rax, 0xFFFF_FFF4); // STD_ERROR_HANDLE (-12)
            let got_h = enc.pos();
            enc.patch_rel32_local(jz_out, got_h)?;
            enc.mov_r32_r32(Reg::Rcx, Reg::Rax);
            let p_get = enc.call_rip_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(p_get).unwrap_or(0),
                kind: RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetStdHandle".into(),
                },
            });
            enc.mov_r64_r64(Reg::R14, Reg::Rax); // handle

            // Loop to handle short writes cleanly
            let write_loop = enc.pos();
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.mov_mem_r64(Reg::Rbp, -32, Reg::Rax); // written = 0
            enc.mov_r64_r64(Reg::Rcx, Reg::R14);
            enc.mov_r64_r64(Reg::Rdx, Reg::R12);
            enc.mov_r64_r64(Reg::R8, Reg::R13);
            enc.lea_r64_mem(Reg::R9, Reg::Rbp, -32);
            enc.mov_mem_r64(Reg::Rsp, 32, Reg::Rax);
            let p_write = enc.call_rip_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(p_write).unwrap_or(0),
                kind: RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "WriteFile".into(),
                },
            });
            enc.mov_r32_r32(Reg::Rax, Reg::Rax); // zero-extend BOOL
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_err = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_mem(Reg::Rax, Reg::Rbp, -32);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_zero = enc.jcc_rel32(CondCode::E);
            enc.add_r64_r64(Reg::R12, Reg::Rax);
            enc.sub_r64_r64(Reg::R13, Reg::Rax);
            enc.test_r64_r64(Reg::R13, Reg::R13);
            let jne_more = enc.jcc_rel32(CondCode::Ne);
            enc.patch_rel32_local(jne_more, write_loop)?;

            let done = enc.pos();
            enc.patch_rel32_local(jz_done, done)?;
            enc.patch_rel32_local(jz_err, done)?;
            enc.patch_rel32_local(jz_zero, done)?;
            enc.add_r64_imm32(Reg::Rsp, 72);
            enc.pop_r64(Reg::R14);
            enc.pop_r64(Reg::R13);
            enc.pop_r64(Reg::R12);
            enc.pop_r64(Reg::Rbp);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc),
                prolog_size: u8::try_from(prolog_end.saturating_sub(start)).unwrap_or(0),
                stack_alloc: 72,
                saved_regs: vec![Reg::Rbp, Reg::R12, Reg::R13, Reg::R14],
                ops,
            });
        }
        Target::LinuxX64 => {
            // rdi = is_stderr, rsi = ptr, rdx = len
            enc.test_r64_r64(Reg::Rdx, Reg::Rdx);
            let jz_done = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_imm32(Reg::Rax, 1);
            enc.test_r64_r64(Reg::Rdi, Reg::Rdi);
            let jz_out = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_imm32(Reg::Rax, 2);
            let fd_ok = enc.pos();
            enc.patch_rel32_local(jz_out, fd_ok)?;
            enc.mov_r64_r64(Reg::Rdi, Reg::Rax);
            enc.mov_r32_imm32(Reg::Rax, 1); // SYS_write
            enc.syscall();
            let done = enc.pos();
            enc.patch_rel32_local(jz_done, done)?;
            enc.ret();
        }
    }
    Ok(())
}

fn emit_read_bytes(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc);
    symbols.insert("__billet_read_bytes".into(), start);
    match target {
        Target::Win64 => {
            // rcx = ptr, rdx = len
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rbp);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
                reg: Reg::Rbp,
            });
            enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
            ops.push(UnwindOp::SetFpreg {
                prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
            });
            enc.push_r64(Reg::R12);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
                reg: Reg::R12,
            });
            enc.push_r64(Reg::R13);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
                reg: Reg::R13,
            });
            enc.sub_r64_imm32(Reg::Rsp, 64);
            let prolog_end = sym_pos(enc);
            ops.push(UnwindOp::Alloc {
                prolog_off: u8::try_from(prolog_end.saturating_sub(start)).unwrap_or(255),
                size: 64,
            });

            enc.mov_r64_r64(Reg::R12, Reg::Rcx);
            enc.mov_r64_r64(Reg::R13, Reg::Rdx);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.mov_mem_r64(Reg::Rbp, -24, Reg::Rax);
            enc.mov_r32_imm32(Reg::Rcx, 0xFFFF_FFF6); // STD_INPUT_HANDLE (-10)
            let p_get = enc.call_rip_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(p_get).unwrap_or(0),
                kind: RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetStdHandle".into(),
                },
            });
            enc.mov_r64_r64(Reg::Rcx, Reg::Rax);
            enc.mov_r64_r64(Reg::Rdx, Reg::R12);
            enc.mov_r64_r64(Reg::R8, Reg::R13);
            enc.lea_r64_mem(Reg::R9, Reg::Rbp, -24);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.mov_mem_r64(Reg::Rsp, 32, Reg::Rax);
            let p_read = enc.call_rip_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(p_read).unwrap_or(0),
                kind: RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "ReadFile".into(),
                },
            });
            enc.mov_r32_mem(Reg::Rax, Reg::Rbp, -24); // zero-extended u32 -> u64
            enc.add_r64_imm32(Reg::Rsp, 64);
            enc.pop_r64(Reg::R13);
            enc.pop_r64(Reg::R12);
            enc.pop_r64(Reg::Rbp);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc),
                prolog_size: u8::try_from(prolog_end.saturating_sub(start)).unwrap_or(0),
                stack_alloc: 64,
                saved_regs: vec![Reg::Rbp, Reg::R12, Reg::R13],
                ops,
            });
        }
        Target::LinuxX64 => {
            // rdi = ptr, rsi = len
            enc.mov_r64_r64(Reg::Rdx, Reg::Rsi);
            enc.mov_r64_r64(Reg::Rsi, Reg::Rdi);
            enc.xor_r32_r32(Reg::Rdi, Reg::Rdi);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax); // SYS_read
            enc.syscall();
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jge_ok = enc.jcc_rel32(CondCode::Ge);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            let ok = enc.pos();
            enc.patch_rel32_local(jge_ok, ok)?;
            enc.ret();
        }
    }
    Ok(())
}

fn emit_write_int(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc);
    symbols.insert("__billet_write_int".into(), start);

    let mut ops = Vec::new();
    enc.push_r64(Reg::Rbp);
    ops.push(UnwindOp::PushNonvol {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
        reg: Reg::Rbp,
    });
    enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
    ops.push(UnwindOp::SetFpreg {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
    });
    enc.push_r64(Reg::R12);
    ops.push(UnwindOp::PushNonvol {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
        reg: Reg::R12,
    });
    enc.push_r64(Reg::R13);
    ops.push(UnwindOp::PushNonvol {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
        reg: Reg::R13,
    });
    enc.push_r64(Reg::R14);
    ops.push(UnwindOp::PushNonvol {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
        reg: Reg::R14,
    });
    enc.push_r64(Reg::R15);
    ops.push(UnwindOp::PushNonvol {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
        reg: Reg::R15,
    });
    enc.sub_r64_imm32(Reg::Rsp, 80); // 32B shadow + 48B buffer, 16B aligned
    let prolog_end = sym_pos(enc);
    ops.push(UnwindOp::Alloc {
        prolog_off: u8::try_from(prolog_end.saturating_sub(start)).unwrap_or(255),
        size: 80,
    });

    match target {
        Target::Win64 => {
            enc.mov_r64_r64(Reg::R12, Reg::Rcx); // is_stderr
            enc.mov_r64_r64(Reg::R13, Reg::Rdx); // is_signed
            enc.mov_r64_r64(Reg::R14, Reg::R8); // val
        }
        Target::LinuxX64 => {
            enc.mov_r64_r64(Reg::R12, Reg::Rdi);
            enc.mov_r64_r64(Reg::R13, Reg::Rsi);
            enc.mov_r64_r64(Reg::R14, Reg::Rdx);
        }
    }

    // r15 = is_neg (0 or 1)
    enc.xor_r32_r32(Reg::R15, Reg::R15);
    enc.test_r64_r64(Reg::R13, Reg::R13);
    let jz_unsigned = enc.jcc_rel32(CondCode::E);
    enc.test_r64_r64(Reg::R14, Reg::R14);
    let jge_pos = enc.jcc_rel32(CondCode::Ge);
    enc.mov_r32_imm32(Reg::R15, 1);
    enc.neg_r64(Reg::R14);
    let sign_done = enc.pos();
    enc.patch_rel32_local(jz_unsigned, sign_done)?;
    enc.patch_rel32_local(jge_pos, sign_done)?;

    // Buffer end at [rbp - 32] (after 4 pushed regs = 32B) -> use [rbp - 40] down to [rbp - 72]
    enc.lea_r64_mem(Reg::R9, Reg::Rbp, -40); // end pointer
    enc.mov_r64_r64(Reg::R8, Reg::R9); // cur pointer
    enc.mov_r64_r64(Reg::Rax, Reg::R14);
    enc.mov_r32_imm32(Reg::R10, 10);

    // Special case val == 0
    enc.test_r64_r64(Reg::Rax, Reg::Rax);
    let jne_loop = enc.jcc_rel32(CondCode::Ne);
    enc.sub_r64_imm32(Reg::R8, 1);
    enc.mov_r32_imm32(Reg::R11, u32::from(b'0'));
    enc.mov_m8_r8(Reg::R8, 0, Reg::R11);
    let jmp_after = enc.jmp_rel32();

    let loop_top = enc.pos();
    enc.patch_rel32_local(jne_loop, loop_top)?;
    enc.xor_r32_r32(Reg::Rdx, Reg::Rdx);
    enc.div_r64(Reg::R10); // rax = q, rdx = r
    enc.add_r64_imm32(Reg::Rdx, i32::from(b'0'));
    enc.sub_r64_imm32(Reg::R8, 1);
    enc.mov_m8_r8(Reg::R8, 0, Reg::Rdx);
    enc.test_r64_r64(Reg::Rax, Reg::Rax);
    let jne_back = enc.jcc_rel32(CondCode::Ne);
    enc.patch_rel32_local(jne_back, loop_top)?;

    let after_digits = enc.pos();
    enc.patch_rel32_local(jmp_after, after_digits)?;

    enc.test_r64_r64(Reg::R15, Reg::R15);
    let jz_no_minus = enc.jcc_rel32(CondCode::E);
    enc.sub_r64_imm32(Reg::R8, 1);
    enc.mov_r32_imm32(Reg::R11, u32::from(b'-'));
    enc.mov_m8_r8(Reg::R8, 0, Reg::R11);
    let ready = enc.pos();
    enc.patch_rel32_local(jz_no_minus, ready)?;

    // len = r9 - r8
    enc.sub_r64_r64(Reg::R9, Reg::R8);
    match target {
        Target::Win64 => {
            enc.mov_r64_r64(Reg::Rcx, Reg::R12);
            enc.mov_r64_r64(Reg::Rdx, Reg::R8);
            enc.mov_r64_r64(Reg::R8, Reg::R9);
        }
        Target::LinuxX64 => {
            enc.mov_r64_r64(Reg::Rdi, Reg::R12);
            enc.mov_r64_r64(Reg::Rsi, Reg::R8);
            enc.mov_r64_r64(Reg::Rdx, Reg::R9);
        }
    }
    let call_p = enc.call_rel32();
    relocs.push(Reloc {
        patch_off: u32::try_from(call_p).unwrap_or(0),
        kind: RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    });

    enc.add_r64_imm32(Reg::Rsp, 80);
    enc.pop_r64(Reg::R15);
    enc.pop_r64(Reg::R14);
    enc.pop_r64(Reg::R13);
    enc.pop_r64(Reg::R12);
    enc.pop_r64(Reg::Rbp);
    enc.ret();

    if target == Target::Win64 {
        pdata.push(UnwindRecord {
            start,
            end: sym_pos(enc),
            prolog_size: u8::try_from(prolog_end.saturating_sub(start)).unwrap_or(0),
            stack_alloc: 80,
            saved_regs: vec![Reg::Rbp, Reg::R12, Reg::R13, Reg::R14, Reg::R15],
            ops,
        });
    }
    Ok(())
}

/// Formats an `f32` or `f64` (passed as raw bits) using SSE2: handles `NaN`, `Inf`, `-Inf`,
/// negative numbers, and decimal output with up to 6 fractional digits (trailing zeros trimmed).
fn emit_write_float(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
    rt_ro: &RuntimeRodata,
) -> Result<(), String> {
    let start = sym_pos(enc);
    symbols.insert("__billet_write_float".into(), start);

    let mut ops = Vec::new();
    enc.push_r64(Reg::Rbp);
    ops.push(UnwindOp::PushNonvol {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
        reg: Reg::Rbp,
    });
    enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
    ops.push(UnwindOp::SetFpreg {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
    });
    enc.push_r64(Reg::R12);
    ops.push(UnwindOp::PushNonvol {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
        reg: Reg::R12,
    });
    enc.push_r64(Reg::R13);
    ops.push(UnwindOp::PushNonvol {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
        reg: Reg::R13,
    });
    enc.push_r64(Reg::R14);
    ops.push(UnwindOp::PushNonvol {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
        reg: Reg::R14,
    });
    enc.push_r64(Reg::R15);
    ops.push(UnwindOp::PushNonvol {
        prolog_off: u8::try_from(sym_pos(enc).saturating_sub(start)).unwrap_or(255),
        reg: Reg::R15,
    });
    enc.sub_r64_imm32(Reg::Rsp, 64); // 4*8 + 64 = 96 (16B aligned)
    let prolog_end = sym_pos(enc);
    ops.push(UnwindOp::Alloc {
        prolog_off: u8::try_from(prolog_end.saturating_sub(start)).unwrap_or(255),
        size: 64,
    });

    let (a0, a1, a2) = match target {
        Target::Win64 => (Reg::Rcx, Reg::Rdx, Reg::R8),
        Target::LinuxX64 => (Reg::Rdi, Reg::Rsi, Reg::Rdx),
    };
    enc.mov_r64_r64(Reg::R12, a0); // stderr
    enc.mov_r64_r64(Reg::R13, a1); // is_f32
    enc.mov_r64_r64(Reg::R14, a2); // bits

    // Convert f32 -> f64 in XMM0 if is_f32 != 0
    enc.test_r64_r64(Reg::R13, Reg::R13);
    let jz_is_f64 = enc.jcc_rel32(CondCode::E);
    enc.movd_xmm_r32(0, Reg::R14);
    enc.cvtss2sd(0, 0);
    enc.movq_r64_xmm(Reg::R14, 0);
    let jmp_have_f64 = enc.jmp_rel32();
    let is_f64_pos = enc.pos();
    enc.patch_rel32_local(jz_is_f64, is_f64_pos)?;
    enc.movq_xmm_r64(0, Reg::R14);
    let have_f64_pos = enc.pos();
    enc.patch_rel32_local(jmp_have_f64, have_f64_pos)?;

    // Check NaN: ucomisd xmm0, xmm0 -> PF=1
    enc.ucomisd(0, 0);
    let jnp_not_nan = enc.jcc_rel32(CondCode::Np);
    enc.mov_r64_r64(a0, Reg::R12);
    let p_nan = enc.lea_r64_rip_rel32(a1);
    relocs.push(Reloc {
        patch_off: u32::try_from(p_nan).unwrap_or(0),
        kind: RelocKind::RodataRipRel32 {
            rodata_off: rt_ro.nan_off,
        },
    });
    enc.mov_r32_imm32(a2, 3);
    let p_wr_nan = enc.call_rel32();
    relocs.push(Reloc {
        patch_off: u32::try_from(p_wr_nan).unwrap_or(0),
        kind: RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    });
    let jmp_done_nan = enc.jmp_rel32();

    let not_nan = enc.pos();
    enc.patch_rel32_local(jnp_not_nan, not_nan)?;

    // Check sign bit (bit 63 of R14)
    enc.test_r64_r64(Reg::R14, Reg::R14);
    let jge_pos = enc.jcc_rel32(CondCode::Ge);
    // Print '-' and clear sign bit
    enc.mov_r64_imm64(Reg::R10, 0x7FFF_FFFF_FFFF_FFFF_i64);
    enc.and_r64_r64(Reg::R14, Reg::R10);
    enc.mov_r64_r64(a0, Reg::R12);
    let p_min = enc.lea_r64_rip_rel32(a1);
    relocs.push(Reloc {
        patch_off: u32::try_from(p_min).unwrap_or(0),
        kind: RelocKind::RodataRipRel32 {
            rodata_off: rt_ro.minus_off,
        },
    });
    enc.mov_r32_imm32(a2, 1);
    let p_wr_min = enc.call_rel32();
    relocs.push(Reloc {
        patch_off: u32::try_from(p_wr_min).unwrap_or(0),
        kind: RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    });
    let pos_ready = enc.pos();
    enc.patch_rel32_local(jge_pos, pos_ready)?;

    // Check Inf: R14 == 0x7FF0_0000_0000_0000
    enc.mov_r64_imm64(Reg::R10, 0x7FF0_0000_0000_0000_i64);
    enc.cmp_r64_r64(Reg::R14, Reg::R10);
    let jne_finite = enc.jcc_rel32(CondCode::Ne);
    enc.mov_r64_r64(a0, Reg::R12);
    let p_inf = enc.lea_r64_rip_rel32(a1);
    relocs.push(Reloc {
        patch_off: u32::try_from(p_inf).unwrap_or(0),
        kind: RelocKind::RodataRipRel32 {
            rodata_off: rt_ro.inf_off,
        },
    });
    enc.mov_r32_imm32(a2, 3);
    let p_wr_inf = enc.call_rel32();
    relocs.push(Reloc {
        patch_off: u32::try_from(p_wr_inf).unwrap_or(0),
        kind: RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    });
    let jmp_done_inf = enc.jmp_rel32();

    let finite_pos = enc.pos();
    enc.patch_rel32_local(jne_finite, finite_pos)?;

    // Finite non-negative value in R14 -> XMM0
    enc.movq_xmm_r64(0, Reg::R14);
    enc.cvttsd2si_r64_xmm(Reg::R15, 0); // R15 = integer part
    enc.cvtsi2sd_xmm_r64(1, Reg::R15);
    enc.subsd(0, 1); // XMM0 = fractional part in [0, 1)
    enc.mov_r64_imm64(
        Reg::R10,
        i64::from_ne_bytes(1_000_000.0_f64.to_bits().to_ne_bytes()),
    );
    enc.movq_xmm_r64(1, Reg::R10);
    enc.mulsd(0, 1);
    enc.mov_r64_imm64(
        Reg::R10,
        i64::from_ne_bytes(0.5_f64.to_bits().to_ne_bytes()),
    );
    enc.movq_xmm_r64(1, Reg::R10);
    enc.addsd(0, 1);
    enc.cvttsd2si_r64_xmm(Reg::R13, 0); // R13 = rounded 6-digit fraction (0..=1_000_000)

    // Carry if R13 >= 1_000_000
    enc.cmp_r64_imm32(Reg::R13, 1_000_000);
    let jl_no_carry = enc.jcc_rel32(CondCode::L);
    enc.add_r64_imm32(Reg::R15, 1);
    enc.xor_r32_r32(Reg::R13, Reg::R13);
    let no_carry = enc.pos();
    enc.patch_rel32_local(jl_no_carry, no_carry)?;

    // Print integer part via __billet_write_int(stderr=R12, signed=0, val=R15)
    enc.mov_r64_r64(a0, Reg::R12);
    enc.xor_r32_r32(a1, a1);
    enc.mov_r64_r64(a2, Reg::R15);
    let p_wint = enc.call_rel32();
    relocs.push(Reloc {
        patch_off: u32::try_from(p_wint).unwrap_or(0),
        kind: RelocKind::TextRel32 {
            target_sym: "__billet_write_int".into(),
        },
    });

    // Print '.'
    enc.mov_r64_r64(a0, Reg::R12);
    let p_dot = enc.lea_r64_rip_rel32(a1);
    relocs.push(Reloc {
        patch_off: u32::try_from(p_dot).unwrap_or(0),
        kind: RelocKind::RodataRipRel32 {
            rodata_off: rt_ro.dot_off,
        },
    });
    enc.mov_r32_imm32(a2, 1);
    let p_wdot = enc.call_rel32();
    relocs.push(Reloc {
        patch_off: u32::try_from(p_wdot).unwrap_or(0),
        kind: RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    });

    // Format 6 fractional digits into [rbp - 48 .. rbp - 42]
    enc.mov_r64_r64(Reg::Rax, Reg::R13);
    enc.mov_r32_imm32(Reg::R10, 10);
    enc.mov_r32_imm32(Reg::R11, 6);
    enc.lea_r64_mem(Reg::R9, Reg::Rbp, -42); // one past end
    let dig_loop = enc.pos();
    enc.xor_r32_r32(Reg::Rdx, Reg::Rdx);
    enc.div_r64(Reg::R10);
    enc.add_r64_imm32(Reg::Rdx, i32::from(b'0'));
    enc.sub_r64_imm32(Reg::R9, 1);
    enc.mov_m8_r8(Reg::R9, 0, Reg::Rdx);
    enc.sub_r64_imm32(Reg::R11, 1);
    enc.test_r64_r64(Reg::R11, Reg::R11);
    let jne_dig = enc.jcc_rel32(CondCode::Ne);
    enc.patch_rel32_local(jne_dig, dig_loop)?;

    // Trim trailing '0's, keeping at least 1 digit (R15 = len = 6 down to 1)
    enc.mov_r32_imm32(Reg::R15, 6);
    let trim_loop = enc.pos();
    enc.cmp_r64_imm32(Reg::R15, 1);
    let jle_trim_done = enc.jcc_rel32(CondCode::Le);
    enc.lea_r64_mem(Reg::R10, Reg::Rbp, -48);
    enc.add_r64_r64(Reg::R10, Reg::R15);
    enc.movzx_r64_m8(Reg::Rax, Reg::R10, -1);
    enc.cmp_r64_imm32(Reg::Rax, i32::from(b'0'));
    let jne_trim_done = enc.jcc_rel32(CondCode::Ne);
    enc.sub_r64_imm32(Reg::R15, 1);
    let jmp_trim = enc.jmp_rel32();
    enc.patch_rel32_local(jmp_trim, trim_loop)?;
    let trim_done = enc.pos();
    enc.patch_rel32_local(jle_trim_done, trim_done)?;
    enc.patch_rel32_local(jne_trim_done, trim_done)?;

    // Print fractional digits
    enc.mov_r64_r64(a0, Reg::R12);
    enc.lea_r64_mem(a1, Reg::Rbp, -48);
    enc.mov_r64_r64(a2, Reg::R15);
    let p_wfrac = enc.call_rel32();
    relocs.push(Reloc {
        patch_off: u32::try_from(p_wfrac).unwrap_or(0),
        kind: RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    });

    let done = enc.pos();
    enc.patch_rel32_local(jmp_done_nan, done)?;
    enc.patch_rel32_local(jmp_done_inf, done)?;
    enc.add_r64_imm32(Reg::Rsp, 64);
    enc.pop_r64(Reg::R15);
    enc.pop_r64(Reg::R14);
    enc.pop_r64(Reg::R13);
    enc.pop_r64(Reg::R12);
    enc.pop_r64(Reg::Rbp);
    enc.ret();

    if target == Target::Win64 {
        pdata.push(UnwindRecord {
            start,
            end: sym_pos(enc),
            prolog_size: u8::try_from(prolog_end.saturating_sub(start)).unwrap_or(0),
            stack_alloc: 64,
            saved_regs: vec![Reg::Rbp, Reg::R12, Reg::R13, Reg::R14, Reg::R15],
            ops,
        });
    }
    Ok(())
}

fn emit_write_bool(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    rt_ro: &RuntimeRodata,
) {
    symbols.insert("__billet_write_bool".into(), sym_pos(enc));
    let (a0, a1, a2) = match target {
        Target::Win64 => (Reg::Rcx, Reg::Rdx, Reg::R8),
        Target::LinuxX64 => (Reg::Rdi, Reg::Rsi, Reg::Rdx),
    };
    enc.test_r64_r64(a1, a1);
    let jz_false = enc.jcc_rel32(CondCode::E);
    let p_true = enc.lea_r64_rip_rel32(a1);
    relocs.push(Reloc {
        patch_off: u32::try_from(p_true).unwrap_or(0),
        kind: RelocKind::RodataRipRel32 {
            rodata_off: rt_ro.true_off,
        },
    });
    enc.mov_r32_imm32(a2, 4);
    let jmp_call = enc.jmp_rel32();

    let false_pos = enc.pos();
    let _ = enc.patch_rel32_local(jz_false, false_pos);
    let p_false = enc.lea_r64_rip_rel32(a1);
    relocs.push(Reloc {
        patch_off: u32::try_from(p_false).unwrap_or(0),
        kind: RelocKind::RodataRipRel32 {
            rodata_off: rt_ro.false_off,
        },
    });
    enc.mov_r32_imm32(a2, 5);

    let call_pos = enc.pos();
    let _ = enc.patch_rel32_local(jmp_call, call_pos);
    let _ = a0; // already in place
    let j = enc.jmp_rel32();
    relocs.push(Reloc {
        patch_off: u32::try_from(j).unwrap_or(0),
        kind: RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    });
}

fn emit_write_newline(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    rt_ro: &RuntimeRodata,
) {
    symbols.insert("__billet_write_newline".into(), sym_pos(enc));
    let (a1, a2) = match target {
        Target::Win64 => (Reg::Rdx, Reg::R8),
        Target::LinuxX64 => (Reg::Rsi, Reg::Rdx),
    };
    let p_nl = enc.lea_r64_rip_rel32(a1);
    relocs.push(Reloc {
        patch_off: u32::try_from(p_nl).unwrap_or(0),
        kind: RelocKind::RodataRipRel32 {
            rodata_off: rt_ro.nl_off,
        },
    });
    enc.mov_r32_imm32(a2, 1);
    let j = enc.jmp_rel32();
    relocs.push(Reloc {
        patch_off: u32::try_from(j).unwrap_or(0),
        kind: RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    });
}

fn emit_mem_zero(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
) -> Result<(), String> {
    symbols.insert("__billet_mem_zero".into(), sym_pos(enc));
    match target {
        Target::Win64 => {
            // rcx = ptr, rdx = len
            enc.test_r64_r64(Reg::Rdx, Reg::Rdx);
            let jz = enc.jcc_rel32(CondCode::E);
            enc.push_r64(Reg::Rdi);
            enc.mov_r64_r64(Reg::Rdi, Reg::Rcx);
            enc.mov_r64_r64(Reg::Rcx, Reg::Rdx);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.cld();
            enc.rep_stosb();
            enc.pop_r64(Reg::Rdi);
            let done = enc.pos();
            enc.patch_rel32_local(jz, done)?;
            enc.ret();
        }
        Target::LinuxX64 => {
            // rdi = ptr, rsi = len
            enc.test_r64_r64(Reg::Rsi, Reg::Rsi);
            let jz = enc.jcc_rel32(CondCode::E);
            enc.mov_r64_r64(Reg::Rcx, Reg::Rsi);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.cld();
            enc.rep_stosb();
            let done = enc.pos();
            enc.patch_rel32_local(jz, done)?;
            enc.ret();
        }
    }
    Ok(())
}

fn emit_mem_copy(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
) -> Result<(), String> {
    symbols.insert("__billet_mem_copy".into(), sym_pos(enc));
    // args: (dst, dst_len, src, src_len) -> min(dst_len, src_len)
    match target {
        Target::Win64 => {
            // rcx=dst, rdx=dst_len, r8=src, r9=src_len
            enc.mov_r64_r64(Reg::Rax, Reg::Rdx);
            enc.cmp_r64_r64(Reg::R9, Reg::Rax);
            let jae = enc.jcc_rel32(CondCode::Ae);
            enc.mov_r64_r64(Reg::Rax, Reg::R9);
            let got_n = enc.pos();
            enc.patch_rel32_local(jae, got_n)?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz = enc.jcc_rel32(CondCode::E);
            enc.push_r64(Reg::Rdi);
            enc.push_r64(Reg::Rsi);
            enc.mov_r64_r64(Reg::Rdi, Reg::Rcx);
            enc.mov_r64_r64(Reg::Rsi, Reg::R8);
            enc.mov_r64_r64(Reg::Rcx, Reg::Rax);
            enc.cld();
            enc.rep_movsb();
            enc.pop_r64(Reg::Rsi);
            enc.pop_r64(Reg::Rdi);
            let done = enc.pos();
            enc.patch_rel32_local(jz, done)?;
            enc.ret();
        }
        Target::LinuxX64 => {
            // rdi=dst, rsi=dst_len, rdx=src, rcx=src_len
            enc.mov_r64_r64(Reg::Rax, Reg::Rsi);
            enc.cmp_r64_r64(Reg::Rcx, Reg::Rax);
            let jae = enc.jcc_rel32(CondCode::Ae);
            enc.mov_r64_r64(Reg::Rax, Reg::Rcx);
            let got_n = enc.pos();
            enc.patch_rel32_local(jae, got_n)?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz = enc.jcc_rel32(CondCode::E);
            enc.mov_r64_r64(Reg::Rsi, Reg::Rdx);
            enc.mov_r64_r64(Reg::Rcx, Reg::Rax);
            enc.cld();
            enc.rep_movsb();
            let done = enc.pos();
            enc.patch_rel32_local(jz, done)?;
            enc.ret();
        }
    }
    Ok(())
}

fn emit_mem_eq(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
) -> Result<(), String> {
    symbols.insert("__billet_mem_eq".into(), sym_pos(enc));
    let (a, a_len, b, b_len) = match target {
        Target::Win64 => (Reg::Rcx, Reg::Rdx, Reg::R8, Reg::R9),
        Target::LinuxX64 => (Reg::Rdi, Reg::Rsi, Reg::Rdx, Reg::Rcx),
    };
    enc.cmp_r64_r64(a_len, b_len);
    let jne_false = enc.jcc_rel32(CondCode::Ne);
    enc.xor_r32_r32(Reg::R10, Reg::R10); // idx = 0

    let loop_top = enc.pos();
    enc.cmp_r64_r64(Reg::R10, a_len);
    let je_true = enc.jcc_rel32(CondCode::E);
    // Load [a] and [b], advance a & b
    enc.movzx_r64_m8(Reg::Rax, a, 0);
    enc.movzx_r64_m8(Reg::R11, b, 0);
    enc.cmp_r64_r64(Reg::Rax, Reg::R11);
    let jne_diff = enc.jcc_rel32(CondCode::Ne);
    enc.add_r64_imm32(a, 1);
    enc.add_r64_imm32(b, 1);
    enc.add_r64_imm32(Reg::R10, 1);
    let jmp_top = enc.jmp_rel32();
    enc.patch_rel32_local(jmp_top, loop_top)?;

    let ret_true = enc.pos();
    enc.patch_rel32_local(je_true, ret_true)?;
    enc.mov_r32_imm32(Reg::Rax, 1);
    enc.ret();

    let ret_false = enc.pos();
    enc.patch_rel32_local(jne_false, ret_false)?;
    enc.patch_rel32_local(jne_diff, ret_false)?;
    enc.xor_r32_r32(Reg::Rax, Reg::Rax);
    enc.ret();
    Ok(())
}
