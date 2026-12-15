use crate::encode::{CondCode, Encoder, Reg};
use crate::runtime::{checked_prolog_off, push_reloc, sym_pos, RuntimeRodata};
use crate::{Reloc, RelocKind, Target, UnwindOp, UnwindRecord};
use std::collections::BTreeMap;

pub(super) fn emit_write_bytes(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_write_bytes".into(), start);
    match target {
        Target::Win64 => {
            // rcx = is_stderr, rdx = ptr, r8 = len
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rbp);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::Rbp,
            });
            for reg in [Reg::R12, Reg::R13, Reg::R14] {
                enc.push_r64(reg);
                ops.push(UnwindOp::PushNonvol {
                    prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                    reg,
                });
            }
            enc.sub_r64_imm32(Reg::Rsp, 72); // 3*8 + 72 = 96 (16B aligned)
            ops.push(UnwindOp::Alloc {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                size: 72,
            });
            enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
            let prolog_end = sym_pos(enc)?;
            ops.push(UnwindOp::SetFpreg {
                prolog_off: checked_prolog_off(prolog_end, start)?,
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
            push_reloc(
                relocs,
                p_get,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetStdHandle".into(),
                },
            )?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_null_h = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, -1);
            let je_inv_h = enc.jcc_rel32(CondCode::E);
            enc.mov_r64_r64(Reg::R14, Reg::Rax);

            // Loop with chunk clamping <= 0x7FFF_FFFF bytes so DWORD never truncates
            let write_loop = enc.pos();
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.mov_mem_r64(Reg::Rbp, 48, Reg::Rax); // written = 0
            enc.mov_r64_r64(Reg::Rcx, Reg::R14);
            enc.mov_r64_r64(Reg::Rdx, Reg::R12);
            enc.mov_r64_r64(Reg::R8, Reg::R13);
            enc.mov_r64_imm64(Reg::R10, 0x7FFF_FFFF_i64);
            enc.cmp_r64_r64(Reg::R8, Reg::R10);
            let jbe_chunk = enc.jcc_rel32(CondCode::Be);
            enc.mov_r64_r64(Reg::R8, Reg::R10);
            let chunk_ok = enc.pos();
            enc.patch_rel32_local(jbe_chunk, chunk_ok)?;
            enc.lea_r64_mem(Reg::R9, Reg::Rbp, 48);
            enc.mov_mem_r64(Reg::Rsp, 32, Reg::Rax);
            let p_write = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_write,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "WriteFile".into(),
                },
            )?;
            enc.mov_r32_r32(Reg::Rax, Reg::Rax);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_err = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_mem(Reg::Rax, Reg::Rbp, 48);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_zero = enc.jcc_rel32(CondCode::E);
            enc.add_r64_r64(Reg::R12, Reg::Rax);
            enc.sub_r64_r64(Reg::R13, Reg::Rax);
            enc.test_r64_r64(Reg::R13, Reg::R13);
            let jne_more = enc.jcc_rel32(CondCode::Ne);
            enc.patch_rel32_local(jne_more, write_loop)?;

            let done = enc.pos();
            enc.patch_rel32_local(jz_done, done)?;
            enc.patch_rel32_local(jz_null_h, done)?;
            enc.patch_rel32_local(je_inv_h, done)?;
            enc.patch_rel32_local(jz_err, done)?;
            enc.patch_rel32_local(jz_zero, done)?;
            enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, 72);
            enc.pop_r64(Reg::R14);
            enc.pop_r64(Reg::R13);
            enc.pop_r64(Reg::R12);
            enc.pop_r64(Reg::Rbp);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc)?,
                prolog_size: checked_prolog_off(prolog_end, start)?,
                stack_alloc: 72,
                saved_regs: vec![Reg::Rbp, Reg::R12, Reg::R13, Reg::R14],
                ops,
            });
        }
        Target::LinuxX64 => {
            // rdi = is_stderr, rsi = ptr, rdx = len
            enc.test_r64_r64(Reg::Rdx, Reg::Rdx);
            let jz_done = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_imm32(Reg::R8, 1); // fd = stdout
            enc.test_r64_r64(Reg::Rdi, Reg::Rdi);
            let jz_out = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_imm32(Reg::R8, 2); // fd = stderr
            let fd_ok = enc.pos();
            enc.patch_rel32_local(jz_out, fd_ok)?;

            enc.mov_r64_r64(Reg::R9, Reg::Rsi); // ptr
            enc.mov_r64_r64(Reg::R10, Reg::Rdx); // remaining

            // Partial-write + EINTR (-4) retry loop
            let write_loop = enc.pos();
            enc.mov_r64_r64(Reg::Rdi, Reg::R8);
            enc.mov_r64_r64(Reg::Rsi, Reg::R9);
            enc.mov_r64_r64(Reg::Rdx, Reg::R10);
            enc.mov_r32_imm32(Reg::Rax, 1); // SYS_write
            enc.syscall();
            enc.cmp_r64_imm32(Reg::Rax, -4); // EINTR
            let je_eintr = enc.jcc_rel32(CondCode::E);
            enc.patch_rel32_local(je_eintr, write_loop)?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jle_done = enc.jcc_rel32(CondCode::Le);
            enc.add_r64_r64(Reg::R9, Reg::Rax);
            enc.sub_r64_r64(Reg::R10, Reg::Rax);
            enc.test_r64_r64(Reg::R10, Reg::R10);
            let jne_more = enc.jcc_rel32(CondCode::Ne);
            enc.patch_rel32_local(jne_more, write_loop)?;

            let done = enc.pos();
            enc.patch_rel32_local(jz_done, done)?;
            enc.patch_rel32_local(jle_done, done)?;
            enc.ret();
        }
    }
    Ok(())
}

pub(super) fn emit_read_bytes(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_read_bytes".into(), start);
    match target {
        Target::Win64 => {
            // rcx = ptr, rdx = len
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rbp);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::Rbp,
            });
            for reg in [Reg::R12, Reg::R13] {
                enc.push_r64(reg);
                ops.push(UnwindOp::PushNonvol {
                    prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                    reg,
                });
            }
            enc.sub_r64_imm32(Reg::Rsp, 64); // 2*8 + 64 = 80 -> +rbp(8)+ret(8) = 96 (16B aligned)
            ops.push(UnwindOp::Alloc {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                size: 64,
            });
            enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
            let prolog_end = sym_pos(enc)?;
            ops.push(UnwindOp::SetFpreg {
                prolog_off: checked_prolog_off(prolog_end, start)?,
            });

            enc.mov_r64_r64(Reg::R12, Reg::Rcx);
            enc.mov_r64_r64(Reg::R13, Reg::Rdx);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.mov_mem_r64(Reg::Rbp, 48, Reg::Rax);
            enc.test_r64_r64(Reg::R13, Reg::R13);
            let jz_done = enc.jcc_rel32(CondCode::E);

            enc.mov_r32_imm32(Reg::Rcx, 0xFFFF_FFF6); // STD_INPUT_HANDLE (-10)
            let p_get = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_get,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "GetStdHandle".into(),
                },
            )?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_null_in = enc.jcc_rel32(CondCode::E);
            enc.cmp_r64_imm32(Reg::Rax, -1);
            let je_inv_in = enc.jcc_rel32(CondCode::E);
            enc.mov_r64_r64(Reg::Rcx, Reg::Rax);
            enc.mov_r64_r64(Reg::Rdx, Reg::R12);
            enc.mov_r64_r64(Reg::R8, Reg::R13);
            enc.mov_r64_imm64(Reg::R10, 0x7FFF_FFFF_i64);
            enc.cmp_r64_r64(Reg::R8, Reg::R10);
            let jbe_chunk = enc.jcc_rel32(CondCode::Be);
            enc.mov_r64_r64(Reg::R8, Reg::R10);
            let chunk_ok = enc.pos();
            enc.patch_rel32_local(jbe_chunk, chunk_ok)?;
            enc.lea_r64_mem(Reg::R9, Reg::Rbp, 48);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.mov_mem_r64(Reg::Rsp, 32, Reg::Rax);
            let p_read = enc.call_rip_rel32();
            push_reloc(
                relocs,
                p_read,
                RelocKind::Win64ImportRipRel32 {
                    dll: "kernel32.dll".into(),
                    func: "ReadFile".into(),
                },
            )?;
            // Check BOOL return value in EAX; return 0 on failure
            enc.mov_r32_r32(Reg::Rax, Reg::Rax);
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz_err = enc.jcc_rel32(CondCode::E);
            enc.mov_r32_mem(Reg::Rax, Reg::Rbp, 48);
            let jmp_done = enc.jmp_rel32();

            let err_pos = enc.pos();
            enc.patch_rel32_local(jz_err, err_pos)?;
            enc.patch_rel32_local(jz_done, err_pos)?;
            enc.patch_rel32_local(jz_null_in, err_pos)?;
            enc.patch_rel32_local(je_inv_in, err_pos)?;
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);

            let done = enc.pos();
            enc.patch_rel32_local(jmp_done, done)?;
            enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, 64);
            enc.pop_r64(Reg::R13);
            enc.pop_r64(Reg::R12);
            enc.pop_r64(Reg::Rbp);
            enc.ret();
            pdata.push(UnwindRecord {
                start,
                end: sym_pos(enc)?,
                prolog_size: checked_prolog_off(prolog_end, start)?,
                stack_alloc: 64,
                saved_regs: vec![Reg::Rbp, Reg::R12, Reg::R13],
                ops,
            });
        }
        Target::LinuxX64 => {
            // rdi = ptr, rsi = len; retry on EINTR (-4)
            enc.mov_r64_r64(Reg::R9, Reg::Rdi);
            enc.mov_r64_r64(Reg::R10, Reg::Rsi);
            let read_loop = enc.pos();
            enc.xor_r32_r32(Reg::Rdi, Reg::Rdi);
            enc.mov_r64_r64(Reg::Rsi, Reg::R9);
            enc.mov_r64_r64(Reg::Rdx, Reg::R10);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax); // SYS_read
            enc.syscall();
            enc.cmp_r64_imm32(Reg::Rax, -4); // EINTR
            let je_eintr = enc.jcc_rel32(CondCode::E);
            enc.patch_rel32_local(je_eintr, read_loop)?;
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

pub(super) fn emit_write_int(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_write_int".into(), start);

    let mut ops = Vec::new();
    enc.push_r64(Reg::Rbp);
    ops.push(UnwindOp::PushNonvol {
        prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
        reg: Reg::Rbp,
    });
    for reg in [Reg::R12, Reg::R13, Reg::R14, Reg::R15] {
        enc.push_r64(reg);
        ops.push(UnwindOp::PushNonvol {
            prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
            reg,
        });
    }
    enc.sub_r64_imm32(Reg::Rsp, 80); // 4*8 + 80 = 112 -> +rbp+ret = 128 (16B aligned)
    ops.push(UnwindOp::Alloc {
        prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
        size: 80,
    });
    enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
    let prolog_end = sym_pos(enc)?;
    ops.push(UnwindOp::SetFpreg {
        prolog_off: checked_prolog_off(prolog_end, start)?,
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

    // Digit buffer in [rbp + 32 .. rbp + 72]
    enc.lea_r64_mem(Reg::R9, Reg::Rbp, 72);
    enc.mov_r64_r64(Reg::R8, Reg::R9);
    enc.mov_r64_r64(Reg::Rax, Reg::R14);
    enc.mov_r32_imm32(Reg::R10, 10);

    enc.test_r64_r64(Reg::Rax, Reg::Rax);
    let jne_loop = enc.jcc_rel32(CondCode::Ne);
    enc.sub_r64_imm32(Reg::R8, 1);
    enc.mov_r32_imm32(Reg::R11, u32::from(b'0'));
    enc.mov_m8_r8(Reg::R8, 0, Reg::R11);
    let jmp_after = enc.jmp_rel32();

    let loop_top = enc.pos();
    enc.patch_rel32_local(jne_loop, loop_top)?;
    enc.xor_r32_r32(Reg::Rdx, Reg::Rdx);
    enc.div_r64(Reg::R10);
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
    push_reloc(
        relocs,
        call_p,
        RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    )?;

    enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, 80);
    enc.pop_r64(Reg::R15);
    enc.pop_r64(Reg::R14);
    enc.pop_r64(Reg::R13);
    enc.pop_r64(Reg::R12);
    enc.pop_r64(Reg::Rbp);
    enc.ret();

    if target == Target::Win64 {
        pdata.push(UnwindRecord {
            start,
            end: sym_pos(enc)?,
            prolog_size: checked_prolog_off(prolog_end, start)?,
            stack_alloc: 80,
            saved_regs: vec![Reg::Rbp, Reg::R12, Reg::R13, Reg::R14, Reg::R15],
            ops,
        });
    }
    Ok(())
}

pub(super) fn emit_write_bool(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    rt_ro: &RuntimeRodata,
) -> Result<(), String> {
    symbols.insert("__billet_write_bool".into(), sym_pos(enc)?);
    let (_a0, a1, a2) = match target {
        Target::Win64 => (Reg::Rcx, Reg::Rdx, Reg::R8),
        Target::LinuxX64 => (Reg::Rdi, Reg::Rsi, Reg::Rdx),
    };
    enc.test_r64_r64(a1, a1);
    let jz_false = enc.jcc_rel32(CondCode::E);
    let p_true = enc.lea_r64_rip_rel32(a1);
    push_reloc(
        relocs,
        p_true,
        RelocKind::RodataRipRel32 {
            rodata_off: rt_ro.true_off,
        },
    )?;
    enc.mov_r32_imm32(a2, 4);
    let jmp_call = enc.jmp_rel32();

    let false_pos = enc.pos();
    enc.patch_rel32_local(jz_false, false_pos)?;
    let p_false = enc.lea_r64_rip_rel32(a1);
    push_reloc(
        relocs,
        p_false,
        RelocKind::RodataRipRel32 {
            rodata_off: rt_ro.false_off,
        },
    )?;
    enc.mov_r32_imm32(a2, 5);

    let call_pos = enc.pos();
    enc.patch_rel32_local(jmp_call, call_pos)?;
    let j = enc.jmp_rel32();
    push_reloc(
        relocs,
        j,
        RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    )?;
    Ok(())
}

pub(super) fn emit_write_newline(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    rt_ro: &RuntimeRodata,
) -> Result<(), String> {
    symbols.insert("__billet_write_newline".into(), sym_pos(enc)?);
    let (a1, a2) = match target {
        Target::Win64 => (Reg::Rdx, Reg::R8),
        Target::LinuxX64 => (Reg::Rsi, Reg::Rdx),
    };
    let p_nl = enc.lea_r64_rip_rel32(a1);
    push_reloc(
        relocs,
        p_nl,
        RelocKind::RodataRipRel32 {
            rodata_off: rt_ro.nl_off,
        },
    )?;
    enc.mov_r32_imm32(a2, 1);
    let j = enc.jmp_rel32();
    push_reloc(
        relocs,
        j,
        RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    )?;
    Ok(())
}
