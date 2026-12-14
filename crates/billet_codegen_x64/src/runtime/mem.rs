use crate::encode::{CondCode, Encoder, Reg};
use crate::runtime::{checked_prolog_off, sym_pos};
use crate::{Target, UnwindOp, UnwindRecord};
use std::collections::BTreeMap;

pub(super) fn emit_mem_zero(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_mem_zero".into(), start);
    match target {
        Target::Win64 => {
            // rcx = ptr, rdx = len; canonical Win64 prolog pushing RDI first
            enc.push_r64(Reg::Rdi);
            let prolog_size = checked_prolog_off(sym_pos(enc)?, start)?;
            enc.test_r64_r64(Reg::Rdx, Reg::Rdx);
            let jz = enc.jcc_rel32(CondCode::E);
            enc.mov_r64_r64(Reg::Rdi, Reg::Rcx);
            enc.mov_r64_r64(Reg::Rcx, Reg::Rdx);
            enc.xor_r32_r32(Reg::Rax, Reg::Rax);
            enc.cld();
            enc.rep_stosb();
            let done = enc.pos();
            enc.patch_rel32_local(jz, done)?;
            enc.pop_r64(Reg::Rdi);
            enc.ret();
            let end_off = sym_pos(enc)?;
            pdata.push(UnwindRecord {
                start,
                end: end_off,
                prolog_size,
                stack_alloc: 0,
                saved_regs: vec![Reg::Rdi],
                ops: vec![UnwindOp::PushNonvol {
                    prolog_off: prolog_size,
                    reg: Reg::Rdi,
                }],
            });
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

/// Overlap-safe `memmove` copy: `(dst, dst_len, src, src_len) -> min(dst_len, src_len)`.
pub(super) fn emit_mem_copy(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_mem_copy".into(), start);
    match target {
        Target::Win64 => {
            // rcx=dst, rdx=dst_len, r8=src, r9=src_len; canonical Win64 prolog pushing RDI, RSI
            let mut ops = Vec::new();
            enc.push_r64(Reg::Rdi);
            ops.push(UnwindOp::PushNonvol {
                prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
                reg: Reg::Rdi,
            });
            enc.push_r64(Reg::Rsi);
            let prolog_size = checked_prolog_off(sym_pos(enc)?, start)?;
            ops.push(UnwindOp::PushNonvol {
                prolog_off: prolog_size,
                reg: Reg::Rsi,
            });
            enc.mov_r64_r64(Reg::Rax, Reg::Rdx);
            enc.cmp_r64_r64(Reg::R9, Reg::Rax);
            let jae = enc.jcc_rel32(CondCode::Ae);
            enc.mov_r64_r64(Reg::Rax, Reg::R9);
            let got_n = enc.pos();
            enc.patch_rel32_local(jae, got_n)?;
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let jz = enc.jcc_rel32(CondCode::E);
            enc.mov_r64_r64(Reg::Rdi, Reg::Rcx);
            enc.mov_r64_r64(Reg::Rsi, Reg::R8);
            enc.mov_r64_r64(Reg::Rcx, Reg::Rax);
            emit_memmove_body(enc)?;
            let done = enc.pos();
            enc.patch_rel32_local(jz, done)?;
            enc.pop_r64(Reg::Rsi);
            enc.pop_r64(Reg::Rdi);
            enc.ret();
            let end_off = sym_pos(enc)?;
            pdata.push(UnwindRecord {
                start,
                end: end_off,
                prolog_size,
                stack_alloc: 0,
                saved_regs: vec![Reg::Rdi, Reg::Rsi],
                ops,
            });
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
            emit_memmove_body(enc)?;
            let done = enc.pos();
            enc.patch_rel32_local(jz, done)?;
            enc.ret();
        }
    }
    Ok(())
}

/// Copies `rcx` bytes from `rsi` to `rdi`, copying backward when `dst > src && (dst - src) < rcx`.
/// Using `(dst - src) < rcx` avoids any 64-bit pointer wraparound on `src + rcx`.
fn emit_memmove_body(enc: &mut Encoder) -> Result<(), String> {
    enc.cmp_r64_r64(Reg::Rdi, Reg::Rsi);
    let jbe_fwd = enc.jcc_rel32(CondCode::Be);
    enc.mov_r64_r64(Reg::R10, Reg::Rdi);
    enc.sub_r64_r64(Reg::R10, Reg::Rsi);
    enc.cmp_r64_r64(Reg::R10, Reg::Rcx);
    let jae_fwd = enc.jcc_rel32(CondCode::Ae);

    // Backward copy for overlapping dst > src
    enc.add_r64_r64(Reg::Rdi, Reg::Rcx);
    enc.sub_r64_imm32(Reg::Rdi, 1);
    enc.add_r64_r64(Reg::Rsi, Reg::Rcx);
    enc.sub_r64_imm32(Reg::Rsi, 1);
    enc.std();
    enc.rep_movsb();
    enc.cld();
    let jmp_done = enc.jmp_rel32();

    let fwd_pos = enc.pos();
    enc.patch_rel32_local(jbe_fwd, fwd_pos)?;
    enc.patch_rel32_local(jae_fwd, fwd_pos)?;
    enc.cld();
    enc.rep_movsb();

    let done_pos = enc.pos();
    enc.patch_rel32_local(jmp_done, done_pos)?;
    Ok(())
}

pub(super) fn emit_mem_eq(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
) -> Result<(), String> {
    symbols.insert("__billet_mem_eq".into(), sym_pos(enc)?);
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
