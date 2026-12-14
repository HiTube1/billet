use crate::encode::{CondCode, Encoder, Reg};
use crate::runtime::{checked_prolog_off, push_reloc, sym_pos, RuntimeRodata};
use crate::{Reloc, RelocKind, Target, UnwindOp, UnwindRecord};
use std::collections::BTreeMap;

fn f64_bits(v: f64) -> i64 {
    i64::from_ne_bytes(v.to_bits().to_ne_bytes())
}

/// Formats an `f32` or `f64` (passed as raw bits) using SSE2, matching `interp::format_billet_float`:
/// - `NaN`, `Inf`, `-Inf`, `0.0`, `-0.0`
/// - Scientific notation (`d.dddddd e±N`, trimmed trailing zeros) for `|x| >= 1e12` or `0 < |x| < 1e-4`
/// - Decimal notation (`int.frac`, up to 6 digits, trimmed trailing zeros) for `1e-4 <= |x| < 1e12`
pub(super) fn emit_write_float(
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
    rt_ro: &RuntimeRodata,
) -> Result<(), String> {
    let start = sym_pos(enc)?;
    symbols.insert("__billet_write_float".into(), start);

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
    enc.sub_r64_imm32(Reg::Rsp, 80); // 4*8 + 80 + rbp + ret = 128 (16B aligned)
    ops.push(UnwindOp::Alloc {
        prolog_off: checked_prolog_off(sym_pos(enc)?, start)?,
        size: 80,
    });
    enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
    let prolog_end = sym_pos(enc)?;
    ops.push(UnwindOp::SetFpreg {
        prolog_off: checked_prolog_off(prolog_end, start)?,
    });

    let (a0, a1, a2) = match target {
        Target::Win64 => (Reg::Rcx, Reg::Rdx, Reg::R8),
        Target::LinuxX64 => (Reg::Rdi, Reg::Rsi, Reg::Rdx),
    };
    enc.mov_r64_r64(Reg::R12, a0); // stderr
    enc.mov_r64_r64(Reg::R13, a1); // is_f32
    enc.mov_r64_r64(Reg::R14, a2); // raw bits

    // Promote f32 -> f64 if is_f32 != 0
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

    // NaN check
    enc.ucomisd(0, 0);
    let jnp_not_nan = enc.jcc_rel32(CondCode::Np);
    emit_ro_str(enc, relocs, a0, a1, a2, rt_ro.nan_off, 3)?;
    let jmp_done_nan = enc.jmp_rel32();

    let not_nan = enc.pos();
    enc.patch_rel32_local(jnp_not_nan, not_nan)?;

    // Sign bit
    enc.test_r64_r64(Reg::R14, Reg::R14);
    let jge_pos = enc.jcc_rel32(CondCode::Ge);
    enc.mov_r64_imm64(Reg::R10, 0x7FFF_FFFF_FFFF_FFFF_i64);
    enc.and_r64_r64(Reg::R14, Reg::R10);
    emit_ro_str(enc, relocs, a0, a1, a2, rt_ro.minus_off, 1)?;
    let pos_ready = enc.pos();
    enc.patch_rel32_local(jge_pos, pos_ready)?;

    // Inf check
    enc.mov_r64_imm64(Reg::R10, 0x7FF0_0000_0000_0000_i64);
    enc.cmp_r64_r64(Reg::R14, Reg::R10);
    let jne_finite = enc.jcc_rel32(CondCode::Ne);
    emit_ro_str(enc, relocs, a0, a1, a2, rt_ro.inf_off, 3)?;
    let jmp_done_inf = enc.jmp_rel32();

    let finite_pos = enc.pos();
    enc.patch_rel32_local(jne_finite, finite_pos)?;

    // Exact 0.0 check
    enc.test_r64_r64(Reg::R14, Reg::R14);
    let jne_nonzero = enc.jcc_rel32(CondCode::Ne);
    emit_ro_str(enc, relocs, a0, a1, a2, rt_ro.zero_dot_zero_off, 3)?;
    let jmp_done_zero = enc.jmp_rel32();

    let nonzero_pos = enc.pos();
    enc.patch_rel32_local(jne_nonzero, nonzero_pos)?;

    // Check if x is in [1e-4, 1e12)
    enc.movq_xmm_r64(0, Reg::R14);
    enc.mov_r64_imm64(Reg::R10, f64_bits(1e12));
    enc.movq_xmm_r64(1, Reg::R10);
    enc.ucomisd(0, 1);
    let jae_sci = enc.jcc_rel32(CondCode::Ae);
    enc.mov_r64_imm64(Reg::R10, f64_bits(1e-4));
    enc.movq_xmm_r64(1, Reg::R10);
    enc.ucomisd(0, 1);
    let jb_sci = enc.jcc_rel32(CondCode::B);

    // ---- Fixed decimal path: 1e-4 <= x < 1e12 ----
    // has_exp = 0 at [rbp + 64]
    enc.xor_r32_r32(Reg::Rax, Reg::Rax);
    enc.mov_mem_r64(Reg::Rbp, 64, Reg::Rax);
    enc.mov_r64_imm64(Reg::R10, f64_bits(1_000_000.0));
    enc.movq_xmm_r64(1, Reg::R10);
    enc.mulsd(0, 1);
    enc.mov_r64_imm64(Reg::R10, f64_bits(0.5));
    enc.movq_xmm_r64(1, Reg::R10);
    enc.addsd(0, 1);
    enc.cvttsd2si_r64_xmm(Reg::Rax, 0); // scaled = floor(x * 1e6 + 0.5)
    let jmp_split_scaled = enc.jmp_rel32();

    // ---- Scientific notation path: x >= 1e12 || x < 1e-4 ----
    let sci_pos = enc.pos();
    enc.patch_rel32_local(jae_sci, sci_pos)?;
    enc.patch_rel32_local(jb_sci, sci_pos)?;
    enc.mov_r32_imm32(Reg::Rax, 1);
    enc.mov_mem_r64(Reg::Rbp, 64, Reg::Rax); // has_exp = 1
    enc.xor_r32_r32(Reg::R15, Reg::R15); // exp = 0

    // while xmm0 >= 10.0 { xmm0 /= 10.0; exp += 1; }
    enc.mov_r64_imm64(Reg::R10, f64_bits(10.0));
    enc.movq_xmm_r64(1, Reg::R10);
    let div10_loop = enc.pos();
    enc.ucomisd(0, 1);
    let jb_div10_done = enc.jcc_rel32(CondCode::B);
    enc.divsd(0, 1);
    enc.add_r64_imm32(Reg::R15, 1);
    let jmp_div10 = enc.jmp_rel32();
    enc.patch_rel32_local(jmp_div10, div10_loop)?;
    let div10_done = enc.pos();
    enc.patch_rel32_local(jb_div10_done, div10_done)?;

    // while xmm0 < 1.0 { xmm0 *= 10.0; exp -= 1; }
    enc.mov_r64_imm64(Reg::R10, f64_bits(1.0));
    enc.movq_xmm_r64(2, Reg::R10);
    let mul10_loop = enc.pos();
    enc.ucomisd(0, 2);
    let jae_mul10_done = enc.jcc_rel32(CondCode::Ae);
    enc.mulsd(0, 1);
    enc.sub_r64_imm32(Reg::R15, 1);
    let jmp_mul10 = enc.jmp_rel32();
    enc.patch_rel32_local(jmp_mul10, mul10_loop)?;
    let mul10_done = enc.pos();
    enc.patch_rel32_local(jae_mul10_done, mul10_done)?;

    // mant = floor(xmm0 * 1_000_000.0 + 0.5)
    enc.mov_r64_imm64(Reg::R10, f64_bits(1_000_000.0));
    enc.movq_xmm_r64(1, Reg::R10);
    enc.mulsd(0, 1);
    enc.mov_r64_imm64(Reg::R10, f64_bits(0.5));
    enc.movq_xmm_r64(1, Reg::R10);
    enc.addsd(0, 1);
    enc.cvttsd2si_r64_xmm(Reg::Rax, 0);
    // If mant >= 10_000_000 { mant /= 10; exp += 1; }
    enc.cmp_r64_imm32(Reg::Rax, 10_000_000);
    let jl_no_carry = enc.jcc_rel32(CondCode::L);
    enc.xor_r32_r32(Reg::Rdx, Reg::Rdx);
    enc.mov_r32_imm32(Reg::R10, 10);
    enc.div_r64(Reg::R10);
    enc.add_r64_imm32(Reg::R15, 1);
    let no_carry = enc.pos();
    enc.patch_rel32_local(jl_no_carry, no_carry)?;
    enc.mov_mem_r64(Reg::Rbp, 56, Reg::R15); // save exp

    // ---- Shared print: RAX = scaled (int_part * 1_000_000 + frac) ----
    let split_pos = enc.pos();
    enc.patch_rel32_local(jmp_split_scaled, split_pos)?;
    enc.xor_r32_r32(Reg::Rdx, Reg::Rdx);
    enc.mov_r32_imm32(Reg::R10, 1_000_000);
    enc.div_r64(Reg::R10); // RAX = int_part, RDX = frac
    enc.mov_r64_r64(Reg::R15, Reg::Rax);
    enc.mov_r64_r64(Reg::R13, Reg::Rdx);

    // Print int_part
    enc.mov_r64_r64(a0, Reg::R12);
    enc.xor_r32_r32(a1, a1);
    enc.mov_r64_r64(a2, Reg::R15);
    let p_wint = enc.call_rel32();
    push_reloc(
        relocs,
        p_wint,
        RelocKind::TextRel32 {
            target_sym: "__billet_write_int".into(),
        },
    )?;

    // Print '.'
    emit_ro_str(enc, relocs, a0, a1, a2, rt_ro.dot_off, 1)?;

    // Format 6 fractional digits into [rbp + 40 .. rbp + 46]
    enc.mov_r64_r64(Reg::Rax, Reg::R13);
    enc.mov_r32_imm32(Reg::R10, 10);
    enc.mov_r32_imm32(Reg::R11, 6);
    enc.lea_r64_mem(Reg::R9, Reg::Rbp, 46);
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

    // Trim trailing '0's, keeping at least 1 digit
    enc.mov_r32_imm32(Reg::R15, 6);
    let trim_loop = enc.pos();
    enc.cmp_r64_imm32(Reg::R15, 1);
    let jle_trim_done = enc.jcc_rel32(CondCode::Le);
    enc.lea_r64_mem(Reg::R10, Reg::Rbp, 40);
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
    enc.lea_r64_mem(a1, Reg::Rbp, 40);
    enc.mov_r64_r64(a2, Reg::R15);
    let p_wfrac = enc.call_rel32();
    push_reloc(
        relocs,
        p_wfrac,
        RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    )?;

    // Print exponent if has_exp != 0
    enc.mov_r64_mem(Reg::Rax, Reg::Rbp, 64);
    enc.test_r64_r64(Reg::Rax, Reg::Rax);
    let jz_no_exp = enc.jcc_rel32(CondCode::E);

    enc.mov_r64_mem(Reg::R15, Reg::Rbp, 56);
    enc.test_r64_r64(Reg::R15, Reg::R15);
    let jl_neg_exp = enc.jcc_rel32(CondCode::L);
    emit_ro_str(enc, relocs, a0, a1, a2, rt_ro.e_plus_off, 2)?;
    let jmp_print_exp = enc.jmp_rel32();

    let neg_exp_pos = enc.pos();
    enc.patch_rel32_local(jl_neg_exp, neg_exp_pos)?;
    enc.neg_r64(Reg::R15);
    emit_ro_str(enc, relocs, a0, a1, a2, rt_ro.e_minus_off, 2)?;

    let print_exp_pos = enc.pos();
    enc.patch_rel32_local(jmp_print_exp, print_exp_pos)?;
    enc.mov_r64_r64(a0, Reg::R12);
    enc.xor_r32_r32(a1, a1);
    enc.mov_r64_r64(a2, Reg::R15);
    let p_wexp = enc.call_rel32();
    push_reloc(
        relocs,
        p_wexp,
        RelocKind::TextRel32 {
            target_sym: "__billet_write_int".into(),
        },
    )?;

    let done = enc.pos();
    enc.patch_rel32_local(jmp_done_nan, done)?;
    enc.patch_rel32_local(jmp_done_inf, done)?;
    enc.patch_rel32_local(jmp_done_zero, done)?;
    enc.patch_rel32_local(jz_no_exp, done)?;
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

fn emit_ro_str(
    enc: &mut Encoder,
    relocs: &mut Vec<Reloc>,
    a0: Reg,
    a1: Reg,
    a2: Reg,
    rodata_off: u32,
    len: u32,
) -> Result<(), String> {
    enc.mov_r64_r64(a0, Reg::R12);
    let p = enc.lea_r64_rip_rel32(a1);
    push_reloc(relocs, p, RelocKind::RodataRipRel32 { rodata_off })?;
    enc.mov_r32_imm32(a2, len);
    let p_wr = enc.call_rel32();
    push_reloc(
        relocs,
        p_wr,
        RelocKind::TextRel32 {
            target_sym: "__billet_write_bytes".into(),
        },
    )?;
    Ok(())
}
