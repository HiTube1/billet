use crate::abi::{
    load_vreg, pass_gpr_args, pass_typed_call_args, pass_typed_call_args_modes, recv_ret_value,
    store_vreg,
};
use crate::encode::{CondCode, Encoder, Reg};
use crate::regalloc::RegAllocResult;
use crate::runtime::push_reloc;
use crate::{Reloc, RelocKind, Target};
use billet_ir::{
    FloatCastKind, IrBinOp, IrExternFunc, IrFunc, IrInst, IrOp, IrUnaryOp, RodataId, SysCallKind,
};

pub(crate) struct InstCtx<'a> {
    pub func: &'a IrFunc,
    pub all_funcs: &'a [IrFunc],
    pub extern_funcs: &'a [IrExternFunc],
    pub rodata_offsets: &'a [u32],
    pub rodata_lens: &'a [u32],
    pub slot_offsets: &'a [i32],
    pub alloc: &'a RegAllocResult,
    pub target: Target,
}

fn signed_min_for_width(width: u8) -> i64 {
    match width {
        1 => i64::from(i8::MIN),
        2 => i64::from(i16::MIN),
        4 => i64::from(i32::MIN),
        _ => i64::MIN,
    }
}

pub(crate) fn emit_trap_call(
    enc: &mut Encoder,
    relocs: &mut Vec<Reloc>,
    target: Target,
    rodata_offsets: &[u32],
    rodata_lens: &[u32],
    trap_loc: Option<RodataId>,
    sym: &str,
) -> Result<(), String> {
    let (a0, a1) = match target {
        Target::Win64 => (Reg::Rcx, Reg::Rdx),
        Target::LinuxX64 => (Reg::Rdi, Reg::Rsi),
    };
    if let Some(rid) = trap_loc {
        let off = *rodata_offsets
            .get(rid.index())
            .ok_or_else(|| "invalid trap_loc rodata id".to_owned())?;
        let len = *rodata_lens
            .get(rid.index())
            .ok_or_else(|| "invalid trap_loc rodata len".to_owned())?;
        let p_loc = enc.lea_r64_rip_rel32(a0);
        push_reloc(relocs, p_loc, RelocKind::RodataRipRel32 { rodata_off: off })?;
        enc.mov_r32_imm32(a1, len);
    } else {
        enc.xor_r32_r32(a0, a0);
        enc.xor_r32_r32(a1, a1);
    }
    let p = enc.call_rel32();
    push_reloc(
        relocs,
        p,
        RelocKind::TextRel32 {
            target_sym: sym.to_owned(),
        },
    )?;
    Ok(())
}

pub(crate) fn emit_inst(
    inst: &IrInst,
    ctx: &InstCtx<'_>,
    enc: &mut Encoder,
    relocs: &mut Vec<Reloc>,
) -> Result<(), String> {
    let alloc = ctx.alloc;
    match inst.op {
        IrOp::ConstInt(c) => {
            enc.mov_r64_imm64(Reg::Rax, c);
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::ConstRodata(rid) => {
            let off = *ctx
                .rodata_offsets
                .get(rid.index())
                .ok_or_else(|| "rodata id out of bounds".to_owned())?;
            let p = enc.lea_r64_rip_rel32(Reg::Rax);
            push_reloc(relocs, p, RelocKind::RodataRipRel32 { rodata_off: off })?;
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::Copy(src) => {
            load_vreg(enc, alloc, src, Reg::Rax);
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::StackAddr(sid) => {
            let disp = *ctx
                .slot_offsets
                .get(sid.index())
                .ok_or_else(|| "stack slot id out of bounds".to_owned())?;
            enc.lea_r64_mem(Reg::Rax, Reg::Rbp, disp);
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::Load {
            addr,
            width,
            signed,
        }
        | IrOp::LoadVol {
            addr,
            width,
            signed,
        } => {
            load_vreg(enc, alloc, addr, Reg::R10);
            match (width, signed) {
                (1, false) => enc.movzx_r64_m8(Reg::Rax, Reg::R10, 0),
                (1, true) => enc.movsx_r64_m8(Reg::Rax, Reg::R10, 0),
                (2, false) => enc.movzx_r64_m16(Reg::Rax, Reg::R10, 0),
                (2, true) => enc.movsx_r64_m16(Reg::Rax, Reg::R10, 0),
                (4, false) => enc.mov_r32_mem(Reg::Rax, Reg::R10, 0),
                (4, true) => enc.movsxd_r64_mem(Reg::Rax, Reg::R10, 0),
                _ => enc.mov_r64_mem(Reg::Rax, Reg::R10, 0),
            }
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::Store { addr, val, width } | IrOp::StoreVol { addr, val, width } => {
            load_vreg(enc, alloc, addr, Reg::R10);
            load_vreg(enc, alloc, val, Reg::Rax);
            match width {
                1 => enc.mov_m8_r8(Reg::R10, 0, Reg::Rax),
                2 => enc.mov_m16_r16(Reg::R10, 0, Reg::Rax),
                4 => enc.mov_m32_r32(Reg::R10, 0, Reg::Rax),
                _ => enc.mov_mem_r64(Reg::R10, 0, Reg::Rax),
            }
        }
        IrOp::Memcpy { dst, src, size } => {
            if size > 0 {
                load_vreg(enc, alloc, dst, Reg::Rdi);
                load_vreg(enc, alloc, src, Reg::Rsi);
                enc.mov_r32_imm32(Reg::Rcx, size);
                enc.cld();
                enc.rep_movsb();
            }
        }
        IrOp::Memzero { dst, size } => {
            if size > 0 {
                load_vreg(enc, alloc, dst, Reg::Rdi);
                enc.mov_r32_imm32(Reg::Rcx, size);
                enc.xor_r32_r32(Reg::Rax, Reg::Rax);
                enc.cld();
                enc.rep_stosb();
            }
        }
        IrOp::Unary {
            op,
            src,
            width,
            signed,
        } => {
            load_vreg(enc, alloc, src, Reg::Rax);
            match op {
                IrUnaryOp::Neg => {
                    enc.neg_r64(Reg::Rax);
                    normalize_width(enc, width, signed);
                }
                IrUnaryOp::BitNot => {
                    enc.not_r64(Reg::Rax);
                    normalize_width(enc, width, signed);
                }
                IrUnaryOp::Not => {
                    enc.test_r64_r64(Reg::Rax, Reg::Rax);
                    enc.setcc_al(CondCode::E);
                    enc.movzx_r64_r8(Reg::Rax, Reg::Rax);
                }
                IrUnaryOp::F32Neg => {
                    enc.mov_r64_imm64(Reg::R10, 0x8000_0000_i64);
                    enc.xor_r64_r64(Reg::Rax, Reg::R10);
                }
                IrUnaryOp::F64Neg => {
                    enc.mov_r64_imm64(Reg::R10, i64::MIN);
                    enc.xor_r64_r64(Reg::Rax, Reg::R10);
                }
            }
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::FloatCast { src, kind } => {
            load_vreg(enc, alloc, src, Reg::Rax);
            emit_float_cast(enc, kind)?;
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::Cast {
            src,
            from_width,
            from_signed,
            to_width,
            to_signed,
        } => {
            load_vreg(enc, alloc, src, Reg::Rax);
            if from_width < 8 {
                normalize_width(enc, from_width, from_signed);
            }
            normalize_width(enc, to_width, to_signed);
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::BoundsCheck { idx, len } => {
            load_vreg(enc, alloc, idx, Reg::Rax);
            load_vreg(enc, alloc, len, Reg::R10);
            enc.cmp_r64_r64(Reg::Rax, Reg::R10);
            let jb_ok = enc.jcc_rel32(CondCode::B);
            emit_trap_call(
                enc,
                relocs,
                ctx.target,
                ctx.rodata_offsets,
                ctx.rodata_lens,
                inst.trap_loc,
                "__billet_trap_bounds",
            )?;
            let ok_pos = enc.pos();
            enc.patch_rel32_local(jb_ok, ok_pos)?;
        }
        IrOp::BinOp {
            op,
            lhs,
            rhs,
            width,
        } => {
            load_vreg(enc, alloc, lhs, Reg::Rax);
            load_vreg(enc, alloc, rhs, Reg::R10);
            emit_binop(enc, relocs, ctx, inst.trap_loc, op, width)?;
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::Call {
            proc_idx,
            args_start,
            args_len,
        } => {
            let args = ctx.func.args_slice(args_start, args_len);
            let idx = usize::try_from(proc_idx)
                .map_err(|_| format!("invalid callee proc index {proc_idx}"))?;
            if let Some(callee) = ctx.all_funcs.get(idx) {
                pass_typed_call_args(enc, alloc, args, &callee.params, ctx.target)?;
                let p = enc.call_rel32();
                push_reloc(
                    relocs,
                    p,
                    RelocKind::TextRel32 {
                        target_sym: callee.name.clone(),
                    },
                )?;
                if let Some(d) = inst.dst {
                    recv_ret_value(enc, alloc, d, callee.ret_mode);
                }
            } else if let Some(ext) = ctx.extern_funcs.iter().find(|e| e.id.index() == idx) {
                pass_typed_call_args_modes(enc, alloc, args, &ext.param_modes, ctx.target)?;
                match ctx.target {
                    Target::Win64 => {
                        let p = enc.call_rip_rel32();
                        push_reloc(
                            relocs,
                            p,
                            RelocKind::Win64ImportRipRel32 {
                                dll: ext.win_lib.clone(),
                                func: ext.win_sym.clone(),
                            },
                        )?;
                    }
                    Target::LinuxX64 => {
                        let p = enc.call_rel32();
                        push_reloc(
                            relocs,
                            p,
                            RelocKind::LinuxPltRel32 {
                                lib: ext.linux_lib.clone(),
                                func: ext.linux_sym.clone(),
                            },
                        )?;
                    }
                }
                if let Some(d) = inst.dst {
                    recv_ret_value(enc, alloc, d, ext.ret_mode);
                }
            } else {
                return Err(format!("missing callee proc {proc_idx}"));
            }
        }
        IrOp::SysCall {
            kind,
            args_start,
            args_len,
        } => {
            emit_syscall(enc, relocs, ctx, kind, args_start, args_len, inst.dst)?;
        }
    }
    Ok(())
}

fn normalize_width(enc: &mut Encoder, width: u8, signed: bool) {
    normalize_reg(enc, Reg::Rax, width, signed);
}

fn normalize_reg(enc: &mut Encoder, reg: Reg, width: u8, signed: bool) {
    match (width, signed) {
        (1, false) => enc.movzx_r64_r8(reg, reg),
        (1, true) => enc.movsx_r64_r8(reg, reg),
        (2, false) => enc.movzx_r64_r16(reg, reg),
        (2, true) => enc.movsx_r64_r16(reg, reg),
        (4, false) => enc.mov_r32_r32(reg, reg),
        (4, true) => enc.movsxd_r64_r32(reg, reg),
        _ => {}
    }
}

/// Saturating `f64 -> u64` conversion matching Rust `as u64` and `interp.rs`:
/// - `NaN` or `<= 0.0` -> `0`
/// - `>= 2^64` -> `u64::MAX`
/// - `[2^63, 2^64)` -> `subsd(2^63); cvttsd2si; xor i64::MIN`
/// - `(0.0, 2^63)` -> `cvttsd2si`
fn emit_f64_to_u64_saturating(enc: &mut Encoder) -> Result<(), String> {
    // Check NaN or <= 0.0
    enc.xor_r32_r32(Reg::R10, Reg::R10);
    enc.movq_xmm_r64(1, Reg::R10); // 0.0
    enc.ucomisd(0, 1);
    let jp_zero = enc.jcc_rel32(CondCode::P);
    let jbe_zero = enc.jcc_rel32(CondCode::Be);

    // Check >= 2^64 (0x43F0_0000_0000_0000)
    enc.mov_r64_imm64(Reg::R10, 0x43F0_0000_0000_0000_i64);
    enc.movq_xmm_r64(1, Reg::R10);
    enc.ucomisd(0, 1);
    let jae_max = enc.jcc_rel32(CondCode::Ae);

    // Check >= 2^63 (0x43E0_0000_0000_0000)
    enc.mov_r64_imm64(Reg::R10, 0x43E0_0000_0000_0000_i64);
    enc.movq_xmm_r64(1, Reg::R10);
    enc.ucomisd(0, 1);
    let jae_big = enc.jcc_rel32(CondCode::Ae);

    enc.cvttsd2si_r64_xmm(Reg::Rax, 0);
    let jmp_done1 = enc.jmp_rel32();

    let big = enc.pos();
    enc.patch_rel32_local(jae_big, big)?;
    enc.subsd(0, 1);
    enc.cvttsd2si_r64_xmm(Reg::Rax, 0);
    enc.mov_r64_imm64(Reg::R10, i64::MIN);
    enc.xor_r64_r64(Reg::Rax, Reg::R10);
    let jmp_done2 = enc.jmp_rel32();

    let max_pos = enc.pos();
    enc.patch_rel32_local(jae_max, max_pos)?;
    enc.mov_r64_imm64(Reg::Rax, -1); // u64::MAX
    let jmp_done3 = enc.jmp_rel32();

    let zero_pos = enc.pos();
    enc.patch_rel32_local(jp_zero, zero_pos)?;
    enc.patch_rel32_local(jbe_zero, zero_pos)?;
    enc.xor_r32_r32(Reg::Rax, Reg::Rax);

    let done = enc.pos();
    enc.patch_rel32_local(jmp_done1, done)?;
    enc.patch_rel32_local(jmp_done2, done)?;
    enc.patch_rel32_local(jmp_done3, done)?;
    Ok(())
}

fn emit_float_cast(enc: &mut Encoder, kind: FloatCastKind) -> Result<(), String> {
    match kind {
        FloatCastKind::SIntToF32 => {
            enc.cvtsi2ss_xmm_r64(0, Reg::Rax);
            enc.movd_r32_xmm(Reg::Rax, 0);
        }
        FloatCastKind::UIntToF32 => {
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let js_big = enc.jcc_rel32(CondCode::L);
            enc.cvtsi2ss_xmm_r64(0, Reg::Rax);
            let jmp_done = enc.jmp_rel32();
            let big = enc.pos();
            enc.patch_rel32_local(js_big, big)?;
            enc.mov_r64_r64(Reg::R10, Reg::Rax);
            enc.mov_r32_imm32(Reg::Rcx, 1);
            enc.shr_r64_cl(Reg::Rax);
            enc.and_r64_imm32(Reg::R10, 1);
            enc.or_r64_r64(Reg::Rax, Reg::R10);
            enc.cvtsi2ss_xmm_r64(0, Reg::Rax);
            enc.addss(0, 0);
            let done = enc.pos();
            enc.patch_rel32_local(jmp_done, done)?;
            enc.movd_r32_xmm(Reg::Rax, 0);
        }
        FloatCastKind::SIntToF64 => {
            enc.cvtsi2sd_xmm_r64(0, Reg::Rax);
            enc.movq_r64_xmm(Reg::Rax, 0);
        }
        FloatCastKind::UIntToF64 => {
            enc.test_r64_r64(Reg::Rax, Reg::Rax);
            let js_big = enc.jcc_rel32(CondCode::L);
            enc.cvtsi2sd_xmm_r64(0, Reg::Rax);
            let jmp_done = enc.jmp_rel32();
            let big = enc.pos();
            enc.patch_rel32_local(js_big, big)?;
            enc.mov_r64_r64(Reg::R10, Reg::Rax);
            enc.mov_r32_imm32(Reg::Rcx, 1);
            enc.shr_r64_cl(Reg::Rax);
            enc.and_r64_imm32(Reg::R10, 1);
            enc.or_r64_r64(Reg::Rax, Reg::R10);
            enc.cvtsi2sd_xmm_r64(0, Reg::Rax);
            enc.addsd(0, 0);
            let done = enc.pos();
            enc.patch_rel32_local(jmp_done, done)?;
            enc.movq_r64_xmm(Reg::Rax, 0);
        }
        FloatCastKind::F32ToSInt => {
            enc.movd_xmm_r32(0, Reg::Rax);
            enc.cvttss2si_r64_xmm(Reg::Rax, 0);
        }
        FloatCastKind::F32ToUInt => {
            enc.movd_xmm_r32(0, Reg::Rax);
            enc.cvtss2sd(0, 0);
            emit_f64_to_u64_saturating(enc)?;
        }
        FloatCastKind::F64ToSInt => {
            enc.movq_xmm_r64(0, Reg::Rax);
            enc.cvttsd2si_r64_xmm(Reg::Rax, 0);
        }
        FloatCastKind::F64ToUInt => {
            enc.movq_xmm_r64(0, Reg::Rax);
            emit_f64_to_u64_saturating(enc)?;
        }
        FloatCastKind::F32ToF64 => {
            enc.movd_xmm_r32(0, Reg::Rax);
            enc.cvtss2sd(0, 0);
            enc.movq_r64_xmm(Reg::Rax, 0);
        }
        FloatCastKind::F64ToF32 => {
            enc.movq_xmm_r64(0, Reg::Rax);
            enc.cvtsd2ss(0, 0);
            enc.movd_r32_xmm(Reg::Rax, 0);
        }
    }
    Ok(())
}

fn emit_binop(
    enc: &mut Encoder,
    relocs: &mut Vec<Reloc>,
    ctx: &InstCtx<'_>,
    trap_loc: Option<RodataId>,
    op: IrBinOp,
    width: u8,
) -> Result<(), String> {
    match op {
        IrBinOp::Add => enc.add_r64_r64(Reg::Rax, Reg::R10),
        IrBinOp::Sub => enc.sub_r64_r64(Reg::Rax, Reg::R10),
        IrBinOp::Mul => enc.imul_r64_r64(Reg::Rax, Reg::R10),
        IrBinOp::BitAnd => enc.and_r64_r64(Reg::Rax, Reg::R10),
        IrBinOp::BitOr => enc.or_r64_r64(Reg::Rax, Reg::R10),
        IrBinOp::BitXor => enc.xor_r64_r64(Reg::Rax, Reg::R10),
        IrBinOp::Shl | IrBinOp::LShr | IrBinOp::AShr => {
            normalize_reg(enc, Reg::R10, width, false);
            let bit_width = i32::from(width).saturating_mul(8);
            enc.cmp_r64_imm32(Reg::R10, bit_width);
            let jb_ok = enc.jcc_rel32(CondCode::B);
            emit_trap_call(
                enc,
                relocs,
                ctx.target,
                ctx.rodata_offsets,
                ctx.rodata_lens,
                trap_loc,
                "__billet_trap_shift_oob",
            )?;
            let ok = enc.pos();
            enc.patch_rel32_local(jb_ok, ok)?;
            enc.mov_r64_r64(Reg::Rcx, Reg::R10);
            match op {
                IrBinOp::Shl => enc.shl_r64_cl(Reg::Rax),
                IrBinOp::LShr => {
                    normalize_reg(enc, Reg::Rax, width, false);
                    enc.shr_r64_cl(Reg::Rax);
                }
                IrBinOp::AShr => {
                    normalize_reg(enc, Reg::Rax, width, true);
                    enc.sar_r64_cl(Reg::Rax);
                }
                _ => unreachable!(),
            }
        }
        IrBinOp::SDiv | IrBinOp::SMod => {
            normalize_reg(enc, Reg::Rax, width, true);
            normalize_reg(enc, Reg::R10, width, true);
            enc.test_r64_r64(Reg::R10, Reg::R10);
            let jne_nz = enc.jcc_rel32(CondCode::Ne);
            emit_trap_call(
                enc,
                relocs,
                ctx.target,
                ctx.rodata_offsets,
                ctx.rodata_lens,
                trap_loc,
                "__billet_trap_div_zero",
            )?;
            let nz_pos = enc.pos();
            enc.patch_rel32_local(jne_nz, nz_pos)?;

            // Guard MIN / -1 for ALL signed widths (i8, i16, i32, i64)
            enc.cmp_r64_imm32(Reg::R10, -1);
            let jne_ok = enc.jcc_rel32(CondCode::Ne);
            enc.mov_r64_imm64(Reg::R11, signed_min_for_width(width));
            enc.cmp_r64_r64(Reg::Rax, Reg::R11);
            let jne_ok2 = enc.jcc_rel32(CondCode::Ne);
            emit_trap_call(
                enc,
                relocs,
                ctx.target,
                ctx.rodata_offsets,
                ctx.rodata_lens,
                trap_loc,
                "__billet_trap_div_overflow",
            )?;
            let div_ok = enc.pos();
            enc.patch_rel32_local(jne_ok, div_ok)?;
            enc.patch_rel32_local(jne_ok2, div_ok)?;
            enc.cqo();
            enc.idiv_r64(Reg::R10);
            if op == IrBinOp::SMod {
                enc.mov_r64_r64(Reg::Rax, Reg::Rdx);
            }
        }
        IrBinOp::UDiv | IrBinOp::UMod => {
            normalize_reg(enc, Reg::Rax, width, false);
            normalize_reg(enc, Reg::R10, width, false);
            enc.test_r64_r64(Reg::R10, Reg::R10);
            let jne_ok = enc.jcc_rel32(CondCode::Ne);
            emit_trap_call(
                enc,
                relocs,
                ctx.target,
                ctx.rodata_offsets,
                ctx.rodata_lens,
                trap_loc,
                "__billet_trap_div_zero",
            )?;
            let div_ok = enc.pos();
            enc.patch_rel32_local(jne_ok, div_ok)?;
            enc.xor_r32_r32(Reg::Rdx, Reg::Rdx);
            enc.div_r64(Reg::R10);
            if op == IrBinOp::UMod {
                enc.mov_r64_r64(Reg::Rax, Reg::Rdx);
            }
        }
        IrBinOp::Eq
        | IrBinOp::Ne
        | IrBinOp::SLt
        | IrBinOp::SLe
        | IrBinOp::SGt
        | IrBinOp::SGe
        | IrBinOp::ULt
        | IrBinOp::ULe
        | IrBinOp::UGt
        | IrBinOp::UGe => {
            let is_signed_cmp = matches!(
                op,
                IrBinOp::SLt | IrBinOp::SLe | IrBinOp::SGt | IrBinOp::SGe
            );
            normalize_reg(enc, Reg::Rax, width, is_signed_cmp);
            normalize_reg(enc, Reg::R10, width, is_signed_cmp);
            enc.cmp_r64_r64(Reg::Rax, Reg::R10);
            let cc = match op {
                IrBinOp::Eq => CondCode::E,
                IrBinOp::Ne => CondCode::Ne,
                IrBinOp::SLt => CondCode::L,
                IrBinOp::SLe => CondCode::Le,
                IrBinOp::SGt => CondCode::G,
                IrBinOp::SGe => CondCode::Ge,
                IrBinOp::ULt => CondCode::B,
                IrBinOp::ULe => CondCode::Be,
                IrBinOp::UGt => CondCode::A,
                IrBinOp::UGe => CondCode::Ae,
                _ => unreachable!(),
            };
            enc.setcc_al(cc);
            enc.movzx_r64_r8(Reg::Rax, Reg::Rax);
        }
        IrBinOp::F32Add | IrBinOp::F32Sub | IrBinOp::F32Mul | IrBinOp::F32Div => {
            enc.movd_xmm_r32(0, Reg::Rax);
            enc.movd_xmm_r32(1, Reg::R10);
            match op {
                IrBinOp::F32Add => enc.addss(0, 1),
                IrBinOp::F32Sub => enc.subss(0, 1),
                IrBinOp::F32Mul => enc.mulss(0, 1),
                IrBinOp::F32Div => enc.divss(0, 1),
                _ => unreachable!(),
            }
            enc.movd_r32_xmm(Reg::Rax, 0);
        }
        IrBinOp::F64Add | IrBinOp::F64Sub | IrBinOp::F64Mul | IrBinOp::F64Div => {
            enc.movq_xmm_r64(0, Reg::Rax);
            enc.movq_xmm_r64(1, Reg::R10);
            match op {
                IrBinOp::F64Add => enc.addsd(0, 1),
                IrBinOp::F64Sub => enc.subsd(0, 1),
                IrBinOp::F64Mul => enc.mulsd(0, 1),
                IrBinOp::F64Div => enc.divsd(0, 1),
                _ => unreachable!(),
            }
            enc.movq_r64_xmm(Reg::Rax, 0);
        }
        IrBinOp::F32Eq
        | IrBinOp::F32Ne
        | IrBinOp::F32Lt
        | IrBinOp::F32Le
        | IrBinOp::F32Gt
        | IrBinOp::F32Ge => {
            enc.movd_xmm_r32(0, Reg::Rax);
            enc.movd_xmm_r32(1, Reg::R10);
            emit_float_cmp(enc, op, false);
        }
        IrBinOp::F64Eq
        | IrBinOp::F64Ne
        | IrBinOp::F64Lt
        | IrBinOp::F64Le
        | IrBinOp::F64Gt
        | IrBinOp::F64Ge => {
            enc.movq_xmm_r64(0, Reg::Rax);
            enc.movq_xmm_r64(1, Reg::R10);
            emit_float_cmp(enc, op, true);
        }
    }
    Ok(())
}

fn emit_float_cmp(enc: &mut Encoder, op: IrBinOp, is_f64: bool) {
    let cmp = |e: &mut Encoder, a: u8, b: u8| {
        if is_f64 {
            e.ucomisd(a, b);
        } else {
            e.ucomiss(a, b);
        }
    };
    match op {
        IrBinOp::F32Eq | IrBinOp::F64Eq => {
            cmp(enc, 0, 1);
            enc.setcc_al(CondCode::E);
            enc.setcc_cl(CondCode::Np);
            enc.and_al_cl();
        }
        IrBinOp::F32Ne | IrBinOp::F64Ne => {
            cmp(enc, 0, 1);
            enc.setcc_al(CondCode::Ne);
            enc.setcc_cl(CondCode::P);
            enc.or_al_cl();
        }
        IrBinOp::F32Gt | IrBinOp::F64Gt => {
            cmp(enc, 0, 1);
            enc.setcc_al(CondCode::A);
        }
        IrBinOp::F32Ge | IrBinOp::F64Ge => {
            cmp(enc, 0, 1);
            enc.setcc_al(CondCode::Ae);
        }
        IrBinOp::F32Lt | IrBinOp::F64Lt => {
            cmp(enc, 1, 0);
            enc.setcc_al(CondCode::A);
        }
        IrBinOp::F32Le | IrBinOp::F64Le => {
            cmp(enc, 1, 0);
            enc.setcc_al(CondCode::Ae);
        }
        _ => unreachable!(),
    }
    enc.movzx_r64_r8(Reg::Rax, Reg::Rax);
}

fn emit_syscall(
    enc: &mut Encoder,
    relocs: &mut Vec<Reloc>,
    ctx: &InstCtx<'_>,
    kind: SysCallKind,
    args_start: u32,
    args_len: u16,
    dst: Option<billet_ir::VReg>,
) -> Result<(), String> {
    let args = ctx.func.args_slice(args_start, args_len);
    let arg_regs = ctx.target.arg_regs();
    let sym = match kind {
        SysCallKind::IoWriteBytes { stderr } => {
            if let (Some(&r0), Some(&r1), Some(&r2)) =
                (arg_regs.first(), arg_regs.get(1), arg_regs.get(2))
            {
                enc.mov_r32_imm32(r0, u32::from(stderr));
                if let Some(&ptr) = args.first() {
                    load_vreg(enc, ctx.alloc, ptr, r1);
                }
                if let Some(&len) = args.get(1) {
                    load_vreg(enc, ctx.alloc, len, r2);
                }
            }
            "__billet_write_bytes"
        }
        SysCallKind::IoWriteInt { stderr, signed } => {
            if let (Some(&r0), Some(&r1), Some(&r2)) =
                (arg_regs.first(), arg_regs.get(1), arg_regs.get(2))
            {
                enc.mov_r32_imm32(r0, u32::from(stderr));
                enc.mov_r32_imm32(r1, u32::from(signed));
                if let Some(&val) = args.first() {
                    load_vreg(enc, ctx.alloc, val, r2);
                }
            }
            "__billet_write_int"
        }
        SysCallKind::IoWriteFloat { stderr, is_f32 } => {
            if let (Some(&r0), Some(&r1), Some(&r2)) =
                (arg_regs.first(), arg_regs.get(1), arg_regs.get(2))
            {
                enc.mov_r32_imm32(r0, u32::from(stderr));
                enc.mov_r32_imm32(r1, u32::from(is_f32));
                if let Some(&val) = args.first() {
                    load_vreg(enc, ctx.alloc, val, r2);
                }
            }
            "__billet_write_float"
        }
        SysCallKind::IoWriteBool { stderr } => {
            if let (Some(&r0), Some(&r1)) = (arg_regs.first(), arg_regs.get(1)) {
                enc.mov_r32_imm32(r0, u32::from(stderr));
                if let Some(&val) = args.first() {
                    load_vreg(enc, ctx.alloc, val, r1);
                }
            }
            "__billet_write_bool"
        }
        SysCallKind::IoWriteNewline { stderr } => {
            if let Some(&r0) = arg_regs.first() {
                enc.mov_r32_imm32(r0, u32::from(stderr));
            }
            "__billet_write_newline"
        }
        SysCallKind::IoRead => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_read_bytes"
        }
        SysCallKind::MemZeroDyn => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_mem_zero"
        }
        SysCallKind::MemCopyDyn => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_mem_copy"
        }
        SysCallKind::MemEqDyn => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_mem_eq"
        }
        SysCallKind::OsExit => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_os_exit"
        }
        SysCallKind::FsOpenRead => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_fs_open_read"
        }
        SysCallKind::FsOpenWrite => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_fs_open_write"
        }
        SysCallKind::FsRead => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_fs_read"
        }
        SysCallKind::FsWrite => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_fs_write"
        }
        SysCallKind::FsClose => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_fs_close"
        }
        SysCallKind::FsExists => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_fs_exists"
        }
        SysCallKind::FsRemove => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_fs_remove"
        }
        SysCallKind::FsMkdir => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_fs_mkdir"
        }
        SysCallKind::OsArgsCount => "__billet_os_args_count",
        SysCallKind::OsArg => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_os_arg"
        }
        SysCallKind::OsEnv => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_os_env"
        }
        SysCallKind::OsCwd => {
            pass_gpr_args(enc, ctx.alloc, args, ctx.target)?;
            "__billet_os_cwd"
        }
    };
    let p = enc.call_rel32();
    push_reloc(
        relocs,
        p,
        RelocKind::TextRel32 {
            target_sym: sym.to_owned(),
        },
    )?;
    if let Some(d) = dst {
        store_vreg(enc, ctx.alloc, d, Reg::Rax);
    }
    Ok(())
}
