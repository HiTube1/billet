use crate::encode::{Encoder, Reg};
use crate::regalloc::{Location, RegAllocResult};
use crate::Target;
use billet_ir::{IrParam, VReg};
use billet_sema::ty::PassMode;

#[derive(Copy, Clone, Debug)]
enum ArgLoc {
    Gpr(Reg),
    Xmm { xmm: u8, width: u8 },
    Stack(usize),
}

fn assign_arg_locs_modes(target: Target, modes: &[PassMode]) -> Vec<ArgLoc> {
    let gpr_regs = target.arg_regs();
    let mut locs = Vec::with_capacity(modes.len());
    match target {
        Target::Win64 => {
            for (i, &mode) in modes.iter().enumerate() {
                if i < gpr_regs.len() {
                    if let PassMode::DirectReg {
                        is_float: true,
                        width,
                        ..
                    } = mode
                    {
                        let xmm = match i {
                            0 => 0,
                            1 => 1,
                            2 => 2,
                            _ => 3,
                        };
                        locs.push(ArgLoc::Xmm { xmm, width });
                    } else if let Some(&reg) = gpr_regs.get(i) {
                        locs.push(ArgLoc::Gpr(reg));
                    }
                } else {
                    locs.push(ArgLoc::Stack(i - gpr_regs.len()));
                }
            }
        }
        Target::LinuxX64 => {
            let mut gpr_i = 0usize;
            let mut xmm_i = 0u8;
            let mut stk_i = 0usize;
            for &mode in modes {
                if let PassMode::DirectReg {
                    is_float: true,
                    width,
                    ..
                } = mode
                {
                    if xmm_i < 8 {
                        locs.push(ArgLoc::Xmm { xmm: xmm_i, width });
                        xmm_i += 1;
                    } else {
                        locs.push(ArgLoc::Stack(stk_i));
                        stk_i += 1;
                    }
                } else if let Some(&reg) = gpr_regs.get(gpr_i) {
                    locs.push(ArgLoc::Gpr(reg));
                    gpr_i += 1;
                } else {
                    locs.push(ArgLoc::Stack(stk_i));
                    stk_i += 1;
                }
            }
        }
    }
    locs
}

fn assign_arg_locs(target: Target, params: &[IrParam]) -> Vec<ArgLoc> {
    let modes: Vec<PassMode> = params.iter().map(|p| p.mode).collect();
    assign_arg_locs_modes(target, &modes)
}

pub(crate) fn count_stack_args_modes(target: Target, modes: &[PassMode]) -> usize {
    assign_arg_locs_modes(target, modes)
        .into_iter()
        .filter(|loc| matches!(loc, ArgLoc::Stack(_)))
        .count()
}

pub(crate) fn count_stack_args(target: Target, params: &[IrParam]) -> usize {
    assign_arg_locs(target, params)
        .into_iter()
        .filter(|loc| matches!(loc, ArgLoc::Stack(_)))
        .count()
}

pub(crate) fn load_vreg(enc: &mut Encoder, alloc: &RegAllocResult, v: VReg, dst: Reg) {
    match alloc.locations.get(&v).copied() {
        Some(Location::Reg(r)) => enc.mov_r64_r64(dst, r),
        Some(Location::Spill(disp)) => enc.mov_r64_mem(dst, Reg::Rbp, disp),
        None => enc.xor_r32_r32(dst, dst),
    }
}

pub(crate) fn store_vreg(enc: &mut Encoder, alloc: &RegAllocResult, v: VReg, src: Reg) {
    match alloc.locations.get(&v).copied() {
        Some(Location::Reg(r)) => enc.mov_r64_r64(r, src),
        Some(Location::Spill(disp)) => enc.mov_mem_r64(Reg::Rbp, disp, src),
        None => {}
    }
}

/// Loads incoming function parameters from ABI registers / stack into their allocated locations.
pub(crate) fn load_incoming_params(
    enc: &mut Encoder,
    alloc: &RegAllocResult,
    params: &[IrParam],
    target: Target,
    incoming_stack_base: u64,
) -> Result<(), String> {
    let locs = assign_arg_locs(target, params);
    for (param, loc) in params.iter().zip(locs) {
        match loc {
            ArgLoc::Gpr(reg) => {
                enc.mov_r64_r64(Reg::Rax, reg);
                normalize_narrow_reg(enc, Reg::Rax, param.mode);
                store_vreg(enc, alloc, param.vreg, Reg::Rax);
            }
            ArgLoc::Xmm { xmm, width } => {
                if width == 4 {
                    enc.movd_r32_xmm(Reg::Rax, xmm);
                } else {
                    enc.movq_r64_xmm(Reg::Rax, xmm);
                }
                store_vreg(enc, alloc, param.vreg, Reg::Rax);
            }
            ArgLoc::Stack(stack_idx) => {
                let idx_u64 = u64::try_from(stack_idx)
                    .map_err(|_| "incoming stack arg index overflow".to_owned())?;
                let byte_off = idx_u64
                    .checked_mul(8)
                    .and_then(|b| incoming_stack_base.checked_add(b))
                    .ok_or_else(|| "incoming stack arg offset overflow".to_owned())?;
                let disp = i32::try_from(byte_off)
                    .map_err(|_| "incoming stack arg disp overflow".to_owned())?;
                enc.mov_r64_mem(Reg::Rax, Reg::Rbp, disp);
                normalize_narrow_reg(enc, Reg::Rax, param.mode);
                store_vreg(enc, alloc, param.vreg, Reg::Rax);
            }
        }
    }
    Ok(())
}

fn normalize_pass_mode_reg(enc: &mut Encoder, reg: Reg, mode: PassMode) {
    if let PassMode::DirectReg {
        width,
        signed,
        is_float: false,
    } = mode
    {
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
}

pub(crate) fn pass_typed_call_args_modes(
    enc: &mut Encoder,
    alloc: &RegAllocResult,
    args: &[VReg],
    modes: &[PassMode],
    target: Target,
) -> Result<(), String> {
    let locs = assign_arg_locs_modes(target, modes);
    for ((&v, &mode), &loc) in args.iter().zip(modes.iter()).zip(locs.iter()) {
        if let ArgLoc::Stack(stack_idx) = loc {
            let idx_u64 = u64::try_from(stack_idx)
                .map_err(|_| "outgoing stack arg index overflow".to_owned())?;
            let disp_u64 = idx_u64
                .checked_mul(8)
                .and_then(|b| target.shadow_space().checked_add(b))
                .ok_or_else(|| "outgoing stack arg offset overflow".to_owned())?;
            let disp = i32::try_from(disp_u64)
                .map_err(|_| "outgoing stack arg disp overflow".to_owned())?;
            load_vreg(enc, alloc, v, Reg::Rax);
            normalize_pass_mode_reg(enc, Reg::Rax, mode);
            enc.mov_mem_r64(Reg::Rsp, disp, Reg::Rax);
        }
    }
    for ((&v, &mode), &loc) in args.iter().zip(modes.iter()).zip(locs.iter()) {
        match loc {
            ArgLoc::Gpr(reg) => {
                load_vreg(enc, alloc, v, reg);
                normalize_pass_mode_reg(enc, reg, mode);
            }
            ArgLoc::Xmm { xmm, width } => {
                load_vreg(enc, alloc, v, Reg::Rax);
                if width == 4 {
                    enc.movd_xmm_r32(xmm, Reg::Rax);
                } else {
                    enc.movq_xmm_r64(xmm, Reg::Rax);
                }
            }
            ArgLoc::Stack(_) => {}
        }
    }
    Ok(())
}

/// Passes arguments to a Billet `proc` using full Win64 / System V AMD64 GPR+XMM+Stack ABI.
pub(crate) fn pass_typed_call_args(
    enc: &mut Encoder,
    alloc: &RegAllocResult,
    args: &[VReg],
    callee_params: &[IrParam],
    target: Target,
) -> Result<(), String> {
    let modes: Vec<PassMode> = callee_params.iter().map(|p| p.mode).collect();
    pass_typed_call_args_modes(enc, alloc, args, &modes, target)
}

/// Passes integer/pointer arguments to an internal runtime helper (`__billet_*`).
pub(crate) fn pass_gpr_args(
    enc: &mut Encoder,
    alloc: &RegAllocResult,
    args: &[VReg],
    target: Target,
) -> Result<(), String> {
    let arg_regs = target.arg_regs();
    for (i, &v) in args.iter().enumerate().skip(arg_regs.len()) {
        let stack_idx = i - arg_regs.len();
        let idx_u64 =
            u64::try_from(stack_idx).map_err(|_| "runtime stack arg index overflow".to_owned())?;
        let disp_u64 = idx_u64
            .checked_mul(8)
            .and_then(|b| target.shadow_space().checked_add(b))
            .ok_or_else(|| "runtime stack arg offset overflow".to_owned())?;
        let disp =
            i32::try_from(disp_u64).map_err(|_| "runtime stack arg disp overflow".to_owned())?;
        load_vreg(enc, alloc, v, Reg::Rax);
        enc.mov_mem_r64(Reg::Rsp, disp, Reg::Rax);
    }
    for (i, &v) in args.iter().enumerate().take(arg_regs.len()) {
        if let Some(&reg) = arg_regs.get(i) {
            load_vreg(enc, alloc, v, reg);
        }
    }
    Ok(())
}

pub(crate) fn emit_ret_value(
    enc: &mut Encoder,
    alloc: &RegAllocResult,
    v: VReg,
    ret_mode: PassMode,
    _target: Target,
) {
    load_vreg(enc, alloc, v, Reg::Rax);
    match ret_mode {
        PassMode::DirectReg {
            is_float: true,
            width,
            ..
        } => {
            if width == 4 {
                enc.movd_xmm_r32(0, Reg::Rax);
            } else {
                enc.movq_xmm_r64(0, Reg::Rax);
            }
        }
        _ => {
            // Normalize narrow return values on BOTH Win64 and LinuxX64 (SysV)
            normalize_narrow_ret(enc, ret_mode);
        }
    }
}

pub(crate) fn recv_ret_value(
    enc: &mut Encoder,
    alloc: &RegAllocResult,
    dst: VReg,
    ret_mode: PassMode,
) {
    if let PassMode::DirectReg {
        is_float: true,
        width,
        ..
    } = ret_mode
    {
        if width == 4 {
            enc.movd_r32_xmm(Reg::Rax, 0);
        } else {
            enc.movq_r64_xmm(Reg::Rax, 0);
        }
    } else {
        // Normalize narrow integer / bool returns from C/extern "C" calls where upper bits may be dirty.
        normalize_narrow_ret(enc, ret_mode);
    }
    store_vreg(enc, alloc, dst, Reg::Rax);
}

fn normalize_narrow_ret(enc: &mut Encoder, mode: PassMode) {
    normalize_narrow_reg(enc, Reg::Rax, mode);
}

fn normalize_narrow_reg(enc: &mut Encoder, reg: Reg, mode: PassMode) {
    if let PassMode::DirectReg {
        width,
        signed,
        is_float: false,
    } = mode
    {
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
}
