use crate::abi::{
    count_stack_args, count_stack_args_modes, emit_ret_value, load_incoming_params, load_vreg,
};
use crate::encode::{CondCode, Encoder, Reg};
use crate::inst::{emit_inst, emit_trap_call, InstCtx};
use crate::regalloc::{allocate_regs, Location, RegAllocResult};
use crate::runtime::{checked_prolog_off, push_reloc, sym_pos};
use crate::{Reloc, RelocKind, Target, UnwindOp, UnwindRecord};
use billet_ir::{BlockId, IrExternFunc, IrFunc, IrOp, Terminator, VReg};
use billet_sema::ty::align_up;
use std::collections::{BTreeMap, HashMap};

#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_func(
    func: &IrFunc,
    all_funcs: &[IrFunc],
    extern_funcs: &[IrExternFunc],
    rodata_offsets: &[u32],
    rodata_lens: &[u32],
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    while !enc.pos().is_multiple_of(16) {
        enc.nop();
    }
    let fn_start = sym_pos(enc)?;
    symbols.insert(func.name.clone(), fn_start);

    // Callee-saved registers pushed right after `push rbp`
    let mut saved_regs = vec![Reg::Rbx, Reg::R12, Reg::R13, Reg::R14, Reg::R15];
    if target == Target::Win64 {
        saved_regs.push(Reg::Rdi);
        saved_regs.push(Reg::Rsi);
    }
    let saved_bytes = u64::try_from(saved_regs.len())
        .map_err(|_| "saved_regs count overflow".to_owned())?
        .checked_mul(8)
        .ok_or_else(|| "saved_bytes overflow".to_owned())?;

    // Compute max outgoing stack arguments needed by any call in this function
    let gpr_count = target.arg_regs().len();
    let mut max_stack_args = 0usize;
    for bb in &func.blocks {
        for inst in &bb.insts {
            match inst.op {
                IrOp::Call { proc_idx, .. } => {
                    let pidx = proc_idx as usize;
                    if let Some(callee) = all_funcs.get(pidx) {
                        let extra = count_stack_args(target, &callee.params);
                        if extra > max_stack_args {
                            max_stack_args = extra;
                        }
                    } else if let Some(ext) = extern_funcs.iter().find(|e| e.id.index() == pidx) {
                        let extra = count_stack_args_modes(target, &ext.param_modes);
                        if extra > max_stack_args {
                            max_stack_args = extra;
                        }
                    }
                }
                IrOp::SysCall { args_len, .. } => {
                    let extra = usize::from(args_len).saturating_sub(gpr_count);
                    if extra > max_stack_args {
                        max_stack_args = extra;
                    }
                }
                _ => {}
            }
        }
    }
    let outgoing_bytes = u64::try_from(max_stack_args)
        .map_err(|_| "outgoing stack args overflow".to_owned())?
        .checked_mul(8)
        .and_then(|b| target.shadow_space().checked_add(b))
        .ok_or_else(|| "outgoing_bytes overflow".to_owned())?;

    // Positive frame layout relative to RBP (= RSP after `sub rsp, sub_rsp`):
    //   [rbp + 0 .. rbp + outgoing_bytes): shadow space + outgoing stack args
    //   [rbp + outgoing_bytes .. slots_end): IR stack slots
    //   [rbp + spill_base .. frame_body_end): register spills
    let mut cur_off = outgoing_bytes;
    let mut slot_offsets: Vec<i32> = Vec::with_capacity(func.slots.len());
    for slot in &func.slots {
        let align = slot.align.max(1);
        cur_off = align_up(cur_off, align).ok_or_else(|| "stack slot align overflow".to_owned())?;
        let disp = i32::try_from(cur_off).map_err(|_| "stack frame offset overflow".to_owned())?;
        slot_offsets.push(disp);
        cur_off = cur_off
            .checked_add(slot.size.max(1))
            .ok_or_else(|| "stack slot size overflow".to_owned())?;
    }
    let spill_base_u64 =
        align_up(cur_off, 8).ok_or_else(|| "spill base align overflow".to_owned())?;
    let spill_base =
        i32::try_from(spill_base_u64).map_err(|_| "spill base offset overflow".to_owned())?;
    let alloc = allocate_regs(func, spill_base)?;
    let frame_body_end = spill_base_u64
        .checked_add(alloc.spill_bytes)
        .ok_or_else(|| "frame spill bytes overflow".to_owned())?;

    // Ensure (saved_bytes + sub_rsp) % 16 == 0 so RSP is 16B-aligned at every call site
    let total_frame = align_up(
        saved_bytes
            .checked_add(frame_body_end)
            .ok_or_else(|| "total frame size overflow".to_owned())?,
        16,
    )
    .ok_or_else(|| "total frame align overflow".to_owned())?;
    let sub_rsp = total_frame
        .checked_sub(saved_bytes)
        .ok_or_else(|| "sub_rsp underflow".to_owned())?;
    let sub_rsp_u32 = u32::try_from(sub_rsp).map_err(|_| "frame exceeds 4 GiB".to_owned())?;
    let sub_rsp_i32 = i32::try_from(sub_rsp).map_err(|_| "frame exceeds 2 GiB".to_owned())?;

    // Canonical Win64 SEH prologue:
    //   1. push rbp
    //   2. push saved_regs
    //   3. [mov rax, sub_rsp; call __billet_chkstk; sub rsp, rax] OR [sub rsp, sub_rsp]
    //   4. mov rbp, rsp  (UWOP_SET_FPREG emitted LAST, FrameOffset = 0, zero jumps in prolog!)
    let mut unwind_ops: Vec<UnwindOp> = Vec::new();
    enc.push_r64(Reg::Rbp);
    unwind_ops.push(UnwindOp::PushNonvol {
        prolog_off: checked_prolog_off(sym_pos(enc)?, fn_start)?,
        reg: Reg::Rbp,
    });
    for &r in &saved_regs {
        enc.push_r64(r);
        unwind_ops.push(UnwindOp::PushNonvol {
            prolog_off: checked_prolog_off(sym_pos(enc)?, fn_start)?,
            reg: r,
        });
    }
    if target == Target::Win64 && sub_rsp >= 4096 {
        enc.mov_r64_imm64(Reg::Rax, i64::from(sub_rsp_i32));
        let p_chk = enc.call_rel32();
        push_reloc(
            relocs,
            p_chk,
            RelocKind::TextRel32 {
                target_sym: "__billet_chkstk".into(),
            },
        )?;
        enc.sub_r64_r64(Reg::Rsp, Reg::Rax);
        unwind_ops.push(UnwindOp::Alloc {
            prolog_off: checked_prolog_off(sym_pos(enc)?, fn_start)?,
            size: sub_rsp_u32,
        });
    } else if sub_rsp > 0 {
        enc.sub_r64_imm32(Reg::Rsp, sub_rsp_i32);
        unwind_ops.push(UnwindOp::Alloc {
            prolog_off: checked_prolog_off(sym_pos(enc)?, fn_start)?,
            size: sub_rsp_u32,
        });
    }
    enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
    let prolog_end = sym_pos(enc)?;
    unwind_ops.push(UnwindOp::SetFpreg {
        prolog_off: checked_prolog_off(prolog_end, fn_start)?,
    });

    // Incoming stack param 0 is at [rbp + sub_rsp + saved_bytes + 16 + shadow_space]
    let incoming_stack_base = sub_rsp
        .checked_add(saved_bytes)
        .and_then(|v| v.checked_add(16))
        .and_then(|v| v.checked_add(target.shadow_space()))
        .ok_or_else(|| "incoming_stack_base overflow".to_owned())?;
    load_incoming_params(enc, &alloc, &func.params, target, incoming_stack_base)?;

    let mut bb_params: HashMap<BlockId, &[VReg]> = HashMap::with_capacity(func.blocks.len());
    for bb in &func.blocks {
        bb_params.insert(bb.id, &bb.params);
    }

    let inst_ctx = InstCtx {
        func,
        all_funcs,
        extern_funcs,
        rodata_offsets,
        rodata_lens,
        slot_offsets: &slot_offsets,
        alloc: &alloc,
        target,
    };

    let mut bb_offsets: HashMap<BlockId, usize> = HashMap::new();
    let mut pending_jumps: Vec<(usize, BlockId)> = Vec::new();
    let mut epilogue_jumps: Vec<usize> = Vec::new();

    for bb in &func.blocks {
        bb_offsets.insert(bb.id, enc.pos());
        for inst in &bb.insts {
            emit_inst(inst, &inst_ctx, enc, relocs)?;
        }
        match &bb.term {
            Terminator::Jump { target: tgt, args } => {
                if !args.is_empty() {
                    let params = bb_params.get(tgt).copied().unwrap_or(&[]);
                    emit_parallel_moves(enc, &alloc, params, args);
                }
                let p = enc.jmp_rel32();
                pending_jumps.push((p, *tgt));
            }
            Terminator::Branch {
                cond,
                then_bb,
                then_args,
                else_bb,
                else_args,
            } => {
                load_vreg(enc, &alloc, *cond, Reg::Rax);
                enc.test_r64_r64(Reg::Rax, Reg::Rax);
                if then_args.is_empty() && else_args.is_empty() {
                    let p_else = enc.jcc_rel32(CondCode::E);
                    pending_jumps.push((p_else, *else_bb));
                    let p_then = enc.jmp_rel32();
                    pending_jumps.push((p_then, *then_bb));
                } else {
                    let p_to_else = enc.jcc_rel32(CondCode::E);
                    if !then_args.is_empty() {
                        let params = bb_params.get(then_bb).copied().unwrap_or(&[]);
                        emit_parallel_moves(enc, &alloc, params, then_args);
                    }
                    let p_then = enc.jmp_rel32();
                    pending_jumps.push((p_then, *then_bb));
                    let else_edge = enc.pos();
                    enc.patch_rel32_local(p_to_else, else_edge)?;
                    if !else_args.is_empty() {
                        let params = bb_params.get(else_bb).copied().unwrap_or(&[]);
                        emit_parallel_moves(enc, &alloc, params, else_args);
                    }
                    let p_else = enc.jmp_rel32();
                    pending_jumps.push((p_else, *else_bb));
                }
            }
            Terminator::Ret(vopt) => {
                if let Some(v) = *vopt {
                    emit_ret_value(enc, &alloc, v, func.ret_mode, target);
                } else if func.name == "main" {
                    enc.mov_r32_imm32(Reg::Rax, 0);
                }
                let p = enc.jmp_rel32();
                epilogue_jumps.push(p);
            }
            Terminator::TrapAbort => {
                emit_trap_call(
                    enc,
                    relocs,
                    target,
                    rodata_offsets,
                    rodata_lens,
                    None,
                    "__billet_trap_abort",
                )?;
                enc.ud2();
            }
        }
    }

    let epilogue_pos = enc.pos();
    for p in epilogue_jumps {
        enc.patch_rel32_local(p, epilogue_pos)?;
    }
    for (p, bb_id) in pending_jumps {
        let Some(&tgt_pos) = bb_offsets.get(&bb_id) else {
            return Err("missing target basic block offset".into());
        };
        enc.patch_rel32_local(p, tgt_pos)?;
    }

    // Canonical epilogue: restore RSP to saved_regs top, pop saved_regs, pop rbp, ret
    if sub_rsp_i32 > 0 {
        enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, sub_rsp_i32);
    } else {
        enc.mov_r64_r64(Reg::Rsp, Reg::Rbp);
    }
    for &r in saved_regs.iter().rev() {
        enc.pop_r64(r);
    }
    enc.pop_r64(Reg::Rbp);
    enc.ret();

    if target == Target::Win64 {
        let mut uw_regs = vec![Reg::Rbp];
        uw_regs.extend_from_slice(&saved_regs);
        pdata.push(UnwindRecord {
            start: fn_start,
            end: sym_pos(enc)?,
            prolog_size: checked_prolog_off(prolog_end, fn_start)?,
            stack_alloc: sub_rsp_u32,
            saved_regs: uw_regs,
            ops: unwind_ops,
        });
    }

    Ok(())
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum MoveSrc {
    Loc(Location),
    TempR11,
    Zero,
}

fn load_move_src(enc: &mut Encoder, src: MoveSrc, dst: Reg) {
    match src {
        MoveSrc::Loc(Location::Reg(r)) => enc.mov_r64_r64(dst, r),
        MoveSrc::Loc(Location::Spill(disp)) => enc.mov_r64_mem(dst, Reg::Rbp, disp),
        MoveSrc::TempR11 => enc.mov_r64_r64(dst, Reg::R11),
        MoveSrc::Zero => enc.xor_r32_r32(dst, dst),
    }
}

fn store_loc(enc: &mut Encoder, dst: Location, src: Reg) {
    match dst {
        Location::Reg(r) => enc.mov_r64_r64(r, src),
        Location::Spill(disp) => enc.mov_mem_r64(Reg::Rbp, disp, src),
    }
}

/// Emits cycle-safe parallel moves `dst_params[i] <- src_args[i]` using `Rax` as scratch
/// and `R11` as cycle-breaker temporary. Handles arbitrary swaps like `(a, b) = (b, a)`.
pub(crate) fn emit_parallel_moves(
    enc: &mut Encoder,
    alloc: &RegAllocResult,
    dst_params: &[VReg],
    src_args: &[VReg],
) {
    let mut pending: Vec<(Location, MoveSrc)> = Vec::new();
    for (&dst_v, &src_v) in dst_params.iter().zip(src_args.iter()) {
        let Some(dst_loc) = alloc.locations.get(&dst_v).copied() else {
            continue;
        };
        let src = match alloc.locations.get(&src_v).copied() {
            Some(loc) if loc == dst_loc => continue,
            Some(loc) => MoveSrc::Loc(loc),
            None => MoveSrc::Zero,
        };
        pending.push((dst_loc, src));
    }

    while !pending.is_empty() {
        // Find a move whose destination is not read by any remaining move
        let ready = pending.iter().position(|&(d, _)| {
            !pending
                .iter()
                .any(|&(_, s)| matches!(s, MoveSrc::Loc(sl) if sl == d))
        });
        if let Some(idx) = ready {
            let (d, s) = pending.swap_remove(idx);
            load_move_src(enc, s, Reg::Rax);
            store_loc(enc, d, Reg::Rax);
        } else {
            // Pure cycle: save pending[0].dst into R11 and rewrite readers of pending[0].dst -> TempR11
            let (d0, s0) = pending.swap_remove(0);
            load_move_src(enc, MoveSrc::Loc(d0), Reg::R11);
            load_move_src(enc, s0, Reg::Rax);
            store_loc(enc, d0, Reg::Rax);
            for &mut (_, ref mut s) in &mut pending {
                if *s == MoveSrc::Loc(d0) {
                    *s = MoveSrc::TempR11;
                }
            }
        }
    }
}
