pub mod encode;
pub mod fmt_asm;
pub mod regalloc;
pub mod runtime;

use billet_ir::{
    BlockId, FloatCastKind, IrBinOp, IrFunc, IrInst, IrOp, IrUnaryOp, SysCallKind, Terminator,
    VReg, VerifiedIr,
};
use billet_sema::ty::{align_up, PassMode};
use encode::{CondCode, Encoder, Reg};
use regalloc::{allocate_regs, Location, RegAllocResult};
use std::collections::{BTreeMap, HashMap};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Target {
    Win64,
    LinuxX64,
}

impl Target {
    #[must_use]
    pub fn arg_regs(self) -> &'static [Reg] {
        match self {
            Self::Win64 => &[Reg::Rcx, Reg::Rdx, Reg::R8, Reg::R9],
            Self::LinuxX64 => &[Reg::Rdi, Reg::Rsi, Reg::Rdx, Reg::Rcx, Reg::R8, Reg::R9],
        }
    }

    #[must_use]
    pub const fn shadow_space(self) -> u64 {
        match self {
            Self::Win64 => 32,
            Self::LinuxX64 => 0,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RelocKind {
    TextRel32 { target_sym: String },
    RodataRipRel32 { rodata_off: u32 },
    Win64ImportRipRel32 { dll: String, func: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reloc {
    pub patch_off: u32,
    pub kind: RelocKind,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnwindOp {
    PushNonvol { prolog_off: u8, reg: Reg },
    SetFpreg { prolog_off: u8 },
    Alloc { prolog_off: u8, size: u32 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnwindRecord {
    pub start: u32,
    pub end: u32,
    pub prolog_size: u8,
    pub stack_alloc: u32,
    pub saved_regs: Vec<Reg>,
    pub ops: Vec<UnwindOp>,
}

#[derive(Clone, Debug)]
pub struct ObjModule {
    pub target: Target,
    pub text: Vec<u8>,
    pub rodata: Vec<u8>,
    pub symbols: BTreeMap<String, u32>,
    pub relocs: Vec<Reloc>,
    pub entry_sym: String,
    pub pdata: Vec<UnwindRecord>,
}

pub fn compile(verified: &VerifiedIr, target: Target) -> Result<ObjModule, String> {
    let module = verified.module();
    let mut enc = Encoder::new();
    let mut rodata = Vec::new();
    let mut rodata_offsets = Vec::with_capacity(module.rodata.len());
    for blob in &module.rodata {
        rodata_offsets.push(u32::try_from(rodata.len()).unwrap_or(0));
        rodata.extend_from_slice(blob);
    }
    let rt_ro = runtime::emit_runtime_rodata(&mut rodata);

    let mut symbols: BTreeMap<String, u32> = BTreeMap::new();
    let mut relocs: Vec<Reloc> = Vec::new();
    let mut pdata: Vec<UnwindRecord> = Vec::new();

    let entry_fn_name = module
        .entry_proc
        .and_then(|pid| module.funcs.get(pid.index()))
        .map_or_else(|| "main".to_owned(), |f| f.name.clone());

    runtime::emit_runtime_helpers(
        target,
        &mut enc,
        &mut symbols,
        &mut relocs,
        &mut pdata,
        &rt_ro,
        &entry_fn_name,
    )?;

    let func_names: Vec<String> = module.funcs.iter().map(|f| f.name.clone()).collect();
    for func in &module.funcs {
        compile_func(
            func,
            &func_names,
            &rodata_offsets,
            target,
            &mut enc,
            &mut symbols,
            &mut relocs,
            &mut pdata,
        )?;
    }

    Ok(ObjModule {
        target,
        text: enc.buf,
        rodata,
        symbols,
        relocs,
        entry_sym: "_start".into(),
        pdata,
    })
}

#[allow(clippy::too_many_arguments)]
fn compile_func(
    func: &IrFunc,
    func_names: &[String],
    rodata_offsets: &[u32],
    target: Target,
    enc: &mut Encoder,
    symbols: &mut BTreeMap<String, u32>,
    relocs: &mut Vec<Reloc>,
    pdata: &mut Vec<UnwindRecord>,
) -> Result<(), String> {
    // Align function start to 16 bytes
    while !enc.pos().is_multiple_of(16) {
        enc.nop();
    }
    let fn_start = u32::try_from(enc.pos()).unwrap_or(0);
    symbols.insert(func.name.clone(), fn_start);

    // Always save RBX, R12..R15 + (RDI, RSI on Win64) in canonical prologue if used.
    // Determine stack layout:
    //   [rbp] = saved rbp
    //   [rbp - 8 * pushed_regs.len()] = saved callee-saved regs
    //   below that = IR stack slots
    //   below that = register allocator spill slots
    //   below that = outgoing call stack args + shadow space
    let mut saved_regs = vec![Reg::Rbx, Reg::R12, Reg::R13, Reg::R14, Reg::R15];
    if target == Target::Win64 {
        saved_regs.push(Reg::Rdi);
        saved_regs.push(Reg::Rsi);
    }
    let saved_bytes = u64::try_from(saved_regs.len())
        .unwrap_or(0)
        .saturating_mul(8);

    // Lay out IR stack slots below saved_regs
    let mut slot_offsets: Vec<i32> = Vec::with_capacity(func.slots.len());
    let mut cur_depth: u64 = saved_bytes;
    for slot in &func.slots {
        let align = slot.align.max(1);
        cur_depth = cur_depth.saturating_add(slot.size.max(1));
        cur_depth = align_up(cur_depth, align).unwrap_or(cur_depth);
        let neg = -i32::try_from(cur_depth).map_err(|_| "stack frame overflow".to_owned())?;
        slot_offsets.push(neg);
    }
    let spill_base = -i32::try_from(align_up(cur_depth, 8).unwrap_or(cur_depth))
        .map_err(|_| "spill base overflow".to_owned())?;
    let alloc = allocate_regs(func, spill_base);
    cur_depth = align_up(cur_depth, 8)
        .unwrap_or(cur_depth)
        .saturating_add(alloc.spill_bytes);

    // Compute max outgoing stack arguments needed by any call
    let arg_reg_count = target.arg_regs().len();
    let mut max_stack_args = 0usize;
    for bb in &func.blocks {
        for inst in &bb.insts {
            if let IrOp::Call { args_len, .. } | IrOp::SysCall { args_len, .. } = inst.op {
                let extra = usize::from(args_len).saturating_sub(arg_reg_count);
                if extra > max_stack_args {
                    max_stack_args = extra;
                }
            }
        }
    }
    let outgoing_bytes = target
        .shadow_space()
        .saturating_add(u64::try_from(max_stack_args).unwrap_or(0).saturating_mul(8));

    // Total bytes to subtract from RSP after pushing `saved_regs`.
    // Note: on entry RSP % 16 == 8. After `push rbp` RSP % 16 == 0.
    // After pushing `saved_regs`, RSP % 16 == (saved_regs.len() * 8) % 16.
    // So `total_sub = sub_rsp_bytes` must make `(saved_bytes + sub_rsp_bytes) % 16 == 0`.
    let needed_below_saved = cur_depth
        .saturating_sub(saved_bytes)
        .saturating_add(outgoing_bytes);
    let total_frame = align_up(saved_bytes.saturating_add(needed_below_saved), 16)
        .unwrap_or(saved_bytes.saturating_add(needed_below_saved));
    let sub_rsp = total_frame.saturating_sub(saved_bytes);

    // Emit prologue and record exact Win64 UNWIND_CODE offsets
    let mut unwind_ops: Vec<UnwindOp> = Vec::new();
    let prolog_off = |pos: usize| -> u8 {
        u8::try_from(
            u32::try_from(pos)
                .unwrap_or(fn_start)
                .saturating_sub(fn_start),
        )
        .unwrap_or(255)
    };
    enc.push_r64(Reg::Rbp);
    unwind_ops.push(UnwindOp::PushNonvol {
        prolog_off: prolog_off(enc.pos()),
        reg: Reg::Rbp,
    });
    enc.mov_r64_r64(Reg::Rbp, Reg::Rsp);
    unwind_ops.push(UnwindOp::SetFpreg {
        prolog_off: prolog_off(enc.pos()),
    });
    for &r in &saved_regs {
        enc.push_r64(r);
        unwind_ops.push(UnwindOp::PushNonvol {
            prolog_off: prolog_off(enc.pos()),
            reg: r,
        });
    }

    if target == Target::Win64 && sub_rsp >= 4096 {
        // Win64 _chkstk 4096-byte page-probe loop (including final remainder page probe!)
        let frame_i64 = i64::try_from(sub_rsp).map_err(|_| "frame too large".to_owned())?;
        enc.mov_r64_imm64(Reg::Rax, frame_i64);
        let probe_loop = enc.pos();
        enc.cmp_r64_imm32(Reg::Rax, 4096);
        let jbe_done = enc.jcc_rel32(CondCode::Be);
        enc.sub_r64_imm32(Reg::Rsp, 4096);
        enc.test_mem_r64(Reg::Rsp, 0, Reg::Rax);
        enc.sub_r64_imm32(Reg::Rax, 4096);
        let jmp_probe = enc.jmp_rel32();
        enc.patch_rel32_local(jmp_probe, probe_loop)?;
        let probe_done = enc.pos();
        enc.patch_rel32_local(jbe_done, probe_done)?;
        enc.sub_r64_r64(Reg::Rsp, Reg::Rax);
        enc.test_mem_r64(Reg::Rsp, 0, Reg::Rax);
        unwind_ops.push(UnwindOp::Alloc {
            prolog_off: prolog_off(enc.pos()),
            size: u32::try_from(sub_rsp).unwrap_or(0),
        });
    } else if sub_rsp > 0 {
        let sub_i32 = i32::try_from(sub_rsp).map_err(|_| "frame too large".to_owned())?;
        enc.sub_r64_imm32(Reg::Rsp, sub_i32);
        unwind_ops.push(UnwindOp::Alloc {
            prolog_off: prolog_off(enc.pos()),
            size: u32::try_from(sub_rsp).unwrap_or(0),
        });
    }
    let prolog_end = u32::try_from(enc.pos()).unwrap_or(fn_start);

    // Copy incoming ABI parameters into their allocated locations
    let arg_regs = target.arg_regs();
    for (i, param) in func.params.iter().enumerate() {
        if let Some(&reg) = arg_regs.get(i) {
            store_vreg(enc, &alloc, param.vreg, reg);
        } else {
            // Stack parameter: [rbp + 16 + shadow_space + (i - arg_regs.len()) * 8]
            let stack_idx = i.saturating_sub(arg_regs.len());
            let disp_u64 = 16u64
                .saturating_add(target.shadow_space())
                .saturating_add(u64::try_from(stack_idx).unwrap_or(0).saturating_mul(8));
            let disp = i32::try_from(disp_u64).unwrap_or(16);
            enc.mov_r64_mem(Reg::Rax, Reg::Rbp, disp);
            store_vreg(enc, &alloc, param.vreg, Reg::Rax);
        }
    }

    let mut bb_offsets: HashMap<BlockId, usize> = HashMap::new();
    let mut pending_jumps: Vec<(usize, BlockId)> = Vec::new();
    let mut epilogue_jumps: Vec<usize> = Vec::new();

    for bb in &func.blocks {
        bb_offsets.insert(bb.id, enc.pos());
        for inst in &bb.insts {
            emit_inst(
                inst,
                func,
                func_names,
                rodata_offsets,
                &slot_offsets,
                &alloc,
                target,
                enc,
                relocs,
            )?;
        }
        match &bb.term {
            Terminator::Jump { target: tgt, .. } => {
                let p = enc.jmp_rel32();
                pending_jumps.push((p, *tgt));
            }
            Terminator::Branch {
                cond,
                then_bb,
                else_bb,
                ..
            } => {
                load_vreg(enc, &alloc, *cond, Reg::Rax);
                enc.test_r64_r64(Reg::Rax, Reg::Rax);
                let p_else = enc.jcc_rel32(CondCode::E);
                pending_jumps.push((p_else, *else_bb));
                let p_then = enc.jmp_rel32();
                pending_jumps.push((p_then, *then_bb));
            }
            Terminator::Ret(vopt) => {
                if let Some(v) = *vopt {
                    load_vreg(enc, &alloc, v, Reg::Rax);
                    if target == Target::Win64 {
                        normalize_narrow_ret(enc, func.ret_mode);
                    }
                }
                let p = enc.jmp_rel32();
                epilogue_jumps.push(p);
            }
            Terminator::TrapAbort => {
                let p = enc.call_rel32();
                relocs.push(Reloc {
                    patch_off: u32::try_from(p).unwrap_or(0),
                    kind: RelocKind::TextRel32 {
                        target_sym: "__billet_trap_abort".into(),
                    },
                });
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

    // Epilogue: restore RSP via RBP - saved_bytes, pop callee-saved, pop rbp, ret
    let saved_i32 = i32::try_from(saved_bytes).unwrap_or(0);
    enc.lea_r64_mem(Reg::Rsp, Reg::Rbp, -saved_i32);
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
            end: u32::try_from(enc.pos()).unwrap_or(fn_start),
            prolog_size: u8::try_from(prolog_end.saturating_sub(fn_start)).unwrap_or(0),
            stack_alloc: u32::try_from(sub_rsp).unwrap_or(0),
            saved_regs: uw_regs,
            ops: unwind_ops,
        });
    }

    Ok(())
}

fn normalize_narrow_ret(enc: &mut Encoder, mode: PassMode) {
    if let PassMode::DirectReg { width, signed, .. } = mode {
        match (width, signed) {
            (1, false) => enc.movzx_r64_r8(Reg::Rax, Reg::Rax),
            (1, true) => enc.movsx_r64_r8(Reg::Rax, Reg::Rax),
            (2, false) => enc.movzx_r64_r16(Reg::Rax, Reg::Rax),
            (2, true) => enc.movsx_r64_r16(Reg::Rax, Reg::Rax),
            (4, false) => enc.mov_r32_r32(Reg::Rax, Reg::Rax),
            (4, true) => enc.movsxd_r64_r32(Reg::Rax, Reg::Rax),
            _ => {}
        }
    }
}

fn load_vreg(enc: &mut Encoder, alloc: &RegAllocResult, v: VReg, dst: Reg) {
    match alloc.locations.get(&v).copied() {
        Some(Location::Reg(r)) => enc.mov_r64_r64(dst, r),
        Some(Location::Spill(disp)) => enc.mov_r64_mem(dst, Reg::Rbp, disp),
        None => enc.xor_r32_r32(dst, dst),
    }
}

fn store_vreg(enc: &mut Encoder, alloc: &RegAllocResult, v: VReg, src: Reg) {
    match alloc.locations.get(&v).copied() {
        Some(Location::Reg(r)) => enc.mov_r64_r64(r, src),
        Some(Location::Spill(disp)) => enc.mov_mem_r64(Reg::Rbp, disp, src),
        None => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_inst(
    inst: &IrInst,
    func: &IrFunc,
    func_names: &[String],
    rodata_offsets: &[u32],
    slot_offsets: &[i32],
    alloc: &RegAllocResult,
    target: Target,
    enc: &mut Encoder,
    relocs: &mut Vec<Reloc>,
) -> Result<(), String> {
    match inst.op {
        IrOp::ConstInt(c) => {
            enc.mov_r64_imm64(Reg::Rax, c);
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::ConstRodata(rid) => {
            let off = rodata_offsets.get(rid.index()).copied().unwrap_or(0);
            let p = enc.lea_r64_rip_rel32(Reg::Rax);
            relocs.push(Reloc {
                patch_off: u32::try_from(p).unwrap_or(0),
                kind: RelocKind::RodataRipRel32 { rodata_off: off },
            });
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
            let disp = slot_offsets.get(sid.index()).copied().unwrap_or(0);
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
        IrOp::Unary { op, src } => {
            load_vreg(enc, alloc, src, Reg::Rax);
            match op {
                IrUnaryOp::Neg => enc.neg_r64(Reg::Rax),
                IrUnaryOp::BitNot => enc.not_r64(Reg::Rax),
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
                    enc.cvttsd2si_r64_xmm(Reg::Rax, 0);
                }
                FloatCastKind::F64ToSInt => {
                    enc.movq_xmm_r64(0, Reg::Rax);
                    enc.cvttsd2si_r64_xmm(Reg::Rax, 0);
                }
                FloatCastKind::F64ToUInt => {
                    enc.movq_xmm_r64(0, Reg::Rax);
                    enc.mov_r64_imm64(Reg::R10, 0x43E0_0000_0000_0000_i64); // 2^63
                    enc.movq_xmm_r64(1, Reg::R10);
                    enc.ucomisd(0, 1);
                    let jae_big = enc.jcc_rel32(CondCode::Ae);
                    enc.cvttsd2si_r64_xmm(Reg::Rax, 0);
                    let jmp_done = enc.jmp_rel32();
                    let big = enc.pos();
                    enc.patch_rel32_local(jae_big, big)?;
                    enc.subsd(0, 1);
                    enc.cvttsd2si_r64_xmm(Reg::Rax, 0);
                    enc.mov_r64_imm64(Reg::R10, i64::MIN);
                    enc.xor_r64_r64(Reg::Rax, Reg::R10);
                    let done = enc.pos();
                    enc.patch_rel32_local(jmp_done, done)?;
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
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::Cast {
            src,
            to_width,
            to_signed,
            ..
        } => {
            load_vreg(enc, alloc, src, Reg::Rax);
            match (to_width, to_signed) {
                (1, false) => enc.movzx_r64_r8(Reg::Rax, Reg::Rax),
                (1, true) => enc.movsx_r64_r8(Reg::Rax, Reg::Rax),
                (2, false) => enc.movzx_r64_r16(Reg::Rax, Reg::Rax),
                (2, true) => enc.movsx_r64_r16(Reg::Rax, Reg::Rax),
                (4, false) => enc.mov_r32_r32(Reg::Rax, Reg::Rax),
                (4, true) => enc.movsxd_r64_r32(Reg::Rax, Reg::Rax),
                _ => {}
            }
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::BoundsCheck { idx, len } => {
            load_vreg(enc, alloc, idx, Reg::Rax);
            load_vreg(enc, alloc, len, Reg::R10);
            enc.cmp_r64_r64(Reg::Rax, Reg::R10);
            let jb_ok = enc.jcc_rel32(CondCode::B);
            let p = enc.call_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(p).unwrap_or(0),
                kind: RelocKind::TextRel32 {
                    target_sym: "__billet_trap_bounds".into(),
                },
            });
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
            match op {
                IrBinOp::Add => enc.add_r64_r64(Reg::Rax, Reg::R10),
                IrBinOp::Sub => enc.sub_r64_r64(Reg::Rax, Reg::R10),
                IrBinOp::Mul => enc.imul_r64_r64(Reg::Rax, Reg::R10),
                IrBinOp::BitAnd => enc.and_r64_r64(Reg::Rax, Reg::R10),
                IrBinOp::BitOr => enc.or_r64_r64(Reg::Rax, Reg::R10),
                IrBinOp::BitXor => enc.xor_r64_r64(Reg::Rax, Reg::R10),
                IrBinOp::Shl | IrBinOp::LShr | IrBinOp::AShr => {
                    let bit_width = i32::from(width).saturating_mul(8);
                    enc.cmp_r64_imm32(Reg::R10, bit_width);
                    let jb_ok = enc.jcc_rel32(CondCode::B);
                    let p = enc.call_rel32();
                    relocs.push(Reloc {
                        patch_off: u32::try_from(p).unwrap_or(0),
                        kind: RelocKind::TextRel32 {
                            target_sym: "__billet_trap_shift_oob".into(),
                        },
                    });
                    let ok = enc.pos();
                    enc.patch_rel32_local(jb_ok, ok)?;
                    enc.mov_r64_r64(Reg::Rcx, Reg::R10);
                    match op {
                        IrBinOp::Shl => enc.shl_r64_cl(Reg::Rax),
                        IrBinOp::LShr => enc.shr_r64_cl(Reg::Rax),
                        IrBinOp::AShr => enc.sar_r64_cl(Reg::Rax),
                        _ => unreachable!(),
                    }
                }
                IrBinOp::SDiv | IrBinOp::SMod => {
                    // Guard against divisor == 0 AND i64::MIN / -1 with distinct trap messages
                    enc.test_r64_r64(Reg::R10, Reg::R10);
                    let jne_nz = enc.jcc_rel32(CondCode::Ne);
                    let p0 = enc.call_rel32();
                    relocs.push(Reloc {
                        patch_off: u32::try_from(p0).unwrap_or(0),
                        kind: RelocKind::TextRel32 {
                            target_sym: "__billet_trap_div_zero".into(),
                        },
                    });
                    let nz_pos = enc.pos();
                    enc.patch_rel32_local(jne_nz, nz_pos)?;

                    enc.cmp_r64_imm32(Reg::R10, -1);
                    let jne_ok = enc.jcc_rel32(CondCode::Ne);
                    enc.mov_r64_imm64(Reg::R11, i64::MIN);
                    enc.cmp_r64_r64(Reg::Rax, Reg::R11);
                    let jne_ok2 = enc.jcc_rel32(CondCode::Ne);
                    let p1 = enc.call_rel32();
                    relocs.push(Reloc {
                        patch_off: u32::try_from(p1).unwrap_or(0),
                        kind: RelocKind::TextRel32 {
                            target_sym: "__billet_trap_div_overflow".into(),
                        },
                    });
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
                    enc.test_r64_r64(Reg::R10, Reg::R10);
                    let jne_ok = enc.jcc_rel32(CondCode::Ne);
                    let p = enc.call_rel32();
                    relocs.push(Reloc {
                        patch_off: u32::try_from(p).unwrap_or(0),
                        kind: RelocKind::TextRel32 {
                            target_sym: "__billet_trap_div_zero".into(),
                        },
                    });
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
                    match op {
                        IrBinOp::F32Eq => {
                            enc.ucomiss(0, 1);
                            enc.setcc_al(CondCode::E);
                            enc.setcc_cl(CondCode::Np);
                            enc.and_al_cl();
                        }
                        IrBinOp::F32Ne => {
                            enc.ucomiss(0, 1);
                            enc.setcc_al(CondCode::Ne);
                            enc.setcc_cl(CondCode::P);
                            enc.or_al_cl();
                        }
                        IrBinOp::F32Gt => {
                            enc.ucomiss(0, 1);
                            enc.setcc_al(CondCode::A);
                        }
                        IrBinOp::F32Ge => {
                            enc.ucomiss(0, 1);
                            enc.setcc_al(CondCode::Ae);
                        }
                        IrBinOp::F32Lt => {
                            enc.ucomiss(1, 0);
                            enc.setcc_al(CondCode::A);
                        }
                        IrBinOp::F32Le => {
                            enc.ucomiss(1, 0);
                            enc.setcc_al(CondCode::Ae);
                        }
                        _ => unreachable!(),
                    }
                    enc.movzx_r64_r8(Reg::Rax, Reg::Rax);
                }
                IrBinOp::F64Eq
                | IrBinOp::F64Ne
                | IrBinOp::F64Lt
                | IrBinOp::F64Le
                | IrBinOp::F64Gt
                | IrBinOp::F64Ge => {
                    enc.movq_xmm_r64(0, Reg::Rax);
                    enc.movq_xmm_r64(1, Reg::R10);
                    match op {
                        IrBinOp::F64Eq => {
                            enc.ucomisd(0, 1);
                            enc.setcc_al(CondCode::E);
                            enc.setcc_cl(CondCode::Np);
                            enc.and_al_cl();
                        }
                        IrBinOp::F64Ne => {
                            enc.ucomisd(0, 1);
                            enc.setcc_al(CondCode::Ne);
                            enc.setcc_cl(CondCode::P);
                            enc.or_al_cl();
                        }
                        IrBinOp::F64Gt => {
                            enc.ucomisd(0, 1);
                            enc.setcc_al(CondCode::A);
                        }
                        IrBinOp::F64Ge => {
                            enc.ucomisd(0, 1);
                            enc.setcc_al(CondCode::Ae);
                        }
                        IrBinOp::F64Lt => {
                            enc.ucomisd(1, 0);
                            enc.setcc_al(CondCode::A);
                        }
                        IrBinOp::F64Le => {
                            enc.ucomisd(1, 0);
                            enc.setcc_al(CondCode::Ae);
                        }
                        _ => unreachable!(),
                    }
                    enc.movzx_r64_r8(Reg::Rax, Reg::Rax);
                }
            }
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::Call {
            proc_idx,
            args_start,
            args_len,
        } => {
            let args = func.args_slice(args_start, args_len);
            pass_call_args(enc, alloc, args, target);
            let sym = func_names
                .get(usize::try_from(proc_idx).unwrap_or(0))
                .cloned()
                .ok_or_else(|| format!("missing callee proc {proc_idx}"))?;
            let p = enc.call_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(p).unwrap_or(0),
                kind: RelocKind::TextRel32 { target_sym: sym },
            });
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
        IrOp::SysCall {
            kind,
            args_start,
            args_len,
        } => {
            let args = func.args_slice(args_start, args_len);
            let arg_regs = target.arg_regs();
            let sym = match kind {
                SysCallKind::IoWriteBytes { stderr } => {
                    if let (Some(&r0), Some(&r1), Some(&r2)) =
                        (arg_regs.first(), arg_regs.get(1), arg_regs.get(2))
                    {
                        enc.mov_r32_imm32(r0, u32::from(stderr));
                        if let Some(&ptr) = args.first() {
                            load_vreg(enc, alloc, ptr, r1);
                        }
                        if let Some(&len) = args.get(1) {
                            load_vreg(enc, alloc, len, r2);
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
                            load_vreg(enc, alloc, val, r2);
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
                            load_vreg(enc, alloc, val, r2);
                        }
                    }
                    "__billet_write_float"
                }
                SysCallKind::IoWriteBool { stderr } => {
                    if let (Some(&r0), Some(&r1)) = (arg_regs.first(), arg_regs.get(1)) {
                        enc.mov_r32_imm32(r0, u32::from(stderr));
                        if let Some(&val) = args.first() {
                            load_vreg(enc, alloc, val, r1);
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
                    pass_call_args(enc, alloc, args, target);
                    "__billet_read_bytes"
                }
                SysCallKind::MemZeroDyn => {
                    pass_call_args(enc, alloc, args, target);
                    "__billet_mem_zero"
                }
                SysCallKind::MemCopyDyn => {
                    pass_call_args(enc, alloc, args, target);
                    "__billet_mem_copy"
                }
                SysCallKind::MemEqDyn => {
                    pass_call_args(enc, alloc, args, target);
                    "__billet_mem_eq"
                }
                SysCallKind::OsExit => {
                    pass_call_args(enc, alloc, args, target);
                    "__billet_os_exit"
                }
            };
            let p = enc.call_rel32();
            relocs.push(Reloc {
                patch_off: u32::try_from(p).unwrap_or(0),
                kind: RelocKind::TextRel32 {
                    target_sym: sym.to_owned(),
                },
            });
            if let Some(d) = inst.dst {
                store_vreg(enc, alloc, d, Reg::Rax);
            }
        }
    }
    Ok(())
}

fn pass_call_args(enc: &mut Encoder, alloc: &RegAllocResult, args: &[VReg], target: Target) {
    let arg_regs = target.arg_regs();
    // Place stack args first so we don't clobber arg registers
    for (i, &v) in args.iter().enumerate().skip(arg_regs.len()) {
        let stack_idx = i.saturating_sub(arg_regs.len());
        let disp_u64 = target
            .shadow_space()
            .saturating_add(u64::try_from(stack_idx).unwrap_or(0).saturating_mul(8));
        let disp = i32::try_from(disp_u64).unwrap_or(0);
        load_vreg(enc, alloc, v, Reg::Rax);
        enc.mov_mem_r64(Reg::Rsp, disp, Reg::Rax);
    }
    // Place register args (all vregs live in callee-saved regs or stack spills, so arg_regs never collide!)
    for (i, &v) in args.iter().enumerate().take(arg_regs.len()) {
        if let Some(&reg) = arg_regs.get(i) {
            load_vreg(enc, alloc, v, reg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use billet_diag::DiagBag;
    use billet_ir::{lower, opt, verify, OptLevel};
    use billet_lexer::lex;
    use billet_parser::parse;
    use billet_sema::check;
    use billet_span::{SourceMap, StringInterner};

    #[test]
    fn compiles_port_parser_to_win64_and_linux_obj() {
        let src = br#"
inc sys.io
flag ParseErr { Overflow, BadToken }
proc parse_port(text: byte[]) : u16!ParseErr {
    var acc: u32 = 0
    rep b in text {
        if b < '0' || b > '9' { trap ParseErr.BadToken }
        acc = acc * 10 + u32(b - '0')
        if acc > 65535 { trap ParseErr.Overflow }
    }
    ret u16(acc)
}
proc main() : i32 {
    var buf: byte[64] = zero
    at_ret io.clear(buf)
    val port = parse_port("8080") catch e {
        cmp e {
            ParseErr.Overflow : 80
            ParseErr.BadToken : 0
        }
    }
    io.out("port = ", port)
    ret 0
}
"#;
        let mut sm = SourceMap::new();
        let Some(fid) = sm.add_file("port_parser.blt", src.to_vec()) else {
            panic!("add_file");
        };
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, src, &mut interner, &mut diags);
        let ast = parse(&ts, &interner, &mut diags);
        let typed = check(&ast, &interner, &mut diags);
        assert!(!diags.has_errors());
        let ir = lower::lower(&ast, &typed, &interner);
        let Ok(ver) = verify::verify_ir(ir) else {
            panic!("verify failed");
        };
        let Ok(opt_ir) = opt::optimize(ver, OptLevel::O2) else {
            panic!("opt failed");
        };
        let Ok(win_obj) = compile(&opt_ir, Target::Win64) else {
            panic!("win64 compile failed");
        };
        let Ok(lin_obj) = compile(&opt_ir, Target::LinuxX64) else {
            panic!("linux compile failed");
        };
        assert!(!win_obj.text.is_empty());
        assert!(!win_obj.pdata.is_empty());
        assert!(!lin_obj.text.is_empty());
    }
}
