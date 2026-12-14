use crate::encode::Reg;
use billet_ir::{IrFunc, IrOp, Terminator, VReg};
use std::collections::{BTreeMap, HashMap};

/// Callee-saved allocatable register pool — immune to `div`/`idiv`, shifts, `rep movsb`, and `call` clobbers.
pub const ALLOC_REGS: [Reg; 5] = [Reg::Rbx, Reg::R12, Reg::R13, Reg::R14, Reg::R15];

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Location {
    Reg(Reg),
    Spill(i32), // offset relative to RBP (negative)
}

#[derive(Clone, Debug)]
pub struct RegAllocResult {
    pub locations: HashMap<VReg, Location>,
    pub used_callee_regs: Vec<Reg>,
    pub spill_bytes: u64,
}

#[derive(Copy, Clone, Debug)]
struct LiveInterval {
    vreg: VReg,
    start: usize,
    end: usize,
}

/// Poletto & Sarkar Linear Scan register allocator over `ALLOC_REGS`.
pub fn allocate_regs(func: &IrFunc, spill_base_neg_offset: i32) -> RegAllocResult {
    let mut intervals: BTreeMap<VReg, (usize, usize)> = BTreeMap::new();
    let mut touch = |v: VReg, pos: usize| {
        intervals
            .entry(v)
            .and_modify(|e| {
                if pos < e.0 {
                    e.0 = pos;
                }
                if pos > e.1 {
                    e.1 = pos;
                }
            })
            .or_insert((pos, pos));
    };

    for p in &func.params {
        touch(p.vreg, 0);
    }

    let mut pos = 1usize;
    for bb in &func.blocks {
        for &bp in &bb.params {
            touch(bp, pos);
        }
        for inst in &bb.insts {
            if let Some(d) = inst.dst {
                touch(d, pos);
            }
            match inst.op {
                IrOp::ConstInt(_) | IrOp::ConstRodata(_) | IrOp::StackAddr(_) => {}
                IrOp::Copy(v) => touch(v, pos),
                IrOp::Load { addr, .. } | IrOp::LoadVol { addr, .. } => touch(addr, pos),
                IrOp::Store { addr, val, .. } | IrOp::StoreVol { addr, val, .. } => {
                    touch(addr, pos);
                    touch(val, pos);
                }
                IrOp::Memcpy { dst, src, .. } => {
                    touch(dst, pos);
                    touch(src, pos);
                }
                IrOp::Memzero { dst, .. } => touch(dst, pos),
                IrOp::BinOp { lhs, rhs, .. } => {
                    touch(lhs, pos);
                    touch(rhs, pos);
                }
                IrOp::Unary { src, .. } | IrOp::Cast { src, .. } => touch(src, pos),
                IrOp::BoundsCheck { idx, len } => {
                    touch(idx, pos);
                    touch(len, pos);
                }
                IrOp::Call {
                    args_start,
                    args_len,
                    ..
                }
                | IrOp::SysCall {
                    args_start,
                    args_len,
                    ..
                } => {
                    for &a in func.args_slice(args_start, args_len) {
                        touch(a, pos);
                    }
                }
            }
            pos += 1;
        }
        match &bb.term {
            Terminator::Jump { args, .. } => {
                for &a in args {
                    touch(a, pos);
                }
            }
            Terminator::Branch {
                cond,
                then_args,
                else_args,
                ..
            } => {
                touch(*cond, pos);
                for &a in then_args {
                    touch(a, pos);
                }
                for &a in else_args {
                    touch(a, pos);
                }
            }
            Terminator::Ret(Some(v)) => touch(*v, pos),
            Terminator::Ret(None) | Terminator::TrapAbort => {}
        }
        pos += 1;
    }

    let mut list: Vec<LiveInterval> = intervals
        .into_iter()
        .map(|(vreg, (start, end))| LiveInterval { vreg, start, end })
        .collect();
    list.sort_by_key(|iv| (iv.start, iv.end, iv.vreg));

    let mut free_regs: Vec<Reg> = ALLOC_REGS.into_iter().rev().collect();
    let mut active: Vec<(LiveInterval, Reg)> = Vec::new();
    let mut locations: HashMap<VReg, Location> = HashMap::new();
    let mut used_set: [bool; 16] = [false; 16];
    let mut spill_count: i32 = 0;

    for iv in list {
        // Expire old intervals
        active.retain(|&(aiv, reg)| {
            if aiv.end < iv.start {
                free_regs.push(reg);
                false
            } else {
                true
            }
        });

        if let Some(reg) = free_regs.pop() {
            locations.insert(iv.vreg, Location::Reg(reg));
            if let Some(flag) = used_set.get_mut(usize::from(reg.id())) {
                *flag = true;
            }
            active.push((iv, reg));
            active.sort_by_key(|&(aiv, _)| aiv.end);
        } else {
            // Spill either the longest-ending active interval or the current one
            let spill_here = active
                .last()
                .is_none_or(|&(last_iv, _)| last_iv.end <= iv.end);
            spill_count += 1;
            let disp = spill_base_neg_offset - spill_count * 8;
            if spill_here {
                locations.insert(iv.vreg, Location::Spill(disp));
            } else if let Some((victim_iv, reg)) = active.pop() {
                locations.insert(victim_iv.vreg, Location::Spill(disp));
                locations.insert(iv.vreg, Location::Reg(reg));
                active.push((iv, reg));
                active.sort_by_key(|&(aiv, _)| aiv.end);
            }
        }
    }

    let used_callee_regs: Vec<Reg> = ALLOC_REGS
        .into_iter()
        .filter(|r| used_set.get(usize::from(r.id())).copied().unwrap_or(false))
        .collect();

    RegAllocResult {
        locations,
        used_callee_regs,
        spill_bytes: u64::try_from(spill_count).unwrap_or(0).saturating_mul(8),
    }
}
