use crate::encode::Reg;
use billet_ir::{BlockId, IrFunc, IrOp, Terminator, VReg};
use std::collections::{BTreeMap, HashMap};

/// Callee-saved allocatable register pool — immune to `div`/`idiv`, shifts, `rep movsb`, and `call` clobbers.
pub const ALLOC_REGS: [Reg; 5] = [Reg::Rbx, Reg::R12, Reg::R13, Reg::R14, Reg::R15];

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Location {
    Reg(Reg),
    Spill(i32), // offset relative to RBP (positive)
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
pub fn allocate_regs(func: &IrFunc, spill_base_pos_offset: i32) -> Result<RegAllocResult, String> {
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
    let mut bb_start_pos: HashMap<BlockId, usize> = HashMap::new();
    let mut term_edges: Vec<(usize, BlockId)> = Vec::new();
    for bb in &func.blocks {
        bb_start_pos.insert(bb.id, pos);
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
                IrOp::Unary { src, .. } | IrOp::Cast { src, .. } | IrOp::FloatCast { src, .. } => {
                    touch(src, pos)
                }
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
            Terminator::Jump { target, args } => {
                for &a in args {
                    touch(a, pos);
                }
                term_edges.push((pos, *target));
            }
            Terminator::Branch {
                cond,
                then_bb,
                then_args,
                else_bb,
                else_args,
            } => {
                touch(*cond, pos);
                for &a in then_args {
                    touch(a, pos);
                }
                for &a in else_args {
                    touch(a, pos);
                }
                term_edges.push((pos, *then_bb));
                term_edges.push((pos, *else_bb));
            }
            Terminator::Ret(Some(v)) => touch(*v, pos),
            Terminator::Ret(None) | Terminator::TrapAbort => {}
        }
        pos += 1;
    }

    // Loop-backedge liveness extension: extend every interval active across a loop header
    // up to at least the backedge position (fixpoint for nested loops).
    let mut backedges: Vec<(usize, usize)> = Vec::new();
    for (jump_pos, target_bb) in term_edges {
        if let Some(&header_pos) = bb_start_pos.get(&target_bb) {
            if header_pos <= jump_pos {
                backedges.push((header_pos, jump_pos));
            }
        }
    }
    if !backedges.is_empty() {
        let mut changed = true;
        while changed {
            changed = false;
            for &(header_pos, backedge_pos) in &backedges {
                for iv in intervals.values_mut() {
                    if iv.0 <= header_pos && iv.1 >= header_pos && iv.1 < backedge_pos {
                        iv.1 = backedge_pos;
                        changed = true;
                    }
                }
            }
        }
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
            let spill_off = spill_count
                .checked_mul(8)
                .ok_or_else(|| "stack frame spill offset overflow".to_owned())?;
            let disp = spill_base_pos_offset
                .checked_add(spill_off)
                .ok_or_else(|| "stack frame spill offset overflow".to_owned())?;
            spill_count = spill_count
                .checked_add(1)
                .ok_or_else(|| "stack frame spill count overflow".to_owned())?;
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

    let spill_bytes = u64::from(spill_count.unsigned_abs())
        .checked_mul(8)
        .ok_or_else(|| "stack frame spill bytes overflow".to_owned())?;

    Ok(RegAllocResult {
        locations,
        used_callee_regs,
        spill_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use billet_ir::{IrBinOp, IrBlock, IrInst};
    use billet_sema::ty::{PassMode, ProcId};

    #[test]
    fn extends_live_intervals_across_loop_backedge_without_overlap() {
        let v = |i: usize| VReg::from_index(i).unwrap_or_else(|| unreachable!());
        let b = |i: usize| BlockId::from_index(i).unwrap_or_else(|| unreachable!());
        let v_inv = v(0);
        let v_a = v(1);
        let v_b = v(2);
        let v_c = v(3);
        let v_d = v(4);
        let v_e = v(5);
        let v_cond = v(6);

        let func = IrFunc {
            id: ProcId::from_index(0).unwrap_or_else(|| unreachable!()),
            name: "loop_test".into(),
            is_export: false,
            params: vec![],
            has_sret: false,
            ret_mode: PassMode::Void,
            slots: vec![],
            blocks: vec![
                IrBlock {
                    id: b(0),
                    params: vec![],
                    insts: vec![IrInst {
                        dst: Some(v_inv),
                        op: IrOp::ConstInt(42),
                        trap_loc: None,
                    }],
                    term: Terminator::Jump {
                        target: b(1),
                        args: vec![],
                    },
                },
                IrBlock {
                    id: b(1),
                    params: vec![],
                    insts: vec![
                        // Use v_inv early in loop body
                        IrInst {
                            dst: Some(v_a),
                            op: IrOp::BinOp {
                                op: IrBinOp::Add,
                                lhs: v_inv,
                                rhs: v_inv,
                                width: 8,
                            },
                            trap_loc: None,
                        },
                        // Create register pressure AFTER last textual use of v_inv inside loop
                        IrInst {
                            dst: Some(v_b),
                            op: IrOp::ConstInt(1),
                            trap_loc: None,
                        },
                        IrInst {
                            dst: Some(v_c),
                            op: IrOp::ConstInt(2),
                            trap_loc: None,
                        },
                        IrInst {
                            dst: Some(v_d),
                            op: IrOp::ConstInt(3),
                            trap_loc: None,
                        },
                        IrInst {
                            dst: Some(v_e),
                            op: IrOp::ConstInt(4),
                            trap_loc: None,
                        },
                        IrInst {
                            dst: Some(v_cond),
                            op: IrOp::BinOp {
                                op: IrBinOp::Add,
                                lhs: v_b,
                                rhs: v_c,
                                width: 8,
                            },
                            trap_loc: None,
                        },
                        IrInst {
                            dst: None,
                            op: IrOp::BoundsCheck { idx: v_d, len: v_e },
                            trap_loc: None,
                        },
                    ],
                    term: Terminator::Branch {
                        cond: v_cond,
                        then_bb: b(1),
                        then_args: vec![],
                        else_bb: b(2),
                        else_args: vec![],
                    },
                },
                IrBlock {
                    id: b(2),
                    params: vec![],
                    insts: vec![],
                    term: Terminator::Ret(Some(v_a)),
                },
            ],
            call_args: vec![],
            next_vreg: 7,
        };

        let res = match allocate_regs(&func, 64) {
            Ok(r) => r,
            Err(e) => panic!("regalloc should succeed: {e}"),
        };
        let inv_loc = res.locations.get(&v_inv).copied();
        assert!(inv_loc.is_some());
        // v_inv must NOT share a register with any VReg live later in the loop body!
        for other in [v_a, v_b, v_c, v_d, v_e, v_cond] {
            let other_loc = res.locations.get(&other).copied();
            assert_ne!(
                inv_loc, other_loc,
                "loop-carried v_inv collided with {other:?} at {inv_loc:?}"
            );
        }
    }
}
