use crate::{BlockId, IrBlock, IrFunc, IrModule, IrOp, Terminator, VReg, VerifiedIr};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifyError {
    pub func: String,
    pub message: String,
}

pub fn verify_ir(module: IrModule) -> Result<VerifiedIr, VerifyError> {
    if module
        .entry_proc
        .is_some_and(|p| p.index() >= module.funcs.len())
    {
        return Err(VerifyError {
            func: "<module>".into(),
            message: "entry procedure out of range".into(),
        });
    }
    let mut ids = HashSet::new();
    for ext in &module.extern_funcs {
        if ext.id.index() < module.funcs.len() || !ids.insert(ext.id) {
            return Err(VerifyError {
                func: ext.name.clone(),
                message: "ambiguous extern procedure ID".into(),
            });
        }
    }
    for (idx, func) in module.funcs.iter().enumerate() {
        if func.id.index() != idx {
            return Err(VerifyError {
                func: func.name.clone(),
                message: "procedure ID does not match index".into(),
            });
        }
        verify_func(
            func,
            &module.funcs,
            &module.extern_funcs,
            module.rodata.len(),
        )?;
    }
    Ok(VerifiedIr(module))
}

/// Computes immediate dominators using the Cooper–Harvey–Kennedy iterative algorithm
/// over reachable blocks (indexed in `func.blocks`, entry = 0).
fn compute_dominators(
    num_blocks: usize,
    preds: &[Vec<usize>],
    rpo: &[usize],
    rpo_pos: &[usize],
) -> Vec<Option<usize>> {
    let mut idom: Vec<Option<usize>> = vec![None; num_blocks];
    if num_blocks == 0 || rpo.is_empty() {
        return idom;
    }
    if let Some(slot) = idom.get_mut(0) {
        *slot = Some(0);
    }

    let intersect = |mut b1: usize, mut b2: usize, idom: &[Option<usize>]| -> usize {
        while b1 != b2 {
            while rpo_pos.get(b1).copied().unwrap_or(usize::MAX)
                > rpo_pos.get(b2).copied().unwrap_or(usize::MAX)
            {
                let Some(next) = idom.get(b1).and_then(|&x| x) else {
                    return 0;
                };
                if next == b1 {
                    return 0;
                }
                b1 = next;
            }
            while rpo_pos.get(b2).copied().unwrap_or(usize::MAX)
                > rpo_pos.get(b1).copied().unwrap_or(usize::MAX)
            {
                let Some(next) = idom.get(b2).and_then(|&x| x) else {
                    return 0;
                };
                if next == b2 {
                    return 0;
                }
                b2 = next;
            }
        }
        b1
    };

    let mut changed = true;
    while changed {
        changed = false;
        for &b in rpo {
            if b == 0 {
                continue;
            }
            let Some(p_list) = preds.get(b) else {
                continue;
            };
            let mut new_idom: Option<usize> = None;
            for &p in p_list {
                if idom.get(p).and_then(|&x| x).is_some() {
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => intersect(p, cur, &idom),
                    });
                }
            }
            if new_idom.is_some() && idom.get(b).copied().flatten() != new_idom {
                if let Some(slot) = idom.get_mut(b) {
                    *slot = new_idom;
                }
                changed = true;
            }
        }
    }
    idom
}

fn dominates(dom: usize, mut node: usize, idom: &[Option<usize>]) -> bool {
    if dom == node {
        return true;
    }
    let mut steps = 0usize;
    while steps <= idom.len() {
        let Some(parent) = idom.get(node).and_then(|&x| x) else {
            return false;
        };
        if parent == dom {
            return true;
        }
        if parent == node {
            return false;
        }
        node = parent;
        steps += 1;
    }
    false
}

fn compute_rpo(num_blocks: usize, succs: &[Vec<usize>]) -> (Vec<usize>, Vec<usize>) {
    let mut visited = vec![false; num_blocks];
    let mut postorder = Vec::with_capacity(num_blocks);
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    if let Some(v) = visited.get_mut(0) {
        *v = true;
    }
    while let Some((b, next_idx)) = stack.pop() {
        let s_list = succs.get(b).map_or(&[][..], Vec::as_slice);
        if let Some(&target) = s_list.get(next_idx) {
            stack.push((b, next_idx + 1));
            if !visited.get(target).copied().unwrap_or(true) {
                if let Some(v) = visited.get_mut(target) {
                    *v = true;
                }
                stack.push((target, 0));
            }
        } else {
            postorder.push(b);
        }
    }
    postorder.reverse();
    let mut rpo_pos = vec![usize::MAX; num_blocks];
    for (pos, &b) in postorder.iter().enumerate() {
        if let Some(slot) = rpo_pos.get_mut(b) {
            *slot = pos;
        }
    }
    (postorder, rpo_pos)
}

fn verify_func(
    func: &IrFunc,
    all_funcs: &[IrFunc],
    extern_funcs: &[crate::IrExternFunc],
    rodata_count: usize,
) -> Result<(), VerifyError> {
    let err = |msg: String| VerifyError {
        func: func.name.clone(),
        message: msg,
    };
    if func.blocks.is_empty() {
        return Err(err("function has no basic blocks".into()));
    }

    if func
        .blocks
        .first()
        .is_some_and(|entry| !entry.params.is_empty())
    {
        return Err(err(
            "entry block cannot require incoming block arguments".into()
        ));
    }
    for (idx, slot) in func.slots.iter().enumerate() {
        if slot.id.index() != idx
            || slot.size == 0
            || !slot.align.is_power_of_two()
            || slot.align > 16
        {
            return Err(err(format!("invalid stack slot {idx}: {slot:?}")));
        }
    }
    let num_blocks = func.blocks.len();
    let mut block_idx_map: HashMap<BlockId, usize> = HashMap::with_capacity(num_blocks);
    let mut block_param_counts: HashMap<BlockId, usize> = HashMap::with_capacity(num_blocks);
    for (i, bb) in func.blocks.iter().enumerate() {
        if block_idx_map.insert(bb.id, i).is_some() {
            return Err(err(format!("duplicate basic block id {:?}", bb.id)));
        }
        block_param_counts.insert(bb.id, bb.params.len());
    }

    // Build CFG edges and dominator tree
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); num_blocks];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); num_blocks];
    for (i, bb) in func.blocks.iter().enumerate() {
        let targets: Vec<BlockId> = match &bb.term {
            Terminator::Jump { target, .. } => vec![*target],
            Terminator::Branch {
                then_bb, else_bb, ..
            } => vec![*then_bb, *else_bb],
            Terminator::Ret(_) | Terminator::TrapAbort => vec![],
        };
        for t in targets {
            let Some(&ti) = block_idx_map.get(&t) else {
                return Err(err(format!(
                    "terminator target block {:?} does not exist",
                    t
                )));
            };
            if let Some(s) = succs.get_mut(i) {
                s.push(ti);
            }
            if let Some(p) = preds.get_mut(ti) {
                p.push(i);
            }
        }
    }
    let (rpo, rpo_pos) = compute_rpo(num_blocks, &succs);
    let idom = compute_dominators(num_blocks, &preds, &rpo, &rpo_pos);

    // Record exact defining (block_idx, inst_pos) for every VReg:
    // Function params are defined at (0, 0); block params at (bi, 0); insts at (bi, idx + 1).
    let mut def_site: HashMap<VReg, (usize, usize)> = HashMap::new();
    let mut param_vregs: HashSet<VReg> = HashSet::new();
    for p in &func.params {
        if def_site.insert(p.vreg, (0, 0)).is_some() {
            return Err(err(format!("duplicate parameter vreg {:?}", p.vreg)));
        }
        param_vregs.insert(p.vreg);
    }
    for (bi, bb) in func.blocks.iter().enumerate() {
        for &bp in &bb.params {
            if def_site.insert(bp, (bi, 0)).is_some() {
                return Err(err(format!("duplicate block param vreg {:?}", bp)));
            }
        }
        for (ii, inst) in bb.insts.iter().enumerate() {
            if let Some(d) = inst.dst {
                if def_site.insert(d, (bi, ii + 1)).is_some() {
                    return Err(err(format!("duplicate SSA definition {:?}", d)));
                }
            }
        }
    }

    if def_site.keys().any(|r| r.raw() > func.next_vreg) {
        return Err(err(
            "register outside declared virtual register range".into()
        ));
    }
    let slot_count = func.slots.len();
    for (bi, bb) in func.blocks.iter().enumerate() {
        let is_reachable = rpo_pos.get(bi).copied().unwrap_or(usize::MAX) != usize::MAX;
        let check_use = |v: VReg, use_pos: usize| -> Result<(), VerifyError> {
            let Some(&(def_bb, def_pos)) = def_site.get(&v) else {
                return Err(err(format!("use of undefined vreg {:?}", v)));
            };
            if def_bb == bi {
                if def_pos >= use_pos && !param_vregs.contains(&v) {
                    return Err(err(format!(
                        "use-before-def of {:?} in bb{} (def@{def_pos}, use@{use_pos})",
                        v,
                        bb.id.raw()
                    )));
                }
            } else if is_reachable && !dominates(def_bb, bi, &idom) {
                return Err(err(format!(
                    "vreg {:?} defined in bb{} does not dominate use in bb{}",
                    v,
                    func.blocks.get(def_bb).map_or(0, |b| b.id.raw()),
                    bb.id.raw()
                )));
            }
            Ok(())
        };

        for (ii, inst) in bb.insts.iter().enumerate() {
            let use_pos = ii + 1;
            if let Some(rid) = inst.trap_loc {
                if rid.index() >= rodata_count {
                    return Err(err("trap_loc rodata id out of bounds".into()));
                }
            }
            verify_inst_dst_contract(inst.op, inst.dst, &err)?;
            match inst.op {
                IrOp::ConstInt(_) => {}
                IrOp::ConstRodata(rid) => {
                    if rid.index() >= rodata_count {
                        return Err(err("rodata id out of bounds".into()));
                    }
                }
                IrOp::Copy(v) => check_use(v, use_pos)?,
                IrOp::StackAddr(sid) => {
                    if sid.index() >= slot_count {
                        return Err(err("stack slot id out of bounds".into()));
                    }
                }
                IrOp::Load { addr, width, .. } | IrOp::LoadVol { addr, width, .. } => {
                    check_use(addr, use_pos)?;
                    if !matches!(width, 1 | 2 | 4 | 8) {
                        return Err(err(format!("invalid load width {width}")));
                    }
                }
                IrOp::Store { addr, val, width } | IrOp::StoreVol { addr, val, width } => {
                    check_use(addr, use_pos)?;
                    check_use(val, use_pos)?;
                    if !matches!(width, 1 | 2 | 4 | 8) {
                        return Err(err(format!("invalid store width {width}")));
                    }
                }
                IrOp::Memcpy { dst, src, size } => {
                    check_use(dst, use_pos)?;
                    check_use(src, use_pos)?;
                    if size == 0 {
                        return Err(err("0-byte Memcpy is forbidden".into()));
                    }
                }
                IrOp::Memzero { dst, size } => {
                    check_use(dst, use_pos)?;
                    if size == 0 {
                        return Err(err("0-byte Memzero is forbidden".into()));
                    }
                }
                IrOp::BinOp {
                    lhs, rhs, width, ..
                } => {
                    check_use(lhs, use_pos)?;
                    check_use(rhs, use_pos)?;
                    if !matches!(width, 1 | 2 | 4 | 8) {
                        return Err(err(format!("invalid binop width {width}")));
                    }
                }
                IrOp::Unary { src, width, .. } => {
                    check_use(src, use_pos)?;
                    if !matches!(width, 1 | 2 | 4 | 8) {
                        return Err(err(format!("invalid unary width {width}")));
                    }
                }
                IrOp::Cast {
                    src,
                    from_width,
                    to_width,
                    ..
                } => {
                    if !matches!(from_width, 1 | 2 | 4 | 8) || !matches!(to_width, 1 | 2 | 4 | 8) {
                        return Err(err(format!(
                            "invalid cast widths {from_width} -> {to_width}"
                        )));
                    }
                    check_use(src, use_pos)?;
                }
                IrOp::FloatCast { src, .. } => {
                    check_use(src, use_pos)?;
                }
                IrOp::BoundsCheck { idx, len } => {
                    check_use(idx, use_pos)?;
                    check_use(len, use_pos)?;
                }
                IrOp::Call {
                    proc_idx,
                    args_start,
                    args_len,
                } => {
                    let pidx = usize::try_from(proc_idx).unwrap_or(usize::MAX);
                    if let Some(callee) = all_funcs.get(pidx) {
                        if inst.dst.is_some() && callee.ret_mode == billet_sema::ty::PassMode::Void
                        {
                            return Err(err("void call cannot define a register".into()));
                        }
                        if usize::from(args_len) != callee.params.len() {
                            return Err(err(format!(
                                "call to `{}` arg count {} != param count {}",
                                callee.name,
                                args_len,
                                callee.params.len()
                            )));
                        }
                    } else if let Some(ext) = extern_funcs.iter().find(|e| e.id.index() == pidx) {
                        if inst.dst.is_some() && ext.ret_mode == billet_sema::ty::PassMode::Void {
                            return Err(err("void extern call cannot define a register".into()));
                        }
                        if usize::from(args_len) != ext.param_modes.len() {
                            return Err(err(format!(
                                "extern call to `{}` arg count {} != param count {}",
                                ext.name,
                                args_len,
                                ext.param_modes.len()
                            )));
                        }
                    } else {
                        return Err(err(format!("call target proc {proc_idx} out of bounds")));
                    }
                    check_args(func, args_start, args_len, |v| check_use(v, use_pos), &err)?;
                }
                IrOp::SysCall {
                    kind,
                    args_start,
                    args_len,
                } => {
                    use crate::SysCallKind as Sys;
                    if inst.dst.is_some()
                        && matches!(
                            kind,
                            Sys::MemZeroDyn
                                | Sys::OsExit
                                | Sys::IoWriteNewline { .. }
                                | Sys::IoWriteBytes { .. }
                                | Sys::IoWriteBool { .. }
                                | Sys::IoWriteFloat { .. }
                                | Sys::IoWriteInt { .. }
                        )
                    {
                        return Err(err(format!(
                            "void syscall {kind:?} cannot define a register"
                        )));
                    }
                    let expected = expected_syscall_arity(kind);
                    if usize::from(args_len) != expected {
                        return Err(err(format!(
                            "syscall {kind:?} expects {expected} args, got {args_len}"
                        )));
                    }
                    check_args(func, args_start, args_len, |v| check_use(v, use_pos), &err)?;
                }
            }
        }

        let term_pos = bb.insts.len() + 1;
        verify_term(
            bb,
            func.ret_mode,
            &block_param_counts,
            |v| check_use(v, term_pos),
            &err,
        )?;
    }

    Ok(())
}

fn check_args(
    func: &IrFunc,
    start: u32,
    len: u16,
    check_vreg: impl Fn(VReg) -> Result<(), VerifyError>,
    err: &impl Fn(String) -> VerifyError,
) -> Result<(), VerifyError> {
    let s = usize::try_from(start).unwrap_or(usize::MAX);
    let l = usize::from(len);
    let Some(end) = s.checked_add(l) else {
        return Err(err("call_args range overflow".into()));
    };
    let Some(slice) = func.call_args.get(s..end) else {
        return Err(err("call_args range out of bounds".into()));
    };
    for &arg in slice {
        check_vreg(arg)?;
    }
    Ok(())
}

fn verify_inst_dst_contract(
    op: IrOp,
    dst: Option<VReg>,
    err: &impl Fn(String) -> VerifyError,
) -> Result<(), VerifyError> {
    match op {
        IrOp::ConstInt(_)
        | IrOp::ConstRodata(_)
        | IrOp::Copy(_)
        | IrOp::StackAddr(_)
        | IrOp::Load { .. }
        | IrOp::LoadVol { .. }
        | IrOp::BinOp { .. }
        | IrOp::Unary { .. }
        | IrOp::Cast { .. }
        | IrOp::FloatCast { .. } => {
            if dst.is_none() {
                return Err(err(format!(
                    "value-producing op {op:?} requires `dst: Some(_)`"
                )));
            }
        }
        IrOp::Store { .. }
        | IrOp::StoreVol { .. }
        | IrOp::Memcpy { .. }
        | IrOp::Memzero { .. }
        | IrOp::BoundsCheck { .. } => {
            if dst.is_some() {
                return Err(err(format!("side-effect op {op:?} forbids `dst: Some(_)`")));
            }
        }
        IrOp::Call { .. } | IrOp::SysCall { .. } => {}
    }
    Ok(())
}

pub(crate) const fn expected_syscall_arity(kind: crate::SysCallKind) -> usize {
    use crate::SysCallKind;
    match kind {
        SysCallKind::IoWriteNewline { .. } | SysCallKind::OsArgsCount => 0,
        SysCallKind::IoWriteInt { .. }
        | SysCallKind::IoWriteFloat { .. }
        | SysCallKind::IoWriteBool { .. }
        | SysCallKind::OsExit
        | SysCallKind::FsClose => 1,
        SysCallKind::IoWriteBytes { .. }
        | SysCallKind::IoRead
        | SysCallKind::MemZeroDyn
        | SysCallKind::FsExists
        | SysCallKind::FsRemove
        | SysCallKind::FsMkdir => 2,
        SysCallKind::FsOpenRead
        | SysCallKind::FsOpenWrite
        | SysCallKind::OsEnv
        | SysCallKind::OsCwd => 3,
        SysCallKind::MemCopyDyn
        | SysCallKind::MemEqDyn
        | SysCallKind::FsRead
        | SysCallKind::FsWrite
        | SysCallKind::OsArg => 4,
    }
}

fn verify_term(
    bb: &IrBlock,
    ret_mode: billet_sema::ty::PassMode,
    block_param_counts: &HashMap<BlockId, usize>,
    check_vreg: impl Fn(VReg) -> Result<(), VerifyError>,
    err: &impl Fn(String) -> VerifyError,
) -> Result<(), VerifyError> {
    match &bb.term {
        Terminator::Jump { target, args } => {
            let Some(&expected) = block_param_counts.get(target) else {
                return Err(err("jump target block does not exist".into()));
            };
            if args.len() != expected {
                return Err(err(format!(
                    "jump arg count {} != target param count {}",
                    args.len(),
                    expected
                )));
            }
            for &a in args {
                check_vreg(a)?;
            }
        }
        Terminator::Branch {
            cond,
            then_bb,
            then_args,
            else_bb,
            else_args,
        } => {
            check_vreg(*cond)?;
            for (t, args) in [(then_bb, then_args), (else_bb, else_args)] {
                let Some(&expected) = block_param_counts.get(t) else {
                    return Err(err("branch target block does not exist".into()));
                };
                if args.len() != expected {
                    return Err(err(format!(
                        "branch arg count {} != target param count {}",
                        args.len(),
                        expected
                    )));
                }
                for &a in args {
                    check_vreg(a)?;
                }
            }
        }
        Terminator::Ret(vopt) => match (ret_mode, *vopt) {
            (
                billet_sema::ty::PassMode::DirectReg { .. }
                | billet_sema::ty::PassMode::IndirectPtr { .. },
                Some(v),
            ) => {
                check_vreg(v)?;
            }
            (billet_sema::ty::PassMode::DirectReg { .. }, None) => {
                return Err(err(
                    "DirectReg function returned `Ret(None)` without a value".into(),
                ));
            }
            (billet_sema::ty::PassMode::IndirectPtr { .. }, None) => {
                return Err(err(
                    "IndirectPtr function returned `Ret(None)` without sret pointer".into(),
                ));
            }
            (billet_sema::ty::PassMode::Void, None) => {}
            (billet_sema::ty::PassMode::Void, Some(_)) => {
                return Err(err("Void function returned `Ret(Some(_))`".into()));
            }
        },
        Terminator::TrapAbort => {}
    }
    Ok(())
}
