use crate::{BlockId, IrBlock, IrFunc, IrModule, IrOp, Terminator, VReg, VerifiedIr};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifyError {
    pub func: String,
    pub message: String,
}

pub fn verify_ir(module: IrModule) -> Result<VerifiedIr, VerifyError> {
    let func_count = module.funcs.len();
    for func in &module.funcs {
        verify_func(func, func_count, module.rodata.len())?;
    }
    Ok(VerifiedIr(module))
}

fn verify_func(func: &IrFunc, func_count: usize, rodata_count: usize) -> Result<(), VerifyError> {
    let err = |msg: String| VerifyError {
        func: func.name.clone(),
        message: msg,
    };
    if func.blocks.is_empty() {
        return Err(err("function has no basic blocks".into()));
    }

    let mut block_param_counts: HashMap<BlockId, usize> = HashMap::new();
    for bb in &func.blocks {
        block_param_counts.insert(bb.id, bb.params.len());
    }

    // Collect all defined vregs across function to validate def-before-use within each block
    // and ensure no undefined vregs exist.
    let mut global_defs: HashSet<VReg> = HashSet::new();
    for p in &func.params {
        if !global_defs.insert(p.vreg) {
            return Err(err(format!("duplicate parameter vreg {:?}", p.vreg)));
        }
    }
    for bb in &func.blocks {
        for &bp in &bb.params {
            if !global_defs.insert(bp) {
                return Err(err(format!("duplicate block param vreg {:?}", bp)));
            }
        }
        for inst in &bb.insts {
            if let Some(d) = inst.dst {
                if !global_defs.insert(d) {
                    return Err(err(format!("duplicate SSA definition {:?}", d)));
                }
            }
        }
    }

    let slot_count = func.slots.len();
    let check_vreg = |v: VReg| -> Result<(), VerifyError> {
        if !global_defs.contains(&v) {
            return Err(err(format!("use of undefined vreg {:?}", v)));
        }
        Ok(())
    };

    for bb in &func.blocks {
        for inst in &bb.insts {
            match inst.op {
                IrOp::ConstInt(_) => {}
                IrOp::ConstRodata(rid) => {
                    if rid.index() >= rodata_count {
                        return Err(err("rodata id out of bounds".into()));
                    }
                }
                IrOp::Copy(v) => check_vreg(v)?,
                IrOp::StackAddr(sid) => {
                    if sid.index() >= slot_count {
                        return Err(err("stack slot id out of bounds".into()));
                    }
                }
                IrOp::Load { addr, width, .. } | IrOp::LoadVol { addr, width, .. } => {
                    check_vreg(addr)?;
                    if !matches!(width, 1 | 2 | 4 | 8) {
                        return Err(err(format!("invalid load width {width}")));
                    }
                }
                IrOp::Store { addr, val, width } | IrOp::StoreVol { addr, val, width } => {
                    check_vreg(addr)?;
                    check_vreg(val)?;
                    if !matches!(width, 1 | 2 | 4 | 8) {
                        return Err(err(format!("invalid store width {width}")));
                    }
                }
                IrOp::Memcpy { dst, src, size } => {
                    check_vreg(dst)?;
                    check_vreg(src)?;
                    if size == 0 {
                        return Err(err("0-byte Memcpy is forbidden".into()));
                    }
                }
                IrOp::Memzero { dst, size } => {
                    check_vreg(dst)?;
                    if size == 0 {
                        return Err(err("0-byte Memzero is forbidden".into()));
                    }
                }
                IrOp::BinOp {
                    lhs, rhs, width, ..
                } => {
                    check_vreg(lhs)?;
                    check_vreg(rhs)?;
                    if !matches!(width, 1 | 2 | 4 | 8) {
                        return Err(err(format!("invalid binop width {width}")));
                    }
                }
                IrOp::Unary { src, .. } | IrOp::Cast { src, .. } | IrOp::FloatCast { src, .. } => {
                    check_vreg(src)?;
                }
                IrOp::BoundsCheck { idx, len } => {
                    check_vreg(idx)?;
                    check_vreg(len)?;
                }
                IrOp::Call {
                    proc_idx,
                    args_start,
                    args_len,
                } => {
                    let pidx = usize::try_from(proc_idx).unwrap_or(usize::MAX);
                    if pidx >= func_count {
                        return Err(err(format!("call target proc {proc_idx} out of bounds")));
                    }
                    check_args(func, args_start, args_len, &check_vreg, &err)?;
                }
                IrOp::SysCall {
                    args_start,
                    args_len,
                    ..
                } => {
                    check_args(func, args_start, args_len, &check_vreg, &err)?;
                }
            }
        }

        verify_term(bb, &block_param_counts, &check_vreg, &err)?;
    }

    Ok(())
}

fn check_args(
    func: &IrFunc,
    start: u32,
    len: u16,
    check_vreg: &impl Fn(VReg) -> Result<(), VerifyError>,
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

fn verify_term(
    bb: &IrBlock,
    block_param_counts: &HashMap<BlockId, usize>,
    check_vreg: &impl Fn(VReg) -> Result<(), VerifyError>,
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
        Terminator::Ret(vopt) => {
            if let Some(v) = *vopt {
                check_vreg(v)?;
            }
        }
        Terminator::TrapAbort => {}
    }
    Ok(())
}
