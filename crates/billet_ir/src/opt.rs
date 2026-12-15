use crate::verify::{verify_ir, VerifyError};
use crate::{IrBinOp, IrFunc, IrInst, IrOp, IrUnaryOp, OptLevel, Terminator, VReg, VerifiedIr};
use std::collections::{HashMap, HashSet};

pub fn optimize(verified: VerifiedIr, level: OptLevel) -> Result<VerifiedIr, VerifyError> {
    if level == OptLevel::O0 {
        return Ok(verified);
    }
    let mut module = verified.into_inner();
    for func in &mut module.funcs {
        opt_func(func);
    }
    verify_ir(module)
}

fn opt_func(func: &mut IrFunc) {
    // Pass 1: Per-basic-block constant folding & algebraic simplification (reset at EVERY BB entry!)
    for bb in &mut func.blocks {
        let mut consts: HashMap<VReg, i64> = HashMap::new();
        let mut copies: HashMap<VReg, VReg> = HashMap::new();

        for inst in &mut bb.insts {
            rewrite_inst_uses(inst, &copies, &mut func.call_args);

            match inst.op {
                IrOp::ConstInt(c) => {
                    if let Some(d) = inst.dst {
                        consts.insert(d, c);
                    }
                }
                IrOp::Copy(src) => {
                    if let Some(d) = inst.dst {
                        if let Some(&c) = consts.get(&src) {
                            inst.op = IrOp::ConstInt(c);
                            consts.insert(d, c);
                        } else {
                            copies.insert(d, src);
                        }
                    }
                }
                IrOp::Unary {
                    op,
                    src,
                    width,
                    signed,
                } => {
                    if let (Some(d), Some(&c)) = (inst.dst, consts.get(&src)) {
                        let folded = match op {
                            IrUnaryOp::Neg => {
                                Some(normalize_int_width(c.wrapping_neg(), width, signed))
                            }
                            IrUnaryOp::Not => Some(i64::from(c == 0)),
                            IrUnaryOp::BitNot => Some(normalize_int_width(!c, width, signed)),
                            IrUnaryOp::F32Neg => Some(c ^ 0x8000_0000_i64),
                            IrUnaryOp::F64Neg => Some(c ^ i64::MIN),
                        };
                        if let Some(val) = folded {
                            inst.op = IrOp::ConstInt(val);
                            consts.insert(d, val);
                        }
                    }
                }
                IrOp::Cast {
                    src,
                    from_width,
                    from_signed,
                    to_width,
                    to_signed,
                } => {
                    if let (Some(d), Some(&c)) = (inst.dst, consts.get(&src)) {
                        let src_norm = normalize_int_width(c, from_width, from_signed);
                        let folded = normalize_int_width(src_norm, to_width, to_signed);
                        inst.op = IrOp::ConstInt(folded);
                        consts.insert(d, folded);
                    }
                }
                IrOp::BinOp {
                    op,
                    lhs,
                    rhs,
                    width,
                } => {
                    let lc = consts.get(&lhs).copied();
                    let rc = consts.get(&rhs).copied();
                    if let (Some(a), Some(b)) = (lc, rc) {
                        if let Some(folded) = fold_binop(op, a, b, width) {
                            inst.op = IrOp::ConstInt(folded);
                            if let Some(d) = inst.dst {
                                consts.insert(d, folded);
                            }
                        }
                    } else if let Some(b) = rc {
                        // Algebraic identity simplifications (64-bit integer only so narrow widths preserve normalization)
                        if width == 8 {
                            match (op, b) {
                                (
                                    IrBinOp::Add | IrBinOp::Sub | IrBinOp::BitOr | IrBinOp::BitXor,
                                    0,
                                )
                                | (IrBinOp::Mul, 1) => {
                                    inst.op = IrOp::Copy(lhs);
                                    if let Some(d) = inst.dst {
                                        copies.insert(d, lhs);
                                    }
                                }
                                (IrBinOp::Mul | IrBinOp::BitAnd, 0) => {
                                    inst.op = IrOp::ConstInt(0);
                                    if let Some(d) = inst.dst {
                                        consts.insert(d, 0);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        rewrite_term_uses(&mut bb.term, &copies);
    }

    // Pass 2: Function-wide Dead Code Elimination respecting `has_side_effects()`.
    let mut used: HashSet<VReg> = HashSet::new();
    for bb in &func.blocks {
        collect_term_uses(&bb.term, &mut used);
        for inst in &bb.insts {
            if inst.has_side_effects() {
                collect_inst_uses(inst, &func.call_args, &mut used);
            }
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for bb in &func.blocks {
            for inst in &bb.insts {
                if let Some(d) = inst.dst {
                    if used.contains(&d) {
                        let before = used.len();
                        collect_inst_uses(inst, &func.call_args, &mut used);
                        if used.len() > before {
                            changed = true;
                        }
                    }
                }
            }
        }
    }
    for bb in &mut func.blocks {
        bb.insts
            .retain(|inst| inst.has_side_effects() || inst.dst.is_some_and(|d| used.contains(&d)));
    }
}

fn normalize_int_width(val: i64, width: u8, signed: bool) -> i64 {
    let bits = u64::from_ne_bytes(val.to_ne_bytes());
    let b = bits.to_ne_bytes();
    match (width, signed) {
        (1, false) => i64::from(b[0]),
        (1, true) => i64::from(i8::from_ne_bytes([b[0]])),
        (2, false) => i64::from(u16::from_ne_bytes([b[0], b[1]])),
        (2, true) => i64::from(i16::from_ne_bytes([b[0], b[1]])),
        (4, false) => i64::from(u32::from_ne_bytes([b[0], b[1], b[2], b[3]])),
        (4, true) => i64::from(i32::from_ne_bytes([b[0], b[1], b[2], b[3]])),
        _ => val,
    }
}

fn signed_min_for_width(width: u8) -> i64 {
    match width {
        1 => i64::from(i8::MIN),
        2 => i64::from(i16::MIN),
        4 => i64::from(i32::MIN),
        _ => i64::MIN,
    }
}

fn fold_binop(op: IrBinOp, a: i64, b: i64, width: u8) -> Option<i64> {
    let bit_width = u32::from(width).saturating_mul(8);
    let smin = signed_min_for_width(width);
    let a_s = normalize_int_width(a, width, true);
    let b_s = normalize_int_width(b, width, true);
    let a_u = normalize_int_width(a, width, false);
    let b_u = normalize_int_width(b, width, false);
    match op {
        IrBinOp::Add => Some(normalize_int_width(a.wrapping_add(b), width, false)),
        IrBinOp::Sub => Some(normalize_int_width(a.wrapping_sub(b), width, false)),
        IrBinOp::Mul => Some(normalize_int_width(a.wrapping_mul(b), width, false)),
        IrBinOp::SDiv => {
            if b_s == 0 || (a_s == smin && b_s == -1) || (a_s == i64::MIN && b_s == -1) {
                None
            } else {
                Some(normalize_int_width(a_s / b_s, width, true))
            }
        }
        IrBinOp::SMod => {
            if b_s == 0 || (a_s == smin && b_s == -1) || (a_s == i64::MIN && b_s == -1) {
                None
            } else {
                Some(normalize_int_width(a_s % b_s, width, true))
            }
        }
        IrBinOp::UDiv => {
            if b_u == 0 {
                None
            } else {
                let ua = u64::from_ne_bytes(a_u.to_ne_bytes());
                let ub = u64::from_ne_bytes(b_u.to_ne_bytes());
                Some(normalize_int_width(
                    i64::from_ne_bytes((ua / ub).to_ne_bytes()),
                    width,
                    false,
                ))
            }
        }
        IrBinOp::UMod => {
            if b_u == 0 {
                None
            } else {
                let ua = u64::from_ne_bytes(a_u.to_ne_bytes());
                let ub = u64::from_ne_bytes(b_u.to_ne_bytes());
                Some(normalize_int_width(
                    i64::from_ne_bytes((ua % ub).to_ne_bytes()),
                    width,
                    false,
                ))
            }
        }
        IrBinOp::BitAnd => Some(normalize_int_width(a & b, width, false)),
        IrBinOp::BitOr => Some(normalize_int_width(a | b, width, false)),
        IrBinOp::BitXor => Some(normalize_int_width(a ^ b, width, false)),
        IrBinOp::Shl => {
            let sh = u32::try_from(b_u).ok().filter(|&s| s < bit_width)?;
            Some(normalize_int_width(a.wrapping_shl(sh), width, false))
        }
        IrBinOp::LShr => {
            let sh = u32::try_from(b_u).ok().filter(|&s| s < bit_width)?;
            let ua = u64::from_ne_bytes(a_u.to_ne_bytes());
            Some(normalize_int_width(
                i64::from_ne_bytes((ua >> sh).to_ne_bytes()),
                width,
                false,
            ))
        }
        IrBinOp::AShr => {
            let sh = u32::try_from(b_u).ok().filter(|&s| s < bit_width)?;
            Some(normalize_int_width(a_s >> sh, width, true))
        }
        IrBinOp::Eq => Some(i64::from(a_u == b_u)),
        IrBinOp::Ne => Some(i64::from(a_u != b_u)),
        IrBinOp::SLt => Some(i64::from(a_s < b_s)),
        IrBinOp::SLe => Some(i64::from(a_s <= b_s)),
        IrBinOp::SGt => Some(i64::from(a_s > b_s)),
        IrBinOp::SGe => Some(i64::from(a_s >= b_s)),
        IrBinOp::ULt => {
            let ua = u64::from_ne_bytes(a_u.to_ne_bytes());
            let ub = u64::from_ne_bytes(b_u.to_ne_bytes());
            Some(i64::from(ua < ub))
        }
        IrBinOp::ULe => {
            let ua = u64::from_ne_bytes(a_u.to_ne_bytes());
            let ub = u64::from_ne_bytes(b_u.to_ne_bytes());
            Some(i64::from(ua <= ub))
        }
        IrBinOp::UGt => {
            let ua = u64::from_ne_bytes(a_u.to_ne_bytes());
            let ub = u64::from_ne_bytes(b_u.to_ne_bytes());
            Some(i64::from(ua > ub))
        }
        IrBinOp::UGe => {
            let ua = u64::from_ne_bytes(a_u.to_ne_bytes());
            let ub = u64::from_ne_bytes(b_u.to_ne_bytes());
            Some(i64::from(ua >= ub))
        }
        IrBinOp::F32Add
        | IrBinOp::F32Sub
        | IrBinOp::F32Mul
        | IrBinOp::F32Div
        | IrBinOp::F32Eq
        | IrBinOp::F32Ne
        | IrBinOp::F32Lt
        | IrBinOp::F32Le
        | IrBinOp::F32Gt
        | IrBinOp::F32Ge
        | IrBinOp::F64Add
        | IrBinOp::F64Sub
        | IrBinOp::F64Mul
        | IrBinOp::F64Div
        | IrBinOp::F64Eq
        | IrBinOp::F64Ne
        | IrBinOp::F64Lt
        | IrBinOp::F64Le
        | IrBinOp::F64Gt
        | IrBinOp::F64Ge => None,
    }
}

fn resolve_copy(mut v: VReg, copies: &HashMap<VReg, VReg>) -> VReg {
    let mut visited = HashSet::new();
    while let Some(&next) = copies.get(&v) {
        if next == v || !visited.insert(v) {
            break;
        }
        v = next;
    }
    v
}

fn rewrite_inst_uses(inst: &mut IrInst, copies: &HashMap<VReg, VReg>, call_args: &mut [VReg]) {
    match &mut inst.op {
        IrOp::ConstInt(_) | IrOp::ConstRodata(_) | IrOp::StackAddr(_) => {}
        IrOp::Copy(v) => *v = resolve_copy(*v, copies),
        IrOp::Load { addr, .. } | IrOp::LoadVol { addr, .. } => {
            *addr = resolve_copy(*addr, copies);
        }
        IrOp::Store { addr, val, .. } | IrOp::StoreVol { addr, val, .. } => {
            *addr = resolve_copy(*addr, copies);
            *val = resolve_copy(*val, copies);
        }
        IrOp::Memcpy { dst, src, .. } => {
            *dst = resolve_copy(*dst, copies);
            *src = resolve_copy(*src, copies);
        }
        IrOp::Memzero { dst, .. } => {
            *dst = resolve_copy(*dst, copies);
        }
        IrOp::BinOp { lhs, rhs, .. } => {
            *lhs = resolve_copy(*lhs, copies);
            *rhs = resolve_copy(*rhs, copies);
        }
        IrOp::Unary { src, .. } | IrOp::Cast { src, .. } | IrOp::FloatCast { src, .. } => {
            *src = resolve_copy(*src, copies);
        }
        IrOp::BoundsCheck { idx, len } => {
            *idx = resolve_copy(*idx, copies);
            *len = resolve_copy(*len, copies);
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
            if let Ok(s) = usize::try_from(*args_start) {
                let l = usize::from(*args_len);
                if let Some(slice) = s.checked_add(l).and_then(|e| call_args.get_mut(s..e)) {
                    for a in slice {
                        *a = resolve_copy(*a, copies);
                    }
                }
            }
        }
    }
}

fn rewrite_term_uses(term: &mut Terminator, copies: &HashMap<VReg, VReg>) {
    match term {
        Terminator::Jump { args, .. } => {
            for a in args {
                *a = resolve_copy(*a, copies);
            }
        }
        Terminator::Branch {
            cond,
            then_args,
            else_args,
            ..
        } => {
            *cond = resolve_copy(*cond, copies);
            for a in then_args {
                *a = resolve_copy(*a, copies);
            }
            for a in else_args {
                *a = resolve_copy(*a, copies);
            }
        }
        Terminator::Ret(Some(v)) => {
            *v = resolve_copy(*v, copies);
        }
        Terminator::Ret(None) | Terminator::TrapAbort => {}
    }
}

fn collect_inst_uses(inst: &IrInst, call_args: &[VReg], out: &mut HashSet<VReg>) {
    match inst.op {
        IrOp::ConstInt(_) | IrOp::ConstRodata(_) | IrOp::StackAddr(_) => {}
        IrOp::Copy(v) => {
            out.insert(v);
        }
        IrOp::Load { addr, .. } | IrOp::LoadVol { addr, .. } => {
            out.insert(addr);
        }
        IrOp::Store { addr, val, .. } | IrOp::StoreVol { addr, val, .. } => {
            out.insert(addr);
            out.insert(val);
        }
        IrOp::Memcpy { dst, src, .. } => {
            out.insert(dst);
            out.insert(src);
        }
        IrOp::Memzero { dst, .. } => {
            out.insert(dst);
        }
        IrOp::BinOp { lhs, rhs, .. } => {
            out.insert(lhs);
            out.insert(rhs);
        }
        IrOp::Unary { src, .. } | IrOp::Cast { src, .. } | IrOp::FloatCast { src, .. } => {
            out.insert(src);
        }
        IrOp::BoundsCheck { idx, len } => {
            out.insert(idx);
            out.insert(len);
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
            if let Ok(s) = usize::try_from(args_start) {
                let l = usize::from(args_len);
                if let Some(slice) = s.checked_add(l).and_then(|e| call_args.get(s..e)) {
                    for &a in slice {
                        out.insert(a);
                    }
                }
            }
        }
    }
}

fn collect_term_uses(term: &Terminator, out: &mut HashSet<VReg>) {
    match term {
        Terminator::Jump { args, .. } => {
            for &a in args {
                out.insert(a);
            }
        }
        Terminator::Branch {
            cond,
            then_args,
            else_args,
            ..
        } => {
            out.insert(*cond);
            for &a in then_args {
                out.insert(a);
            }
            for &a in else_args {
                out.insert(a);
            }
        }
        Terminator::Ret(Some(v)) => {
            out.insert(*v);
        }
        Terminator::Ret(None) | Terminator::TrapAbort => {}
    }
}
