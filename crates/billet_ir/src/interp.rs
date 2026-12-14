//! Strict reference interpreter for `VerifiedIr`.
//! Enforces per-slot bounds, read-only `.rdata`, use-after-return detection,
//! exact narrow-integer widths, IEEE-754 float semantics, and descriptive traps.

use crate::{
    BlockId, FloatCastKind, IrBinOp, IrFunc, IrModule, IrOp, IrUnaryOp, RodataId, SysCallKind,
    Terminator, VReg, VerifiedIr,
};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterpOutcome {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InterpError {
    MissingEntry,
    StepLimitExceeded,
    StackOverflow,
    InvalidPointer(u64),
    RodataWrite(u64),
    UseAfterReturn(u64),
    OutOfBounds { addr: u64, size: usize },
    UninitRead { addr: u64, size: usize },
    PointerLeak(u64),
    Internal(String),
}

struct Alloc {
    bytes: Vec<u8>,
    init: Vec<bool>,
    readonly: bool,
    freed: bool,
}

enum StepResult {
    Returned(Option<i64>),
    Exited(i32),
}

struct Machine<'a> {
    module: &'a IrModule,
    allocs: Vec<Alloc>, // index 0 unused (null); 1..=rodata.len() are rodata; rest are stack slots
    rodata_base_id: usize,
    stdout: String,
    stderr: String,
    steps: usize,
    max_steps: usize,
    call_depth: usize,
}

pub fn interpret(verified: &VerifiedIr) -> Result<InterpOutcome, InterpError> {
    interpret_with_limit(verified, 2_000_000)
}

pub fn interpret_with_limit(
    verified: &VerifiedIr,
    max_steps: usize,
) -> Result<InterpOutcome, InterpError> {
    let module = verified.module();
    let entry_id = module.entry_proc.ok_or(InterpError::MissingEntry)?;
    let entry_idx = entry_id.index();
    if entry_idx >= module.funcs.len() {
        return Err(InterpError::MissingEntry);
    }

    let mut allocs = Vec::with_capacity(1 + module.rodata.len() + 64);
    allocs.push(Alloc {
        bytes: Vec::new(),
        init: Vec::new(),
        readonly: true,
        freed: true,
    });
    for blob in &module.rodata {
        allocs.push(Alloc {
            bytes: blob.clone(),
            init: vec![true; blob.len()],
            readonly: true,
            freed: false,
        });
    }

    let mut m = Machine {
        module,
        allocs,
        rodata_base_id: 1,
        stdout: String::new(),
        stderr: String::new(),
        steps: 0,
        max_steps,
        call_depth: 0,
    };

    let exit_code = match m.exec_func(entry_idx, &[])? {
        StepResult::Exited(code) => code,
        StepResult::Returned(Some(v)) => i32::try_from(v & 0xFF).unwrap_or(0),
        StepResult::Returned(None) => 0,
    };

    Ok(InterpOutcome {
        exit_code,
        stdout: m.stdout,
        stderr: m.stderr,
    })
}

fn make_ptr(alloc_id: usize, offset: usize) -> u64 {
    let hi = u64::try_from(alloc_id).unwrap_or(0) << 32;
    let lo = u64::try_from(offset).unwrap_or(0) & 0xFFFF_FFFF;
    hi | lo
}

fn split_ptr(ptr: u64) -> (usize, usize) {
    let hi = usize::try_from(ptr >> 32).unwrap_or(0);
    let lo = usize::try_from(ptr & 0xFFFF_FFFF).unwrap_or(0);
    (hi, lo)
}

fn normalize_int(val: i64, width: u8, signed: bool) -> i64 {
    let b = val.to_le_bytes();
    match (width, signed) {
        (1, false) => i64::from(b[0]),
        (1, true) => i64::from(i8::from_le_bytes([b[0]])),
        (2, false) => i64::from(u16::from_le_bytes([b[0], b[1]])),
        (2, true) => i64::from(i16::from_le_bytes([b[0], b[1]])),
        (4, false) => i64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        (4, true) => i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        _ => val,
    }
}

fn signed_min(width: u8) -> i64 {
    match width {
        1 => i64::from(i8::MIN),
        2 => i64::from(i16::MIN),
        4 => i64::from(i32::MIN),
        _ => i64::MIN,
    }
}

/// Formats `f64` identically to the x86-64 `__billet_write_float` runtime helper.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn format_billet_float(v: f64) -> String {
    if v.is_nan() {
        return "NaN".to_owned();
    }
    if v.is_infinite() {
        return if v.is_sign_negative() {
            "-Inf".to_owned()
        } else {
            "Inf".to_owned()
        };
    }
    let mut out = String::new();
    let mut x = v;
    if x.is_sign_negative() {
        out.push('-');
        x = -x;
    }
    if x == 0.0 {
        out.push_str("0.0");
        return out;
    }
    // Scientific notation for very large (>= 1e12) or very small (< 1e-4) magnitudes
    if !(1e-4..1e12).contains(&x) {
        let mut exp: i32 = 0;
        let mut scaled = x;
        while scaled >= 10.0 {
            scaled /= 10.0;
            exp += 1;
        }
        while scaled < 1.0 {
            scaled *= 10.0;
            exp -= 1;
        }
        let rounded = (scaled * 1_000_000.0 + 0.5).floor();
        let mut mant = u64::try_from(rounded as u128).unwrap_or(0);
        if mant >= 10_000_000 {
            mant /= 10;
            exp += 1;
        }
        let int_part = mant / 1_000_000;
        let frac = mant % 1_000_000;
        let _ = write!(out, "{int_part}.");
        let mut frac_str = format!("{frac:06}");
        while frac_str.len() > 1 && frac_str.ends_with('0') {
            frac_str.pop();
        }
        out.push_str(&frac_str);
        if exp >= 0 {
            let _ = write!(out, "e+{exp}");
        } else {
            let _ = write!(out, "e{exp}");
        }
        return out;
    }

    let total = (x * 1_000_000.0 + 0.5).floor();
    let scaled = u64::try_from(total as u128).unwrap_or(0);
    let int_part = scaled / 1_000_000;
    let frac = scaled % 1_000_000;
    let _ = write!(out, "{int_part}.");
    let mut frac_str = format!("{frac:06}");
    while frac_str.len() > 1 && frac_str.ends_with('0') {
        frac_str.pop();
    }
    out.push_str(&frac_str);
    out
}

impl<'a> Machine<'a> {
    fn alloc_stack(&mut self, size: u64) -> Result<usize, InterpError> {
        let sz = usize::try_from(size.max(1))
            .map_err(|_| InterpError::Internal("slot overflow".into()))?;
        let id = self.allocs.len();
        self.allocs.push(Alloc {
            bytes: vec![0xAAu8; sz],
            init: vec![false; sz],
            readonly: false,
            freed: false,
        });
        Ok(id)
    }

    fn read_bytes(&self, ptr: u64, len: usize) -> Result<Vec<u8>, InterpError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let (id, off) = split_ptr(ptr);
        let Some(alloc) = self.allocs.get(id) else {
            return Err(InterpError::InvalidPointer(ptr));
        };
        if id == 0 {
            return Err(InterpError::InvalidPointer(ptr));
        }
        if alloc.freed {
            return Err(InterpError::UseAfterReturn(ptr));
        }
        let end = off.checked_add(len).ok_or(InterpError::OutOfBounds {
            addr: ptr,
            size: len,
        })?;
        let init_slice = alloc.init.get(off..end).ok_or(InterpError::OutOfBounds {
            addr: ptr,
            size: len,
        })?;
        if init_slice.iter().any(|&b| !b) {
            return Err(InterpError::UninitRead {
                addr: ptr,
                size: len,
            });
        }
        let slice = alloc.bytes.get(off..end).ok_or(InterpError::OutOfBounds {
            addr: ptr,
            size: len,
        })?;
        Ok(slice.to_vec())
    }

    fn write_bytes(&mut self, ptr: u64, data: &[u8]) -> Result<(), InterpError> {
        if data.is_empty() {
            return Ok(());
        }
        let (id, off) = split_ptr(ptr);
        let Some(alloc) = self.allocs.get_mut(id) else {
            return Err(InterpError::InvalidPointer(ptr));
        };
        if id == 0 {
            return Err(InterpError::InvalidPointer(ptr));
        }
        if alloc.freed {
            return Err(InterpError::UseAfterReturn(ptr));
        }
        if alloc.readonly {
            return Err(InterpError::RodataWrite(ptr));
        }
        let end = off
            .checked_add(data.len())
            .ok_or(InterpError::OutOfBounds {
                addr: ptr,
                size: data.len(),
            })?;
        let dst = alloc
            .bytes
            .get_mut(off..end)
            .ok_or(InterpError::OutOfBounds {
                addr: ptr,
                size: data.len(),
            })?;
        dst.copy_from_slice(data);
        if let Some(init_dst) = alloc.init.get_mut(off..end) {
            init_dst.fill(true);
        }
        Ok(())
    }

    /// Copies bytes and per-byte `init` poison flags (preserving uninit padding without false
    /// positives while keeping uninitialized fields poisoned until loaded).
    fn copy_bytes_preserve_init(
        &mut self,
        src_ptr: u64,
        dst_ptr: u64,
        len: usize,
    ) -> Result<(), InterpError> {
        if len == 0 {
            return Ok(());
        }
        let (sid, soff) = split_ptr(src_ptr);
        let Some(salloc) = self.allocs.get(sid) else {
            return Err(InterpError::InvalidPointer(src_ptr));
        };
        if sid == 0 {
            return Err(InterpError::InvalidPointer(src_ptr));
        }
        if salloc.freed {
            return Err(InterpError::UseAfterReturn(src_ptr));
        }
        let send = soff.checked_add(len).ok_or(InterpError::OutOfBounds {
            addr: src_ptr,
            size: len,
        })?;
        let data = salloc
            .bytes
            .get(soff..send)
            .ok_or(InterpError::OutOfBounds {
                addr: src_ptr,
                size: len,
            })?
            .to_vec();
        let init_flags = salloc
            .init
            .get(soff..send)
            .ok_or(InterpError::OutOfBounds {
                addr: src_ptr,
                size: len,
            })?
            .to_vec();

        let (did, doff) = split_ptr(dst_ptr);
        let Some(dalloc) = self.allocs.get_mut(did) else {
            return Err(InterpError::InvalidPointer(dst_ptr));
        };
        if did == 0 {
            return Err(InterpError::InvalidPointer(dst_ptr));
        }
        if dalloc.freed {
            return Err(InterpError::UseAfterReturn(dst_ptr));
        }
        if dalloc.readonly {
            return Err(InterpError::RodataWrite(dst_ptr));
        }
        let dend = doff.checked_add(len).ok_or(InterpError::OutOfBounds {
            addr: dst_ptr,
            size: len,
        })?;
        let dst_bytes = dalloc
            .bytes
            .get_mut(doff..dend)
            .ok_or(InterpError::OutOfBounds {
                addr: dst_ptr,
                size: len,
            })?;
        dst_bytes.copy_from_slice(&data);
        if let Some(dst_init) = dalloc.init.get_mut(doff..dend) {
            dst_init.copy_from_slice(&init_flags);
        }
        Ok(())
    }

    fn emit_trap(&mut self, loc: Option<RodataId>, reason: &str) -> StepResult {
        if let Some(rid) = loc {
            if let Some(blob) = self.module.rodata.get(rid.index()) {
                let loc_str = String::from_utf8_lossy(blob);
                let _ = writeln!(self.stderr, "billet runtime trap at {loc_str}: {reason}");
                return StepResult::Exited(101);
            }
        }
        let _ = writeln!(self.stderr, "billet runtime trap: {reason}");
        StepResult::Exited(101)
    }

    fn exec_func(&mut self, func_idx: usize, args: &[i64]) -> Result<StepResult, InterpError> {
        self.call_depth += 1;
        if self.call_depth > 256 {
            return Err(InterpError::StackOverflow);
        }
        let func: &'a IrFunc = self
            .module
            .funcs
            .get(func_idx)
            .ok_or_else(|| InterpError::Internal(format!("invalid func_idx {func_idx}")))?;

        let mut slot_ids = Vec::with_capacity(func.slots.len());
        for s in &func.slots {
            slot_ids.push(self.alloc_stack(s.size)?);
        }

        let mut regs: HashMap<VReg, i64> = HashMap::new();
        let mut ptr_vregs: HashSet<VReg> = HashSet::new();
        for (p, &val) in func.params.iter().zip(args.iter()) {
            regs.insert(p.vreg, val);
        }

        let mut bb_idx_map: HashMap<BlockId, usize> = HashMap::with_capacity(func.blocks.len());
        for (i, bb) in func.blocks.iter().enumerate() {
            bb_idx_map.insert(bb.id, i);
        }

        let mut cur_bb = 0usize;
        let result = loop {
            let Some(bb) = func.blocks.get(cur_bb) else {
                break Err(InterpError::Internal("invalid basic block".into()));
            };
            let mut early_exit: Option<StepResult> = None;

            for inst in &bb.insts {
                self.steps += 1;
                if self.steps > self.max_steps {
                    for &sid in &slot_ids {
                        if let Some(a) = self.allocs.get_mut(sid) {
                            a.freed = true;
                        }
                    }
                    self.call_depth -= 1;
                    return Err(InterpError::StepLimitExceeded);
                }

                let get = |r: &HashMap<VReg, i64>, v: VReg| -> Result<i64, InterpError> {
                    r.get(&v)
                        .copied()
                        .ok_or_else(|| InterpError::Internal(format!("undef vreg {v:?}")))
                };

                let val_opt: Option<i64> = match inst.op {
                    IrOp::ConstInt(c) => Some(c),
                    IrOp::ConstRodata(rid) => Some(i64::from_ne_bytes(
                        make_ptr(self.rodata_base_id + rid.index(), 0).to_ne_bytes(),
                    )),
                    IrOp::Copy(v) => Some(get(&regs, v)?),
                    IrOp::StackAddr(sid) => {
                        let aid = slot_ids
                            .get(sid.index())
                            .copied()
                            .ok_or_else(|| InterpError::Internal("bad slot".into()))?;
                        Some(i64::from_ne_bytes(make_ptr(aid, 0).to_ne_bytes()))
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
                        let ptr = u64::from_ne_bytes(get(&regs, addr)?.to_ne_bytes());
                        let bytes = self.read_bytes(ptr, usize::from(width))?;
                        let mut buf = [0u8; 8];
                        if let Some(dst) = buf.get_mut(..bytes.len()) {
                            dst.copy_from_slice(&bytes);
                        }
                        let raw = i64::from_le_bytes(buf);
                        Some(normalize_int(raw, width, signed))
                    }
                    IrOp::Store { addr, val, width } | IrOp::StoreVol { addr, val, width } => {
                        let ptr = u64::from_ne_bytes(get(&regs, addr)?.to_ne_bytes());
                        let v = get(&regs, val)?;
                        let le = v.to_le_bytes();
                        let slice = le.get(..usize::from(width)).unwrap_or(&[]);
                        self.write_bytes(ptr, slice)?;
                        None
                    }
                    IrOp::Memcpy { dst, src, size } => {
                        let dptr = u64::from_ne_bytes(get(&regs, dst)?.to_ne_bytes());
                        let sptr = u64::from_ne_bytes(get(&regs, src)?.to_ne_bytes());
                        let len = usize::try_from(size)
                            .map_err(|_| InterpError::Internal("memcpy size overflow".into()))?;
                        self.copy_bytes_preserve_init(sptr, dptr, len)?;
                        None
                    }
                    IrOp::Memzero { dst, size } => {
                        let dptr = u64::from_ne_bytes(get(&regs, dst)?.to_ne_bytes());
                        let len = usize::try_from(size)
                            .map_err(|_| InterpError::Internal("memzero size overflow".into()))?;
                        let zeros = vec![0u8; len];
                        self.write_bytes(dptr, &zeros)?;
                        None
                    }
                    IrOp::BinOp {
                        op,
                        lhs,
                        rhs,
                        width,
                    } => {
                        let a = get(&regs, lhs)?;
                        let b = get(&regs, rhs)?;
                        match self.eval_binop(op, a, b, width, inst.trap_loc) {
                            Ok(v) => Some(v),
                            Err(trap_res) => {
                                early_exit = Some(trap_res);
                                break;
                            }
                        }
                    }
                    IrOp::Unary {
                        op,
                        src,
                        width,
                        signed,
                    } => {
                        let a = get(&regs, src)?;
                        let v = match op {
                            IrUnaryOp::Neg => normalize_int(a.wrapping_neg(), width, signed),
                            IrUnaryOp::Not => i64::from(a == 0),
                            IrUnaryOp::BitNot => normalize_int(!a, width, signed),
                            IrUnaryOp::F32Neg => a ^ 0x8000_0000_i64,
                            IrUnaryOp::F64Neg => a ^ i64::MIN,
                        };
                        Some(v)
                    }
                    IrOp::Cast {
                        src,
                        to_width,
                        to_signed,
                        ..
                    } => {
                        let a = get(&regs, src)?;
                        Some(normalize_int(a, to_width, to_signed))
                    }
                    IrOp::FloatCast { src, kind } => {
                        let a = get(&regs, src)?;
                        Some(eval_float_cast(a, kind))
                    }
                    IrOp::BoundsCheck { idx, len } => {
                        let iv = u64::from_ne_bytes(get(&regs, idx)?.to_ne_bytes());
                        let lv = u64::from_ne_bytes(get(&regs, len)?.to_ne_bytes());
                        if iv >= lv {
                            early_exit =
                                Some(self.emit_trap(inst.trap_loc, "slice index out of bounds"));
                            break;
                        }
                        None
                    }
                    IrOp::Call {
                        proc_idx,
                        args_start,
                        args_len,
                    } => {
                        let arg_vregs = func.args_slice(args_start, args_len);
                        let mut call_vals = Vec::with_capacity(arg_vregs.len());
                        for &av in arg_vregs {
                            call_vals.push(get(&regs, av)?);
                        }
                        let pidx = usize::try_from(proc_idx).unwrap_or(usize::MAX);
                        match self.exec_func(pidx, &call_vals)? {
                            StepResult::Returned(rv) => rv,
                            StepResult::Exited(code) => {
                                early_exit = Some(StepResult::Exited(code));
                                break;
                            }
                        }
                    }
                    IrOp::SysCall {
                        kind,
                        args_start,
                        args_len,
                    } => {
                        let arg_vregs = func.args_slice(args_start, args_len);
                        let mut call_vals = Vec::with_capacity(arg_vregs.len());
                        for &av in arg_vregs {
                            let val = get(&regs, av)?;
                            if matches!(kind, SysCallKind::IoWriteInt { .. })
                                && ptr_vregs.contains(&av)
                            {
                                return Err(InterpError::PointerLeak(u64::from_ne_bytes(
                                    val.to_ne_bytes(),
                                )));
                            }
                            call_vals.push(val);
                        }
                        match self.exec_syscall(kind, &call_vals)? {
                            Ok(rv) => rv,
                            Err(exit_res) => {
                                early_exit = Some(exit_res);
                                break;
                            }
                        }
                    }
                };

                if let (Some(d), Some(v)) = (inst.dst, val_opt) {
                    regs.insert(d, v);
                    let is_ptr = match inst.op {
                        IrOp::StackAddr(_) | IrOp::ConstRodata(_) => true,
                        IrOp::Copy(s) => ptr_vregs.contains(&s),
                        IrOp::BinOp {
                            op: IrBinOp::Add | IrBinOp::Sub,
                            lhs,
                            rhs,
                            ..
                        } => ptr_vregs.contains(&lhs) || ptr_vregs.contains(&rhs),
                        _ => false,
                    };
                    if is_ptr {
                        ptr_vregs.insert(d);
                    } else {
                        ptr_vregs.remove(&d);
                    }
                }
            }

            if let Some(ex) = early_exit {
                break Ok(ex);
            }

            match &bb.term {
                Terminator::Jump { target, args } => {
                    let Some(&next_idx) = bb_idx_map.get(target) else {
                        break Err(InterpError::Internal("bad jump target".into()));
                    };
                    let mut vals = Vec::with_capacity(args.len());
                    for &a in args {
                        vals.push(
                            regs.get(&a)
                                .copied()
                                .ok_or_else(|| InterpError::Internal("undef jump arg".into()))?,
                        );
                    }
                    if let Some(tbb) = func.blocks.get(next_idx) {
                        for (&bp, v) in tbb.params.iter().zip(vals) {
                            regs.insert(bp, v);
                        }
                    }
                    cur_bb = next_idx;
                }
                Terminator::Branch {
                    cond,
                    then_bb,
                    then_args,
                    else_bb,
                    else_args,
                } => {
                    let cv = regs
                        .get(cond)
                        .copied()
                        .ok_or_else(|| InterpError::Internal("undef branch cond".into()))?;
                    let (target, bargs) = if cv != 0 {
                        (*then_bb, then_args)
                    } else {
                        (*else_bb, else_args)
                    };
                    let Some(&next_idx) = bb_idx_map.get(&target) else {
                        break Err(InterpError::Internal("bad branch target".into()));
                    };
                    let mut vals = Vec::with_capacity(bargs.len());
                    for &a in bargs {
                        vals.push(
                            regs.get(&a)
                                .copied()
                                .ok_or_else(|| InterpError::Internal("undef branch arg".into()))?,
                        );
                    }
                    if let Some(tbb) = func.blocks.get(next_idx) {
                        for (&bp, v) in tbb.params.iter().zip(vals) {
                            regs.insert(bp, v);
                        }
                    }
                    cur_bb = next_idx;
                }
                Terminator::Ret(vopt) => {
                    let rv = match vopt {
                        Some(v) => Some(
                            regs.get(v)
                                .copied()
                                .ok_or_else(|| InterpError::Internal("undef ret".into()))?,
                        ),
                        None => None,
                    };
                    break Ok(StepResult::Returned(rv));
                }
                Terminator::TrapAbort => {
                    break Ok(self.emit_trap(None, "explicit trap"));
                }
            }
        };

        // Mark all local stack slots as freed on function return (use-after-return detection!)
        for &sid in &slot_ids {
            if let Some(a) = self.allocs.get_mut(sid) {
                a.freed = true;
            }
        }
        self.call_depth -= 1;
        result
    }

    fn eval_binop(
        &mut self,
        op: IrBinOp,
        a: i64,
        b: i64,
        width: u8,
        trap_loc: Option<RodataId>,
    ) -> Result<i64, StepResult> {
        let ua = u64::from_ne_bytes(a.to_ne_bytes());
        let ub = u64::from_ne_bytes(b.to_ne_bytes());
        let bit_width = u64::from(width) * 8;
        let smin = signed_min(width);
        let fa32 = f32::from_bits(u32::try_from(ua & 0xFFFF_FFFF).unwrap_or(0));
        let fb32 = f32::from_bits(u32::try_from(ub & 0xFFFF_FFFF).unwrap_or(0));
        let fa64 = f64::from_bits(ua);
        let fb64 = f64::from_bits(ub);

        let a_s = normalize_int(a, width, true);
        let b_s = normalize_int(b, width, true);
        let a_u = normalize_int(a, width, false);
        let b_u = normalize_int(b, width, false);
        let ua_w = u64::from_ne_bytes(a_u.to_ne_bytes());
        let ub_w = u64::from_ne_bytes(b_u.to_ne_bytes());

        let res = match op {
            IrBinOp::Add => a.wrapping_add(b),
            IrBinOp::Sub => a.wrapping_sub(b),
            IrBinOp::Mul => a.wrapping_mul(b),
            IrBinOp::SDiv => {
                if b_s == 0 {
                    return Err(self.emit_trap(trap_loc, "integer division or modulo by zero"));
                }
                if (a_s == smin && b_s == -1) || (a_s == i64::MIN && b_s == -1) {
                    return Err(self.emit_trap(trap_loc, "signed integer division overflow"));
                }
                normalize_int(a_s / b_s, width, true)
            }
            IrBinOp::SMod => {
                if b_s == 0 {
                    return Err(self.emit_trap(trap_loc, "integer division or modulo by zero"));
                }
                if (a_s == smin && b_s == -1) || (a_s == i64::MIN && b_s == -1) {
                    return Err(self.emit_trap(trap_loc, "signed integer division overflow"));
                }
                normalize_int(a_s % b_s, width, true)
            }
            IrBinOp::UDiv => {
                if ub_w == 0 {
                    return Err(self.emit_trap(trap_loc, "integer division or modulo by zero"));
                }
                normalize_int(
                    i64::from_ne_bytes((ua_w / ub_w).to_ne_bytes()),
                    width,
                    false,
                )
            }
            IrBinOp::UMod => {
                if ub_w == 0 {
                    return Err(self.emit_trap(trap_loc, "integer division or modulo by zero"));
                }
                normalize_int(
                    i64::from_ne_bytes((ua_w % ub_w).to_ne_bytes()),
                    width,
                    false,
                )
            }
            IrBinOp::BitAnd => a & b,
            IrBinOp::BitOr => a | b,
            IrBinOp::BitXor => a ^ b,
            IrBinOp::Shl => {
                if ub >= bit_width {
                    return Err(self.emit_trap(trap_loc, "shift count out of range (>= bit width)"));
                }
                let sh = u32::try_from(ub).unwrap_or(0);
                a.wrapping_shl(sh)
            }
            IrBinOp::LShr => {
                if ub >= bit_width {
                    return Err(self.emit_trap(trap_loc, "shift count out of range (>= bit width)"));
                }
                let sh = u32::try_from(ub).unwrap_or(0);
                i64::from_ne_bytes((ua_w >> sh).to_ne_bytes())
            }
            IrBinOp::AShr => {
                if ub >= bit_width {
                    return Err(self.emit_trap(trap_loc, "shift count out of range (>= bit width)"));
                }
                let sh = u32::try_from(ub).unwrap_or(0);
                a_s >> sh
            }
            IrBinOp::Eq => i64::from(a == b),
            IrBinOp::Ne => i64::from(a != b),
            IrBinOp::SLt => i64::from(a < b),
            IrBinOp::SLe => i64::from(a <= b),
            IrBinOp::SGt => i64::from(a > b),
            IrBinOp::SGe => i64::from(a >= b),
            IrBinOp::ULt => i64::from(ua < ub),
            IrBinOp::ULe => i64::from(ua <= ub),
            IrBinOp::UGt => i64::from(ua > ub),
            IrBinOp::UGe => i64::from(ua >= ub),
            IrBinOp::F32Add => i64::from((fa32 + fb32).to_bits()),
            IrBinOp::F32Sub => i64::from((fa32 - fb32).to_bits()),
            IrBinOp::F32Mul => i64::from((fa32 * fb32).to_bits()),
            IrBinOp::F32Div => i64::from((fa32 / fb32).to_bits()),
            IrBinOp::F32Eq => i64::from(fa32 == fb32),
            IrBinOp::F32Ne => i64::from(fa32 != fb32),
            IrBinOp::F32Lt => i64::from(fa32 < fb32),
            IrBinOp::F32Le => i64::from(fa32 <= fb32),
            IrBinOp::F32Gt => i64::from(fa32 > fb32),
            IrBinOp::F32Ge => i64::from(fa32 >= fb32),
            IrBinOp::F64Add => i64::from_ne_bytes((fa64 + fb64).to_bits().to_ne_bytes()),
            IrBinOp::F64Sub => i64::from_ne_bytes((fa64 - fb64).to_bits().to_ne_bytes()),
            IrBinOp::F64Mul => i64::from_ne_bytes((fa64 * fb64).to_bits().to_ne_bytes()),
            IrBinOp::F64Div => i64::from_ne_bytes((fa64 / fb64).to_bits().to_ne_bytes()),
            IrBinOp::F64Eq => i64::from(fa64 == fb64),
            IrBinOp::F64Ne => i64::from(fa64 != fb64),
            IrBinOp::F64Lt => i64::from(fa64 < fb64),
            IrBinOp::F64Le => i64::from(fa64 <= fb64),
            IrBinOp::F64Gt => i64::from(fa64 > fb64),
            IrBinOp::F64Ge => i64::from(fa64 >= fb64),
        };
        Ok(res)
    }

    fn exec_syscall(
        &mut self,
        kind: SysCallKind,
        args: &[i64],
    ) -> Result<Result<Option<i64>, StepResult>, InterpError> {
        let arg_u64 = |i: usize| -> u64 {
            u64::from_ne_bytes(args.get(i).copied().unwrap_or(0).to_ne_bytes())
        };
        let arg_i64 = |i: usize| -> i64 { args.get(i).copied().unwrap_or(0) };
        match kind {
            SysCallKind::IoWriteBytes { stderr } => {
                let ptr = arg_u64(0);
                let len = usize::try_from(arg_u64(1)).unwrap_or(0);
                let data = self.read_bytes(ptr, len)?;
                let text = String::from_utf8_lossy(&data);
                if stderr {
                    self.stderr.push_str(&text);
                } else {
                    self.stdout.push_str(&text);
                }
                Ok(Ok(None))
            }
            SysCallKind::IoWriteInt { stderr, signed } => {
                let text = if signed {
                    format!("{}", arg_i64(0))
                } else {
                    format!("{}", arg_u64(0))
                };
                if stderr {
                    self.stderr.push_str(&text);
                } else {
                    self.stdout.push_str(&text);
                }
                Ok(Ok(None))
            }
            SysCallKind::IoWriteFloat { stderr, is_f32 } => {
                let bits = arg_u64(0);
                let v = if is_f32 {
                    f64::from(f32::from_bits(
                        u32::try_from(bits & 0xFFFF_FFFF).unwrap_or(0),
                    ))
                } else {
                    f64::from_bits(bits)
                };
                let text = format_billet_float(v);
                if stderr {
                    self.stderr.push_str(&text);
                } else {
                    self.stdout.push_str(&text);
                }
                Ok(Ok(None))
            }
            SysCallKind::IoWriteBool { stderr } => {
                let s = if arg_i64(0) != 0 { "true" } else { "false" };
                if stderr {
                    self.stderr.push_str(s);
                } else {
                    self.stdout.push_str(s);
                }
                Ok(Ok(None))
            }
            SysCallKind::IoWriteNewline { stderr } => {
                if stderr {
                    self.stderr.push('\n');
                } else {
                    self.stdout.push('\n');
                }
                Ok(Ok(None))
            }
            SysCallKind::IoRead => Ok(Ok(Some(0))),
            SysCallKind::MemZeroDyn => {
                let ptr = arg_u64(0);
                let len = usize::try_from(arg_u64(1)).unwrap_or(0);
                let zeros = vec![0u8; len];
                self.write_bytes(ptr, &zeros)?;
                Ok(Ok(None))
            }
            SysCallKind::MemCopyDyn => {
                let dptr = arg_u64(0);
                let dlen = arg_u64(1);
                let sptr = arg_u64(2);
                let slen = arg_u64(3);
                let n = dlen.min(slen);
                let len = usize::try_from(n).unwrap_or(0);
                // Safe memmove semantics: read into temp buffer then write
                let data = self.read_bytes(sptr, len)?;
                self.write_bytes(dptr, &data)?;
                Ok(Ok(Some(i64::from_ne_bytes(n.to_ne_bytes()))))
            }
            SysCallKind::MemEqDyn => {
                let aptr = arg_u64(0);
                let alen = arg_u64(1);
                let bptr = arg_u64(2);
                let blen = arg_u64(3);
                if alen != blen {
                    return Ok(Ok(Some(0)));
                }
                let len = usize::try_from(alen).unwrap_or(0);
                let da = self.read_bytes(aptr, len)?;
                let db = self.read_bytes(bptr, len)?;
                Ok(Ok(Some(i64::from(da == db))))
            }
            SysCallKind::OsExit => {
                let code = i32::try_from(arg_i64(0) & 0xFF).unwrap_or(0);
                Ok(Err(StepResult::Exited(code)))
            }
        }
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn eval_float_cast(a: i64, kind: FloatCastKind) -> i64 {
    let ua = u64::from_ne_bytes(a.to_ne_bytes());
    match kind {
        FloatCastKind::SIntToF32 => i64::from((a as f32).to_bits()),
        FloatCastKind::UIntToF32 => i64::from((ua as f32).to_bits()),
        FloatCastKind::SIntToF64 => i64::from_ne_bytes((a as f64).to_bits().to_ne_bytes()),
        FloatCastKind::UIntToF64 => i64::from_ne_bytes((ua as f64).to_bits().to_ne_bytes()),
        FloatCastKind::F32ToSInt => {
            let f = f32::from_bits(u32::try_from(ua & 0xFFFF_FFFF).unwrap_or(0));
            // Match x86-64 CVTTSS2SI: NaN, Inf, or out-of-range yields 0x8000_0000_0000_0000 (i64::MIN).
            if !f.is_finite()
                || !(-9_223_372_036_854_775_808.0_f32..9_223_372_036_854_775_808.0_f32).contains(&f)
            {
                i64::MIN
            } else {
                f as i64
            }
        }
        FloatCastKind::F32ToUInt => {
            let f = f32::from_bits(u32::try_from(ua & 0xFFFF_FFFF).unwrap_or(0));
            let u: u64 = if f.is_nan() || f <= 0.0 { 0 } else { f as u64 };
            i64::from_ne_bytes(u.to_ne_bytes())
        }
        FloatCastKind::F64ToSInt => {
            let f = f64::from_bits(ua);
            // Match x86-64 CVTTSD2SI: NaN, Inf, or out-of-range yields 0x8000_0000_0000_0000 (i64::MIN).
            if !f.is_finite()
                || !(-9_223_372_036_854_775_808.0_f64..9_223_372_036_854_775_808.0_f64).contains(&f)
            {
                i64::MIN
            } else {
                f as i64
            }
        }
        FloatCastKind::F64ToUInt => {
            let f = f64::from_bits(ua);
            let u: u64 = if f.is_nan() || f <= 0.0 { 0 } else { f as u64 };
            i64::from_ne_bytes(u.to_ne_bytes())
        }
        FloatCastKind::F32ToF64 => {
            let f = f32::from_bits(u32::try_from(ua & 0xFFFF_FFFF).unwrap_or(0));
            i64::from_ne_bytes(f64::from(f).to_bits().to_ne_bytes())
        }
        FloatCastKind::F64ToF32 => {
            let f = f64::from_bits(ua);
            i64::from((f as f32).to_bits())
        }
    }
}
