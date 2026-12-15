//! Strict reference interpreter for `VerifiedIr`.
//! Enforces per-slot bounds, read-only `.rdata`, use-after-return detection,
//! exact narrow-integer widths, IEEE-754 float semantics, and descriptive traps.

use crate::{
    BlockId, FloatCastKind, IrBinOp, IrFunc, IrModule, IrOp, IrUnaryOp, RodataId, SysCallKind,
    Terminator, VReg, VerifiedIr,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};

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
    ptr_tag: Vec<bool>,
    readonly: bool,
    freed: bool,
}

enum StepResult {
    Returned(Option<(i64, bool)>),
    Exited(i32),
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct InterpConfig {
    pub max_steps: usize,
    pub allow_host_fs: bool,
    pub allow_host_env: bool,
}

impl Default for InterpConfig {
    fn default() -> Self {
        Self {
            max_steps: 2_000_000,
            allow_host_fs: false,
            allow_host_env: false,
        }
    }
}

struct Machine<'a> {
    module: &'a IrModule,
    allocs: Vec<Alloc>, // index 0 unused (null); 1..=rodata.len() are rodata; rest are stack slots
    rodata_base_id: usize,
    stdout: String,
    stderr: String,
    steps: usize,
    max_steps: usize,
    allow_host_fs: bool,
    allow_host_env: bool,
    call_depth: usize,
    open_files: BTreeMap<u64, std::fs::File>,
    next_fd: u64,
}

pub fn interpret(verified: &VerifiedIr) -> Result<InterpOutcome, InterpError> {
    interpret_with_config(verified, InterpConfig::default())
}

pub fn interpret_with_limit(
    verified: &VerifiedIr,
    max_steps: usize,
) -> Result<InterpOutcome, InterpError> {
    interpret_with_config(
        verified,
        InterpConfig {
            max_steps,
            allow_host_fs: false,
            allow_host_env: false,
        },
    )
}

pub fn interpret_with_config(
    verified: &VerifiedIr,
    config: InterpConfig,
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
        ptr_tag: Vec::new(),
        readonly: true,
        freed: true,
    });
    for blob in &module.rodata {
        allocs.push(Alloc {
            bytes: blob.clone(),
            init: vec![true; blob.len()],
            ptr_tag: vec![false; blob.len()],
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
        max_steps: config.max_steps,
        allow_host_fs: config.allow_host_fs,
        allow_host_env: config.allow_host_env,
        call_depth: 0,
        open_files: BTreeMap::new(),
        next_fd: 3,
    };

    let exit_code = match m.exec_func(entry_idx, &[], &[])? {
        StepResult::Exited(code) => code,
        StepResult::Returned(Some((v, _))) => i32::try_from(v & 0xFF).unwrap_or(0),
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
            ptr_tag: vec![false; sz],
            readonly: false,
            freed: false,
        });
        Ok(id)
    }

    fn read_bytes(&self, ptr: u64, len: usize) -> Result<Vec<u8>, InterpError> {
        Ok(self.read_bytes_with_ptr(ptr, len)?.0)
    }

    fn read_bytes_with_ptr(&self, ptr: u64, len: usize) -> Result<(Vec<u8>, bool), InterpError> {
        if len == 0 {
            return Ok((Vec::new(), false));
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
        let has_ptr = alloc
            .ptr_tag
            .get(off..end)
            .is_some_and(|s| s.iter().any(|&p| p));
        let slice = alloc.bytes.get(off..end).ok_or(InterpError::OutOfBounds {
            addr: ptr,
            size: len,
        })?;
        Ok((slice.to_vec(), has_ptr))
    }

    fn write_bytes(&mut self, ptr: u64, data: &[u8]) -> Result<(), InterpError> {
        self.write_bytes_with_ptr(ptr, data, false)
    }

    fn write_bytes_with_ptr(
        &mut self,
        ptr: u64,
        data: &[u8],
        is_ptr: bool,
    ) -> Result<(), InterpError> {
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
        if let Some(ptr_dst) = alloc.ptr_tag.get_mut(off..end) {
            ptr_dst.fill(is_ptr);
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

        let ptr_flags = salloc
            .ptr_tag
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
        if let Some(dst_ptr_tag) = dalloc.ptr_tag.get_mut(doff..dend) {
            dst_ptr_tag.copy_from_slice(&ptr_flags);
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

    fn exec_func(
        &mut self,
        func_idx: usize,
        args: &[i64],
        arg_is_ptr: &[bool],
    ) -> Result<StepResult, InterpError> {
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
        for (idx, (p, &val)) in func.params.iter().zip(args.iter()).enumerate() {
            regs.insert(p.vreg, val);
            if arg_is_ptr.get(idx).copied().unwrap_or(false) {
                ptr_vregs.insert(p.vreg);
            }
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

                let mut loaded_is_ptr = false;
                let mut call_ret_is_ptr = false;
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
                        let (bytes, has_ptr) = self.read_bytes_with_ptr(ptr, usize::from(width))?;
                        loaded_is_ptr = has_ptr;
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
                        let is_p = ptr_vregs.contains(&val);
                        self.write_bytes_with_ptr(ptr, slice, is_p)?;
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
                        from_width,
                        from_signed,
                        to_width,
                        to_signed,
                    } => {
                        let a = get(&regs, src)?;
                        let src_norm = normalize_int(a, from_width, from_signed);
                        Some(normalize_int(src_norm, to_width, to_signed))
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
                        let mut call_ptrs = Vec::with_capacity(arg_vregs.len());
                        for &av in arg_vregs {
                            call_vals.push(get(&regs, av)?);
                            call_ptrs.push(ptr_vregs.contains(&av));
                        }
                        let pidx = usize::try_from(proc_idx).unwrap_or(usize::MAX);
                        match self.exec_func(pidx, &call_vals, &call_ptrs)? {
                            StepResult::Returned(Some((rv, is_p))) => {
                                call_ret_is_ptr = is_p;
                                Some(rv)
                            }
                            StepResult::Returned(None) => None,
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
                        IrOp::Copy(s) | IrOp::Cast { src: s, .. } => ptr_vregs.contains(&s),
                        IrOp::Load { .. } | IrOp::LoadVol { .. } => loaded_is_ptr,
                        IrOp::Call { .. } => call_ret_is_ptr,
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
                    let mut pflags = Vec::with_capacity(args.len());
                    for &a in args {
                        vals.push(
                            regs.get(&a)
                                .copied()
                                .ok_or_else(|| InterpError::Internal("undef jump arg".into()))?,
                        );
                        pflags.push(ptr_vregs.contains(&a));
                    }
                    if let Some(tbb) = func.blocks.get(next_idx) {
                        for ((&bp, v), is_p) in tbb.params.iter().zip(vals).zip(pflags) {
                            regs.insert(bp, v);
                            if is_p {
                                ptr_vregs.insert(bp);
                            } else {
                                ptr_vregs.remove(&bp);
                            }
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
                    let mut pflags = Vec::with_capacity(bargs.len());
                    for &a in bargs {
                        vals.push(
                            regs.get(&a)
                                .copied()
                                .ok_or_else(|| InterpError::Internal("undef branch arg".into()))?,
                        );
                        pflags.push(ptr_vregs.contains(&a));
                    }
                    if let Some(tbb) = func.blocks.get(next_idx) {
                        for ((&bp, v), is_p) in tbb.params.iter().zip(vals).zip(pflags) {
                            regs.insert(bp, v);
                            if is_p {
                                ptr_vregs.insert(bp);
                            } else {
                                ptr_vregs.remove(&bp);
                            }
                        }
                    }
                    cur_bb = next_idx;
                }
                Terminator::Ret(vopt) => {
                    let rv = match vopt {
                        Some(v) => Some((
                            regs.get(v)
                                .copied()
                                .ok_or_else(|| InterpError::Internal("undef ret".into()))?,
                            ptr_vregs.contains(v),
                        )),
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
            IrBinOp::Add => normalize_int(a.wrapping_add(b), width, false),
            IrBinOp::Sub => normalize_int(a.wrapping_sub(b), width, false),
            IrBinOp::Mul => normalize_int(a.wrapping_mul(b), width, false),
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
            IrBinOp::BitAnd => normalize_int(a & b, width, false),
            IrBinOp::BitOr => normalize_int(a | b, width, false),
            IrBinOp::BitXor => normalize_int(a ^ b, width, false),
            IrBinOp::Shl => {
                if ub_w >= bit_width {
                    return Err(self.emit_trap(trap_loc, "shift count out of range (>= bit width)"));
                }
                let sh = u32::try_from(ub_w).unwrap_or(0);
                normalize_int(a.wrapping_shl(sh), width, false)
            }
            IrBinOp::LShr => {
                if ub_w >= bit_width {
                    return Err(self.emit_trap(trap_loc, "shift count out of range (>= bit width)"));
                }
                let sh = u32::try_from(ub_w).unwrap_or(0);
                normalize_int(i64::from_ne_bytes((ua_w >> sh).to_ne_bytes()), width, false)
            }
            IrBinOp::AShr => {
                if ub_w >= bit_width {
                    return Err(self.emit_trap(trap_loc, "shift count out of range (>= bit width)"));
                }
                let sh = u32::try_from(ub_w).unwrap_or(0);
                normalize_int(a_s >> sh, width, true)
            }
            IrBinOp::Eq => i64::from(a_u == b_u),
            IrBinOp::Ne => i64::from(a_u != b_u),
            IrBinOp::SLt => i64::from(a_s < b_s),
            IrBinOp::SLe => i64::from(a_s <= b_s),
            IrBinOp::SGt => i64::from(a_s > b_s),
            IrBinOp::SGe => i64::from(a_s >= b_s),
            IrBinOp::ULt => i64::from(ua_w < ub_w),
            IrBinOp::ULe => i64::from(ua_w <= ub_w),
            IrBinOp::UGt => i64::from(ua_w > ub_w),
            IrBinOp::UGe => i64::from(ua_w >= ub_w),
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
            SysCallKind::FsOpenRead | SysCallKind::FsOpenWrite => {
                if !self.allow_host_fs {
                    return Ok(Ok(Some(2))); // 1 + PermissionDenied(1)
                }
                let ptr = arg_u64(0);
                let len = usize::try_from(arg_u64(1)).unwrap_or(usize::MAX);
                let out_ptr = arg_u64(2);
                if len >= 4096 {
                    return Ok(Ok(Some(4))); // 1 + InvalidPath(3)
                }
                let raw = self.read_bytes(ptr, len)?;
                if raw.contains(&0) {
                    return Ok(Ok(Some(4)));
                }
                let Ok(path_str) = std::str::from_utf8(&raw) else {
                    return Ok(Ok(Some(4)));
                };
                let res = if matches!(kind, SysCallKind::FsOpenRead) {
                    std::fs::File::open(path_str)
                } else {
                    std::fs::File::create(path_str)
                };
                match res {
                    Ok(file) => {
                        let fd = self.next_fd;
                        self.next_fd = self.next_fd.saturating_add(1);
                        self.open_files.insert(fd, file);
                        self.write_bytes(out_ptr, &fd.to_le_bytes())?;
                        Ok(Ok(Some(0)))
                    }
                    Err(e) => Ok(Ok(Some(map_io_err(&e)))),
                }
            }
            SysCallKind::FsRead => {
                let fd = arg_u64(0);
                let buf_ptr = arg_u64(1);
                let buf_len = usize::try_from(arg_u64(2)).unwrap_or(usize::MAX);
                let out_n_ptr = arg_u64(3);
                let Some(file) = self.open_files.get_mut(&fd) else {
                    return Ok(Ok(Some(5))); // 1 + IoError(4)
                };
                let capped = buf_len.min(16 * 1024 * 1024);
                let mut tmp = vec![0u8; capped];
                match file.read(&mut tmp) {
                    Ok(n) => {
                        if let Some(slice) = tmp.get(..n) {
                            self.write_bytes(buf_ptr, slice)?;
                        }
                        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
                        self.write_bytes(out_n_ptr, &n_u64.to_le_bytes())?;
                        Ok(Ok(Some(0)))
                    }
                    Err(e) => Ok(Ok(Some(map_io_err(&e)))),
                }
            }
            SysCallKind::FsWrite => {
                let fd = arg_u64(0);
                let data_ptr = arg_u64(1);
                let data_len = usize::try_from(arg_u64(2)).unwrap_or(0);
                let out_n_ptr = arg_u64(3);
                let data = self.read_bytes(data_ptr, data_len)?;
                let Some(file) = self.open_files.get_mut(&fd) else {
                    return Ok(Ok(Some(5)));
                };
                match file.write(&data) {
                    Ok(n) => {
                        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
                        self.write_bytes(out_n_ptr, &n_u64.to_le_bytes())?;
                        Ok(Ok(Some(0)))
                    }
                    Err(e) => Ok(Ok(Some(map_io_err(&e)))),
                }
            }
            SysCallKind::FsClose => {
                let fd = arg_u64(0);
                if self.open_files.remove(&fd).is_some() {
                    Ok(Ok(Some(0)))
                } else {
                    Ok(Ok(Some(5)))
                }
            }
            SysCallKind::FsExists => {
                if !self.allow_host_fs {
                    return Ok(Ok(Some(0)));
                }
                let ptr = arg_u64(0);
                let len = usize::try_from(arg_u64(1)).unwrap_or(usize::MAX);
                if len >= 4096 {
                    return Ok(Ok(Some(0)));
                }
                let raw = self.read_bytes(ptr, len)?;
                if raw.contains(&0) {
                    return Ok(Ok(Some(0)));
                }
                let Ok(path_str) = std::str::from_utf8(&raw) else {
                    return Ok(Ok(Some(0)));
                };
                Ok(Ok(Some(i64::from(std::path::Path::new(path_str).exists()))))
            }
            SysCallKind::FsRemove => {
                if !self.allow_host_fs {
                    return Ok(Ok(Some(2))); // 1 + PermissionDenied(1)
                }
                let ptr = arg_u64(0);
                let len = usize::try_from(arg_u64(1)).unwrap_or(usize::MAX);
                if len >= 4096 {
                    return Ok(Ok(Some(4)));
                }
                let raw = self.read_bytes(ptr, len)?;
                if raw.contains(&0) {
                    return Ok(Ok(Some(4)));
                }
                let Ok(path_str) = std::str::from_utf8(&raw) else {
                    return Ok(Ok(Some(4)));
                };
                match std::fs::remove_file(path_str) {
                    Ok(()) => Ok(Ok(Some(0))),
                    Err(e) => Ok(Ok(Some(map_io_err(&e)))),
                }
            }
            SysCallKind::FsMkdir => {
                if !self.allow_host_fs {
                    return Ok(Ok(Some(2))); // 1 + PermissionDenied(1)
                }
                let ptr = arg_u64(0);
                let len = usize::try_from(arg_u64(1)).unwrap_or(usize::MAX);
                if len >= 4096 {
                    return Ok(Ok(Some(4)));
                }
                let raw = self.read_bytes(ptr, len)?;
                if raw.contains(&0) {
                    return Ok(Ok(Some(4)));
                }
                let Ok(path_str) = std::str::from_utf8(&raw) else {
                    return Ok(Ok(Some(4)));
                };
                match std::fs::create_dir(path_str) {
                    Ok(()) => Ok(Ok(Some(0))),
                    Err(e) => Ok(Ok(Some(map_io_err(&e)))),
                }
            }
            SysCallKind::OsArgsCount => {
                if !self.allow_host_env {
                    return Ok(Ok(Some(0)));
                }
                let cnt = i64::try_from(std::env::args_os().count()).unwrap_or(i64::MAX);
                Ok(Ok(Some(cnt)))
            }
            SysCallKind::OsArg => {
                if !self.allow_host_env {
                    return Ok(Ok(Some(2))); // 1 + OutOfRange(1)
                }
                let idx = usize::try_from(arg_u64(0)).unwrap_or(usize::MAX);
                let out_ptr = arg_u64(1);
                let out_len = usize::try_from(arg_u64(2)).unwrap_or(0);
                let out_n_ptr = arg_u64(3);
                let Some(arg) = std::env::args_os().nth(idx) else {
                    return Ok(Ok(Some(2))); // 1 + OutOfRange(1)
                };
                let bytes = arg.to_string_lossy().into_owned().into_bytes();
                if bytes.len() > out_len {
                    return Ok(Ok(Some(1))); // 1 + BufferTooSmall(0)
                }
                self.write_bytes(out_ptr, &bytes)?;
                let n_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                self.write_bytes(out_n_ptr, &n_u64.to_le_bytes())?;
                Ok(Ok(Some(0)))
            }
            SysCallKind::OsEnv => {
                let k_slice = arg_u64(0);
                let o_slice = arg_u64(1);
                let out_n_ptr = arg_u64(2);
                let k_meta = self.read_bytes(k_slice, 16)?;
                let o_meta = self.read_bytes(o_slice, 16)?;
                let k_ptr = u64::from_le_bytes(
                    k_meta
                        .get(0..8)
                        .and_then(|s| s.try_into().ok())
                        .unwrap_or([0; 8]),
                );
                let k_len = usize::try_from(u64::from_le_bytes(
                    k_meta
                        .get(8..16)
                        .and_then(|s| s.try_into().ok())
                        .unwrap_or([0; 8]),
                ))
                .unwrap_or(usize::MAX);
                let o_ptr = u64::from_le_bytes(
                    o_meta
                        .get(0..8)
                        .and_then(|s| s.try_into().ok())
                        .unwrap_or([0; 8]),
                );
                let o_len = usize::try_from(u64::from_le_bytes(
                    o_meta
                        .get(8..16)
                        .and_then(|s| s.try_into().ok())
                        .unwrap_or([0; 8]),
                ))
                .unwrap_or(0);
                if k_len >= 4096 {
                    return Ok(Ok(Some(3))); // 1 + NotFound(2)
                }
                let k_raw = self.read_bytes(k_ptr, k_len)?;
                if k_raw.contains(&0) {
                    return Ok(Ok(Some(3)));
                }
                let Ok(k_str) = std::str::from_utf8(&k_raw) else {
                    return Ok(Ok(Some(3)));
                };
                if !self.allow_host_env {
                    return Ok(Ok(Some(3))); // 1 + NotFound(2)
                }
                let Some(val) = std::env::var_os(k_str) else {
                    return Ok(Ok(Some(3)));
                };
                let bytes = val.to_string_lossy().into_owned().into_bytes();
                if bytes.len() > o_len {
                    return Ok(Ok(Some(1))); // 1 + BufferTooSmall(0)
                }
                self.write_bytes(o_ptr, &bytes)?;
                let n_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                self.write_bytes(out_n_ptr, &n_u64.to_le_bytes())?;
                Ok(Ok(Some(0)))
            }
            SysCallKind::OsCwd => {
                if !self.allow_host_env {
                    return Ok(Ok(Some(4))); // 1 + IoError(3)
                }
                let out_ptr = arg_u64(0);
                let out_len = usize::try_from(arg_u64(1)).unwrap_or(0);
                let out_n_ptr = arg_u64(2);
                let Ok(cwd) = std::env::current_dir() else {
                    return Ok(Ok(Some(4))); // 1 + IoError(3)
                };
                let bytes = cwd.to_string_lossy().into_owned().into_bytes();
                if bytes.len() > out_len {
                    return Ok(Ok(Some(1))); // 1 + BufferTooSmall(0)
                }
                self.write_bytes(out_ptr, &bytes)?;
                let n_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                self.write_bytes(out_n_ptr, &n_u64.to_le_bytes())?;
                Ok(Ok(Some(0)))
            }
        }
    }
}

fn map_io_err(e: &std::io::Error) -> i64 {
    match e.kind() {
        std::io::ErrorKind::NotFound => 1,
        std::io::ErrorKind::PermissionDenied => 2,
        std::io::ErrorKind::AlreadyExists => 3,
        std::io::ErrorKind::InvalidInput => 4,
        _ => 5,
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::verify::verify_ir;
    use crate::{IrBlock, IrFunc, IrInst, IrModule, SlotId, StackSlot};
    use billet_sema::ty::{PassMode, ProcId};

    #[test]
    fn pointer_leak_detected_across_store_load_cast() {
        let s0 = SlotId::from_index(0).expect("slot 0");
        let s1 = SlotId::from_index(1).expect("slot 1");
        let v_addr0 = VReg::from_index(0).expect("v0");
        let v_addr1 = VReg::from_index(1).expect("v1");
        let v_loaded = VReg::from_index(2).expect("v2");
        let v_casted = VReg::from_index(3).expect("v3");
        let v_zero = VReg::from_index(4).expect("v4");
        let bb0 = BlockId::from_index(0).expect("bb0");
        let pid = ProcId::from_index(0).expect("proc 0");

        let func = IrFunc {
            id: pid,
            name: "main".to_owned(),
            is_export: false,
            params: Vec::new(),
            has_sret: false,
            ret_mode: PassMode::DirectReg {
                width: 4,
                signed: true,
                is_float: false,
            },
            slots: vec![
                StackSlot {
                    id: s0,
                    size: 8,
                    align: 8,
                },
                StackSlot {
                    id: s1,
                    size: 8,
                    align: 8,
                },
            ],
            blocks: vec![IrBlock {
                id: bb0,
                params: Vec::new(),
                insts: vec![
                    IrInst {
                        dst: Some(v_addr0),
                        op: IrOp::StackAddr(s0),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_addr1),
                        op: IrOp::StackAddr(s1),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: None,
                        op: IrOp::Store {
                            addr: v_addr1,
                            val: v_addr0,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_loaded),
                        op: IrOp::Load {
                            addr: v_addr1,
                            width: 8,
                            signed: false,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_casted),
                        op: IrOp::Cast {
                            src: v_loaded,
                            from_width: 8,
                            from_signed: false,
                            to_width: 8,
                            to_signed: true,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: None,
                        op: IrOp::SysCall {
                            kind: SysCallKind::IoWriteInt {
                                stderr: false,
                                signed: true,
                            },
                            args_start: 0,
                            args_len: 1,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_zero),
                        op: IrOp::ConstInt(0),
                        trap_loc: None,
                    },
                ],
                term: Terminator::Ret(Some(v_zero)),
            }],
            call_args: vec![v_casted],
            next_vreg: 5,
        };

        let module = IrModule {
            funcs: vec![func],
            extern_funcs: Vec::new(),
            rodata: Vec::new(),
            entry_proc: Some(pid),
        };
        let verified = verify_ir(module).expect("valid IR");
        let err = interpret_with_limit(&verified, 10_000)
            .expect_err("must detect pointer leak through Store -> Load -> Cast -> IoWriteInt");
        assert!(
            matches!(err, InterpError::PointerLeak(_)),
            "expected InterpError::PointerLeak, got {err:?}"
        );
    }

    #[test]
    fn v023_bug2_sandbox_blocks_os_env_cwd_args() {
        let s0 = SlotId::from_index(0).expect("s0");
        let s1 = SlotId::from_index(1).expect("s1");
        let s2 = SlotId::from_index(2).expect("s2");
        let s3 = SlotId::from_index(3).expect("s3");
        let r0 = crate::RodataId::from_index(0).expect("r0");
        let bb0 = BlockId::from_index(0).expect("bb0");
        let pid = ProcId::from_index(0).expect("proc 0");
        let v_key_ptr = VReg::from_index(0).expect("v0");
        let v_key_len = VReg::from_index(1).expect("v1");
        let v_out_ptr = VReg::from_index(2).expect("v2");
        let v_out_len = VReg::from_index(3).expect("v3");
        let v_out_n = VReg::from_index(4).expect("v4");
        let v_key_slice = VReg::from_index(5).expect("v5");
        let v_out_slice = VReg::from_index(6).expect("v6");
        let v_key_slice_len = VReg::from_index(7).expect("v7");
        let v_out_slice_len = VReg::from_index(8).expect("v8");
        let v_eight = VReg::from_index(9).expect("v9");
        let v_env_res = VReg::from_index(10).expect("v10");
        let v_cwd_res = VReg::from_index(11).expect("v11");
        let v_argc = VReg::from_index(12).expect("v12");
        let v_arg_res = VReg::from_index(13).expect("v13");
        let v_zero_idx = VReg::from_index(14).expect("v14");
        let v_sum = VReg::from_index(15).expect("v15");
        let v_t1000 = VReg::from_index(16).expect("v16");
        let v_t100 = VReg::from_index(17).expect("v17");
        let v_t10 = VReg::from_index(18).expect("v18");
        let v_e_mul = VReg::from_index(19).expect("v19");
        let v_c_mul = VReg::from_index(20).expect("v20");
        let v_a_mul = VReg::from_index(21).expect("v21");
        let v_s1 = VReg::from_index(22).expect("v22");
        let v_s2 = VReg::from_index(23).expect("v23");

        let func = IrFunc {
            id: pid,
            name: "main".to_owned(),
            is_export: false,
            params: Vec::new(),
            has_sret: false,
            ret_mode: PassMode::DirectReg {
                width: 8,
                signed: true,
                is_float: false,
            },
            slots: vec![
                StackSlot {
                    id: s0,
                    size: 256,
                    align: 8,
                },
                StackSlot {
                    id: s1,
                    size: 8,
                    align: 8,
                },
                StackSlot {
                    id: s2,
                    size: 16,
                    align: 8,
                },
                StackSlot {
                    id: s3,
                    size: 16,
                    align: 8,
                },
            ],
            blocks: vec![IrBlock {
                id: bb0,
                params: Vec::new(),
                insts: vec![
                    IrInst {
                        dst: Some(v_key_ptr),
                        op: IrOp::ConstRodata(r0),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_key_len),
                        op: IrOp::ConstInt(4),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_out_ptr),
                        op: IrOp::StackAddr(s0),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_out_len),
                        op: IrOp::ConstInt(256),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_out_n),
                        op: IrOp::StackAddr(s1),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_key_slice),
                        op: IrOp::StackAddr(s2),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_out_slice),
                        op: IrOp::StackAddr(s3),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_eight),
                        op: IrOp::ConstInt(8),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_key_slice_len),
                        op: IrOp::BinOp {
                            op: crate::IrBinOp::Add,
                            lhs: v_key_slice,
                            rhs: v_eight,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_out_slice_len),
                        op: IrOp::BinOp {
                            op: crate::IrBinOp::Add,
                            lhs: v_out_slice,
                            rhs: v_eight,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: None,
                        op: IrOp::Store {
                            addr: v_key_slice,
                            val: v_key_ptr,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: None,
                        op: IrOp::Store {
                            addr: v_key_slice_len,
                            val: v_key_len,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: None,
                        op: IrOp::Store {
                            addr: v_out_slice,
                            val: v_out_ptr,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: None,
                        op: IrOp::Store {
                            addr: v_out_slice_len,
                            val: v_out_len,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_env_res),
                        op: IrOp::SysCall {
                            kind: SysCallKind::OsEnv,
                            args_start: 0,
                            args_len: 3,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_cwd_res),
                        op: IrOp::SysCall {
                            kind: SysCallKind::OsCwd,
                            args_start: 3,
                            args_len: 3,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_argc),
                        op: IrOp::SysCall {
                            kind: SysCallKind::OsArgsCount,
                            args_start: 0,
                            args_len: 0,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_zero_idx),
                        op: IrOp::ConstInt(0),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_arg_res),
                        op: IrOp::SysCall {
                            kind: SysCallKind::OsArg,
                            args_start: 6,
                            args_len: 4,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_t1000),
                        op: IrOp::ConstInt(32),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_e_mul),
                        op: IrOp::BinOp {
                            op: crate::IrBinOp::Mul,
                            lhs: v_env_res,
                            rhs: v_t1000,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_t100),
                        op: IrOp::ConstInt(8),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_c_mul),
                        op: IrOp::BinOp {
                            op: crate::IrBinOp::Mul,
                            lhs: v_cwd_res,
                            rhs: v_t100,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_s1),
                        op: IrOp::BinOp {
                            op: crate::IrBinOp::Add,
                            lhs: v_e_mul,
                            rhs: v_c_mul,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_t10),
                        op: IrOp::ConstInt(2),
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_a_mul),
                        op: IrOp::BinOp {
                            op: crate::IrBinOp::Mul,
                            lhs: v_arg_res,
                            rhs: v_t10,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_s2),
                        op: IrOp::BinOp {
                            op: crate::IrBinOp::Add,
                            lhs: v_s1,
                            rhs: v_a_mul,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                    IrInst {
                        dst: Some(v_sum),
                        op: IrOp::BinOp {
                            op: crate::IrBinOp::Add,
                            lhs: v_s2,
                            rhs: v_argc,
                            width: 8,
                        },
                        trap_loc: None,
                    },
                ],
                term: Terminator::Ret(Some(v_sum)),
            }],
            call_args: vec![
                v_key_slice,
                v_out_slice,
                v_out_n,
                v_out_ptr,
                v_out_len,
                v_out_n,
                v_zero_idx,
                v_out_ptr,
                v_out_len,
                v_out_n,
            ],
            next_vreg: 24,
        };

        let module = IrModule {
            funcs: vec![func],
            extern_funcs: Vec::new(),
            rodata: vec![b"PATH".to_vec()],
            entry_proc: Some(pid),
        };
        let verified = verify_ir(module).expect("valid IR");

        let sandboxed =
            interpret_with_config(&verified, InterpConfig::default()).expect("sandbox run");
        assert_eq!(
            sandboxed.exit_code, 132,
            "host env/cwd/args must be blocked in default sandbox"
        );

        let host = interpret_with_config(
            &verified,
            InterpConfig {
                allow_host_fs: false,
                allow_host_env: true,
                max_steps: 100_000,
            },
        )
        .expect("host run");
        assert_ne!(host.exit_code, 132);
    }
}
