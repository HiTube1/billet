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
    OutputLimitExceeded,
    InvalidPointer(u64),
    RodataWrite(u64),
    UseAfterReturn(u64),
    OutOfBounds { addr: u64, size: usize },
    UninitRead { addr: u64, size: usize },
    PointerLeak(u64),
    Internal(String),
}

// Bound guest-controlled storage separately from the instruction budget.
// Each guest byte also has initialization and pointer provenance metadata.
const MAX_STACK_BYTES: usize = 64 * 1024 * 1024;
const MAX_STACK_SLOTS: usize = 262_144;
const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

fn slot_buffer<T: Clone>(len: usize, value: T) -> Result<Vec<T>, InterpError> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(len)
        .map_err(|_| InterpError::StackOverflow)?;
    buffer.resize(len, value);
    Ok(buffer)
}

struct Alloc {
    bytes: Vec<u8>,
    init: Vec<bool>,
    ptr_tag: Vec<bool>,
    readonly: bool,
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
    // IDs never repeat. An absent, previously issued ID denotes an expired frame.
    allocs: HashMap<usize, Alloc>,
    next_alloc_id: usize,
    stack_bytes: usize,
    stack_slots: usize,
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

    let mut m = Machine::new(module, config);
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
    fn new(module: &'a IrModule, config: InterpConfig) -> Self {
        let mut allocs = HashMap::new();
        for (idx, blob) in module.rodata.iter().enumerate() {
            allocs.insert(
                idx + 1,
                Alloc {
                    bytes: blob.clone(),
                    init: vec![true; blob.len()],
                    ptr_tag: vec![false; blob.len()],
                    readonly: true,
                },
            );
        }

        Machine {
            module,
            allocs,
            rodata_base_id: 1,
            next_alloc_id: module.rodata.len() + 1,
            stack_bytes: 0,
            stack_slots: 0,
            stdout: String::new(),
            stderr: String::new(),
            steps: 0,
            max_steps: config.max_steps,
            allow_host_fs: config.allow_host_fs,
            allow_host_env: config.allow_host_env,
            call_depth: 0,
            open_files: BTreeMap::new(),
            next_fd: 3,
        }
    }
    fn alloc_stack(&mut self, size: u64) -> Result<usize, InterpError> {
        let sz = usize::try_from(size.max(1))
            .map_err(|_| InterpError::Internal("slot overflow".into()))?;
        let total = self
            .stack_bytes
            .checked_add(sz)
            .filter(|&v| v <= MAX_STACK_BYTES)
            .ok_or(InterpError::StackOverflow)?;
        if self.stack_slots >= MAX_STACK_SLOTS {
            return Err(InterpError::StackOverflow);
        }
        let id = self.next_alloc_id;
        let next = id
            .checked_add(1)
            .filter(|_| u32::try_from(id).is_ok())
            .ok_or(InterpError::StackOverflow)?;
        self.allocs
            .try_reserve(1)
            .map_err(|_| InterpError::StackOverflow)?;
        self.allocs.insert(
            id,
            Alloc {
                bytes: slot_buffer(sz, 0xaa)?,
                init: slot_buffer(sz, false)?,
                ptr_tag: slot_buffer(sz, false)?,
                readonly: false,
            },
        );
        self.next_alloc_id = next;
        self.stack_bytes = total;
        self.stack_slots += 1;
        Ok(id)
    }

    fn read_bytes(&self, ptr: u64, len: usize) -> Result<Vec<u8>, InterpError> {
        let (data, tagged) = self.read_bytes_with_ptr(ptr, len)?;
        if tagged {
            return Err(InterpError::PointerLeak(ptr));
        }
        Ok(data.to_vec())
    }

    fn read_bytes_with_ptr(&self, ptr: u64, len: usize) -> Result<(&[u8], bool), InterpError> {
        if len == 0 {
            return Ok((&[], false));
        }
        let (id, off) = split_ptr(ptr);
        let Some(alloc) = self.allocs.get(&id) else {
            return Err(if id != 0 && id < self.next_alloc_id {
                InterpError::UseAfterReturn(ptr)
            } else {
                InterpError::InvalidPointer(ptr)
            });
        };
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
        Ok((slice, has_ptr))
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
        self.write_region(ptr, data.len(), is_ptr, |dst| dst.copy_from_slice(data))
    }

    fn zero_bytes(&mut self, ptr: u64, len: usize) -> Result<(), InterpError> {
        self.write_region(ptr, len, false, |dst| dst.fill(0))
    }

    fn write_region(
        &mut self,
        ptr: u64,
        len: usize,
        is_ptr: bool,
        write: impl FnOnce(&mut [u8]),
    ) -> Result<(), InterpError> {
        if len == 0 {
            return Ok(());
        }
        let (id, off) = split_ptr(ptr);
        let Some(alloc) = self.allocs.get_mut(&id) else {
            return Err(if id != 0 && id < self.next_alloc_id {
                InterpError::UseAfterReturn(ptr)
            } else {
                InterpError::InvalidPointer(ptr)
            });
        };
        if alloc.readonly {
            return Err(InterpError::RodataWrite(ptr));
        }
        let end = off.checked_add(len).ok_or(InterpError::OutOfBounds {
            addr: ptr,
            size: len,
        })?;
        let dst = alloc
            .bytes
            .get_mut(off..end)
            .ok_or(InterpError::OutOfBounds {
                addr: ptr,
                size: len,
            })?;
        write(dst);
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
        let Some(salloc) = self.allocs.get(&sid) else {
            return Err(if sid != 0 && sid < self.next_alloc_id {
                InterpError::UseAfterReturn(src_ptr)
            } else {
                InterpError::InvalidPointer(src_ptr)
            });
        };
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
        let Some(dalloc) = self.allocs.get_mut(&did) else {
            return Err(if did != 0 && did < self.next_alloc_id {
                InterpError::UseAfterReturn(dst_ptr)
            } else {
                InterpError::InvalidPointer(dst_ptr)
            });
        };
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
        if self.call_depth >= 256 {
            return Err(InterpError::StackOverflow);
        }
        let func = self
            .module
            .funcs
            .get(func_idx)
            .ok_or_else(|| InterpError::Internal(format!("invalid func_idx {func_idx}")))?;
        if func.slots.len() > MAX_STACK_SLOTS - self.stack_slots {
            return Err(InterpError::StackOverflow);
        }
        let mut slot_ids = Vec::with_capacity(func.slots.len());
        self.call_depth += 1;
        let result = (|| {
            for slot in &func.slots {
                slot_ids.push(self.alloc_stack(slot.size)?);
            }
            self.exec_frame(func, args, arg_is_ptr, &slot_ids)
        })();
        // Release even a partially constructed frame and preserve the ID high-water mark.
        for id in slot_ids {
            if let Some(slot) = self.allocs.remove(&id) {
                self.stack_bytes -= slot.bytes.len();
                self.stack_slots -= 1;
            }
        }
        self.call_depth -= 1;
        result
    }

    fn charge_step(&mut self) -> Result<(), InterpError> {
        if self.steps >= self.max_steps {
            return Err(InterpError::StepLimitExceeded);
        }
        self.steps += 1;
        Ok(())
    }

    fn exec_frame(
        &mut self,
        func: &'a IrFunc,
        args: &[i64],
        arg_is_ptr: &[bool],
        slot_ids: &[usize],
    ) -> Result<StepResult, InterpError> {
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
        loop {
            let Some(bb) = func.blocks.get(cur_bb) else {
                break Err(InterpError::Internal("invalid basic block".into()));
            };
            let mut early_exit: Option<StepResult> = None;

            for inst in &bb.insts {
                self.charge_step()?;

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
                            dst.copy_from_slice(bytes);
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
                        self.zero_bytes(dptr, len)?;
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
                            if matches!(
                                kind,
                                SysCallKind::IoWriteInt { .. }
                                    | SysCallKind::IoWriteFloat { .. }
                                    | SysCallKind::IoWriteBool { .. }
                            ) && ptr_vregs.contains(&av)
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
                        IrOp::Copy(s)
                        | IrOp::Cast { src: s, .. }
                        | IrOp::FloatCast { src: s, .. }
                        | IrOp::Unary { src: s, .. } => ptr_vregs.contains(&s),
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

            self.charge_step()?;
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
        }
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

    fn check_output_size(&self, len: usize) -> Result<(), InterpError> {
        if self
            .stdout
            .len()
            .checked_add(self.stderr.len())
            .and_then(|used| used.checked_add(len))
            .is_none_or(|n| n > MAX_OUTPUT_BYTES)
        {
            return Err(InterpError::OutputLimitExceeded);
        }
        Ok(())
    }

    fn output(&mut self, stderr: bool, text: &str) -> Result<(), InterpError> {
        self.check_output_size(text.len())?;
        let out = if stderr {
            &mut self.stderr
        } else {
            &mut self.stdout
        };
        out.try_reserve(text.len())
            .map_err(|_| InterpError::OutputLimitExceeded)?;
        out.push_str(text);
        Ok(())
    }

    fn slice_descriptor(&self, ptr: u64) -> Result<(u64, usize), InterpError> {
        let (data, _) = self.read_bytes_with_ptr(ptr, 16)?;
        let (base, len) = data.split_at(8);
        let word = |s: &[u8]| {
            s.try_into()
                .map(u64::from_le_bytes)
                .map_err(|_| InterpError::Internal("malformed slice descriptor".into()))
        };
        let len = usize::try_from(word(len)?)
            .map_err(|_| InterpError::Internal("slice length overflow".into()))?;
        Ok((word(base)?, len))
    }

    fn exec_syscall(
        &mut self,
        kind: SysCallKind,
        args: &[i64],
    ) -> Result<Result<Option<i64>, StepResult>, InterpError> {
        if args.len() != crate::verify::expected_syscall_arity(kind) {
            return Err(InterpError::Internal(format!(
                "wrong argument count for {kind:?}"
            )));
        }
        let arg_u64 = |i: usize| -> u64 {
            u64::from_ne_bytes(args.get(i).copied().unwrap_or(0).to_ne_bytes())
        };
        let byte_len = |n: u64| {
            usize::try_from(n).map_err(|_| InterpError::Internal("byte count overflow".into()))
        };
        let arg_i64 = |i: usize| -> i64 { args.get(i).copied().unwrap_or(0) };
        match kind {
            SysCallKind::IoWriteBytes { stderr } => {
                let ptr = arg_u64(0);
                let len = byte_len(arg_u64(1))?;
                self.check_output_size(len)?;
                let data = self.read_bytes(ptr, len)?;
                let text = String::from_utf8_lossy(&data);
                self.output(stderr, &text)?;
                Ok(Ok(None))
            }
            SysCallKind::IoWriteInt { stderr, signed } => {
                let text = if signed {
                    format!("{}", arg_i64(0))
                } else {
                    format!("{}", arg_u64(0))
                };
                self.output(stderr, &text)?;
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
                self.output(stderr, &text)?;
                Ok(Ok(None))
            }
            SysCallKind::IoWriteBool { stderr } => {
                let s = if arg_i64(0) != 0 { "true" } else { "false" };
                self.output(stderr, s)?;
                Ok(Ok(None))
            }
            SysCallKind::IoWriteNewline { stderr } => {
                self.output(stderr, "\n")?;
                Ok(Ok(None))
            }
            SysCallKind::IoRead => Ok(Ok(Some(0))),
            SysCallKind::MemZeroDyn => {
                let ptr = arg_u64(0);
                let len = byte_len(arg_u64(1))?;
                self.zero_bytes(ptr, len)?;
                Ok(Ok(None))
            }
            SysCallKind::MemCopyDyn => {
                let dptr = arg_u64(0);
                let dlen = arg_u64(1);
                let sptr = arg_u64(2);
                let slen = arg_u64(3);
                let n = dlen.min(slen);
                let len = byte_len(n)?;
                // Validate initialized input before copying. Preserve pointer tags even for overlapping slices.
                self.read_bytes_with_ptr(sptr, len)?;
                self.copy_bytes_preserve_init(sptr, dptr, len)?;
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
                let len = byte_len(alen)?;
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
                let len = byte_len(arg_u64(1))?;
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
                let buf_len = byte_len(arg_u64(2))?;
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
                let data_len = byte_len(arg_u64(2))?;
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
                let len = byte_len(arg_u64(1))?;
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
                let len = byte_len(arg_u64(1))?;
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
                let len = byte_len(arg_u64(1))?;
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
                let out_len = byte_len(arg_u64(2))?;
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
                let (k_ptr, k_len) = self.slice_descriptor(k_slice)?;
                let (o_ptr, o_len) = self.slice_descriptor(o_slice)?;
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
                let out_len = byte_len(arg_u64(1))?;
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

    fn safety_module() -> IrModule {
        let pid = ProcId::from_index(0).expect("proc");
        IrModule {
            funcs: vec![IrFunc {
                id: pid,
                name: "main".into(),
                is_export: false,
                params: vec![],
                has_sret: false,
                ret_mode: PassMode::Void,
                slots: vec![StackSlot {
                    id: SlotId::from_index(0).expect("slot"),
                    size: 8,
                    align: 8,
                }],
                blocks: vec![IrBlock {
                    id: BlockId::from_index(0).expect("block"),
                    params: vec![],
                    insts: vec![],
                    term: Terminator::Ret(None),
                }],
                call_args: vec![],
                next_vreg: 0,
            }],
            extern_funcs: vec![],
            rodata: vec![],
            entry_proc: Some(pid),
        }
    }

    #[test]
    fn safety_empty_block_transfers_consume_fuel() {
        let mut module = safety_module();
        let f = module.funcs.first_mut().expect("func");
        let mut second = f.blocks.first().expect("entry").clone();
        second.id = BlockId::from_index(1).expect("return");
        f.blocks.first_mut().expect("entry").term = Terminator::Jump {
            target: second.id,
            args: vec![],
        };
        f.blocks.push(second);
        let verified = verify_ir(module).expect("valid jump");
        assert_eq!(
            interpret_with_limit(&verified, 1),
            Err(InterpError::StepLimitExceeded)
        );
        assert_eq!(
            interpret_with_limit(&verified, 2)
                .expect("enough fuel")
                .exit_code,
            0
        );
    }

    #[test]
    fn safety_freed_frames_keep_distinct_addresses() {
        let module = safety_module();
        let mut m = Machine::new(&module, InterpConfig::default());
        let expired = make_ptr(m.next_alloc_id, 0);
        for _ in 0..500 {
            assert!(m.exec_func(0, &[], &[]).is_ok());
        }
        assert!(m.allocs.is_empty());
        assert_eq!((m.stack_slots, m.stack_bytes, m.call_depth), (0, 0, 0));
        let current = make_ptr(m.alloc_stack(8).expect("slot"), 0);
        assert_ne!(current, expired);
        assert_eq!(
            m.zero_bytes(expired, 1),
            Err(InterpError::UseAfterReturn(expired))
        );
        assert_eq!(
            m.read_bytes(expired, 1),
            Err(InterpError::UseAfterReturn(expired))
        );
    }

    #[test]
    fn safety_rejects_excessive_frame_before_allocation() {
        let mut module = safety_module();
        module
            .funcs
            .first_mut()
            .expect("func")
            .slots
            .push(StackSlot {
                id: SlotId::from_index(1).expect("slot"),
                size: u64::try_from(MAX_STACK_BYTES).expect("limit"),
                align: 8,
            });
        let mut m = Machine::new(&module, InterpConfig::default());
        assert!(matches!(
            m.exec_func(0, &[], &[]),
            Err(InterpError::StackOverflow)
        ));
        assert_eq!((m.stack_slots, m.stack_bytes, m.call_depth), (0, 0, 0));
        assert!(m.allocs.is_empty());
    }

    #[test]
    fn safety_output_budget_shared_between_streams() {
        let module = safety_module();
        let mut m = Machine::new(&module, InterpConfig::default());
        m.output(false, "abc").expect("stdout");
        m.output(true, "d").expect("stderr");
        assert_eq!(m.check_output_size(MAX_OUTPUT_BYTES - 4), Ok(()));
        assert_eq!(
            m.check_output_size(MAX_OUTPUT_BYTES - 3),
            Err(InterpError::OutputLimitExceeded)
        );
        assert_eq!(
            m.check_output_size(usize::MAX),
            Err(InterpError::OutputLimitExceeded)
        );
        assert!(matches!(
            m.exec_syscall(SysCallKind::IoWriteBytes { stderr: false }, &[0, -1]),
            Err(InterpError::OutputLimitExceeded)
        ));
    }

    #[test]
    fn safety_memmove_preserves_pointer_tags() {
        let module = safety_module();
        let mut m = Machine::new(&module, InterpConfig::default());
        let slot = m.alloc_stack(12).expect("slot");
        let src = make_ptr(slot, 0);
        let dst = make_ptr(slot, 4);
        m.write_bytes_with_ptr(src, &src.to_le_bytes(), true)
            .expect("store");
        let arg = |n: u64| i64::from_ne_bytes(n.to_ne_bytes());
        assert!(matches!(
            m.exec_syscall(SysCallKind::MemCopyDyn, &[arg(dst), 8, arg(src), 8]),
            Ok(Ok(Some(8)))
        ));
        assert_eq!(
            m.read_bytes_with_ptr(dst, 8),
            Ok((src.to_le_bytes().as_slice(), true))
        );
        assert!(matches!(
            m.exec_syscall(SysCallKind::IoWriteBytes { stderr: false }, &[arg(dst), 8]),
            Err(InterpError::PointerLeak(_))
        ));
        assert!(m.stdout.is_empty());
        m.zero_bytes(dst, 8).expect("clear");
        assert_eq!(m.read_bytes(dst, 8), Ok(vec![0; 8]));
    }

    #[test]
    fn safety_ir_checks_layout_and_ids() {
        let base = safety_module();
        assert!(verify_ir(base.clone()).is_ok());
        let mut bad = base.clone();
        bad.entry_proc = ProcId::from_index(1);
        assert!(verify_ir(bad).is_err());
        for (id, size, align) in [(0, 8, 0), (0, 8, 3), (0, 8, 32), (0, 0, 1), (1, 8, 8)] {
            let mut bad = base.clone();
            let f = bad.funcs.first_mut().expect("func");
            f.slots = vec![StackSlot {
                id: SlotId::from_index(id).expect("slot"),
                size,
                align,
            }];
            assert!(verify_ir(bad).is_err());
        }
        let mut bad = base.clone();
        bad.funcs.first_mut().expect("func").id = ProcId::from_index(1).expect("proc");
        assert!(verify_ir(bad).is_err());
        let mut bad = base;
        let f = bad.funcs.first_mut().expect("func");
        f.next_vreg = 1;
        f.blocks
            .first_mut()
            .expect("block")
            .params
            .push(VReg::from_index(0).expect("vreg"));
        assert!(verify_ir(bad).is_err());
    }

    #[test]
    fn safety_ir_checks_casts_and_void_results() {
        let src = VReg::from_index(0).expect("src");
        let dst = VReg::from_index(1).expect("dst");
        let check = |op, next_vreg| {
            let mut module = safety_module();
            let f = module.funcs.first_mut().expect("func");
            f.next_vreg = next_vreg;
            f.blocks.first_mut().expect("entry").insts = vec![
                IrInst {
                    dst: Some(src),
                    op: IrOp::ConstInt(1),
                    trap_loc: None,
                },
                IrInst {
                    dst: Some(dst),
                    op,
                    trap_loc: None,
                },
            ];
            verify_ir(module)
        };
        let cast = |from_width, to_width| IrOp::Cast {
            src,
            from_width,
            from_signed: false,
            to_width,
            to_signed: true,
        };
        assert!(check(cast(4, 8), 2).is_ok());
        assert!(check(cast(4, 8), 1).is_err());
        assert!(check(cast(0, 8), 2).is_err());
        assert!(check(cast(8, 3), 2).is_err());
        assert!(check(
            IrOp::SysCall {
                kind: SysCallKind::IoWriteNewline { stderr: false },
                args_start: 0,
                args_len: 0
            },
            2
        )
        .is_err());
        assert!(check(
            IrOp::Call {
                proc_idx: 0,
                args_start: 0,
                args_len: 0
            },
            2
        )
        .is_err());
    }

    #[test]
    fn v024_bug17_interp_mem_zero_oob_huge_len_no_oom() {
        let module = IrModule {
            funcs: vec![],
            extern_funcs: vec![],
            rodata: vec![],
            entry_proc: None,
        };
        let mut m = Machine::new(&module, InterpConfig::default());
        let ptr = make_ptr(m.alloc_stack(4).expect("stack slot"), 0);
        let arg = i64::from_ne_bytes(ptr.to_ne_bytes());
        assert!(matches!(
            m.exec_syscall(SysCallKind::MemZeroDyn, &[arg, -1]),
            Err(InterpError::OutOfBounds { .. } | InterpError::Internal(_))
        ));
        assert!(matches!(
            m.read_bytes(ptr, 4),
            Err(InterpError::UninitRead { .. })
        ));
        assert!(matches!(
            m.exec_syscall(SysCallKind::MemZeroDyn, &[arg, 4]),
            Ok(Ok(None))
        ));
        assert_eq!(m.read_bytes(ptr, 4).expect("initialized bytes"), [0; 4]);
    }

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
