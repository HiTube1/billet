mod abi;
mod expr;
mod intrinsics;
mod stmt;

use crate::{
    BlockId, IrBinOp, IrBlock, IrExternFunc, IrFunc, IrInst, IrModule, IrOp, IrParam, RodataId,
    SlotId, StackSlot, Terminator, VReg,
};
use billet_ast::{AstModule, AtRetBody, ExprId};
use billet_sema::ty::{AbiClass, LocalId, PassMode, TyId};
use billet_sema::{TypedModule, TypedProc};
use billet_span::{SourceMap, Span, StringInterner};
use std::collections::HashMap;

pub fn lower(ast: &AstModule, typed: &TypedModule, interner: &StringInterner) -> IrModule {
    lower_with_sources(ast, typed, interner, None)
}

pub fn lower_with_sources(
    ast: &AstModule,
    typed: &TypedModule,
    interner: &StringInterner,
    sources: Option<&SourceMap>,
) -> IrModule {
    let mut rodata = Vec::new();
    let mut trap_loc_cache: HashMap<String, RodataId> = HashMap::new();
    let mut funcs = Vec::with_capacity(typed.procs.len());
    let mut entry_proc = None;

    for tproc in &typed.procs {
        let name = interner.resolve(tproc.sig.name).to_owned();
        if name == "main" {
            entry_proc = Some(tproc.sig.id);
        }
        let f = lower_proc(
            ast,
            typed,
            tproc,
            &name,
            &mut rodata,
            sources,
            &mut trap_loc_cache,
        );
        funcs.push(f);
    }

    let mut extern_funcs = Vec::with_capacity(typed.extern_procs.len());
    for ep in &typed.extern_procs {
        let Some(es) = &ep.extern_sym else {
            continue;
        };
        let ret_mode = typed.types.abi_of(ep.ret_ty).pass_mode();
        let has_sret = matches!(ret_mode, PassMode::IndirectPtr { .. });
        let mut param_modes = Vec::with_capacity(ep.params.len() + usize::from(has_sret));
        if has_sret {
            param_modes.push(PassMode::DirectReg {
                width: 8,
                signed: false,
                is_float: false,
            });
        }
        for &(_, pty) in &ep.params {
            let pm = typed.types.abi_of(pty).pass_mode();
            if pm != PassMode::Void {
                param_modes.push(pm);
            }
        }
        extern_funcs.push(IrExternFunc {
            id: ep.id,
            name: interner.resolve(ep.name).to_owned(),
            win_lib: es.win_lib.clone(),
            linux_lib: es.linux_lib.clone(),
            win_sym: es.win_sym.clone(),
            linux_sym: es.linux_sym.clone(),
            param_modes,
            has_sret,
            ret_mode,
        });
    }

    IrModule {
        funcs,
        extern_funcs,
        rodata,
        entry_proc,
    }
}

struct LoopTargets {
    continue_bb: BlockId,
    break_bb: BlockId,
    defer_depth: usize,
}

struct FnLowerer<'a> {
    ast: &'a AstModule,
    typed: &'a TypedModule,
    tproc: &'a TypedProc,
    rodata: &'a mut Vec<Vec<u8>>,
    sources: Option<&'a SourceMap>,
    trap_loc_cache: &'a mut HashMap<String, RodataId>,
    cur_trap_loc: Option<RodataId>,
    params: Vec<IrParam>,
    has_sret: bool,
    sret_vreg: Option<VReg>,
    ret_ty: TyId,
    ret_abi: AbiClass,
    ret_mode: PassMode,
    slots: Vec<StackSlot>,
    local_slots: HashMap<LocalId, (SlotId, TyId)>,
    blocks: Vec<IrBlock>,
    cur_bb: usize,
    terminated: bool,
    call_args: Vec<VReg>,
    next_vreg: u32,
    defer_stack: Vec<AtRetBody>,
    defer_depth: usize,
    loop_stack: Vec<LoopTargets>,
}

fn lower_proc(
    ast: &AstModule,
    typed: &TypedModule,
    tproc: &TypedProc,
    name: &str,
    rodata: &mut Vec<Vec<u8>>,
    sources: Option<&SourceMap>,
    trap_loc_cache: &mut HashMap<String, RodataId>,
) -> IrFunc {
    let ret_ty = tproc.sig.ret_ty;
    let ret_abi = typed.types.abi_of(ret_ty);
    let ret_mode = ret_abi.pass_mode();
    let has_sret = matches!(ret_mode, PassMode::IndirectPtr { .. });

    let mut l = FnLowerer {
        ast,
        typed,
        tproc,
        rodata,
        sources,
        trap_loc_cache,
        cur_trap_loc: None,
        params: Vec::new(),
        has_sret,
        sret_vreg: None,
        ret_ty,
        ret_abi,
        ret_mode,
        slots: Vec::new(),
        local_slots: HashMap::new(),
        blocks: Vec::new(),
        cur_bb: 0,
        terminated: false,
        call_args: Vec::new(),
        next_vreg: 0,
        defer_stack: Vec::new(),
        defer_depth: 0,
        loop_stack: Vec::new(),
    };

    let entry = l.new_block();
    l.switch_block(entry);

    if has_sret {
        let sret = l.new_vreg();
        l.sret_vreg = Some(sret);
        l.params.push(IrParam {
            vreg: sret,
            mode: PassMode::DirectReg {
                width: 8,
                signed: false,
                is_float: false,
            },
        });
    }

    for loc in &tproc.locals {
        let abi = typed.types.abi_of(loc.ty);
        let size = abi.size().max(1);
        let align = abi.align().max(1);
        let slot = l.alloc_slot(size, align);
        l.local_slots.insert(loc.id, (slot, loc.ty));
    }

    let mut param_idx = 0usize;
    for loc in &tproc.locals {
        if !loc.is_param {
            continue;
        }
        if param_idx >= tproc.sig.params.len() {
            break;
        }
        param_idx += 1;
        let abi = typed.types.abi_of(loc.ty);
        let pmode = abi.pass_mode();
        if pmode == PassMode::Void {
            continue;
        }
        let v = l.new_vreg();
        l.params.push(IrParam {
            vreg: v,
            mode: pmode,
        });
        if let Some(&(slot, _)) = l.local_slots.get(&loc.id) {
            let dst = l.emit_stack_addr(slot);
            match pmode {
                PassMode::Void => {}
                PassMode::DirectReg { width, .. } => {
                    l.emit(
                        None,
                        IrOp::Store {
                            addr: dst,
                            val: v,
                            width,
                        },
                    );
                }
                PassMode::IndirectPtr { size, .. } => {
                    if let Ok(sz) = u32::try_from(size) {
                        if sz > 0 {
                            l.emit(
                                None,
                                IrOp::Memcpy {
                                    dst,
                                    src: v,
                                    size: sz,
                                },
                            );
                        }
                    } else {
                        l.terminate(Terminator::TrapAbort);
                    }
                }
            }
        }
    }

    let _ = l.lower_block(tproc.body, None);

    if !l.terminated {
        l.emit_defers_down_to(0);
        match l.ret_mode {
            PassMode::Void => l.terminate(Terminator::Ret(None)),
            PassMode::DirectReg { .. } => {
                let z = l.emit_const(0);
                l.terminate(Terminator::Ret(Some(z)));
            }
            PassMode::IndirectPtr { .. } => {
                l.terminate(Terminator::Ret(l.sret_vreg));
            }
        }
    }

    IrFunc {
        id: tproc.sig.id,
        name: name.to_owned(),
        is_export: tproc.sig.is_export,
        params: l.params,
        has_sret: l.has_sret,
        ret_mode: l.ret_mode,
        slots: l.slots,
        blocks: l.blocks,
        call_args: l.call_args,
        next_vreg: l.next_vreg,
    }
}

impl<'a> FnLowerer<'a> {
    fn new_vreg(&mut self) -> VReg {
        let idx = usize::try_from(self.next_vreg).unwrap_or(usize::MAX);
        if let Some(next) = self.next_vreg.checked_add(1) {
            self.next_vreg = next;
        } else {
            self.terminate(Terminator::TrapAbort);
        }
        if let Some(v) = VReg::from_index(idx) {
            v
        } else {
            self.terminate(Terminator::TrapAbort);
            VReg(std::num::NonZeroU32::MIN)
        }
    }

    fn alloc_slot(&mut self, size: u64, align: u64) -> SlotId {
        let Some(id) = SlotId::from_index(self.slots.len()) else {
            self.terminate(Terminator::TrapAbort);
            return SlotId(std::num::NonZeroU32::MIN);
        };
        self.slots.push(StackSlot {
            id,
            size: size.max(1),
            align: align.max(1),
        });
        id
    }

    fn new_block(&mut self) -> BlockId {
        let Some(id) = BlockId::from_index(self.blocks.len()) else {
            self.terminate(Terminator::TrapAbort);
            return BlockId(std::num::NonZeroU32::MIN);
        };
        self.blocks.push(IrBlock {
            id,
            params: Vec::new(),
            insts: Vec::new(),
            term: Terminator::TrapAbort,
        });
        id
    }

    fn switch_block(&mut self, id: BlockId) {
        self.cur_bb = id.index();
        self.terminated = false;
    }

    fn resolve_trap_loc(&mut self, span: Span) -> Option<RodataId> {
        let sm = self.sources?;
        let file = sm.get(span.file)?;
        let (line, _) = file.line_col(span.start);
        let base = file.name.rsplit(['/', '\\']).next().unwrap_or(&file.name);
        let loc_str = format!("{base}:{line}");
        if let Some(&id) = self.trap_loc_cache.get(&loc_str) {
            return Some(id);
        }
        let id = RodataId::from_index(self.rodata.len())?;
        self.rodata.push(loc_str.as_bytes().to_vec());
        self.trap_loc_cache.insert(loc_str, id);
        Some(id)
    }

    fn emit(&mut self, dst: Option<VReg>, op: IrOp) {
        if self.terminated {
            return;
        }
        let trap_loc = match op {
            IrOp::BoundsCheck { .. }
            | IrOp::BinOp {
                op:
                    IrBinOp::SDiv
                    | IrBinOp::UDiv
                    | IrBinOp::SMod
                    | IrBinOp::UMod
                    | IrBinOp::Shl
                    | IrBinOp::AShr
                    | IrBinOp::LShr,
                ..
            } => self.cur_trap_loc,
            _ => None,
        };
        if let Some(bb) = self.blocks.get_mut(self.cur_bb) {
            bb.insts.push(IrInst { dst, op, trap_loc });
        }
    }

    fn terminate(&mut self, term: Terminator) {
        if self.terminated {
            return;
        }
        if let Some(bb) = self.blocks.get_mut(self.cur_bb) {
            bb.term = term;
        }
        self.terminated = true;
    }

    fn emit_const(&mut self, val: i64) -> VReg {
        let d = self.new_vreg();
        self.emit(Some(d), IrOp::ConstInt(val));
        d
    }

    fn emit_stack_addr(&mut self, slot: SlotId) -> VReg {
        let d = self.new_vreg();
        self.emit(Some(d), IrOp::StackAddr(slot));
        d
    }

    fn emit_binop(&mut self, op: IrBinOp, lhs: VReg, rhs: VReg) -> VReg {
        self.emit_binop_w(op, lhs, rhs, 8)
    }

    fn emit_binop_w(&mut self, op: IrBinOp, lhs: VReg, rhs: VReg, width: u8) -> VReg {
        let d = self.new_vreg();
        self.emit(
            Some(d),
            IrOp::BinOp {
                op,
                lhs,
                rhs,
                width,
            },
        );
        d
    }

    fn emit_normalize_int(&mut self, src: VReg, width: u8, signed: bool) -> VReg {
        if width >= 8 {
            return src;
        }
        let d = self.new_vreg();
        self.emit(
            Some(d),
            IrOp::Cast {
                src,
                from_width: 8,
                from_signed: signed,
                to_width: width,
                to_signed: signed,
            },
        );
        d
    }

    fn emit_add_const(&mut self, base: VReg, offset: u64) -> VReg {
        if offset == 0 {
            return base;
        }
        let Ok(off_i64) = i64::try_from(offset) else {
            self.terminate(Terminator::TrapAbort);
            return base;
        };
        let c = self.emit_const(off_i64);
        self.emit_binop(IrBinOp::Add, base, c)
    }

    fn push_call_args(&mut self, args: &[VReg]) -> (u32, u16) {
        let (Ok(start), Ok(len)) = (
            u32::try_from(self.call_args.len()),
            u16::try_from(args.len()),
        ) else {
            self.terminate(Terminator::TrapAbort);
            return (0, 0);
        };
        self.call_args.extend_from_slice(args);
        (start, len)
    }

    fn emit_const_val(&mut self, val: billet_sema::ConstVal, ty: TyId) -> VReg {
        match val {
            billet_sema::ConstVal::Int(bits) => self.emit_const(bits.cast_signed()),
            billet_sema::ConstVal::Bool(b) => self.emit_const(i64::from(b)),
            billet_sema::ConstVal::Float(f) => {
                let d = self.new_vreg();
                if ty == self.typed.types.ty_f32 {
                    #[allow(clippy::cast_possible_truncation)]
                    let f32_bits = (f as f32).to_bits();
                    self.emit(Some(d), IrOp::ConstInt(i64::from(f32_bits)));
                } else {
                    self.emit(Some(d), IrOp::ConstInt(f.to_bits().cast_signed()));
                }
                d
            }
        }
    }

    fn expr_ty(&self, id: ExprId) -> TyId {
        self.typed
            .expr_types
            .get(id.index())
            .copied()
            .unwrap_or(self.typed.types.ty_error)
    }

    fn emit_store_val(&mut self, dst_addr: VReg, val: VReg, ty: TyId) {
        match self.typed.types.abi_of(ty) {
            AbiClass::Void => {}
            AbiClass::Scalar { width, .. } => {
                self.emit(
                    None,
                    IrOp::Store {
                        addr: dst_addr,
                        val,
                        width,
                    },
                );
            }
            AbiClass::Aggregate { size: 0, .. } => {}
            AbiClass::Aggregate { size, .. } => {
                if let Ok(sz) = u32::try_from(size) {
                    self.emit(
                        None,
                        IrOp::Memcpy {
                            dst: dst_addr,
                            src: val,
                            size: sz,
                        },
                    );
                } else {
                    self.terminate(Terminator::TrapAbort);
                }
            }
        }
    }

    fn emit_defers_down_to(&mut self, mark: usize) {
        const MAX_DEFER_DEPTH: usize = 32;
        if self.defer_depth >= MAX_DEFER_DEPTH {
            self.terminate(Terminator::TrapAbort);
            return;
        }
        let to_run: Vec<AtRetBody> = self.defer_stack.iter().skip(mark).rev().cloned().collect();
        if to_run.is_empty() {
            return;
        }
        self.defer_depth += 1;
        for body in to_run {
            let inner_mark = self.defer_stack.len();
            match body {
                AtRetBody::Block(b) => {
                    let _ = self.lower_block(b, None);
                }
                AtRetBody::Expr(e) => {
                    let _ = self.lower_expr(e);
                }
            }
            if !self.terminated {
                self.emit_defers_down_to(inner_mark);
            }
            self.defer_stack.truncate(inner_mark);
            if self.terminated {
                break;
            }
        }
        self.defer_depth -= 1;
    }
}
