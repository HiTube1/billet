use crate::{
    BlockId, IrBinOp, IrBlock, IrFunc, IrInst, IrModule, IrOp, IrParam, IrUnaryOp, RodataId,
    SlotId, StackSlot, SysCallKind, Terminator, VReg,
};
use billet_ast::{
    AssignOp, AstModule, AtRetBody, BinaryOp, BlockId as AstBlockId, CmpArm, CmpArmBody,
    ElseBranch, Expr, ExprId, Pattern, RepKind, Stmt, StmtId, UnaryOp,
};
use billet_sema::ty::{AbiClass, LocalId, PassMode, ProcId, Ty, TyId};
use billet_sema::{Resolution, SysIntrinsic, TypedModule, TypedProc};
use billet_span::StringInterner;
use std::collections::HashMap;

pub fn lower(ast: &AstModule, typed: &TypedModule, interner: &StringInterner) -> IrModule {
    let mut rodata = Vec::new();
    let mut funcs = Vec::with_capacity(typed.procs.len());
    let mut entry_proc = None;

    for tproc in &typed.procs {
        let name = interner.resolve(tproc.sig.name).to_owned();
        if name == "main" {
            entry_proc = Some(tproc.sig.id);
        }
        let f = lower_proc(ast, typed, tproc, &name, &mut rodata);
        funcs.push(f);
    }

    IrModule {
        funcs,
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
    loop_stack: Vec<LoopTargets>,
}

fn lower_proc(
    ast: &AstModule,
    typed: &TypedModule,
    tproc: &TypedProc,
    name: &str,
    rodata: &mut Vec<Vec<u8>>,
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
        let idx = usize::try_from(self.next_vreg).unwrap_or(0);
        self.next_vreg = self.next_vreg.saturating_add(1);
        VReg::from_index(idx).unwrap_or_else(|| unreachable!())
    }

    fn alloc_slot(&mut self, size: u64, align: u64) -> SlotId {
        let id = SlotId::from_index(self.slots.len()).unwrap_or_else(|| unreachable!());
        self.slots.push(StackSlot {
            id,
            size: size.max(1),
            align: align.max(1),
        });
        id
    }

    fn new_block(&mut self) -> BlockId {
        let id = BlockId::from_index(self.blocks.len()).unwrap_or_else(|| unreachable!());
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

    fn emit(&mut self, dst: Option<VReg>, op: IrOp) {
        if self.terminated {
            return;
        }
        if let Some(bb) = self.blocks.get_mut(self.cur_bb) {
            bb.insts.push(IrInst { dst, op });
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
        let d = self.new_vreg();
        self.emit(Some(d), IrOp::BinOp { op, lhs, rhs });
        d
    }

    fn emit_add_const(&mut self, base: VReg, offset: u64) -> VReg {
        if offset == 0 {
            return base;
        }
        let off_i64 = i64::try_from(offset).unwrap_or(0);
        let c = self.emit_const(off_i64);
        self.emit_binop(IrBinOp::Add, base, c)
    }

    fn push_call_args(&mut self, args: &[VReg]) -> (u32, u16) {
        let start = u32::try_from(self.call_args.len()).unwrap_or(0);
        let len = u16::try_from(args.len()).unwrap_or(0);
        self.call_args.extend_from_slice(args);
        (start, len)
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
                }
            }
        }
    }

    fn emit_defers_down_to(&mut self, mark: usize) {
        let to_run: Vec<AtRetBody> = self.defer_stack.iter().skip(mark).rev().cloned().collect();
        for body in to_run {
            match body {
                AtRetBody::Block(b) => {
                    let _ = self.lower_block(b, None);
                }
                AtRetBody::Expr(e) => {
                    let _ = self.lower_expr(e);
                }
            }
        }
    }

    fn lower_block(&mut self, blk_id: AstBlockId, tail_ty: Option<TyId>) -> Option<VReg> {
        let stmts = self.ast.block(blk_id).map(|b| b.stmts.clone())?;
        let defer_mark = self.defer_stack.len();
        let mut last_val = None;
        let len = stmts.len();
        for (i, stmt_id) in stmts.into_iter().enumerate() {
            if self.terminated {
                break;
            }
            let is_last = i + 1 == len;
            let wanted = if is_last { tail_ty } else { None };
            last_val = self.lower_stmt(stmt_id, wanted);
        }
        if !self.terminated {
            self.emit_defers_down_to(defer_mark);
        }
        self.defer_stack.truncate(defer_mark);
        last_val
    }

    fn lower_stmt(&mut self, stmt_id: StmtId, tail_ty: Option<TyId>) -> Option<VReg> {
        let stmt = self.ast.stmt(stmt_id)?.clone();
        match stmt {
            Stmt::Val { init, .. } | Stmt::Var { init, .. } => {
                if let Some(&lid) = self.tproc.stmt_locals.get(&stmt_id) {
                    if let Some(&(slot, ty)) = self.local_slots.get(&lid) {
                        let addr = self.emit_stack_addr(slot);
                        let val = self.lower_expr_coerced(init);
                        self.emit_store_val(addr, val, ty);
                    }
                }
                None
            }
            Stmt::If {
                cond,
                then_blk,
                else_branch,
            } => {
                let c = self.lower_expr(cond);
                let then_bb = self.new_block();
                let else_bb = self.new_block();
                let merge_bb = self.new_block();
                self.terminate(Terminator::Branch {
                    cond: c,
                    then_bb,
                    then_args: vec![],
                    else_bb,
                    else_args: vec![],
                });

                self.switch_block(then_bb);
                let _ = self.lower_block(then_blk, None);
                if !self.terminated {
                    self.terminate(Terminator::Jump {
                        target: merge_bb,
                        args: vec![],
                    });
                }

                self.switch_block(else_bb);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::If(nested) => {
                            let _ = self.lower_stmt(nested, None);
                        }
                        ElseBranch::Block(blk) => {
                            let _ = self.lower_block(blk, None);
                        }
                    }
                }
                if !self.terminated {
                    self.terminate(Terminator::Jump {
                        target: merge_bb,
                        args: vec![],
                    });
                }

                self.switch_block(merge_bb);
                None
            }
            Stmt::Rep { kind, body } => {
                self.lower_rep(stmt_id, kind, body);
                None
            }
            Stmt::Cmp { scrutinee, arms } => {
                let want_val = tail_ty.is_some();
                let rty = tail_ty.unwrap_or(self.typed.types.ty_void);
                let res = self.lower_cmp(scrutinee, &arms, want_val, rty);
                if want_val {
                    res
                } else {
                    None
                }
            }
            Stmt::Ret(expr_opt) => {
                self.lower_return(expr_opt);
                None
            }
            Stmt::AtRet(body) => {
                self.defer_stack.push(body);
                None
            }
            Stmt::Trap(err_expr) => {
                self.lower_trap(err_expr);
                None
            }
            Stmt::Zone { body, .. } | Stmt::Raw(body) => {
                let _ = self.lower_block(body, None);
                None
            }
            Stmt::Break => {
                if let Some(top) = self.loop_stack.last() {
                    let break_bb = top.break_bb;
                    let dmark = top.defer_depth;
                    self.emit_defers_down_to(dmark);
                    self.terminate(Terminator::Jump {
                        target: break_bb,
                        args: vec![],
                    });
                }
                None
            }
            Stmt::Continue => {
                if let Some(top) = self.loop_stack.last() {
                    let cont_bb = top.continue_bb;
                    let dmark = top.defer_depth;
                    self.emit_defers_down_to(dmark);
                    self.terminate(Terminator::Jump {
                        target: cont_bb,
                        args: vec![],
                    });
                }
                None
            }
            Stmt::Assign { target, op, value } => {
                self.lower_assign(target, op, value);
                None
            }
            Stmt::Expr(e) => {
                let v = self.lower_expr_coerced(e);
                if tail_ty.is_some() {
                    Some(v)
                } else {
                    None
                }
            }
        }
    }

    fn lower_rep(&mut self, stmt_id: StmtId, kind: RepKind, body: AstBlockId) {
        let defer_depth = self.defer_stack.len();
        match kind {
            RepKind::Forever => {
                let header = self.new_block();
                let exit = self.new_block();
                self.terminate(Terminator::Jump {
                    target: header,
                    args: vec![],
                });
                self.switch_block(header);
                self.loop_stack.push(LoopTargets {
                    continue_bb: header,
                    break_bb: exit,
                    defer_depth,
                });
                let _ = self.lower_block(body, None);
                let _ = self.loop_stack.pop();
                if !self.terminated {
                    self.terminate(Terminator::Jump {
                        target: header,
                        args: vec![],
                    });
                }
                self.switch_block(exit);
            }
            RepKind::Cond(cond) => {
                let header = self.new_block();
                let body_bb = self.new_block();
                let exit = self.new_block();
                self.terminate(Terminator::Jump {
                    target: header,
                    args: vec![],
                });
                self.switch_block(header);
                let c = self.lower_expr(cond);
                self.terminate(Terminator::Branch {
                    cond: c,
                    then_bb: body_bb,
                    then_args: vec![],
                    else_bb: exit,
                    else_args: vec![],
                });
                self.switch_block(body_bb);
                self.loop_stack.push(LoopTargets {
                    continue_bb: header,
                    break_bb: exit,
                    defer_depth,
                });
                let _ = self.lower_block(body, None);
                let _ = self.loop_stack.pop();
                if !self.terminated {
                    self.terminate(Terminator::Jump {
                        target: header,
                        args: vec![],
                    });
                }
                self.switch_block(exit);
            }
            RepKind::ForIn { iter, .. } => {
                let iter_ty = self.expr_ty(iter);
                let iter_addr = self.lower_expr(iter);
                let (data_ptr, len_val, elem_ty) = match self.typed.types.get(iter_ty) {
                    Ty::Slice(e) => {
                        let ptr = self.new_vreg();
                        self.emit(
                            Some(ptr),
                            IrOp::Load {
                                addr: iter_addr,
                                width: 8,
                                signed: false,
                            },
                        );
                        let len_addr = self.emit_add_const(iter_addr, 8);
                        let len = self.new_vreg();
                        self.emit(
                            Some(len),
                            IrOp::Load {
                                addr: len_addr,
                                width: 8,
                                signed: false,
                            },
                        );
                        (ptr, len, e)
                    }
                    Ty::Array { elem, len } => {
                        let len_v = self.emit_const(i64::try_from(len).unwrap_or(0));
                        (iter_addr, len_v, elem)
                    }
                    _ => return,
                };

                let ptr_slot = self.alloc_slot(8, 8);
                let len_slot = self.alloc_slot(8, 8);
                let idx_slot = self.alloc_slot(8, 8);
                let ptr_s = self.emit_stack_addr(ptr_slot);
                let len_s = self.emit_stack_addr(len_slot);
                let idx_s = self.emit_stack_addr(idx_slot);
                self.emit(
                    None,
                    IrOp::Store {
                        addr: ptr_s,
                        val: data_ptr,
                        width: 8,
                    },
                );
                self.emit(
                    None,
                    IrOp::Store {
                        addr: len_s,
                        val: len_val,
                        width: 8,
                    },
                );
                let zero = self.emit_const(0);
                self.emit(
                    None,
                    IrOp::Store {
                        addr: idx_s,
                        val: zero,
                        width: 8,
                    },
                );

                let header = self.new_block();
                let body_bb = self.new_block();
                let step_bb = self.new_block();
                let exit_bb = self.new_block();
                self.terminate(Terminator::Jump {
                    target: header,
                    args: vec![],
                });

                self.switch_block(header);
                let idx_addr = self.emit_stack_addr(idx_slot);
                let cur_idx = self.new_vreg();
                self.emit(
                    Some(cur_idx),
                    IrOp::Load {
                        addr: idx_addr,
                        width: 8,
                        signed: false,
                    },
                );
                let len_addr = self.emit_stack_addr(len_slot);
                let cur_len = self.new_vreg();
                self.emit(
                    Some(cur_len),
                    IrOp::Load {
                        addr: len_addr,
                        width: 8,
                        signed: false,
                    },
                );
                let cond = self.emit_binop(IrBinOp::ULt, cur_idx, cur_len);
                self.terminate(Terminator::Branch {
                    cond,
                    then_bb: body_bb,
                    then_args: vec![],
                    else_bb: exit_bb,
                    else_args: vec![],
                });

                self.switch_block(body_bb);
                let ptr_addr = self.emit_stack_addr(ptr_slot);
                let base_ptr = self.new_vreg();
                self.emit(
                    Some(base_ptr),
                    IrOp::Load {
                        addr: ptr_addr,
                        width: 8,
                        signed: false,
                    },
                );
                let idx_addr2 = self.emit_stack_addr(idx_slot);
                let i_val = self.new_vreg();
                self.emit(
                    Some(i_val),
                    IrOp::Load {
                        addr: idx_addr2,
                        width: 8,
                        signed: false,
                    },
                );
                let elem_abi = self.typed.types.abi_of(elem_ty);
                let elem_size = elem_abi.size().max(1);
                let offset = if elem_size == 1 {
                    i_val
                } else {
                    let es = self.emit_const(i64::try_from(elem_size).unwrap_or(1));
                    self.emit_binop(IrBinOp::Mul, i_val, es)
                };
                let elem_ptr = self.emit_binop(IrBinOp::Add, base_ptr, offset);
                if let Some(&lid) = self.tproc.stmt_locals.get(&stmt_id) {
                    if let Some(&(bind_slot, _)) = self.local_slots.get(&lid) {
                        let bind_addr = self.emit_stack_addr(bind_slot);
                        match elem_abi {
                            AbiClass::Void => {}
                            AbiClass::Scalar { width, signed, .. } => {
                                let loaded = self.new_vreg();
                                self.emit(
                                    Some(loaded),
                                    IrOp::Load {
                                        addr: elem_ptr,
                                        width,
                                        signed,
                                    },
                                );
                                self.emit(
                                    None,
                                    IrOp::Store {
                                        addr: bind_addr,
                                        val: loaded,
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
                                            dst: bind_addr,
                                            src: elem_ptr,
                                            size: sz,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }

                self.loop_stack.push(LoopTargets {
                    continue_bb: step_bb,
                    break_bb: exit_bb,
                    defer_depth,
                });
                let _ = self.lower_block(body, None);
                let _ = self.loop_stack.pop();
                if !self.terminated {
                    self.terminate(Terminator::Jump {
                        target: step_bb,
                        args: vec![],
                    });
                }

                self.switch_block(step_bb);
                let idx_addr3 = self.emit_stack_addr(idx_slot);
                let old_i = self.new_vreg();
                self.emit(
                    Some(old_i),
                    IrOp::Load {
                        addr: idx_addr3,
                        width: 8,
                        signed: false,
                    },
                );
                let one = self.emit_const(1);
                let next_i = self.emit_binop(IrBinOp::Add, old_i, one);
                self.emit(
                    None,
                    IrOp::Store {
                        addr: idx_addr3,
                        val: next_i,
                        width: 8,
                    },
                );
                self.terminate(Terminator::Jump {
                    target: header,
                    args: vec![],
                });

                self.switch_block(exit_bb);
            }
        }
    }

    fn lower_return(&mut self, expr_opt: Option<ExprId>) {
        let ret_vreg = match self.typed.types.get(self.ret_ty) {
            Ty::ErrorUnion { ok, err } => {
                let payload_off = self.typed.types.error_union_payload_offset(ok, err);
                let ok_val = expr_opt.map(|e| self.lower_expr_coerced(e));
                let dst = match self.ret_mode {
                    PassMode::IndirectPtr { .. } => {
                        self.sret_vreg.unwrap_or_else(|| self.emit_const(0))
                    }
                    _ => {
                        let s = self
                            .alloc_slot(self.ret_abi.size().max(1), self.ret_abi.align().max(1));
                        self.emit_stack_addr(s)
                    }
                };
                let tag0 = self.emit_const(0);
                self.emit(
                    None,
                    IrOp::Store {
                        addr: dst,
                        val: tag0,
                        width: 1,
                    },
                );
                if let Some(v) = ok_val {
                    let paddr = self.emit_add_const(dst, payload_off);
                    self.emit_store_val(paddr, v, ok);
                }
                match self.ret_mode {
                    PassMode::IndirectPtr { .. } => self.sret_vreg,
                    PassMode::DirectReg { width, .. } => {
                        let loaded = self.new_vreg();
                        self.emit(
                            Some(loaded),
                            IrOp::Load {
                                addr: dst,
                                width,
                                signed: false,
                            },
                        );
                        Some(loaded)
                    }
                    PassMode::Void => None,
                }
            }
            _ => match (expr_opt, self.ret_mode) {
                (Some(e), PassMode::IndirectPtr { size, .. }) => {
                    let src = self.lower_expr_coerced(e);
                    if let (Some(sret), Ok(sz)) = (self.sret_vreg, u32::try_from(size)) {
                        if sz > 0 {
                            self.emit(
                                None,
                                IrOp::Memcpy {
                                    dst: sret,
                                    src,
                                    size: sz,
                                },
                            );
                        }
                    }
                    self.sret_vreg
                }
                (Some(e), PassMode::DirectReg { width, signed, .. }) => {
                    let v = self.lower_expr_coerced(e);
                    if matches!(self.ret_abi, AbiClass::Aggregate { .. }) {
                        let loaded = self.new_vreg();
                        self.emit(
                            Some(loaded),
                            IrOp::Load {
                                addr: v,
                                width,
                                signed,
                            },
                        );
                        Some(loaded)
                    } else {
                        Some(v)
                    }
                }
                _ => None,
            },
        };

        self.emit_defers_down_to(0);
        self.terminate(Terminator::Ret(ret_vreg));
    }

    fn lower_trap(&mut self, err_expr: ExprId) {
        let Ty::ErrorUnion { ok, err } = self.typed.types.get(self.ret_ty) else {
            self.terminate(Terminator::TrapAbort);
            return;
        };
        let payload_off = self.typed.types.error_union_payload_offset(ok, err);
        let err_val = self.lower_expr_coerced(err_expr);
        let dst = match self.ret_mode {
            PassMode::IndirectPtr { .. } => self.sret_vreg.unwrap_or_else(|| self.emit_const(0)),
            _ => {
                let s = self.alloc_slot(self.ret_abi.size().max(1), self.ret_abi.align().max(1));
                self.emit_stack_addr(s)
            }
        };
        let tag1 = self.emit_const(1);
        self.emit(
            None,
            IrOp::Store {
                addr: dst,
                val: tag1,
                width: 1,
            },
        );
        let paddr = self.emit_add_const(dst, payload_off);
        self.emit_store_val(paddr, err_val, err);

        let ret_vreg = match self.ret_mode {
            PassMode::IndirectPtr { .. } => self.sret_vreg,
            PassMode::DirectReg { width, .. } => {
                let loaded = self.new_vreg();
                self.emit(
                    Some(loaded),
                    IrOp::Load {
                        addr: dst,
                        width,
                        signed: false,
                    },
                );
                Some(loaded)
            }
            PassMode::Void => None,
        };
        self.emit_defers_down_to(0);
        self.terminate(Terminator::Ret(ret_vreg));
    }

    fn lower_assign(&mut self, target: ExprId, op: AssignOp, value: ExprId) {
        let target_ty = self.expr_ty(target);
        let addr = self.lower_lvalue(target);
        let rhs = self.lower_expr_coerced(value);
        if op == AssignOp::Assign {
            self.emit_store_val(addr, rhs, target_ty);
            return;
        }
        let AbiClass::Scalar { width, signed, .. } = self.typed.types.abi_of(target_ty) else {
            return;
        };
        let lhs = self.new_vreg();
        self.emit(
            Some(lhs),
            IrOp::Load {
                addr,
                width,
                signed,
            },
        );
        let binop = match op {
            AssignOp::Assign => return,
            AssignOp::AddAssign => IrBinOp::Add,
            AssignOp::SubAssign => IrBinOp::Sub,
            AssignOp::MulAssign => IrBinOp::Mul,
            AssignOp::DivAssign => {
                if signed {
                    IrBinOp::SDiv
                } else {
                    IrBinOp::UDiv
                }
            }
            AssignOp::RemAssign => {
                if signed {
                    IrBinOp::SMod
                } else {
                    IrBinOp::UMod
                }
            }
            AssignOp::BitAndAssign => IrBinOp::BitAnd,
            AssignOp::BitOrAssign => IrBinOp::BitOr,
            AssignOp::BitXorAssign => IrBinOp::BitXor,
            AssignOp::ShlAssign => IrBinOp::Shl,
            AssignOp::ShrAssign => {
                if signed {
                    IrBinOp::AShr
                } else {
                    IrBinOp::LShr
                }
            }
        };
        let res = self.emit_binop(binop, lhs, rhs);
        self.emit(
            None,
            IrOp::Store {
                addr,
                val: res,
                width,
            },
        );
    }

    fn lower_lvalue(&mut self, expr_id: ExprId) -> VReg {
        let Some(expr) = self.ast.expr(expr_id).cloned() else {
            return self.emit_const(0);
        };
        match expr {
            Expr::Ident(_) => {
                if let Some(&Resolution::Local(lid)) = self.typed.resolutions.get(&expr_id) {
                    if let Some(&(slot, _)) = self.local_slots.get(&lid) {
                        return self.emit_stack_addr(slot);
                    }
                }
                self.emit_const(0)
            }
            Expr::Field { base, field } => {
                let bty = self.expr_ty(base);
                let baddr = self.lower_lvalue(base);
                if let Ty::Data(did) = self.typed.types.get(bty) {
                    if let Some(dinfo) = self.typed.types.data(did) {
                        if let Some(fl) = dinfo.fields.iter().find(|fl| fl.name == field) {
                            return self.emit_add_const(baddr, fl.offset);
                        }
                    }
                }
                baddr
            }
            Expr::Index { base, index } => {
                let bty = self.expr_ty(base);
                let idx_val = self.lower_expr(index);
                match self.typed.types.get(bty) {
                    Ty::Slice(elem) => {
                        let saddr = self.lower_expr(base);
                        let ptr = self.new_vreg();
                        self.emit(
                            Some(ptr),
                            IrOp::Load {
                                addr: saddr,
                                width: 8,
                                signed: false,
                            },
                        );
                        let len_addr = self.emit_add_const(saddr, 8);
                        let len = self.new_vreg();
                        self.emit(
                            Some(len),
                            IrOp::Load {
                                addr: len_addr,
                                width: 8,
                                signed: false,
                            },
                        );
                        self.emit(None, IrOp::BoundsCheck { idx: idx_val, len });
                        let esz = self.typed.types.abi_of(elem).size().max(1);
                        let off = if esz == 1 {
                            idx_val
                        } else {
                            let c = self.emit_const(i64::try_from(esz).unwrap_or(1));
                            self.emit_binop(IrBinOp::Mul, idx_val, c)
                        };
                        self.emit_binop(IrBinOp::Add, ptr, off)
                    }
                    Ty::Array { elem, len } => {
                        let base_addr = self.lower_lvalue(base);
                        let len_v = self.emit_const(i64::try_from(len).unwrap_or(0));
                        self.emit(
                            None,
                            IrOp::BoundsCheck {
                                idx: idx_val,
                                len: len_v,
                            },
                        );
                        let esz = self.typed.types.abi_of(elem).size().max(1);
                        let off = if esz == 1 {
                            idx_val
                        } else {
                            let c = self.emit_const(i64::try_from(esz).unwrap_or(1));
                            self.emit_binop(IrBinOp::Mul, idx_val, c)
                        };
                        self.emit_binop(IrBinOp::Add, base_addr, off)
                    }
                    Ty::Ptr(elem) => {
                        let ptr = self.lower_expr(base);
                        let esz = self.typed.types.abi_of(elem).size().max(1);
                        let off = if esz == 1 {
                            idx_val
                        } else {
                            let c = self.emit_const(i64::try_from(esz).unwrap_or(1));
                            self.emit_binop(IrBinOp::Mul, idx_val, c)
                        };
                        self.emit_binop(IrBinOp::Add, ptr, off)
                    }
                    _ => self.emit_const(0),
                }
            }
            Expr::Unary {
                op: UnaryOp::Deref,
                operand,
            } => self.lower_expr(operand),
            _ => self.lower_expr(expr_id),
        }
    }

    fn lower_expr_coerced(&mut self, expr_id: ExprId) -> VReg {
        let val = self.lower_expr(expr_id);
        if self.typed.coerce_array_to_slice.contains(&expr_id) {
            if let Ty::Array { len, .. } = self.typed.types.get(self.expr_ty(expr_id)) {
                let slice_slot = self.alloc_slot(16, 8);
                let saddr = self.emit_stack_addr(slice_slot);
                self.emit(
                    None,
                    IrOp::Store {
                        addr: saddr,
                        val,
                        width: 8,
                    },
                );
                let len_addr = self.emit_add_const(saddr, 8);
                let len_v = self.emit_const(i64::try_from(len).unwrap_or(0));
                self.emit(
                    None,
                    IrOp::Store {
                        addr: len_addr,
                        val: len_v,
                        width: 8,
                    },
                );
                return saddr;
            }
        }
        val
    }

    fn lower_expr(&mut self, expr_id: ExprId) -> VReg {
        let Some(expr) = self.ast.expr(expr_id).cloned() else {
            return self.emit_const(0);
        };
        let ty = self.expr_ty(expr_id);
        let abi = self.typed.types.abi_of(ty);

        match expr {
            Expr::IntLit(v) => self.emit_const(i64::from_ne_bytes(v.to_ne_bytes())),
            Expr::FloatLit(f) => self.emit_const(i64::from_ne_bytes(f.to_bits().to_ne_bytes())),
            Expr::BoolLit(b) => self.emit_const(i64::from(b)),
            Expr::CharLit(c) => self.emit_const(i64::from(c)),
            Expr::StrLit(bytes) => {
                let len = i64::try_from(bytes.len()).unwrap_or(0);
                let rid = RodataId::from_index(self.rodata.len()).unwrap_or_else(|| unreachable!());
                self.rodata.push(bytes);
                let ptr = self.new_vreg();
                self.emit(Some(ptr), IrOp::ConstRodata(rid));
                let slot = self.alloc_slot(16, 8);
                let saddr = self.emit_stack_addr(slot);
                self.emit(
                    None,
                    IrOp::Store {
                        addr: saddr,
                        val: ptr,
                        width: 8,
                    },
                );
                let len_addr = self.emit_add_const(saddr, 8);
                let len_v = self.emit_const(len);
                self.emit(
                    None,
                    IrOp::Store {
                        addr: len_addr,
                        val: len_v,
                        width: 8,
                    },
                );
                saddr
            }
            Expr::Zero => match abi {
                AbiClass::Void | AbiClass::Scalar { .. } => self.emit_const(0),
                AbiClass::Aggregate { size, align } => {
                    let slot = self.alloc_slot(size.max(1), align.max(1));
                    let addr = self.emit_stack_addr(slot);
                    if let Ok(sz) = u32::try_from(size) {
                        if sz > 0 {
                            self.emit(
                                None,
                                IrOp::Memzero {
                                    dst: addr,
                                    size: sz,
                                },
                            );
                        }
                    }
                    addr
                }
            },
            Expr::Ident(_) => {
                if let Some(&Resolution::Local(lid)) = self.typed.resolutions.get(&expr_id) {
                    if let Some(&(slot, _)) = self.local_slots.get(&lid) {
                        let addr = self.emit_stack_addr(slot);
                        return match abi {
                            AbiClass::Scalar { width, signed, .. } => {
                                let d = self.new_vreg();
                                self.emit(
                                    Some(d),
                                    IrOp::Load {
                                        addr,
                                        width,
                                        signed,
                                    },
                                );
                                d
                            }
                            AbiClass::Aggregate { .. } | AbiClass::Void => addr,
                        };
                    }
                }
                self.emit_const(0)
            }
            Expr::Unary { op, operand } => match op {
                UnaryOp::Neg => {
                    let v = self.lower_expr(operand);
                    let d = self.new_vreg();
                    self.emit(
                        Some(d),
                        IrOp::Unary {
                            op: IrUnaryOp::Neg,
                            src: v,
                        },
                    );
                    d
                }
                UnaryOp::Not => {
                    let v = self.lower_expr(operand);
                    let d = self.new_vreg();
                    self.emit(
                        Some(d),
                        IrOp::Unary {
                            op: IrUnaryOp::Not,
                            src: v,
                        },
                    );
                    d
                }
                UnaryOp::BitNot => {
                    let v = self.lower_expr(operand);
                    let d = self.new_vreg();
                    self.emit(
                        Some(d),
                        IrOp::Unary {
                            op: IrUnaryOp::BitNot,
                            src: v,
                        },
                    );
                    d
                }
                UnaryOp::AddrOf => self.lower_lvalue(operand),
                UnaryOp::Deref => {
                    let ptr = self.lower_expr(operand);
                    match abi {
                        AbiClass::Scalar { width, signed, .. } => {
                            let d = self.new_vreg();
                            self.emit(
                                Some(d),
                                IrOp::Load {
                                    addr: ptr,
                                    width,
                                    signed,
                                },
                            );
                            d
                        }
                        AbiClass::Aggregate { .. } | AbiClass::Void => ptr,
                    }
                }
            },
            Expr::Binary { op, lhs, rhs } => self.lower_binary(op, lhs, rhs),
            Expr::Call { callee, args } => self.lower_call(expr_id, callee, &args, ty),
            Expr::Index { .. } => {
                let addr = self.lower_lvalue(expr_id);
                match abi {
                    AbiClass::Scalar { width, signed, .. } => {
                        let d = self.new_vreg();
                        self.emit(
                            Some(d),
                            IrOp::Load {
                                addr,
                                width,
                                signed,
                            },
                        );
                        d
                    }
                    AbiClass::Aggregate { .. } | AbiClass::Void => addr,
                }
            }
            Expr::Field { base, field } => {
                if let Some(&Resolution::FlagVariant { tag, .. }) =
                    self.typed.resolutions.get(&expr_id)
                {
                    return self.emit_const(i64::from(tag));
                }
                let bty = self.expr_ty(base);
                match self.typed.types.get(bty) {
                    Ty::Slice(_) => {
                        let saddr = self.lower_expr(base);
                        let len_addr = self.emit_add_const(saddr, 8);
                        let d = self.new_vreg();
                        self.emit(
                            Some(d),
                            IrOp::Load {
                                addr: len_addr,
                                width: 8,
                                signed: false,
                            },
                        );
                        return d;
                    }
                    Ty::Array { len, .. } => {
                        return self.emit_const(i64::try_from(len).unwrap_or(0));
                    }
                    _ => {}
                }
                let baddr = self.lower_expr(base);
                let mut offset = 0u64;
                if let Ty::Data(did) = self.typed.types.get(bty) {
                    if let Some(dinfo) = self.typed.types.data(did) {
                        if let Some(fl) = dinfo.fields.iter().find(|fl| fl.name == field) {
                            offset = fl.offset;
                        }
                    }
                }
                let faddr = self.emit_add_const(baddr, offset);
                match abi {
                    AbiClass::Scalar { width, signed, .. } => {
                        let d = self.new_vreg();
                        self.emit(
                            Some(d),
                            IrOp::Load {
                                addr: faddr,
                                width,
                                signed,
                            },
                        );
                        d
                    }
                    AbiClass::Aggregate { .. } | AbiClass::Void => faddr,
                }
            }
            Expr::StructLit { fields, .. } => {
                let slot = self.alloc_slot(abi.size().max(1), abi.align().max(1));
                let saddr = self.emit_stack_addr(slot);
                if let Ok(sz) = u32::try_from(abi.size()) {
                    if sz > 0 {
                        self.emit(
                            None,
                            IrOp::Memzero {
                                dst: saddr,
                                size: sz,
                            },
                        );
                    }
                }
                if let Ty::Data(did) = self.typed.types.get(ty) {
                    if let Some(dinfo) = self.typed.types.data(did).cloned() {
                        for &(fname, fexpr, _) in &fields {
                            if let Some(fl) = dinfo.fields.iter().find(|fl| fl.name == fname) {
                                let v = self.lower_expr_coerced(fexpr);
                                let faddr = self.emit_add_const(saddr, fl.offset);
                                self.emit_store_val(faddr, v, fl.ty);
                            }
                        }
                    }
                }
                saddr
            }
            Expr::ArrayLit(elems) => {
                let slot = self.alloc_slot(abi.size().max(1), abi.align().max(1));
                let saddr = self.emit_stack_addr(slot);
                let elem_ty = match self.typed.types.get(ty) {
                    Ty::Array { elem, .. } => elem,
                    _ => self.typed.types.ty_u8,
                };
                let esz = self.typed.types.abi_of(elem_ty).size().max(1);
                for (i, &e) in elems.iter().enumerate() {
                    let v = self.lower_expr_coerced(e);
                    let off = u64::try_from(i).unwrap_or(0).saturating_mul(esz);
                    let eaddr = self.emit_add_const(saddr, off);
                    self.emit_store_val(eaddr, v, elem_ty);
                }
                saddr
            }
            Expr::Catch {
                expr: inner,
                err_binding: _,
                handler,
            } => {
                let union_ty = self.expr_ty(inner);
                let (ok_ty, err_ty) = match self.typed.types.get(union_ty) {
                    Ty::ErrorUnion { ok, err } => (ok, err),
                    _ => return self.emit_const(0),
                };
                let payload_off = self.typed.types.error_union_payload_offset(ok_ty, err_ty);
                let uaddr = self.lower_expr(inner);
                let u_slot = self.alloc_slot(8, 8);
                let us_addr = self.emit_stack_addr(u_slot);
                self.emit(
                    None,
                    IrOp::Store {
                        addr: us_addr,
                        val: uaddr,
                        width: 8,
                    },
                );

                let ok_abi = self.typed.types.abi_of(ok_ty);
                let res_slot = self.alloc_slot(ok_abi.size().max(1), ok_abi.align().max(1));

                let tag = self.new_vreg();
                self.emit(
                    Some(tag),
                    IrOp::Load {
                        addr: uaddr,
                        width: 1,
                        signed: false,
                    },
                );
                let z0 = self.emit_const(0);
                let is_ok = self.emit_binop(IrBinOp::Eq, tag, z0);

                let ok_bb = self.new_block();
                let err_bb = self.new_block();
                let merge_bb = self.new_block();
                self.terminate(Terminator::Branch {
                    cond: is_ok,
                    then_bb: ok_bb,
                    then_args: vec![],
                    else_bb: err_bb,
                    else_args: vec![],
                });

                self.switch_block(ok_bb);
                let us1 = self.emit_stack_addr(u_slot);
                let ua1 = self.new_vreg();
                self.emit(
                    Some(ua1),
                    IrOp::Load {
                        addr: us1,
                        width: 8,
                        signed: false,
                    },
                );
                let p1 = self.emit_add_const(ua1, payload_off);
                let raddr1 = self.emit_stack_addr(res_slot);
                match ok_abi {
                    AbiClass::Void => {}
                    AbiClass::Scalar { width, signed, .. } => {
                        let v = self.new_vreg();
                        self.emit(
                            Some(v),
                            IrOp::Load {
                                addr: p1,
                                width,
                                signed,
                            },
                        );
                        self.emit(
                            None,
                            IrOp::Store {
                                addr: raddr1,
                                val: v,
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
                                    dst: raddr1,
                                    src: p1,
                                    size: sz,
                                },
                            );
                        }
                    }
                }
                self.terminate(Terminator::Jump {
                    target: merge_bb,
                    args: vec![],
                });

                self.switch_block(err_bb);
                let us2 = self.emit_stack_addr(u_slot);
                let ua2 = self.new_vreg();
                self.emit(
                    Some(ua2),
                    IrOp::Load {
                        addr: us2,
                        width: 8,
                        signed: false,
                    },
                );
                let ep = self.emit_add_const(ua2, payload_off);
                if let Some(&lid) = self.tproc.expr_locals.get(&expr_id) {
                    if let Some(&(eslot, _)) = self.local_slots.get(&lid) {
                        let eaddr = self.emit_stack_addr(eslot);
                        match self.typed.types.abi_of(err_ty) {
                            AbiClass::Void => {}
                            AbiClass::Scalar { width, signed, .. } => {
                                let ev = self.new_vreg();
                                self.emit(
                                    Some(ev),
                                    IrOp::Load {
                                        addr: ep,
                                        width,
                                        signed,
                                    },
                                );
                                self.emit(
                                    None,
                                    IrOp::Store {
                                        addr: eaddr,
                                        val: ev,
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
                                            dst: eaddr,
                                            src: ep,
                                            size: sz,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
                if let Some(hv) = self.lower_block(handler, Some(ok_ty)) {
                    let raddr2 = self.emit_stack_addr(res_slot);
                    self.emit_store_val(raddr2, hv, ok_ty);
                }
                if !self.terminated {
                    self.terminate(Terminator::Jump {
                        target: merge_bb,
                        args: vec![],
                    });
                }

                self.switch_block(merge_bb);
                let raddr = self.emit_stack_addr(res_slot);
                match ok_abi {
                    AbiClass::Scalar { width, signed, .. } => {
                        let out = self.new_vreg();
                        self.emit(
                            Some(out),
                            IrOp::Load {
                                addr: raddr,
                                width,
                                signed,
                            },
                        );
                        out
                    }
                    AbiClass::Aggregate { .. } | AbiClass::Void => raddr,
                }
            }
            Expr::CmpExpr { scrutinee, arms } => self
                .lower_cmp(scrutinee, &arms, true, ty)
                .unwrap_or_else(|| self.emit_const(0)),
            Expr::LdVol(ptr) => {
                let p = self.lower_expr(ptr);
                let (width, signed) = match abi {
                    AbiClass::Scalar { width, signed, .. } => (width, signed),
                    _ => (8, false),
                };
                let d = self.new_vreg();
                self.emit(
                    Some(d),
                    IrOp::LoadVol {
                        addr: p,
                        width,
                        signed,
                    },
                );
                d
            }
            Expr::StVol { ptr, val } => {
                let p = self.lower_expr(ptr);
                let v = self.lower_expr(val);
                let vty = self.expr_ty(val);
                let width = match self.typed.types.abi_of(vty) {
                    AbiClass::Scalar { width, .. } => width,
                    _ => 8,
                };
                self.emit(
                    None,
                    IrOp::StoreVol {
                        addr: p,
                        val: v,
                        width,
                    },
                );
                self.emit_const(0)
            }
            Expr::SizeOf(_) | Expr::AlignOf(_) => {
                let val = self.typed.const_eval.get(&expr_id).copied().unwrap_or(0);
                self.emit_const(i64::try_from(val).unwrap_or(0))
            }
        }
    }

    fn lower_binary(&mut self, op: BinaryOp, lhs: ExprId, rhs: ExprId) -> VReg {
        if matches!(op, BinaryOp::And | BinaryOp::Or) {
            let res_slot = self.alloc_slot(1, 1);
            let lval = self.lower_expr(lhs);
            let raddr0 = self.emit_stack_addr(res_slot);
            self.emit(
                None,
                IrOp::Store {
                    addr: raddr0,
                    val: lval,
                    width: 1,
                },
            );
            let rhs_bb = self.new_block();
            let merge_bb = self.new_block();
            if op == BinaryOp::And {
                self.terminate(Terminator::Branch {
                    cond: lval,
                    then_bb: rhs_bb,
                    then_args: vec![],
                    else_bb: merge_bb,
                    else_args: vec![],
                });
            } else {
                self.terminate(Terminator::Branch {
                    cond: lval,
                    then_bb: merge_bb,
                    then_args: vec![],
                    else_bb: rhs_bb,
                    else_args: vec![],
                });
            }
            self.switch_block(rhs_bb);
            let rval = self.lower_expr(rhs);
            let raddr1 = self.emit_stack_addr(res_slot);
            self.emit(
                None,
                IrOp::Store {
                    addr: raddr1,
                    val: rval,
                    width: 1,
                },
            );
            self.terminate(Terminator::Jump {
                target: merge_bb,
                args: vec![],
            });
            self.switch_block(merge_bb);
            let raddr2 = self.emit_stack_addr(res_slot);
            let out = self.new_vreg();
            self.emit(
                Some(out),
                IrOp::Load {
                    addr: raddr2,
                    width: 1,
                    signed: false,
                },
            );
            return out;
        }

        let lty = self.expr_ty(lhs);
        let lv = self.lower_expr(lhs);
        let rv = self.lower_expr(rhs);

        if let Ty::Ptr(elem) = self.typed.types.get(lty) {
            let esz = self.typed.types.abi_of(elem).size().max(1);
            let scaled = if esz == 1 {
                rv
            } else {
                let c = self.emit_const(i64::try_from(esz).unwrap_or(1));
                self.emit_binop(IrBinOp::Mul, rv, c)
            };
            let bop = if op == BinaryOp::Sub {
                IrBinOp::Sub
            } else {
                IrBinOp::Add
            };
            return self.emit_binop(bop, lv, scaled);
        }

        let signed = matches!(
            self.typed.types.abi_of(lty),
            AbiClass::Scalar { signed: true, .. }
        );
        let bop = match op {
            BinaryOp::Add => IrBinOp::Add,
            BinaryOp::Sub => IrBinOp::Sub,
            BinaryOp::Mul => IrBinOp::Mul,
            BinaryOp::Div => {
                if signed {
                    IrBinOp::SDiv
                } else {
                    IrBinOp::UDiv
                }
            }
            BinaryOp::Rem => {
                if signed {
                    IrBinOp::SMod
                } else {
                    IrBinOp::UMod
                }
            }
            BinaryOp::BitAnd => IrBinOp::BitAnd,
            BinaryOp::BitOr => IrBinOp::BitOr,
            BinaryOp::BitXor => IrBinOp::BitXor,
            BinaryOp::Shl => IrBinOp::Shl,
            BinaryOp::Shr => {
                if signed {
                    IrBinOp::AShr
                } else {
                    IrBinOp::LShr
                }
            }
            BinaryOp::Eq => IrBinOp::Eq,
            BinaryOp::Ne => IrBinOp::Ne,
            BinaryOp::Lt => {
                if signed {
                    IrBinOp::SLt
                } else {
                    IrBinOp::ULt
                }
            }
            BinaryOp::Le => {
                if signed {
                    IrBinOp::SLe
                } else {
                    IrBinOp::ULe
                }
            }
            BinaryOp::Gt => {
                if signed {
                    IrBinOp::SGt
                } else {
                    IrBinOp::UGt
                }
            }
            BinaryOp::Ge => {
                if signed {
                    IrBinOp::SGe
                } else {
                    IrBinOp::UGe
                }
            }
            BinaryOp::And | BinaryOp::Or => unreachable!(),
        };
        self.emit_binop(bop, lv, rv)
    }

    fn lower_cmp(
        &mut self,
        scrutinee: ExprId,
        arms: &[CmpArm],
        want_val: bool,
        res_ty: TyId,
    ) -> Option<VReg> {
        let sty = self.expr_ty(scrutinee);
        let sval = self.lower_expr(scrutinee);
        let s_slot = self.alloc_slot(8, 8);
        let saddr = self.emit_stack_addr(s_slot);
        self.emit(
            None,
            IrOp::Store {
                addr: saddr,
                val: sval,
                width: 8,
            },
        );

        let res_abi = self.typed.types.abi_of(res_ty);
        let res_slot = if want_val && res_abi != AbiClass::Void {
            Some(self.alloc_slot(res_abi.size().max(1), res_abi.align().max(1)))
        } else {
            None
        };

        let merge_bb = self.new_block();
        for arm in arms {
            let arm_bb = self.new_block();
            let next_bb = self.new_block();
            match &arm.pattern {
                Pattern::Wildcard(_) => {
                    self.terminate(Terminator::Jump {
                        target: arm_bb,
                        args: vec![],
                    });
                }
                pat => {
                    let pat_val = self.pattern_const(pat, sty);
                    let sa = self.emit_stack_addr(s_slot);
                    let sv = self.new_vreg();
                    self.emit(
                        Some(sv),
                        IrOp::Load {
                            addr: sa,
                            width: 8,
                            signed: false,
                        },
                    );
                    let pv = self.emit_const(pat_val);
                    let eq = self.emit_binop(IrBinOp::Eq, sv, pv);
                    self.terminate(Terminator::Branch {
                        cond: eq,
                        then_bb: arm_bb,
                        then_args: vec![],
                        else_bb: next_bb,
                        else_args: vec![],
                    });
                }
            }

            self.switch_block(arm_bb);
            let arm_val = match arm.body {
                CmpArmBody::Block(b) => {
                    self.lower_block(b, if want_val { Some(res_ty) } else { None })
                }
                CmpArmBody::Expr(e) => Some(self.lower_expr_coerced(e)),
            };
            if let (Some(rs), Some(v)) = (res_slot, arm_val) {
                let raddr = self.emit_stack_addr(rs);
                self.emit_store_val(raddr, v, res_ty);
            }
            if !self.terminated {
                self.terminate(Terminator::Jump {
                    target: merge_bb,
                    args: vec![],
                });
            }

            self.switch_block(next_bb);
        }
        if !self.terminated {
            self.terminate(Terminator::Jump {
                target: merge_bb,
                args: vec![],
            });
        }

        self.switch_block(merge_bb);
        res_slot.map(|rs| {
            let raddr = self.emit_stack_addr(rs);
            match res_abi {
                AbiClass::Scalar { width, signed, .. } => {
                    let out = self.new_vreg();
                    self.emit(
                        Some(out),
                        IrOp::Load {
                            addr: raddr,
                            width,
                            signed,
                        },
                    );
                    out
                }
                AbiClass::Aggregate { .. } | AbiClass::Void => raddr,
            }
        })
    }

    fn pattern_const(&self, pat: &Pattern, sty: TyId) -> i64 {
        match pat {
            Pattern::Wildcard(_) => 0,
            Pattern::IntLit(v, _) => i64::from_ne_bytes(v.to_ne_bytes()),
            Pattern::BoolLit(b, _) => i64::from(*b),
            Pattern::CharLit(c, _) => i64::from(*c),
            Pattern::FlagVariant { variant, .. } => {
                if let Ty::Flag(fid) = self.typed.types.get(sty) {
                    if let Some(finfo) = self.typed.types.flag(fid) {
                        if let Some(&(_, tag, _)) =
                            finfo.variants.iter().find(|(vn, _, _)| vn == variant)
                        {
                            return i64::from(tag);
                        }
                    }
                }
                0
            }
        }
    }

    fn lower_call(
        &mut self,
        expr_id: ExprId,
        callee: ExprId,
        args: &[ExprId],
        ret_ty: TyId,
    ) -> VReg {
        let Some(&res) = self.typed.resolutions.get(&callee) else {
            return self.emit_const(0);
        };
        match res {
            Resolution::Cast(target_ty) => {
                let Some(&arg) = args.first() else {
                    return self.emit_const(0);
                };
                let src_ty = self.expr_ty(arg);
                let v = self.lower_expr(arg);
                let (fw, fs) = match self.typed.types.abi_of(src_ty) {
                    AbiClass::Scalar { width, signed, .. } => (width, signed),
                    _ => (8, false),
                };
                let (tw, ts) = match self.typed.types.abi_of(target_ty) {
                    AbiClass::Scalar { width, signed, .. } => (width, signed),
                    _ => (8, false),
                };
                let d = self.new_vreg();
                self.emit(
                    Some(d),
                    IrOp::Cast {
                        src: v,
                        from_width: fw,
                        from_signed: fs,
                        to_width: tw,
                        to_signed: ts,
                    },
                );
                d
            }
            Resolution::Proc(pid) => self.lower_proc_call(pid, args, ret_ty),
            Resolution::Intrinsic(intr) => self.lower_intrinsic_call(intr, args, expr_id),
            _ => self.emit_const(0),
        }
    }

    fn lower_proc_call(&mut self, pid: ProcId, args: &[ExprId], ret_ty: TyId) -> VReg {
        let ret_abi = self.typed.types.abi_of(ret_ty);
        let ret_mode = ret_abi.pass_mode();
        let mut lowered_args = Vec::with_capacity(args.len() + 1);

        let sret_slot = if let PassMode::IndirectPtr { size, align } = ret_mode {
            let slot = self.alloc_slot(size.max(1), align.max(1));
            let saddr = self.emit_stack_addr(slot);
            lowered_args.push(saddr);
            Some(slot)
        } else {
            None
        };

        let param_tys: Vec<TyId> = self
            .typed
            .procs
            .get(pid.index())
            .map(|p| p.sig.params.iter().map(|&(_, t)| t).collect())
            .unwrap_or_default();

        for (&arg, &pty) in args.iter().zip(param_tys.iter()) {
            let v = self.lower_expr_coerced(arg);
            let pabi = self.typed.types.abi_of(pty);
            match (pabi, pabi.pass_mode()) {
                (_, PassMode::Void) => {}
                (AbiClass::Aggregate { .. }, PassMode::DirectReg { width, .. }) => {
                    let packed = self.new_vreg();
                    self.emit(
                        Some(packed),
                        IrOp::Load {
                            addr: v,
                            width,
                            signed: false,
                        },
                    );
                    lowered_args.push(packed);
                }
                (AbiClass::Aggregate { size, align }, PassMode::IndirectPtr { .. }) => {
                    let copy_slot = self.alloc_slot(size.max(1), align.max(1));
                    let caddr = self.emit_stack_addr(copy_slot);
                    if let Ok(sz) = u32::try_from(size) {
                        if sz > 0 {
                            self.emit(
                                None,
                                IrOp::Memcpy {
                                    dst: caddr,
                                    src: v,
                                    size: sz,
                                },
                            );
                        }
                    }
                    lowered_args.push(caddr);
                }
                _ => lowered_args.push(v),
            }
        }

        let (args_start, args_len) = self.push_call_args(&lowered_args);
        let proc_idx = u32::try_from(pid.index()).unwrap_or(0);
        let dst = if ret_mode == PassMode::Void {
            None
        } else {
            Some(self.new_vreg())
        };
        self.emit(
            dst,
            IrOp::Call {
                proc_idx,
                args_start,
                args_len,
            },
        );

        match (ret_abi, ret_mode, sret_slot) {
            (_, PassMode::IndirectPtr { .. }, Some(slot)) => self.emit_stack_addr(slot),
            (AbiClass::Aggregate { size, align }, PassMode::DirectReg { width, .. }, None) => {
                let slot = self.alloc_slot(size.max(1), align.max(1));
                let saddr = self.emit_stack_addr(slot);
                if let Some(rv) = dst {
                    self.emit(
                        None,
                        IrOp::Store {
                            addr: saddr,
                            val: rv,
                            width,
                        },
                    );
                }
                saddr
            }
            _ => dst.unwrap_or_else(|| self.emit_const(0)),
        }
    }

    fn lower_intrinsic_call(
        &mut self,
        intr: SysIntrinsic,
        args: &[ExprId],
        _expr_id: ExprId,
    ) -> VReg {
        match intr {
            SysIntrinsic::IoOut | SysIntrinsic::IoErr => {
                let stderr = intr == SysIntrinsic::IoErr;
                for &arg in args {
                    let aty = self.expr_ty(arg);
                    let v = self.lower_expr_coerced(arg);
                    match self.typed.types.get(aty) {
                        Ty::Slice(_) | Ty::Array { .. } => {
                            let ptr = self.new_vreg();
                            self.emit(
                                Some(ptr),
                                IrOp::Load {
                                    addr: v,
                                    width: 8,
                                    signed: false,
                                },
                            );
                            let la = self.emit_add_const(v, 8);
                            let len = self.new_vreg();
                            self.emit(
                                Some(len),
                                IrOp::Load {
                                    addr: la,
                                    width: 8,
                                    signed: false,
                                },
                            );
                            let (s, l) = self.push_call_args(&[ptr, len]);
                            self.emit(
                                None,
                                IrOp::SysCall {
                                    kind: SysCallKind::IoWriteBytes { stderr },
                                    args_start: s,
                                    args_len: l,
                                },
                            );
                        }
                        Ty::Bool => {
                            let (s, l) = self.push_call_args(&[v]);
                            self.emit(
                                None,
                                IrOp::SysCall {
                                    kind: SysCallKind::IoWriteBool { stderr },
                                    args_start: s,
                                    args_len: l,
                                },
                            );
                        }
                        _ => {
                            let signed = matches!(
                                self.typed.types.abi_of(aty),
                                AbiClass::Scalar { signed: true, .. }
                            );
                            let (s, l) = self.push_call_args(&[v]);
                            self.emit(
                                None,
                                IrOp::SysCall {
                                    kind: SysCallKind::IoWriteInt { stderr, signed },
                                    args_start: s,
                                    args_len: l,
                                },
                            );
                        }
                    }
                }
                let (s, l) = self.push_call_args(&[]);
                self.emit(
                    None,
                    IrOp::SysCall {
                        kind: SysCallKind::IoWriteNewline { stderr },
                        args_start: s,
                        args_len: l,
                    },
                );
                self.emit_const(0)
            }
            SysIntrinsic::IoRead => {
                if let Some(&arg) = args.first() {
                    let v = self.lower_expr_coerced(arg);
                    let ptr = self.new_vreg();
                    self.emit(
                        Some(ptr),
                        IrOp::Load {
                            addr: v,
                            width: 8,
                            signed: false,
                        },
                    );
                    let la = self.emit_add_const(v, 8);
                    let len = self.new_vreg();
                    self.emit(
                        Some(len),
                        IrOp::Load {
                            addr: la,
                            width: 8,
                            signed: false,
                        },
                    );
                    let (s, l) = self.push_call_args(&[ptr, len]);
                    let d = self.new_vreg();
                    self.emit(
                        Some(d),
                        IrOp::SysCall {
                            kind: SysCallKind::IoRead,
                            args_start: s,
                            args_len: l,
                        },
                    );
                    return d;
                }
                self.emit_const(0)
            }
            SysIntrinsic::IoClear | SysIntrinsic::MemZero => {
                if let Some(&arg) = args.first() {
                    let v = self.lower_expr_coerced(arg);
                    let ptr = self.new_vreg();
                    self.emit(
                        Some(ptr),
                        IrOp::Load {
                            addr: v,
                            width: 8,
                            signed: false,
                        },
                    );
                    let la = self.emit_add_const(v, 8);
                    let len = self.new_vreg();
                    self.emit(
                        Some(len),
                        IrOp::Load {
                            addr: la,
                            width: 8,
                            signed: false,
                        },
                    );
                    let (s, l) = self.push_call_args(&[ptr, len]);
                    self.emit(
                        None,
                        IrOp::SysCall {
                            kind: SysCallKind::MemZeroDyn,
                            args_start: s,
                            args_len: l,
                        },
                    );
                }
                self.emit_const(0)
            }
            SysIntrinsic::MemCopy | SysIntrinsic::MemEq => {
                if let (Some(&a0), Some(&a1)) = (args.first(), args.get(1)) {
                    let v0 = self.lower_expr_coerced(a0);
                    let v1 = self.lower_expr_coerced(a1);
                    let p0 = self.new_vreg();
                    self.emit(
                        Some(p0),
                        IrOp::Load {
                            addr: v0,
                            width: 8,
                            signed: false,
                        },
                    );
                    let la0 = self.emit_add_const(v0, 8);
                    let l0 = self.new_vreg();
                    self.emit(
                        Some(l0),
                        IrOp::Load {
                            addr: la0,
                            width: 8,
                            signed: false,
                        },
                    );

                    let p1 = self.new_vreg();
                    self.emit(
                        Some(p1),
                        IrOp::Load {
                            addr: v1,
                            width: 8,
                            signed: false,
                        },
                    );
                    let la1 = self.emit_add_const(v1, 8);
                    let l1 = self.new_vreg();
                    self.emit(
                        Some(l1),
                        IrOp::Load {
                            addr: la1,
                            width: 8,
                            signed: false,
                        },
                    );

                    let (s, l) = self.push_call_args(&[p0, l0, p1, l1]);
                    let d = self.new_vreg();
                    let kind = if intr == SysIntrinsic::MemCopy {
                        SysCallKind::MemCopyDyn
                    } else {
                        SysCallKind::MemEqDyn
                    };
                    self.emit(
                        Some(d),
                        IrOp::SysCall {
                            kind,
                            args_start: s,
                            args_len: l,
                        },
                    );
                    return d;
                }
                self.emit_const(0)
            }
            SysIntrinsic::OsExit => {
                let code = args
                    .first()
                    .map(|&a| self.lower_expr(a))
                    .unwrap_or_else(|| self.emit_const(0));
                let (s, l) = self.push_call_args(&[code]);
                self.emit(
                    None,
                    IrOp::SysCall {
                        kind: SysCallKind::OsExit,
                        args_start: s,
                        args_len: l,
                    },
                );
                self.emit_const(0)
            }
        }
    }
}
