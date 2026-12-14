use super::{FnLowerer, LoopTargets};
use crate::{IrBinOp, IrOp, Terminator, VReg};
use billet_ast::{AssignOp, BlockId as AstBlockId, ElseBranch, ExprId, RepKind, Stmt, StmtId};
use billet_sema::ty::{AbiClass, FloatWidth, PassMode, Ty, TyId};

impl<'a> FnLowerer<'a> {
    pub(super) fn lower_block(
        &mut self,
        blk_id: AstBlockId,
        tail_ty: Option<TyId>,
    ) -> Option<VReg> {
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
            if self.defer_stack.len() > defer_mark {
                if let (Some(ty), Some(src_val)) = (tail_ty, last_val) {
                    let abi = self.typed.types.abi_of(ty);
                    if !matches!(abi, AbiClass::Scalar { .. } | AbiClass::Void) {
                        let tmp_slot = self.alloc_slot(abi.size().max(1), abi.align().max(1));
                        let tmp_addr = self.emit_stack_addr(tmp_slot);
                        self.emit_store_val(tmp_addr, src_val, ty);
                        last_val = Some(tmp_addr);
                    }
                }
            }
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
                    Ty::Slice { elem: e, .. } => {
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
                        let Ok(len_i64) = i64::try_from(len) else {
                            self.terminate(Terminator::TrapAbort);
                            return;
                        };
                        let len_v = self.emit_const(len_i64);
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
                let elem_size = elem_abi.size();
                let elem_ptr = if elem_size == 0 {
                    base_ptr
                } else if elem_size == 1 {
                    self.emit_binop(IrBinOp::Add, base_ptr, i_val)
                } else {
                    let Ok(es_i64) = i64::try_from(elem_size) else {
                        self.terminate(Terminator::TrapAbort);
                        return;
                    };
                    let es = self.emit_const(es_i64);
                    let offset = self.emit_binop(IrBinOp::Mul, i_val, es);
                    self.emit_binop(IrBinOp::Add, base_ptr, offset)
                };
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
                                } else {
                                    self.terminate(Terminator::TrapAbort);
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
                if let Ok(sz) = u32::try_from(self.ret_abi.size()) {
                    if sz > 0 {
                        self.emit(None, IrOp::Memzero { dst, size: sz });
                    }
                }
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
                    if let Some(sret) = self.sret_vreg {
                        if let Ok(sz) = u32::try_from(size) {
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
                        } else {
                            self.terminate(Terminator::TrapAbort);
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
        if let Ok(sz) = u32::try_from(self.ret_abi.size()) {
            if sz > 0 {
                self.emit(None, IrOp::Memzero { dst, size: sz });
            }
        }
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
        let is_f32 = matches!(self.typed.types.get(target_ty), Ty::Float(FloatWidth::F32));
        let is_f64 = matches!(self.typed.types.get(target_ty), Ty::Float(FloatWidth::F64));
        let res = if is_f32 || is_f64 {
            let binop = match (op, is_f32) {
                (AssignOp::AddAssign, true) => IrBinOp::F32Add,
                (AssignOp::SubAssign, true) => IrBinOp::F32Sub,
                (AssignOp::MulAssign, true) => IrBinOp::F32Mul,
                (AssignOp::DivAssign, true) => IrBinOp::F32Div,
                (AssignOp::AddAssign, false) => IrBinOp::F64Add,
                (AssignOp::SubAssign, false) => IrBinOp::F64Sub,
                (AssignOp::MulAssign, false) => IrBinOp::F64Mul,
                (AssignOp::DivAssign, false) => IrBinOp::F64Div,
                _ => return,
            };
            self.emit_binop_w(binop, lhs, rhs, width)
        } else {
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
            let raw = self.emit_binop_w(binop, lhs, rhs, width);
            self.emit_normalize_int(raw, width, signed)
        };
        self.emit(
            None,
            IrOp::Store {
                addr,
                val: res,
                width,
            },
        );
    }
}
