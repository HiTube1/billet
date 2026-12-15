use super::FnLowerer;
use crate::{IrBinOp, IrOp, IrUnaryOp, RodataId, Terminator, VReg};
use billet_ast::{BinaryOp, CmpArm, CmpArmBody, Expr, ExprId, Pattern, UnaryOp};
use billet_sema::ty::{AbiClass, FloatWidth, Ty, TyId};
use billet_sema::Resolution;

impl<'a> FnLowerer<'a> {
    pub(super) fn lower_lvalue(&mut self, expr_id: ExprId) -> VReg {
        let prev_loc = self.cur_trap_loc;
        let my_loc = self
            .ast
            .expr_span(expr_id)
            .and_then(|sp| self.resolve_trap_loc(sp))
            .or(prev_loc);
        self.cur_trap_loc = my_loc;
        let res = self.lower_lvalue_inner(expr_id, my_loc);
        self.cur_trap_loc = prev_loc;
        res
    }

    fn lower_lvalue_inner(&mut self, expr_id: ExprId, my_loc: Option<RodataId>) -> VReg {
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
                self.terminate(Terminator::TrapAbort);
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
                self.terminate(Terminator::TrapAbort);
                self.emit_const(0)
            }
            Expr::Index { base, index } => {
                let bty = self.expr_ty(base);
                let idx_val = self.lower_expr(index);
                match self.typed.types.get(bty) {
                    Ty::Slice { elem, .. } => {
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
                        self.cur_trap_loc = my_loc;
                        self.emit(None, IrOp::BoundsCheck { idx: idx_val, len });
                        let esz = self.typed.types.abi_of(elem).size();
                        if esz == 0 {
                            ptr
                        } else if esz == 1 {
                            self.emit_binop(IrBinOp::Add, ptr, idx_val)
                        } else {
                            let Ok(esz_i64) = i64::try_from(esz) else {
                                self.terminate(Terminator::TrapAbort);
                                return ptr;
                            };
                            let c = self.emit_const(esz_i64);
                            let off = self.emit_binop(IrBinOp::Mul, idx_val, c);
                            self.emit_binop(IrBinOp::Add, ptr, off)
                        }
                    }
                    Ty::Array { elem, len } => {
                        let base_addr = self.lower_lvalue(base);
                        let Ok(len_i64) = i64::try_from(len) else {
                            self.terminate(Terminator::TrapAbort);
                            return base_addr;
                        };
                        let len_v = self.emit_const(len_i64);
                        self.cur_trap_loc = my_loc;
                        self.emit(
                            None,
                            IrOp::BoundsCheck {
                                idx: idx_val,
                                len: len_v,
                            },
                        );
                        let esz = self.typed.types.abi_of(elem).size();
                        if esz == 0 {
                            base_addr
                        } else if esz == 1 {
                            self.emit_binop(IrBinOp::Add, base_addr, idx_val)
                        } else {
                            let Ok(esz_i64) = i64::try_from(esz) else {
                                self.terminate(Terminator::TrapAbort);
                                return base_addr;
                            };
                            let c = self.emit_const(esz_i64);
                            let off = self.emit_binop(IrBinOp::Mul, idx_val, c);
                            self.emit_binop(IrBinOp::Add, base_addr, off)
                        }
                    }
                    Ty::Ptr(elem) => {
                        let ptr = self.lower_expr(base);
                        let esz = self.typed.types.abi_of(elem).size();
                        if esz == 0 {
                            ptr
                        } else if esz == 1 {
                            self.emit_binop(IrBinOp::Add, ptr, idx_val)
                        } else {
                            let Ok(esz_i64) = i64::try_from(esz) else {
                                self.terminate(Terminator::TrapAbort);
                                return ptr;
                            };
                            let c = self.emit_const(esz_i64);
                            let off = self.emit_binop(IrBinOp::Mul, idx_val, c);
                            self.emit_binop(IrBinOp::Add, ptr, off)
                        }
                    }
                    _ => {
                        self.terminate(Terminator::TrapAbort);
                        self.emit_const(0)
                    }
                }
            }
            Expr::Unary {
                op: UnaryOp::Deref,
                operand,
            } => self.lower_expr(operand),
            _ => self.lower_expr(expr_id),
        }
    }

    pub(super) fn lower_expr_coerced(&mut self, expr_id: ExprId) -> VReg {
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
                let Ok(len_i64) = i64::try_from(len) else {
                    self.terminate(Terminator::TrapAbort);
                    return saddr;
                };
                let len_v = self.emit_const(len_i64);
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

    pub(super) fn lower_expr(&mut self, expr_id: ExprId) -> VReg {
        let prev_loc = self.cur_trap_loc;
        let my_loc = self
            .ast
            .expr_span(expr_id)
            .and_then(|sp| self.resolve_trap_loc(sp))
            .or(prev_loc);
        self.cur_trap_loc = my_loc;
        let res = self.lower_expr_inner(expr_id);
        self.cur_trap_loc = prev_loc;
        res
    }

    fn lower_expr_inner(&mut self, expr_id: ExprId) -> VReg {
        let Some(expr) = self.ast.expr(expr_id).cloned() else {
            return self.emit_const(0);
        };
        let ty = self.expr_ty(expr_id);
        let abi = self.typed.types.abi_of(ty);

        match expr {
            Expr::IntLit(v) => self.emit_const(i64::from_ne_bytes(v.to_ne_bytes())),
            Expr::FloatLit(f) => {
                if matches!(self.typed.types.get(ty), Ty::Float(FloatWidth::F32)) {
                    #[allow(clippy::cast_possible_truncation)]
                    let f32_val = f as f32;
                    let bits = u64::from(f32_val.to_bits());
                    self.emit_const(i64::from_ne_bytes(bits.to_ne_bytes()))
                } else {
                    self.emit_const(i64::from_ne_bytes(f.to_bits().to_ne_bytes()))
                }
            }
            Expr::BoolLit(b) => self.emit_const(i64::from(b)),
            Expr::CharLit(c) => self.emit_const(i64::from(c)),
            Expr::StrLit(bytes) => {
                let Ok(len) = i64::try_from(bytes.len()) else {
                    self.terminate(Terminator::TrapAbort);
                    return self.emit_const(0);
                };
                let Some(rid) = RodataId::from_index(self.rodata.len()) else {
                    self.terminate(Terminator::TrapAbort);
                    return self.emit_const(0);
                };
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
                if let Some(&res) = self.typed.resolutions.get(&expr_id) {
                    match res {
                        Resolution::Local(lid) => {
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
                        Resolution::Const(cval) => {
                            return self.emit_const_val(cval, ty);
                        }
                        _ => {}
                    }
                }
                self.emit_const(0)
            }
            Expr::Unary { op, operand } => match op {
                UnaryOp::Neg => {
                    let v = self.lower_expr(operand);
                    let d = self.new_vreg();
                    match self.typed.types.get(ty) {
                        Ty::Float(FloatWidth::F32) => {
                            self.emit(
                                Some(d),
                                IrOp::Unary {
                                    op: IrUnaryOp::F32Neg,
                                    src: v,
                                    width: 4,
                                    signed: true,
                                },
                            );
                            d
                        }
                        Ty::Float(FloatWidth::F64) => {
                            self.emit(
                                Some(d),
                                IrOp::Unary {
                                    op: IrUnaryOp::F64Neg,
                                    src: v,
                                    width: 8,
                                    signed: true,
                                },
                            );
                            d
                        }
                        _ => {
                            let (w, s) = match abi {
                                AbiClass::Scalar { width, signed, .. } => (width, signed),
                                _ => (8, true),
                            };
                            self.emit(
                                Some(d),
                                IrOp::Unary {
                                    op: IrUnaryOp::Neg,
                                    src: v,
                                    width: w,
                                    signed: s,
                                },
                            );
                            self.emit_normalize_int(d, w, s)
                        }
                    }
                }
                UnaryOp::Not => {
                    let v = self.lower_expr(operand);
                    let d = self.new_vreg();
                    self.emit(
                        Some(d),
                        IrOp::Unary {
                            op: IrUnaryOp::Not,
                            src: v,
                            width: 1,
                            signed: false,
                        },
                    );
                    d
                }
                UnaryOp::BitNot => {
                    let v = self.lower_expr(operand);
                    let d = self.new_vreg();
                    let (w, s) = match abi {
                        AbiClass::Scalar { width, signed, .. } => (width, signed),
                        _ => (8, false),
                    };
                    self.emit(
                        Some(d),
                        IrOp::Unary {
                            op: IrUnaryOp::BitNot,
                            src: v,
                            width: w,
                            signed: s,
                        },
                    );
                    self.emit_normalize_int(d, w, s)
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
            Expr::Slice { base, start, end } => {
                let bty = self.expr_ty(base);
                let (base_ptr, base_len, elem) = match self.typed.types.get(bty) {
                    Ty::Slice { elem, .. } => {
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
                        (ptr, len, elem)
                    }
                    Ty::Array { elem, len } => {
                        let ptr = self.lower_lvalue(base);
                        let Ok(len_i64) = i64::try_from(len) else {
                            self.terminate(Terminator::TrapAbort);
                            return self.emit_const(0);
                        };
                        let len_v = self.emit_const(len_i64);
                        (ptr, len_v, elem)
                    }
                    _ => {
                        self.terminate(Terminator::TrapAbort);
                        return self.emit_const(0);
                    }
                };
                let start_v = self.lower_expr(start);
                let end_v = self.lower_expr(end);
                let ok1 = self.emit_binop(IrBinOp::ULe, start_v, end_v);
                let ok2 = self.emit_binop(IrBinOp::ULe, end_v, base_len);
                let ok = self.emit_binop(IrBinOp::BitAnd, ok1, ok2);
                let ok_bb = self.new_block();
                let trap_bb = self.new_block();
                self.terminate(Terminator::Branch {
                    cond: ok,
                    then_bb: ok_bb,
                    then_args: Vec::new(),
                    else_bb: trap_bb,
                    else_args: Vec::new(),
                });
                self.switch_block(trap_bb);
                let z0 = self.emit_const(0);
                if let Some(loc) = self
                    .ast
                    .expr_span(expr_id)
                    .and_then(|sp| self.resolve_trap_loc(sp))
                {
                    self.cur_trap_loc = Some(loc);
                }
                self.emit(None, IrOp::BoundsCheck { idx: z0, len: z0 });
                self.terminate(Terminator::TrapAbort);
                self.switch_block(ok_bb);

                let new_len = self.emit_binop(IrBinOp::Sub, end_v, start_v);
                let esz = self.typed.types.abi_of(elem).size();
                let new_ptr = if esz == 0 {
                    base_ptr
                } else if esz == 1 {
                    self.emit_binop(IrBinOp::Add, base_ptr, start_v)
                } else {
                    let Ok(esz_i64) = i64::try_from(esz) else {
                        self.terminate(Terminator::TrapAbort);
                        return self.emit_const(0);
                    };
                    let c = self.emit_const(esz_i64);
                    let off = self.emit_binop(IrBinOp::Mul, start_v, c);
                    self.emit_binop(IrBinOp::Add, base_ptr, off)
                };
                let slot = self.alloc_slot(16, 8);
                let saddr = self.emit_stack_addr(slot);
                self.emit(
                    None,
                    IrOp::Store {
                        addr: saddr,
                        val: new_ptr,
                        width: 8,
                    },
                );
                let len_addr = self.emit_add_const(saddr, 8);
                self.emit(
                    None,
                    IrOp::Store {
                        addr: len_addr,
                        val: new_len,
                        width: 8,
                    },
                );
                saddr
            }
            Expr::Field { base, field } => {
                if let Some(&res) = self.typed.resolutions.get(&expr_id) {
                    match res {
                        Resolution::FlagVariant { tag, .. } => {
                            return self.emit_const(i64::from(tag));
                        }
                        Resolution::Const(cval) => {
                            return self.emit_const_val(cval, ty);
                        }
                        _ => {}
                    }
                }
                let bty = self.expr_ty(base);
                match self.typed.types.get(bty) {
                    Ty::Slice { .. } => {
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
                        // Always evaluate `base` to preserve side effects before returning length.
                        let _ = self.lower_expr(base);
                        let Ok(len_i64) = i64::try_from(len) else {
                            self.terminate(Terminator::TrapAbort);
                            return self.emit_const(0);
                        };
                        return self.emit_const(len_i64);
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
                let esz = self.typed.types.abi_of(elem_ty).size();
                for (i, &e) in elems.iter().enumerate() {
                    let v = self.lower_expr_coerced(e);
                    if esz > 0 {
                        let Some(off) = u64::try_from(i).ok().and_then(|idx| idx.checked_mul(esz))
                        else {
                            self.terminate(Terminator::TrapAbort);
                            return saddr;
                        };
                        let eaddr = self.emit_add_const(saddr, off);
                        self.emit_store_val(eaddr, v, elem_ty);
                    }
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
                let Some(val) = self.typed.const_eval.get(&expr_id).copied() else {
                    self.terminate(Terminator::TrapAbort);
                    return self.emit_const(0);
                };
                let Ok(val_i64) = i64::try_from(val) else {
                    self.terminate(Terminator::TrapAbort);
                    return self.emit_const(0);
                };
                self.emit_const(val_i64)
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

        let my_loc = self.cur_trap_loc;
        let lty = self.expr_ty(lhs);
        let lv = self.lower_expr(lhs);
        let rv = self.lower_expr(rhs);
        self.cur_trap_loc = my_loc;

        if let Ty::Ptr(elem) = self.typed.types.get(lty) {
            if op == BinaryOp::Eq {
                return self.emit_binop(IrBinOp::Eq, lv, rv);
            }
            if op == BinaryOp::Ne {
                return self.emit_binop(IrBinOp::Ne, lv, rv);
            }
            let esz = self.typed.types.abi_of(elem).size();
            if esz == 0 {
                return lv;
            }
            let scaled = if esz == 1 {
                rv
            } else {
                let Ok(esz_i64) = i64::try_from(esz) else {
                    self.terminate(Terminator::TrapAbort);
                    return lv;
                };
                let c = self.emit_const(esz_i64);
                self.emit_binop(IrBinOp::Mul, rv, c)
            };
            let bop = if op == BinaryOp::Sub {
                IrBinOp::Sub
            } else {
                IrBinOp::Add
            };
            return self.emit_binop(bop, lv, scaled);
        }

        let is_f32 = matches!(self.typed.types.get(lty), Ty::Float(FloatWidth::F32));
        let is_f64 = matches!(self.typed.types.get(lty), Ty::Float(FloatWidth::F64));
        if is_f32 || is_f64 {
            let bop = match (op, is_f32) {
                (BinaryOp::Add, true) => IrBinOp::F32Add,
                (BinaryOp::Sub, true) => IrBinOp::F32Sub,
                (BinaryOp::Mul, true) => IrBinOp::F32Mul,
                (BinaryOp::Div, true) => IrBinOp::F32Div,
                (BinaryOp::Eq, true) => IrBinOp::F32Eq,
                (BinaryOp::Ne, true) => IrBinOp::F32Ne,
                (BinaryOp::Lt, true) => IrBinOp::F32Lt,
                (BinaryOp::Le, true) => IrBinOp::F32Le,
                (BinaryOp::Gt, true) => IrBinOp::F32Gt,
                (BinaryOp::Ge, true) => IrBinOp::F32Ge,
                (BinaryOp::Add, false) => IrBinOp::F64Add,
                (BinaryOp::Sub, false) => IrBinOp::F64Sub,
                (BinaryOp::Mul, false) => IrBinOp::F64Mul,
                (BinaryOp::Div, false) => IrBinOp::F64Div,
                (BinaryOp::Eq, false) => IrBinOp::F64Eq,
                (BinaryOp::Ne, false) => IrBinOp::F64Ne,
                (BinaryOp::Lt, false) => IrBinOp::F64Lt,
                (BinaryOp::Le, false) => IrBinOp::F64Le,
                (BinaryOp::Gt, false) => IrBinOp::F64Gt,
                (BinaryOp::Ge, false) => IrBinOp::F64Ge,
                _ => IrBinOp::F64Add,
            };
            let w = if is_f32 { 4 } else { 8 };
            return self.emit_binop_w(bop, lv, rv, w);
        }

        let (width, signed) = match self.typed.types.abi_of(lty) {
            AbiClass::Scalar { width, signed, .. } => (width, signed),
            _ => (8, false),
        };
        let is_cmp = matches!(
            op,
            BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge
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
            BinaryOp::And | BinaryOp::Or => {
                self.terminate(Terminator::TrapAbort);
                return self.emit_const(0);
            }
        };
        let raw = self.emit_binop_w(bop, lv, rv, width);
        if is_cmp {
            raw
        } else {
            self.emit_normalize_int(raw, width, signed)
        }
    }

    pub(super) fn lower_cmp(
        &mut self,
        scrutinee: ExprId,
        arms: &[CmpArm],
        want_val: bool,
        res_ty: TyId,
    ) -> Option<VReg> {
        let sty = self.expr_ty(scrutinee);
        if !matches!(
            self.typed.types.get(sty),
            Ty::Int(_) | Ty::Bool | Ty::Flag(_)
        ) {
            self.terminate(Terminator::TrapAbort);
            return want_val.then(|| self.emit_const(0));
        }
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

        let (s_width, s_signed) = match self.typed.types.abi_of(sty) {
            AbiClass::Scalar { width, signed, .. } => (width, signed),
            _ => (8, false),
        };
        let merge_bb = self.new_block();
        let mut hit_wildcard = false;
        for arm in arms {
            let arm_bb = self.new_block();
            let is_wildcard = matches!(&arm.pattern, Pattern::Wildcard(_));
            let next_bb = if is_wildcard {
                None
            } else {
                Some(self.new_block())
            };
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
                            width: s_width,
                            signed: s_signed,
                        },
                    );
                    let pv = self.emit_const(pat_val);
                    let eq = self.emit_binop_w(IrBinOp::Eq, sv, pv, s_width);
                    let Some(else_bb) = next_bb else {
                        break;
                    };
                    self.terminate(Terminator::Branch {
                        cond: eq,
                        then_bb: arm_bb,
                        then_args: vec![],
                        else_bb,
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

            if let Some(nbb) = next_bb {
                self.switch_block(nbb);
            } else {
                hit_wildcard = true;
                break;
            }
        }
        if !hit_wildcard && !self.terminated {
            if res_slot.is_some() {
                self.terminate(Terminator::TrapAbort);
            } else {
                self.terminate(Terminator::Jump {
                    target: merge_bb,
                    args: vec![],
                });
            }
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
            Pattern::IntLit(v, _) => {
                if *v >= 0 {
                    u64::try_from(*v).map_or(0, |u| i64::from_ne_bytes(u.to_ne_bytes()))
                } else {
                    i64::try_from(*v).unwrap_or(i64::MIN)
                }
            }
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
}
