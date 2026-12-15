use super::FnLowerer;
use crate::{IrBinOp, IrOp, SlotId, SysCallKind, Terminator, VReg};
use billet_ast::ExprId;
use billet_sema::ty::{AbiClass, FloatWidth, Ty};
use billet_sema::SysIntrinsic;

impl<'a> FnLowerer<'a> {
    fn load_slice_parts(&mut self, arg: ExprId) -> (VReg, VReg) {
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
        (ptr, len)
    }

    fn finish_error_union_u64(&mut self, status: VReg, u_slot: SlotId) -> VReg {
        let uaddr = self.emit_stack_addr(u_slot);
        let zero = self.emit_const(0);
        let is_err = self.emit_binop(IrBinOp::Ne, status, zero);
        self.emit(
            None,
            IrOp::Store {
                addr: uaddr,
                val: is_err,
                width: 1,
            },
        );
        let err_bb = self.new_block();
        let done_bb = self.new_block();
        self.terminate(Terminator::Branch {
            cond: is_err,
            then_bb: err_bb,
            then_args: Vec::new(),
            else_bb: done_bb,
            else_args: Vec::new(),
        });
        self.switch_block(err_bb);
        let one = self.emit_const(1);
        let tag = self.emit_binop(IrBinOp::Sub, status, one);
        let ua_err = self.emit_stack_addr(u_slot);
        let payload_addr = self.emit_add_const(ua_err, 8);
        self.emit(
            None,
            IrOp::Store {
                addr: payload_addr,
                val: tag,
                width: 1,
            },
        );
        self.terminate(Terminator::Jump {
            target: done_bb,
            args: Vec::new(),
        });
        self.switch_block(done_bb);
        self.emit_stack_addr(u_slot)
    }

    fn finish_error_union_void(&mut self, status: VReg) -> VReg {
        let u_slot = self.alloc_slot(2, 1);
        let uaddr = self.emit_stack_addr(u_slot);
        let zero = self.emit_const(0);
        let is_err = self.emit_binop(IrBinOp::Ne, status, zero);
        self.emit(
            None,
            IrOp::Store {
                addr: uaddr,
                val: is_err,
                width: 1,
            },
        );
        let one = self.emit_const(1);
        let tag = self.emit_binop(IrBinOp::Sub, status, one);
        let payload_addr = self.emit_add_const(uaddr, 1);
        self.emit(
            None,
            IrOp::Store {
                addr: payload_addr,
                val: tag,
                width: 1,
            },
        );
        uaddr
    }
    pub(super) fn lower_intrinsic_call(
        &mut self,
        intr: SysIntrinsic,
        args: &[ExprId],
        _expr_id: ExprId,
    ) -> VReg {
        match intr {
            SysIntrinsic::IoOut
            | SysIntrinsic::IoErr
            | SysIntrinsic::IoWriteRaw
            | SysIntrinsic::IoErrRaw => {
                let stderr = matches!(intr, SysIntrinsic::IoErr | SysIntrinsic::IoErrRaw);
                let emit_nl = matches!(intr, SysIntrinsic::IoOut | SysIntrinsic::IoErr);
                for &arg in args {
                    let aty = self.expr_ty(arg);
                    let v = self.lower_expr_coerced(arg);
                    match self.typed.types.get(aty) {
                        Ty::Slice { .. } | Ty::Array { .. } => {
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
                        Ty::Float(FloatWidth::F32) | Ty::Float(FloatWidth::F64) => {
                            let is_f32 =
                                matches!(self.typed.types.get(aty), Ty::Float(FloatWidth::F32));
                            let (s, l) = self.push_call_args(&[v]);
                            self.emit(
                                None,
                                IrOp::SysCall {
                                    kind: SysCallKind::IoWriteFloat { stderr, is_f32 },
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
                if emit_nl {
                    let (s, l) = self.push_call_args(&[]);
                    self.emit(
                        None,
                        IrOp::SysCall {
                            kind: SysCallKind::IoWriteNewline { stderr },
                            args_start: s,
                            args_len: l,
                        },
                    );
                }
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
            SysIntrinsic::FsOpenRead | SysIntrinsic::FsOpenWrite => {
                let u_slot = self.alloc_slot(16, 8);
                let ua = self.emit_stack_addr(u_slot);
                let out_ptr = self.emit_add_const(ua, 8);
                let (p, len) = args
                    .first()
                    .map(|&a| self.load_slice_parts(a))
                    .unwrap_or_else(|| (self.emit_const(0), self.emit_const(0)));
                let (s, l) = self.push_call_args(&[p, len, out_ptr]);
                let status = self.new_vreg();
                let kind = if intr == SysIntrinsic::FsOpenRead {
                    SysCallKind::FsOpenRead
                } else {
                    SysCallKind::FsOpenWrite
                };
                self.emit(
                    Some(status),
                    IrOp::SysCall {
                        kind,
                        args_start: s,
                        args_len: l,
                    },
                );
                self.finish_error_union_u64(status, u_slot)
            }
            SysIntrinsic::FsRead | SysIntrinsic::FsWrite => {
                let u_slot = self.alloc_slot(16, 8);
                let ua = self.emit_stack_addr(u_slot);
                let out_ptr = self.emit_add_const(ua, 8);
                let handle = args
                    .first()
                    .map(|&a| self.lower_expr(a))
                    .unwrap_or_else(|| self.emit_const(0));
                let (bp, bl) = args
                    .get(1)
                    .map(|&a| self.load_slice_parts(a))
                    .unwrap_or_else(|| (self.emit_const(0), self.emit_const(0)));
                let (s, l) = self.push_call_args(&[handle, bp, bl, out_ptr]);
                let status = self.new_vreg();
                let kind = if intr == SysIntrinsic::FsRead {
                    SysCallKind::FsRead
                } else {
                    SysCallKind::FsWrite
                };
                self.emit(
                    Some(status),
                    IrOp::SysCall {
                        kind,
                        args_start: s,
                        args_len: l,
                    },
                );
                self.finish_error_union_u64(status, u_slot)
            }
            SysIntrinsic::FsClose => {
                let handle = args
                    .first()
                    .map(|&a| self.lower_expr(a))
                    .unwrap_or_else(|| self.emit_const(0));
                let (s, l) = self.push_call_args(&[handle]);
                let status = self.new_vreg();
                self.emit(
                    Some(status),
                    IrOp::SysCall {
                        kind: SysCallKind::FsClose,
                        args_start: s,
                        args_len: l,
                    },
                );
                self.finish_error_union_void(status)
            }
            SysIntrinsic::FsExists => {
                let (p, len) = args
                    .first()
                    .map(|&a| self.load_slice_parts(a))
                    .unwrap_or_else(|| (self.emit_const(0), self.emit_const(0)));
                let (s, l) = self.push_call_args(&[p, len]);
                let d = self.new_vreg();
                self.emit(
                    Some(d),
                    IrOp::SysCall {
                        kind: SysCallKind::FsExists,
                        args_start: s,
                        args_len: l,
                    },
                );
                d
            }
            SysIntrinsic::FsRemove | SysIntrinsic::FsMkdir => {
                let (p, len) = args
                    .first()
                    .map(|&a| self.load_slice_parts(a))
                    .unwrap_or_else(|| (self.emit_const(0), self.emit_const(0)));
                let (s, l) = self.push_call_args(&[p, len]);
                let status = self.new_vreg();
                let kind = if intr == SysIntrinsic::FsRemove {
                    SysCallKind::FsRemove
                } else {
                    SysCallKind::FsMkdir
                };
                self.emit(
                    Some(status),
                    IrOp::SysCall {
                        kind,
                        args_start: s,
                        args_len: l,
                    },
                );
                self.finish_error_union_void(status)
            }
            SysIntrinsic::OsArgsCount => {
                let (s, l) = self.push_call_args(&[]);
                let d = self.new_vreg();
                self.emit(
                    Some(d),
                    IrOp::SysCall {
                        kind: SysCallKind::OsArgsCount,
                        args_start: s,
                        args_len: l,
                    },
                );
                d
            }
            SysIntrinsic::OsArg => {
                let u_slot = self.alloc_slot(16, 8);
                let ua = self.emit_stack_addr(u_slot);
                let out_ptr = self.emit_add_const(ua, 8);
                let idx = args
                    .first()
                    .map(|&a| self.lower_expr(a))
                    .unwrap_or_else(|| self.emit_const(0));
                let (op, ol) = args
                    .get(1)
                    .map(|&a| self.load_slice_parts(a))
                    .unwrap_or_else(|| (self.emit_const(0), self.emit_const(0)));
                let (s, l) = self.push_call_args(&[idx, op, ol, out_ptr]);
                let status = self.new_vreg();
                self.emit(
                    Some(status),
                    IrOp::SysCall {
                        kind: SysCallKind::OsArg,
                        args_start: s,
                        args_len: l,
                    },
                );
                self.finish_error_union_u64(status, u_slot)
            }
            SysIntrinsic::OsEnv => {
                let u_slot = self.alloc_slot(16, 8);
                let ua = self.emit_stack_addr(u_slot);
                let out_ptr = self.emit_add_const(ua, 8);
                let k_slice = args
                    .first()
                    .map(|&a| self.lower_expr_coerced(a))
                    .unwrap_or_else(|| self.emit_const(0));
                let o_slice = args
                    .get(1)
                    .map(|&a| self.lower_expr_coerced(a))
                    .unwrap_or_else(|| self.emit_const(0));
                let (s, l) = self.push_call_args(&[k_slice, o_slice, out_ptr]);
                let status = self.new_vreg();
                self.emit(
                    Some(status),
                    IrOp::SysCall {
                        kind: SysCallKind::OsEnv,
                        args_start: s,
                        args_len: l,
                    },
                );
                self.finish_error_union_u64(status, u_slot)
            }
            SysIntrinsic::OsCwd => {
                let u_slot = self.alloc_slot(16, 8);
                let ua = self.emit_stack_addr(u_slot);
                let out_ptr = self.emit_add_const(ua, 8);
                let (op, ol) = args
                    .first()
                    .map(|&a| self.load_slice_parts(a))
                    .unwrap_or_else(|| (self.emit_const(0), self.emit_const(0)));
                let (s, l) = self.push_call_args(&[op, ol, out_ptr]);
                let status = self.new_vreg();
                self.emit(
                    Some(status),
                    IrOp::SysCall {
                        kind: SysCallKind::OsCwd,
                        args_start: s,
                        args_len: l,
                    },
                );
                self.finish_error_union_u64(status, u_slot)
            }
        }
    }
}
