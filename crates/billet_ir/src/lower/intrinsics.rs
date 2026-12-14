use super::FnLowerer;
use crate::{IrOp, SysCallKind, VReg};
use billet_ast::ExprId;
use billet_sema::ty::{AbiClass, FloatWidth, Ty};
use billet_sema::SysIntrinsic;

impl<'a> FnLowerer<'a> {
    pub(super) fn lower_intrinsic_call(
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
