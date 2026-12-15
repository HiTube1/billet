use super::FnLowerer;
use crate::{FloatCastKind, IrOp, VReg};
use billet_ast::ExprId;
use billet_sema::ty::{AbiClass, FloatWidth, PassMode, ProcId, Ty, TyId};
use billet_sema::Resolution;

impl<'a> FnLowerer<'a> {
    pub(super) fn lower_call(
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
                let src_kind = self.typed.types.get(src_ty);
                let tgt_kind = self.typed.types.get(target_ty);
                let src_is_f32 = matches!(src_kind, Ty::Float(FloatWidth::F32));
                let src_is_f64 = matches!(src_kind, Ty::Float(FloatWidth::F64));
                let tgt_is_f32 = matches!(tgt_kind, Ty::Float(FloatWidth::F32));
                let tgt_is_f64 = matches!(tgt_kind, Ty::Float(FloatWidth::F64));

                let (fw, fs) = match self.typed.types.abi_of(src_ty) {
                    AbiClass::Scalar { width, signed, .. } => (width, signed),
                    _ => (8, false),
                };
                let (tw, ts) = match self.typed.types.abi_of(target_ty) {
                    AbiClass::Scalar { width, signed, .. } => (width, signed),
                    _ => (8, false),
                };

                if matches!(tgt_kind, Ty::Bool) {
                    if src_is_f32 {
                        let z = self.emit_const(0);
                        return self.emit_binop_w(crate::IrBinOp::F32Ne, v, z, 4);
                    }
                    if src_is_f64 {
                        let z = self.emit_const(0);
                        return self.emit_binop_w(crate::IrBinOp::F64Ne, v, z, 8);
                    }
                    let z = self.emit_const(0);
                    return self.emit_binop_w(crate::IrBinOp::Ne, v, z, fw);
                }

                if src_is_f32 || src_is_f64 || tgt_is_f32 || tgt_is_f64 {
                    if (src_is_f32 && tgt_is_f32) || (src_is_f64 && tgt_is_f64) {
                        return v;
                    }
                    let kind = match (src_is_f32, src_is_f64, tgt_is_f32, tgt_is_f64) {
                        (true, false, false, true) => FloatCastKind::F32ToF64,
                        (false, true, true, false) => FloatCastKind::F64ToF32,
                        (false, false, true, false) => {
                            if fs {
                                FloatCastKind::SIntToF32
                            } else {
                                FloatCastKind::UIntToF32
                            }
                        }
                        (false, false, false, true) => {
                            if fs {
                                FloatCastKind::SIntToF64
                            } else {
                                FloatCastKind::UIntToF64
                            }
                        }
                        (true, false, false, false) => {
                            if ts {
                                FloatCastKind::F32ToSInt
                            } else {
                                FloatCastKind::F32ToUInt
                            }
                        }
                        (false, true, false, false) => {
                            if ts {
                                FloatCastKind::F64ToSInt
                            } else {
                                FloatCastKind::F64ToUInt
                            }
                        }
                        _ => return v,
                    };
                    let d = self.new_vreg();
                    self.emit(Some(d), IrOp::FloatCast { src: v, kind });
                    if !tgt_is_f32 && !tgt_is_f64 {
                        return self.emit_normalize_int(d, tw, ts);
                    }
                    return d;
                }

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
            .iter()
            .find(|p| p.sig.id == pid)
            .map(|p| p.sig.params.iter().map(|&(_, t)| t).collect())
            .or_else(|| {
                self.typed
                    .extern_procs
                    .iter()
                    .find(|p| p.id == pid)
                    .map(|p| p.params.iter().map(|&(_, t)| t).collect())
            })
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
        let Ok(proc_idx) = u32::try_from(pid.index()) else {
            self.terminate(crate::Terminator::TrapAbort);
            return self.emit_const(0);
        };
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
}
