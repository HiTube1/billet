use crate::scope::LocalBinding;
use crate::ty::{AbiClass, Ty, TyId};
use crate::{Resolution, Sema, SysIntrinsic};
use billet_ast::{BinaryOp, Expr, ExprId, Stmt, UnaryOp};
use billet_span::{Span, SymId};
use std::collections::HashSet;

impl<'a> Sema<'a> {
    pub(super) fn check_expr(&mut self, expr_id: ExprId, expected: Option<TyId>) -> TyId {
        let Some(expr) = self.ast.expr(expr_id).cloned() else {
            return self.types.ty_error;
        };
        let span = self.ast.expr_span(expr_id).unwrap_or_else(|| {
            Span::new(
                billet_span::FileId::from_index(0).unwrap_or_else(|| unreachable!()),
                0,
                0,
            )
        });
        let ty = match expr {
            Expr::IntLit(v) => {
                let ty = if let Some(exp) = expected {
                    if self.types.is_int(exp) {
                        exp
                    } else {
                        self.types.ty_i64
                    }
                } else {
                    self.types.ty_i64
                };
                self.check_const_fits(i128::from(v), ty, span);
                ty
            }
            Expr::FloatLit(f) => {
                if expected == Some(self.types.ty_f32) {
                    self.check_float_literal(f, self.types.ty_f32, span);
                    self.types.ty_f32
                } else {
                    self.types.ty_f64
                }
            }
            Expr::BoolLit(_) => self.types.ty_bool,
            Expr::CharLit(c) => {
                let ty = if let Some(exp) = expected {
                    if self.types.is_int(exp) {
                        exp
                    } else {
                        self.types.ty_u8
                    }
                } else {
                    self.types.ty_u8
                };
                self.check_const_fits(i128::from(c), ty, span);
                ty
            }
            Expr::StrLit(_) => self.types.ty_byte_slice,
            Expr::Zero => expected.unwrap_or(self.types.ty_i64),
            Expr::Ident(sym) => self.check_ident(expr_id, sym, span),
            Expr::Unary { op, operand } => self.check_unary(op, operand, expected, span),
            Expr::Binary { op, lhs, rhs } => self.check_binary(op, lhs, rhs, expected, span),
            Expr::Call { callee, args } => self.check_call(expr_id, callee, &args, span),
            Expr::Index { base, index } => {
                let bty = self.check_expr(base, None);
                let ity = self.check_expr(index, Some(self.types.ty_u64));
                if !self.types.is_int(ity) && ity != self.types.ty_error {
                    self.error("E0207", span, "index must be an integer");
                }
                match self.types.get(bty) {
                    Ty::Slice { elem, .. } | Ty::Array { elem, .. } => elem,
                    Ty::Ptr(elem) => {
                        if self.in_raw_depth == 0 {
                            self.error(
                                "E0205",
                                span,
                                "indexing raw pointer requires `raw` block or `raw proc`",
                            );
                        }
                        elem
                    }
                    Ty::Error => self.types.ty_error,
                    _ => {
                        self.error("E0207", span, "cannot index non-slice/array value");
                        self.types.ty_error
                    }
                }
            }
            Expr::Slice { base, start, end } => {
                let bty = self.check_expr(base, None);
                let sty = self.check_expr(start, Some(self.types.ty_u64));
                if !self.types.is_int(sty) && sty != self.types.ty_error {
                    self.error("E0207", span, "slice start index must be an integer");
                }
                let ety = self.check_expr(end, Some(self.types.ty_u64));
                if !self.types.is_int(ety) && ety != self.types.ty_error {
                    self.error("E0207", span, "slice end index must be an integer");
                }
                match self.types.get(bty) {
                    Ty::Slice { is_mut, elem } => self.types.intern(Ty::Slice { is_mut, elem }),
                    Ty::Array { elem, .. } => {
                        let is_mut = self.expr_is_mutable_lvalue(base);
                        self.types.intern(Ty::Slice { is_mut, elem })
                    }
                    Ty::Error => self.types.ty_error,
                    _ => {
                        self.error("E0207", span, "cannot sub-slice non-slice/array value");
                        self.types.ty_error
                    }
                }
            }
            Expr::Field { base, field } => self.check_field(expr_id, base, field, span),
            Expr::StructLit { name, fields } => self.check_struct_lit(name, &fields, span),
            Expr::ArrayLit(elems) => self.check_array_lit(&elems, expected, span),
            Expr::Catch {
                expr: inner,
                err_binding,
                handler,
            } => {
                let ity = self.check_expr(inner, None);
                match self.types.get(ity) {
                    Ty::ErrorUnion { ok, err } => {
                        self.scopes.push_scope();
                        if let Some(lid) = self.alloc_local(err_binding, err, false, false) {
                            self.cur_expr_locals.insert(expr_id, lid);
                            self.scopes.define(
                                err_binding,
                                LocalBinding {
                                    id: lid,
                                    ty: err,
                                    is_mut: false,
                                },
                            );
                        }
                        let hty = self.check_block(handler, Some(ok));
                        self.scopes.pop_scope();
                        let tail_expr = self
                            .ast
                            .block(handler)
                            .and_then(|b| b.stmts.last().copied())
                            .and_then(|sid| match self.ast.stmt(sid) {
                                Some(billet_ast::Stmt::Expr(eid)) => Some(*eid),
                                _ => None,
                            });
                        if ok != self.types.ty_void && ok != self.types.ty_error {
                            let diverges = self.block_always_diverges(handler);
                            if hty == self.types.ty_void && !diverges {
                                self.error(
                                    "E0207",
                                    span,
                                    "`catch` handler must return a value matching ok type or diverge",
                                );
                            } else if hty != self.types.ty_void && hty != self.types.ty_error {
                                if let Some(te) = tail_expr {
                                    self.check_assignable(ok, hty, te, span);
                                } else if hty != ok {
                                    self.error(
                                        "E0207",
                                        span,
                                        "`catch` handler result type does not match ok type",
                                    );
                                }
                            }
                        } else if hty != self.types.ty_void
                            && hty != ok
                            && hty != self.types.ty_error
                        {
                            self.error(
                                "E0207",
                                span,
                                "`catch` handler result type does not match ok type",
                            );
                        }
                        ok
                    }
                    Ty::Error => self.types.ty_error,
                    _ => {
                        self.error("E0210", span, "`catch` requires an error union `T!E`");
                        self.types.ty_error
                    }
                }
            }
            Expr::CmpExpr { scrutinee, arms } => self.check_cmp(scrutinee, &arms, expected, span),
            Expr::LdVol(ptr) => {
                if self.in_raw_depth == 0 {
                    self.error(
                        "E0205",
                        span,
                        "`ld.vol` is only allowed inside `raw { ... }` or `raw proc`",
                    );
                }
                let pty = self.check_expr(ptr, None);
                match self.types.get(pty) {
                    Ty::Ptr(elem) => {
                        if elem != self.types.ty_error
                            && !matches!(
                                self.types.abi_of(elem),
                                AbiClass::Scalar {
                                    width: 1 | 2 | 4 | 8,
                                    ..
                                }
                            )
                        {
                            self.error(
                                "E0207",
                                span,
                                "`ld.vol` requires a pointer to a 1-, 2-, 4-, or 8-byte scalar type",
                            );
                            self.types.ty_error
                        } else {
                            elem
                        }
                    }
                    Ty::Error => self.types.ty_error,
                    _ => {
                        self.error("E0207", span, "`ld.vol` requires a pointer `T*`");
                        self.types.ty_error
                    }
                }
            }
            Expr::StVol { ptr, val } => {
                if self.in_raw_depth == 0 {
                    self.error(
                        "E0205",
                        span,
                        "`st.vol` is only allowed inside `raw { ... }` or `raw proc`",
                    );
                }
                let pty = self.check_expr(ptr, None);
                match self.types.get(pty) {
                    Ty::Ptr(elem) => {
                        if elem != self.types.ty_error
                            && !matches!(
                                self.types.abi_of(elem),
                                AbiClass::Scalar {
                                    width: 1 | 2 | 4 | 8,
                                    ..
                                }
                            )
                        {
                            self.error(
                                "E0207",
                                span,
                                "`st.vol` requires a pointer to a 1-, 2-, 4-, or 8-byte scalar type",
                            );
                        }
                        let vty = self.check_expr(val, Some(elem));
                        self.check_assignable(elem, vty, val, span);
                    }
                    Ty::Error => {
                        let _ = self.check_expr(val, None);
                    }
                    _ => {
                        self.error("E0207", span, "`st.vol` requires a pointer `T*`");
                        let _ = self.check_expr(val, None);
                    }
                }
                self.types.ty_void
            }
            Expr::SizeOf(tid) => {
                let t = self.resolve_type(tid);
                let sz = self.types.abi_of(t).size();
                self.const_eval.insert(expr_id, sz);
                let ty = expected
                    .filter(|&e| self.types.is_int(e))
                    .unwrap_or(self.types.ty_u64);
                self.check_const_fits(i128::from(sz), ty, span);
                ty
            }
            Expr::AlignOf(tid) => {
                let t = self.resolve_type(tid);
                let al = self.types.abi_of(t).align();
                self.const_eval.insert(expr_id, al);
                let ty = expected
                    .filter(|&e| self.types.is_int(e))
                    .unwrap_or(self.types.ty_u64);
                self.check_const_fits(i128::from(al), ty, span);
                ty
            }
        };
        self.set_expr_ty(expr_id, ty)
    }

    fn check_ident(&mut self, expr_id: ExprId, sym: SymId, span: Span) -> TyId {
        if let Some(binding) = self.scopes.lookup(sym) {
            self.resolutions
                .insert(expr_id, Resolution::Local(binding.id));
            return binding.ty;
        }
        if let Some(&pid) = self.proc_by_name.get(&sym) {
            self.resolutions.insert(expr_id, Resolution::Proc(pid));
            return self.types.ty_void;
        }
        if let Some(&(cty, cval)) = self.const_by_name.get(&sym) {
            self.resolutions.insert(expr_id, Resolution::Const(cval));
            return cty;
        }
        if let Some(&fid) = self.flag_by_name.get(&sym) {
            self.resolutions
                .insert(expr_id, Resolution::FlagNamespace(fid));
            return self.types.ty_void;
        }
        if let Some(prim) = self.builtin_type_by_name(sym) {
            self.resolutions.insert(expr_id, Resolution::Cast(prim));
            return self.types.ty_void;
        }
        if self.mod_alias_names.contains(&sym) {
            self.resolutions
                .insert(expr_id, Resolution::ModuleNamespace(sym));
            return self.types.ty_void;
        }
        let name = self.interner.resolve(sym);
        if matches!(name, "io" | "mem" | "os" | "fs") {
            let full = format!("sys.{name}");
            if self.imported_modules.contains(&full) {
                self.resolutions
                    .insert(expr_id, Resolution::ModuleNamespace(sym));
                return self.types.ty_void;
            }
        }
        self.error("E0206", span, format!("unresolved identifier `{name}`"));
        self.types.ty_error
    }

    fn check_unary(
        &mut self,
        op: UnaryOp,
        operand: ExprId,
        expected: Option<TyId>,
        span: Span,
    ) -> TyId {
        match op {
            UnaryOp::Neg => {
                if let Some(&Expr::IntLit(v)) = self.ast.expr(operand) {
                    let ty = match expected {
                        Some(exp) if self.types.is_signed_int(exp) => exp,
                        _ => self.types.ty_i64,
                    };
                    self.check_const_fits(-i128::from(v), ty, span);
                    self.set_expr_ty(operand, ty);
                    return ty;
                }
                let t = self.check_expr(operand, expected);
                if !self.types.is_signed_int(t)
                    && !self.types.is_float(t)
                    && t != self.types.ty_error
                {
                    self.error(
                        "E0207",
                        span,
                        "unary `-` requires signed integer or float operand",
                    );
                }
                t
            }
            UnaryOp::Not => {
                let t = self.check_expr(operand, Some(self.types.ty_bool));
                if t != self.types.ty_bool && t != self.types.ty_error {
                    self.error("E0207", span, "logical `!` requires `bool` operand");
                }
                self.types.ty_bool
            }
            UnaryOp::BitNot => {
                let t = self.check_expr(operand, expected);
                if !self.types.is_int(t) && t != self.types.ty_error {
                    self.error("E0207", span, "bitwise `~` requires integer operand");
                }
                t
            }
            UnaryOp::AddrOf => {
                let t = self.check_expr(operand, None);
                if t != self.types.ty_error {
                    if !self.is_lvalue(operand) {
                        self.error(
                            "E0218",
                            span,
                            "cannot take address of non-lvalue expression",
                        );
                    } else {
                        self.check_lvalue_mutable(operand, span);
                    }
                }
                self.types.intern(Ty::Ptr(t))
            }
            UnaryOp::Deref => {
                if self.in_raw_depth == 0 {
                    self.error(
                        "E0205",
                        span,
                        "pointer dereference `*ptr` is only allowed inside `raw { ... }` or `raw proc`",
                    );
                }
                let t = self.check_expr(operand, None);
                match self.types.get(t) {
                    Ty::Ptr(inner) => inner,
                    Ty::Error => self.types.ty_error,
                    _ => {
                        self.error("E0207", span, "cannot dereference non-pointer type");
                        self.types.ty_error
                    }
                }
            }
        }
    }

    fn check_binary(
        &mut self,
        op: BinaryOp,
        lhs: ExprId,
        rhs: ExprId,
        expected: Option<TyId>,
        span: Span,
    ) -> TyId {
        match op {
            BinaryOp::And | BinaryOp::Or => {
                let lt = self.check_expr(lhs, Some(self.types.ty_bool));
                let rt = self.check_expr(rhs, Some(self.types.ty_bool));
                if (lt != self.types.ty_bool && lt != self.types.ty_error)
                    || (rt != self.types.ty_bool && rt != self.types.ty_error)
                {
                    self.error("E0207", span, "logical operator requires `bool` operands");
                }
                self.types.ty_bool
            }
            BinaryOp::Eq | BinaryOp::Ne => {
                let (lt, rt) = self.check_binary_pair(lhs, rhs, None);
                if lt != rt && lt != self.types.ty_error && rt != self.types.ty_error {
                    self.error("E0207", span, "comparison operand types do not match");
                } else if lt != self.types.ty_error && !self.types.is_equatable(lt) {
                    if matches!(self.types.get(lt), Ty::Slice { elem, .. } if elem == self.types.ty_u8)
                    {
                        self.error(
                            "E0207",
                            span,
                            "cannot compare `byte[]` slices with `==`/`!=`; use `mem.eq(a, b)`",
                        );
                    } else {
                        self.error(
                            "E0207",
                            span,
                            "equality comparison requires scalar operands (int, float, bool, flag, ptr)",
                        );
                    }
                }
                self.types.ty_bool
            }
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                let (lt, rt) = self.check_binary_pair(lhs, rhs, None);
                if lt != rt && lt != self.types.ty_error && rt != self.types.ty_error {
                    self.error("E0207", span, "comparison operand types do not match");
                } else if lt != self.types.ty_error && !self.types.is_ordered(lt) {
                    self.error(
                        "E0207",
                        span,
                        "ordering comparison `<, <=, >, >=` requires numeric operands",
                    );
                }
                self.types.ty_bool
            }
            BinaryOp::Add | BinaryOp::Sub => {
                if expected.is_none()
                    && self.is_untyped_numeric_lit(lhs)
                    && !self.is_untyped_numeric_lit(rhs)
                {
                    let rt = self.check_expr(rhs, None);
                    let lt = self.check_expr(lhs, Some(rt));
                    if lt != rt && lt != self.types.ty_error && rt != self.types.ty_error {
                        self.error(
                            "E0207",
                            span,
                            "binary arithmetic operand types do not match",
                        );
                    } else if lt != self.types.ty_error && !self.types.is_numeric(lt) {
                        self.error(
                            "E0207",
                            span,
                            "binary arithmetic operator requires numeric operands",
                        );
                    }
                    return lt;
                }
                let lt = self.check_expr(lhs, expected);
                if self.types.is_ptr(lt) {
                    if self.in_raw_depth == 0 {
                        self.error(
                            "E0205",
                            span,
                            "pointer arithmetic is only allowed inside `raw { ... }` or `raw proc`",
                        );
                    }
                    let rt = self.check_expr(rhs, Some(self.types.ty_u64));
                    if !self.types.is_int(rt) && rt != self.types.ty_error {
                        self.error("E0207", span, "pointer arithmetic offset must be integer");
                    }
                    return lt;
                }
                let rt = self.check_expr(rhs, Some(lt));
                if lt != rt && lt != self.types.ty_error && rt != self.types.ty_error {
                    self.error(
                        "E0207",
                        span,
                        "binary arithmetic operand types do not match",
                    );
                } else if lt != self.types.ty_error && !self.types.is_numeric(lt) {
                    self.error(
                        "E0207",
                        span,
                        "binary arithmetic operator requires numeric operands",
                    );
                }
                lt
            }
            BinaryOp::Mul | BinaryOp::Div => {
                let (lt, rt) = self.check_binary_pair(lhs, rhs, expected);
                if lt != rt && lt != self.types.ty_error && rt != self.types.ty_error {
                    self.error("E0207", span, "binary operand types do not match");
                } else if lt != self.types.ty_error && !self.types.is_numeric(lt) {
                    self.error(
                        "E0207",
                        span,
                        "binary arithmetic operator requires numeric operands",
                    );
                }
                lt
            }
            BinaryOp::Rem
            | BinaryOp::BitAnd
            | BinaryOp::BitOr
            | BinaryOp::BitXor
            | BinaryOp::Shl
            | BinaryOp::Shr => {
                let (lt, rt) = self.check_binary_pair(lhs, rhs, expected);
                if lt != rt && lt != self.types.ty_error && rt != self.types.ty_error {
                    self.error("E0207", span, "binary operand types do not match");
                } else if lt != self.types.ty_error && !self.types.is_int(lt) {
                    self.error(
                        "E0207",
                        span,
                        "bitwise, shift, and remainder operators require integer operands",
                    );
                }
                lt
            }
        }
    }

    fn is_untyped_numeric_lit(&self, eid: ExprId) -> bool {
        match self.ast.expr(eid) {
            Some(Expr::IntLit(_) | Expr::FloatLit(_)) => true,
            Some(Expr::Unary {
                op: UnaryOp::Neg,
                operand,
            }) => matches!(
                self.ast.expr(*operand),
                Some(Expr::IntLit(_) | Expr::FloatLit(_))
            ),
            _ => false,
        }
    }

    fn check_binary_pair(
        &mut self,
        lhs: ExprId,
        rhs: ExprId,
        expected: Option<TyId>,
    ) -> (TyId, TyId) {
        if expected.is_none()
            && self.is_untyped_numeric_lit(lhs)
            && !self.is_untyped_numeric_lit(rhs)
        {
            let rt = self.check_expr(rhs, None);
            let lt = self.check_expr(lhs, Some(rt));
            (lt, rt)
        } else {
            let lt = self.check_expr(lhs, expected);
            let rt = self.check_expr(rhs, Some(lt));
            (lt, rt)
        }
    }

    fn check_field(&mut self, expr_id: ExprId, base: ExprId, field: SymId, span: Span) -> TyId {
        let bty = self.check_expr(base, None);
        if let Some(&res) = self.resolutions.get(&base) {
            match res {
                Resolution::FlagNamespace(fid) => {
                    if let Some(finfo) = self.types.flag(fid).cloned() {
                        if let Some(&(_, tag, _)) =
                            finfo.variants.iter().find(|(vn, _, _)| *vn == field)
                        {
                            self.resolutions
                                .insert(expr_id, Resolution::FlagVariant { flag: fid, tag });
                            return self.types.intern(Ty::Flag(fid));
                        }
                    }
                    self.error(
                        "E0206",
                        span,
                        format!("unknown flag variant `{}`", self.interner.resolve(field)),
                    );
                    return self.types.ty_error;
                }
                Resolution::ModuleNamespace(mod_sym) => {
                    if let Some(&target_sym) = self.mod_alias_map.get(&(mod_sym, field)) {
                        if let Some(&pid) = self.proc_by_name.get(&target_sym) {
                            self.resolutions.insert(expr_id, Resolution::Proc(pid));
                            return self.types.ty_void;
                        }
                        if let Some(&(cty, cval)) = self.const_by_name.get(&target_sym) {
                            self.resolutions.insert(expr_id, Resolution::Const(cval));
                            return cty;
                        }
                        if let Some(&fid) = self.flag_by_name.get(&target_sym) {
                            self.resolutions
                                .insert(expr_id, Resolution::FlagNamespace(fid));
                            return self.types.ty_void;
                        }
                    }
                    let m = self.interner.resolve(mod_sym);
                    let f = self.interner.resolve(field);
                    let intr = match (m, f) {
                        ("io", "out") => Some(SysIntrinsic::IoOut),
                        ("io", "err") => Some(SysIntrinsic::IoErr),
                        ("io", "write_raw") => Some(SysIntrinsic::IoWriteRaw),
                        ("io", "err_raw") => Some(SysIntrinsic::IoErrRaw),
                        ("io", "read") => Some(SysIntrinsic::IoRead),
                        ("io", "clear") => Some(SysIntrinsic::IoClear),
                        ("mem", "copy") => Some(SysIntrinsic::MemCopy),
                        ("mem", "zero") => Some(SysIntrinsic::MemZero),
                        ("mem", "eq") => Some(SysIntrinsic::MemEq),
                        ("os", "exit") => Some(SysIntrinsic::OsExit),
                        ("os", "args_count") => Some(SysIntrinsic::OsArgsCount),
                        ("os", "arg") => Some(SysIntrinsic::OsArg),
                        ("os", "env") => Some(SysIntrinsic::OsEnv),
                        ("os", "cwd") => Some(SysIntrinsic::OsCwd),
                        ("fs", "open_read") => Some(SysIntrinsic::FsOpenRead),
                        ("fs", "open_write") => Some(SysIntrinsic::FsOpenWrite),
                        ("fs", "read") => Some(SysIntrinsic::FsRead),
                        ("fs", "write") => Some(SysIntrinsic::FsWrite),
                        ("fs", "close") => Some(SysIntrinsic::FsClose),
                        ("fs", "exists") => Some(SysIntrinsic::FsExists),
                        ("fs", "remove") => Some(SysIntrinsic::FsRemove),
                        ("fs", "mkdir") => Some(SysIntrinsic::FsMkdir),
                        _ => None,
                    };
                    if let Some(i) = intr {
                        self.resolutions.insert(expr_id, Resolution::Intrinsic(i));
                        return self.types.ty_void;
                    }
                    self.error("E0206", span, format!("unknown intrinsic `{m}.{f}`"));
                    return self.types.ty_error;
                }
                _ => {}
            }
        }

        // Built-in `.len` on slices and arrays
        if self.interner.resolve(field) == "len"
            && matches!(self.types.get(bty), Ty::Slice { .. } | Ty::Array { .. })
        {
            return self.types.ty_u64;
        }

        match self.types.get(bty) {
            Ty::Data(did) => {
                if let Some(dinfo) = self.types.data(did) {
                    if let Some(fl) = dinfo.fields.iter().find(|fl| fl.name == field) {
                        return fl.ty;
                    }
                }
                self.error(
                    "E0206",
                    span,
                    format!("no field `{}` on data struct", self.interner.resolve(field)),
                );
                self.types.ty_error
            }
            Ty::Error => self.types.ty_error,
            _ => {
                self.error("E0207", span, "field access on non-struct type");
                self.types.ty_error
            }
        }
    }

    fn check_call(&mut self, expr_id: ExprId, callee: ExprId, args: &[ExprId], span: Span) -> TyId {
        let _ = self.check_expr(callee, None);
        let Some(&res) = self.resolutions.get(&callee) else {
            self.error("E0207", span, "expression is not callable");
            return self.types.ty_error;
        };
        match res {
            Resolution::Cast(target_ty) => {
                if args.len() != 1 {
                    self.error("E0207", span, "type cast expects exactly 1 argument");
                    return target_ty;
                }
                if let Some(&arg) = args.first() {
                    let expected = if let Some(Expr::IntLit(v)) = self.ast.expr(arg) {
                        if self.types.is_int(target_ty) || self.types.is_float(target_ty) {
                            if *v > i64::MAX as u64 {
                                Some(self.types.ty_u64)
                            } else {
                                Some(self.types.ty_i64)
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let src_ty = self.check_expr(arg, expected);
                    if src_ty != self.types.ty_error && target_ty != self.types.ty_error {
                        let src_is_ptr = self.types.is_ptr(src_ty);
                        let dst_is_ptr = self.types.is_ptr(target_ty);
                        if src_is_ptr || dst_is_ptr {
                            if self.in_raw_depth == 0 {
                                self.error(
                                    "E0205",
                                    span,
                                    "casting to or from a raw pointer requires `raw` block or `raw proc`",
                                );
                            }
                            let other = if src_is_ptr { target_ty } else { src_ty };
                            if !self.types.is_int(other) && !self.types.is_ptr(other) {
                                self.error(
                                    "E0207",
                                    span,
                                    "pointer casts are only allowed to or from integer or pointer types",
                                );
                            }
                        } else if !self.is_castable_scalar(src_ty)
                            || !self.is_castable_scalar(target_ty)
                        {
                            self.error(
                                "E0207",
                                span,
                                "type casts are only allowed between scalar types (int, float, bool, flag)",
                            );
                        }
                    }
                    self.cast_targets.insert(expr_id, target_ty);
                }
                target_ty
            }
            Resolution::Proc(pid) => {
                let Some(sig) = self.proc_sigs.get(pid.index()).cloned() else {
                    return self.types.ty_error;
                };
                if sig.is_raw && self.in_raw_depth == 0 {
                    self.error(
                        "E0205",
                        span,
                        format!(
                            "calling `raw proc {}` requires `raw` block or `raw proc`",
                            self.interner.resolve(sig.name)
                        ),
                    );
                }
                if args.len() != sig.params.len() {
                    self.error(
                        "E0207",
                        span,
                        format!(
                            "expected {} arguments, found {}",
                            sig.params.len(),
                            args.len()
                        ),
                    );
                }
                for (&arg, &(_, pty)) in args.iter().zip(sig.params.iter()) {
                    let aty = self.check_expr(arg, Some(pty));
                    self.check_assignable(pty, aty, arg, span);
                }
                sig.ret_ty
            }
            Resolution::Intrinsic(intr) => self.check_intrinsic_call(intr, args, span),
            _ => {
                self.error("E0207", span, "expression is not callable");
                self.types.ty_error
            }
        }
    }

    fn check_intrinsic_call(&mut self, intr: SysIntrinsic, args: &[ExprId], span: Span) -> TyId {
        match intr {
            SysIntrinsic::IoOut
            | SysIntrinsic::IoErr
            | SysIntrinsic::IoWriteRaw
            | SysIntrinsic::IoErrRaw => {
                for &arg in args {
                    let aty = self.check_expr(arg, None);
                    if aty != self.types.ty_error && !self.types.is_printable(aty) {
                        self.error(
                            "E0207",
                            span,
                            "argument is not printable with `io.out`/`io.err` (only primitives, flags, `byte[]`, and `byte[N]` are allowed)",
                        );
                    }
                    if matches!(self.types.get(aty), Ty::Array { elem, .. } if elem == self.types.ty_u8)
                    {
                        self.coerce_array_to_slice.insert(arg);
                    }
                }
                self.types.ty_void
            }
            SysIntrinsic::IoRead => {
                if args.len() != 1 {
                    self.error("E0207", span, "`io.read` expects 1 `mut byte[]` argument");
                }
                if let Some(&arg) = args.first() {
                    let aty = self.check_expr(arg, Some(self.types.ty_mut_byte_slice));
                    self.check_assignable(self.types.ty_mut_byte_slice, aty, arg, span);
                }
                self.types.ty_u64
            }
            SysIntrinsic::IoClear | SysIntrinsic::MemZero => {
                if args.len() != 1 {
                    self.error("E0207", span, "expected 1 `mut byte[]` argument");
                }
                if let Some(&arg) = args.first() {
                    let aty = self.check_expr(arg, Some(self.types.ty_mut_byte_slice));
                    self.check_assignable(self.types.ty_mut_byte_slice, aty, arg, span);
                }
                self.types.ty_void
            }
            SysIntrinsic::MemCopy => {
                if args.len() != 2 {
                    self.error(
                        "E0207",
                        span,
                        "`mem.copy` expects `(mut byte[], byte[])` arguments",
                    );
                }
                for (idx, &arg) in args.iter().take(2).enumerate() {
                    let expected_ty = if idx == 0 {
                        self.types.ty_mut_byte_slice
                    } else {
                        self.types.ty_byte_slice
                    };
                    let aty = self.check_expr(arg, Some(expected_ty));
                    self.check_assignable(expected_ty, aty, arg, span);
                }
                self.types.ty_u64
            }
            SysIntrinsic::MemEq => {
                if args.len() != 2 {
                    self.error("E0207", span, "`mem.eq` expects 2 `byte[]` arguments");
                }
                for &arg in args.iter().take(2) {
                    let aty = self.check_expr(arg, Some(self.types.ty_byte_slice));
                    self.check_assignable(self.types.ty_byte_slice, aty, arg, span);
                }
                self.types.ty_bool
            }
            SysIntrinsic::OsExit => {
                if args.len() != 1 {
                    self.error("E0207", span, "`os.exit` expects 1 `i32` argument");
                }
                if let Some(&arg) = args.first() {
                    let aty = self.check_expr(arg, Some(self.types.ty_i32));
                    self.check_assignable(self.types.ty_i32, aty, arg, span);
                }
                self.types.ty_void
            }
            SysIntrinsic::FsOpenRead | SysIntrinsic::FsOpenWrite => {
                if args.len() != 1 {
                    self.error("E0207", span, "expected 1 `byte[]` path argument");
                }
                if let Some(&arg) = args.first() {
                    let aty = self.check_expr(arg, Some(self.types.ty_byte_slice));
                    self.check_assignable(self.types.ty_byte_slice, aty, arg, span);
                }
                let ok = self.types.ty_u64;
                let err = self.fs_err_ty;
                self.types.intern(Ty::ErrorUnion { ok, err })
            }
            SysIntrinsic::FsRead => {
                if args.len() != 2 {
                    self.error(
                        "E0207",
                        span,
                        "`fs.read` expects `(u64, mut byte[])` arguments",
                    );
                }
                if let Some(&h) = args.first() {
                    let hty = self.check_expr(h, Some(self.types.ty_u64));
                    self.check_assignable(self.types.ty_u64, hty, h, span);
                }
                if let Some(&b) = args.get(1) {
                    let bty = self.check_expr(b, Some(self.types.ty_mut_byte_slice));
                    self.check_assignable(self.types.ty_mut_byte_slice, bty, b, span);
                }
                let ok = self.types.ty_u64;
                let err = self.fs_err_ty;
                self.types.intern(Ty::ErrorUnion { ok, err })
            }
            SysIntrinsic::FsWrite => {
                if args.len() != 2 {
                    self.error(
                        "E0207",
                        span,
                        "`fs.write` expects `(u64, byte[])` arguments",
                    );
                }
                if let Some(&h) = args.first() {
                    let hty = self.check_expr(h, Some(self.types.ty_u64));
                    self.check_assignable(self.types.ty_u64, hty, h, span);
                }
                if let Some(&b) = args.get(1) {
                    let bty = self.check_expr(b, Some(self.types.ty_byte_slice));
                    self.check_assignable(self.types.ty_byte_slice, bty, b, span);
                }
                let ok = self.types.ty_u64;
                let err = self.fs_err_ty;
                self.types.intern(Ty::ErrorUnion { ok, err })
            }
            SysIntrinsic::FsClose => {
                if args.len() != 1 {
                    self.error("E0207", span, "`fs.close` expects 1 `u64` handle argument");
                }
                if let Some(&h) = args.first() {
                    let hty = self.check_expr(h, Some(self.types.ty_u64));
                    self.check_assignable(self.types.ty_u64, hty, h, span);
                }
                let ok = self.types.ty_void;
                let err = self.fs_err_ty;
                self.types.intern(Ty::ErrorUnion { ok, err })
            }
            SysIntrinsic::FsExists => {
                if args.len() != 1 {
                    self.error(
                        "E0207",
                        span,
                        "`fs.exists` expects 1 `byte[]` path argument",
                    );
                }
                if let Some(&arg) = args.first() {
                    let aty = self.check_expr(arg, Some(self.types.ty_byte_slice));
                    self.check_assignable(self.types.ty_byte_slice, aty, arg, span);
                }
                self.types.ty_bool
            }
            SysIntrinsic::FsRemove | SysIntrinsic::FsMkdir => {
                if args.len() != 1 {
                    self.error("E0207", span, "expected 1 `byte[]` path argument");
                }
                if let Some(&arg) = args.first() {
                    let aty = self.check_expr(arg, Some(self.types.ty_byte_slice));
                    self.check_assignable(self.types.ty_byte_slice, aty, arg, span);
                }
                let ok = self.types.ty_void;
                let err = self.fs_err_ty;
                self.types.intern(Ty::ErrorUnion { ok, err })
            }
            SysIntrinsic::OsArgsCount => {
                if !args.is_empty() {
                    self.error("E0207", span, "`os.args_count` expects 0 arguments");
                }
                self.types.ty_u64
            }
            SysIntrinsic::OsArg => {
                if args.len() != 2 {
                    self.error(
                        "E0207",
                        span,
                        "`os.arg` expects `(u64, mut byte[])` arguments",
                    );
                }
                if let Some(&idx) = args.first() {
                    let ity = self.check_expr(idx, Some(self.types.ty_u64));
                    self.check_assignable(self.types.ty_u64, ity, idx, span);
                }
                if let Some(&out) = args.get(1) {
                    let oty = self.check_expr(out, Some(self.types.ty_mut_byte_slice));
                    self.check_assignable(self.types.ty_mut_byte_slice, oty, out, span);
                }
                let ok = self.types.ty_u64;
                let err = self.os_err_ty;
                self.types.intern(Ty::ErrorUnion { ok, err })
            }
            SysIntrinsic::OsEnv => {
                if args.len() != 2 {
                    self.error(
                        "E0207",
                        span,
                        "`os.env` expects `(byte[], mut byte[])` arguments",
                    );
                }
                if let Some(&k) = args.first() {
                    let kty = self.check_expr(k, Some(self.types.ty_byte_slice));
                    self.check_assignable(self.types.ty_byte_slice, kty, k, span);
                }
                if let Some(&out) = args.get(1) {
                    let oty = self.check_expr(out, Some(self.types.ty_mut_byte_slice));
                    self.check_assignable(self.types.ty_mut_byte_slice, oty, out, span);
                }
                let ok = self.types.ty_u64;
                let err = self.os_err_ty;
                self.types.intern(Ty::ErrorUnion { ok, err })
            }
            SysIntrinsic::OsCwd => {
                if args.len() != 1 {
                    self.error("E0207", span, "`os.cwd` expects 1 `mut byte[]` argument");
                }
                if let Some(&out) = args.first() {
                    let oty = self.check_expr(out, Some(self.types.ty_mut_byte_slice));
                    self.check_assignable(self.types.ty_mut_byte_slice, oty, out, span);
                }
                let ok = self.types.ty_u64;
                let err = self.os_err_ty;
                self.types.intern(Ty::ErrorUnion { ok, err })
            }
        }
    }

    fn check_struct_lit(
        &mut self,
        name: SymId,
        fields: &[(SymId, ExprId, Span)],
        span: Span,
    ) -> TyId {
        let Some(&did) = self.data_by_name.get(&name) else {
            self.error(
                "E0206",
                span,
                format!("unknown `data` struct `{}`", self.interner.resolve(name)),
            );
            return self.types.ty_error;
        };
        let Some(dinfo) = self.types.data(did).cloned() else {
            return self.types.ty_error;
        };
        let mut provided = HashSet::new();
        for &(fname, fexpr, fspan) in fields {
            if let Some(fl) = dinfo.fields.iter().find(|fl| fl.name == fname) {
                let ety = self.check_expr(fexpr, Some(fl.ty));
                self.check_assignable(fl.ty, ety, fexpr, fspan);
                if !provided.insert(fname) {
                    self.error(
                        "E0202",
                        fspan,
                        format!(
                            "duplicate field `{}` in `{}` struct literal",
                            self.interner.resolve(fname),
                            self.interner.resolve(name)
                        ),
                    );
                }
            } else {
                self.error(
                    "E0206",
                    fspan,
                    format!(
                        "unknown field `{}` on `{}`",
                        self.interner.resolve(fname),
                        self.interner.resolve(name)
                    ),
                );
            }
        }
        if provided.len() < dinfo.fields.len() {
            self.error(
                "E0207",
                span,
                format!(
                    "missing fields in `{}` struct literal",
                    self.interner.resolve(name)
                ),
            );
        }
        self.types.intern(Ty::Data(did))
    }

    fn check_array_lit(&mut self, elems: &[ExprId], expected: Option<TyId>, span: Span) -> TyId {
        let exp_elem = expected.and_then(|e| match self.types.get(e) {
            Ty::Array { elem, .. } | Ty::Slice { elem, .. } => Some(elem),
            _ => None,
        });
        let mut elem_ty = exp_elem;
        for &e in elems {
            let t = self.check_expr(e, elem_ty);
            if elem_ty.is_none() {
                elem_ty = Some(t);
            } else if let Some(et) = elem_ty {
                self.check_assignable(et, t, e, span);
            }
        }
        let et = elem_ty.unwrap_or(self.types.ty_u8);
        let len = u64::try_from(elems.len()).unwrap_or(0);
        self.types.intern(Ty::Array { elem: et, len })
    }

    pub(super) fn check_assignable(
        &mut self,
        expected: TyId,
        actual: TyId,
        expr_id: ExprId,
        span: Span,
    ) {
        if expected == actual || expected == self.types.ty_error || actual == self.types.ty_error {
            return;
        }
        // Slice mutability subtyping: `mut T[]` implicitly coerces to read-only `T[]`,
        // while `T[]` NEVER coerces to `mut T[]`.
        if let (
            Ty::Slice {
                elem: se,
                is_mut: exp_mut,
            },
            Ty::Slice {
                elem: ae,
                is_mut: act_mut,
            },
        ) = (self.types.get(expected), self.types.get(actual))
        {
            if se == ae {
                if !exp_mut && act_mut {
                    return;
                }
                if exp_mut && !act_mut {
                    self.error(
                        "E0217",
                        span,
                        "cannot coerce read-only slice `T[]` to mutable slice `mut T[]`",
                    );
                    return;
                }
            }
        }
        // Array T[N] -> Slice `T[]` or `mut T[]` coercion
        if let (
            Ty::Slice {
                elem: se,
                is_mut: exp_mut,
            },
            Ty::Array { elem: ae, .. },
        ) = (self.types.get(expected), self.types.get(actual))
        {
            if se == ae {
                if exp_mut && !self.expr_is_mutable_lvalue(expr_id) {
                    self.error(
                        "E0217",
                        span,
                        "cannot coerce immutable array `val T[N]` or rvalue to mutable slice `mut T[]`",
                    );
                    return;
                }
                self.coerce_array_to_slice.insert(expr_id);
                return;
            }
        }
        self.error(
            "E0207",
            span,
            "type mismatch: explicit cast required (implicit narrowing or conversion is forbidden)",
        );
    }

    pub(super) fn is_lvalue(&self, expr_id: ExprId) -> bool {
        let Some(expr) = self.ast.expr(expr_id) else {
            return false;
        };
        match expr {
            Expr::Ident(_) => matches!(self.resolutions.get(&expr_id), Some(Resolution::Local(_))),
            Expr::Field { base, .. } => {
                let bty = self
                    .expr_types
                    .get(base.index())
                    .copied()
                    .unwrap_or(self.types.ty_error);
                matches!(self.types.get(bty), Ty::Data(_)) && self.is_lvalue(*base)
            }
            Expr::Index { base, .. } => {
                let bty = self
                    .expr_types
                    .get(base.index())
                    .copied()
                    .unwrap_or(self.types.ty_error);
                matches!(self.types.get(bty), Ty::Slice { .. } | Ty::Ptr(_))
                    || self.is_lvalue(*base)
            }
            Expr::Unary {
                op: UnaryOp::Deref, ..
            } => true,
            _ => false,
        }
    }

    pub(super) fn expr_is_mutable_lvalue(&self, expr_id: ExprId) -> bool {
        let Some(expr) = self.ast.expr(expr_id) else {
            return false;
        };
        match expr {
            Expr::Ident(_) => match self.resolutions.get(&expr_id) {
                Some(Resolution::Local(lid)) => {
                    self.cur_locals.get(lid.index()).is_some_and(|l| l.is_mut)
                }
                _ => false,
            },
            Expr::Field { base, .. } => self.expr_is_mutable_lvalue(*base),
            Expr::Index { base, .. } => match self.types.get(self.expr_ty(*base)) {
                Ty::Slice { is_mut, .. } => is_mut,
                Ty::Ptr(_) => self.in_raw_depth > 0,
                _ => self.expr_is_mutable_lvalue(*base),
            },
            Expr::Unary {
                op: UnaryOp::Deref, ..
            } => self.in_raw_depth > 0,
            _ => false,
        }
    }

    pub(super) fn check_const_fits(&mut self, val: i128, ty: TyId, span: Span) {
        if let Ty::Int(w) = self.types.get(ty) {
            if val < w.min_val() || val > w.max_val() {
                self.error(
                    "E0207",
                    span,
                    format!(
                        "constant value `{val}` is out of range ({}..={})",
                        w.min_val(),
                        w.max_val()
                    ),
                );
            }
        }
    }

    fn is_castable_scalar(&self, ty: TyId) -> bool {
        matches!(
            self.types.get(ty),
            Ty::Bool | Ty::Int(_) | Ty::Float(_) | Ty::Flag(_)
        )
    }

    pub(super) fn block_tail_expr(&self, blk_id: billet_ast::BlockId) -> Option<ExprId> {
        let blk = self.ast.block(blk_id)?;
        let last = *blk.stmts.last()?;
        match self.ast.stmt(last)? {
            Stmt::Expr(e) => Some(*e),
            _ => None,
        }
    }
}
