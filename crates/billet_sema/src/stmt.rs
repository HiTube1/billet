use crate::scope::LocalBinding;
use crate::ty::{LocalId, Ty, TyId};
use crate::{Resolution, Sema, SysIntrinsic};
use billet_ast::{
    AssignOp, AtRetBody, BlockId, CmpArm, CmpArmBody, ElseBranch, Expr, ExprId, Pattern, RepKind,
    Stmt, StmtId, UnaryOp,
};
use billet_span::Span;
use std::collections::HashSet;

impl<'a> Sema<'a> {
    pub(super) fn check_block(&mut self, blk_id: BlockId, expected_tail: Option<TyId>) -> TyId {
        let Some(stmts) = self.ast.block(blk_id).map(|b| b.stmts.clone()) else {
            return self.types.ty_void;
        };
        self.scopes.push_scope();
        let mut last_ty = self.types.ty_void;
        let len = stmts.len();
        for (i, stmt_id) in stmts.into_iter().enumerate() {
            let is_last = i + 1 == len;
            let tail_hint = if is_last { expected_tail } else { None };
            last_ty = self.check_stmt(stmt_id, tail_hint);
        }
        self.scopes.pop_scope();
        last_ty
    }

    fn check_stmt(&mut self, stmt_id: StmtId, tail_hint: Option<TyId>) -> TyId {
        let Some(stmt) = self.ast.stmt(stmt_id).cloned() else {
            return self.types.ty_void;
        };
        let span = self.ast.stmt_span(stmt_id).unwrap_or_else(|| {
            Span::new(
                billet_span::FileId::from_index(0).unwrap_or_else(|| unreachable!()),
                0,
                0,
            )
        });
        match stmt {
            Stmt::Val { name, ty, init } => {
                let explicit = ty.map(|t| self.resolve_type(t));
                let init_ty = self.check_expr(init, explicit);
                let final_ty = match explicit {
                    Some(exp) => {
                        self.check_assignable(exp, init_ty, init, span);
                        exp
                    }
                    None => init_ty,
                };
                self.require_value_type(final_ty, span, "`val` binding");
                if let Some(lid) = self.alloc_local(name, final_ty, false, false) {
                    if self.expr_is_stack_derived(init) {
                        self.cur_local_stack_derived.insert(lid);
                    }
                    if self.expr_is_ro_slice(init) {
                        self.cur_local_ro_slice.insert(lid);
                    }
                    self.cur_stmt_locals.insert(stmt_id, lid);
                    self.scopes.define(
                        name,
                        LocalBinding {
                            id: lid,
                            ty: final_ty,
                            is_mut: false,
                        },
                    );
                }
                self.types.ty_void
            }
            Stmt::Var { name, ty, init } => {
                let explicit = ty.map(|t| self.resolve_type(t));
                let init_ty = self.check_expr(init, explicit);
                let final_ty = match explicit {
                    Some(exp) => {
                        self.check_assignable(exp, init_ty, init, span);
                        exp
                    }
                    None => init_ty,
                };
                self.require_value_type(final_ty, span, "`var` binding");
                if let Some(lid) = self.alloc_local(name, final_ty, true, false) {
                    if self.expr_is_stack_derived(init) {
                        self.cur_local_stack_derived.insert(lid);
                    }
                    if self.expr_is_ro_slice(init) {
                        self.cur_local_ro_slice.insert(lid);
                    }
                    self.cur_stmt_locals.insert(stmt_id, lid);
                    self.scopes.define(
                        name,
                        LocalBinding {
                            id: lid,
                            ty: final_ty,
                            is_mut: true,
                        },
                    );
                }
                self.types.ty_void
            }
            Stmt::If {
                cond,
                then_blk,
                else_branch,
            } => {
                let cty = self.check_expr(cond, Some(self.types.ty_bool));
                if cty != self.types.ty_bool && cty != self.types.ty_error {
                    self.error("E0207", span, "`if` condition must have type `bool`");
                }
                let pre_ro = self.cur_local_ro_slice.clone();
                let pre_stack = self.cur_local_stack_derived.clone();
                let _ = self.check_block(then_blk, None);
                let then_ro = std::mem::replace(&mut self.cur_local_ro_slice, pre_ro.clone());
                let then_stack =
                    std::mem::replace(&mut self.cur_local_stack_derived, pre_stack.clone());
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::If(nested) => {
                            let _ = self.check_stmt(nested, None);
                        }
                        ElseBranch::Block(eblk) => {
                            let _ = self.check_block(eblk, None);
                        }
                    }
                    self.cur_local_ro_slice.extend(then_ro);
                    self.cur_local_stack_derived.extend(then_stack);
                } else {
                    // Without an `else` branch, flow may skip `then_blk`; join pre and then.
                    self.cur_local_ro_slice.extend(then_ro);
                    self.cur_local_stack_derived.extend(then_stack);
                }
                self.types.ty_void
            }
            Stmt::Rep { kind, body } => {
                self.scopes.push_scope();
                let pre_ro = self.cur_local_ro_slice.clone();
                let pre_stack = self.cur_local_stack_derived.clone();
                match kind {
                    RepKind::Forever => {}
                    RepKind::Cond(cond) => {
                        let cty = self.check_expr(cond, Some(self.types.ty_bool));
                        if cty != self.types.ty_bool && cty != self.types.ty_error {
                            self.error("E0207", span, "`rep` condition must have type `bool`");
                        }
                    }
                    RepKind::ForIn { binding, iter } => {
                        let ity = self.check_expr(iter, None);
                        let elem_ty = match self.types.get(ity) {
                            Ty::Slice(e) | Ty::Array { elem: e, .. } => e,
                            Ty::Error => self.types.ty_error,
                            _ => {
                                self.error(
                                    "E0207",
                                    span,
                                    "`rep x in ...` requires a slice or array",
                                );
                                self.types.ty_error
                            }
                        };
                        if let Some(lid) = self.alloc_local(binding, elem_ty, false, false) {
                            if self.expr_is_stack_derived(iter) {
                                self.cur_local_stack_derived.insert(lid);
                            }
                            if self.expr_is_ro_slice(iter) {
                                self.cur_local_ro_slice.insert(lid);
                            }
                            self.cur_stmt_locals.insert(stmt_id, lid);
                            self.scopes.define(
                                binding,
                                LocalBinding {
                                    id: lid,
                                    ty: elem_ty,
                                    is_mut: false,
                                },
                            );
                        }
                    }
                }
                self.in_loop_depth += 1;
                let _ = self.check_block(body, None);
                self.in_loop_depth -= 1;
                self.cur_local_ro_slice.extend(pre_ro);
                self.cur_local_stack_derived.extend(pre_stack);
                self.scopes.pop_scope();
                self.types.ty_void
            }
            Stmt::Cmp { scrutinee, arms } => self.check_cmp(scrutinee, &arms, tail_hint, span),
            Stmt::Ret(expr_opt) => {
                if self.in_at_ret {
                    self.error("E0209", span, "`ret` is forbidden inside `at_ret`");
                    return self.types.ty_void;
                }
                let ret_ty = self.cur_ret_ty.unwrap_or(self.types.ty_void);
                let ok_expected = match self.types.get(ret_ty) {
                    Ty::ErrorUnion { ok, .. } => ok,
                    _ => ret_ty,
                };
                match expr_opt {
                    Some(e) => {
                        if ok_expected == self.types.ty_void {
                            let _ = self.check_expr(e, None);
                            self.error(
                                "E0207",
                                span,
                                "cannot return a value from a `void` procedure",
                            );
                        } else {
                            let ety = self.check_expr(e, Some(ok_expected));
                            self.check_assignable(ok_expected, ety, e, span);
                            if self.expr_is_stack_derived(e) {
                                self.error(
                                    "E0216",
                                    span,
                                    "cannot return slice or pointer referencing local stack memory (use-after-return)",
                                );
                            }
                        }
                    }
                    None => {
                        if ok_expected != self.types.ty_void && ok_expected != self.types.ty_error {
                            self.error("E0207", span, "missing return value");
                        }
                    }
                }
                self.types.ty_void
            }
            Stmt::AtRet(body) => {
                let prev = self.in_at_ret;
                self.in_at_ret = true;
                match body {
                    AtRetBody::Block(b) => {
                        let _ = self.check_block(b, None);
                    }
                    AtRetBody::Expr(e) => {
                        let _ = self.check_expr(e, None);
                    }
                }
                self.in_at_ret = prev;
                self.types.ty_void
            }
            Stmt::Trap(expr) => {
                if self.in_at_ret {
                    self.error("E0209", span, "`trap` is forbidden inside `at_ret`");
                    return self.types.ty_void;
                }
                let ret_ty = self.cur_ret_ty.unwrap_or(self.types.ty_void);
                match self.types.get(ret_ty) {
                    Ty::ErrorUnion { err, .. } => {
                        let ety = self.check_expr(expr, Some(err));
                        self.check_assignable(err, ety, expr, span);
                        if self.expr_is_stack_derived(expr) {
                            self.error(
                                "E0216",
                                span,
                                "cannot trap slice or pointer referencing local stack memory (use-after-return)",
                            );
                        }
                    }
                    Ty::Error => {}
                    _ => {
                        self.error(
                            "E0210",
                            span,
                            "`trap` can only be used in a procedure returning an error union `T!E`",
                        );
                    }
                }
                self.types.ty_void
            }
            Stmt::Zone { body, .. } => {
                let _ = self.check_block(body, None);
                self.types.ty_void
            }
            Stmt::Raw(body) => {
                self.in_raw_depth += 1;
                let _ = self.check_block(body, None);
                self.in_raw_depth -= 1;
                self.types.ty_void
            }
            Stmt::Break | Stmt::Continue => {
                if self.in_at_ret {
                    self.error(
                        "E0209",
                        span,
                        "`break`/`continue` forbidden inside `at_ret`",
                    );
                } else if self.in_loop_depth == 0 {
                    self.error(
                        "E0211",
                        span,
                        "`break`/`continue` used outside of `rep` loop",
                    );
                }
                self.types.ty_void
            }
            Stmt::Assign { target, op, value } => {
                let lhs_ty = self.check_expr(target, None);
                self.check_lvalue_mutable(target, span);
                let rhs_ty = self.check_expr(value, Some(lhs_ty));
                match op {
                    AssignOp::Assign => {
                        self.check_assignable(lhs_ty, rhs_ty, value, span);
                        if let Some(Resolution::Local(lid)) = self.resolutions.get(&target).copied()
                        {
                            if self.expr_is_stack_derived(value) {
                                self.cur_local_stack_derived.insert(lid);
                            }
                            if self.expr_is_ro_slice(value) {
                                self.cur_local_ro_slice.insert(lid);
                            } else {
                                self.cur_local_ro_slice.remove(&lid);
                            }
                        } else if let Some(root_lid) = self.expr_root_local(target) {
                            if self.expr_is_stack_derived(value) {
                                self.cur_local_stack_derived.insert(root_lid);
                            }
                            if self.expr_is_ro_slice(value) {
                                self.cur_local_ro_slice.insert(root_lid);
                            }
                        }
                    }
                    AssignOp::AddAssign
                    | AssignOp::SubAssign
                    | AssignOp::MulAssign
                    | AssignOp::DivAssign => {
                        if !self.types.is_numeric(lhs_ty) && lhs_ty != self.types.ty_error {
                            self.error(
                                "E0207",
                                span,
                                "compound arithmetic assignment requires numeric operand",
                            );
                        } else {
                            self.check_assignable(lhs_ty, rhs_ty, value, span);
                        }
                    }
                    AssignOp::RemAssign
                    | AssignOp::BitAndAssign
                    | AssignOp::BitOrAssign
                    | AssignOp::BitXorAssign
                    | AssignOp::ShlAssign
                    | AssignOp::ShrAssign => {
                        if !self.types.is_int(lhs_ty) && lhs_ty != self.types.ty_error {
                            self.error(
                                "E0207",
                                span,
                                "bitwise, shift, and remainder compound assignment requires integer operand",
                            );
                        } else {
                            self.check_assignable(lhs_ty, rhs_ty, value, span);
                        }
                    }
                }
                self.types.ty_void
            }
            Stmt::Expr(e) => self.check_expr(e, tail_hint),
        }
    }

    pub(super) fn check_lvalue_mutable(&mut self, target: ExprId, span: Span) {
        let Some(expr) = self.ast.expr(target).cloned() else {
            return;
        };
        match expr {
            Expr::Ident(sym) => {
                if let Some(binding) = self.scopes.lookup(sym) {
                    if !binding.is_mut {
                        self.error(
                            "E0212",
                            span,
                            format!(
                                "cannot assign to immutable `val` binding `{}`",
                                self.interner.resolve(sym)
                            ),
                        );
                    }
                }
            }
            Expr::Index { base, .. } => {
                if self.expr_is_ro_slice(base) {
                    self.error(
                        "E0217",
                        span,
                        "cannot mutate elements of read-only slice (string literal in .rdata)",
                    );
                    return;
                }
                self.check_lvalue_mutable(base, span);
            }
            Expr::Field { base, .. } => {
                self.check_lvalue_mutable(base, span);
            }
            Expr::Unary {
                op: UnaryOp::Deref, ..
            } => {
                if self.in_raw_depth == 0 {
                    self.error(
                        "E0205",
                        span,
                        "pointer dereference write requires `raw` block or `raw proc`",
                    );
                }
            }
            _ => {
                self.error("E0212", span, "invalid assignment target");
            }
        }
    }

    pub(super) fn block_always_returns(&self, blk_id: BlockId) -> bool {
        let Some(blk) = self.ast.block(blk_id) else {
            return false;
        };
        blk.stmts.iter().any(|&s| self.stmt_always_returns(s))
    }

    fn stmt_always_returns(&self, stmt_id: StmtId) -> bool {
        let Some(stmt) = self.ast.stmt(stmt_id) else {
            return false;
        };
        match stmt {
            Stmt::Ret(_) | Stmt::Trap(_) => true,
            Stmt::Expr(e) => self.expr_always_diverges(*e),
            Stmt::If {
                cond: _,
                then_blk,
                else_branch: Some(eb),
            } => {
                let then_r = self.block_always_returns(*then_blk);
                let else_r = match eb {
                    ElseBranch::Block(b) => self.block_always_returns(*b),
                    ElseBranch::If(nested) => self.stmt_always_returns(*nested),
                };
                then_r && else_r
            }
            Stmt::If {
                cond: _,
                then_blk: _,
                else_branch: None,
            } => false,
            Stmt::Cmp { scrutinee, arms } => {
                self.cmp_is_exhaustive(*scrutinee, arms)
                    && !arms.is_empty()
                    && arms.iter().all(|arm| match arm.body {
                        CmpArmBody::Block(b) => self.block_always_returns(b),
                        CmpArmBody::Expr(e) => self.expr_always_diverges(e),
                    })
            }
            Stmt::Zone { body, .. } | Stmt::Raw(body) => self.block_always_returns(*body),
            Stmt::Rep {
                kind: RepKind::Forever,
                body,
            } => !self.block_contains_break(*body),
            Stmt::Rep {
                kind: RepKind::Cond(_) | RepKind::ForIn { .. },
                body: _,
            }
            | Stmt::Val { .. }
            | Stmt::Var { .. }
            | Stmt::AtRet(_)
            | Stmt::Break
            | Stmt::Continue
            | Stmt::Assign { .. } => false,
        }
    }

    pub(super) fn block_always_diverges(&self, blk_id: BlockId) -> bool {
        let Some(blk) = self.ast.block(blk_id) else {
            return false;
        };
        blk.stmts.iter().any(|&s| self.stmt_always_diverges(s))
    }

    fn stmt_always_diverges(&self, stmt_id: StmtId) -> bool {
        let Some(stmt) = self.ast.stmt(stmt_id) else {
            return false;
        };
        match stmt {
            Stmt::Ret(_) | Stmt::Trap(_) | Stmt::Break | Stmt::Continue => true,
            Stmt::Expr(e) => self.expr_always_diverges(*e),
            Stmt::If {
                cond: _,
                then_blk,
                else_branch: Some(eb),
            } => {
                let then_d = self.block_always_diverges(*then_blk);
                let else_d = match eb {
                    ElseBranch::Block(b) => self.block_always_diverges(*b),
                    ElseBranch::If(nested) => self.stmt_always_diverges(*nested),
                };
                then_d && else_d
            }
            Stmt::If {
                cond: _,
                then_blk: _,
                else_branch: None,
            } => false,
            Stmt::Cmp { scrutinee, arms } => {
                self.cmp_is_exhaustive(*scrutinee, arms)
                    && !arms.is_empty()
                    && arms.iter().all(|arm| match arm.body {
                        CmpArmBody::Block(b) => self.block_always_diverges(b),
                        CmpArmBody::Expr(e) => self.expr_always_diverges(e),
                    })
            }
            Stmt::Zone { body, .. } | Stmt::Raw(body) => self.block_always_diverges(*body),
            Stmt::Rep {
                kind: RepKind::Forever,
                body,
            } => !self.block_contains_break(*body),
            Stmt::Rep {
                kind: RepKind::Cond(_) | RepKind::ForIn { .. },
                body: _,
            }
            | Stmt::Val { .. }
            | Stmt::Var { .. }
            | Stmt::AtRet(_)
            | Stmt::Assign { .. } => false,
        }
    }

    fn cmp_is_exhaustive(&self, scrutinee: ExprId, arms: &[CmpArm]) -> bool {
        let mut has_wildcard = false;
        let mut covered_variants: HashSet<u16> = HashSet::new();
        let mut covered_bools = [false, false];
        let sty = self
            .expr_types
            .get(scrutinee.index())
            .copied()
            .unwrap_or(self.types.ty_error);
        for arm in arms {
            match &arm.pattern {
                Pattern::Wildcard(_) => has_wildcard = true,
                Pattern::BoolLit(b, _) => {
                    if *b {
                        covered_bools[1] = true;
                    } else {
                        covered_bools[0] = true;
                    }
                }
                Pattern::FlagVariant {
                    flag_name, variant, ..
                } => {
                    if let Ty::Flag(fid) = self.types.get(sty) {
                        if let Some(finfo) = self.types.flag(fid) {
                            if finfo.name == *flag_name {
                                if let Some(&(_, tag, _)) =
                                    finfo.variants.iter().find(|(vn, _, _)| vn == variant)
                                {
                                    covered_variants.insert(tag);
                                }
                            }
                        }
                    }
                }
                Pattern::IntLit(_, _) | Pattern::CharLit(_, _) => {}
            }
        }
        if has_wildcard {
            return true;
        }
        match self.types.get(sty) {
            Ty::Flag(fid) => self
                .types
                .flag(fid)
                .is_some_and(|finfo| covered_variants.len() >= finfo.variants.len()),
            Ty::Bool => covered_bools[0] && covered_bools[1],
            _ => false,
        }
    }

    fn expr_root_local(&self, expr_id: ExprId) -> Option<LocalId> {
        let expr = self.ast.expr(expr_id)?;
        match expr {
            Expr::Ident(_) => match self.resolutions.get(&expr_id) {
                Some(Resolution::Local(lid)) => Some(*lid),
                _ => None,
            },
            Expr::Field { base, .. } | Expr::Index { base, .. } => self.expr_root_local(*base),
            _ => None,
        }
    }

    fn expr_always_diverges(&self, expr_id: ExprId) -> bool {
        let Some(expr) = self.ast.expr(expr_id) else {
            return false;
        };
        match expr {
            Expr::Call { callee, .. } => {
                self.resolutions.get(callee) == Some(&Resolution::Intrinsic(SysIntrinsic::OsExit))
            }
            Expr::CmpExpr { scrutinee, arms } => {
                self.cmp_is_exhaustive(*scrutinee, arms)
                    && !arms.is_empty()
                    && arms.iter().all(|arm| match arm.body {
                        CmpArmBody::Block(b) => self.block_always_diverges(b),
                        CmpArmBody::Expr(e) => self.expr_always_diverges(e),
                    })
            }
            _ => false,
        }
    }

    fn block_contains_break(&self, blk_id: BlockId) -> bool {
        let Some(blk) = self.ast.block(blk_id) else {
            return false;
        };
        blk.stmts.iter().any(|&s| self.stmt_contains_break(s))
    }

    fn expr_contains_break(&self, expr_id: ExprId) -> bool {
        let Some(expr) = self.ast.expr(expr_id) else {
            return false;
        };
        match expr {
            Expr::Binary { lhs, rhs, .. } => {
                self.expr_contains_break(*lhs) || self.expr_contains_break(*rhs)
            }
            Expr::Unary { operand, .. } | Expr::LdVol(operand) => {
                self.expr_contains_break(*operand)
            }
            Expr::Call { callee, args } => {
                self.expr_contains_break(*callee)
                    || args.iter().any(|&a| self.expr_contains_break(a))
            }
            Expr::Index { base, index } => {
                self.expr_contains_break(*base) || self.expr_contains_break(*index)
            }
            Expr::Field { base, .. } => self.expr_contains_break(*base),
            Expr::StructLit { fields, .. } => fields
                .iter()
                .any(|&(_, fe, _)| self.expr_contains_break(fe)),
            Expr::ArrayLit(elems) => elems.iter().any(|&e| self.expr_contains_break(e)),
            Expr::StVol { ptr, val } => {
                self.expr_contains_break(*ptr) || self.expr_contains_break(*val)
            }
            Expr::CmpExpr { scrutinee, arms } => {
                self.expr_contains_break(*scrutinee)
                    || arms.iter().any(|arm| match arm.body {
                        CmpArmBody::Block(b) => self.block_contains_break(b),
                        CmpArmBody::Expr(e) => self.expr_contains_break(e),
                    })
            }
            Expr::Catch { expr, handler, .. } => {
                self.expr_contains_break(*expr) || self.block_contains_break(*handler)
            }
            Expr::IntLit(_)
            | Expr::FloatLit(_)
            | Expr::BoolLit(_)
            | Expr::CharLit(_)
            | Expr::StrLit(_)
            | Expr::Zero
            | Expr::Ident(_)
            | Expr::SizeOf(_)
            | Expr::AlignOf(_) => false,
        }
    }

    fn stmt_contains_break(&self, stmt_id: StmtId) -> bool {
        let Some(stmt) = self.ast.stmt(stmt_id) else {
            return false;
        };
        match stmt {
            Stmt::Break => true,
            Stmt::Continue | Stmt::AtRet(_) => false,
            Stmt::Expr(e) | Stmt::Trap(e) => self.expr_contains_break(*e),
            Stmt::Ret(Some(e)) => self.expr_contains_break(*e),
            Stmt::Ret(None) => false,
            Stmt::Val { init, .. } | Stmt::Var { init, .. } => self.expr_contains_break(*init),
            Stmt::Assign { target, value, .. } => {
                self.expr_contains_break(*target) || self.expr_contains_break(*value)
            }
            Stmt::If {
                cond,
                then_blk,
                else_branch,
            } => {
                self.expr_contains_break(*cond)
                    || self.block_contains_break(*then_blk)
                    || match else_branch {
                        Some(ElseBranch::Block(b)) => self.block_contains_break(*b),
                        Some(ElseBranch::If(nested)) => self.stmt_contains_break(*nested),
                        None => false,
                    }
            }
            Stmt::Cmp { scrutinee, arms } => {
                self.expr_contains_break(*scrutinee)
                    || arms.iter().any(|arm| match arm.body {
                        CmpArmBody::Block(b) => self.block_contains_break(b),
                        CmpArmBody::Expr(e) => self.expr_contains_break(e),
                    })
            }
            Stmt::Zone { body, .. } | Stmt::Raw(body) => self.block_contains_break(*body),
            // Breaks inside nested loops target the inner loop, not the outer one;
            // however, expressions evaluated in the loop header execute in the outer loop!
            Stmt::Rep { kind, body: _ } => match kind {
                RepKind::Forever => false,
                RepKind::Cond(c) => self.expr_contains_break(*c),
                RepKind::ForIn { iter, .. } => self.expr_contains_break(*iter),
            },
        }
    }

    pub(super) fn check_cmp(
        &mut self,
        scrutinee: ExprId,
        arms: &[CmpArm],
        expected: Option<TyId>,
        span: Span,
    ) -> TyId {
        let sty = self.check_expr(scrutinee, None);
        let mut has_wildcard = false;
        let mut covered_variants: HashSet<u16> = HashSet::new();
        let mut covered_bools: [bool; 2] = [false, false];
        let mut seen_ints: HashSet<i128> = HashSet::new();
        let mut arm_ty: Option<TyId> = expected;

        let pre_ro = self.cur_local_ro_slice.clone();
        let pre_stack = self.cur_local_stack_derived.clone();
        let mut joined_ro: HashSet<LocalId> = HashSet::new();
        let mut joined_stack: HashSet<LocalId> = HashSet::new();

        for arm in arms {
            match &arm.pattern {
                Pattern::Wildcard(pspan) => {
                    if has_wildcard {
                        self.error("E0208", *pspan, "duplicate wildcard `_` arm in `cmp`");
                    }
                    has_wildcard = true;
                }
                Pattern::BoolLit(b, pspan) => {
                    if sty != self.types.ty_bool && sty != self.types.ty_error {
                        self.error(
                            "E0207",
                            *pspan,
                            "bool pattern does not match scrutinee type",
                        );
                    } else {
                        let idx = usize::from(*b);
                        if let Some(slot) = covered_bools.get_mut(idx) {
                            if *slot {
                                self.error("E0208", *pspan, "duplicate bool pattern in `cmp`");
                            }
                            *slot = true;
                        }
                    }
                }
                Pattern::IntLit(v, pspan) => {
                    if !self.types.is_int(sty) && sty != self.types.ty_error {
                        self.error(
                            "E0207",
                            *pspan,
                            "integer/char pattern does not match scrutinee type",
                        );
                    } else {
                        self.check_const_fits(*v, sty, *pspan);
                        if !seen_ints.insert(*v) {
                            self.error("E0208", *pspan, "duplicate integer pattern in `cmp`");
                        }
                    }
                }
                Pattern::CharLit(ch, pspan) => {
                    if !self.types.is_int(sty) && sty != self.types.ty_error {
                        self.error(
                            "E0207",
                            *pspan,
                            "integer/char pattern does not match scrutinee type",
                        );
                    } else {
                        let v = i128::from(*ch);
                        self.check_const_fits(v, sty, *pspan);
                        if !seen_ints.insert(v) {
                            self.error("E0208", *pspan, "duplicate char pattern in `cmp`");
                        }
                    }
                }
                Pattern::FlagVariant {
                    flag_name,
                    variant,
                    span: pspan,
                } => {
                    if let Ty::Flag(fid) = self.types.get(sty) {
                        if let Some(finfo) = self.types.flag(fid).cloned() {
                            if finfo.name != *flag_name {
                                self.error("E0207", *pspan, "flag pattern type mismatch");
                            } else if let Some(&(_, tag, _)) =
                                finfo.variants.iter().find(|(vn, _, _)| vn == variant)
                            {
                                if !covered_variants.insert(tag) {
                                    self.error(
                                        "E0208",
                                        *pspan,
                                        format!(
                                            "duplicate flag variant `{}` in `cmp`",
                                            self.interner.resolve(*variant)
                                        ),
                                    );
                                }
                            } else {
                                self.error(
                                    "E0206",
                                    *pspan,
                                    format!(
                                        "unknown variant `{}` on flag `{}`",
                                        self.interner.resolve(*variant),
                                        self.interner.resolve(*flag_name)
                                    ),
                                );
                            }
                        }
                    } else if sty != self.types.ty_error {
                        self.error("E0207", *pspan, "flag pattern used on non-flag scrutinee");
                    }
                }
            }

            self.cur_local_ro_slice = pre_ro.clone();
            self.cur_local_stack_derived = pre_stack.clone();
            let bty = match arm.body {
                CmpArmBody::Block(b) => self.check_block(b, arm_ty),
                CmpArmBody::Expr(e) => self.check_expr(e, arm_ty),
            };
            joined_ro.extend(self.cur_local_ro_slice.iter().copied());
            joined_stack.extend(self.cur_local_stack_derived.iter().copied());

            let arm_diverges = match arm.body {
                CmpArmBody::Block(b) => self.block_always_diverges(b),
                CmpArmBody::Expr(e) => self.expr_always_diverges(e),
            };
            if !arm_diverges && bty != self.types.ty_error {
                if let Some(expected_ty) = arm_ty {
                    match arm.body {
                        CmpArmBody::Expr(e) => {
                            self.check_assignable(expected_ty, bty, e, arm.span);
                        }
                        CmpArmBody::Block(b) => {
                            if let Some(tail) = self.block_tail_expr(b) {
                                self.check_assignable(expected_ty, bty, tail, arm.span);
                            } else if expected_ty != self.types.ty_void
                                && expected_ty != self.types.ty_error
                                && bty != expected_ty
                            {
                                self.error(
                                    "E0207",
                                    arm.span,
                                    "`cmp` arm type does not match expected type",
                                );
                            }
                        }
                    }
                } else {
                    arm_ty = Some(bty);
                }
            }
        }

        // Exhaustiveness check
        let is_exhaustive = has_wildcard
            || match self.types.get(sty) {
                Ty::Flag(fid) => self
                    .types
                    .flag(fid)
                    .is_some_and(|finfo| covered_variants.len() >= finfo.variants.len()),
                Ty::Bool => covered_bools[0] && covered_bools[1],
                _ => false,
            };
        if !is_exhaustive || arms.is_empty() {
            joined_ro.extend(pre_ro);
            joined_stack.extend(pre_stack);
        }
        self.cur_local_ro_slice = joined_ro;
        self.cur_local_stack_derived = joined_stack;
        if !has_wildcard && sty != self.types.ty_error {
            match self.types.get(sty) {
                Ty::Flag(fid) => {
                    if let Some(finfo) = self.types.flag(fid) {
                        if covered_variants.len() < finfo.variants.len() {
                            self.error(
                                "E0208",
                                span,
                                format!(
                                    "non-exhaustive `cmp` on flag `{}` (missing variants or `_`)",
                                    self.interner.resolve(finfo.name)
                                ),
                            );
                        }
                    }
                }
                Ty::Bool => {
                    if !(covered_bools[0] && covered_bools[1]) {
                        self.error("E0208", span, "non-exhaustive `cmp` on `bool`");
                    }
                }
                _ => {
                    self.error(
                        "E0208",
                        span,
                        "non-exhaustive `cmp` requires a wildcard `_` arm",
                    );
                }
            }
        }

        arm_ty.unwrap_or(self.types.ty_void)
    }
}
