use crate::scope::LocalBinding;
use crate::ty::{Ty, TyId};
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
                let _ = self.check_block(then_blk, None);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::If(nested) => {
                            let _ = self.check_stmt(nested, None);
                        }
                        ElseBranch::Block(eblk) => {
                            let _ = self.check_block(eblk, None);
                        }
                    }
                }
                self.types.ty_void
            }
            Stmt::Rep { kind, body } => {
                self.scopes.push_scope();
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
                then_blk,
                else_branch: Some(eb),
                ..
            } => {
                let then_r = self.block_always_returns(*then_blk);
                let else_r = match eb {
                    ElseBranch::Block(b) => self.block_always_returns(*b),
                    ElseBranch::If(nested) => self.stmt_always_returns(*nested),
                };
                then_r && else_r
            }
            Stmt::Cmp { arms, .. } => {
                !arms.is_empty()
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
            _ => false,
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
            Expr::CmpExpr { arms, .. } => {
                !arms.is_empty()
                    && arms.iter().all(|arm| match arm.body {
                        CmpArmBody::Block(b) => self.block_always_returns(b),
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

    fn stmt_contains_break(&self, stmt_id: StmtId) -> bool {
        let Some(stmt) = self.ast.stmt(stmt_id) else {
            return false;
        };
        match stmt {
            Stmt::Break => true,
            Stmt::If {
                then_blk,
                else_branch,
                ..
            } => {
                self.block_contains_break(*then_blk)
                    || match else_branch {
                        Some(ElseBranch::Block(b)) => self.block_contains_break(*b),
                        Some(ElseBranch::If(nested)) => self.stmt_contains_break(*nested),
                        None => false,
                    }
            }
            Stmt::Cmp { arms, .. } => arms.iter().any(|arm| match arm.body {
                CmpArmBody::Block(b) => self.block_contains_break(b),
                CmpArmBody::Expr(_) => false,
            }),
            Stmt::Zone { body, .. } | Stmt::Raw(body) => self.block_contains_break(*body),
            // Breaks inside nested loops target the inner loop, not the outer one.
            _ => false,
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
        let mut arm_ty: Option<TyId> = expected;

        for arm in arms {
            match &arm.pattern {
                Pattern::Wildcard(_) => {
                    has_wildcard = true;
                }
                Pattern::BoolLit(b, pspan) => {
                    if sty != self.types.ty_bool && sty != self.types.ty_error {
                        self.error(
                            "E0207",
                            *pspan,
                            "bool pattern does not match scrutinee type",
                        );
                    } else if *b {
                        covered_bools[1] = true;
                    } else {
                        covered_bools[0] = true;
                    }
                }
                Pattern::IntLit(_, pspan) | Pattern::CharLit(_, pspan) => {
                    if !self.types.is_int(sty) && sty != self.types.ty_error {
                        self.error(
                            "E0207",
                            *pspan,
                            "integer/char pattern does not match scrutinee type",
                        );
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
                                covered_variants.insert(tag);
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

            let bty = match arm.body {
                CmpArmBody::Block(b) => self.check_block(b, arm_ty),
                CmpArmBody::Expr(e) => self.check_expr(e, arm_ty),
            };
            if arm_ty.is_none() && bty != self.types.ty_error {
                arm_ty = Some(bty);
            }
        }

        // Exhaustiveness check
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
