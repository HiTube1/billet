use crate::ty::LocalId;
use crate::{Resolution, Sema};
use billet_ast::{
    AtRetBody, BlockId, CmpArmBody, ElseBranch, Expr, ExprId, RepKind, Stmt, StmtId, UnaryOp,
};
use std::collections::{HashMap, HashSet};

impl<'a> Sema<'a> {
    /// 2-phase monotonic fixed-point + alias-aware stack-escape analysis (`E0216`).
    ///
    /// Runs after expression and statement typechecking for a procedure so every
    /// `Resolution`, `coerce_array_to_slice`, `cur_stmt_locals`, and `cur_expr_locals`
    /// entry is already populated. Handles loop backedges (`rep`), deferred blocks
    /// (`at_ret`), and slice/pointer aliasing (`var ps: mut i64*[] = out; ps[0] = &x; ret out[0]`).
    pub(super) fn check_stack_escapes(&mut self, body: BlockId) {
        let mut stack_derived: HashSet<LocalId> = HashSet::new();
        let mut backing_locals: HashMap<LocalId, HashSet<LocalId>> = HashMap::new();

        loop {
            let mut changed = false;
            self.propagate_escape_block(
                body,
                &mut stack_derived,
                &mut backing_locals,
                &mut changed,
            );
            if !changed {
                break;
            }
        }

        self.verify_no_escape_block(body, &stack_derived);
    }

    fn insert_backing(
        backing_locals: &mut HashMap<LocalId, HashSet<LocalId>>,
        dst: LocalId,
        src_set: &HashSet<LocalId>,
        changed: &mut bool,
    ) {
        if src_set.is_empty() {
            return;
        }
        let entry = backing_locals.entry(dst).or_default();
        for &b in src_set {
            if entry.insert(b) {
                *changed = true;
            }
        }
    }

    fn propagate_escape_block(
        &self,
        blk_id: BlockId,
        stack_derived: &mut HashSet<LocalId>,
        backing_locals: &mut HashMap<LocalId, HashSet<LocalId>>,
        changed: &mut bool,
    ) {
        let Some(blk) = self.ast.block(blk_id) else {
            return;
        };
        for &stmt_id in &blk.stmts {
            self.propagate_escape_stmt(stmt_id, stack_derived, backing_locals, changed);
        }
    }

    fn propagate_escape_stmt(
        &self,
        stmt_id: StmtId,
        stack_derived: &mut HashSet<LocalId>,
        backing_locals: &mut HashMap<LocalId, HashSet<LocalId>>,
        changed: &mut bool,
    ) {
        let Some(stmt) = self.ast.stmt(stmt_id) else {
            return;
        };
        match stmt {
            Stmt::Val { init, .. } | Stmt::Var { init, .. } => {
                self.propagate_escape_expr(*init, stack_derived, backing_locals, changed);
                if let Some(&lid) = self.cur_stmt_locals.get(&stmt_id) {
                    if self.expr_is_stack_derived(*init, stack_derived) && stack_derived.insert(lid)
                    {
                        *changed = true;
                    }
                    let back = self.expr_backing_locals(*init, backing_locals);
                    Self::insert_backing(backing_locals, lid, &back, changed);
                }
            }
            Stmt::If {
                cond,
                then_blk,
                else_branch,
            } => {
                self.propagate_escape_expr(*cond, stack_derived, backing_locals, changed);
                self.propagate_escape_block(*then_blk, stack_derived, backing_locals, changed);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::If(nested) => {
                            self.propagate_escape_stmt(
                                *nested,
                                stack_derived,
                                backing_locals,
                                changed,
                            );
                        }
                        ElseBranch::Block(eblk) => {
                            self.propagate_escape_block(
                                *eblk,
                                stack_derived,
                                backing_locals,
                                changed,
                            );
                        }
                    }
                }
            }
            Stmt::Rep { kind, body } => {
                match kind {
                    RepKind::Forever => {}
                    RepKind::Cond(cond) => {
                        self.propagate_escape_expr(*cond, stack_derived, backing_locals, changed);
                    }
                    RepKind::ForIn { iter, .. } => {
                        self.propagate_escape_expr(*iter, stack_derived, backing_locals, changed);
                        if let Some(&lid) = self.cur_stmt_locals.get(&stmt_id) {
                            if self.expr_is_stack_derived(*iter, stack_derived)
                                && stack_derived.insert(lid)
                            {
                                *changed = true;
                            }
                            let back = self.expr_backing_locals(*iter, backing_locals);
                            Self::insert_backing(backing_locals, lid, &back, changed);
                        }
                    }
                }
                self.propagate_escape_block(*body, stack_derived, backing_locals, changed);
            }
            Stmt::Cmp { scrutinee, arms } => {
                self.propagate_escape_expr(*scrutinee, stack_derived, backing_locals, changed);
                for arm in arms {
                    match arm.body {
                        CmpArmBody::Block(b) => {
                            self.propagate_escape_block(b, stack_derived, backing_locals, changed);
                        }
                        CmpArmBody::Expr(e) => {
                            self.propagate_escape_expr(e, stack_derived, backing_locals, changed);
                        }
                    }
                }
            }
            Stmt::Ret(expr_opt) => {
                if let Some(e) = expr_opt {
                    self.propagate_escape_expr(*e, stack_derived, backing_locals, changed);
                }
            }
            Stmt::AtRet(body) => match body {
                AtRetBody::Block(b) => {
                    self.propagate_escape_block(*b, stack_derived, backing_locals, changed);
                }
                AtRetBody::Expr(e) => {
                    self.propagate_escape_expr(*e, stack_derived, backing_locals, changed);
                }
            },
            Stmt::Trap(e) | Stmt::Expr(e) => {
                self.propagate_escape_expr(*e, stack_derived, backing_locals, changed);
            }
            Stmt::Zone { body, .. } | Stmt::Raw(body) => {
                self.propagate_escape_block(*body, stack_derived, backing_locals, changed);
            }
            Stmt::Break | Stmt::Continue => {}
            Stmt::Assign { target, value, .. } => {
                self.propagate_escape_expr(*target, stack_derived, backing_locals, changed);
                self.propagate_escape_expr(*value, stack_derived, backing_locals, changed);
                let val_stack = self.expr_is_stack_derived(*value, stack_derived);
                let val_backing = self.expr_backing_locals(*value, backing_locals);
                if let Some(root_lid) = self.expr_root_local(*target) {
                    if val_stack && stack_derived.insert(root_lid) {
                        *changed = true;
                    }
                    Self::insert_backing(backing_locals, root_lid, &val_backing, changed);
                }
                // Alias-aware write propagation: if assigning through a slice or pointer
                // (e.g. `ps[0] = &x`, `ws[0].s = buf`, `*p = &x`), taint every backing local
                // that the slice/pointer may alias.
                let target_backing = self.expr_backing_locals(*target, backing_locals);
                for b in target_backing {
                    if val_stack && stack_derived.insert(b) {
                        *changed = true;
                    }
                    Self::insert_backing(backing_locals, b, &val_backing, changed);
                }
            }
        }
    }

    fn propagate_escape_expr(
        &self,
        expr_id: ExprId,
        stack_derived: &mut HashSet<LocalId>,
        backing_locals: &mut HashMap<LocalId, HashSet<LocalId>>,
        changed: &mut bool,
    ) {
        let Some(expr) = self.ast.expr(expr_id) else {
            return;
        };
        match expr {
            Expr::IntLit(_)
            | Expr::FloatLit(_)
            | Expr::StrLit(_)
            | Expr::CharLit(_)
            | Expr::BoolLit(_)
            | Expr::Zero
            | Expr::Ident(_)
            | Expr::SizeOf(_)
            | Expr::AlignOf(_) => {}
            Expr::Unary { operand, .. } => {
                self.propagate_escape_expr(*operand, stack_derived, backing_locals, changed);
            }
            Expr::Binary { lhs, rhs, .. } => {
                self.propagate_escape_expr(*lhs, stack_derived, backing_locals, changed);
                self.propagate_escape_expr(*rhs, stack_derived, backing_locals, changed);
            }
            Expr::Call { callee, args } => {
                self.propagate_escape_expr(*callee, stack_derived, backing_locals, changed);
                for &a in args {
                    self.propagate_escape_expr(a, stack_derived, backing_locals, changed);
                }
            }
            Expr::Index { base, index } => {
                self.propagate_escape_expr(*base, stack_derived, backing_locals, changed);
                self.propagate_escape_expr(*index, stack_derived, backing_locals, changed);
            }
            Expr::Field { base, .. } => {
                self.propagate_escape_expr(*base, stack_derived, backing_locals, changed);
            }
            Expr::StructLit { fields, .. } => {
                for &(_, fe, _) in fields {
                    self.propagate_escape_expr(fe, stack_derived, backing_locals, changed);
                }
            }
            Expr::ArrayLit(elems) => {
                for &e in elems {
                    self.propagate_escape_expr(e, stack_derived, backing_locals, changed);
                }
            }
            Expr::Catch { expr, handler, .. } => {
                self.propagate_escape_expr(*expr, stack_derived, backing_locals, changed);
                if let Some(&lid) = self.cur_expr_locals.get(&expr_id) {
                    if self.expr_is_stack_derived(*expr, stack_derived) && stack_derived.insert(lid)
                    {
                        *changed = true;
                    }
                    let back = self.expr_backing_locals(*expr, backing_locals);
                    Self::insert_backing(backing_locals, lid, &back, changed);
                }
                self.propagate_escape_block(*handler, stack_derived, backing_locals, changed);
            }
            Expr::CmpExpr { scrutinee, arms } => {
                self.propagate_escape_expr(*scrutinee, stack_derived, backing_locals, changed);
                for arm in arms {
                    match arm.body {
                        CmpArmBody::Block(b) => {
                            self.propagate_escape_block(b, stack_derived, backing_locals, changed);
                        }
                        CmpArmBody::Expr(e) => {
                            self.propagate_escape_expr(e, stack_derived, backing_locals, changed);
                        }
                    }
                }
            }
            Expr::LdVol(p) => {
                self.propagate_escape_expr(*p, stack_derived, backing_locals, changed);
            }
            Expr::StVol { ptr, val } => {
                self.propagate_escape_expr(*ptr, stack_derived, backing_locals, changed);
                self.propagate_escape_expr(*val, stack_derived, backing_locals, changed);
            }
        }
    }

    pub(super) fn expr_backing_locals(
        &self,
        expr_id: ExprId,
        backing_locals: &HashMap<LocalId, HashSet<LocalId>>,
    ) -> HashSet<LocalId> {
        let mut out = HashSet::new();
        if self.coerce_array_to_slice.contains(&expr_id) {
            if let Some(lid) = self.expr_root_local(expr_id) {
                out.insert(lid);
            }
        }
        let Some(expr) = self.ast.expr(expr_id) else {
            return out;
        };
        match expr {
            Expr::Ident(_) => match self.resolutions.get(&expr_id) {
                Some(Resolution::Local(lid)) => {
                    if let Some(set) = backing_locals.get(lid) {
                        out.extend(set.iter().copied());
                    }
                }
                Some(
                    Resolution::Proc(_)
                    | Resolution::FlagVariant { .. }
                    | Resolution::Cast(_)
                    | Resolution::Intrinsic(_)
                    | Resolution::ModuleNamespace(_)
                    | Resolution::FlagNamespace(_),
                )
                | None => {}
            },
            Expr::Unary { op, operand } => match op {
                UnaryOp::AddrOf => {
                    if let Some(lid) = self.expr_root_local(*operand) {
                        out.insert(lid);
                    }
                    out.extend(self.expr_backing_locals(*operand, backing_locals));
                }
                UnaryOp::Neg | UnaryOp::Not | UnaryOp::BitNot | UnaryOp::Deref => {
                    out.extend(self.expr_backing_locals(*operand, backing_locals));
                }
            },
            Expr::Binary { lhs, rhs, .. } => {
                out.extend(self.expr_backing_locals(*lhs, backing_locals));
                out.extend(self.expr_backing_locals(*rhs, backing_locals));
            }
            Expr::Call { callee, args } => {
                if matches!(self.resolutions.get(callee), Some(Resolution::Cast(_))) {
                    for &a in args {
                        out.extend(self.expr_backing_locals(a, backing_locals));
                    }
                }
            }
            Expr::Field { base, .. } | Expr::Index { base, .. } => {
                out.extend(self.expr_backing_locals(*base, backing_locals));
            }
            Expr::StructLit { fields, .. } => {
                for &(_, fe, _) in fields {
                    out.extend(self.expr_backing_locals(fe, backing_locals));
                }
            }
            Expr::ArrayLit(elems) => {
                for &e in elems {
                    out.extend(self.expr_backing_locals(e, backing_locals));
                }
            }
            Expr::Catch { expr, handler, .. } => {
                out.extend(self.expr_backing_locals(*expr, backing_locals));
                if let Some(tail) = self.block_tail_expr(*handler) {
                    out.extend(self.expr_backing_locals(tail, backing_locals));
                }
            }
            Expr::CmpExpr { arms, .. } => {
                for arm in arms {
                    match arm.body {
                        CmpArmBody::Expr(e) => {
                            out.extend(self.expr_backing_locals(e, backing_locals));
                        }
                        CmpArmBody::Block(b) => {
                            if let Some(tail) = self.block_tail_expr(b) {
                                out.extend(self.expr_backing_locals(tail, backing_locals));
                            }
                        }
                    }
                }
            }
            Expr::IntLit(_)
            | Expr::FloatLit(_)
            | Expr::BoolLit(_)
            | Expr::CharLit(_)
            | Expr::StrLit(_)
            | Expr::Zero
            | Expr::LdVol(_)
            | Expr::StVol { .. }
            | Expr::SizeOf(_)
            | Expr::AlignOf(_) => {}
        }
        out
    }

    pub(super) fn expr_is_stack_derived(
        &self,
        expr_id: ExprId,
        stack_derived: &HashSet<LocalId>,
    ) -> bool {
        if self.coerce_array_to_slice.contains(&expr_id) {
            return true;
        }
        let Some(expr) = self.ast.expr(expr_id) else {
            return false;
        };
        match expr {
            Expr::Ident(_) => match self.resolutions.get(&expr_id) {
                Some(Resolution::Local(lid)) => stack_derived.contains(lid),
                Some(
                    Resolution::Proc(_)
                    | Resolution::FlagVariant { .. }
                    | Resolution::Cast(_)
                    | Resolution::Intrinsic(_)
                    | Resolution::ModuleNamespace(_)
                    | Resolution::FlagNamespace(_),
                )
                | None => false,
            },
            Expr::Unary { op, operand } => match op {
                UnaryOp::AddrOf => {
                    self.expr_root_local(*operand).is_some()
                        || self.expr_is_stack_derived(*operand, stack_derived)
                }
                UnaryOp::Neg | UnaryOp::Not | UnaryOp::BitNot | UnaryOp::Deref => {
                    self.expr_is_stack_derived(*operand, stack_derived)
                }
            },
            Expr::Binary { lhs, rhs, .. } => {
                self.expr_is_stack_derived(*lhs, stack_derived)
                    || self.expr_is_stack_derived(*rhs, stack_derived)
            }
            Expr::Call { callee, args } => {
                matches!(self.resolutions.get(callee), Some(Resolution::Cast(_)))
                    && args
                        .iter()
                        .any(|&a| self.expr_is_stack_derived(a, stack_derived))
            }
            Expr::StructLit { fields, .. } => fields
                .iter()
                .any(|&(_, fe, _)| self.expr_is_stack_derived(fe, stack_derived)),
            Expr::ArrayLit(elems) => elems
                .iter()
                .any(|&e| self.expr_is_stack_derived(e, stack_derived)),
            Expr::Field { base, .. } | Expr::Index { base, .. } => {
                self.expr_is_stack_derived(*base, stack_derived)
            }
            Expr::Catch { expr, handler, .. } => {
                self.expr_is_stack_derived(*expr, stack_derived)
                    || self
                        .block_tail_expr(*handler)
                        .is_some_and(|e| self.expr_is_stack_derived(e, stack_derived))
            }
            Expr::CmpExpr { arms, .. } => arms.iter().any(|arm| match arm.body {
                CmpArmBody::Expr(e) => self.expr_is_stack_derived(e, stack_derived),
                CmpArmBody::Block(b) => self
                    .block_tail_expr(b)
                    .is_some_and(|e| self.expr_is_stack_derived(e, stack_derived)),
            }),
            Expr::IntLit(_)
            | Expr::FloatLit(_)
            | Expr::BoolLit(_)
            | Expr::CharLit(_)
            | Expr::StrLit(_)
            | Expr::Zero
            | Expr::LdVol(_)
            | Expr::StVol { .. }
            | Expr::SizeOf(_)
            | Expr::AlignOf(_) => false,
        }
    }

    fn verify_no_escape_block(&mut self, blk_id: BlockId, stack_derived: &HashSet<LocalId>) {
        let Some(stmts) = self.ast.block(blk_id).map(|b| b.stmts.clone()) else {
            return;
        };
        for stmt_id in stmts {
            self.verify_no_escape_stmt(stmt_id, stack_derived);
        }
    }

    fn verify_no_escape_stmt(&mut self, stmt_id: StmtId, stack_derived: &HashSet<LocalId>) {
        let Some(stmt) = self.ast.stmt(stmt_id).cloned() else {
            return;
        };
        let Some(span) = self.ast.stmt_span(stmt_id) else {
            return;
        };
        match stmt {
            Stmt::Ret(Some(e)) => {
                self.verify_no_escape_expr(e, stack_derived);
                if self.expr_is_stack_derived(e, stack_derived) {
                    self.error(
                        "E0216",
                        span,
                        "cannot return slice or pointer referencing local stack memory (use-after-return)",
                    );
                }
            }
            Stmt::Ret(None) | Stmt::Break | Stmt::Continue => {}
            Stmt::Trap(e) => {
                self.verify_no_escape_expr(e, stack_derived);
                if self.expr_is_stack_derived(e, stack_derived) {
                    self.error(
                        "E0216",
                        span,
                        "cannot trap slice or pointer referencing local stack memory (use-after-return)",
                    );
                }
            }
            Stmt::Val { init, .. } | Stmt::Var { init, .. } => {
                self.verify_no_escape_expr(init, stack_derived);
            }
            Stmt::If {
                cond,
                then_blk,
                else_branch,
            } => {
                self.verify_no_escape_expr(cond, stack_derived);
                self.verify_no_escape_block(then_blk, stack_derived);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::If(nested) => self.verify_no_escape_stmt(nested, stack_derived),
                        ElseBranch::Block(eblk) => {
                            self.verify_no_escape_block(eblk, stack_derived);
                        }
                    }
                }
            }
            Stmt::Rep { kind, body } => {
                match kind {
                    RepKind::Forever => {}
                    RepKind::Cond(c) => self.verify_no_escape_expr(c, stack_derived),
                    RepKind::ForIn { iter, .. } => self.verify_no_escape_expr(iter, stack_derived),
                }
                self.verify_no_escape_block(body, stack_derived);
            }
            Stmt::Cmp { scrutinee, arms } => {
                self.verify_no_escape_expr(scrutinee, stack_derived);
                for arm in arms {
                    match arm.body {
                        CmpArmBody::Block(b) => self.verify_no_escape_block(b, stack_derived),
                        CmpArmBody::Expr(e) => self.verify_no_escape_expr(e, stack_derived),
                    }
                }
            }
            Stmt::AtRet(body) => match body {
                AtRetBody::Block(b) => self.verify_no_escape_block(b, stack_derived),
                AtRetBody::Expr(e) => self.verify_no_escape_expr(e, stack_derived),
            },
            Stmt::Zone { body, .. } | Stmt::Raw(body) => {
                self.verify_no_escape_block(body, stack_derived);
            }
            Stmt::Assign { target, value, .. } => {
                self.verify_no_escape_expr(target, stack_derived);
                self.verify_no_escape_expr(value, stack_derived);
            }
            Stmt::Expr(e) => {
                self.verify_no_escape_expr(e, stack_derived);
            }
        }
    }

    fn verify_no_escape_expr(&mut self, expr_id: ExprId, stack_derived: &HashSet<LocalId>) {
        let Some(expr) = self.ast.expr(expr_id).cloned() else {
            return;
        };
        match expr {
            Expr::IntLit(_)
            | Expr::FloatLit(_)
            | Expr::StrLit(_)
            | Expr::CharLit(_)
            | Expr::BoolLit(_)
            | Expr::Zero
            | Expr::Ident(_)
            | Expr::SizeOf(_)
            | Expr::AlignOf(_) => {}
            Expr::Unary { operand, .. } => self.verify_no_escape_expr(operand, stack_derived),
            Expr::Binary { lhs, rhs, .. } => {
                self.verify_no_escape_expr(lhs, stack_derived);
                self.verify_no_escape_expr(rhs, stack_derived);
            }
            Expr::Call { callee, args } => {
                self.verify_no_escape_expr(callee, stack_derived);
                for a in args {
                    self.verify_no_escape_expr(a, stack_derived);
                }
            }
            Expr::Index { base, index } => {
                self.verify_no_escape_expr(base, stack_derived);
                self.verify_no_escape_expr(index, stack_derived);
            }
            Expr::Field { base, .. } => self.verify_no_escape_expr(base, stack_derived),
            Expr::StructLit { fields, .. } => {
                for (_, fe, _) in fields {
                    self.verify_no_escape_expr(fe, stack_derived);
                }
            }
            Expr::ArrayLit(elems) => {
                for e in elems {
                    self.verify_no_escape_expr(e, stack_derived);
                }
            }
            Expr::Catch { expr, handler, .. } => {
                self.verify_no_escape_expr(expr, stack_derived);
                self.verify_no_escape_block(handler, stack_derived);
            }
            Expr::CmpExpr { scrutinee, arms } => {
                self.verify_no_escape_expr(scrutinee, stack_derived);
                for arm in arms {
                    match arm.body {
                        CmpArmBody::Block(b) => self.verify_no_escape_block(b, stack_derived),
                        CmpArmBody::Expr(e) => self.verify_no_escape_expr(e, stack_derived),
                    }
                }
            }
            Expr::LdVol(p) => self.verify_no_escape_expr(p, stack_derived),
            Expr::StVol { ptr, val } => {
                self.verify_no_escape_expr(ptr, stack_derived);
                self.verify_no_escape_expr(val, stack_derived);
            }
        }
    }
}
