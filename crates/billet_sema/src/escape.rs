use crate::ty::{LocalId, Ty, TyId};
use crate::{Resolution, Sema};
use billet_ast::{
    AtRetBody, BlockId, CmpArmBody, ElseBranch, Expr, ExprId, RepKind, Stmt, StmtId, UnaryOp,
};
use std::collections::{HashMap, HashSet};

#[derive(Default)]
struct EscapeState {
    stack_derived: HashSet<LocalId>,
    backing_locals: HashMap<LocalId, HashSet<LocalId>>,
    caller_escaping: HashSet<LocalId>,
}

impl<'a> Sema<'a> {
    fn expr_ty_of(&self, expr_id: ExprId) -> TyId {
        self.expr_types
            .get(expr_id.index())
            .copied()
            .unwrap_or(self.types.ty_error)
    }

    pub(super) fn ty_can_contain_ref(&self, ty: TyId) -> bool {
        self.ty_can_contain_ref_depth(ty, 0)
    }

    fn ty_can_contain_ref_depth(&self, ty: TyId, depth: usize) -> bool {
        if depth >= 32 {
            return true;
        }
        match self.types.get(ty) {
            Ty::Slice { .. } | Ty::Ptr(_) => true,
            Ty::Array { elem, .. } | Ty::Optional(elem) => {
                self.ty_can_contain_ref_depth(elem, depth + 1)
            }
            Ty::ErrorUnion { ok, err } => {
                self.ty_can_contain_ref_depth(ok, depth + 1)
                    || self.ty_can_contain_ref_depth(err, depth + 1)
            }
            Ty::Data(did) => self.types.data(did).is_some_and(|d| {
                d.fields
                    .iter()
                    .any(|f| self.ty_can_contain_ref_depth(f.ty, depth + 1))
            }),
            Ty::Void | Ty::Bool | Ty::Int(_) | Ty::Float(_) | Ty::Flag(_) | Ty::Error => false,
        }
    }

    fn ty_can_contain_mut_ref(&self, ty: TyId) -> bool {
        self.ty_can_contain_mut_ref_depth(ty, 0)
    }

    fn ty_can_contain_mut_ref_depth(&self, ty: TyId, depth: usize) -> bool {
        if depth >= 32 {
            return true;
        }
        match self.types.get(ty) {
            Ty::Slice { is_mut: true, .. } | Ty::Ptr(_) => true,
            Ty::Slice {
                is_mut: false,
                elem,
            }
            | Ty::Array { elem, .. }
            | Ty::Optional(elem) => self.ty_can_contain_mut_ref_depth(elem, depth + 1),
            Ty::ErrorUnion { ok, err } => {
                self.ty_can_contain_mut_ref_depth(ok, depth + 1)
                    || self.ty_can_contain_mut_ref_depth(err, depth + 1)
            }
            Ty::Data(did) => self.types.data(did).is_some_and(|d| {
                d.fields
                    .iter()
                    .any(|f| self.ty_can_contain_mut_ref_depth(f.ty, depth + 1))
            }),
            Ty::Void | Ty::Bool | Ty::Int(_) | Ty::Float(_) | Ty::Flag(_) | Ty::Error => false,
        }
    }

    /// True if `ty` provides mutable indirection whose element can store a slice/pointer.
    /// Prevents false positives when passing a `mut byte[]` buffer alongside a local `byte[]`.
    fn ty_can_store_ref_through_mut(&self, ty: TyId) -> bool {
        self.ty_can_store_ref_through_mut_depth(ty, 0)
    }

    fn ty_can_store_ref_through_mut_depth(&self, ty: TyId, depth: usize) -> bool {
        if depth >= 32 {
            return true;
        }
        match self.types.get(ty) {
            Ty::Slice { is_mut: true, elem } | Ty::Ptr(elem) => {
                self.ty_can_contain_ref_depth(elem, depth + 1)
                    || self.ty_can_store_ref_through_mut_depth(elem, depth + 1)
            }
            Ty::Slice {
                is_mut: false,
                elem,
            }
            | Ty::Array { elem, .. }
            | Ty::Optional(elem) => self.ty_can_store_ref_through_mut_depth(elem, depth + 1),
            Ty::ErrorUnion { ok, err } => {
                self.ty_can_store_ref_through_mut_depth(ok, depth + 1)
                    || self.ty_can_store_ref_through_mut_depth(err, depth + 1)
            }
            Ty::Data(did) => self.types.data(did).is_some_and(|d| {
                d.fields
                    .iter()
                    .any(|f| self.ty_can_store_ref_through_mut_depth(f.ty, depth + 1))
            }),
            Ty::Void | Ty::Bool | Ty::Int(_) | Ty::Float(_) | Ty::Flag(_) | Ty::Error => false,
        }
    }

    /// 2-phase monotonic fixed-point + alias-aware stack-escape analysis (`E0216`).
    ///
    /// Runs after expression and statement typechecking for a procedure so every
    /// `Resolution`, `coerce_array_to_slice`, `cur_stmt_locals`, and `cur_expr_locals`
    /// entry is already populated. Handles loop backedges (`rep`), deferred blocks
    /// (`at_ret`), slice/pointer aliasing, interprocedural call returns, and writes
    /// into caller-owned mutable storage (`mut T[]` / `T*` parameters).
    pub(super) fn check_stack_escapes(&mut self, body: BlockId) {
        let mut state = EscapeState::default();
        for local in &self.cur_locals {
            if local.is_param && self.ty_can_contain_mut_ref(local.ty) {
                state.caller_escaping.insert(local.id);
                state
                    .backing_locals
                    .entry(local.id)
                    .or_default()
                    .insert(local.id);
            }
        }

        loop {
            let mut changed = false;
            self.propagate_escape_block(body, &mut state, &mut changed);
            if !changed {
                break;
            }
        }

        self.verify_no_escape_block(body, &state);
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

    fn expr_is_caller_escaping(&self, expr_id: ExprId, state: &EscapeState) -> bool {
        let Some(expr) = self.ast.expr(expr_id) else {
            return false;
        };
        match expr {
            Expr::Ident(_) => match self.resolutions.get(&expr_id) {
                Some(Resolution::Local(lid)) => {
                    state.caller_escaping.contains(lid)
                        || state.backing_locals.get(lid).is_some_and(|set| {
                            set.iter().any(|b| state.caller_escaping.contains(b))
                        })
                }
                Some(
                    Resolution::Proc(_)
                    | Resolution::Const(_)
                    | Resolution::FlagVariant { .. }
                    | Resolution::Cast(_)
                    | Resolution::Intrinsic(_)
                    | Resolution::ModuleNamespace(_)
                    | Resolution::FlagNamespace(_),
                )
                | None => false,
            },
            Expr::Unary { op, operand } => match op {
                UnaryOp::AddrOf
                | UnaryOp::Deref
                | UnaryOp::Neg
                | UnaryOp::Not
                | UnaryOp::BitNot => self.expr_is_caller_escaping(*operand, state),
            },
            Expr::Binary { lhs, rhs, .. } => {
                self.expr_is_caller_escaping(*lhs, state)
                    || self.expr_is_caller_escaping(*rhs, state)
            }
            Expr::Call { callee, args } => {
                let is_cast = matches!(self.resolutions.get(callee), Some(Resolution::Cast(_)));
                if is_cast {
                    args.iter().any(|&a| self.expr_is_caller_escaping(a, state))
                } else if self.ty_can_contain_ref(self.expr_ty_of(expr_id)) {
                    args.iter().any(|&a| {
                        (self.coerce_array_to_slice.contains(&a)
                            || self.ty_can_contain_ref(self.expr_ty_of(a)))
                            && self.expr_is_caller_escaping(a, state)
                    })
                } else {
                    false
                }
            }
            Expr::StructLit { fields, .. } => fields
                .iter()
                .any(|&(_, fe, _)| self.expr_is_caller_escaping(fe, state)),
            Expr::ArrayLit(elems) => elems
                .iter()
                .any(|&e| self.expr_is_caller_escaping(e, state)),
            Expr::Field { base, .. } | Expr::Index { base, .. } => {
                (self.coerce_array_to_slice.contains(&expr_id)
                    || self.ty_can_contain_ref(self.expr_ty_of(expr_id)))
                    && self.expr_is_caller_escaping(*base, state)
            }
            Expr::Slice { base, .. } => self.expr_is_caller_escaping(*base, state),
            Expr::Catch { expr, handler, .. } => {
                self.expr_is_caller_escaping(*expr, state)
                    || self
                        .block_tail_expr(*handler)
                        .is_some_and(|e| self.expr_is_caller_escaping(e, state))
            }
            Expr::CmpExpr { arms, .. } => arms.iter().any(|arm| match arm.body {
                CmpArmBody::Expr(e) => self.expr_is_caller_escaping(e, state),
                CmpArmBody::Block(b) => self
                    .block_tail_expr(b)
                    .is_some_and(|e| self.expr_is_caller_escaping(e, state)),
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

    fn target_writes_to_caller_escaping(&self, target: ExprId, state: &EscapeState) -> bool {
        let Some(expr) = self.ast.expr(target) else {
            return false;
        };
        match expr {
            // Plain local rebinding `out = local_buf` only changes the local parameter slot,
            // it does not mutate caller memory.
            Expr::Ident(_) => false,
            Expr::Index { base, .. }
            | Expr::Field { base, .. }
            | Expr::Unary {
                op: UnaryOp::Deref,
                operand: base,
            } => self.expr_is_caller_escaping(*base, state),
            _ => false,
        }
    }

    fn propagate_escape_block(&self, blk_id: BlockId, state: &mut EscapeState, changed: &mut bool) {
        let Some(blk) = self.ast.block(blk_id) else {
            return;
        };
        for &stmt_id in &blk.stmts {
            self.propagate_escape_stmt(stmt_id, state, changed);
        }
    }

    fn propagate_escape_stmt(&self, stmt_id: StmtId, state: &mut EscapeState, changed: &mut bool) {
        let Some(stmt) = self.ast.stmt(stmt_id) else {
            return;
        };
        match stmt {
            Stmt::Val { init, .. } | Stmt::Var { init, .. } => {
                self.propagate_escape_expr(*init, state, changed);
                if let Some(&lid) = self.cur_stmt_locals.get(&stmt_id) {
                    if self.expr_is_stack_derived(*init, &state.stack_derived)
                        && state.stack_derived.insert(lid)
                    {
                        *changed = true;
                    }
                    if self.expr_is_caller_escaping(*init, state)
                        && state.caller_escaping.insert(lid)
                    {
                        *changed = true;
                    }
                    let back = self.expr_backing_locals(*init, &state.backing_locals);
                    Self::insert_backing(&mut state.backing_locals, lid, &back, changed);
                }
            }
            Stmt::If {
                cond,
                then_blk,
                else_branch,
            } => {
                self.propagate_escape_expr(*cond, state, changed);
                self.propagate_escape_block(*then_blk, state, changed);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::If(nested) => {
                            self.propagate_escape_stmt(*nested, state, changed);
                        }
                        ElseBranch::Block(eblk) => {
                            self.propagate_escape_block(*eblk, state, changed);
                        }
                    }
                }
            }
            Stmt::Rep { kind, body } => {
                match kind {
                    RepKind::Forever => {}
                    RepKind::Cond(cond) => {
                        self.propagate_escape_expr(*cond, state, changed);
                    }
                    RepKind::ForIn { iter, .. } => {
                        self.propagate_escape_expr(*iter, state, changed);
                        if let Some(&lid) = self.cur_stmt_locals.get(&stmt_id) {
                            if self.expr_is_stack_derived(*iter, &state.stack_derived)
                                && state.stack_derived.insert(lid)
                            {
                                *changed = true;
                            }
                            if self.expr_is_caller_escaping(*iter, state)
                                && state.caller_escaping.insert(lid)
                            {
                                *changed = true;
                            }
                            let back = self.expr_backing_locals(*iter, &state.backing_locals);
                            Self::insert_backing(&mut state.backing_locals, lid, &back, changed);
                        }
                    }
                }
                self.propagate_escape_block(*body, state, changed);
            }
            Stmt::Cmp { scrutinee, arms } => {
                self.propagate_escape_expr(*scrutinee, state, changed);
                for arm in arms {
                    match arm.body {
                        CmpArmBody::Block(b) => {
                            self.propagate_escape_block(b, state, changed);
                        }
                        CmpArmBody::Expr(e) => {
                            self.propagate_escape_expr(e, state, changed);
                        }
                    }
                }
            }
            Stmt::Ret(expr_opt) => {
                if let Some(e) = expr_opt {
                    self.propagate_escape_expr(*e, state, changed);
                }
            }
            Stmt::AtRet(body) => match body {
                AtRetBody::Block(b) => {
                    self.propagate_escape_block(*b, state, changed);
                }
                AtRetBody::Expr(e) => {
                    self.propagate_escape_expr(*e, state, changed);
                }
            },
            Stmt::Trap(e) | Stmt::Expr(e) => {
                self.propagate_escape_expr(*e, state, changed);
            }
            Stmt::Zone { body, .. } | Stmt::Raw(body) => {
                self.propagate_escape_block(*body, state, changed);
            }
            Stmt::Break | Stmt::Continue => {}
            Stmt::Assign { target, value, .. } => {
                self.propagate_escape_expr(*target, state, changed);
                self.propagate_escape_expr(*value, state, changed);
                let val_stack = self.expr_is_stack_derived(*value, &state.stack_derived);
                let val_caller = self.expr_is_caller_escaping(*value, state);
                let val_backing = self.expr_backing_locals(*value, &state.backing_locals);
                if let Some(root_lid) = self.expr_root_local(*target) {
                    if val_stack && state.stack_derived.insert(root_lid) {
                        *changed = true;
                    }
                    if val_caller && state.caller_escaping.insert(root_lid) {
                        *changed = true;
                    }
                    Self::insert_backing(
                        &mut state.backing_locals,
                        root_lid,
                        &val_backing,
                        changed,
                    );
                }
                // Alias-aware write propagation: if assigning through a slice or pointer
                // (e.g. `ps[0] = &x`, `ws[0].s = buf`, `*p = &x`), taint every backing local
                // that the slice/pointer may alias.
                let target_backing = self.expr_backing_locals(*target, &state.backing_locals);
                for b in target_backing {
                    if val_stack && state.stack_derived.insert(b) {
                        *changed = true;
                    }
                    if val_caller && state.caller_escaping.insert(b) {
                        *changed = true;
                    }
                    Self::insert_backing(&mut state.backing_locals, b, &val_backing, changed);
                }
            }
        }
    }

    // A callee may copy a reference into another argument. Treat this as an
    // indirect assignment to the backing storage, including local out arrays
    // implicitly borrowed as mutable slices. An argument is not its own source.
    fn propagate_call_writes(
        &self,
        callee: ExprId,
        args: &[ExprId],
        state: &mut EscapeState,
        changed: &mut bool,
    ) {
        let Some(Resolution::Proc(pid)) = self.resolutions.get(&callee) else {
            return;
        };
        let Some(sig) = self.proc_sigs.get(pid.index()) else {
            return;
        };
        for (dst_idx, (&dst, &(_, ty))) in args.iter().zip(&sig.params).enumerate() {
            if !self.ty_can_store_ref_through_mut(ty) {
                continue;
            }
            let mut targets = self.expr_backing_locals(dst, &state.backing_locals);
            if let Some(root) = self.expr_root_local(dst) {
                targets.insert(root);
            }
            if targets.is_empty() {
                continue;
            }
            for (src_idx, (&src, &(_, src_ty))) in args.iter().zip(&sig.params).enumerate() {
                if dst_idx == src_idx || !self.ty_can_contain_ref(src_ty) {
                    continue;
                }
                let stack = self.expr_is_stack_derived(src, &state.stack_derived);
                let caller =
                    self.ty_can_contain_mut_ref(src_ty) && self.expr_is_caller_escaping(src, state);
                let backing = self.expr_backing_locals(src, &state.backing_locals);
                for &target in &targets {
                    if stack && state.stack_derived.insert(target) {
                        *changed = true;
                    }
                    if caller && state.caller_escaping.insert(target) {
                        *changed = true;
                    }
                    Self::insert_backing(&mut state.backing_locals, target, &backing, changed);
                }
            }
        }
    }

    fn propagate_escape_expr(&self, expr_id: ExprId, state: &mut EscapeState, changed: &mut bool) {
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
                self.propagate_escape_expr(*operand, state, changed);
            }
            Expr::Binary { lhs, rhs, .. } => {
                self.propagate_escape_expr(*lhs, state, changed);
                self.propagate_escape_expr(*rhs, state, changed);
            }
            Expr::Call { callee, args } => {
                self.propagate_escape_expr(*callee, state, changed);
                for &a in args {
                    self.propagate_escape_expr(a, state, changed);
                }
                self.propagate_call_writes(*callee, args, state, changed);
            }
            Expr::Index { base, index } => {
                self.propagate_escape_expr(*base, state, changed);
                self.propagate_escape_expr(*index, state, changed);
            }
            Expr::Slice { base, start, end } => {
                self.propagate_escape_expr(*base, state, changed);
                self.propagate_escape_expr(*start, state, changed);
                self.propagate_escape_expr(*end, state, changed);
            }
            Expr::Field { base, .. } => {
                self.propagate_escape_expr(*base, state, changed);
            }
            Expr::StructLit { fields, .. } => {
                for &(_, fe, _) in fields {
                    self.propagate_escape_expr(fe, state, changed);
                }
            }
            Expr::ArrayLit(elems) => {
                for &e in elems {
                    self.propagate_escape_expr(e, state, changed);
                }
            }
            Expr::Catch { expr, handler, .. } => {
                self.propagate_escape_expr(*expr, state, changed);
                if let Some(&lid) = self.cur_expr_locals.get(&expr_id) {
                    if self.expr_is_stack_derived(*expr, &state.stack_derived)
                        && state.stack_derived.insert(lid)
                    {
                        *changed = true;
                    }
                    if self.expr_is_caller_escaping(*expr, state)
                        && state.caller_escaping.insert(lid)
                    {
                        *changed = true;
                    }
                    let back = self.expr_backing_locals(*expr, &state.backing_locals);
                    Self::insert_backing(&mut state.backing_locals, lid, &back, changed);
                }
                self.propagate_escape_block(*handler, state, changed);
            }
            Expr::CmpExpr { scrutinee, arms } => {
                self.propagate_escape_expr(*scrutinee, state, changed);
                for arm in arms {
                    match arm.body {
                        CmpArmBody::Block(b) => {
                            self.propagate_escape_block(b, state, changed);
                        }
                        CmpArmBody::Expr(e) => {
                            self.propagate_escape_expr(e, state, changed);
                        }
                    }
                }
            }
            Expr::LdVol(p) => {
                self.propagate_escape_expr(*p, state, changed);
            }
            Expr::StVol { ptr, val } => {
                self.propagate_escape_expr(*ptr, state, changed);
                self.propagate_escape_expr(*val, state, changed);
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
                    | Resolution::Const(_)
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
                let is_cast = matches!(self.resolutions.get(callee), Some(Resolution::Cast(_)));
                if is_cast || self.ty_can_contain_ref(self.expr_ty_of(expr_id)) {
                    for &a in args {
                        if is_cast
                            || self.coerce_array_to_slice.contains(&a)
                            || self.ty_can_contain_ref(self.expr_ty_of(a))
                        {
                            out.extend(self.expr_backing_locals(a, backing_locals));
                        }
                    }
                }
            }
            Expr::Field { base, .. } | Expr::Index { base, .. } => {
                if self.coerce_array_to_slice.contains(&expr_id)
                    || self.ty_can_contain_ref(self.expr_ty_of(expr_id))
                {
                    out.extend(self.expr_backing_locals(*base, backing_locals));
                }
            }
            Expr::Slice { base, .. } => {
                if matches!(self.types.get(self.expr_ty_of(*base)), Ty::Array { .. }) {
                    if let Some(lid) = self.expr_root_local(*base) {
                        out.insert(lid);
                    }
                }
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
            Expr::LdVol(p) => {
                out.extend(self.expr_backing_locals(*p, backing_locals));
            }
            Expr::IntLit(_)
            | Expr::FloatLit(_)
            | Expr::BoolLit(_)
            | Expr::CharLit(_)
            | Expr::StrLit(_)
            | Expr::Zero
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
                    | Resolution::Const(_)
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
                let is_cast = matches!(self.resolutions.get(callee), Some(Resolution::Cast(_)));
                if is_cast {
                    args.iter()
                        .any(|&a| self.expr_is_stack_derived(a, stack_derived))
                } else if self.ty_can_contain_ref(self.expr_ty_of(expr_id)) {
                    args.iter().any(|&a| {
                        (self.coerce_array_to_slice.contains(&a)
                            || self.ty_can_contain_ref(self.expr_ty_of(a)))
                            && self.expr_is_stack_derived(a, stack_derived)
                    })
                } else {
                    false
                }
            }
            Expr::StructLit { fields, .. } => fields
                .iter()
                .any(|&(_, fe, _)| self.expr_is_stack_derived(fe, stack_derived)),
            Expr::ArrayLit(elems) => elems
                .iter()
                .any(|&e| self.expr_is_stack_derived(e, stack_derived)),
            Expr::Field { base, .. } | Expr::Index { base, .. } => {
                self.ty_can_contain_ref(self.expr_ty_of(expr_id))
                    && self.expr_is_stack_derived(*base, stack_derived)
            }
            Expr::Slice { base, .. } => {
                matches!(self.types.get(self.expr_ty_of(*base)), Ty::Array { .. })
                    || self.expr_is_stack_derived(*base, stack_derived)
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
            Expr::LdVol(p) => self.expr_is_stack_derived(*p, stack_derived),
            Expr::IntLit(_)
            | Expr::FloatLit(_)
            | Expr::BoolLit(_)
            | Expr::CharLit(_)
            | Expr::StrLit(_)
            | Expr::Zero
            | Expr::StVol { .. }
            | Expr::SizeOf(_)
            | Expr::AlignOf(_) => false,
        }
    }

    fn verify_no_escape_block(&mut self, blk_id: BlockId, state: &EscapeState) {
        let Some(stmts) = self.ast.block(blk_id).map(|b| b.stmts.clone()) else {
            return;
        };
        for stmt_id in stmts {
            self.verify_no_escape_stmt(stmt_id, state);
        }
    }

    fn verify_no_escape_stmt(&mut self, stmt_id: StmtId, state: &EscapeState) {
        let Some(stmt) = self.ast.stmt(stmt_id).cloned() else {
            return;
        };
        let Some(span) = self.ast.stmt_span(stmt_id) else {
            return;
        };
        match stmt {
            Stmt::Ret(Some(e)) => {
                self.verify_no_escape_expr(e, state);
                if (self.coerce_array_to_slice.contains(&e)
                    || self.ty_can_contain_ref(self.expr_ty_of(e)))
                    && self.expr_is_stack_derived(e, &state.stack_derived)
                {
                    self.error(
                        "E0216",
                        span,
                        "cannot return slice or pointer referencing local stack memory (use-after-return)",
                    );
                }
            }
            Stmt::Ret(None) | Stmt::Break | Stmt::Continue => {}
            Stmt::Trap(e) => {
                self.verify_no_escape_expr(e, state);
                if (self.coerce_array_to_slice.contains(&e)
                    || self.ty_can_contain_ref(self.expr_ty_of(e)))
                    && self.expr_is_stack_derived(e, &state.stack_derived)
                {
                    self.error(
                        "E0216",
                        span,
                        "cannot trap slice or pointer referencing local stack memory (use-after-return)",
                    );
                }
            }
            Stmt::Val { init, .. } | Stmt::Var { init, .. } => {
                self.verify_no_escape_expr(init, state);
            }
            Stmt::If {
                cond,
                then_blk,
                else_branch,
            } => {
                self.verify_no_escape_expr(cond, state);
                self.verify_no_escape_block(then_blk, state);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::If(nested) => self.verify_no_escape_stmt(nested, state),
                        ElseBranch::Block(eblk) => {
                            self.verify_no_escape_block(eblk, state);
                        }
                    }
                }
            }
            Stmt::Rep { kind, body } => {
                match kind {
                    RepKind::Forever => {}
                    RepKind::Cond(c) => self.verify_no_escape_expr(c, state),
                    RepKind::ForIn { iter, .. } => self.verify_no_escape_expr(iter, state),
                }
                self.verify_no_escape_block(body, state);
            }
            Stmt::Cmp { scrutinee, arms } => {
                self.verify_no_escape_expr(scrutinee, state);
                for arm in arms {
                    match arm.body {
                        CmpArmBody::Block(b) => self.verify_no_escape_block(b, state),
                        CmpArmBody::Expr(e) => self.verify_no_escape_expr(e, state),
                    }
                }
            }
            Stmt::AtRet(body) => match body {
                AtRetBody::Block(b) => self.verify_no_escape_block(b, state),
                AtRetBody::Expr(e) => self.verify_no_escape_expr(e, state),
            },
            Stmt::Zone { body, .. } | Stmt::Raw(body) => {
                self.verify_no_escape_block(body, state);
            }
            Stmt::Assign { target, value, .. } => {
                self.verify_no_escape_expr(target, state);
                self.verify_no_escape_expr(value, state);
                if (self.coerce_array_to_slice.contains(&value)
                    || self.ty_can_contain_ref(self.expr_ty_of(value)))
                    && self.expr_is_stack_derived(value, &state.stack_derived)
                    && self.target_writes_to_caller_escaping(target, state)
                {
                    self.error(
                        "E0216",
                        span,
                        "cannot store slice or pointer referencing local stack memory into caller-owned mutable storage (use-after-return)",
                    );
                }
            }
            Stmt::Expr(e) => {
                self.verify_no_escape_expr(e, state);
            }
        }
    }

    fn verify_no_escape_expr(&mut self, expr_id: ExprId, state: &EscapeState) {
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
            Expr::Unary { operand, .. } => self.verify_no_escape_expr(operand, state),
            Expr::Binary { lhs, rhs, .. } => {
                self.verify_no_escape_expr(lhs, state);
                self.verify_no_escape_expr(rhs, state);
            }
            Expr::Call { callee, args } => {
                self.verify_no_escape_expr(callee, state);
                for &a in &args {
                    self.verify_no_escape_expr(a, state);
                }
                if !matches!(self.resolutions.get(&callee), Some(Resolution::Cast(_))) {
                    let has_caller_mut_ref_sink = args.iter().any(|&a| {
                        self.ty_can_store_ref_through_mut(self.expr_ty_of(a))
                            && self.expr_is_caller_escaping(a, state)
                    });
                    let has_stack_ref_arg = args.iter().any(|&a| {
                        (self.coerce_array_to_slice.contains(&a)
                            || self.ty_can_contain_ref(self.expr_ty_of(a)))
                            && self.expr_is_stack_derived(a, &state.stack_derived)
                    });
                    if has_caller_mut_ref_sink && has_stack_ref_arg {
                        if let Some(span) = self.ast.expr_span(expr_id) {
                            self.error(
                                "E0216",
                                span,
                                "cannot pass local stack-derived reference alongside caller-owned mutable storage (potential use-after-return)",
                            );
                        }
                    }
                }
            }
            Expr::Index { base, index } => {
                self.verify_no_escape_expr(base, state);
                self.verify_no_escape_expr(index, state);
            }
            Expr::Slice { base, start, end } => {
                self.verify_no_escape_expr(base, state);
                self.verify_no_escape_expr(start, state);
                self.verify_no_escape_expr(end, state);
            }
            Expr::Field { base, .. } => self.verify_no_escape_expr(base, state),
            Expr::StructLit { fields, .. } => {
                for (_, fe, _) in fields {
                    self.verify_no_escape_expr(fe, state);
                }
            }
            Expr::ArrayLit(elems) => {
                for e in elems {
                    self.verify_no_escape_expr(e, state);
                }
            }
            Expr::Catch { expr, handler, .. } => {
                self.verify_no_escape_expr(expr, state);
                self.verify_no_escape_block(handler, state);
            }
            Expr::CmpExpr { scrutinee, arms } => {
                self.verify_no_escape_expr(scrutinee, state);
                for arm in arms {
                    match arm.body {
                        CmpArmBody::Block(b) => self.verify_no_escape_block(b, state),
                        CmpArmBody::Expr(e) => self.verify_no_escape_expr(e, state),
                    }
                }
            }
            Expr::LdVol(p) => self.verify_no_escape_expr(p, state),
            Expr::StVol { ptr, val } => {
                self.verify_no_escape_expr(ptr, state);
                self.verify_no_escape_expr(val, state);
                if (self.coerce_array_to_slice.contains(&val)
                    || self.ty_can_contain_ref(self.expr_ty_of(val)))
                    && self.expr_is_stack_derived(val, &state.stack_derived)
                    && (self.expr_is_caller_escaping(ptr, state)
                        || !self.expr_is_stack_derived(ptr, &state.stack_derived))
                {
                    if let Some(span) = self.ast.expr_span(expr_id) {
                        self.error(
                            "E0216",
                            span,
                            "cannot store slice or pointer referencing local stack memory via `st.vol` into non-local pointer (use-after-return)",
                        );
                    }
                }
            }
        }
    }
}
