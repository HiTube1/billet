pub mod scope;
pub mod ty;

use billet_ast::{
    AssignOp, AstModule, AtRetBody, BinaryOp, BlockId, CmpArm, CmpArmBody, ElseBranch, Expr,
    ExprId, Pattern, RepKind, Stmt, StmtId, TypeId, TypeNode, UnaryOp,
};
use billet_diag::{DiagBag, Diagnostic};
use billet_span::{Span, StringInterner, SymId};
use scope::{LocalBinding, ScopeStack};
use std::collections::{HashMap, HashSet};
use ty::{
    align_up, DataId, DataInfo, FieldLayout, FlagId, FlagInfo, LocalId, ProcId, Ty, TyId, TypeArena,
};

pub const MAX_TYPE_DEPTH: usize = 256;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SysIntrinsic {
    IoOut,
    IoErr,
    IoRead,
    IoClear,
    MemCopy,
    MemZero,
    MemEq,
    OsExit,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Resolution {
    Local(LocalId),
    Proc(ProcId),
    FlagVariant { flag: FlagId, tag: u16 },
    Cast(TyId),
    Intrinsic(SysIntrinsic),
    ModuleNamespace(SymId),
    FlagNamespace(FlagId),
}

#[derive(Clone, Debug)]
pub struct LocalDecl {
    pub id: LocalId,
    pub name: SymId,
    pub ty: TyId,
    pub is_mut: bool,
    pub is_param: bool,
}

#[derive(Clone, Debug)]
pub struct ProcSig {
    pub id: ProcId,
    pub name: SymId,
    pub is_raw: bool,
    pub params: Vec<(SymId, TyId)>,
    pub ret_ty: TyId,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct TypedProc {
    pub sig: ProcSig,
    pub ast_idx: usize,
    pub locals: Vec<LocalDecl>,
    pub stmt_locals: HashMap<StmtId, LocalId>,
    pub expr_locals: HashMap<ExprId, LocalId>,
    pub body: BlockId,
}

#[derive(Clone, Debug)]
pub struct TypedModule {
    pub types: TypeArena,
    pub procs: Vec<TypedProc>,
    pub expr_types: Vec<TyId>,
    pub resolutions: HashMap<ExprId, Resolution>,
    pub cast_targets: HashMap<ExprId, TyId>,
    pub coerce_array_to_slice: HashSet<ExprId>,
    pub const_eval: HashMap<ExprId, u64>,
}

pub fn check(ast: &AstModule, interner: &StringInterner, diags: &mut DiagBag) -> TypedModule {
    let mut checker = Sema {
        ast,
        interner,
        diags,
        types: TypeArena::new(),
        data_by_name: HashMap::new(),
        flag_by_name: HashMap::new(),
        proc_by_name: HashMap::new(),
        proc_sigs: Vec::new(),
        imported_modules: HashSet::new(),
        expr_types: vec![],
        resolutions: HashMap::new(),
        cast_targets: HashMap::new(),
        coerce_array_to_slice: HashSet::new(),
        const_eval: HashMap::new(),
        scopes: ScopeStack::new(),
        cur_locals: Vec::new(),
        cur_stmt_locals: HashMap::new(),
        cur_expr_locals: HashMap::new(),
        cur_ret_ty: None,
        in_raw_depth: 0,
        in_loop_depth: 0,
        in_at_ret: false,
        type_depth: 0,
    };
    checker.expr_types = vec![checker.types.ty_error; ast.exprs.len()];
    checker.run()
}

struct Sema<'a> {
    ast: &'a AstModule,
    interner: &'a StringInterner,
    diags: &'a mut DiagBag,
    types: TypeArena,
    data_by_name: HashMap<SymId, DataId>,
    flag_by_name: HashMap<SymId, FlagId>,
    proc_by_name: HashMap<SymId, ProcId>,
    proc_sigs: Vec<ProcSig>,
    imported_modules: HashSet<String>,
    expr_types: Vec<TyId>,
    resolutions: HashMap<ExprId, Resolution>,
    cast_targets: HashMap<ExprId, TyId>,
    coerce_array_to_slice: HashSet<ExprId>,
    const_eval: HashMap<ExprId, u64>,
    scopes: ScopeStack,
    cur_locals: Vec<LocalDecl>,
    cur_stmt_locals: HashMap<StmtId, LocalId>,
    cur_expr_locals: HashMap<ExprId, LocalId>,
    cur_ret_ty: Option<TyId>,
    in_raw_depth: u32,
    in_loop_depth: u32,
    in_at_ret: bool,
    type_depth: usize,
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum VisitState {
    Unvisited,
    Visiting,
    Visited,
}

impl<'a> Sema<'a> {
    #[cold]
    #[inline(never)]
    fn error(&mut self, code: &'static str, span: Span, msg: impl Into<String>) {
        self.diags.push(Diagnostic::error(code, span, msg));
    }

    fn run(mut self) -> TypedModule {
        self.register_imports();
        self.register_flags();
        self.register_datas();
        self.resolve_data_fields_and_check_cycles();
        self.register_procs();

        let mut typed_procs = Vec::with_capacity(self.ast.procs.len());
        for (idx, proc_decl) in self.ast.procs.iter().enumerate() {
            let Some(sig) = self.proc_sigs.get(idx).cloned() else {
                continue;
            };
            self.cur_locals.clear();
            self.cur_stmt_locals.clear();
            self.cur_expr_locals.clear();
            self.scopes = ScopeStack::new();
            self.scopes.push_scope();
            self.cur_ret_ty = Some(sig.ret_ty);
            self.in_raw_depth = u32::from(sig.is_raw);
            self.in_loop_depth = 0;
            self.in_at_ret = false;

            for &(pname, pty) in &sig.params {
                if let Some(lid) = self.alloc_local(pname, pty, false, true) {
                    self.scopes.define(
                        pname,
                        LocalBinding {
                            id: lid,
                            ty: pty,
                            is_mut: false,
                        },
                    );
                }
            }
            let _ = self.check_block(proc_decl.body, None);
            self.scopes.pop_scope();

            typed_procs.push(TypedProc {
                sig,
                ast_idx: idx,
                locals: std::mem::take(&mut self.cur_locals),
                stmt_locals: std::mem::take(&mut self.cur_stmt_locals),
                expr_locals: std::mem::take(&mut self.cur_expr_locals),
                body: proc_decl.body,
            });
        }

        TypedModule {
            types: self.types,
            procs: typed_procs,
            expr_types: self.expr_types,
            resolutions: self.resolutions,
            cast_targets: self.cast_targets,
            coerce_array_to_slice: self.coerce_array_to_slice,
            const_eval: self.const_eval,
        }
    }

    fn alloc_local(
        &mut self,
        name: SymId,
        ty: TyId,
        is_mut: bool,
        is_param: bool,
    ) -> Option<LocalId> {
        let id = LocalId::from_index(self.cur_locals.len())?;
        self.cur_locals.push(LocalDecl {
            id,
            name,
            ty,
            is_mut,
            is_param,
        });
        Some(id)
    }

    fn register_imports(&mut self) {
        for inc in &self.ast.incs {
            let parts: Vec<&str> = inc.path.iter().map(|&s| self.interner.resolve(s)).collect();
            let joined = parts.join(".");
            match joined.as_str() {
                "sys.io" | "sys.mem" | "sys.os" => {
                    self.imported_modules.insert(joined);
                }
                _ => {
                    self.error(
                        "E0200",
                        inc.span,
                        format!("unknown module `{joined}` in `inc` declaration"),
                    );
                }
            }
        }
    }

    fn register_flags(&mut self) {
        for f in &self.ast.flags {
            if self.flag_by_name.contains_key(&f.name) || self.data_by_name.contains_key(&f.name) {
                self.error(
                    "E0202",
                    f.span,
                    format!("duplicate type `{}`", self.interner.resolve(f.name)),
                );
                continue;
            }
            let Some(id) = FlagId::from_index(self.types.flags.len()) else {
                continue;
            };
            let mut seen = HashSet::new();
            let mut variants = Vec::with_capacity(f.variants.len());
            for (i, v) in f.variants.iter().enumerate() {
                if !seen.insert(v.name) {
                    self.error(
                        "E0202",
                        v.span,
                        format!("duplicate flag variant `{}`", self.interner.resolve(v.name)),
                    );
                    continue;
                }
                let tag = u16::try_from(i).unwrap_or(u16::MAX);
                variants.push((v.name, tag, v.span));
            }
            let width = if variants.len() <= 256 { 1 } else { 2 };
            self.types.flags.push(FlagInfo {
                id,
                name: f.name,
                variants,
                width,
                span: f.span,
            });
            self.flag_by_name.insert(f.name, id);
        }
    }

    fn register_datas(&mut self) {
        for d in &self.ast.datas {
            if self.data_by_name.contains_key(&d.name) || self.flag_by_name.contains_key(&d.name) {
                self.error(
                    "E0202",
                    d.span,
                    format!("duplicate type `{}`", self.interner.resolve(d.name)),
                );
                continue;
            }
            let Some(id) = DataId::from_index(self.types.datas.len()) else {
                continue;
            };
            self.types.datas.push(DataInfo {
                id,
                name: d.name,
                fields: Vec::new(),
                size: 0,
                align: 1,
                span: d.span,
            });
            self.data_by_name.insert(d.name, id);
        }
    }

    fn resolve_data_fields_and_check_cycles(&mut self) {
        let mut raw_fields: Vec<Vec<(SymId, TyId, Span)>> =
            Vec::with_capacity(self.ast.datas.len());
        let mut deps: Vec<Vec<DataId>> = vec![Vec::new(); self.types.datas.len()];

        for d in &self.ast.datas {
            let Some(&did) = self.data_by_name.get(&d.name) else {
                raw_fields.push(Vec::new());
                continue;
            };
            let mut list = Vec::with_capacity(d.fields.len());
            let mut seen = HashSet::new();
            for f in &d.fields {
                if !seen.insert(f.name) {
                    self.error(
                        "E0202",
                        f.span,
                        format!("duplicate field `{}`", self.interner.resolve(f.name)),
                    );
                }
                let fty = self.resolve_type(f.ty);
                self.collect_value_data_deps(fty, did, &mut deps);
                list.push((f.name, fty, f.span));
            }
            raw_fields.push(list);
        }

        // 3-color DFS cycle detection
        let mut state = vec![VisitState::Unvisited; self.types.datas.len()];
        let mut cyclic = vec![false; self.types.datas.len()];
        for i in 0..self.types.datas.len() {
            if state.get(i).copied() == Some(VisitState::Unvisited) {
                if let Err(cycle_idx) = Self::dfs_cycle(i, &deps, &mut state) {
                    if let Some(slot) = cyclic.get_mut(cycle_idx) {
                        *slot = true;
                    }
                    let span = self.types.datas.get(cycle_idx).map_or(
                        Span::new(
                            billet_span::FileId::from_index(0).unwrap_or_else(|| unreachable!()),
                            0,
                            0,
                        ),
                        |d| d.span,
                    );
                    self.error(
                        "E0201",
                        span,
                        "recursive value `data` type has infinite size",
                    );
                }
            }
        }

        // Compute layouts in topological order via fixpoint (max N passes)
        let n = self.types.datas.len();
        let mut computed = vec![false; n];
        for _ in 0..=n {
            let mut progress = false;
            for (ast_i, d) in self.ast.datas.iter().enumerate() {
                let Some(&did) = self.data_by_name.get(&d.name) else {
                    continue;
                };
                if computed.get(did.index()).copied().unwrap_or(true)
                    || cyclic.get(did.index()).copied().unwrap_or(false)
                {
                    continue;
                }
                let ready = deps.get(did.index()).is_none_or(|list| {
                    list.iter()
                        .all(|dep| computed.get(dep.index()).copied().unwrap_or(false))
                });
                if !ready {
                    continue;
                }
                let mut offset: u64 = 0;
                let mut max_align: u64 = 1;
                let mut layouts = Vec::new();
                if let Some(fields) = raw_fields.get(ast_i) {
                    for &(fname, fty, fspan) in fields {
                        let abi = self.types.abi_of(fty);
                        let falign = abi.align().max(1);
                        max_align = max_align.max(falign);
                        let Some(aligned) = align_up(offset, falign) else {
                            self.error("E0203", fspan, "struct layout offset overflow");
                            break;
                        };
                        layouts.push(FieldLayout {
                            name: fname,
                            ty: fty,
                            offset: aligned,
                            span: fspan,
                        });
                        let Some(next) = aligned.checked_add(abi.size()) else {
                            self.error("E0203", fspan, "struct size overflow");
                            break;
                        };
                        offset = next;
                    }
                }
                let total_size = align_up(offset, max_align).unwrap_or(offset);
                if let Some(info) = self.types.datas.get_mut(did.index()) {
                    info.fields = layouts;
                    info.size = total_size;
                    info.align = max_align;
                }
                if let Some(slot) = computed.get_mut(did.index()) {
                    *slot = true;
                }
                progress = true;
            }
            if !progress {
                break;
            }
        }
    }

    fn collect_value_data_deps(&self, ty: TyId, owner: DataId, deps: &mut [Vec<DataId>]) {
        match self.types.get(ty) {
            Ty::Data(did) => {
                if let Some(list) = deps.get_mut(owner.index()) {
                    list.push(did);
                }
            }
            Ty::Array { elem, .. } | Ty::Optional(elem) => {
                self.collect_value_data_deps(elem, owner, deps);
            }
            Ty::ErrorUnion { ok, err } => {
                self.collect_value_data_deps(ok, owner, deps);
                self.collect_value_data_deps(err, owner, deps);
            }
            // Pointers and slices break value cycles
            Ty::Ptr(_)
            | Ty::Slice(_)
            | Ty::Error
            | Ty::Void
            | Ty::Bool
            | Ty::Int(_)
            | Ty::Float(_)
            | Ty::Flag(_) => {}
        }
    }

    fn dfs_cycle(idx: usize, deps: &[Vec<DataId>], state: &mut [VisitState]) -> Result<(), usize> {
        match state.get(idx).copied() {
            Some(VisitState::Visited) => return Ok(()),
            Some(VisitState::Visiting) => return Err(idx),
            _ => {}
        }
        if let Some(s) = state.get_mut(idx) {
            *s = VisitState::Visiting;
        }
        if let Some(children) = deps.get(idx) {
            for &child in children {
                Self::dfs_cycle(child.index(), deps, state)?;
            }
        }
        if let Some(s) = state.get_mut(idx) {
            *s = VisitState::Visited;
        }
        Ok(())
    }

    fn register_procs(&mut self) {
        for p in &self.ast.procs {
            let Some(id) = ProcId::from_index(self.proc_sigs.len()) else {
                continue;
            };
            if self.proc_by_name.contains_key(&p.name) {
                self.error(
                    "E0202",
                    p.span,
                    format!("duplicate procedure `{}`", self.interner.resolve(p.name)),
                );
            }
            let mut params = Vec::with_capacity(p.params.len());
            for param in &p.params {
                let pty = self.resolve_type(param.ty);
                params.push((param.name, pty));
            }
            let ret_ty = match p.ret_ty {
                Some(rt) => self.resolve_type(rt),
                None => self.types.ty_void,
            };
            self.proc_by_name.insert(p.name, id);
            self.proc_sigs.push(ProcSig {
                id,
                name: p.name,
                is_raw: p.is_raw,
                params,
                ret_ty,
                span: p.span,
            });
        }
    }

    fn resolve_type(&mut self, id: TypeId) -> TyId {
        if self.type_depth >= MAX_TYPE_DEPTH {
            if let Some(sp) = self.ast.type_span(id) {
                self.error("E0204", sp, "type nesting depth exceeded");
            }
            return self.types.ty_error;
        }
        self.type_depth += 1;
        let res = self.resolve_type_inner(id);
        self.type_depth -= 1;
        res
    }

    fn resolve_type_inner(&mut self, id: TypeId) -> TyId {
        let Some(node) = self.ast.ty(id).cloned() else {
            return self.types.ty_error;
        };
        let span = self.ast.type_span(id).unwrap_or_else(|| {
            Span::new(
                billet_span::FileId::from_index(0).unwrap_or_else(|| unreachable!()),
                0,
                0,
            )
        });
        match node {
            TypeNode::Named(sym) => self.resolve_named_type(sym, span),
            TypeNode::Ptr(inner) => {
                let t = self.resolve_type(inner);
                self.types.intern(Ty::Ptr(t))
            }
            TypeNode::Array { elem, len } => {
                let t = self.resolve_type(elem);
                self.types.intern(Ty::Array { elem: t, len })
            }
            TypeNode::Slice(elem) => {
                let t = self.resolve_type(elem);
                self.types.intern(Ty::Slice(t))
            }
            TypeNode::Optional(inner) => {
                let t = self.resolve_type(inner);
                self.types.intern(Ty::Optional(t))
            }
            TypeNode::ErrorUnion { ok, err } => {
                let ok_t = self.resolve_type(ok);
                let err_t = self.resolve_type(err);
                self.types.intern(Ty::ErrorUnion {
                    ok: ok_t,
                    err: err_t,
                })
            }
        }
    }

    fn resolve_named_type(&mut self, sym: SymId, span: Span) -> TyId {
        if let Some(prim) = self.builtin_type_by_name(sym) {
            return prim;
        }
        if let Some(&did) = self.data_by_name.get(&sym) {
            return self.types.intern(Ty::Data(did));
        }
        if let Some(&fid) = self.flag_by_name.get(&sym) {
            return self.types.intern(Ty::Flag(fid));
        }
        self.error(
            "E0206",
            span,
            format!("unknown type `{}`", self.interner.resolve(sym)),
        );
        self.types.ty_error
    }

    fn builtin_type_by_name(&self, sym: SymId) -> Option<TyId> {
        match self.interner.resolve(sym) {
            "void" => Some(self.types.ty_void),
            "bool" => Some(self.types.ty_bool),
            "byte" | "u8" => Some(self.types.ty_u8),
            "i8" => Some(self.types.ty_i8),
            "u16" => Some(self.types.ty_u16),
            "i16" => Some(self.types.ty_i16),
            "u32" => Some(self.types.ty_u32),
            "i32" => Some(self.types.ty_i32),
            "u64" => Some(self.types.ty_u64),
            "i64" => Some(self.types.ty_i64),
            "f32" => Some(self.types.ty_f32),
            "f64" => Some(self.types.ty_f64),
            _ => None,
        }
    }

    fn set_expr_ty(&mut self, id: ExprId, ty: TyId) -> TyId {
        if let Some(slot) = self.expr_types.get_mut(id.index()) {
            *slot = ty;
        }
        ty
    }

    fn check_block(&mut self, blk_id: BlockId, expected_tail: Option<TyId>) -> TyId {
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
                if op == AssignOp::Assign {
                    self.check_assignable(lhs_ty, rhs_ty, value, span);
                } else if !self.types.is_int(lhs_ty)
                    && !self.types.is_float(lhs_ty)
                    && lhs_ty != self.types.ty_error
                {
                    self.error(
                        "E0207",
                        span,
                        "compound assignment requires numeric operand",
                    );
                } else {
                    self.check_assignable(lhs_ty, rhs_ty, value, span);
                }
                self.types.ty_void
            }
            Stmt::Expr(e) => self.check_expr(e, tail_hint),
        }
    }

    fn check_lvalue_mutable(&mut self, target: ExprId, span: Span) {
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
            Expr::Field { base, .. } | Expr::Index { base, .. } => {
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

    fn check_cmp(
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

    fn check_expr(&mut self, expr_id: ExprId, expected: Option<TyId>) -> TyId {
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
            Expr::IntLit(_) => {
                if let Some(exp) = expected {
                    if self.types.is_int(exp) {
                        exp
                    } else {
                        self.types.ty_i64
                    }
                } else {
                    self.types.ty_i64
                }
            }
            Expr::FloatLit(_) => {
                if expected == Some(self.types.ty_f32) {
                    self.types.ty_f32
                } else {
                    self.types.ty_f64
                }
            }
            Expr::BoolLit(_) => self.types.ty_bool,
            Expr::CharLit(_) => {
                if let Some(exp) = expected {
                    if self.types.is_int(exp) {
                        exp
                    } else {
                        self.types.ty_u8
                    }
                } else {
                    self.types.ty_u8
                }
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
                    Ty::Slice(elem) | Ty::Array { elem, .. } => elem,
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
                        if hty != self.types.ty_void && hty != ok && hty != self.types.ty_error {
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
                    Ty::Ptr(elem) => elem,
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
                        let vty = self.check_expr(val, Some(elem));
                        self.check_assignable(elem, vty, val, span);
                    }
                    Ty::Error => {}
                    _ => {
                        self.error("E0207", span, "`st.vol` requires a pointer `T*`");
                    }
                }
                self.types.ty_void
            }
            Expr::SizeOf(tid) => {
                let t = self.resolve_type(tid);
                let sz = self.types.abi_of(t).size();
                self.const_eval.insert(expr_id, sz);
                expected
                    .filter(|&e| self.types.is_int(e))
                    .unwrap_or(self.types.ty_u64)
            }
            Expr::AlignOf(tid) => {
                let t = self.resolve_type(tid);
                let al = self.types.abi_of(t).align();
                self.const_eval.insert(expr_id, al);
                expected
                    .filter(|&e| self.types.is_int(e))
                    .unwrap_or(self.types.ty_u64)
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
        if let Some(&fid) = self.flag_by_name.get(&sym) {
            self.resolutions
                .insert(expr_id, Resolution::FlagNamespace(fid));
            return self.types.ty_void;
        }
        if let Some(prim) = self.builtin_type_by_name(sym) {
            self.resolutions.insert(expr_id, Resolution::Cast(prim));
            return self.types.ty_void;
        }
        let name = self.interner.resolve(sym);
        if matches!(name, "io" | "mem" | "os") {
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
                let t = self.check_expr(operand, expected);
                if !self.types.is_int(t) && !self.types.is_float(t) && t != self.types.ty_error {
                    self.error("E0207", span, "unary `-` requires numeric operand");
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
            BinaryOp::Eq
            | BinaryOp::Ne
            | BinaryOp::Lt
            | BinaryOp::Le
            | BinaryOp::Gt
            | BinaryOp::Ge => {
                let lt = self.check_expr(lhs, None);
                let rt = self.check_expr(rhs, Some(lt));
                if lt != rt && lt != self.types.ty_error && rt != self.types.ty_error {
                    self.error("E0207", span, "comparison operand types do not match");
                }
                self.types.ty_bool
            }
            BinaryOp::Add | BinaryOp::Sub => {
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
                }
                lt
            }
            BinaryOp::Mul
            | BinaryOp::Div
            | BinaryOp::Rem
            | BinaryOp::BitAnd
            | BinaryOp::BitOr
            | BinaryOp::BitXor
            | BinaryOp::Shl
            | BinaryOp::Shr => {
                let lt = self.check_expr(lhs, expected);
                let rt = self.check_expr(rhs, Some(lt));
                if lt != rt && lt != self.types.ty_error && rt != self.types.ty_error {
                    self.error("E0207", span, "binary operand types do not match");
                }
                lt
            }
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
                    let m = self.interner.resolve(mod_sym);
                    let f = self.interner.resolve(field);
                    let intr = match (m, f) {
                        ("io", "out") => Some(SysIntrinsic::IoOut),
                        ("io", "err") => Some(SysIntrinsic::IoErr),
                        ("io", "read") => Some(SysIntrinsic::IoRead),
                        ("io", "clear") => Some(SysIntrinsic::IoClear),
                        ("mem", "copy") => Some(SysIntrinsic::MemCopy),
                        ("mem", "zero") => Some(SysIntrinsic::MemZero),
                        ("mem", "eq") => Some(SysIntrinsic::MemEq),
                        ("os", "exit") => Some(SysIntrinsic::OsExit),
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
            && matches!(self.types.get(bty), Ty::Slice(_) | Ty::Array { .. })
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
                    let src_ty = self.check_expr(arg, None);
                    if self.types.is_ptr(src_ty) && self.in_raw_depth == 0 {
                        self.error(
                            "E0205",
                            span,
                            "casting raw pointer to integer requires `raw` block or `raw proc`",
                        );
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
            SysIntrinsic::IoOut | SysIntrinsic::IoErr => {
                for &arg in args {
                    let aty = self.check_expr(arg, None);
                    if matches!(self.types.get(aty), Ty::Array { elem, .. } if elem == self.types.ty_u8)
                    {
                        self.coerce_array_to_slice.insert(arg);
                    }
                }
                self.types.ty_void
            }
            SysIntrinsic::IoRead => {
                if args.len() != 1 {
                    self.error("E0207", span, "`io.read` expects 1 `byte[]` argument");
                }
                if let Some(&arg) = args.first() {
                    let aty = self.check_expr(arg, Some(self.types.ty_byte_slice));
                    self.check_assignable(self.types.ty_byte_slice, aty, arg, span);
                }
                self.types.ty_u64
            }
            SysIntrinsic::IoClear | SysIntrinsic::MemZero => {
                if args.len() != 1 {
                    self.error("E0207", span, "expected 1 `byte[]` argument");
                }
                if let Some(&arg) = args.first() {
                    let aty = self.check_expr(arg, Some(self.types.ty_byte_slice));
                    self.check_assignable(self.types.ty_byte_slice, aty, arg, span);
                }
                self.types.ty_void
            }
            SysIntrinsic::MemCopy => {
                if args.len() != 2 {
                    self.error("E0207", span, "`mem.copy` expects 2 `byte[]` arguments");
                }
                for &arg in args.iter().take(2) {
                    let aty = self.check_expr(arg, Some(self.types.ty_byte_slice));
                    self.check_assignable(self.types.ty_byte_slice, aty, arg, span);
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
                provided.insert(fname);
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
            Ty::Array { elem, .. } | Ty::Slice(elem) => Some(elem),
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

    fn check_assignable(&mut self, expected: TyId, actual: TyId, expr_id: ExprId, span: Span) {
        if expected == actual || expected == self.types.ty_error || actual == self.types.ty_error {
            return;
        }
        // Array T[N] -> Slice T[] coercion
        if let (Ty::Slice(se), Ty::Array { elem: ae, .. }) =
            (self.types.get(expected), self.types.get(actual))
        {
            if se == ae {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use billet_lexer::lex;
    use billet_parser::parse;
    use billet_span::SourceMap;

    fn sema_src(src: &[u8]) -> (TypedModule, DiagBag) {
        let mut sm = SourceMap::new();
        let Some(fid) = sm.add_file("test.blt", src.to_vec()) else {
            panic!("failed to add file");
        };
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, src, &mut interner, &mut diags);
        let ast = parse(&ts, &interner, &mut diags);
        let typed = check(&ast, &interner, &mut diags);
        (typed, diags)
    }

    #[test]
    fn rejects_raw_ops_outside_raw_block() {
        let src = br#"
proc bad(p: u32*) : u32 {
    ret *p
}
"#;
        let (_, diags) = sema_src(src);
        assert!(diags.has_errors());
        assert!(diags.items().iter().any(|d| d.code == "E0205"));
    }

    #[test]
    fn rejects_circular_data_struct() {
        let src = br#"
data A { b: B }
data B { a: A }
proc main() : i32 { ret 0 }
"#;
        let (_, diags) = sema_src(src);
        assert!(diags.has_errors());
        assert!(diags.items().iter().any(|d| d.code == "E0201"));
    }

    #[test]
    fn rejects_non_exhaustive_cmp_on_flag() {
        let src = br#"
flag Err { A, B }
proc f(e: Err) : i32 {
    ret cmp e {
        Err.A : 1
    }
}
"#;
        let (_, diags) = sema_src(src);
        assert!(diags.has_errors());
        assert!(diags.items().iter().any(|d| d.code == "E0208"));
    }

    #[test]
    fn rejects_mutation_of_val() {
        let src = br#"
proc main() : i32 {
    val x: i32 = 1
    x = 2
    ret x
}
"#;
        let (_, diags) = sema_src(src);
        assert!(diags.has_errors());
        assert!(diags.items().iter().any(|d| d.code == "E0212"));
    }

    #[test]
    fn checks_canonical_port_parser() {
        let src = br#"
inc sys.io
data Vec2 { x: i32, y: i32 }
flag ParseErr { Overflow, BadToken }
proc parse_port(text: byte[]) : u16!ParseErr {
    var acc: u32 = 0
    rep b in text {
        if b < '0' || b > '9' { trap ParseErr.BadToken }
        acc = acc * 10 + u32(b - '0')
        if acc > 65535 { trap ParseErr.Overflow }
    }
    ret u16(acc)
}
proc main() : i32 {
    var buf: byte[64] = zero
    at_ret io.clear(buf)
    val port = parse_port("8080") catch e {
        cmp e {
            ParseErr.Overflow : 80
            ParseErr.BadToken : 0
        }
    }
    io.out("port = ", port)
    ret 0
}
"#;
        let (_, diags) = sema_src(src);
        assert!(!diags.has_errors(), "unexpected diags: {:?}", diags.items());
    }
}
