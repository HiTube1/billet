mod cycles;
mod decls;
mod escape;
mod expr;
pub mod scope;
mod stmt;
pub mod ty;

use billet_ast::{AstModule, BlockId, ExprId, StmtId};
use billet_diag::{DiagBag, Diagnostic};
use billet_span::{Span, StringInterner, SymId};
use scope::{LocalBinding, ScopeStack};
use std::collections::{HashMap, HashSet};
use ty::{DataId, FlagId, LocalId, ProcId, Ty, TyId, TypeArena};

pub const MAX_TYPE_DEPTH: usize = 256;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SysIntrinsic {
    IoOut,
    IoErr,
    IoWriteRaw,
    IoErrRaw,
    IoRead,
    IoClear,
    MemCopy,
    MemZero,
    MemEq,
    OsExit,
    FsOpenRead,
    FsOpenWrite,
    FsRead,
    FsWrite,
    FsClose,
    FsExists,
    FsRemove,
    FsMkdir,
    OsArgsCount,
    OsArg,
    OsEnv,
    OsCwd,
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub enum ConstVal {
    Int(u64),
    Float(f64),
    Bool(bool),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternSym {
    pub win_lib: String,
    pub linux_lib: String,
    pub win_sym: String,
    pub linux_sym: String,
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub enum Resolution {
    Local(LocalId),
    Proc(ProcId),
    Const(ConstVal),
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
    pub is_export: bool,
    pub is_raw: bool,
    pub params: Vec<(SymId, TyId)>,
    pub ret_ty: TyId,
    pub extern_sym: Option<ExternSym>,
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
    pub extern_procs: Vec<ProcSig>,
    pub expr_types: Vec<TyId>,
    pub resolutions: HashMap<ExprId, Resolution>,
    pub cast_targets: HashMap<ExprId, TyId>,
    pub coerce_array_to_slice: HashSet<ExprId>,
    pub const_eval: HashMap<ExprId, u64>,
}

pub fn check(ast: &AstModule, interner: &StringInterner, diags: &mut DiagBag) -> TypedModule {
    let types = TypeArena::new();
    let ty_err = types.ty_error;
    let mut checker = Sema {
        ast,
        interner,
        diags,
        types,
        data_by_name: HashMap::new(),
        flag_by_name: HashMap::new(),
        proc_by_name: HashMap::new(),
        const_by_name: HashMap::new(),
        mod_alias_map: HashMap::new(),
        mod_alias_names: HashSet::new(),
        top_level_names: HashMap::new(),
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
        loop_depth_since_at_ret: 0,
        type_depth: 0,
        pending_layout_checks: Vec::new(),
        fs_err_ty: ty_err,
        os_err_ty: ty_err,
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
    const_by_name: HashMap<SymId, (TyId, ConstVal)>,
    mod_alias_map: HashMap<(SymId, SymId), SymId>,
    mod_alias_names: HashSet<SymId>,
    top_level_names: HashMap<SymId, &'static str>,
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
    loop_depth_since_at_ret: usize,
    type_depth: usize,
    pending_layout_checks: Vec<(TyId, Span)>,
    fs_err_ty: TyId,
    os_err_ty: TyId,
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
        self.validate_pending_layouts();
        self.register_consts();
        self.register_procs();

        let mut typed_procs = Vec::with_capacity(self.ast.procs.len());
        for (idx, proc_decl) in self.ast.procs.iter().enumerate() {
            let Some(sig) = self.proc_sigs.get(idx).cloned() else {
                continue;
            };
            let Some(body_id) = proc_decl.body else {
                self.error(
                    "E0222",
                    proc_decl.span,
                    format!(
                        "procedure `{}` has no body (declaration-only `proc` is only allowed in `.bltl` files)",
                        self.interner.resolve(sig.name)
                    ),
                );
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
            self.loop_depth_since_at_ret = 0;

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
            let _ = self.check_block(body_id, None);
            self.check_stack_escapes(body_id);
            if sig.ret_ty != self.types.ty_void
                && sig.ret_ty != self.types.ty_error
                && !self.block_always_returns(body_id)
            {
                self.error(
                    "E0219",
                    sig.span,
                    format!(
                        "not all control paths return a value in procedure `{}`",
                        self.interner.resolve(sig.name)
                    ),
                );
            }
            self.scopes.pop_scope();

            typed_procs.push(TypedProc {
                sig,
                ast_idx: idx,
                locals: std::mem::take(&mut self.cur_locals),
                stmt_locals: std::mem::take(&mut self.cur_stmt_locals),
                expr_locals: std::mem::take(&mut self.cur_expr_locals),
                body: body_id,
            });
        }

        let extern_procs = self
            .proc_sigs
            .iter()
            .filter(|s| s.extern_sym.is_some())
            .cloned()
            .collect();

        TypedModule {
            types: self.types,
            procs: typed_procs,
            extern_procs,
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

    pub(crate) fn expr_ty(&self, id: ExprId) -> TyId {
        self.expr_types
            .get(id.index())
            .copied()
            .unwrap_or(self.types.ty_error)
    }

    pub(crate) fn require_value_type(&mut self, ty: TyId, span: Span, context: &str) {
        if ty == self.types.ty_void
            || matches!(
                self.types.get(ty),
                Ty::ErrorUnion { ok, .. } if ok == self.types.ty_void
            )
        {
            self.error("E0207", span, format!("`void` is not allowed in {context}"));
        }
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
