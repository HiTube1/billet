use crate::ty::{DataId, DataInfo, FlagId, FlagInfo, ProcId, Ty, TyId};
use crate::{ConstVal, ExternSym, ProcSig, Sema, MAX_TYPE_DEPTH};
use billet_ast::{Expr, ExprId, TypeId, TypeNode, UnaryOp};
use billet_span::{Span, SymId};
use std::collections::HashSet;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum TypeContext {
    Value(&'static str),
    Return,
    #[allow(dead_code)]
    Pointee,
}

impl<'a> Sema<'a> {
    pub(super) fn register_imports(&mut self) {
        let mut loaded_use_paths = HashSet::new();
        for ma in &self.ast.mod_aliases {
            loaded_use_paths.insert(ma.full_path.as_str());
            self.mod_alias_names.insert(ma.alias);
            for &(short_name, target_name) in &ma.members {
                self.mod_alias_map
                    .insert((ma.alias, short_name), target_name);
            }
        }
        for inc in &self.ast.incs {
            let parts: Vec<&str> = inc.path.iter().map(|&s| self.interner.resolve(s)).collect();
            let joined = parts.join(".");
            match joined.as_str() {
                "sys.io" | "sys.mem" | "sys.os" | "sys.fs" => {
                    self.imported_modules.insert(joined);
                }
                _ if inc.is_use && loaded_use_paths.contains(joined.as_str()) => {
                    self.imported_modules.insert(joined);
                }
                _ => {
                    let kw = if inc.is_use { "use" } else { "inc" };
                    self.error(
                        "E0200",
                        inc.span,
                        format!("unknown module `{joined}` in `{kw}` declaration"),
                    );
                }
            }
        }
    }

    fn register_top_level_name(&mut self, name: SymId, kind: &'static str, span: Span) -> bool {
        if let Some(&prev) = self.top_level_names.get(&name) {
            self.error(
                "E0202",
                span,
                format!(
                    "duplicate top-level declaration `{}` (already declared as {prev})",
                    self.interner.resolve(name)
                ),
            );
            return false;
        }
        self.top_level_names.insert(name, kind);
        true
    }

    pub(super) fn register_flags(&mut self) {
        self.register_builtin_flags();
        for f in &self.ast.flags {
            if !self.register_top_level_name(f.name, "flag", f.span) {
                continue;
            }
            let Some(id) = FlagId::from_index(self.types.flags.len()) else {
                continue;
            };
            let mut seen = HashSet::new();
            let mut variants = Vec::with_capacity(f.variants.len().min(65_536));
            if f.variants.is_empty() {
                self.error(
                    "E0221",
                    f.span,
                    format!(
                        "flag `{}` must declare at least one variant",
                        self.interner.resolve(f.name)
                    ),
                );
            }
            if f.variants.len() > 65_536 {
                self.error(
                    "E0221",
                    f.span,
                    format!(
                        "flag `{}` has {} variants; maximum supported is 65536",
                        self.interner.resolve(f.name),
                        f.variants.len()
                    ),
                );
            }
            for v in &f.variants {
                if !seen.insert(v.name) {
                    self.error(
                        "E0202",
                        v.span,
                        format!("duplicate flag variant `{}`", self.interner.resolve(v.name)),
                    );
                    continue;
                }
                let Ok(tag) = u16::try_from(variants.len()) else {
                    break;
                };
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

    fn register_builtin_flags(&mut self) {
        let builtin_span = Span::new(billet_span::FileId::DUMMY, 0, 0);
        if self.imported_modules.contains("sys.fs") {
            if let Some(id) = self.register_single_builtin_flag(
                "FsErr",
                &[
                    "NotFound",
                    "PermissionDenied",
                    "AlreadyExists",
                    "InvalidPath",
                    "IoError",
                ],
                builtin_span,
            ) {
                self.fs_err_ty = self.types.intern(Ty::Flag(id));
            }
        }
        if self.imported_modules.contains("sys.os") {
            if let Some(id) = self.register_single_builtin_flag(
                "OsErr",
                &["BufferTooSmall", "OutOfRange", "NotFound", "IoError"],
                builtin_span,
            ) {
                self.os_err_ty = self.types.intern(Ty::Flag(id));
            }
        }
    }

    fn register_single_builtin_flag(
        &mut self,
        name: &str,
        variant_names: &[&str],
        span: Span,
    ) -> Option<FlagId> {
        let name_sym = self.interner.find(name)?;
        if self.flag_by_name.contains_key(&name_sym) {
            return self.flag_by_name.get(&name_sym).copied();
        }
        let id = FlagId::from_index(self.types.flags.len())?;
        let mut variants = Vec::with_capacity(variant_names.len());
        for (i, &vname) in variant_names.iter().enumerate() {
            let vsym = self.interner.find(vname)?;
            let tag = u16::try_from(i).ok()?;
            variants.push((vsym, tag, span));
        }
        self.types.flags.push(FlagInfo {
            id,
            name: name_sym,
            variants,
            width: 1,
            span,
        });
        self.flag_by_name.insert(name_sym, id);
        self.top_level_names.entry(name_sym).or_insert("flag");
        Some(id)
    }

    pub(super) fn register_datas(&mut self) {
        for d in &self.ast.datas {
            if !self.register_top_level_name(d.name, "data", d.span) {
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

    pub(super) fn register_procs(&mut self) {
        for p in &self.ast.procs {
            let Some(id) = ProcId::from_index(self.proc_sigs.len()) else {
                continue;
            };
            let _ = self.register_top_level_name(p.name, "proc", p.span);
            let mut params = Vec::with_capacity(p.params.len());
            let mut seen_params = HashSet::new();
            for param in &p.params {
                if !seen_params.insert(param.name) {
                    self.error(
                        "E0202",
                        param.span,
                        format!(
                            "duplicate parameter `{}` in procedure `{}`",
                            self.interner.resolve(param.name),
                            self.interner.resolve(p.name)
                        ),
                    );
                }
                let pty = self.resolve_type(param.ty);
                self.require_value_type(pty, param.span, "procedure parameter");
                params.push((param.name, pty));
            }
            let ret_ty = match p.ret_ty {
                Some(rt) => self.resolve_type(rt),
                None => self.types.ty_void,
            };
            if self.interner.resolve(p.name) == "main" {
                let valid_ret = ret_ty == self.types.ty_i32
                    || ret_ty == self.types.ty_void
                    || ret_ty == self.types.ty_error;
                if !params.is_empty() || !valid_ret {
                    self.error(
                        "E0220",
                        p.span,
                        "`main` procedure must take 0 parameters and return `i32` or `void`",
                    );
                }
            }
            self.proc_by_name.insert(p.name, id);
            self.proc_sigs.push(ProcSig {
                id,
                name: p.name,
                is_export: p.is_export,
                is_raw: p.is_raw,
                params,
                ret_ty,
                extern_sym: None,
                span: p.span,
            });
        }
        for eb in &self.ast.externs {
            if eb.abi.as_slice() != b"C" {
                self.error(
                    "E0221",
                    eb.span,
                    format!(
                        "unsupported extern ABI `{}` (only `\"C\"` is supported)",
                        String::from_utf8_lossy(&eb.abi)
                    ),
                );
                continue;
            }
            let win_lib = String::from_utf8_lossy(&eb.win_lib).into_owned();
            let linux_lib = String::from_utf8_lossy(&eb.linux_lib).into_owned();
            if !is_valid_extern_name(&win_lib) {
                self.error(
                    "E0221",
                    eb.span,
                    format!("invalid Windows extern library name `{win_lib}`"),
                );
            }
            if !is_valid_extern_name(&linux_lib) {
                self.error(
                    "E0221",
                    eb.span,
                    format!("invalid Linux extern library name `{linux_lib}`"),
                );
            }
            for ep in &eb.procs {
                if !self.register_top_level_name(ep.name, "extern proc", ep.span) {
                    continue;
                }
                let Some(id) = ProcId::from_index(self.proc_sigs.len()) else {
                    continue;
                };
                let mut params = Vec::with_capacity(ep.params.len());
                let mut seen_params = HashSet::new();
                for param in &ep.params {
                    if !seen_params.insert(param.name) {
                        self.error(
                            "E0202",
                            param.span,
                            format!(
                                "duplicate parameter `{}`",
                                self.interner.resolve(param.name)
                            ),
                        );
                    }
                    let pty = self.resolve_type(param.ty);
                    self.require_value_type(pty, param.span, "extern procedure parameter");
                    if !self.is_c_abi_safe(pty, 0) {
                        self.error(
                            "E0221",
                            param.span,
                            format!(
                                "parameter `{}` has non-C-ABI-safe type in `extern \"C\"`",
                                self.interner.resolve(param.name)
                            ),
                        );
                    }
                    params.push((param.name, pty));
                }
                let ret_ty = match ep.ret_ty {
                    Some(rt) => self.resolve_type(rt),
                    None => self.types.ty_void,
                };
                if ret_ty != self.types.ty_void && !self.is_c_abi_safe(ret_ty, 0) {
                    self.error(
                        "E0221",
                        ep.span,
                        format!(
                            "extern procedure `{}` return type is not C-ABI-safe",
                            self.interner.resolve(ep.name)
                        ),
                    );
                }
                let default_sym = self.interner.resolve(ep.name).to_owned();
                let win_sym = ep.win_sym.as_deref().map_or_else(
                    || default_sym.clone(),
                    |b| String::from_utf8_lossy(b).into_owned(),
                );
                let linux_sym = ep
                    .linux_sym
                    .as_deref()
                    .map_or_else(|| default_sym, |b| String::from_utf8_lossy(b).into_owned());
                if !is_valid_extern_name(&win_sym) {
                    self.error(
                        "E0221",
                        ep.span,
                        format!("invalid Windows extern symbol name `{win_sym}`"),
                    );
                }
                if !is_valid_extern_name(&linux_sym) {
                    self.error(
                        "E0221",
                        ep.span,
                        format!("invalid Linux extern symbol name `{linux_sym}`"),
                    );
                }
                self.proc_by_name.insert(ep.name, id);
                self.proc_sigs.push(ProcSig {
                    id,
                    name: ep.name,
                    is_export: ep.is_export,
                    is_raw: true,
                    params,
                    ret_ty,
                    extern_sym: Some(ExternSym {
                        win_lib: win_lib.clone(),
                        linux_lib: linux_lib.clone(),
                        win_sym,
                        linux_sym,
                    }),
                    span: ep.span,
                });
            }
        }
    }

    pub(super) fn register_consts(&mut self) {
        for c in &self.ast.consts {
            if !self.register_top_level_name(c.name, "const", c.span) {
                continue;
            }
            let ty = self.resolve_type(c.ty);
            self.require_value_type(ty, c.span, "constant declaration");
            if let Some(val) = self.eval_const_init(c.init, ty, c.span) {
                self.const_by_name.insert(c.name, (ty, val));
            }
        }
    }

    // Narrowing is the range check: values above f32::MAX can still round to a finite f32.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "test IEEE rounding at the f32 overflow boundary"
    )]
    pub(super) fn check_float_literal(&mut self, f: f64, ty: TyId, span: Span) {
        if ty == self.types.ty_f32 && !(f as f32).is_finite() {
            self.error("E0207", span, "float literal overflows f32");
        }
    }

    fn eval_const_init(&mut self, expr_id: ExprId, ty: TyId, span: Span) -> Option<ConstVal> {
        let expr = self.ast.expr(expr_id)?.clone();
        match expr {
            Expr::IntLit(v) => {
                if self.types.is_int(ty) {
                    self.check_const_fits(i128::from(v), ty, span);
                    self.set_expr_ty(expr_id, ty);
                    Some(ConstVal::Int(v))
                } else {
                    self.error("E0207", span, "integer literal does not match `const` type");
                    None
                }
            }
            Expr::CharLit(b) => {
                if self.types.is_int(ty) {
                    self.check_const_fits(i128::from(b), ty, span);
                    self.set_expr_ty(expr_id, ty);
                    Some(ConstVal::Int(u64::from(b)))
                } else {
                    self.error("E0207", span, "char literal does not match `const` type");
                    None
                }
            }
            Expr::BoolLit(b) => {
                if ty == self.types.ty_bool {
                    self.set_expr_ty(expr_id, ty);
                    Some(ConstVal::Bool(b))
                } else {
                    self.error("E0207", span, "boolean literal does not match `const` type");
                    None
                }
            }
            Expr::FloatLit(f) => {
                if self.types.is_float(ty) {
                    self.check_float_literal(f, ty, span);
                    self.set_expr_ty(expr_id, ty);
                    Some(ConstVal::Float(f))
                } else {
                    self.error("E0207", span, "float literal does not match `const` type");
                    None
                }
            }
            Expr::Unary {
                op: UnaryOp::Neg,
                operand,
            } => match self.ast.expr(operand).cloned()? {
                Expr::IntLit(v) => {
                    if self.types.is_signed_int(ty) {
                        let signed = -i128::from(v);
                        self.check_const_fits(signed, ty, span);
                        self.set_expr_ty(expr_id, ty);
                        let bits = i64::try_from(signed).map_or(0, i64::cast_unsigned);
                        Some(ConstVal::Int(bits))
                    } else {
                        self.error(
                            "E0207",
                            span,
                            "negative integer constant requires signed integer type",
                        );
                        None
                    }
                }
                Expr::FloatLit(f) => {
                    if self.types.is_float(ty) {
                        self.check_float_literal(f, ty, span);
                        self.set_expr_ty(expr_id, ty);
                        Some(ConstVal::Float(-f))
                    } else {
                        self.error("E0207", span, "negative float does not match `const` type");
                        None
                    }
                }
                _ => {
                    self.error(
                        "E0207",
                        span,
                        "unsupported non-literal initializer in `const` declaration",
                    );
                    None
                }
            },
            _ => {
                self.error(
                    "E0207",
                    span,
                    "unsupported non-literal initializer in `const` declaration",
                );
                None
            }
        }
    }

    fn is_c_abi_int_struct_fields(&self, ty: TyId, depth: usize) -> bool {
        if depth > 32 {
            return false;
        }
        match self.types.get(ty) {
            Ty::Error | Ty::Bool | Ty::Int(_) | Ty::Ptr(_) | Ty::Flag(_) => true,
            Ty::Data(did) => self.types.data(did).is_some_and(|d| {
                d.fields
                    .iter()
                    .all(|f| self.is_c_abi_int_struct_fields(f.ty, depth + 1))
            }),
            Ty::Float(_)
            | Ty::Void
            | Ty::Slice { .. }
            | Ty::ErrorUnion { .. }
            | Ty::Array { .. }
            | Ty::Optional(_) => false,
        }
    }

    fn is_c_abi_safe(&self, ty: TyId, depth: usize) -> bool {
        if depth > 32 {
            return false;
        }
        match self.types.get(ty) {
            Ty::Error | Ty::Bool | Ty::Int(_) | Ty::Float(_) | Ty::Ptr(_) | Ty::Flag(_) => true,
            Ty::Data(_) => {
                // Cross-ABI safety (Win64 + System V AMD64): only 1, 2, 4, or 8-byte
                // integer/pointer/bool/flag-only structs have identical single-GPR value ABI.
                // Larger structs, odd sizes (3/5/6/7), and float-containing structs differ
                // across Win64 and SysV eightbyte/SSE/sret rules and must be passed by pointer.
                let size = self.types.abi_of(ty).size();
                matches!(size, 1 | 2 | 4 | 8) && self.is_c_abi_int_struct_fields(ty, depth + 1)
            }
            Ty::Void
            | Ty::Slice { .. }
            | Ty::ErrorUnion { .. }
            | Ty::Array { .. }
            | Ty::Optional(_) => false,
        }
    }

    pub(super) fn resolve_type(&mut self, id: TypeId) -> TyId {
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
        let span = self
            .ast
            .type_span(id)
            .unwrap_or_else(|| Span::new(billet_span::FileId::DUMMY, 0, 0));
        match node {
            TypeNode::Named(sym) => self.resolve_named_type(sym, span),
            TypeNode::Ptr(inner) => {
                let t = self.resolve_type(inner);
                self.types.intern(Ty::Ptr(t))
            }
            TypeNode::Array { elem, len } => {
                const MAX_ARRAY_ELEMS: u64 = 1u64 << 24;
                let t = self.resolve_type(elem);
                self.require_value_type(t, span, "array element type");
                if len > MAX_ARRAY_ELEMS {
                    self.error(
                        "E0203",
                        span,
                        "array length exceeds maximum limit (16,777,216 elements)",
                    );
                    return self.types.ty_error;
                }
                let elem_size = self.types.abi_of(t).size();
                if elem_size
                    .checked_mul(len)
                    .is_none_or(|sz| sz > (1u64 << 30))
                {
                    self.error("E0203", span, "array size overflow (exceeds 1 GiB limit)");
                    return self.types.ty_error;
                }
                let arr_ty = self.types.intern(Ty::Array { elem: t, len });
                self.pending_layout_checks.push((arr_ty, span));
                arr_ty
            }
            TypeNode::Slice { elem, is_mut } => {
                let t = self.resolve_type(elem);
                self.require_value_type(t, span, "slice element type");
                self.types.intern(Ty::Slice { elem: t, is_mut })
            }
            TypeNode::Optional(inner) => {
                let _ = self.resolve_type(inner);
                self.error(
                    "E0215",
                    span,
                    "optional type `T?` is not yet supported in Billet",
                );
                self.types.ty_error
            }
            TypeNode::ErrorUnion { ok, err } => {
                let ok_t = self.resolve_type_in_ctx(ok, TypeContext::Return);
                let err_t =
                    self.resolve_type_in_ctx(err, TypeContext::Value("error union error type"));
                if matches!(self.types.get(err_t), Ty::ErrorUnion { .. }) {
                    self.error(
                        "E0207",
                        span,
                        "chained error unions (T!E1!E2) are not supported",
                    );
                    return self.types.ty_error;
                }
                let eu_ty = self.types.intern(Ty::ErrorUnion {
                    ok: ok_t,
                    err: err_t,
                });
                if self.types.checked_abi_of(eu_ty).is_none() {
                    self.error("E0203", span, "error union layout size overflow");
                    return self.types.ty_error;
                }
                self.pending_layout_checks.push((eu_ty, span));
                eu_ty
            }
        }
    }

    pub(super) fn resolve_type_in_ctx(&mut self, id: TypeId, ctx: TypeContext) -> TyId {
        let ty = self.resolve_type(id);
        let span = self
            .ast
            .type_span(id)
            .unwrap_or_else(|| Span::new(billet_span::FileId::DUMMY, 0, 0));
        match ctx {
            TypeContext::Value(slot) => {
                self.require_value_type(ty, span, slot);
            }
            TypeContext::Return | TypeContext::Pointee => {}
        }
        ty
    }

    pub(super) fn validate_pending_layouts(&mut self) {
        let checks = std::mem::take(&mut self.pending_layout_checks);
        for (ty, span) in checks {
            if self.types.checked_abi_of(ty).is_none() {
                self.error(
                    "E0203",
                    span,
                    "type layout size overflow (exceeds 1 GiB limit)",
                );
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

    pub(super) fn builtin_type_by_name(&self, sym: SymId) -> Option<TyId> {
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

    pub(super) fn set_expr_ty(&mut self, id: ExprId, ty: TyId) -> TyId {
        if let Some(slot) = self.expr_types.get_mut(id.index()) {
            *slot = ty;
        }
        ty
    }
}

fn is_valid_extern_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 255 || s.contains("..") {
        return false;
    }
    s.bytes().all(|b| {
        b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'\0' | b' ' | b'\t' | b'\r' | b'\n')
    })
}
