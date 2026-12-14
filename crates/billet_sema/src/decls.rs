use crate::ty::{DataId, DataInfo, FlagId, FlagInfo, ProcId, Ty, TyId};
use crate::{ProcSig, Sema, MAX_TYPE_DEPTH};
use billet_ast::{ExprId, TypeId, TypeNode};
use billet_span::{Span, SymId};
use std::collections::HashSet;

impl<'a> Sema<'a> {
    pub(super) fn register_imports(&mut self) {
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

    pub(super) fn register_flags(&mut self) {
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

    pub(super) fn register_datas(&mut self) {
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

    pub(super) fn register_procs(&mut self) {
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
                is_raw: p.is_raw,
                params,
                ret_ty,
                span: p.span,
            });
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
                    "optional type `T?` is planned for v0.2 and not yet constructible in v0.1",
                );
                self.types.ty_error
            }
            TypeNode::ErrorUnion { ok, err } => {
                let ok_t = self.resolve_type(ok);
                let err_t = self.resolve_type(err);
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
