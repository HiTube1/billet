#![forbid(unsafe_code)]

pub mod safe_path;

use crate::safe_path::{is_symlink_or_reparse, read_source_capped, SafeRelPath};
use billet_ast::{
    AstModule, AtRetBody, Block, BlockId, CmpArm, CmpArmBody, ConstDecl, DataDecl, ElseBranch,
    Expr, ExprId, ExternBlock, ExternProcDecl, FieldDecl, Param, Pattern, ProcDecl, RepKind, Stmt,
    StmtId, TypeId, TypeNode,
};
use billet_diag::{DiagBag, Diagnostic};
use billet_lexer::lex;
use billet_parser::parse;
use billet_span::{SourceMap, Span, StringInterner, SymId};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Copy, Clone, Eq, PartialEq)]
enum VisitState {
    Visiting,
    Visited,
}

#[derive(Clone)]
struct LoadedModInfo {
    alias: SymId,
    /// Exported `(short_name, mangled_name)` for procs, consts, flags, externs.
    members: Vec<(SymId, SymId)>,
    /// Exported type names `(short_name, mangled_name)` for `data` and `flag`.
    exported_types: Vec<(SymId, SymId)>,
}

pub struct ModuleLoader {
    search_dirs: Vec<PathBuf>,
    std_dirs: Vec<PathBuf>,
    state: HashMap<String, VisitState>,
    loaded: BTreeMap<String, LoadedModInfo>,
    topo_order: Vec<String>,
    pending_asts: HashMap<String, (AstModule, String)>,
}

impl ModuleLoader {
    #[must_use]
    pub fn new(entry_file: Option<&Path>, extra_include_dirs: &[PathBuf]) -> Self {
        let mut search_dirs = Vec::new();
        let mut std_dirs = Vec::new();

        // 1. Active Anvil project `include/` and `libs/<dep>/include/`
        if let Some(proj_root) = find_anvil_project_root(entry_file) {
            let inc = proj_root.join("include");
            if inc.is_dir() {
                search_dirs.push(inc);
            }
            let libs = proj_root.join("libs");
            if let Ok(entries) = fs::read_dir(&libs) {
                let mut dep_dirs = Vec::new();
                for entry in entries.flatten() {
                    let p = entry.path().join("include");
                    if p.is_dir() {
                        dep_dirs.push(p);
                    }
                }
                dep_dirs.sort();
                search_dirs.extend(dep_dirs);
            }
        }

        // Also check sibling directory of entry file (for standalone multi-file examples)
        if let Some(parent) = entry_file.and_then(Path::parent) {
            if !parent.as_os_str().is_empty() && parent.is_dir() {
                search_dirs.push(parent.to_path_buf());
            }
        }

        // 2. Explicit CLI `-I <dir>` directories
        for dir in extra_include_dirs {
            if dir.is_dir() {
                search_dirs.push(dir.clone());
            }
        }

        // 3. SDK standard library `<sdk_root>/lib/std/`
        if let Ok(home) = env::var("BILLET_HOME") {
            let p = PathBuf::from(&home).join("lib").join("std");
            if p.is_dir() {
                std_dirs.push(p);
            }
            let p_lib = PathBuf::from(home).join("lib");
            if p_lib.is_dir() {
                search_dirs.push(p_lib);
            }
        }
        if let Ok(exe) = env::current_exe() {
            if let Some(bin_dir) = exe.parent() {
                for base in [
                    bin_dir.join("lib"),
                    bin_dir.join("..").join("lib"),
                    bin_dir.join("..").join("..").join("lib"),
                    bin_dir.join("..").join("..").join("..").join("lib"),
                ] {
                    if base.is_dir() {
                        if let Ok(canon_lib) = fs::canonicalize(&base) {
                            if !search_dirs.contains(&canon_lib) {
                                search_dirs.push(canon_lib.clone());
                            }
                            let std_sub = canon_lib.join("std");
                            if std_sub.is_dir() && !std_dirs.contains(&std_sub) {
                                std_dirs.push(std_sub);
                            }
                        }
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            for sys_base in [
                PathBuf::from("/usr/lib/billet/lib"),
                PathBuf::from("/usr/share/billet/lib"),
            ] {
                if sys_base.is_dir() {
                    if let Ok(canon_lib) = fs::canonicalize(&sys_base) {
                        if !search_dirs.contains(&canon_lib) {
                            search_dirs.push(canon_lib.clone());
                        }
                        let std_sub = canon_lib.join("std");
                        if std_sub.is_dir() && !std_dirs.contains(&std_sub) {
                            std_dirs.push(std_sub);
                        }
                    }
                }
            }
        }

        Self {
            search_dirs,
            std_dirs,
            state: HashMap::new(),
            loaded: BTreeMap::new(),
            topo_order: Vec::new(),
            pending_asts: HashMap::new(),
        }
    }

    /// Resolves all `use` directives in `root_ast` recursively, checks 1-to-1 `.bltl` <-> `.blt`
    /// signatures, detects cycles (`E0220`), and merges all dependencies into `root_ast`.
    pub fn resolve_and_merge(
        &mut self,
        root_ast: &mut AstModule,
        sm: &mut SourceMap,
        interner: &mut StringInterner,
        diags: &mut DiagBag,
    ) {
        let root_uses: Vec<(Vec<SymId>, Span)> = root_ast
            .incs
            .iter()
            .filter(|inc| inc.is_use)
            .map(|inc| (inc.path.clone(), inc.span))
            .collect();

        if root_uses.is_empty() {
            return;
        }

        for (path_syms, span) in &root_uses {
            let full_path = join_syms(path_syms, interner);
            self.load_module(&full_path, *span, sm, interner, diags);
        }

        if diags.has_errors() {
            return;
        }

        // Collect all root-level type names so we don't clobber local definitions
        let mut root_local_types: HashSet<SymId> = HashSet::new();
        for d in &root_ast.datas {
            root_local_types.insert(d.name);
        }
        for f in &root_ast.flags {
            root_local_types.insert(f.name);
        }

        // Build unambiguous imported type map for root module
        let mut root_type_rewrites: HashMap<SymId, SymId> = HashMap::new();
        let mut ambiguous_types: HashSet<SymId> = HashSet::new();
        for (path_syms, _) in &root_uses {
            let full_path = join_syms(path_syms, interner);
            if let Some(info) = self.loaded.get(&full_path) {
                for &(short, mangled) in &info.exported_types {
                    if root_local_types.contains(&short) {
                        continue;
                    }
                    if let Some(&prev) = root_type_rewrites.get(&short) {
                        if prev != mangled {
                            ambiguous_types.insert(short);
                        }
                    } else {
                        root_type_rewrites.insert(short, mangled);
                    }
                }
            }
        }
        for amb in &ambiguous_types {
            root_type_rewrites.remove(amb);
        }
        if !root_type_rewrites.is_empty() {
            rewrite_type_refs_in_module(root_ast, &root_type_rewrites);
        }

        // Rewrite root's own `use` alias member accesses (`alias.member` -> `mangled_ident`)
        // BEFORE merging dependencies so root aliases never collide with `inc sys.*` inside `lib/sys/*`.
        let mut root_mod_aliases: BTreeMap<SymId, BTreeMap<SymId, SymId>> = BTreeMap::new();
        for (path_syms, _) in &root_uses {
            let full_path = join_syms(path_syms, interner);
            if let Some(info) = self.loaded.get(&full_path) {
                let entry = root_mod_aliases.entry(info.alias).or_default();
                for &(short, mangled) in &info.members {
                    entry.insert(short, mangled);
                }
            }
        }
        if !root_mod_aliases.is_empty() {
            rewrite_root_use_aliases(root_ast, &root_mod_aliases);
        }
        root_ast.incs.retain(|inc| !inc.is_use);

        // Merge loaded modules in deterministic topological order
        let mut merged_sys_incs: BTreeSet<String> = BTreeSet::new();
        for inc in &root_ast.incs {
            if !inc.is_use {
                merged_sys_incs.insert(join_syms(&inc.path, interner));
            }
        }

        let order = self.topo_order.clone();
        for mod_path in order {
            let Some((dep_ast, prefix)) = self.pending_asts.remove(&mod_path) else {
                continue;
            };
            merge_dep_into_root(
                root_ast,
                &dep_ast,
                &prefix,
                &self.loaded,
                &mut merged_sys_incs,
                interner,
            );
        }
    }

    fn load_module(
        &mut self,
        full_path: &str,
        use_span: Span,
        sm: &mut SourceMap,
        interner: &mut StringInterner,
        diags: &mut DiagBag,
    ) {
        if let Some(&st) = self.state.get(full_path) {
            match st {
                VisitState::Visited => return,
                VisitState::Visiting => {
                    diags.push(Diagnostic::error(
                        "E0220",
                        use_span,
                        format!("circular library import detected involving `{full_path}`"),
                    ));
                    return;
                }
            }
        }

        self.state
            .insert(full_path.to_owned(), VisitState::Visiting);

        let Some((bltl_path, allowed_root)) = self.find_bltl_file(full_path) else {
            diags.push(Diagnostic::error(
                "E0200",
                use_span,
                format!("library `{full_path}` (.bltl) not found in include or std search paths"),
            ));
            self.state.insert(full_path.to_owned(), VisitState::Visited);
            return;
        };

        let bltl_bytes = match read_source_capped(&bltl_path) {
            Ok(b) => b,
            Err(e) => {
                diags.push(Diagnostic::error(
                    "E0200",
                    use_span,
                    format!("failed to read `{}`: {e}", bltl_path.display()),
                ));
                self.state.insert(full_path.to_owned(), VisitState::Visited);
                return;
            }
        };

        let bltl_display = bltl_path.to_string_lossy().into_owned();
        let Some(bltl_fid) = sm.add_file(&bltl_display, bltl_bytes.clone()) else {
            diags.push(Diagnostic::error(
                "E0200",
                use_span,
                "source map capacity exceeded while loading `.bltl`",
            ));
            self.state.insert(full_path.to_owned(), VisitState::Visited);
            return;
        };
        let bltl_ts = lex(bltl_fid, &bltl_bytes, interner, diags);
        let bltl_ast = parse(&bltl_ts, interner, diags);
        if diags.has_errors() {
            self.state.insert(full_path.to_owned(), VisitState::Visited);
            return;
        }

        // Verify optional `lib <path>` header matches requested module path
        if let Some(ref lib_decl) = bltl_ast.lib_decl {
            let declared = join_syms(&lib_decl.path, interner);
            if declared != full_path {
                diags.push(Diagnostic::error(
                    "E0222",
                    lib_decl.span,
                    format!(
                        "library header `lib {declared}` does not match imported path `{full_path}`"
                    ),
                ));
            }
        }

        // Check duplicate exports inside `.bltl`
        let mut seen_exports: HashSet<SymId> = HashSet::new();
        for c in &bltl_ast.consts {
            if c.is_export && !seen_exports.insert(c.name) {
                diags.push(Diagnostic::error(
                    "E0202",
                    c.span,
                    format!(
                        "duplicate exported constant `{}` in `{full_path}`",
                        interner.resolve(c.name)
                    ),
                ));
            }
        }
        for d in &bltl_ast.datas {
            if d.is_export && !seen_exports.insert(d.name) {
                diags.push(Diagnostic::error(
                    "E0202",
                    d.span,
                    format!(
                        "duplicate exported data `{}` in `{full_path}`",
                        interner.resolve(d.name)
                    ),
                ));
            }
        }
        for f in &bltl_ast.flags {
            if f.is_export && !seen_exports.insert(f.name) {
                diags.push(Diagnostic::error(
                    "E0202",
                    f.span,
                    format!(
                        "duplicate exported flag `{}` in `{full_path}`",
                        interner.resolve(f.name)
                    ),
                ));
            }
        }
        for p in &bltl_ast.procs {
            if p.is_export && !seen_exports.insert(p.name) {
                diags.push(Diagnostic::error(
                    "E0202",
                    p.span,
                    format!(
                        "duplicate exported proc `{}` in `{full_path}`",
                        interner.resolve(p.name)
                    ),
                ));
            }
        }
        for eb in &bltl_ast.externs {
            for ep in &eb.procs {
                if ep.is_export && !seen_exports.insert(ep.name) {
                    diags.push(Diagnostic::error(
                        "E0202",
                        ep.span,
                        format!(
                            "duplicate exported extern proc `{}` in `{full_path}`",
                            interner.resolve(ep.name)
                        ),
                    ));
                }
            }
        }

        // Load companion `.blt` if `.bltl` declares any non-extern procedures without bodies
        let needs_impl = bltl_ast.procs.iter().any(|p| p.body.is_none());
        let mut combined_ast = bltl_ast;

        if needs_impl {
            let Some(blt_path) = find_companion_blt(&bltl_path, &allowed_root) else {
                diags.push(Diagnostic::error(
                    "E0222",
                    use_span,
                    format!(
                        "missing implementation `.blt` file for library `{full_path}` (expected companion to `{}`)",
                        bltl_path.display()
                    ),
                ));
                self.state.insert(full_path.to_owned(), VisitState::Visited);
                return;
            };
            let blt_bytes = match read_source_capped(&blt_path) {
                Ok(b) => b,
                Err(e) => {
                    diags.push(Diagnostic::error(
                        "E0222",
                        use_span,
                        format!("failed to read `{}`: {e}", blt_path.display()),
                    ));
                    self.state.insert(full_path.to_owned(), VisitState::Visited);
                    return;
                }
            };
            let blt_display = blt_path.to_string_lossy().into_owned();
            let Some(blt_fid) = sm.add_file(&blt_display, blt_bytes.clone()) else {
                diags.push(Diagnostic::error(
                    "E0200",
                    use_span,
                    "source map capacity exceeded while loading `.blt`",
                ));
                self.state.insert(full_path.to_owned(), VisitState::Visited);
                return;
            };
            let blt_ts = lex(blt_fid, &blt_bytes, interner, diags);
            let blt_ast = parse(&blt_ts, interner, diags);
            if diags.has_errors() {
                self.state.insert(full_path.to_owned(), VisitState::Visited);
                return;
            }

            // Strict 1-to-1 signature verification between `.bltl` and `.blt`
            verify_bltl_pairing(&combined_ast, &blt_ast, full_path, interner, diags);
            if diags.has_errors() {
                self.state.insert(full_path.to_owned(), VisitState::Visited);
                return;
            }

            // Merge `.blt` implementation bodies and private helpers into `combined_ast`
            combine_bltl_and_blt(&mut combined_ast, &blt_ast);
        }

        // Recursively load transitive `use` dependencies
        let dep_uses: Vec<(Vec<SymId>, Span)> = combined_ast
            .incs
            .iter()
            .filter(|inc| inc.is_use)
            .map(|inc| (inc.path.clone(), inc.span))
            .collect();
        for (path_syms, span) in dep_uses {
            let dep_full = join_syms(&path_syms, interner);
            self.load_module(&dep_full, span, sm, interner, diags);
        }

        // Build export metadata
        let prefix = format!("{}__", full_path.replace('.', "__"));
        let alias_str = full_path.rsplit('.').next().unwrap_or(full_path);
        let Some(alias_sym) = interner.intern(alias_str) else {
            self.state.insert(full_path.to_owned(), VisitState::Visited);
            return;
        };

        let mut members = Vec::new();
        let mut exported_types = Vec::new();
        for c in &combined_ast.consts {
            if c.is_export {
                if let Some(m) = intern_mangled(&prefix, c.name, interner) {
                    members.push((c.name, m));
                }
            }
        }
        for d in &combined_ast.datas {
            if d.is_export {
                if let Some(m) = intern_mangled(&prefix, d.name, interner) {
                    members.push((d.name, m));
                    exported_types.push((d.name, m));
                }
            }
        }
        for f in &combined_ast.flags {
            if f.is_export {
                if let Some(m) = intern_mangled(&prefix, f.name, interner) {
                    members.push((f.name, m));
                    exported_types.push((f.name, m));
                }
            }
        }
        for p in &combined_ast.procs {
            if p.is_export {
                if let Some(m) = intern_mangled(&prefix, p.name, interner) {
                    members.push((p.name, m));
                }
            }
        }
        for eb in &combined_ast.externs {
            for ep in &eb.procs {
                if ep.is_export {
                    if let Some(m) = intern_mangled(&prefix, ep.name, interner) {
                        members.push((ep.name, m));
                    }
                }
            }
        }

        self.loaded.insert(
            full_path.to_owned(),
            LoadedModInfo {
                alias: alias_sym,
                members,
                exported_types,
            },
        );
        self.pending_asts
            .insert(full_path.to_owned(), (combined_ast, prefix));
        self.topo_order.push(full_path.to_owned());
        self.state.insert(full_path.to_owned(), VisitState::Visited);
    }

    fn find_bltl_file(&self, full_path: &str) -> Option<(PathBuf, PathBuf)> {
        let rel_str = format!("{}.bltl", full_path.replace('.', "/"));
        let safe_rel = SafeRelPath::parse(&rel_str).ok()?;

        // Search order 1 & 2: project include/, libs/<dep>/include/, -I <dir>, SDK lib/
        for root in &self.search_dirs {
            if let Some(found) = confined_file(root, safe_rel.as_path()) {
                let confine_root = if root.file_name().and_then(|n| n.to_str()) == Some("include") {
                    root.parent()
                        .map_or_else(|| root.clone(), Path::to_path_buf)
                } else {
                    root.clone()
                };
                return Some((found, confine_root));
            }
        }

        // Search order 3: SDK `<sdk_root>/lib/std/`
        if let Some(rest) = full_path.strip_prefix("std.") {
            let std_rel_str = format!("{}.bltl", rest.replace('.', "/"));
            if let Ok(std_safe_rel) = SafeRelPath::parse(&std_rel_str) {
                for root in &self.std_dirs {
                    if let Some(found) = confined_file(root, std_safe_rel.as_path()) {
                        return Some((found, root.clone()));
                    }
                }
            }
        }
        None
    }
}

fn find_anvil_project_root(entry_file: Option<&Path>) -> Option<PathBuf> {
    let start = entry_file
        .and_then(|p| {
            let abs = if p.is_absolute() {
                p.to_path_buf()
            } else {
                env::current_dir().ok()?.join(p)
            };
            abs.parent().map(Path::to_path_buf)
        })
        .or_else(|| env::current_dir().ok())?;
    let mut cur = Some(start.as_path());
    while let Some(dir) = cur {
        if dir.join("anvil.spec").is_file() || dir.join("billet.toml").is_file() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn confined_file(root: &Path, rel: &Path) -> Option<PathBuf> {
    let canon_root = fs::canonicalize(root).ok()?;
    let candidate = root.join(rel);
    let meta = fs::symlink_metadata(&candidate).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return None;
    }
    let canon_cand = fs::canonicalize(&candidate).ok()?;
    if !canon_cand.starts_with(&canon_root) {
        return None;
    }
    Some(canon_cand)
}

fn confined_existing_file(canon_root: &Path, candidate: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(candidate).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return None;
    }
    let canon_cand = fs::canonicalize(candidate).ok()?;
    if !canon_cand.starts_with(canon_root) {
        return None;
    }
    Some(canon_cand)
}

fn find_companion_blt(bltl_path: &Path, allowed_root: &Path) -> Option<PathBuf> {
    let canon_root = fs::canonicalize(allowed_root).ok()?;
    // 1. Sibling `<mod>.blt` right next to `<mod>.bltl`
    let sibling = bltl_path.with_extension("blt");
    if let Some(found) = confined_existing_file(&canon_root, &sibling) {
        return Some(found);
    }
    // 2. Anvil `--lib` / `bltl` layout: `include/<name>.bltl` -> `src/<name>.blt` or `src/lib.blt`
    if let (Some(parent), Some(stem)) = (bltl_path.parent(), bltl_path.file_stem()) {
        if parent.file_name().and_then(|n| n.to_str()) == Some("include") {
            if let Some(proj) = parent.parent() {
                for cand in [
                    proj.join("src")
                        .join(format!("{}.blt", stem.to_string_lossy())),
                    proj.join("src").join("lib.blt"),
                ] {
                    if let Some(found) = confined_existing_file(&canon_root, &cand) {
                        return Some(found);
                    }
                }
            }
        }
    }
    None
}

fn join_syms(syms: &[SymId], interner: &StringInterner) -> String {
    let parts: Vec<&str> = syms.iter().map(|&s| interner.resolve(s)).collect();
    parts.join(".")
}

fn intern_mangled(prefix: &str, sym: SymId, interner: &mut StringInterner) -> Option<SymId> {
    let name = format!("{prefix}{}", interner.resolve(sym));
    interner.intern(&name)
}

fn types_structurally_equal(
    a_ast: &AstModule,
    a_ty: TypeId,
    b_ast: &AstModule,
    b_ty: TypeId,
    interner: &StringInterner,
    depth: usize,
) -> bool {
    if depth > 64 {
        return false;
    }
    let (Some(an), Some(bn)) = (a_ast.ty(a_ty), b_ast.ty(b_ty)) else {
        return false;
    };
    match (an, bn) {
        (TypeNode::Named(sa), TypeNode::Named(sb)) => {
            let na = interner.resolve(*sa);
            let nb = interner.resolve(*sb);
            na == nb || (matches!(na, "byte" | "u8") && matches!(nb, "byte" | "u8"))
        }
        (TypeNode::Ptr(ia), TypeNode::Ptr(ib))
        | (TypeNode::Optional(ia), TypeNode::Optional(ib)) => {
            types_structurally_equal(a_ast, *ia, b_ast, *ib, interner, depth + 1)
        }
        (TypeNode::Array { elem: ea, len: la }, TypeNode::Array { elem: eb, len: lb }) => {
            la == lb && types_structurally_equal(a_ast, *ea, b_ast, *eb, interner, depth + 1)
        }
        (
            TypeNode::Slice {
                elem: ea,
                is_mut: ma,
            },
            TypeNode::Slice {
                elem: eb,
                is_mut: mb,
            },
        ) => ma == mb && types_structurally_equal(a_ast, *ea, b_ast, *eb, interner, depth + 1),
        (TypeNode::ErrorUnion { ok: oa, err: ea }, TypeNode::ErrorUnion { ok: ob, err: eb }) => {
            types_structurally_equal(a_ast, *oa, b_ast, *ob, interner, depth + 1)
                && types_structurally_equal(a_ast, *ea, b_ast, *eb, interner, depth + 1)
        }
        _ => false,
    }
}

fn ret_types_equal(
    a_ast: &AstModule,
    a_ret: Option<TypeId>,
    b_ast: &AstModule,
    b_ret: Option<TypeId>,
    interner: &StringInterner,
) -> bool {
    let is_void = |ast: &AstModule, rt: Option<TypeId>| match rt {
        None => true,
        Some(tid) => matches!(
            ast.ty(tid),
            Some(TypeNode::Named(s)) if interner.resolve(*s) == "void"
        ),
    };
    if is_void(a_ast, a_ret) && is_void(b_ast, b_ret) {
        return true;
    }
    match (a_ret, b_ret) {
        (Some(ta), Some(tb)) => types_structurally_equal(a_ast, ta, b_ast, tb, interner, 0),
        _ => false,
    }
}

fn verify_bltl_pairing(
    bltl: &AstModule,
    blt: &AstModule,
    full_path: &str,
    interner: &StringInterner,
    diags: &mut DiagBag,
) {
    for decl in &bltl.procs {
        if decl.body.is_some() {
            continue;
        }
        let name_str = interner.resolve(decl.name);
        let Some(impl_proc) = blt.procs.iter().find(|p| p.name == decl.name) else {
            diags.push(Diagnostic::error(
                "E0222",
                decl.span,
                format!("exported procedure `{name_str}` in `{full_path}.bltl` has no implementation in `.blt`"),
            ));
            continue;
        };
        if impl_proc.body.is_none() {
            diags.push(Diagnostic::error(
                "E0222",
                impl_proc.span,
                format!("implementation of `{name_str}` in `{full_path}.blt` is missing a body"),
            ));
            continue;
        }
        if decl.is_raw != impl_proc.is_raw {
            diags.push(Diagnostic::error(
                "E0222",
                impl_proc.span,
                format!("`raw` modifier mismatch for `{name_str}` between `.bltl` and `.blt`"),
            ));
        }
        if decl.params.len() != impl_proc.params.len() {
            diags.push(Diagnostic::error(
                "E0222",
                impl_proc.span,
                format!(
                    "parameter count mismatch for `{name_str}`: `.bltl` declares {}, `.blt` defines {}",
                    decl.params.len(),
                    impl_proc.params.len()
                ),
            ));
            continue;
        }
        for (idx, (dp, ip)) in decl.params.iter().zip(impl_proc.params.iter()).enumerate() {
            if !types_structurally_equal(bltl, dp.ty, blt, ip.ty, interner, 0) {
                diags.push(Diagnostic::error(
                    "E0222",
                    ip.span,
                    format!(
                        "parameter #{} type mismatch for `{name_str}` between `.bltl` and `.blt`",
                        idx + 1
                    ),
                ));
            }
        }
        if !ret_types_equal(bltl, decl.ret_ty, blt, impl_proc.ret_ty, interner) {
            diags.push(Diagnostic::error(
                "E0222",
                impl_proc.span,
                format!("return type mismatch for `{name_str}` between `.bltl` and `.blt`"),
            ));
        }
    }
}

/// Copies bodies and private declarations from `.blt` into the parsed `.bltl` AST.
fn combine_bltl_and_blt(bltl: &mut AstModule, blt: &AstModule) {
    let mut cloner = AstCloner {
        src: blt,
        dst: bltl,
        sym_map: HashMap::new(),
        type_map: HashMap::new(),
        mod_aliases: HashMap::new(),
        local_bindings: HashSet::new(),
    };
    let existing_consts: HashSet<SymId> = cloner.dst.consts.iter().map(|c| c.name).collect();
    let existing_datas: HashSet<SymId> = cloner.dst.datas.iter().map(|d| d.name).collect();
    let existing_flags: HashSet<SymId> = cloner.dst.flags.iter().map(|f| f.name).collect();
    let existing_procs: HashSet<SymId> = cloner.dst.procs.iter().map(|p| p.name).collect();

    for inc in &blt.incs {
        cloner.dst.incs.push(inc.clone());
    }
    for c in &blt.consts {
        if !existing_consts.contains(&c.name) {
            if let Some(cc) = cloner.clone_const(c) {
                cloner.dst.consts.push(cc);
            }
        }
    }
    for d in &blt.datas {
        if !existing_datas.contains(&d.name) {
            if let Some(dd) = cloner.clone_data(d) {
                cloner.dst.datas.push(dd);
            }
        }
    }
    for f in &blt.flags {
        if !existing_flags.contains(&f.name) {
            cloner.dst.flags.push(f.clone());
        }
    }
    for eb in &blt.externs {
        if let Some(ceb) = cloner.clone_extern(eb) {
            cloner.dst.externs.push(ceb);
        }
    }

    // Fill bodies for declared procs and append private helper procs
    for p in &blt.procs {
        if existing_procs.contains(&p.name) {
            if let Some(body_id) = p.body {
                if let Some(cloned_body) = cloner.clone_block(body_id) {
                    if let Some(target) = cloner.dst.procs.iter_mut().find(|dp| dp.name == p.name) {
                        target.body = Some(cloned_body);
                        // Also align param names with the implementation body
                        for (dp, ip) in target.params.iter_mut().zip(p.params.iter()) {
                            dp.name = ip.name;
                        }
                    }
                }
            }
        } else if let Some(cp) = cloner.clone_proc(p) {
            cloner.dst.procs.push(cp);
        }
    }
}

fn merge_dep_into_root(
    root: &mut AstModule,
    dep: &AstModule,
    prefix: &str,
    loaded: &BTreeMap<String, LoadedModInfo>,
    merged_sys_incs: &mut BTreeSet<String>,
    interner: &mut StringInterner,
) {
    // 1. Propagate `inc sys.*` needed by the dependency
    for inc in &dep.incs {
        if !inc.is_use {
            let joined = join_syms(&inc.path, interner);
            if merged_sys_incs.insert(joined) {
                root.incs.push(inc.clone());
            }
        }
    }

    // 2. Build symbol mangling table for all declarations inside `dep`
    let mut sym_map: HashMap<SymId, SymId> = HashMap::new();
    let mut type_map: HashMap<SymId, SymId> = HashMap::new();
    for c in &dep.consts {
        if let Some(m) = intern_mangled(prefix, c.name, interner) {
            sym_map.insert(c.name, m);
        }
    }
    for d in &dep.datas {
        if let Some(m) = intern_mangled(prefix, d.name, interner) {
            sym_map.insert(d.name, m);
            type_map.insert(d.name, m);
        }
    }
    for f in &dep.flags {
        if let Some(m) = intern_mangled(prefix, f.name, interner) {
            sym_map.insert(f.name, m);
            type_map.insert(f.name, m);
        }
    }
    for p in &dep.procs {
        if let Some(m) = intern_mangled(prefix, p.name, interner) {
            sym_map.insert(p.name, m);
        }
    }
    for eb in &dep.externs {
        for ep in &eb.procs {
            if let Some(m) = intern_mangled(prefix, ep.name, interner) {
                sym_map.insert(ep.name, m);
            }
        }
    }

    // Resolve transitive `use` type names & module-local aliases strictly scoped to `dep`
    // (never leaked into `root.mod_aliases`!).
    let mut dep_mod_aliases: HashMap<SymId, HashMap<SymId, SymId>> = HashMap::new();
    for inc in &dep.incs {
        if inc.is_use {
            let full = join_syms(&inc.path, interner);
            if let Some(info) = loaded.get(&full) {
                for &(short, mangled) in &info.exported_types {
                    type_map.entry(short).or_insert(mangled);
                }
                let entry = dep_mod_aliases.entry(info.alias).or_default();
                for &(member, mangled) in &info.members {
                    entry.insert(member, mangled);
                }
            }
        }
    }

    let mut cloner = AstCloner {
        src: dep,
        dst: root,
        sym_map,
        type_map,
        mod_aliases: dep_mod_aliases,
        local_bindings: HashSet::new(),
    };

    for c in &dep.consts {
        if let Some(mut cc) = cloner.clone_const(c) {
            if let Some(&m) = cloner.sym_map.get(&cc.name) {
                cc.name = m;
            }
            cc.is_export = false;
            cloner.dst.consts.push(cc);
        }
    }
    for d in &dep.datas {
        if let Some(mut dd) = cloner.clone_data(d) {
            if let Some(&m) = cloner.sym_map.get(&dd.name) {
                dd.name = m;
            }
            dd.is_export = false;
            cloner.dst.datas.push(dd);
        }
    }
    for f in &dep.flags {
        let mut ff = f.clone();
        if let Some(&m) = cloner.sym_map.get(&ff.name) {
            ff.name = m;
        }
        ff.is_export = false;
        cloner.dst.flags.push(ff);
    }
    for p in &dep.procs {
        if let Some(mut cp) = cloner.clone_proc(p) {
            if let Some(&m) = cloner.sym_map.get(&cp.name) {
                cp.name = m;
            }
            cp.is_export = false;
            cloner.dst.procs.push(cp);
        }
    }
    for eb in &dep.externs {
        if let Some(mut ceb) = cloner.clone_extern(eb) {
            for ep in &mut ceb.procs {
                let orig = interner.resolve(ep.name).as_bytes().to_vec();
                if ep.win_sym.is_none() {
                    ep.win_sym = Some(orig.clone());
                }
                if ep.linux_sym.is_none() {
                    ep.linux_sym = Some(orig);
                }
                if let Some(&m) = cloner.sym_map.get(&ep.name) {
                    ep.name = m;
                }
                ep.is_export = false;
            }
            cloner.dst.externs.push(ceb);
        }
    }
}

fn rewrite_type_refs_in_module(ast: &mut AstModule, map: &HashMap<SymId, SymId>) {
    if map.is_empty() {
        return;
    }
    for tn in &mut ast.types {
        if let TypeNode::Named(sym) = tn {
            if let Some(&mapped) = map.get(sym) {
                *sym = mapped;
            }
        }
    }
    for expr in &mut ast.exprs {
        match expr {
            Expr::StructLit { name, .. } => {
                if let Some(&mapped) = map.get(name) {
                    *name = mapped;
                }
            }
            Expr::CmpExpr { arms, .. } => {
                for arm in arms {
                    if let Pattern::FlagVariant { flag_name, .. } = &mut arm.pattern {
                        if let Some(&mapped) = map.get(flag_name) {
                            *flag_name = mapped;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    for stmt in &mut ast.stmts {
        if let Stmt::Cmp { arms, .. } = stmt {
            for arm in arms {
                if let Pattern::FlagVariant { flag_name, .. } = &mut arm.pattern {
                    if let Some(&mapped) = map.get(flag_name) {
                        *flag_name = mapped;
                    }
                }
            }
        }
    }
    let proc_entries: Vec<(Vec<SymId>, Option<BlockId>)> = ast
        .procs
        .iter()
        .map(|p| (p.params.iter().map(|pa| pa.name).collect(), p.body))
        .collect();
    for (params, body_opt) in proc_entries {
        if let Some(body) = body_opt {
            let mut locals: BTreeSet<SymId> = params.into_iter().collect();
            rewrite_type_refs_in_block(ast, body, map, &mut locals);
        }
    }
    let const_inits: Vec<ExprId> = ast.consts.iter().map(|c| c.init).collect();
    let empty_locals = BTreeSet::new();
    for init_id in const_inits {
        rewrite_type_refs_in_expr(ast, init_id, map, &empty_locals);
    }
}

fn rewrite_type_refs_in_block(
    ast: &mut AstModule,
    bid: BlockId,
    map: &HashMap<SymId, SymId>,
    outer_locals: &mut BTreeSet<SymId>,
) {
    let Some(stmts) = ast.block(bid).map(|b| b.stmts.clone()) else {
        return;
    };
    let mut locals = outer_locals.clone();
    for sid in stmts {
        rewrite_type_refs_in_stmt(ast, sid, map, &mut locals);
    }
}

fn rewrite_type_refs_in_stmt(
    ast: &mut AstModule,
    sid: StmtId,
    map: &HashMap<SymId, SymId>,
    locals: &mut BTreeSet<SymId>,
) {
    let Some(stmt) = ast.stmt(sid).cloned() else {
        return;
    };
    match stmt {
        Stmt::Val { name, init, .. } | Stmt::Var { name, init, .. } => {
            rewrite_type_refs_in_expr(ast, init, map, locals);
            locals.insert(name);
        }
        Stmt::Assign { target, value, .. } => {
            rewrite_type_refs_in_expr(ast, target, map, locals);
            rewrite_type_refs_in_expr(ast, value, map, locals);
        }
        Stmt::Expr(e) | Stmt::Trap(e) => {
            rewrite_type_refs_in_expr(ast, e, map, locals);
        }
        Stmt::Ret(Some(e)) => {
            rewrite_type_refs_in_expr(ast, e, map, locals);
        }
        Stmt::Ret(None) | Stmt::Break | Stmt::Continue => {}
        Stmt::If {
            cond,
            then_blk,
            else_branch,
        } => {
            rewrite_type_refs_in_expr(ast, cond, map, locals);
            rewrite_type_refs_in_block(ast, then_blk, map, locals);
            match else_branch {
                Some(ElseBranch::If(s)) => {
                    let mut nested = locals.clone();
                    rewrite_type_refs_in_stmt(ast, s, map, &mut nested);
                }
                Some(ElseBranch::Block(b)) => {
                    rewrite_type_refs_in_block(ast, b, map, locals);
                }
                None => {}
            }
        }
        Stmt::Rep { kind, body } => {
            let mut loop_locals = locals.clone();
            match kind {
                RepKind::Cond(c) => rewrite_type_refs_in_expr(ast, c, map, locals),
                RepKind::ForIn { binding, iter } => {
                    rewrite_type_refs_in_expr(ast, iter, map, locals);
                    loop_locals.insert(binding);
                }
                RepKind::Forever => {}
            }
            rewrite_type_refs_in_block(ast, body, map, &mut loop_locals);
        }
        Stmt::Cmp { scrutinee, arms } => {
            rewrite_type_refs_in_expr(ast, scrutinee, map, locals);
            for arm in arms {
                match arm.body {
                    CmpArmBody::Block(b) => rewrite_type_refs_in_block(ast, b, map, locals),
                    CmpArmBody::Expr(e) => rewrite_type_refs_in_expr(ast, e, map, locals),
                }
            }
        }
        Stmt::AtRet(AtRetBody::Expr(e)) => {
            rewrite_type_refs_in_expr(ast, e, map, locals);
        }
        Stmt::AtRet(AtRetBody::Block(b)) | Stmt::Raw(b) => {
            rewrite_type_refs_in_block(ast, b, map, locals);
        }
        Stmt::Zone { body, .. } => {
            rewrite_type_refs_in_block(ast, body, map, locals);
        }
    }
}

fn rewrite_type_refs_in_expr(
    ast: &mut AstModule,
    eid: ExprId,
    map: &HashMap<SymId, SymId>,
    locals: &BTreeSet<SymId>,
) {
    let Some(expr) = ast.expr(eid).cloned() else {
        return;
    };
    match expr {
        Expr::Ident(sym) => {
            if !locals.contains(&sym) {
                if let Some(&mapped) = map.get(&sym) {
                    if let Some(slot) = ast.exprs.get_mut(eid.index()) {
                        *slot = Expr::Ident(mapped);
                    }
                }
            }
        }
        Expr::Unary { operand, .. } | Expr::LdVol(operand) | Expr::Field { base: operand, .. } => {
            rewrite_type_refs_in_expr(ast, operand, map, locals);
        }
        Expr::Binary { lhs, rhs, .. } => {
            rewrite_type_refs_in_expr(ast, lhs, map, locals);
            rewrite_type_refs_in_expr(ast, rhs, map, locals);
        }
        Expr::Call { callee, args } => {
            rewrite_type_refs_in_expr(ast, callee, map, locals);
            for a in args {
                rewrite_type_refs_in_expr(ast, a, map, locals);
            }
        }
        Expr::Index { base, index } => {
            rewrite_type_refs_in_expr(ast, base, map, locals);
            rewrite_type_refs_in_expr(ast, index, map, locals);
        }
        Expr::Slice { base, start, end } => {
            rewrite_type_refs_in_expr(ast, base, map, locals);
            rewrite_type_refs_in_expr(ast, start, map, locals);
            rewrite_type_refs_in_expr(ast, end, map, locals);
        }
        Expr::StructLit { fields, .. } => {
            for (_, v, _) in fields {
                rewrite_type_refs_in_expr(ast, v, map, locals);
            }
        }
        Expr::ArrayLit(elems) => {
            for e in elems {
                rewrite_type_refs_in_expr(ast, e, map, locals);
            }
        }
        Expr::Catch {
            expr,
            err_binding,
            handler,
        } => {
            rewrite_type_refs_in_expr(ast, expr, map, locals);
            let mut catch_locals = locals.clone();
            catch_locals.insert(err_binding);
            rewrite_type_refs_in_block(ast, handler, map, &mut catch_locals);
        }
        Expr::CmpExpr { scrutinee, arms } => {
            rewrite_type_refs_in_expr(ast, scrutinee, map, locals);
            for arm in arms {
                match arm.body {
                    CmpArmBody::Block(b) => {
                        let mut arm_locals = locals.clone();
                        rewrite_type_refs_in_block(ast, b, map, &mut arm_locals);
                    }
                    CmpArmBody::Expr(e) => rewrite_type_refs_in_expr(ast, e, map, locals),
                }
            }
        }
        Expr::StVol { ptr, val } => {
            rewrite_type_refs_in_expr(ast, ptr, map, locals);
            rewrite_type_refs_in_expr(ast, val, map, locals);
        }
        Expr::IntLit(_)
        | Expr::FloatLit(_)
        | Expr::BoolLit(_)
        | Expr::CharLit(_)
        | Expr::StrLit(_)
        | Expr::Zero
        | Expr::SizeOf(_)
        | Expr::AlignOf(_) => {}
    }
}

struct AstCloner<'a, 'b> {
    src: &'a AstModule,
    dst: &'b mut AstModule,
    sym_map: HashMap<SymId, SymId>,
    type_map: HashMap<SymId, SymId>,
    mod_aliases: HashMap<SymId, HashMap<SymId, SymId>>,
    local_bindings: HashSet<SymId>,
}

impl<'a, 'b> AstCloner<'a, 'b> {
    fn map_sym(&self, sym: SymId) -> SymId {
        self.sym_map.get(&sym).copied().unwrap_or(sym)
    }

    fn map_type_sym(&self, sym: SymId) -> SymId {
        self.type_map.get(&sym).copied().unwrap_or(sym)
    }

    fn clone_type(&mut self, id: TypeId) -> Option<TypeId> {
        let node = self.src.ty(id)?.clone();
        let span = self.src.type_span(id)?;
        let mapped = match node {
            TypeNode::Named(s) => TypeNode::Named(self.map_type_sym(s)),
            TypeNode::Ptr(inner) => TypeNode::Ptr(self.clone_type(inner)?),
            TypeNode::Array { elem, len } => TypeNode::Array {
                elem: self.clone_type(elem)?,
                len,
            },
            TypeNode::Slice { elem, is_mut } => TypeNode::Slice {
                elem: self.clone_type(elem)?,
                is_mut,
            },
            TypeNode::Optional(inner) => TypeNode::Optional(self.clone_type(inner)?),
            TypeNode::ErrorUnion { ok, err } => TypeNode::ErrorUnion {
                ok: self.clone_type(ok)?,
                err: self.clone_type(err)?,
            },
        };
        self.dst.alloc_type(mapped, span)
    }

    fn clone_const(&mut self, c: &ConstDecl) -> Option<ConstDecl> {
        Some(ConstDecl {
            is_export: c.is_export,
            name: c.name,
            ty: self.clone_type(c.ty)?,
            init: self.clone_expr(c.init)?,
            span: c.span,
        })
    }

    fn clone_data(&mut self, d: &DataDecl) -> Option<DataDecl> {
        let mut fields = Vec::with_capacity(d.fields.len());
        for f in &d.fields {
            fields.push(FieldDecl {
                name: f.name,
                ty: self.clone_type(f.ty)?,
                span: f.span,
            });
        }
        Some(DataDecl {
            is_export: d.is_export,
            name: d.name,
            fields,
            span: d.span,
        })
    }

    fn clone_proc(&mut self, p: &ProcDecl) -> Option<ProcDecl> {
        let mut params = Vec::with_capacity(p.params.len());
        for pm in &p.params {
            params.push(Param {
                name: pm.name,
                ty: self.clone_type(pm.ty)?,
                span: pm.span,
            });
        }
        let ret_ty = match p.ret_ty {
            Some(rt) => Some(self.clone_type(rt)?),
            None => None,
        };
        let prev_locals = self.local_bindings.clone();
        for pm in &p.params {
            self.local_bindings.insert(pm.name);
        }
        let body = match p.body {
            Some(b) => Some(self.clone_block(b)?),
            None => None,
        };
        self.local_bindings = prev_locals;
        Some(ProcDecl {
            is_export: p.is_export,
            is_raw: p.is_raw,
            name: p.name,
            params,
            ret_ty,
            body,
            span: p.span,
        })
    }

    fn clone_extern(&mut self, eb: &ExternBlock) -> Option<ExternBlock> {
        let mut procs = Vec::with_capacity(eb.procs.len());
        for ep in &eb.procs {
            let mut params = Vec::with_capacity(ep.params.len());
            for pm in &ep.params {
                params.push(Param {
                    name: pm.name,
                    ty: self.clone_type(pm.ty)?,
                    span: pm.span,
                });
            }
            let ret_ty = match ep.ret_ty {
                Some(rt) => Some(self.clone_type(rt)?),
                None => None,
            };
            procs.push(ExternProcDecl {
                is_export: ep.is_export,
                name: ep.name,
                params,
                ret_ty,
                win_sym: ep.win_sym.clone(),
                linux_sym: ep.linux_sym.clone(),
                span: ep.span,
            });
        }
        Some(ExternBlock {
            abi: eb.abi.clone(),
            win_lib: eb.win_lib.clone(),
            linux_lib: eb.linux_lib.clone(),
            procs,
            span: eb.span,
        })
    }

    fn clone_block(&mut self, id: BlockId) -> Option<BlockId> {
        let blk = self.src.block(id)?.clone();
        let span = self.src.block_span(id)?;
        let mut stmts = Vec::with_capacity(blk.stmts.len());
        for sid in blk.stmts {
            stmts.push(self.clone_stmt(sid)?);
        }
        self.dst.alloc_block(Block { stmts }, span)
    }

    fn clone_pattern(&self, pat: &Pattern) -> Pattern {
        match pat {
            Pattern::Wildcard(s) => Pattern::Wildcard(*s),
            Pattern::IntLit(v, s) => Pattern::IntLit(*v, *s),
            Pattern::BoolLit(b, s) => Pattern::BoolLit(*b, *s),
            Pattern::CharLit(c, s) => Pattern::CharLit(*c, *s),
            Pattern::FlagVariant {
                flag_name,
                variant,
                span,
            } => Pattern::FlagVariant {
                flag_name: self.map_type_sym(*flag_name),
                variant: *variant,
                span: *span,
            },
        }
    }

    fn clone_arms(&mut self, arms: &[CmpArm]) -> Option<Vec<CmpArm>> {
        let mut out = Vec::with_capacity(arms.len());
        for arm in arms {
            let body = match arm.body {
                CmpArmBody::Block(b) => CmpArmBody::Block(self.clone_block(b)?),
                CmpArmBody::Expr(e) => CmpArmBody::Expr(self.clone_expr(e)?),
            };
            out.push(CmpArm {
                pattern: self.clone_pattern(&arm.pattern),
                body,
                span: arm.span,
            });
        }
        Some(out)
    }

    fn clone_stmt(&mut self, id: StmtId) -> Option<StmtId> {
        let stmt = self.src.stmt(id)?.clone();
        let span = self.src.stmt_span(id)?;
        let mapped = match stmt {
            Stmt::Val { name, ty, init } => Stmt::Val {
                name,
                ty: match ty {
                    Some(t) => Some(self.clone_type(t)?),
                    None => None,
                },
                init: self.clone_expr(init)?,
            },
            Stmt::Var { name, ty, init } => Stmt::Var {
                name,
                ty: match ty {
                    Some(t) => Some(self.clone_type(t)?),
                    None => None,
                },
                init: self.clone_expr(init)?,
            },
            Stmt::If {
                cond,
                then_blk,
                else_branch,
            } => Stmt::If {
                cond: self.clone_expr(cond)?,
                then_blk: self.clone_block(then_blk)?,
                else_branch: match else_branch {
                    Some(ElseBranch::If(s)) => Some(ElseBranch::If(self.clone_stmt(s)?)),
                    Some(ElseBranch::Block(b)) => Some(ElseBranch::Block(self.clone_block(b)?)),
                    None => None,
                },
            },
            Stmt::Rep { kind, body } => Stmt::Rep {
                kind: match kind {
                    RepKind::Forever => RepKind::Forever,
                    RepKind::Cond(c) => RepKind::Cond(self.clone_expr(c)?),
                    RepKind::ForIn { binding, iter } => RepKind::ForIn {
                        binding,
                        iter: self.clone_expr(iter)?,
                    },
                },
                body: self.clone_block(body)?,
            },
            Stmt::Cmp { scrutinee, arms } => Stmt::Cmp {
                scrutinee: self.clone_expr(scrutinee)?,
                arms: self.clone_arms(&arms)?,
            },
            Stmt::Ret(e) => Stmt::Ret(match e {
                Some(x) => Some(self.clone_expr(x)?),
                None => None,
            }),
            Stmt::AtRet(body) => Stmt::AtRet(match body {
                AtRetBody::Block(b) => AtRetBody::Block(self.clone_block(b)?),
                AtRetBody::Expr(e) => AtRetBody::Expr(self.clone_expr(e)?),
            }),
            Stmt::Trap(e) => Stmt::Trap(self.clone_expr(e)?),
            Stmt::Zone { name, body } => Stmt::Zone {
                name,
                body: self.clone_block(body)?,
            },
            Stmt::Raw(b) => Stmt::Raw(self.clone_block(b)?),
            Stmt::Break => Stmt::Break,
            Stmt::Continue => Stmt::Continue,
            Stmt::Assign { target, op, value } => Stmt::Assign {
                target: self.clone_expr(target)?,
                op,
                value: self.clone_expr(value)?,
            },
            Stmt::Expr(e) => Stmt::Expr(self.clone_expr(e)?),
        };
        self.dst.alloc_stmt(mapped, span)
    }

    fn clone_expr(&mut self, id: ExprId) -> Option<ExprId> {
        let expr = self.src.expr(id)?.clone();
        let span = self.src.expr_span(id)?;
        let mapped = match expr {
            Expr::IntLit(v) => Expr::IntLit(v),
            Expr::FloatLit(v) => Expr::FloatLit(v),
            Expr::BoolLit(v) => Expr::BoolLit(v),
            Expr::CharLit(v) => Expr::CharLit(v),
            Expr::StrLit(b) => Expr::StrLit(b),
            Expr::Zero => Expr::Zero,
            Expr::Ident(sym) => Expr::Ident(self.map_sym(sym)),
            Expr::Unary { op, operand } => Expr::Unary {
                op,
                operand: self.clone_expr(operand)?,
            },
            Expr::Binary { op, lhs, rhs } => Expr::Binary {
                op,
                lhs: self.clone_expr(lhs)?,
                rhs: self.clone_expr(rhs)?,
            },
            Expr::Call { callee, args } => {
                let c = self.clone_expr(callee)?;
                let mut a = Vec::with_capacity(args.len());
                for arg in args {
                    a.push(self.clone_expr(arg)?);
                }
                Expr::Call { callee: c, args: a }
            }
            Expr::Index { base, index } => Expr::Index {
                base: self.clone_expr(base)?,
                index: self.clone_expr(index)?,
            },
            Expr::Slice { base, start, end } => Expr::Slice {
                base: self.clone_expr(base)?,
                start: self.clone_expr(start)?,
                end: self.clone_expr(end)?,
            },
            Expr::Field { base, field } => {
                if let Some(Expr::Ident(alias_sym)) = self.src.expr(base) {
                    if !self.local_bindings.contains(alias_sym) {
                        if let Some(member_map) = self.mod_aliases.get(alias_sym) {
                            if let Some(&mangled) = member_map.get(&field) {
                                return self.dst.alloc_expr(Expr::Ident(mangled), span);
                            }
                        }
                    }
                }
                Expr::Field {
                    base: self.clone_expr(base)?,
                    field,
                }
            }
            Expr::StructLit { name, fields } => {
                let mut out = Vec::with_capacity(fields.len());
                for (fname, fval, fspan) in fields {
                    out.push((fname, self.clone_expr(fval)?, fspan));
                }
                Expr::StructLit {
                    name: self.map_type_sym(name),
                    fields: out,
                }
            }
            Expr::ArrayLit(elems) => {
                let mut out = Vec::with_capacity(elems.len());
                for e in elems {
                    out.push(self.clone_expr(e)?);
                }
                Expr::ArrayLit(out)
            }
            Expr::Catch {
                expr,
                err_binding,
                handler,
            } => Expr::Catch {
                expr: self.clone_expr(expr)?,
                err_binding,
                handler: self.clone_block(handler)?,
            },
            Expr::CmpExpr { scrutinee, arms } => Expr::CmpExpr {
                scrutinee: self.clone_expr(scrutinee)?,
                arms: self.clone_arms(&arms)?,
            },
            Expr::LdVol(e) => Expr::LdVol(self.clone_expr(e)?),
            Expr::StVol { ptr, val } => Expr::StVol {
                ptr: self.clone_expr(ptr)?,
                val: self.clone_expr(val)?,
            },
            Expr::SizeOf(t) => Expr::SizeOf(self.clone_type(t)?),
            Expr::AlignOf(t) => Expr::AlignOf(self.clone_type(t)?),
        };
        self.dst.alloc_expr(mapped, span)
    }
}

fn rewrite_root_use_aliases(
    ast: &mut AstModule,
    mod_aliases: &BTreeMap<SymId, BTreeMap<SymId, SymId>>,
) {
    let mut proc_locals: Vec<(usize, BTreeSet<SymId>)> = Vec::with_capacity(ast.procs.len());
    for (idx, p) in ast.procs.iter().enumerate() {
        let mut locals = BTreeSet::new();
        for param in &p.params {
            locals.insert(param.name);
        }
        if let Some(body) = p.body {
            collect_block_locals(ast, body, &mut locals);
        }
        proc_locals.push((idx, locals));
    }

    for (idx, locals) in proc_locals {
        if let Some(body) = ast.procs.get(idx).and_then(|p| p.body) {
            rewrite_block_aliases(ast, body, mod_aliases, &locals);
        }
    }
    let empty_locals = BTreeSet::new();
    let const_inits: Vec<ExprId> = ast.consts.iter().map(|c| c.init).collect();
    for init_id in const_inits {
        rewrite_expr_aliases(ast, init_id, mod_aliases, &empty_locals);
    }
}

fn collect_block_locals(ast: &AstModule, bid: BlockId, out: &mut BTreeSet<SymId>) {
    let Some(stmts) = ast.block(bid).map(|b| b.stmts.clone()) else {
        return;
    };
    for sid in stmts {
        collect_stmt_locals(ast, sid, out);
    }
}

fn collect_stmt_locals(ast: &AstModule, sid: StmtId, out: &mut BTreeSet<SymId>) {
    let Some(stmt) = ast.stmt(sid).cloned() else {
        return;
    };
    match stmt {
        Stmt::Val { name, init, .. } | Stmt::Var { name, init, .. } => {
            collect_expr_locals(ast, init, out);
            out.insert(name);
        }
        Stmt::Assign { target, value, .. } => {
            collect_expr_locals(ast, target, out);
            collect_expr_locals(ast, value, out);
        }
        Stmt::Expr(e) | Stmt::Trap(e) => {
            collect_expr_locals(ast, e, out);
        }
        Stmt::Ret(Some(e)) => {
            collect_expr_locals(ast, e, out);
        }
        Stmt::Ret(None) | Stmt::Break | Stmt::Continue => {}
        Stmt::If {
            cond,
            then_blk,
            else_branch,
        } => {
            collect_expr_locals(ast, cond, out);
            collect_block_locals(ast, then_blk, out);
            match else_branch {
                Some(ElseBranch::If(s)) => collect_stmt_locals(ast, s, out),
                Some(ElseBranch::Block(b)) => collect_block_locals(ast, b, out),
                None => {}
            }
        }
        Stmt::Rep { kind, body } => {
            match kind {
                RepKind::ForIn { binding, iter } => {
                    collect_expr_locals(ast, iter, out);
                    out.insert(binding);
                }
                RepKind::Cond(c) => collect_expr_locals(ast, c, out),
                RepKind::Forever => {}
            }
            collect_block_locals(ast, body, out);
        }
        Stmt::Cmp { scrutinee, arms } => {
            collect_expr_locals(ast, scrutinee, out);
            for arm in arms {
                match arm.body {
                    CmpArmBody::Block(b) => collect_block_locals(ast, b, out),
                    CmpArmBody::Expr(e) => collect_expr_locals(ast, e, out),
                }
            }
        }
        Stmt::AtRet(AtRetBody::Block(b)) | Stmt::Raw(b) | Stmt::Zone { body: b, .. } => {
            collect_block_locals(ast, b, out);
        }
        Stmt::AtRet(AtRetBody::Expr(e)) => {
            collect_expr_locals(ast, e, out);
        }
    }
}

fn collect_expr_locals(ast: &AstModule, eid: ExprId, out: &mut BTreeSet<SymId>) {
    let Some(expr) = ast.expr(eid).cloned() else {
        return;
    };
    match expr {
        Expr::Catch {
            expr,
            err_binding,
            handler,
        } => {
            collect_expr_locals(ast, expr, out);
            out.insert(err_binding);
            collect_block_locals(ast, handler, out);
        }
        Expr::Unary { operand, .. } | Expr::LdVol(operand) | Expr::Field { base: operand, .. } => {
            collect_expr_locals(ast, operand, out);
        }
        Expr::Binary { lhs, rhs, .. } => {
            collect_expr_locals(ast, lhs, out);
            collect_expr_locals(ast, rhs, out);
        }
        Expr::Call { callee, args } => {
            collect_expr_locals(ast, callee, out);
            for a in args {
                collect_expr_locals(ast, a, out);
            }
        }
        Expr::Index { base, index } => {
            collect_expr_locals(ast, base, out);
            collect_expr_locals(ast, index, out);
        }
        Expr::Slice { base, start, end } => {
            collect_expr_locals(ast, base, out);
            collect_expr_locals(ast, start, out);
            collect_expr_locals(ast, end, out);
        }
        Expr::StructLit { fields, .. } => {
            for (_, v, _) in fields {
                collect_expr_locals(ast, v, out);
            }
        }
        Expr::ArrayLit(elems) => {
            for e in elems {
                collect_expr_locals(ast, e, out);
            }
        }
        Expr::CmpExpr { scrutinee, arms } => {
            collect_expr_locals(ast, scrutinee, out);
            for arm in arms {
                match arm.body {
                    CmpArmBody::Block(b) => collect_block_locals(ast, b, out),
                    CmpArmBody::Expr(e) => collect_expr_locals(ast, e, out),
                }
            }
        }
        Expr::StVol { ptr, val } => {
            collect_expr_locals(ast, ptr, out);
            collect_expr_locals(ast, val, out);
        }
        Expr::IntLit(_)
        | Expr::FloatLit(_)
        | Expr::BoolLit(_)
        | Expr::CharLit(_)
        | Expr::StrLit(_)
        | Expr::Zero
        | Expr::Ident(_)
        | Expr::SizeOf(_)
        | Expr::AlignOf(_) => {}
    }
}

fn rewrite_block_aliases(
    ast: &mut AstModule,
    bid: BlockId,
    mod_aliases: &BTreeMap<SymId, BTreeMap<SymId, SymId>>,
    locals: &BTreeSet<SymId>,
) {
    let Some(stmts) = ast.block(bid).map(|b| b.stmts.clone()) else {
        return;
    };
    for sid in stmts {
        rewrite_stmt_aliases(ast, sid, mod_aliases, locals);
    }
}

fn rewrite_stmt_aliases(
    ast: &mut AstModule,
    sid: StmtId,
    mod_aliases: &BTreeMap<SymId, BTreeMap<SymId, SymId>>,
    locals: &BTreeSet<SymId>,
) {
    let Some(stmt) = ast.stmt(sid).cloned() else {
        return;
    };
    match stmt {
        Stmt::Val { init, .. } | Stmt::Var { init, .. } => {
            rewrite_expr_aliases(ast, init, mod_aliases, locals);
        }
        Stmt::Assign { target, value, .. } => {
            rewrite_expr_aliases(ast, target, mod_aliases, locals);
            rewrite_expr_aliases(ast, value, mod_aliases, locals);
        }
        Stmt::Expr(e) | Stmt::Trap(e) => {
            rewrite_expr_aliases(ast, e, mod_aliases, locals);
        }
        Stmt::Ret(Some(e)) => {
            rewrite_expr_aliases(ast, e, mod_aliases, locals);
        }
        Stmt::Ret(None) | Stmt::Break | Stmt::Continue => {}
        Stmt::If {
            cond,
            then_blk,
            else_branch,
        } => {
            rewrite_expr_aliases(ast, cond, mod_aliases, locals);
            rewrite_block_aliases(ast, then_blk, mod_aliases, locals);
            match else_branch {
                Some(ElseBranch::If(s)) => rewrite_stmt_aliases(ast, s, mod_aliases, locals),
                Some(ElseBranch::Block(b)) => rewrite_block_aliases(ast, b, mod_aliases, locals),
                None => {}
            }
        }
        Stmt::Rep { kind, body } => {
            match kind {
                RepKind::Cond(c) => rewrite_expr_aliases(ast, c, mod_aliases, locals),
                RepKind::ForIn { iter, .. } => rewrite_expr_aliases(ast, iter, mod_aliases, locals),
                RepKind::Forever => {}
            }
            rewrite_block_aliases(ast, body, mod_aliases, locals);
        }
        Stmt::Cmp { scrutinee, arms } => {
            rewrite_expr_aliases(ast, scrutinee, mod_aliases, locals);
            for arm in arms {
                match arm.body {
                    CmpArmBody::Block(b) => rewrite_block_aliases(ast, b, mod_aliases, locals),
                    CmpArmBody::Expr(e) => rewrite_expr_aliases(ast, e, mod_aliases, locals),
                }
            }
        }
        Stmt::AtRet(AtRetBody::Expr(e)) => {
            rewrite_expr_aliases(ast, e, mod_aliases, locals);
        }
        Stmt::AtRet(AtRetBody::Block(b)) | Stmt::Raw(b) => {
            rewrite_block_aliases(ast, b, mod_aliases, locals);
        }
        Stmt::Zone { body, .. } => {
            rewrite_block_aliases(ast, body, mod_aliases, locals);
        }
    }
}

fn rewrite_expr_aliases(
    ast: &mut AstModule,
    eid: ExprId,
    mod_aliases: &BTreeMap<SymId, BTreeMap<SymId, SymId>>,
    locals: &BTreeSet<SymId>,
) {
    let Some(expr) = ast.expr(eid).cloned() else {
        return;
    };
    match expr {
        Expr::Field { base, field } => {
            if let Some(Expr::Ident(alias_sym)) = ast.expr(base) {
                if !locals.contains(alias_sym) {
                    if let Some(member_map) = mod_aliases.get(alias_sym) {
                        if let Some(&mangled) = member_map.get(&field) {
                            if let Some(slot) = ast.exprs.get_mut(eid.index()) {
                                *slot = Expr::Ident(mangled);
                            }
                            return;
                        }
                    }
                }
            }
            rewrite_expr_aliases(ast, base, mod_aliases, locals);
        }
        Expr::Unary { operand, .. } | Expr::LdVol(operand) => {
            rewrite_expr_aliases(ast, operand, mod_aliases, locals);
        }
        Expr::Binary { lhs, rhs, .. } => {
            rewrite_expr_aliases(ast, lhs, mod_aliases, locals);
            rewrite_expr_aliases(ast, rhs, mod_aliases, locals);
        }
        Expr::Call { callee, args } => {
            rewrite_expr_aliases(ast, callee, mod_aliases, locals);
            for a in args {
                rewrite_expr_aliases(ast, a, mod_aliases, locals);
            }
        }
        Expr::Index { base, index } => {
            rewrite_expr_aliases(ast, base, mod_aliases, locals);
            rewrite_expr_aliases(ast, index, mod_aliases, locals);
        }
        Expr::Slice { base, start, end } => {
            rewrite_expr_aliases(ast, base, mod_aliases, locals);
            rewrite_expr_aliases(ast, start, mod_aliases, locals);
            rewrite_expr_aliases(ast, end, mod_aliases, locals);
        }
        Expr::StructLit { fields, .. } => {
            for (_, v, _) in fields {
                rewrite_expr_aliases(ast, v, mod_aliases, locals);
            }
        }
        Expr::ArrayLit(elems) => {
            for e in elems {
                rewrite_expr_aliases(ast, e, mod_aliases, locals);
            }
        }
        Expr::Catch { expr, handler, .. } => {
            rewrite_expr_aliases(ast, expr, mod_aliases, locals);
            rewrite_block_aliases(ast, handler, mod_aliases, locals);
        }
        Expr::CmpExpr { scrutinee, arms } => {
            rewrite_expr_aliases(ast, scrutinee, mod_aliases, locals);
            for arm in arms {
                match arm.body {
                    CmpArmBody::Block(b) => rewrite_block_aliases(ast, b, mod_aliases, locals),
                    CmpArmBody::Expr(e) => rewrite_expr_aliases(ast, e, mod_aliases, locals),
                }
            }
        }
        Expr::StVol { ptr, val } => {
            rewrite_expr_aliases(ast, ptr, mod_aliases, locals);
            rewrite_expr_aliases(ast, val, mod_aliases, locals);
        }
        Expr::IntLit(_)
        | Expr::FloatLit(_)
        | Expr::BoolLit(_)
        | Expr::CharLit(_)
        | Expr::StrLit(_)
        | Expr::Zero
        | Expr::Ident(_)
        | Expr::SizeOf(_)
        | Expr::AlignOf(_) => {}
    }
}
