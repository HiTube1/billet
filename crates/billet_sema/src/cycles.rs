use crate::ty::{align_up, DataId, FieldLayout, Ty, TyId};
use crate::{Sema, VisitState};
use billet_span::{Span, SymId};
use std::collections::HashSet;

impl<'a> Sema<'a> {
    pub(super) fn resolve_data_fields_and_check_cycles(&mut self) {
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
                self.require_value_type(fty, f.span, "data struct field");
                self.collect_value_data_deps(fty, did, &mut deps);
                list.push((f.name, fty, f.span));
            }
            raw_fields.push(list);
        }

        // 3-color DFS cycle detection (marks ALL nodes in any detected cycle)
        let mut state = vec![VisitState::Unvisited; self.types.datas.len()];
        let mut cyclic = vec![false; self.types.datas.len()];
        let mut stack = Vec::new();
        for i in 0..self.types.datas.len() {
            if state.get(i).copied() == Some(VisitState::Unvisited) {
                stack.clear();
                if let Err(cycle_idx) =
                    Self::dfs_cycle(i, &deps, &mut state, &mut stack, &mut cyclic)
                {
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
                let total_size = match align_up(offset, max_align) {
                    Some(sz) if sz <= (1u64 << 30) => sz,
                    _ => {
                        self.error("E0203", d.span, "struct size overflow");
                        offset
                    }
                };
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
            | Ty::Slice { .. }
            | Ty::Error
            | Ty::Void
            | Ty::Bool
            | Ty::Int(_)
            | Ty::Float(_)
            | Ty::Flag(_) => {}
        }
    }

    fn dfs_cycle(
        idx: usize,
        deps: &[Vec<DataId>],
        state: &mut [VisitState],
        stack: &mut Vec<usize>,
        cyclic: &mut [bool],
    ) -> Result<(), usize> {
        match state.get(idx).copied() {
            Some(VisitState::Visited) => return Ok(()),
            Some(VisitState::Visiting) => {
                if let Some(pos) = stack.iter().position(|&n| n == idx) {
                    for &node in stack.get(pos..).unwrap_or(&[]) {
                        if let Some(slot) = cyclic.get_mut(node) {
                            *slot = true;
                        }
                    }
                } else if let Some(slot) = cyclic.get_mut(idx) {
                    *slot = true;
                }
                return Err(idx);
            }
            _ => {}
        }
        if let Some(s) = state.get_mut(idx) {
            *s = VisitState::Visiting;
        }
        stack.push(idx);
        let mut first_err: Option<usize> = None;
        if let Some(children) = deps.get(idx) {
            for &child in children {
                if let Err(c) = Self::dfs_cycle(child.index(), deps, state, stack, cyclic) {
                    if first_err.is_none() {
                        first_err = Some(c);
                    }
                }
            }
        }
        let _ = stack.pop();
        if let Some(s) = state.get_mut(idx) {
            *s = VisitState::Visited;
        }
        if let Some(c) = first_err {
            Err(c)
        } else {
            Ok(())
        }
    }
}
