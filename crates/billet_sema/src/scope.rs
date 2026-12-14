use crate::ty::{LocalId, TyId};
use billet_span::SymId;
use std::collections::HashMap;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LocalBinding {
    pub id: LocalId,
    pub ty: TyId,
    pub is_mut: bool,
}

#[derive(Default, Debug)]
pub struct ScopeStack {
    scopes: Vec<HashMap<SymId, LocalBinding>>,
}

impl ScopeStack {
    #[must_use]
    pub fn new() -> Self {
        Self { scopes: Vec::new() }
    }

    pub fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    pub fn pop_scope(&mut self) {
        let _ = self.scopes.pop();
    }

    pub fn define(&mut self, name: SymId, binding: LocalBinding) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name, binding);
        }
    }

    #[must_use]
    pub fn lookup(&self, name: SymId) -> Option<LocalBinding> {
        self.scopes.iter().rev().find_map(|s| s.get(&name).copied())
    }
}
