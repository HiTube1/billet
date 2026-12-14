use billet_span::{SourceMap, Span};
use std::fmt::Write as _;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Severity {
    Error,
    Warning,
    Note,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub severity: Severity,
    pub span: Span,
    pub message: String,
    pub note: Option<String>,
}

impl Diagnostic {
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn error(code: &'static str, span: Span, message: impl Into<String>) -> Self {
        Self {
            code,
            severity: Severity::Error,
            span,
            message: message.into(),
            note: None,
        }
    }

    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn warning(code: &'static str, span: Span, message: impl Into<String>) -> Self {
        Self {
            code,
            severity: Severity::Warning,
            span,
            message: message.into(),
            note: None,
        }
    }

    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }
}

#[derive(Default, Clone, Debug)]
pub struct DiagBag {
    items: Vec<Diagnostic>,
}

impl DiagBag {
    #[must_use]
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    #[cold]
    #[inline(never)]
    pub fn push(&mut self, diag: Diagnostic) {
        self.items.push(diag);
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.items.iter().any(|d| d.severity == Severity::Error)
    }

    #[must_use]
    pub fn items(&self) -> &[Diagnostic] {
        &self.items
    }

    pub fn extend(&mut self, other: DiagBag) {
        self.items.extend(other.items);
    }

    #[must_use]
    pub fn render(&self, sources: &SourceMap) -> String {
        let mut out = String::new();
        for diag in &self.items {
            let sev = match diag.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
                Severity::Note => "note",
            };
            if let Some(file) = sources.get(diag.span.file) {
                let (line, col) = file.line_col(diag.span.start);
                let _ = writeln!(
                    out,
                    "{}:{}:{}: {}[{}]: {}",
                    file.name, line, col, sev, diag.code, diag.message
                );
                let line_text = String::from_utf8_lossy(file.line_bytes(line));
                let _ = writeln!(out, "  | {line_text}");
                let indent = usize::try_from(col.saturating_sub(1)).unwrap_or(0);
                let width =
                    usize::try_from(diag.span.end.saturating_sub(diag.span.start).clamp(1, 64))
                        .unwrap_or(1);
                let _ = writeln!(out, "  | {}{}", " ".repeat(indent), "^".repeat(width));
            } else {
                let _ = writeln!(out, "{}[{}]: {}", sev, diag.code, diag.message);
            }
            if let Some(note) = &diag.note {
                let _ = writeln!(out, "  = note: {note}");
            }
        }
        out
    }
}
