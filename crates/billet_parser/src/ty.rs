use crate::Parser;
use billet_ast::{TypeId, TypeNode};
use billet_lexer::TokenKind;

impl<'a> Parser<'a> {
    pub(crate) fn parse_type(&mut self) -> Option<TypeId> {
        self.with_depth(|p| p.parse_type_inner())
    }

    fn parse_type_inner(&mut self) -> Option<TypeId> {
        let mut pending_mut = if self.cur_kind() == TokenKind::Mut {
            let tok = self.bump();
            Some(self.stream.span_of(tok))
        } else {
            None
        };
        let (name, name_span) = self.expect_ident("expected type name")?;
        let mut span = pending_mut.map_or(name_span, |ms| ms.merge(name_span));
        let mut ty = self.ast.alloc_type(TypeNode::Named(name), name_span)?;
        let mut height = 1;

        // Postfix modifiers: `*`, `[N]`, `[]`, `?`, `!E`
        loop {
            if matches!(
                self.cur_kind(),
                TokenKind::Star | TokenKind::LBracket | TokenKind::Question | TokenKind::Bang
            ) {
                if height >= billet_ast::MAX_TYPE_DEPTH {
                    self.error("E0204", self.cur_span(), "type nesting depth exceeded");
                    return None;
                }
                height += 1;
            }
            match self.cur_kind() {
                TokenKind::Star => {
                    let tok = self.bump();
                    span = span.merge(self.stream.span_of(tok));
                    ty = self.ast.alloc_type(TypeNode::Ptr(ty), span)?;
                }
                TokenKind::LBracket => {
                    self.bump();
                    if self.cur_kind() == TokenKind::RBracket {
                        let close = self.bump();
                        span = span.merge(self.stream.span_of(close));
                        // If another `[]` immediately follows (e.g. `mut byte[][]`), apply `mut`
                        // to the outer slice so `mut byte[][]` means a mutable slice of `byte[]`.
                        let next_is_slice = self.cur_kind() == TokenKind::LBracket
                            && self.peek_at(1).kind == TokenKind::RBracket;
                        let is_mut = if next_is_slice {
                            false
                        } else {
                            pending_mut.take().is_some()
                        };
                        ty = self
                            .ast
                            .alloc_type(TypeNode::Slice { elem: ty, is_mut }, span)?;
                    } else if self.cur_kind() == TokenKind::IntLit {
                        let len_tok = self.bump();
                        let Some(len) = self.stream.int_value(len_tok) else {
                            self.error(
                                "E0110",
                                self.stream.span_of(len_tok),
                                "invalid array length",
                            );
                            return None;
                        };
                        let close =
                            self.expect(TokenKind::RBracket, "expected `]` after array length")?;
                        span = span.merge(self.stream.span_of(close));
                        ty = self
                            .ast
                            .alloc_type(TypeNode::Array { elem: ty, len }, span)?;
                    } else {
                        self.error(
                            "E0110",
                            self.cur_span(),
                            "expected integer array length or `]` for slice type",
                        );
                        return None;
                    }
                }
                TokenKind::Question => {
                    if let Some(ms) = pending_mut.take() {
                        self.error(
                            "E0110",
                            ms,
                            "`mut` qualifier is only valid on slice types (`mut T[]`)",
                        );
                    }
                    let tok = self.bump();
                    span = span.merge(self.stream.span_of(tok));
                    ty = self.ast.alloc_type(TypeNode::Optional(ty), span)?;
                }
                TokenKind::Bang => {
                    if let Some(ms) = pending_mut.take() {
                        self.error(
                            "E0110",
                            ms,
                            "`mut` qualifier is only valid on slice types (`mut T[]`)",
                        );
                    }
                    self.bump();
                    let err_ty = self.parse_type()?;
                    let err_span = self.ast.type_span(err_ty).unwrap_or(span);
                    span = span.merge(err_span);
                    ty = self.ast.alloc_type(
                        TypeNode::ErrorUnion {
                            ok: ty,
                            err: err_ty,
                        },
                        span,
                    )?;
                }
                _ => break,
            }
        }
        if let Some(ms) = pending_mut {
            self.error(
                "E0110",
                ms,
                "`mut` qualifier is only valid on slice types (`mut T[]`)",
            );
        }
        Some(ty)
    }
}
