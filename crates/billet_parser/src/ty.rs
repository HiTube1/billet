use crate::Parser;
use billet_ast::{TypeId, TypeNode};
use billet_lexer::TokenKind;

impl<'a> Parser<'a> {
    pub(crate) fn parse_type(&mut self) -> Option<TypeId> {
        self.with_depth(|p| p.parse_type_inner())
    }

    fn parse_type_inner(&mut self) -> Option<TypeId> {
        let (name, mut span) = self.expect_ident("expected type name")?;
        let mut ty = self.ast.alloc_type(TypeNode::Named(name), span)?;

        // Postfix modifiers: `*`, `[N]`, `[]`, `?`, `!E`
        loop {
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
                        ty = self.ast.alloc_type(TypeNode::Slice(ty), span)?;
                    } else if self.cur_kind() == TokenKind::IntLit {
                        let len_tok = self.bump();
                        let len = self.stream.int_value(len_tok).unwrap_or(0);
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
                    let tok = self.bump();
                    span = span.merge(self.stream.span_of(tok));
                    ty = self.ast.alloc_type(TypeNode::Optional(ty), span)?;
                }
                TokenKind::Bang => {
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
        Some(ty)
    }
}
