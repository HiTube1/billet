use crate::Parser;
use billet_ast::{BinaryOp, Expr, ExprId, UnaryOp};
use billet_lexer::TokenKind;

pub(crate) fn infix_bp(kind: TokenKind) -> Option<(u8, u8, BinaryOp)> {
    match kind {
        TokenKind::OrOr => Some((1, 2, BinaryOp::Or)),
        TokenKind::AndAnd => Some((3, 4, BinaryOp::And)),
        TokenKind::EqEq => Some((5, 6, BinaryOp::Eq)),
        TokenKind::BangEq => Some((5, 6, BinaryOp::Ne)),
        TokenKind::Lt => Some((5, 6, BinaryOp::Lt)),
        TokenKind::LtEq => Some((5, 6, BinaryOp::Le)),
        TokenKind::Gt => Some((5, 6, BinaryOp::Gt)),
        TokenKind::GtEq => Some((5, 6, BinaryOp::Ge)),
        TokenKind::Pipe => Some((7, 8, BinaryOp::BitOr)),
        TokenKind::Caret => Some((9, 10, BinaryOp::BitXor)),
        TokenKind::Amp => Some((11, 12, BinaryOp::BitAnd)),
        TokenKind::Shl => Some((13, 14, BinaryOp::Shl)),
        TokenKind::Shr => Some((13, 14, BinaryOp::Shr)),
        TokenKind::Plus => Some((15, 16, BinaryOp::Add)),
        TokenKind::Minus => Some((15, 16, BinaryOp::Sub)),
        TokenKind::Star => Some((17, 18, BinaryOp::Mul)),
        TokenKind::Slash => Some((17, 18, BinaryOp::Div)),
        TokenKind::Percent => Some((17, 18, BinaryOp::Rem)),
        _ => None,
    }
}

const PREFIX_BP: u8 = 21;
const POSTFIX_BP: u8 = 23;

impl<'a> Parser<'a> {
    pub(crate) fn parse_expr(&mut self, min_bp: u8, allow_struct_lit: bool) -> Option<ExprId> {
        self.with_depth(|p| p.parse_expr_inner(min_bp, allow_struct_lit))
    }

    fn parse_expr_inner(&mut self, min_bp: u8, allow_struct_lit: bool) -> Option<ExprId> {
        let mut lhs = self.parse_prefix(allow_struct_lit)?;

        loop {
            // Optional-semicolon continuation: `catch` may appear on the next line.
            if self.cur_kind() == TokenKind::Newline && self.peek_non_nl().kind == TokenKind::Catch
            {
                self.skip_newlines();
            }

            // Postfix operators (l_bp = 23)
            if POSTFIX_BP >= min_bp {
                match self.cur_kind() {
                    TokenKind::LParen => {
                        self.wrap_subtree()?;
                        lhs = self.parse_call(lhs)?;
                        continue;
                    }
                    TokenKind::LBracket => {
                        self.wrap_subtree()?;
                        lhs = self.parse_index(lhs)?;
                        continue;
                    }
                    TokenKind::Dot => {
                        self.bump();
                        self.skip_newlines();
                        self.wrap_subtree()?;
                        let (field, fspan) =
                            if matches!(self.cur_kind(), TokenKind::Zero | TokenKind::Cmp) {
                                let tok = self.bump();
                                let Some(sym) = self.stream.sym(tok) else {
                                    self.error(
                                        "E0101",
                                        self.stream.span_of(tok),
                                        "expected field or variant name after `.`",
                                    );
                                    return None;
                                };
                                (sym, self.stream.span_of(tok))
                            } else {
                                self.expect_ident("expected field or variant name after `.`")?
                            };
                        let span = self.ast.expr_span(lhs).unwrap_or(fspan).merge(fspan);
                        lhs = self
                            .ast
                            .alloc_expr(Expr::Field { base: lhs, field }, span)?;
                        continue;
                    }
                    TokenKind::Catch => {
                        self.bump();
                        self.wrap_subtree()?;
                        let (err_binding, _) =
                            self.expect_ident("expected error binding identifier after `catch`")?;
                        self.skip_newlines();
                        let handler = self.parse_block()?;
                        let hspan = self.ast.block_span(handler).unwrap_or(self.cur_span());
                        let span = self.ast.expr_span(lhs).unwrap_or(hspan).merge(hspan);
                        lhs = self.ast.alloc_expr(
                            Expr::Catch {
                                expr: lhs,
                                err_binding,
                                handler,
                            },
                            span,
                        )?;
                        continue;
                    }
                    _ => {}
                }
            }

            // Binary infix operators
            let Some((l_bp, r_bp, op)) = infix_bp(self.cur_kind()) else {
                break;
            };
            if l_bp < min_bp {
                break;
            }
            self.bump();
            self.skip_newlines();
            self.wrap_subtree()?;
            let rhs = self.parse_expr(r_bp, allow_struct_lit)?;
            let lspan = self.ast.expr_span(lhs).unwrap_or(self.cur_span());
            let rspan = self.ast.expr_span(rhs).unwrap_or(lspan);
            lhs = self
                .ast
                .alloc_expr(Expr::Binary { op, lhs, rhs }, lspan.merge(rspan))?;
        }

        Some(lhs)
    }

    fn parse_prefix(&mut self, allow_struct_lit: bool) -> Option<ExprId> {
        let tok = self.cur();
        let span = self.stream.span_of(tok);
        match tok.kind {
            TokenKind::IntLit => {
                self.bump();
                let v = self.stream.int_value(tok).unwrap_or(0);
                self.ast.alloc_expr(Expr::IntLit(v), span)
            }
            TokenKind::FloatLit => {
                self.bump();
                let v = self.stream.float_value(tok).unwrap_or(0.0);
                self.ast.alloc_expr(Expr::FloatLit(v), span)
            }
            TokenKind::True => {
                self.bump();
                self.ast.alloc_expr(Expr::BoolLit(true), span)
            }
            TokenKind::False => {
                self.bump();
                self.ast.alloc_expr(Expr::BoolLit(false), span)
            }
            TokenKind::CharLit => {
                self.bump();
                let ch = u8::try_from(tok.payload & 0xFF).unwrap_or(0);
                self.ast.alloc_expr(Expr::CharLit(ch), span)
            }
            TokenKind::StrLit => {
                self.bump();
                let bytes = self.stream.str_bytes(tok).unwrap_or(&[]).to_vec();
                self.ast.alloc_expr(Expr::StrLit(bytes), span)
            }
            TokenKind::Zero => {
                self.bump();
                self.ast.alloc_expr(Expr::Zero, span)
            }
            TokenKind::Ident => {
                self.bump();
                let sym = self.stream.sym(tok)?;
                if allow_struct_lit && self.cur_kind() == TokenKind::LBrace {
                    self.parse_struct_lit(sym, span)
                } else {
                    self.ast.alloc_expr(Expr::Ident(sym), span)
                }
            }
            TokenKind::LParen => {
                self.bump();
                self.skip_newlines();
                let inner = self.parse_expr(0, true)?;
                self.skip_newlines();
                self.expect(
                    TokenKind::RParen,
                    "expected `)` after parenthesized expression",
                )?;
                Some(inner)
            }
            TokenKind::LBracket => {
                self.bump();
                let mut elems = Vec::new();
                loop {
                    self.skip_newlines();
                    if self.cur_kind() == TokenKind::RBracket || self.cur_kind() == TokenKind::Eof {
                        break;
                    }
                    let elem = self.parse_expr(0, true)?;
                    elems.push(elem);
                    self.skip_newlines();
                    if !self.eat(TokenKind::Comma) {
                        break;
                    }
                }
                let close = self.expect(TokenKind::RBracket, "expected `]` after array literal")?;
                self.ast.alloc_expr(
                    Expr::ArrayLit(elems),
                    span.merge(self.stream.span_of(close)),
                )
            }
            TokenKind::Minus => {
                self.bump();
                let operand = self.parse_expr(PREFIX_BP, allow_struct_lit)?;
                let end = self.ast.expr_span(operand).unwrap_or(span);
                self.ast.alloc_expr(
                    Expr::Unary {
                        op: UnaryOp::Neg,
                        operand,
                    },
                    span.merge(end),
                )
            }
            TokenKind::Bang => {
                self.bump();
                let operand = self.parse_expr(PREFIX_BP, allow_struct_lit)?;
                let end = self.ast.expr_span(operand).unwrap_or(span);
                self.ast.alloc_expr(
                    Expr::Unary {
                        op: UnaryOp::Not,
                        operand,
                    },
                    span.merge(end),
                )
            }
            TokenKind::Tilde => {
                self.bump();
                let operand = self.parse_expr(PREFIX_BP, allow_struct_lit)?;
                let end = self.ast.expr_span(operand).unwrap_or(span);
                self.ast.alloc_expr(
                    Expr::Unary {
                        op: UnaryOp::BitNot,
                        operand,
                    },
                    span.merge(end),
                )
            }
            TokenKind::Amp => {
                self.bump();
                let operand = self.parse_expr(PREFIX_BP, allow_struct_lit)?;
                let end = self.ast.expr_span(operand).unwrap_or(span);
                self.ast.alloc_expr(
                    Expr::Unary {
                        op: UnaryOp::AddrOf,
                        operand,
                    },
                    span.merge(end),
                )
            }
            TokenKind::Star => {
                self.bump();
                let operand = self.parse_expr(PREFIX_BP, allow_struct_lit)?;
                let end = self.ast.expr_span(operand).unwrap_or(span);
                self.ast.alloc_expr(
                    Expr::Unary {
                        op: UnaryOp::Deref,
                        operand,
                    },
                    span.merge(end),
                )
            }
            TokenKind::LdVol => {
                self.bump();
                self.expect(TokenKind::LParen, "expected `(` after `ld.vol`")?;
                self.skip_newlines();
                let ptr = self.parse_expr(0, true)?;
                self.skip_newlines();
                let close =
                    self.expect(TokenKind::RParen, "expected `)` after `ld.vol` argument")?;
                self.ast
                    .alloc_expr(Expr::LdVol(ptr), span.merge(self.stream.span_of(close)))
            }
            TokenKind::StVol => {
                self.bump();
                self.expect(TokenKind::LParen, "expected `(` after `st.vol`")?;
                self.skip_newlines();
                let ptr = self.parse_expr(0, true)?;
                self.skip_newlines();
                self.expect(TokenKind::Comma, "expected `,` between `st.vol` arguments")?;
                self.skip_newlines();
                let val = self.parse_expr(0, true)?;
                self.skip_newlines();
                let close =
                    self.expect(TokenKind::RParen, "expected `)` after `st.vol` arguments")?;
                self.ast.alloc_expr(
                    Expr::StVol { ptr, val },
                    span.merge(self.stream.span_of(close)),
                )
            }
            TokenKind::At => {
                self.bump();
                let (name, _) = self.expect_ident("expected intrinsic name after `@`")?;
                let text = self.interner.resolve(name);
                self.expect(TokenKind::LParen, "expected `(` after `@intrinsic`")?;
                let ty = self.parse_type()?;
                let close = self.expect(TokenKind::RParen, "expected `)` after type argument")?;
                let full_span = span.merge(self.stream.span_of(close));
                match text {
                    "size_of" => self.ast.alloc_expr(Expr::SizeOf(ty), full_span),
                    "align_of" => self.ast.alloc_expr(Expr::AlignOf(ty), full_span),
                    _ => {
                        self.error(
                            "E0115",
                            full_span,
                            format!("unknown compile-time intrinsic `@{text}`"),
                        );
                        None
                    }
                }
            }
            TokenKind::Cmp => {
                let (scrutinee, arms, full_span) = self.parse_cmp_parts()?;
                self.ast
                    .alloc_expr(Expr::CmpExpr { scrutinee, arms }, full_span)
            }
            _ => {
                self.error("E0111", span, "expected expression");
                None
            }
        }
    }

    fn parse_struct_lit(
        &mut self,
        name: billet_span::SymId,
        start: billet_span::Span,
    ) -> Option<ExprId> {
        self.expect(TokenKind::LBrace, "expected `{` in struct literal")?;
        let mut fields = Vec::new();
        loop {
            self.skip_stmt_seps();
            if self.cur_kind() == TokenKind::RBrace || self.cur_kind() == TokenKind::Eof {
                break;
            }
            let (fname, fstart) = self.expect_ident("expected field name in struct literal")?;
            self.expect(
                TokenKind::Colon,
                "expected `:` after field name in struct literal",
            )?;
            self.skip_newlines();
            let val = self.parse_expr(0, true)?;
            let fend = self.ast.expr_span(val).unwrap_or(fstart);
            fields.push((fname, val, fstart.merge(fend)));
            let _ = self.eat(TokenKind::Comma);
        }
        let close = self.expect(TokenKind::RBrace, "expected `}` to close struct literal")?;
        self.ast.alloc_expr(
            Expr::StructLit { name, fields },
            start.merge(self.stream.span_of(close)),
        )
    }

    fn parse_call(&mut self, callee: ExprId) -> Option<ExprId> {
        let start = self.ast.expr_span(callee).unwrap_or(self.cur_span());
        self.expect(TokenKind::LParen, "expected `(`")?;
        let mut args = Vec::new();
        loop {
            self.skip_newlines();
            if self.cur_kind() == TokenKind::RParen || self.cur_kind() == TokenKind::Eof {
                break;
            }
            let arg = self.parse_expr(0, true)?;
            args.push(arg);
            self.skip_newlines();
            if !self.eat(TokenKind::Comma) {
                break;
            }
        }
        let close = self.expect(TokenKind::RParen, "expected `)` after call arguments")?;
        self.ast.alloc_expr(
            Expr::Call { callee, args },
            start.merge(self.stream.span_of(close)),
        )
    }

    fn parse_index(&mut self, base: ExprId) -> Option<ExprId> {
        let start = self.ast.expr_span(base).unwrap_or(self.cur_span());
        self.expect(TokenKind::LBracket, "expected `[`")?;
        self.skip_newlines();
        let first = self.parse_expr(0, true)?;
        self.skip_newlines();
        if self.eat(TokenKind::DotDot) {
            self.skip_newlines();
            let end = self.parse_expr(0, true)?;
            self.skip_newlines();
            let close = self.expect(TokenKind::RBracket, "expected `]` after slice range")?;
            self.ast.alloc_expr(
                Expr::Slice {
                    base,
                    start: first,
                    end,
                },
                start.merge(self.stream.span_of(close)),
            )
        } else {
            let close = self.expect(TokenKind::RBracket, "expected `]` after index")?;
            self.ast.alloc_expr(
                Expr::Index { base, index: first },
                start.merge(self.stream.span_of(close)),
            )
        }
    }
}
