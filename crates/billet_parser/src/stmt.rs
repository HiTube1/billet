use crate::Parser;
use billet_ast::{
    AssignOp, AtRetBody, Block, BlockId, CmpArm, CmpArmBody, ElseBranch, ExprId, Pattern, RepKind,
    Stmt, StmtId,
};
use billet_lexer::TokenKind;
use billet_span::Span;

impl<'a> Parser<'a> {
    pub(crate) fn parse_block(&mut self) -> Option<BlockId> {
        self.with_depth(|p| p.parse_block_inner())
    }

    fn parse_block_inner(&mut self) -> Option<BlockId> {
        let open = self.expect(TokenKind::LBrace, "expected `{` to start block")?;
        let start = self.stream.span_of(open);
        let mut stmts = Vec::new();
        loop {
            self.skip_stmt_seps();
            if self.cur_kind() == TokenKind::RBrace || self.cur_kind() == TokenKind::Eof {
                break;
            }
            if let Some(stmt) = self.parse_stmt() {
                stmts.push(stmt);
            } else {
                self.recover_stmt();
            }
        }
        let close = self.expect(TokenKind::RBrace, "expected `}` to close block")?;
        let end = self.stream.span_of(close);
        self.ast.alloc_block(Block { stmts }, start.merge(end))
    }

    fn recover_stmt(&mut self) {
        while !matches!(
            self.cur_kind(),
            TokenKind::Eof | TokenKind::Newline | TokenKind::Semi | TokenKind::RBrace
        ) {
            self.bump();
        }
        if matches!(self.cur_kind(), TokenKind::Newline | TokenKind::Semi) {
            self.bump();
        }
    }

    pub(crate) fn parse_stmt(&mut self) -> Option<StmtId> {
        self.with_depth(|p| p.parse_stmt_inner())
    }

    fn parse_stmt_inner(&mut self) -> Option<StmtId> {
        match self.cur_kind() {
            TokenKind::Val => self.parse_binding(false),
            TokenKind::Var => self.parse_binding(true),
            TokenKind::If => self.parse_if(),
            TokenKind::Rep => self.parse_rep(),
            TokenKind::Cmp => {
                let (scrutinee, arms, span) = self.parse_cmp_parts()?;
                self.ast.alloc_stmt(Stmt::Cmp { scrutinee, arms }, span)
            }
            TokenKind::Ret => self.parse_ret(),
            TokenKind::AtRet => self.parse_at_ret(),
            TokenKind::Trap => self.parse_trap(),
            TokenKind::Zone => self.parse_zone(),
            TokenKind::Raw => self.parse_raw_block(),
            TokenKind::Break => {
                let tok = self.bump();
                self.ast.alloc_stmt(Stmt::Break, self.stream.span_of(tok))
            }
            TokenKind::Continue => {
                let tok = self.bump();
                self.ast
                    .alloc_stmt(Stmt::Continue, self.stream.span_of(tok))
            }
            _ => self.parse_expr_or_assign_stmt(),
        }
    }

    fn parse_binding(&mut self, is_var: bool) -> Option<StmtId> {
        let start = self.cur_span();
        self.bump(); // `val` or `var`
        let (name, _) = self.expect_ident("expected variable name")?;
        let ty = if self.eat(TokenKind::Colon) {
            Some(self.parse_type()?)
        } else {
            None
        };
        self.expect(TokenKind::Eq, "expected `=` in variable binding")?;
        self.skip_newlines();
        let init = self.parse_expr(0, true)?;
        let end = self.ast.expr_span(init).unwrap_or(start);
        let stmt = if is_var {
            Stmt::Var { name, ty, init }
        } else {
            Stmt::Val { name, ty, init }
        };
        self.ast.alloc_stmt(stmt, start.merge(end))
    }

    fn parse_if(&mut self) -> Option<StmtId> {
        let start = self.cur_span();
        self.expect(TokenKind::If, "expected `if`")?;
        let cond = self.parse_expr(0, false)?;
        self.skip_newlines();
        let then_blk = self.parse_block()?;
        let mut end = self.ast.block_span(then_blk).unwrap_or(start);

        let else_branch = if self.peek_non_nl().kind == TokenKind::Else {
            self.skip_newlines();
            self.bump(); // `else`
            self.skip_newlines();
            if self.cur_kind() == TokenKind::If {
                let nested = self.parse_stmt()?;
                end = self.ast.stmt_span(nested).unwrap_or(end);
                Some(ElseBranch::If(nested))
            } else {
                let blk = self.parse_block()?;
                end = self.ast.block_span(blk).unwrap_or(end);
                Some(ElseBranch::Block(blk))
            }
        } else {
            None
        };

        self.ast.alloc_stmt(
            Stmt::If {
                cond,
                then_blk,
                else_branch,
            },
            start.merge(end),
        )
    }

    fn parse_rep(&mut self) -> Option<StmtId> {
        let start = self.cur_span();
        self.expect(TokenKind::Rep, "expected `rep`")?;
        let kind = if self.cur_kind() == TokenKind::LBrace {
            RepKind::Forever
        } else if self.cur_kind() == TokenKind::Ident && self.peek_at(1).kind == TokenKind::In {
            let (binding, _) = self.expect_ident("expected loop binding")?;
            self.bump(); // `in`
            let iter = self.parse_expr(0, false)?;
            RepKind::ForIn { binding, iter }
        } else {
            let cond = self.parse_expr(0, false)?;
            RepKind::Cond(cond)
        };
        self.skip_newlines();
        let body = self.parse_block()?;
        let end = self.ast.block_span(body).unwrap_or(start);
        self.ast
            .alloc_stmt(Stmt::Rep { kind, body }, start.merge(end))
    }

    pub(crate) fn parse_cmp_parts(&mut self) -> Option<(ExprId, Vec<CmpArm>, Span)> {
        let start = self.cur_span();
        self.expect(TokenKind::Cmp, "expected `cmp`")?;
        let scrutinee = self.parse_expr(0, false)?;
        self.skip_newlines();
        self.expect(TokenKind::LBrace, "expected `{` after `cmp` scrutinee")?;
        let mut arms = Vec::new();
        loop {
            self.skip_stmt_seps();
            if self.cur_kind() == TokenKind::RBrace || self.cur_kind() == TokenKind::Eof {
                break;
            }
            let pat = self.parse_pattern()?;
            let pat_span = pattern_span(&pat);
            self.expect(TokenKind::Colon, "expected `:` after `cmp` pattern")?;
            self.skip_newlines();
            let (body, end) = if self.cur_kind() == TokenKind::LBrace {
                let blk = self.parse_block()?;
                let bspan = self.ast.block_span(blk).unwrap_or(pat_span);
                (CmpArmBody::Block(blk), bspan)
            } else {
                let expr = self.parse_expr(0, true)?;
                let espan = self.ast.expr_span(expr).unwrap_or(pat_span);
                (CmpArmBody::Expr(expr), espan)
            };
            let _ = self.eat(TokenKind::Comma);
            arms.push(CmpArm {
                pattern: pat,
                body,
                span: pat_span.merge(end),
            });
        }
        let close = self.expect(TokenKind::RBrace, "expected `}` to close `cmp`")?;
        Some((scrutinee, arms, start.merge(self.stream.span_of(close))))
    }

    fn parse_pattern(&mut self) -> Option<Pattern> {
        let tok = self.cur();
        let span = self.stream.span_of(tok);
        match tok.kind {
            TokenKind::Underscore => {
                self.bump();
                Some(Pattern::Wildcard(span))
            }
            TokenKind::IntLit => {
                self.bump();
                let v = self.stream.int_value(tok).unwrap_or(0);
                Some(Pattern::IntLit(i128::from(v), span))
            }
            TokenKind::Minus => {
                self.bump();
                let num_tok = self.cur();
                if num_tok.kind != TokenKind::IntLit {
                    self.error(
                        "E0112",
                        span,
                        "expected integer literal after `-` in `cmp` pattern",
                    );
                    return None;
                }
                self.bump();
                let num_span = self.stream.span_of(num_tok);
                let v = self.stream.int_value(num_tok).unwrap_or(0);
                Some(Pattern::IntLit(-i128::from(v), span.merge(num_span)))
            }
            TokenKind::True => {
                self.bump();
                Some(Pattern::BoolLit(true, span))
            }
            TokenKind::False => {
                self.bump();
                Some(Pattern::BoolLit(false, span))
            }
            TokenKind::CharLit => {
                self.bump();
                let ch = u8::try_from(tok.payload & 0xFF).unwrap_or(0);
                Some(Pattern::CharLit(ch, span))
            }
            TokenKind::Ident => {
                let (flag_name, fspan) = self.expect_ident("expected flag name in pattern")?;
                self.expect(TokenKind::Dot, "expected `.` in flag variant pattern")?;
                let (variant, vspan) = self.expect_ident("expected variant name after `.`")?;
                Some(Pattern::FlagVariant {
                    flag_name,
                    variant,
                    span: fspan.merge(vspan),
                })
            }
            _ => {
                self.error("E0112", span, "expected `cmp` pattern");
                None
            }
        }
    }

    fn parse_ret(&mut self) -> Option<StmtId> {
        let tok = self.bump();
        let start = self.stream.span_of(tok);
        if matches!(
            self.cur_kind(),
            TokenKind::Newline | TokenKind::Semi | TokenKind::RBrace | TokenKind::Eof
        ) {
            self.ast.alloc_stmt(Stmt::Ret(None), start)
        } else {
            let expr = self.parse_expr(0, true)?;
            let end = self.ast.expr_span(expr).unwrap_or(start);
            self.ast.alloc_stmt(Stmt::Ret(Some(expr)), start.merge(end))
        }
    }

    fn parse_at_ret(&mut self) -> Option<StmtId> {
        let start = self.cur_span();
        self.bump(); // `at_ret`
        let (body, end) = if self.cur_kind() == TokenKind::LBrace {
            let blk = self.parse_block()?;
            let bspan = self.ast.block_span(blk).unwrap_or(start);
            (AtRetBody::Block(blk), bspan)
        } else {
            let expr = self.parse_expr(0, true)?;
            let espan = self.ast.expr_span(expr).unwrap_or(start);
            (AtRetBody::Expr(expr), espan)
        };
        self.ast.alloc_stmt(Stmt::AtRet(body), start.merge(end))
    }

    fn parse_trap(&mut self) -> Option<StmtId> {
        let start = self.cur_span();
        self.bump(); // `trap`
        let expr = self.parse_expr(0, true)?;
        let end = self.ast.expr_span(expr).unwrap_or(start);
        self.ast.alloc_stmt(Stmt::Trap(expr), start.merge(end))
    }

    fn parse_zone(&mut self) -> Option<StmtId> {
        let start = self.cur_span();
        self.bump(); // `zone`
        let (name, _) = self.expect_ident("expected zone name")?;
        self.skip_newlines();
        let body = self.parse_block()?;
        let end = self.ast.block_span(body).unwrap_or(start);
        self.ast
            .alloc_stmt(Stmt::Zone { name, body }, start.merge(end))
    }

    fn parse_raw_block(&mut self) -> Option<StmtId> {
        let start = self.cur_span();
        self.bump(); // `raw`
        self.skip_newlines();
        let body = self.parse_block()?;
        let end = self.ast.block_span(body).unwrap_or(start);
        self.ast.alloc_stmt(Stmt::Raw(body), start.merge(end))
    }

    fn parse_expr_or_assign_stmt(&mut self) -> Option<StmtId> {
        let target = self.parse_expr(0, true)?;
        let start = self.ast.expr_span(target).unwrap_or(self.cur_span());
        if let Some(op) = assign_op(self.cur_kind()) {
            self.bump();
            self.skip_newlines();
            let value = self.parse_expr(0, true)?;
            let end = self.ast.expr_span(value).unwrap_or(start);
            self.ast
                .alloc_stmt(Stmt::Assign { target, op, value }, start.merge(end))
        } else {
            self.ast.alloc_stmt(Stmt::Expr(target), start)
        }
    }
}

fn assign_op(kind: TokenKind) -> Option<AssignOp> {
    match kind {
        TokenKind::Eq => Some(AssignOp::Assign),
        TokenKind::PlusEq => Some(AssignOp::AddAssign),
        TokenKind::MinusEq => Some(AssignOp::SubAssign),
        TokenKind::StarEq => Some(AssignOp::MulAssign),
        TokenKind::SlashEq => Some(AssignOp::DivAssign),
        TokenKind::PercentEq => Some(AssignOp::RemAssign),
        TokenKind::AmpEq => Some(AssignOp::BitAndAssign),
        TokenKind::PipeEq => Some(AssignOp::BitOrAssign),
        TokenKind::CaretEq => Some(AssignOp::BitXorAssign),
        TokenKind::ShlEq => Some(AssignOp::ShlAssign),
        TokenKind::ShrEq => Some(AssignOp::ShrAssign),
        _ => None,
    }
}

const fn pattern_span(p: &Pattern) -> Span {
    match *p {
        Pattern::Wildcard(s)
        | Pattern::IntLit(_, s)
        | Pattern::BoolLit(_, s)
        | Pattern::CharLit(_, s)
        | Pattern::FlagVariant { span: s, .. } => s,
    }
}
