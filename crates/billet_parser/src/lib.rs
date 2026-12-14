mod expr;
mod stmt;
mod ty;

use billet_ast::{AstModule, DataDecl, FieldDecl, FlagDecl, FlagVariant, IncDecl, Param, ProcDecl};
use billet_diag::{DiagBag, Diagnostic};
use billet_lexer::{Token, TokenKind, TokenStream};
use billet_span::{Span, StringInterner, SymId};

pub const MAX_PARSE_DEPTH: usize = 256;

pub fn parse(tokens: &TokenStream, interner: &StringInterner, diags: &mut DiagBag) -> AstModule {
    let mut parser = Parser {
        stream: tokens,
        interner,
        pos: 0,
        depth: 0,
        ast: AstModule::new(),
        diags,
    };
    parser.parse_module();
    parser.ast
}

pub(crate) struct Parser<'a> {
    pub(crate) stream: &'a TokenStream,
    pub(crate) interner: &'a StringInterner,
    pub(crate) pos: usize,
    pub(crate) depth: usize,
    pub(crate) ast: AstModule,
    pub(crate) diags: &'a mut DiagBag,
}

impl<'a> Parser<'a> {
    pub(crate) fn cur(&self) -> Token {
        self.stream.tokens.get(self.pos).copied().unwrap_or(Token {
            kind: TokenKind::Eof,
            start: 0,
            end: 0,
            payload: 0,
        })
    }

    pub(crate) fn peek_at(&self, offset: usize) -> Token {
        self.pos
            .checked_add(offset)
            .and_then(|i| self.stream.tokens.get(i).copied())
            .unwrap_or(Token {
                kind: TokenKind::Eof,
                start: 0,
                end: 0,
                payload: 0,
            })
    }

    /// Peeks the next non-newline token starting at `self.pos`.
    pub(crate) fn peek_non_nl(&self) -> Token {
        let mut i = self.pos;
        while let Some(&tok) = self.stream.tokens.get(i) {
            if tok.kind != TokenKind::Newline {
                return tok;
            }
            i += 1;
        }
        self.cur()
    }

    pub(crate) fn cur_kind(&self) -> TokenKind {
        self.cur().kind
    }

    pub(crate) fn cur_span(&self) -> Span {
        self.stream.span_of(self.cur())
    }

    pub(crate) fn bump(&mut self) -> Token {
        let tok = self.cur();
        if tok.kind != TokenKind::Eof {
            self.pos += 1;
        }
        tok
    }

    pub(crate) fn skip_newlines(&mut self) {
        while self.cur_kind() == TokenKind::Newline {
            self.pos += 1;
        }
    }

    pub(crate) fn skip_stmt_seps(&mut self) {
        while matches!(self.cur_kind(), TokenKind::Newline | TokenKind::Semi) {
            self.pos += 1;
        }
    }

    pub(crate) fn eat(&mut self, kind: TokenKind) -> bool {
        if self.cur_kind() == kind {
            self.bump();
            true
        } else {
            false
        }
    }

    pub(crate) fn expect(&mut self, kind: TokenKind, msg: &str) -> Option<Token> {
        if self.cur_kind() == kind {
            Some(self.bump())
        } else {
            self.error("E0100", self.cur_span(), msg);
            None
        }
    }

    pub(crate) fn expect_ident(&mut self, msg: &str) -> Option<(SymId, Span)> {
        if self.cur_kind() == TokenKind::Ident {
            let tok = self.bump();
            let sym = self.stream.sym(tok)?;
            Some((sym, self.stream.span_of(tok)))
        } else {
            self.error("E0101", self.cur_span(), msg);
            None
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn error(&mut self, code: &'static str, span: Span, msg: impl Into<String>) {
        self.diags.push(Diagnostic::error(code, span, msg));
    }

    pub(crate) fn with_depth<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        if self.depth >= MAX_PARSE_DEPTH {
            self.error(
                "E0102",
                self.cur_span(),
                "maximum syntactic nesting depth (256) exceeded",
            );
            return None;
        }
        self.depth += 1;
        let res = f(self);
        self.depth -= 1;
        res
    }

    fn parse_module(&mut self) {
        loop {
            self.skip_stmt_seps();
            match self.cur_kind() {
                TokenKind::Eof => break,
                TokenKind::Inc => {
                    if let Some(decl) = self.parse_inc() {
                        self.ast.incs.push(decl);
                    } else {
                        self.recover_top();
                    }
                }
                TokenKind::Data => {
                    if let Some(decl) = self.parse_data() {
                        self.ast.datas.push(decl);
                    } else {
                        self.recover_top();
                    }
                }
                TokenKind::Flag => {
                    if let Some(decl) = self.parse_flag() {
                        self.ast.flags.push(decl);
                    } else {
                        self.recover_top();
                    }
                }
                TokenKind::Proc | TokenKind::Raw => {
                    if let Some(decl) = self.parse_proc() {
                        self.ast.procs.push(decl);
                    } else {
                        self.recover_top();
                    }
                }
                _ => {
                    self.error(
                        "E0103",
                        self.cur_span(),
                        "expected top-level declaration (`inc`, `data`, `flag`, or `proc`)",
                    );
                    self.bump();
                    self.recover_top();
                }
            }
        }
    }

    fn recover_top(&mut self) {
        while !matches!(
            self.cur_kind(),
            TokenKind::Eof
                | TokenKind::Inc
                | TokenKind::Data
                | TokenKind::Flag
                | TokenKind::Proc
                | TokenKind::Raw
        ) {
            self.bump();
        }
    }

    fn parse_inc(&mut self) -> Option<IncDecl> {
        let start = self.cur_span();
        self.expect(TokenKind::Inc, "expected `inc`")?;
        let (first, mut end) = self.expect_ident("expected module name after `inc`")?;
        let mut path = vec![first];
        while self.eat(TokenKind::Dot) {
            let (seg, seg_span) = self.expect_ident("expected module path segment after `.`")?;
            path.push(seg);
            end = seg_span;
        }
        Some(IncDecl {
            path,
            span: start.merge(end),
        })
    }

    fn parse_data(&mut self) -> Option<DataDecl> {
        let start = self.cur_span();
        self.expect(TokenKind::Data, "expected `data`")?;
        let (name, _) = self.expect_ident("expected struct name after `data`")?;
        self.skip_newlines();
        self.expect(TokenKind::LBrace, "expected `{` after `data` name")?;
        let mut fields = Vec::new();
        loop {
            self.skip_stmt_seps();
            if self.cur_kind() == TokenKind::RBrace || self.cur_kind() == TokenKind::Eof {
                break;
            }
            let (fname, fstart) = self.expect_ident("expected field name in `data` declaration")?;
            self.expect(TokenKind::Colon, "expected `:` after field name")?;
            let fty = self.parse_type()?;
            let fend = self.ast.type_span(fty).unwrap_or(fstart);
            fields.push(FieldDecl {
                name: fname,
                ty: fty,
                span: fstart.merge(fend),
            });
            let _ = self.eat(TokenKind::Comma);
        }
        let close = self.expect(
            TokenKind::RBrace,
            "expected `}` to close `data` declaration",
        )?;
        Some(DataDecl {
            name,
            fields,
            span: start.merge(self.stream.span_of(close)),
        })
    }

    fn parse_flag(&mut self) -> Option<FlagDecl> {
        let start = self.cur_span();
        self.expect(TokenKind::Flag, "expected `flag`")?;
        let (name, _) = self.expect_ident("expected enum name after `flag`")?;
        self.skip_newlines();
        self.expect(TokenKind::LBrace, "expected `{` after `flag` name")?;
        let mut variants = Vec::new();
        loop {
            self.skip_stmt_seps();
            if self.cur_kind() == TokenKind::RBrace || self.cur_kind() == TokenKind::Eof {
                break;
            }
            let (vname, vspan) = self.expect_ident("expected variant name in `flag`")?;
            variants.push(FlagVariant {
                name: vname,
                span: vspan,
            });
            if !self.eat(TokenKind::Comma) {
                self.skip_stmt_seps();
                if self.cur_kind() != TokenKind::RBrace {
                    // allow newline-separated variants as well
                    continue;
                }
            }
        }
        let close = self.expect(
            TokenKind::RBrace,
            "expected `}` to close `flag` declaration",
        )?;
        Some(FlagDecl {
            name,
            variants,
            span: start.merge(self.stream.span_of(close)),
        })
    }

    fn parse_proc(&mut self) -> Option<ProcDecl> {
        let start = self.cur_span();
        let is_raw = self.eat(TokenKind::Raw);
        self.expect(TokenKind::Proc, "expected `proc`")?;
        let (name, _) = self.expect_ident("expected procedure name after `proc`")?;
        self.expect(TokenKind::LParen, "expected `(` after procedure name")?;
        let mut params = Vec::new();
        loop {
            self.skip_newlines();
            if self.cur_kind() == TokenKind::RParen || self.cur_kind() == TokenKind::Eof {
                break;
            }
            let (pname, pstart) = self.expect_ident("expected parameter name")?;
            self.expect(TokenKind::Colon, "expected `:` after parameter name")?;
            let pty = self.parse_type()?;
            let pend = self.ast.type_span(pty).unwrap_or(pstart);
            params.push(Param {
                name: pname,
                ty: pty,
                span: pstart.merge(pend),
            });
            self.skip_newlines();
            if !self.eat(TokenKind::Comma) {
                break;
            }
        }
        self.expect(TokenKind::RParen, "expected `)` after parameters")?;
        let ret_ty = if self.eat(TokenKind::Colon) {
            Some(self.parse_type()?)
        } else {
            None
        };
        self.skip_newlines();
        let body = self.parse_block()?;
        let end = self.ast.block_span(body).unwrap_or(start);
        Some(ProcDecl {
            is_raw,
            name,
            params,
            ret_ty,
            body,
            span: start.merge(end),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use billet_lexer::lex;
    use billet_span::SourceMap;

    fn parse_src(src: &[u8]) -> (AstModule, DiagBag) {
        let mut sm = SourceMap::new();
        let Some(fid) = sm.add_file("test.blt", src.to_vec()) else {
            panic!("failed to add file");
        };
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, src, &mut interner, &mut diags);
        let ast = parse(&ts, &interner, &mut diags);
        (ast, diags)
    }

    #[test]
    fn parses_canonical_port_parser() {
        let src = br#"
inc sys.io

data Vec2 {
    x: i32
    y: i32
}

flag ParseErr { Overflow, BadToken }

proc parse_port(text: byte[]) : u16!ParseErr {
    var acc: u32 = 0
    rep b in text {
        if b < '0' || b > '9' { trap ParseErr.BadToken }
        acc = acc * 10 + u32(b - '0')
        if acc > 65535 { trap ParseErr.Overflow }
    }
    ret u16(acc)
}

proc main() : i32 {
    var buf: byte[64] = zero
    at_ret io.clear(buf)

    val port = parse_port("8080") catch e {
        cmp e {
            ParseErr.Overflow : 80
            ParseErr.BadToken : 0
        }
    }

    io.out("port = ", port)
    ret 0
}
"#;
        let (ast, diags) = parse_src(src);
        assert!(!diags.has_errors(), "unexpected diags: {:?}", diags.items());
        assert_eq!(ast.incs.len(), 1);
        assert_eq!(ast.datas.len(), 1);
        assert_eq!(ast.flags.len(), 1);
        assert_eq!(ast.procs.len(), 2);
    }

    #[test]
    fn enforces_max_parse_depth() {
        let mut src = Vec::new();
        src.extend_from_slice(b"proc main() : i32 { val x = ");
        src.extend(std::iter::repeat_n(b'(', 300));
        src.push(b'1');
        src.extend(std::iter::repeat_n(b')', 300));
        src.extend_from_slice(b"\n ret 0 }\n");
        let (_, diags) = parse_src(&src);
        assert!(diags.has_errors());
        assert!(diags.items().iter().any(|d| d.code == "E0102"));
    }
}
