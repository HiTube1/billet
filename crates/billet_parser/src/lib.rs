mod expr;
mod stmt;
mod ty;

use billet_ast::{
    AstModule, ConstDecl, DataDecl, ExternBlock, ExternProcDecl, FieldDecl, FlagDecl, FlagVariant,
    IncDecl, LibDecl, Param, ProcDecl,
};
use billet_diag::{DiagBag, Diagnostic};
use billet_lexer::{Token, TokenKind, TokenStream};
use billet_span::{Span, StringInterner, SymId};

pub const MAX_PARSE_DEPTH: usize = 96;

pub fn parse(tokens: &TokenStream, interner: &StringInterner, diags: &mut DiagBag) -> AstModule {
    let mut parser = Parser {
        stream: tokens,
        interner,
        pos: 0,
        depth: 0,
        height: 0,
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
    // Maximum child height in this parser frame, including nodes built iteratively.
    height: usize,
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

    pub(crate) fn expect_ident_or_proc_kw(&mut self, msg: &str) -> Option<(SymId, Span)> {
        if matches!(
            self.cur_kind(),
            TokenKind::Ident | TokenKind::Cmp | TokenKind::Zero
        ) {
            let tok = self.bump();
            let sym = self.stream.sym(tok)?;
            Some((sym, self.stream.span_of(tok)))
        } else {
            self.error("E0101", self.cur_span(), msg);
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
            self.nesting_error();
            return None;
        }
        let parent_height = self.height;
        self.height = 1;
        self.depth += 1;
        let res = f(self);
        self.depth -= 1;
        self.height = parent_height.max(self.height + 1);
        res
    }

    fn nesting_error(&mut self) {
        self.error(
            "E0102",
            self.cur_span(),
            format!("maximum syntactic nesting depth ({MAX_PARSE_DEPTH}) exceeded"),
        );
    }

    // Postfix and left-associative operators wrap the whole previous subtree.
    fn wrap_subtree(&mut self) -> Option<()> {
        if self.height + self.depth > MAX_PARSE_DEPTH {
            self.nesting_error();
            return None;
        }
        self.height += 1;
        Some(())
    }

    fn parse_module(&mut self) {
        loop {
            self.skip_stmt_seps();
            match self.cur_kind() {
                TokenKind::Eof => break,
                TokenKind::Lib => {
                    if let Some(decl) = self.parse_lib() {
                        if self.ast.lib_decl.is_some() {
                            self.error("E0103", decl.span, "duplicate `lib` declaration in module");
                        } else {
                            self.ast.lib_decl = Some(decl);
                        }
                    } else {
                        self.recover_top();
                    }
                }
                TokenKind::Inc | TokenKind::Use => {
                    if let Some(decl) = self.parse_inc() {
                        self.ast.incs.push(decl);
                    } else {
                        self.recover_top();
                    }
                }
                TokenKind::Export => {
                    let exp_start = self.cur_span();
                    self.bump();
                    match self.cur_kind() {
                        TokenKind::Const => {
                            if let Some(decl) = self.parse_const(true, Some(exp_start)) {
                                self.ast.consts.push(decl);
                            } else {
                                self.recover_top();
                            }
                        }
                        TokenKind::Data => {
                            if let Some(decl) = self.parse_data(true, Some(exp_start)) {
                                self.ast.datas.push(decl);
                            } else {
                                self.recover_top();
                            }
                        }
                        TokenKind::Flag => {
                            if let Some(decl) = self.parse_flag(true, Some(exp_start)) {
                                self.ast.flags.push(decl);
                            } else {
                                self.recover_top();
                            }
                        }
                        TokenKind::Proc | TokenKind::Raw => {
                            if let Some(decl) = self.parse_proc(true, Some(exp_start)) {
                                self.ast.procs.push(decl);
                            } else {
                                self.recover_top();
                            }
                        }
                        _ => {
                            self.error(
                                "E0103",
                                self.cur_span(),
                                "expected `const`, `data`, `flag`, or `proc` after `export`",
                            );
                            self.recover_top();
                        }
                    }
                }
                TokenKind::Const => {
                    if let Some(decl) = self.parse_const(false, None) {
                        self.ast.consts.push(decl);
                    } else {
                        self.recover_top();
                    }
                }
                TokenKind::Data => {
                    if let Some(decl) = self.parse_data(false, None) {
                        self.ast.datas.push(decl);
                    } else {
                        self.recover_top();
                    }
                }
                TokenKind::Flag => {
                    if let Some(decl) = self.parse_flag(false, None) {
                        self.ast.flags.push(decl);
                    } else {
                        self.recover_top();
                    }
                }
                TokenKind::Proc | TokenKind::Raw => {
                    if let Some(decl) = self.parse_proc(false, None) {
                        self.ast.procs.push(decl);
                    } else {
                        self.recover_top();
                    }
                }
                TokenKind::Extern => {
                    if let Some(decl) = self.parse_extern() {
                        self.ast.externs.push(decl);
                    } else {
                        self.recover_top();
                    }
                }
                _ => {
                    self.error(
                        "E0103",
                        self.cur_span(),
                        "expected top-level declaration (`lib`, `inc`, `use`, `const`, `data`, `flag`, `proc`, or `extern`)",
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
                | TokenKind::Lib
                | TokenKind::Inc
                | TokenKind::Use
                | TokenKind::Export
                | TokenKind::Const
                | TokenKind::Data
                | TokenKind::Flag
                | TokenKind::Proc
                | TokenKind::Raw
                | TokenKind::Extern
        ) {
            self.bump();
        }
    }

    fn parse_lib(&mut self) -> Option<LibDecl> {
        let start = self.cur_span();
        self.expect(TokenKind::Lib, "expected `lib`")?;
        let (first, mut end) = self.expect_ident("expected library name after `lib`")?;
        let mut path = vec![first];
        while self.eat(TokenKind::Dot) {
            let (seg, seg_span) = self.expect_ident("expected library path segment after `.`")?;
            path.push(seg);
            end = seg_span;
        }
        Some(LibDecl {
            path,
            span: start.merge(end),
        })
    }

    fn parse_inc(&mut self) -> Option<IncDecl> {
        let start = self.cur_span();
        let is_use = if self.eat(TokenKind::Use) {
            true
        } else {
            self.expect(TokenKind::Inc, "expected `inc` or `use`")?;
            false
        };
        let (first, mut end) = self.expect_ident("expected module name after `inc`/`use`")?;
        let mut path = vec![first];
        while self.eat(TokenKind::Dot) {
            let (seg, seg_span) = self.expect_ident("expected module path segment after `.`")?;
            path.push(seg);
            end = seg_span;
        }
        Some(IncDecl {
            is_use,
            path,
            span: start.merge(end),
        })
    }

    fn parse_const(&mut self, is_export: bool, exp_start: Option<Span>) -> Option<ConstDecl> {
        let start = exp_start.unwrap_or_else(|| self.cur_span());
        self.expect(TokenKind::Const, "expected `const`")?;
        let (name, _) = self.expect_ident("expected constant name after `const`")?;
        self.expect(TokenKind::Colon, "expected `:` after constant name")?;
        let ty = self.parse_type()?;
        self.expect(TokenKind::Eq, "expected `=` in `const` declaration")?;
        let init = self.parse_expr(0, true)?;
        let end = self.ast.expr_span(init).unwrap_or(start);
        Some(ConstDecl {
            is_export,
            name,
            ty,
            init,
            span: start.merge(end),
        })
    }

    fn parse_data(&mut self, is_export: bool, exp_start: Option<Span>) -> Option<DataDecl> {
        let start = exp_start.unwrap_or_else(|| self.cur_span());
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
            is_export,
            name,
            fields,
            span: start.merge(self.stream.span_of(close)),
        })
    }

    fn parse_flag(&mut self, is_export: bool, exp_start: Option<Span>) -> Option<FlagDecl> {
        let start = exp_start.unwrap_or_else(|| self.cur_span());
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
            is_export,
            name,
            variants,
            span: start.merge(self.stream.span_of(close)),
        })
    }

    fn parse_param_list(&mut self) -> Option<Vec<Param>> {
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
        Some(params)
    }

    fn parse_proc(&mut self, is_export: bool, exp_start: Option<Span>) -> Option<ProcDecl> {
        let start = exp_start.unwrap_or_else(|| self.cur_span());
        let is_raw = self.eat(TokenKind::Raw);
        self.expect(TokenKind::Proc, "expected `proc`")?;
        let (name, name_span) =
            self.expect_ident_or_proc_kw("expected procedure name after `proc`")?;
        let params = self.parse_param_list()?;
        let ret_ty = if self.eat(TokenKind::Colon) || self.eat(TokenKind::Arrow) {
            Some(self.parse_type()?)
        } else {
            None
        };
        let mut end = ret_ty
            .and_then(|t| self.ast.type_span(t))
            .unwrap_or(name_span);
        let body = if self.peek_non_nl().kind == TokenKind::LBrace {
            self.skip_newlines();
            let blk = self.parse_block()?;
            end = self.ast.block_span(blk).unwrap_or(end);
            Some(blk)
        } else {
            None
        };
        Some(ProcDecl {
            is_export,
            is_raw,
            name,
            params,
            ret_ty,
            body,
            span: start.merge(end),
        })
    }

    fn expect_str_lit(&mut self, msg: &str) -> Option<(Vec<u8>, Span)> {
        if self.cur_kind() == TokenKind::StrLit {
            let tok = self.bump();
            let bytes = self.stream.str_bytes(tok)?.to_vec();
            Some((bytes, self.stream.span_of(tok)))
        } else {
            self.error("E0100", self.cur_span(), msg);
            None
        }
    }

    fn parse_extern(&mut self) -> Option<ExternBlock> {
        let start = self.cur_span();
        self.expect(TokenKind::Extern, "expected `extern`")?;
        let (abi, _) =
            self.expect_str_lit("expected ABI string literal (e.g. `\"C\"`) after `extern`")?;
        self.expect(
            TokenKind::LParen,
            "expected `(` with library name(s) after ABI",
        )?;
        let (win_lib, _) = self.expect_str_lit("expected Windows/shared library name string")?;
        let linux_lib = if self.eat(TokenKind::Comma) {
            let (l, _) = self.expect_str_lit("expected Linux library name string")?;
            l
        } else {
            win_lib.clone()
        };
        self.expect(
            TokenKind::RParen,
            "expected `)` after extern library name(s)",
        )?;
        self.skip_newlines();
        self.expect(TokenKind::LBrace, "expected `{` to open `extern` block")?;
        let mut procs = Vec::new();
        loop {
            self.skip_stmt_seps();
            if self.cur_kind() == TokenKind::RBrace || self.cur_kind() == TokenKind::Eof {
                break;
            }
            let pstart = self.cur_span();
            let is_export = self.eat(TokenKind::Export);
            let _is_raw = self.eat(TokenKind::Raw);
            self.expect(TokenKind::Proc, "expected `proc` inside `extern` block")?;
            let (name, mut pend) =
                self.expect_ident_or_proc_kw("expected extern procedure name")?;
            let params = self.parse_param_list()?;
            let ret_ty = if self.eat(TokenKind::Colon) || self.eat(TokenKind::Arrow) {
                let t = self.parse_type()?;
                pend = self.ast.type_span(t).unwrap_or(pend);
                Some(t)
            } else {
                None
            };
            let (win_sym, linux_sym) = if self.eat(TokenKind::As) {
                let (ws, wspan) = self.expect_str_lit("expected symbol name string after `as`")?;
                pend = wspan;
                if self.eat(TokenKind::Slash) {
                    let (ls, lspan) =
                        self.expect_str_lit("expected Linux symbol name string after `/`")?;
                    pend = lspan;
                    (Some(ws), Some(ls))
                } else {
                    (Some(ws.clone()), Some(ws))
                }
            } else {
                (None, None)
            };
            procs.push(ExternProcDecl {
                is_export,
                name,
                params,
                ret_ty,
                win_sym,
                linux_sym,
                span: pstart.merge(pend),
            });
        }
        let close = self.expect(TokenKind::RBrace, "expected `}` to close `extern` block")?;
        Some(ExternBlock {
            abi,
            win_lib,
            linux_lib,
            procs,
            span: start.merge(self.stream.span_of(close)),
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
    fn safety_depth_covers_iterative_and_recursive_syntax() {
        for body in [
            format!("val x = 0{}", " + 1".repeat(MAX_PARSE_DEPTH)),
            format!("val x = a{}", ".field".repeat(MAX_PARSE_DEPTH)),
            format!("val x = a{}", "[0]".repeat(MAX_PARSE_DEPTH)),
            format!("val x = a{}", "()".repeat(MAX_PARSE_DEPTH)),
            format!("{}if true {{}}", "if true {} else ".repeat(MAX_PARSE_DEPTH)),
            format!("val x = (1{}){}", " + 1".repeat(55), " + 1".repeat(55)),
        ] {
            let src = format!("proc main() {{ {body} }}");
            let (_, diags) = parse_src(src.as_bytes());
            assert!(diags.items().iter().any(|d| d.code == "E0102"), "{body}");
        }
        let flat = format!("proc main() {{ {} }}", "f(1+2)\n".repeat(200));
        assert!(!parse_src(flat.as_bytes()).1.has_errors());
    }

    #[test]
    fn safety_type_depth_preserves_type_diagnostic() {
        for suffix in ["*", "[]", "[1]", "?"] {
            let src = |count| {
                format!(
                    "proc main() {{ val x: i32{} = zero }}",
                    suffix.repeat(count)
                )
            };
            assert!(!parse_src(src(billet_ast::MAX_TYPE_DEPTH - 1).as_bytes())
                .1
                .has_errors());
            let (_, diags) = parse_src(src(billet_ast::MAX_TYPE_DEPTH).as_bytes());
            assert!(diags.items().iter().any(|d| d.code == "E0204"));
        }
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
