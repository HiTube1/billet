use billet_diag::{DiagBag, Diagnostic};
use billet_span::{FileId, Span, StringInterner, SymId};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TokenKind {
    // Keywords
    Inc,
    Use,
    Lib,
    Export,
    Const,
    Extern,
    As,
    Data,
    Flag,
    Proc,
    Val,
    Var,
    Mut,
    If,
    Else,
    Rep,
    In,
    Break,
    Continue,
    Cmp,
    Ret,
    AtRet,
    Trap,
    Catch,
    Zone,
    Raw,
    Zero,
    True,
    False,
    LdVol,
    StVol,

    // Identifiers & literals
    Ident,
    IntLit,
    FloatLit,
    StrLit,
    CharLit,

    // Delimiters & punctuation
    At,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Colon,
    Semi,
    Dot,
    DotDot,
    Arrow,
    Question,
    Bang,
    Underscore,

    // Operators
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Shl,
    Shr,
    AndAnd,
    OrOr,
    Eq,
    EqEq,
    BangEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    AmpEq,
    PipeEq,
    CaretEq,
    ShlEq,
    ShrEq,

    // Control
    Newline,
    Eof,
}

/// Compact 16-byte token with inline payload index or `SymId`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub start: u32,
    pub end: u32,
    pub payload: u32,
}

const _: () = assert!(std::mem::size_of::<Token>() <= 16);

#[derive(Clone, Debug)]
pub struct TokenStream {
    pub file: FileId,
    pub tokens: Vec<Token>,
    pub int_lits: Vec<u64>,
    pub float_lits: Vec<f64>,
    pub str_lits: Vec<Vec<u8>>,
}

impl TokenStream {
    #[must_use]
    pub const fn span_of(&self, tok: Token) -> Span {
        Span::new(self.file, tok.start, tok.end)
    }

    #[must_use]
    pub fn int_value(&self, tok: Token) -> Option<u64> {
        usize::try_from(tok.payload)
            .ok()
            .and_then(|i| self.int_lits.get(i).copied())
    }

    #[must_use]
    pub fn float_value(&self, tok: Token) -> Option<f64> {
        usize::try_from(tok.payload)
            .ok()
            .and_then(|i| self.float_lits.get(i).copied())
    }

    #[must_use]
    pub fn str_bytes(&self, tok: Token) -> Option<&[u8]> {
        usize::try_from(tok.payload)
            .ok()
            .and_then(|i| self.str_lits.get(i).map(Vec::as_slice))
    }

    #[must_use]
    pub fn sym(&self, tok: Token) -> Option<SymId> {
        SymId::from_raw(tok.payload)
    }
}

pub fn lex(
    file: FileId,
    src: &[u8],
    interner: &mut StringInterner,
    diags: &mut DiagBag,
) -> TokenStream {
    let mut lexer = Lexer {
        file,
        src,
        pos: if src.starts_with(b"\xef\xbb\xbf") {
            3
        } else {
            0
        },
        tokens: Vec::new(),
        int_lits: Vec::new(),
        float_lits: Vec::new(),
        str_lits: Vec::new(),
    };
    lexer.run(interner, diags);
    TokenStream {
        file,
        tokens: lexer.tokens,
        int_lits: lexer.int_lits,
        float_lits: lexer.float_lits,
        str_lits: lexer.str_lits,
    }
}

struct Lexer<'a> {
    file: FileId,
    src: &'a [u8],
    pos: usize,
    tokens: Vec<Token>,
    int_lits: Vec<u64>,
    float_lits: Vec<f64>,
    str_lits: Vec<Vec<u8>>,
}

impl<'a> Lexer<'a> {
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.pos
            .checked_add(offset)
            .and_then(|i| self.src.get(i).copied())
    }

    fn u32_pos(&self) -> u32 {
        u32::try_from(self.pos).unwrap_or(u32::MAX)
    }

    fn span(&self, start: usize, end: usize) -> Span {
        Span::new(
            self.file,
            u32::try_from(start).unwrap_or(u32::MAX),
            u32::try_from(end).unwrap_or(u32::MAX),
        )
    }

    fn push_tok(&mut self, kind: TokenKind, start: usize, end: usize, payload: u32) {
        self.tokens.push(Token {
            kind,
            start: u32::try_from(start).unwrap_or(u32::MAX),
            end: u32::try_from(end).unwrap_or(u32::MAX),
            payload,
        });
    }

    fn run(&mut self, interner: &mut StringInterner, diags: &mut DiagBag) {
        while self.pos < self.src.len() {
            let Some(b) = self.peek() else {
                break;
            };
            match b {
                0 => {
                    let s = self.pos;
                    self.pos += 1;
                    diags.push(Diagnostic::error(
                        "E0001",
                        self.span(s, self.pos),
                        "unexpected NUL byte in source file",
                    ));
                }
                b' ' | b'\t' | b'\r' => {
                    self.pos += 1;
                }
                b'\n' => {
                    let s = self.pos;
                    self.pos += 1;
                    let emit = self
                        .tokens
                        .last()
                        .is_some_and(|t| t.kind != TokenKind::Newline);
                    if emit {
                        self.push_tok(TokenKind::Newline, s, self.pos, 0);
                    }
                }
                b'/' if self.peek_at(1) == Some(b'/') => {
                    self.pos += 2;
                    while let Some(c) = self.peek() {
                        if c == 0 {
                            let s = self.pos;
                            self.pos += 1;
                            diags.push(Diagnostic::error(
                                "E0001",
                                self.span(s, self.pos),
                                "unexpected NUL byte in line comment",
                            ));
                            break;
                        }
                        if c == b'\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                b'/' if self.peek_at(1) == Some(b'*') => {
                    self.lex_block_comment(diags);
                }
                b'"' => self.lex_string(diags),
                b'\'' => self.lex_char(diags),
                b'0'..=b'9' => self.lex_number(diags),
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.lex_ident_or_kw(interner, diags),
                _ => self.lex_punct(diags),
            }
        }
        let end = self.u32_pos();
        self.tokens.push(Token {
            kind: TokenKind::Eof,
            start: end,
            end,
            payload: 0,
        });
    }

    fn lex_block_comment(&mut self, diags: &mut DiagBag) {
        let start = self.pos;
        self.pos += 2;
        let mut depth: u32 = 1;
        while self.pos < self.src.len() && depth > 0 {
            let Some(c) = self.peek() else {
                break;
            };
            if c == 0 {
                let s = self.pos;
                self.pos += 1;
                diags.push(Diagnostic::error(
                    "E0001",
                    self.span(s, self.pos),
                    "unexpected NUL byte in block comment",
                ));
                continue;
            }
            if c == b'/' && self.peek_at(1) == Some(b'*') {
                depth = depth.saturating_add(1);
                self.pos += 2;
            } else if c == b'*' && self.peek_at(1) == Some(b'/') {
                depth -= 1;
                self.pos += 2;
            } else {
                self.pos += 1;
            }
        }
        if depth > 0 {
            diags.push(Diagnostic::error(
                "E0002",
                self.span(start, start + 2),
                "unclosed block comment",
            ));
        }
    }

    fn lex_escape(&mut self, diags: &mut DiagBag) -> Option<Vec<u8>> {
        let esc_start = self.pos;
        self.pos += 1; // consume '\'
        let Some(c) = self.peek() else {
            diags.push(Diagnostic::error(
                "E0003",
                self.span(esc_start, self.pos),
                "unterminated escape sequence",
            ));
            return None;
        };
        self.pos += 1;
        match c {
            b'n' => Some(vec![b'\n']),
            b'r' => Some(vec![b'\r']),
            b't' => Some(vec![b'\t']),
            b'\\' => Some(vec![b'\\']),
            b'"' => Some(vec![b'"']),
            b'\'' => Some(vec![b'\'']),
            b'0' => Some(vec![0]),
            b'x' => {
                let b1 = self.peek();
                let b2 = self.peek_at(1);
                match (b1.and_then(hex_nibble), b2.and_then(hex_nibble)) {
                    (Some(hi), Some(lo)) => {
                        self.pos += 2;
                        Some(vec![(hi << 4) | lo])
                    }
                    _ => {
                        // Do not advance past closing quote or newline on invalid \x escape.
                        let mut consumed = 0;
                        while consumed < 2 {
                            match self.peek() {
                                Some(b'"' | b'\'' | b'\n' | b'\r') | None => break,
                                Some(_) => {
                                    self.pos += 1;
                                    consumed += 1;
                                }
                            }
                        }
                        diags.push(Diagnostic::error(
                            "E0004",
                            self.span(esc_start, self.pos),
                            "invalid hexadecimal escape sequence (expected \\xHH)",
                        ));
                        None
                    }
                }
            }
            b'u' => {
                if self.peek() != Some(b'{') {
                    diags.push(Diagnostic::error(
                        "E0005",
                        self.span(esc_start, self.pos),
                        "expected '{' after \\u escape",
                    ));
                    return None;
                }
                self.pos += 1;
                let mut code: u32 = 0;
                let mut digits: u32 = 0;
                while let Some(h) = self.peek() {
                    if h == b'}' {
                        self.pos += 1;
                        if digits == 0 || digits > 6 {
                            diags.push(Diagnostic::error(
                                "E0005",
                                self.span(esc_start, self.pos),
                                "invalid unicode escape length",
                            ));
                            return None;
                        }
                        let Some(ch) = char::from_u32(code) else {
                            diags.push(Diagnostic::error(
                                "E0005",
                                self.span(esc_start, self.pos),
                                "invalid unicode scalar value",
                            ));
                            return None;
                        };
                        let mut buf = [0u8; 4];
                        return Some(ch.encode_utf8(&mut buf).as_bytes().to_vec());
                    }
                    let Some(nib) = hex_nibble(h) else {
                        self.pos += 1;
                        diags.push(Diagnostic::error(
                            "E0005",
                            self.span(esc_start, self.pos),
                            "invalid hex digit in \\u{...} escape",
                        ));
                        return None;
                    };
                    code = code.wrapping_shl(4) | u32::from(nib);
                    digits += 1;
                    self.pos += 1;
                }
                diags.push(Diagnostic::error(
                    "E0005",
                    self.span(esc_start, self.pos),
                    "unterminated \\u{...} unicode escape",
                ));
                None
            }
            _ => {
                diags.push(Diagnostic::error(
                    "E0003",
                    self.span(esc_start, self.pos),
                    "unknown escape sequence",
                ));
                None
            }
        }
    }

    fn lex_string(&mut self, diags: &mut DiagBag) {
        let start = self.pos;
        self.pos += 1; // opening '"'
        let mut out = Vec::new();
        while let Some(c) = self.peek() {
            match c {
                0 => {
                    let s = self.pos;
                    self.pos += 1;
                    diags.push(Diagnostic::error(
                        "E0001",
                        self.span(s, self.pos),
                        "unexpected NUL byte in string literal",
                    ));
                }
                b'"' => {
                    self.pos += 1;
                    let Ok(idx) = u32::try_from(self.str_lits.len()) else {
                        diags.push(Diagnostic::error(
                            "E0010",
                            self.span(start, self.pos),
                            "string literal table overflow",
                        ));
                        return;
                    };
                    self.str_lits.push(out);
                    self.push_tok(TokenKind::StrLit, start, self.pos, idx);
                    return;
                }
                b'\\' => {
                    if let Some(bytes) = self.lex_escape(diags) {
                        out.extend_from_slice(&bytes);
                    }
                }
                b'\n' => {
                    diags.push(Diagnostic::error(
                        "E0006",
                        self.span(start, self.pos),
                        "unterminated string literal",
                    ));
                    return;
                }
                b'\r' => {
                    diags.push(Diagnostic::error(
                        "E0006",
                        self.span(start, self.pos + 1),
                        "raw carriage return in string literal; use `\\r` escape",
                    ));
                    return;
                }
                _ => {
                    out.push(c);
                    self.pos += 1;
                }
            }
        }
        diags.push(Diagnostic::error(
            "E0006",
            self.span(start, self.pos),
            "unterminated string literal",
        ));
    }

    fn lex_char(&mut self, diags: &mut DiagBag) {
        let start = self.pos;
        self.pos += 1; // opening '\''
        let byte_val = match self.peek() {
            Some(b'\\') => {
                let bytes = self.lex_escape(diags).unwrap_or_default();
                if let [single] = bytes.as_slice() {
                    *single
                } else {
                    diags.push(Diagnostic::error(
                        "E0007",
                        self.span(start, self.pos),
                        "character literal must be a single byte",
                    ));
                    0
                }
            }
            Some(0) => {
                self.pos += 1;
                diags.push(Diagnostic::error(
                    "E0001",
                    self.span(start, self.pos),
                    "unexpected NUL byte in character literal",
                ));
                0
            }
            Some(b'\'' | b'\n' | b'\r') | None => {
                let msg = if self.peek() == Some(b'\r') {
                    "raw carriage return in character literal; use `\\r` escape"
                } else {
                    "empty or unterminated character literal"
                };
                diags.push(Diagnostic::error("E0007", self.span(start, self.pos), msg));
                if self.peek() == Some(b'\'') {
                    self.pos += 1;
                }
                self.push_tok(TokenKind::CharLit, start, self.pos, 0);
                return;
            }
            Some(c) => {
                self.pos += 1;
                c
            }
        };
        if self.peek() == Some(b'\'') {
            self.pos += 1;
            self.push_tok(TokenKind::CharLit, start, self.pos, u32::from(byte_val));
        } else {
            // Scan forward on the same line for a closing `'` to recover cleanly from
            // multi-byte UTF-8 or multi-character literals (e.g. 'я', '😀', 'ab') with one E0007.
            let mut found_close = false;
            while let Some(c) = self.peek() {
                if c == b'\'' {
                    self.pos += 1;
                    found_close = true;
                    break;
                }
                if c == b'\n' || c == b'\r' || c == 0 {
                    break;
                }
                self.pos += 1;
            }
            let msg = if found_close {
                "character literal must be a single byte"
            } else {
                "unterminated character literal"
            };
            diags.push(Diagnostic::error("E0007", self.span(start, self.pos), msg));
            self.push_tok(TokenKind::CharLit, start, self.pos, 0);
        }
    }

    fn lex_number(&mut self, diags: &mut DiagBag) {
        let start = self.pos;
        if self.peek() == Some(b'0') && matches!(self.peek_at(1), Some(b'x' | b'X' | b'b' | b'B')) {
            let prefix = self.peek_at(1).unwrap_or(b'x');
            let base: u64 = if prefix == b'x' || prefix == b'X' {
                16
            } else {
                2
            };
            self.pos += 2;
            let digits_start = self.pos;
            while let Some(c) = self.peek() {
                if c.is_ascii_alphanumeric() || c == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let raw = self.src.get(digits_start..self.pos).unwrap_or(&[]);
            match parse_radix_u64(raw, base) {
                Ok(v) => {
                    let Ok(idx) = u32::try_from(self.int_lits.len()) else {
                        diags.push(Diagnostic::error(
                            "E0010",
                            self.span(start, self.pos),
                            "integer literal table overflow",
                        ));
                        return;
                    };
                    self.int_lits.push(v);
                    self.push_tok(TokenKind::IntLit, start, self.pos, idx);
                }
                Err(NumErr::Empty) => {
                    diags.push(Diagnostic::error(
                        "E0008",
                        self.span(start, self.pos),
                        "integer literal has no digits after base prefix",
                    ));
                }
                Err(NumErr::InvalidDigit) => {
                    diags.push(Diagnostic::error(
                        "E0008",
                        self.span(start, self.pos),
                        "invalid digit in integer literal",
                    ));
                }
                Err(NumErr::Overflow) => {
                    diags.push(Diagnostic::error(
                        "E0009",
                        self.span(start, self.pos),
                        "integer literal overflows u64::MAX",
                    ));
                }
            }
            return;
        }

        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || c == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        // Check float literal: '.' followed by digit, or scientific notation 'e'/'E'
        let has_frac =
            self.peek() == Some(b'.') && self.peek_at(1).is_some_and(|c| c.is_ascii_digit());
        if has_frac {
            self.pos += 1;
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() || c == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        let has_exp = matches!(self.peek(), Some(b'e' | b'E'));
        if has_exp {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let mut exp_digits = 0usize;
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    exp_digits += 1;
                    self.pos += 1;
                } else if c == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if exp_digits == 0 {
                diags.push(Diagnostic::error(
                    "E0009",
                    self.span(start, self.pos),
                    "float exponent has no digits",
                ));
                return;
            }
        }
        if has_frac || has_exp {
            let raw = self.src.get(start..self.pos).unwrap_or(&[]);
            let cleaned: String = raw
                .iter()
                .copied()
                .filter(|&c| c != b'_')
                .map(char::from)
                .collect();
            match cleaned.parse::<f64>() {
                Ok(v) if v.is_finite() => {
                    let Ok(idx) = u32::try_from(self.float_lits.len()) else {
                        diags.push(Diagnostic::error(
                            "E0010",
                            self.span(start, self.pos),
                            "float literal table overflow",
                        ));
                        return;
                    };
                    self.float_lits.push(v);
                    self.push_tok(TokenKind::FloatLit, start, self.pos, idx);
                }
                _ => {
                    diags.push(Diagnostic::error(
                        "E0009",
                        self.span(start, self.pos),
                        "invalid or overflowing float literal",
                    ));
                }
            }
            return;
        }

        let raw = self.src.get(start..self.pos).unwrap_or(&[]);
        match parse_radix_u64(raw, 10) {
            Ok(v) => {
                let Ok(idx) = u32::try_from(self.int_lits.len()) else {
                    diags.push(Diagnostic::error(
                        "E0010",
                        self.span(start, self.pos),
                        "integer literal table overflow",
                    ));
                    return;
                };
                self.int_lits.push(v);
                self.push_tok(TokenKind::IntLit, start, self.pos, idx);
            }
            Err(NumErr::Overflow) => {
                diags.push(Diagnostic::error(
                    "E0009",
                    self.span(start, self.pos),
                    "integer literal overflows u64::MAX",
                ));
            }
            Err(_) => {
                diags.push(Diagnostic::error(
                    "E0008",
                    self.span(start, self.pos),
                    "invalid integer literal",
                ));
            }
        }
    }

    fn lex_ident_or_kw(&mut self, interner: &mut StringInterner, diags: &mut DiagBag) {
        let start = self.pos;
        // Check multi-character dotted keywords `ld.vol` and `st.vol` with word boundary.
        if self.matches_dotted_kw(b"ld.vol") {
            self.pos += 6;
            self.push_tok(TokenKind::LdVol, start, self.pos, 0);
            return;
        }
        if self.matches_dotted_kw(b"st.vol") {
            self.pos += 6;
            self.push_tok(TokenKind::StVol, start, self.pos, 0);
            return;
        }
        while let Some(c) = self.peek() {
            if is_ident_continue(c) {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = match std::str::from_utf8(self.src.get(start..self.pos).unwrap_or(&[])) {
            Ok(s) => s,
            Err(_) => {
                diags.push(Diagnostic::error(
                    "E0010",
                    self.span(start, self.pos),
                    "invalid UTF-8 in identifier",
                ));
                return;
            }
        };
        let kw = match text {
            "inc" => Some(TokenKind::Inc),
            "use" => Some(TokenKind::Use),
            "lib" => Some(TokenKind::Lib),
            "export" => Some(TokenKind::Export),
            "const" => Some(TokenKind::Const),
            "extern" => Some(TokenKind::Extern),
            "as" => Some(TokenKind::As),
            "data" => Some(TokenKind::Data),
            "flag" => Some(TokenKind::Flag),
            "proc" => Some(TokenKind::Proc),
            "val" => Some(TokenKind::Val),
            "var" => Some(TokenKind::Var),
            "mut" => Some(TokenKind::Mut),
            "if" => Some(TokenKind::If),
            "else" => Some(TokenKind::Else),
            "rep" => Some(TokenKind::Rep),
            "in" => Some(TokenKind::In),
            "break" => Some(TokenKind::Break),
            "continue" => Some(TokenKind::Continue),
            "cmp" => Some(TokenKind::Cmp),
            "ret" => Some(TokenKind::Ret),
            "at_ret" => Some(TokenKind::AtRet),
            "trap" => Some(TokenKind::Trap),
            "catch" => Some(TokenKind::Catch),
            "zone" => Some(TokenKind::Zone),
            "raw" => Some(TokenKind::Raw),
            "zero" => Some(TokenKind::Zero),
            "true" => Some(TokenKind::True),
            "false" => Some(TokenKind::False),
            "_" => Some(TokenKind::Underscore),
            _ => None,
        };
        if let Some(kind) = kw {
            let payload = if matches!(kind, TokenKind::Zero | TokenKind::Cmp) {
                interner.intern(text).map_or(0, SymId::raw)
            } else {
                0
            };
            self.push_tok(kind, start, self.pos, payload);
        } else if let Some(sym) = interner.intern(text) {
            self.push_tok(TokenKind::Ident, start, self.pos, sym.raw());
        } else {
            diags.push(Diagnostic::error(
                "E0010",
                self.span(start, self.pos),
                "symbol table capacity exceeded",
            ));
        }
    }

    fn matches_dotted_kw(&self, kw: &[u8]) -> bool {
        let Some(slice) = self.src.get(self.pos..self.pos.saturating_add(kw.len())) else {
            return false;
        };
        if slice != kw {
            return false;
        }
        !self.peek_at(kw.len()).is_some_and(is_ident_continue)
    }

    fn lex_punct(&mut self, diags: &mut DiagBag) {
        let start = self.pos;
        let Some(c) = self.peek() else {
            return;
        };
        let c2 = self.peek_at(1);
        let c3 = self.peek_at(2);
        let (kind, len) = match (c, c2, c3) {
            (b'<', Some(b'<'), Some(b'=')) => (TokenKind::ShlEq, 3),
            (b'>', Some(b'>'), Some(b'=')) => (TokenKind::ShrEq, 3),
            (b'<', Some(b'<'), _) => (TokenKind::Shl, 2),
            (b'>', Some(b'>'), _) => (TokenKind::Shr, 2),
            (b'&', Some(b'&'), _) => (TokenKind::AndAnd, 2),
            (b'|', Some(b'|'), _) => (TokenKind::OrOr, 2),
            (b'=', Some(b'='), _) => (TokenKind::EqEq, 2),
            (b'!', Some(b'='), _) => (TokenKind::BangEq, 2),
            (b'<', Some(b'='), _) => (TokenKind::LtEq, 2),
            (b'>', Some(b'='), _) => (TokenKind::GtEq, 2),
            (b'+', Some(b'='), _) => (TokenKind::PlusEq, 2),
            (b'-', Some(b'='), _) => (TokenKind::MinusEq, 2),
            (b'-', Some(b'>'), _) => (TokenKind::Arrow, 2),
            (b'*', Some(b'='), _) => (TokenKind::StarEq, 2),
            (b'/', Some(b'='), _) => (TokenKind::SlashEq, 2),
            (b'%', Some(b'='), _) => (TokenKind::PercentEq, 2),
            (b'&', Some(b'='), _) => (TokenKind::AmpEq, 2),
            (b'|', Some(b'='), _) => (TokenKind::PipeEq, 2),
            (b'^', Some(b'='), _) => (TokenKind::CaretEq, 2),
            (b'@', _, _) => (TokenKind::At, 1),
            (b'(', _, _) => (TokenKind::LParen, 1),
            (b')', _, _) => (TokenKind::RParen, 1),
            (b'{', _, _) => (TokenKind::LBrace, 1),
            (b'}', _, _) => (TokenKind::RBrace, 1),
            (b'[', _, _) => (TokenKind::LBracket, 1),
            (b']', _, _) => (TokenKind::RBracket, 1),
            (b',', _, _) => (TokenKind::Comma, 1),
            (b':', _, _) => (TokenKind::Colon, 1),
            (b';', _, _) => (TokenKind::Semi, 1),
            (b'.', Some(b'.'), _) => (TokenKind::DotDot, 2),
            (b'.', _, _) => (TokenKind::Dot, 1),
            (b'?', _, _) => (TokenKind::Question, 1),
            (b'!', _, _) => (TokenKind::Bang, 1),
            (b'+', _, _) => (TokenKind::Plus, 1),
            (b'-', _, _) => (TokenKind::Minus, 1),
            (b'*', _, _) => (TokenKind::Star, 1),
            (b'/', _, _) => (TokenKind::Slash, 1),
            (b'%', _, _) => (TokenKind::Percent, 1),
            (b'&', _, _) => (TokenKind::Amp, 1),
            (b'|', _, _) => (TokenKind::Pipe, 1),
            (b'^', _, _) => (TokenKind::Caret, 1),
            (b'~', _, _) => (TokenKind::Tilde, 1),
            (b'=', _, _) => (TokenKind::Eq, 1),
            (b'<', _, _) => (TokenKind::Lt, 1),
            (b'>', _, _) => (TokenKind::Gt, 1),
            _ => {
                self.pos += 1;
                diags.push(Diagnostic::error(
                    "E0011",
                    self.span(start, self.pos),
                    format!("unexpected character 0x{c:02X}"),
                ));
                return;
            }
        };
        self.pos += len;
        self.push_tok(kind, start, self.pos, 0);
    }
}

enum NumErr {
    Empty,
    InvalidDigit,
    Overflow,
}

fn parse_radix_u64(raw: &[u8], base: u64) -> Result<u64, NumErr> {
    let mut val: u64 = 0;
    let mut count: usize = 0;
    for &b in raw {
        if b == b'_' {
            continue;
        }
        let d = match base {
            2 => match b {
                b'0' => 0u64,
                b'1' => 1u64,
                _ => return Err(NumErr::InvalidDigit),
            },
            10 => b
                .checked_sub(b'0')
                .filter(|&d| d <= 9)
                .map(u64::from)
                .ok_or(NumErr::InvalidDigit)?,
            16 => hex_nibble(b).map(u64::from).ok_or(NumErr::InvalidDigit)?,
            _ => return Err(NumErr::InvalidDigit),
        };
        val = val
            .checked_mul(base)
            .and_then(|v| v.checked_add(d))
            .ok_or(NumErr::Overflow)?;
        count += 1;
    }
    if count == 0 {
        return Err(NumErr::Empty);
    }
    Ok(val)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;
    use billet_span::SourceMap;

    fn lex_src(src: &[u8]) -> (TokenStream, DiagBag) {
        let mut sm = SourceMap::new();
        let Some(fid) = sm.add_file("test.blt", src.to_vec()) else {
            panic!("failed to add file");
        };
        let mut interner = StringInterner::new();
        let mut diags = DiagBag::new();
        let ts = lex(fid, src, &mut interner, &mut diags);
        (ts, diags)
    }

    #[test]
    fn rejects_multibyte_utf8_char_with_single_e0007() {
        let (_, diags) = lex_src("val c: byte = 'я';".as_bytes());
        let codes: Vec<&str> = diags.items().iter().map(|d| d.code).collect();
        assert_eq!(codes, vec!["E0007"]);
    }

    #[test]
    fn rejects_embedded_nul() {
        let (_, diags) = lex_src(b"val x = 1\0val y = 2");
        assert!(diags.has_errors());
        assert!(diags.items().iter().any(|d| d.code == "E0001"));
    }

    #[test]
    fn rejects_invalid_hex_escape() {
        let (_, diags) = lex_src(br#"val s = "\xZZ""#);
        assert!(diags.has_errors());
        assert!(diags.items().iter().any(|d| d.code == "E0004"));
    }

    #[test]
    fn rejects_u64_overflow_and_empty_hex() {
        let (_, d1) = lex_src(b"val x = 18446744073709551616");
        assert!(d1.has_errors());
        assert!(d1.items().iter().any(|d| d.code == "E0009"));

        let (_, d2) = lex_src(b"val x = 0x_");
        assert!(d2.has_errors());
        assert!(d2.items().iter().any(|d| d.code == "E0008"));
    }

    #[test]
    fn handles_nested_block_comments_and_vol_keywords() {
        let (ts, diags) = lex_src(b"/* outer /* inner */ still */ ld.vol st.vol");
        assert!(!diags.has_errors());
        let kinds: Vec<TokenKind> = ts.tokens.iter().map(|t| t.kind).collect();
        assert_eq!(
            kinds,
            vec![TokenKind::LdVol, TokenKind::StVol, TokenKind::Eof]
        );
    }

    #[test]
    fn rejects_unicode_surrogates_and_out_of_range_escapes() {
        let (_, d1) = lex_src(br#"val a = "\u{D800}""#);
        assert!(d1.has_errors(), "UTF-16 surrogate \\u{{D800}} must fail");
        assert!(d1.items().iter().any(|d| d.code == "E0005"));

        let (_, d2) = lex_src(br#"val b = "\u{DFFF}""#);
        assert!(d2.has_errors(), "UTF-16 surrogate \\u{{DFFF}} must fail");
        assert!(d2.items().iter().any(|d| d.code == "E0005"));

        let (_, d3) = lex_src(br#"val c = "\u{110000}""#);
        assert!(d3.has_errors(), "out-of-range \\u{{110000}} must fail");
        assert!(d3.items().iter().any(|d| d.code == "E0005"));
    }

    #[test]
    fn alg17_rejects_raw_cr_in_string_and_char_allows_crlf_between_tokens() {
        let (_, d_str) = lex_src(b"val s = \"hello\rworld\"");
        assert!(d_str.has_errors(), "raw \\r in string literal must fail");
        assert!(d_str.items().iter().any(|d| d.code == "E0006"));

        let (_, d_chr) = lex_src(b"val c = '\r'");
        assert!(d_chr.has_errors(), "raw \\r in char literal must fail");
        assert!(d_chr.items().iter().any(|d| d.code == "E0007"));

        let (_, d_ok) = lex_src(b"val a = \"ok\\r\"\r\nval b = '\\r'\r\n");
        assert!(
            !d_ok.has_errors(),
            "CRLF between tokens and escaped \\r must pass"
        );
    }
}
