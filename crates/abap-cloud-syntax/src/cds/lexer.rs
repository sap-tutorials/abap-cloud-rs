//! Clean-room lossless lexer for the ABAP CDS dialect family
//! (`DDLS`, `DDLX`, `DCL`, `BDEF`, `SRVD`).

use super::kind::SyntaxKind;
use crate::{Span, SyntaxError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawCdsToken {
    pub kind: SyntaxKind,
    pub start: u32,
    pub end: u32,
}

impl RawCdsToken {
    #[must_use]
    pub fn text(self, src: &str) -> &str {
        &src[self.start as usize..self.end as usize]
    }
}

pub(crate) fn lex(src: &str) -> (Vec<RawCdsToken>, Vec<SyntaxError>) {
    let mut lexer = CdsLexer::new(src);
    lexer.run();
    (lexer.tokens, lexer.errors)
}

struct CdsLexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    tokens: Vec<RawCdsToken>,
    errors: Vec<SyntaxError>,
}

impl<'a> CdsLexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            tokens: Vec::with_capacity(src.len() / 4),
            errors: Vec::new(),
        }
    }

    fn push(&mut self, kind: SyntaxKind, start: usize, end: usize) {
        self.tokens.push(RawCdsToken {
            kind,
            start: start as u32,
            end: end as u32,
        });
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn run(&mut self) {
        while let Some(b) = self.peek() {
            let start = self.pos;

            if b == b'\n' || b == b'\r' {
                self.pos += 1;
                if b == b'\r' && self.peek() == Some(b'\n') {
                    self.pos += 1;
                }
                self.push(SyntaxKind::Newline, start, self.pos);
                continue;
            }

            if b == b' ' || b == b'\t' {
                while matches!(self.peek(), Some(b' ' | b'\t')) {
                    self.pos += 1;
                }
                self.push(SyntaxKind::Whitespace, start, self.pos);
                continue;
            }

            // Line comments `// ...` or `-- ...`
            if (b == b'/' && self.peek_at(1) == Some(b'/'))
                || (b == b'-' && self.peek_at(1) == Some(b'-'))
            {
                self.pos += 2;
                while let Some(c) = self.peek() {
                    if c == b'\n' || c == b'\r' {
                        break;
                    }
                    self.pos += 1;
                }
                self.push(SyntaxKind::LineComment, start, self.pos);
                continue;
            }

            // Block comment `/* ... */`
            if b == b'/' && self.peek_at(1) == Some(b'*') {
                self.pos += 2;
                let mut closed = false;
                while self.pos < self.bytes.len() {
                    if self.peek() == Some(b'*') && self.peek_at(1) == Some(b'/') {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    self.errors.push(SyntaxError::new(
                        "unterminated block comment",
                        Span::new(start as u32, self.pos as u32),
                    ));
                }
                self.push(SyntaxKind::BlockComment, start, self.pos);
                continue;
            }

            // Single-quoted string literal `'...'` (with `''` escape)
            if b == b'\'' {
                self.pos += 1;
                let mut closed = false;
                while let Some(c) = self.peek() {
                    if c == b'\'' {
                        self.pos += 1;
                        if self.peek() == Some(b'\'') {
                            self.pos += 1;
                            continue;
                        }
                        closed = true;
                        break;
                    }
                    if c == b'\n' {
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    self.errors.push(SyntaxError::new(
                        "unterminated string literal",
                        Span::new(start as u32, self.pos as u32),
                    ));
                }
                self.push(SyntaxKind::String, start, self.pos);
                continue;
            }

            // Annotations `@<` or `@`
            if b == b'@' {
                if self.peek_at(1) == Some(b'<') {
                    self.pos += 2;
                    self.push(SyntaxKind::AtLt, start, self.pos);
                } else {
                    self.pos += 1;
                    self.push(SyntaxKind::At, start, self.pos);
                }
                continue;
            }

            // Enum value `#HIGH`, `#NONE`, `#CHECK`, ...
            if b == b'#' && self.peek_at(1).is_some_and(is_ident_start) {
                self.pos += 1;
                while self.peek().is_some_and(is_ident_continue) {
                    self.pos += 1;
                }
                self.push(SyntaxKind::EnumValue, start, self.pos);
                continue;
            }

            // Built-in `$projection`, `$parameters`, `$session`, `$self`, ...
            if b == b'$' && self.peek_at(1).is_some_and(is_ident_start) {
                self.pos += 1;
                while self.peek().is_some_and(is_ident_continue) {
                    self.pos += 1;
                }
                self.push(SyntaxKind::DollarIdent, start, self.pos);
                continue;
            }

            // Namespaced identifier `/dmo/travel`
            if b == b'/'
                && let Some(end) = self.try_namespaced_ident()
            {
                self.pos = end;
                self.push(SyntaxKind::Ident, start, self.pos);
                continue;
            }

            // BDEF association reference `\_Booking`
            if b == b'\\' && self.peek_at(1).is_some_and(is_ident_start) {
                self.pos += 1;
                while self.peek().is_some_and(is_ident_continue) {
                    self.pos += 1;
                }
                self.push(SyntaxKind::Ident, start, self.pos);
                continue;
            }

            // Number (`123` or `123.45`, avoiding eating `..` in cardinality `0..*`)
            if b.is_ascii_digit() {
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
                if self.peek() == Some(b'.') && self.peek_at(1).is_some_and(|c| c.is_ascii_digit())
                {
                    self.pos += 1;
                    while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                        self.pos += 1;
                    }
                }
                self.push(SyntaxKind::Number, start, self.pos);
                continue;
            }

            // Plain identifier / keyword
            if is_ident_start(b) {
                self.pos += 1;
                while self.peek().is_some_and(is_ident_continue) {
                    self.pos += 1;
                }
                self.push(SyntaxKind::Ident, start, self.pos);
                continue;
            }

            // Multi-char & single-char punctuation
            match b {
                b'.' if self.peek_at(1) == Some(b'.') => {
                    self.pos += 2;
                    self.push(SyntaxKind::Punct, start, self.pos);
                }
                b'<' if matches!(self.peek_at(1), Some(b'=' | b'>')) => {
                    self.pos += 2;
                    self.push(SyntaxKind::Punct, start, self.pos);
                }
                b'>' | b'!' if self.peek_at(1) == Some(b'=') => {
                    self.pos += 2;
                    self.push(SyntaxKind::Punct, start, self.pos);
                }
                b'{' | b'}' | b'(' | b')' | b'[' | b']' | b',' | b';' | b':' | b'.' | b'='
                | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'#' | b'?' | b'\\' => {
                    self.pos += 1;
                    self.push(SyntaxKind::Punct, start, self.pos);
                }
                _ => {
                    let ch_len = self.src[self.pos..]
                        .chars()
                        .next()
                        .map_or(1, char::len_utf8);
                    self.pos += ch_len;
                    self.push(SyntaxKind::UnknownToken, start, self.pos);
                }
            }
        }
    }

    fn try_namespaced_ident(&self) -> Option<usize> {
        let mut i = self.pos + 1;
        let ns_start = i;
        while let Some(&c) = self.bytes.get(i) {
            if c.is_ascii_alphanumeric() || c == b'_' {
                i += 1;
            } else {
                break;
            }
        }
        if i == ns_start || self.bytes.get(i) != Some(&b'/') {
            return None;
        }
        i += 1;
        let name_start = i;
        let first = *self.bytes.get(i)?;
        if !is_ident_start(first) {
            return None;
        }
        while let Some(&c) = self.bytes.get(i) {
            if is_ident_continue(c) {
                i += 1;
            } else {
                break;
            }
        }
        (i > name_start).then_some(i)
    }
}

#[inline]
const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[inline]
const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
