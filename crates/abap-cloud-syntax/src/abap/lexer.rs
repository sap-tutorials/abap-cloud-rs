//! Clean-room lossless ABAP Cloud lexer.
//!
//! Produces a contiguous sequence of `(SyntaxKind, start..end)` tokens covering every byte
//! of the LF-normalized input, including whitespace, comments, pragmas, string literals,
//! and arbitrarily nested string templates (`|...|` with `{ ... }` interpolations).

use super::kind::SyntaxKind;
use crate::{Span, SyntaxError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawToken {
    pub kind: SyntaxKind,
    pub start: u32,
    pub end: u32,
}

impl RawToken {
    #[must_use]
    pub fn text(self, src: &str) -> &str {
        &src[self.start as usize..self.end as usize]
    }
}

pub(crate) fn lex(src: &str) -> (Vec<RawToken>, Vec<SyntaxError>) {
    let mut lexer = Lexer::new(src);
    lexer.run();
    (lexer.tokens, lexer.errors)
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    at_line_start: bool,
    /// Depth of active string-template `{ ... }` interpolations.
    template_depth: usize,
    tokens: Vec<RawToken>,
    errors: Vec<SyntaxError>,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            at_line_start: true,
            template_depth: 0,
            tokens: Vec::with_capacity(src.len() / 4),
            errors: Vec::new(),
        }
    }

    fn push(&mut self, kind: SyntaxKind, start: usize, end: usize) {
        self.tokens.push(RawToken {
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

            // Newline (`\n`, `\r\n`, or standalone `\r`)
            if b == b'\n' || b == b'\r' {
                self.pos += 1;
                if b == b'\r' && self.peek() == Some(b'\n') {
                    self.pos += 1;
                }
                self.push(SyntaxKind::Newline, start, self.pos);
                self.at_line_start = true;
                continue;
            }

            // Column-1 `*` full-line comment (only when not inside a string template interpolation)
            if b == b'*' && self.at_line_start && self.template_depth == 0 {
                self.advance_to_eol();
                self.push(SyntaxKind::StarComment, start, self.pos);
                self.at_line_start = false;
                continue;
            }

            // Horizontal whitespace
            if b == b' ' || b == b'\t' {
                while let Some(c) = self.peek() {
                    if c == b' ' || c == b'\t' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                self.push(SyntaxKind::Whitespace, start, self.pos);
                self.at_line_start = false;
                continue;
            }

            self.at_line_start = false;

            // Inline comments: `"!` doc comment, `"#EC` pseudo-comment, `"` regular comment
            if b == b'"' {
                let kind = if self.peek_at(1) == Some(b'!') {
                    SyntaxKind::DocComment
                } else if self.src[self.pos..].starts_with("\"#EC") {
                    SyntaxKind::PseudoComment
                } else {
                    SyntaxKind::QuoteComment
                };
                self.advance_to_eol();
                self.push(kind, start, self.pos);
                continue;
            }

            // Character literal `'...'` (with `''` escape)
            if b == b'\'' {
                self.lex_quoted(b'\'', SyntaxKind::CharLiteral);
                continue;
            }

            // String literal `` `...` `` (with `` `` `` escape)
            if b == b'`' {
                self.lex_quoted(b'`', SyntaxKind::StringLiteral);
                continue;
            }

            // String template `|...|` or `|...{`
            if b == b'|' {
                self.lex_template_segment(false);
                continue;
            }

            // Closing `}` of an active string template interpolation -> `} ... {` or `} ... |`
            if b == b'}' && self.template_depth > 0 {
                self.lex_template_segment(true);
                continue;
            }

            // Pragma `##...`
            if b == b'#' && self.peek_at(1) == Some(b'#') {
                self.pos += 2;
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'[' | b']') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                self.push(SyntaxKind::Pragma, start, self.pos);
                continue;
            }

            // Single `#` (type-inference placeholder in constructor expressions like `VALUE #( ... )`)
            if b == b'#' {
                self.pos += 1;
                self.push(SyntaxKind::Operator, start, self.pos);
                continue;
            }

            // Field symbol `<ident>` (e.g. `<fs>`, `<lfs_row>`, `</dmo/fs>`)
            if b == b'<'
                && let Some(end) = self.try_field_symbol()
            {
                self.pos = end;
                self.push(SyntaxKind::Ident, start, self.pos);
                continue;
            }

            // Namespaced identifier `/ns/name` (e.g. `/dmo/travel`, `/ui2/cl_json`)
            if b == b'/'
                && let Some(end) = self.try_namespaced_ident()
            {
                self.pos = end;
                self.push(SyntaxKind::Word, start, self.pos);
                continue;
            }

            // Integer literal (ABAP decimals are quoted `'12.34'`; `.` terminates statements)
            if b.is_ascii_digit() {
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                self.push(SyntaxKind::Number, start, self.pos);
                continue;
            }

            // Standalone CDS/RAP association prefix `\_Assoc` (when not immediately glued after an identifier like `ZI_Root\_Assoc`)
            if b == b'\\'
                && self.peek_at(1).is_some_and(is_word_start)
                && !self
                    .pos
                    .checked_sub(1)
                    .is_some_and(|p| is_word_continue(self.bytes[p]))
            {
                self.pos += 1;
                while self.peek().is_some_and(is_word_continue) {
                    self.pos += 1;
                }
                self.push(SyntaxKind::Word, start, self.pos);
                continue;
            }

            // Identifier / keyword word (letters, `_`, `%` for RAP derived components like `%cid`, `%tky`, `%control`)
            if is_word_start(b) {
                self.pos += 1;
                while let Some(c) = self.peek() {
                    if is_word_continue(c) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                self.push(SyntaxKind::Word, start, self.pos);
                continue;
            }

            // Multi-character & single-character operators, selectors, and punctuation
            match b {
                b'(' => {
                    self.pos += 1;
                    self.push(SyntaxKind::LParen, start, self.pos);
                }
                b')' => {
                    self.pos += 1;
                    self.push(SyntaxKind::RParen, start, self.pos);
                }
                b'[' => {
                    self.pos += 1;
                    self.push(SyntaxKind::LBracket, start, self.pos);
                }
                b']' => {
                    self.pos += 1;
                    self.push(SyntaxKind::RBracket, start, self.pos);
                }
                b',' => {
                    self.pos += 1;
                    self.push(SyntaxKind::Comma, start, self.pos);
                }
                b':' => {
                    self.pos += 1;
                    self.push(SyntaxKind::Colon, start, self.pos);
                }
                b'.' => {
                    self.pos += 1;
                    self.push(SyntaxKind::Period, start, self.pos);
                }
                b'@' => {
                    self.pos += 1;
                    self.push(SyntaxKind::At, start, self.pos);
                }
                b'~' => {
                    self.pos += 1;
                    self.push(SyntaxKind::Selector, start, self.pos);
                }
                b'-' => {
                    if self.peek_at(1) == Some(b'>') {
                        self.pos += 2;
                        self.push(SyntaxKind::Selector, start, self.pos);
                    } else if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                        self.push(SyntaxKind::Operator, start, self.pos);
                    } else {
                        self.pos += 1;
                        self.push(SyntaxKind::Dash, start, self.pos);
                    }
                }
                b'=' => {
                    if self.peek_at(1) == Some(b'>') {
                        self.pos += 2;
                        self.push(SyntaxKind::Selector, start, self.pos);
                    } else {
                        self.pos += 1;
                        self.push(SyntaxKind::Operator, start, self.pos);
                    }
                }
                b'+' => {
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                    self.push(SyntaxKind::Operator, start, self.pos);
                }
                b'*' => {
                    if matches!(self.peek_at(1), Some(b'*' | b'=')) {
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                    self.push(SyntaxKind::Operator, start, self.pos);
                }
                b'/' => {
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                    self.push(SyntaxKind::Operator, start, self.pos);
                }
                b'&' => {
                    if self.peek_at(1) == Some(b'&') {
                        if self.peek_at(2) == Some(b'=') {
                            self.pos += 3;
                        } else {
                            self.pos += 2;
                        }
                    } else {
                        self.pos += 1;
                    }
                    self.push(SyntaxKind::Operator, start, self.pos);
                }
                b'<' => {
                    if matches!(self.peek_at(1), Some(b'=' | b'>')) {
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                    self.push(SyntaxKind::Operator, start, self.pos);
                }
                b'>' => {
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                    self.push(SyntaxKind::Operator, start, self.pos);
                }
                b'?' => {
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                    self.push(SyntaxKind::Operator, start, self.pos);
                }
                b'!' => {
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                        self.push(SyntaxKind::Operator, start, self.pos);
                    } else {
                        self.pos += 1;
                        self.push(SyntaxKind::UnknownToken, start, self.pos);
                    }
                }
                _ => {
                    // Advance one full UTF-8 character so multi-byte characters never split.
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

    fn advance_to_eol(&mut self) {
        while let Some(c) = self.peek() {
            if c == b'\n' || c == b'\r' {
                break;
            }
            self.pos += 1;
        }
    }

    fn lex_quoted(&mut self, quote: u8, kind: SyntaxKind) {
        let start = self.pos;
        self.pos += 1; // opening quote
        while let Some(c) = self.peek() {
            if c == quote {
                self.pos += 1;
                if self.peek() == Some(quote) {
                    self.pos += 1; // doubled escape
                    continue;
                }
                self.push(kind, start, self.pos);
                return;
            }
            if c == b'\n' || c == b'\r' {
                // ABAP char/string literals cannot span lines
                break;
            }
            self.pos += 1;
        }
        self.errors.push(SyntaxError::new(
            if quote == b'\'' {
                "unterminated character literal"
            } else {
                "unterminated string literal"
            },
            Span::new(start as u32, self.pos as u32),
        ));
        self.push(kind, start, self.pos);
    }

    fn lex_template_segment(&mut self, resuming: bool) {
        let start = self.pos;
        self.pos += 1; // consume opening `|` or resuming `}`
        while let Some(c) = self.peek() {
            if c == b'\\' {
                // Skip escaped character (`\{`, `\}`, `\|`, `\\`, `\n`, `\r`, `\t`)
                self.pos += 1;
                if self.pos < self.bytes.len() {
                    let ch_len = self.src[self.pos..]
                        .chars()
                        .next()
                        .map_or(1, char::len_utf8);
                    self.pos += ch_len;
                }
                continue;
            }
            if c == b'{' {
                self.pos += 1;
                if !resuming {
                    self.template_depth += 1;
                    self.push(SyntaxKind::TemplateHead, start, self.pos);
                } else {
                    self.push(SyntaxKind::TemplateMiddle, start, self.pos);
                }
                return;
            }
            if c == b'|' {
                self.pos += 1;
                if resuming {
                    self.template_depth = self.template_depth.saturating_sub(1);
                    self.push(SyntaxKind::TemplateTail, start, self.pos);
                } else {
                    self.push(SyntaxKind::TemplateFull, start, self.pos);
                }
                return;
            }
            self.pos += 1;
        }

        // Unterminated string template
        if resuming {
            self.template_depth = self.template_depth.saturating_sub(1);
        }
        self.errors.push(SyntaxError::new(
            "unterminated string template",
            Span::new(start as u32, self.pos as u32),
        ));
        self.push(
            if resuming {
                SyntaxKind::TemplateTail
            } else {
                SyntaxKind::TemplateFull
            },
            start,
            self.pos,
        );
    }

    fn try_field_symbol(&self) -> Option<usize> {
        let mut i = self.pos + 1;
        let first = *self.bytes.get(i)?;
        if !(first.is_ascii_alphabetic() || first == b'_' || first == b'/') {
            return None;
        }
        while let Some(&c) = self.bytes.get(i) {
            if c == b'>' {
                return (i > self.pos + 1).then_some(i + 1);
            }
            if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'/' | b'-') {
                i += 1;
            } else {
                return None;
            }
        }
        None
    }

    fn try_namespaced_ident(&self) -> Option<usize> {
        // Matches `/<ns>/<name>` where `<ns>` is 1..=10 alnum/_ chars and `<name>` starts with letter/_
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
        i += 1; // second '/'
        let name_start = i;
        let first = *self.bytes.get(i)?;
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return None;
        }
        while let Some(&c) = self.bytes.get(i) {
            if c.is_ascii_alphanumeric() || c == b'_' {
                i += 1;
            } else {
                break;
            }
        }
        (i > name_start).then_some(i)
    }
}

#[inline]
const fn is_word_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'%'
}

#[inline]
const fn is_word_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'%'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lossless_round_trip_with_templates_and_comments() {
        let src = "* header comment\nDATA(lv_msg) = |Hi { lv_name WIDTH = 10 }!|. \"! doc\n";
        let (toks, errs) = lex(src);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");
        let reconstructed: String = toks.iter().map(|t| t.text(src)).collect();
        assert_eq!(reconstructed, src);
        assert!(toks.iter().any(|t| t.kind == SyntaxKind::StarComment));
        assert!(toks.iter().any(|t| t.kind == SyntaxKind::TemplateHead));
        assert!(toks.iter().any(|t| t.kind == SyntaxKind::TemplateTail));
        assert!(toks.iter().any(|t| t.kind == SyntaxKind::DocComment));
    }

    #[test]
    fn lexes_namespaced_and_field_symbol_tokens() {
        let src = "ASSIGN /ui2/cl_json=>serialize( ) TO <lfs_row>.\n";
        let (toks, errs) = lex(src);
        assert!(errs.is_empty());
        assert!(
            toks.iter()
                .any(|t| t.kind == SyntaxKind::Word && t.text(src) == "/ui2/cl_json")
        );
        assert!(
            toks.iter()
                .any(|t| t.kind == SyntaxKind::Selector && t.text(src) == "=>")
        );
        assert!(
            toks.iter()
                .any(|t| t.kind == SyntaxKind::Ident && t.text(src) == "<lfs_row>")
        );
    }
}
