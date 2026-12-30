//! Source text normalization, byte spans, syntax diagnostics, and UTF-16 line/column indexing.

use std::fmt;

/// Half-open UTF-8 byte offset range `[start, end)` within a [`SourceText`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Span {
    pub start: u32,
    pub end: u32,
}

impl Span {
    #[must_use]
    pub const fn new(start: u32, end: u32) -> Self {
        Self { start, end }
    }

    #[must_use]
    pub const fn len(self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }
}

/// 1-based line and 1-based UTF-16 code-unit column position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Position {
    pub line: u32,
    pub column: u32,
}

/// Syntax diagnostic reported during ABAP or CDS lexing/parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError {
    pub message: String,
    pub span: Span,
}

impl SyntaxError {
    #[must_use]
    pub fn new(message: impl Into<String>, span: Span) -> Self {
        Self {
            message: message.into(),
            span,
        }
    }
}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}..{})",
            self.message, self.span.start, self.span.end
        )
    }
}

/// LF-normalized UTF-8 source buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceText {
    text: String,
}

impl SourceText {
    /// Wrap source text while preserving exact byte and UTF-16 offsets (including `\r\n` lines
    /// so Quick Fixes and editor diagnostics map 1:1 back to the caller's original buffer).
    #[must_use]
    pub fn from_normalized(input: impl Into<String>) -> Self {
        Self { text: input.into() }
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.text.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

/// Fast byte-offset to 1-based `(line, utf16_column)` lookup table.
#[derive(Debug, Clone)]
pub struct LineIndex<'a> {
    text: &'a str,
    line_starts: Vec<u32>,
}

impl<'a> LineIndex<'a> {
    #[must_use]
    pub fn new(text: &'a str) -> Self {
        let mut line_starts = vec![0u32];
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push((idx + 1) as u32);
            }
        }
        Self { text, line_starts }
    }

    #[must_use]
    pub fn position(&self, byte_offset: u32) -> Position {
        let clamped = (byte_offset as usize).min(self.text.len()) as u32;
        let line_idx = match self.line_starts.binary_search(&clamped) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line_start = self.line_starts[line_idx] as usize;
        let target = clamped as usize;
        let prefix = &self.text[line_start..target];
        let col_u16: u32 = if prefix.is_ascii() {
            prefix.len() as u32
        } else {
            prefix.encode_utf16().count() as u32
        };
        Position {
            line: (line_idx as u32) + 1,
            column: col_u16 + 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_crlf_byte_offsets() {
        let src = SourceText::from_normalized("a\r\nb\nc");
        assert_eq!(src.text(), "a\r\nb\nc");
        let li = LineIndex::new(src.text());
        assert_eq!(li.position(3), Position { line: 2, column: 1 });
    }

    #[test]
    fn computes_utf16_line_and_column() {
        let text = "hello\n😀world";
        let li = LineIndex::new(text);
        assert_eq!(li.position(0), Position { line: 1, column: 1 });
        assert_eq!(li.position(5), Position { line: 1, column: 6 });
        assert_eq!(li.position(6), Position { line: 2, column: 1 });
        // 😀 is 4 UTF-8 bytes and 2 UTF-16 code units -> 'w' is at byte 10, col 3
        assert_eq!(li.position(10), Position { line: 2, column: 3 });
    }
}
