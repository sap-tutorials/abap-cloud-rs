//! Source locations, UTF-16 offset mapping, Quick Fixes, and structured diagnostics.

use abap_cloud_syntax::{LineIndex, Span};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// Fast byte-offset <-> UTF-16 code-unit mapper for normalized UTF-8 source text.
/// Zero allocation when input is pure ASCII; O(N) prefix table when multi-byte UTF-8 is present.
#[derive(Debug, Clone)]
pub struct Utf16Map {
    ascii_len: Option<usize>,
    /// Present only for non-ASCII inputs: `byte_to_u16[byte_idx]` gives cumulative UTF-16 units.
    byte_to_u16: Vec<u32>,
}

impl Utf16Map {
    #[must_use]
    pub fn new(text: &str) -> Self {
        if text.is_ascii() {
            return Self {
                ascii_len: Some(text.len()),
                byte_to_u16: Vec::new(),
            };
        }
        let mut table = vec![0u32; text.len() + 1];
        let mut u16_pos = 0u32;
        for (byte_idx, ch) in text.char_indices() {
            let ch_bytes = ch.len_utf8();
            let ch_u16 = ch.len_utf16() as u32;
            for slot in &mut table[byte_idx..byte_idx + ch_bytes] {
                *slot = u16_pos;
            }
            u16_pos += ch_u16;
        }
        table[text.len()] = u16_pos;
        Self {
            ascii_len: None,
            byte_to_u16: table,
        }
    }

    #[must_use]
    pub fn byte_to_utf16(&self, byte_offset: u32) -> u32 {
        let b = byte_offset as usize;
        if let Some(len) = self.ascii_len {
            return b.min(len) as u32;
        }
        let clamped = b.min(self.byte_to_u16.len().saturating_sub(1));
        self.byte_to_u16[clamped]
    }
}

/// Convert a 0-based UTF-16 code-unit offset in `text` back to a valid UTF-8 byte index.
#[must_use]
pub fn utf16_to_byte_offset(text: &str, target_utf16: u32) -> usize {
    if text.is_ascii() {
        return (target_utf16 as usize).min(text.len());
    }
    let mut cur_u16 = 0u32;
    for (byte_idx, ch) in text.char_indices() {
        if cur_u16 >= target_utf16 {
            return byte_idx;
        }
        cur_u16 += ch.len_utf16() as u32;
    }
    text.len()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceLoc {
    pub file: String,
    /// 1-based line number.
    pub line: u32,
    /// 1-based UTF-16 column.
    pub column: u32,
    pub end_line: u32,
    pub end_column: u32,
    pub start_byte: u32,
    pub end_byte: u32,
    /// 0-based UTF-16 document offset (matches JS String / CodeMirror 6 positions).
    pub start_utf16: u32,
    pub end_utf16: u32,
}

impl SourceLoc {
    #[must_use]
    pub fn from_span_utf16(
        file: &str,
        line_index: &LineIndex<'_>,
        u16_map: &Utf16Map,
        span: Span,
    ) -> Self {
        let start = line_index.position(span.start);
        let end = line_index.position(span.end);
        Self {
            file: file.to_string(),
            line: start.line,
            column: start.column,
            end_line: end.line,
            end_column: end.column,
            start_byte: span.start,
            end_byte: span.end,
            start_utf16: u16_map.byte_to_utf16(span.start),
            end_utf16: u16_map.byte_to_utf16(span.end),
        }
    }

    #[must_use]
    pub fn from_span(file: &str, line_index: &LineIndex<'_>, span: Span) -> Self {
        let start = line_index.position(span.start);
        let end = line_index.position(span.end);
        Self {
            file: file.to_string(),
            line: start.line,
            column: start.column,
            end_line: end.line,
            end_column: end.column,
            start_byte: span.start,
            end_byte: span.end,
            start_utf16: span.start,
            end_utf16: span.end,
        }
    }

    #[must_use]
    pub fn synthetic(file: &str) -> Self {
        Self {
            file: file.to_string(),
            line: 1,
            column: 1,
            end_line: 1,
            end_column: 1,
            start_byte: 0,
            end_byte: 0,
            start_utf16: 0,
            end_utf16: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickFix {
    pub title: String,
    pub start_byte: u32,
    pub end_byte: u32,
    pub start_utf16: u32,
    pub end_utf16: u32,
    pub replacement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudDiagnostic {
    pub code: String,
    pub severity: Severity,
    pub message: String,
    pub loc: SourceLoc,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quick_fix: Option<QuickFix>,
}

/// Summary of a deterministic [`QuickFix`] applied to a source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppliedQuickFix {
    pub code: String,
    pub title: String,
    pub line: u32,
}

/// Deterministically apply non-overlapping [`QuickFix`] edits to `content`.
///
/// Normalizes line endings to match [`abap_cloud_syntax::SourceText::from_normalized`] before splicing
/// UTF-16 ranges in reverse offset order, then preserves CRLF if the original `content` used `\r\n`.
/// When `filter_codes` is non-empty, only diagnostics whose `code` matches (case-insensitively)
/// are applied.
#[must_use]
pub fn apply_quick_fixes(
    content: &str,
    diagnostics: &[CloudDiagnostic],
    filter_codes: &[String],
) -> (String, Vec<AppliedQuickFix>) {
    let mut edits: Vec<(u32, u32, &str, &str, &str, u32)> = Vec::new();
    for d in diagnostics {
        let Some(qf) = &d.quick_fix else {
            continue;
        };
        if !filter_codes.is_empty() && !filter_codes.iter().any(|c| c.eq_ignore_ascii_case(&d.code))
        {
            continue;
        }
        edits.push((
            qf.start_utf16,
            qf.end_utf16,
            qf.replacement.as_str(),
            d.code.as_str(),
            qf.title.as_str(),
            d.loc.line,
        ));
    }

    if edits.is_empty() {
        return (content.to_owned(), Vec::new());
    }

    // Sort descending by start_utf16 (then end_utf16) so splices preserve earlier offsets.
    edits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let mut u16_buf: Vec<u16> = content.encode_utf16().collect();
    let mut last_start = u16_buf.len() + 1;
    let mut last_was_insert = false;
    let mut applied = Vec::new();

    for (start_u16, end_u16, replacement, code, title, line) in edits {
        let su = start_u16 as usize;
        let eu = end_u16 as usize;
        let dup_zero_insert = su == eu && last_was_insert && su == last_start;
        if !dup_zero_insert && su <= eu && eu <= u16_buf.len() && eu <= last_start {
            let repl_u16: Vec<u16> = replacement.encode_utf16().collect();
            u16_buf.splice(su..eu, repl_u16);
            last_start = su;
            last_was_insert = su == eu;
            applied.push(AppliedQuickFix {
                code: code.to_owned(),
                title: title.to_owned(),
                line,
            });
        }
    }

    applied.reverse();
    let updated = String::from_utf16_lossy(&u16_buf);
    (updated, applied)
}
