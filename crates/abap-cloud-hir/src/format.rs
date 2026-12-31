//! Pure-Rust `Shift+F1` Pretty Printer for ABAP Cloud and the CDS family (`DDLS`, `BDEF`, `DCL`, `DDLX`, `SRVD`).
//!
//! Uses `abap-cloud-syntax`'s lossless syntax tree so **only genuine contextual keywords**
//! are uppercased in ABAP (never mangling identifiers named `data`, `result`, or `key`,
//! string literals, string templates, or comments!) while applying clean 2-space structural indentation.

use abap_cloud_syntax::SourceText;
use abap_cloud_syntax::abap::SyntaxKind as AK;
use rowan::NodeOrToken;

use crate::lower::detect_cds_dialect_with_content;

#[must_use]
pub fn format_source(file_name: &str, content: &str) -> String {
    let src = SourceText::from_normalized(content);
    if let Some(dialect) = detect_cds_dialect_with_content(file_name, src.text()) {
        return format_cds_source(&src, dialect);
    }
    format_abap_source(&src)
}

fn format_abap_source(src: &SourceText) -> String {
    let parse = abap_cloud_syntax::abap::parse(src);
    let root = parse.syntax();

    // Pass 1: Losslessly uppercase contextual `AK::Keyword` tokens (preserving every other byte!)
    let mut cased = String::with_capacity(src.text().len());
    for elem in root.descendants_with_tokens() {
        if let NodeOrToken::Token(tok) = elem {
            if tok.kind() == AK::Keyword {
                cased.push_str(&tok.text().to_ascii_uppercase());
            } else {
                cased.push_str(tok.text());
            }
        }
    }

    // Pass 2: Line-by-line structural block indentation (2 spaces per nesting level),
    // keeping `*` column-1 full-line comments anchored at column 0 and preserving multi-line string templates!
    let mut out = String::with_capacity(cased.len() + 64);
    let mut indent: i32 = 0;
    let mut continuation_indent: i32 = 0;
    let mut in_multiline_template = false;
    let mut in_class_section = false;

    for raw_line in cased.split('\n') {
        let trimmed_end = raw_line.trim_end();
        if trimmed_end.is_empty() {
            out.push('\n');
            continue;
        }

        // Column-1 `*` comment stays at column 0 in ABAP!
        if trimmed_end.starts_with('*') && !in_multiline_template {
            out.push_str(trimmed_end);
            out.push('\n');
            continue;
        }

        if in_multiline_template {
            out.push_str(trimmed_end);
            out.push('\n');
            if count_unescaped_pipes(trimmed_end) % 2 == 1 {
                in_multiline_template = false;
            }
            continue;
        }

        let trimmed = trimmed_end.trim_start();
        let first_word = leading_abap_word(trimmed);
        let second_word = second_abap_word(trimmed);

        let is_section_hdr = matches!(first_word.as_str(), "PUBLIC" | "PROTECTED" | "PRIVATE")
            && second_word == "SECTION";

        // Pre-dedent closing / middle block keywords
        let pre_dedent = match first_word.as_str() {
            "ENDCLASS" => {
                let d = if in_class_section { 2 } else { 1 };
                in_class_section = false;
                d
            }
            "ENDINTERFACE" | "ENDMETHOD" | "ENDIF" | "ENDDO" | "ENDWHILE" | "ENDLOOP" | "ENDAT"
            | "ENDTRY" | "ENDSELECT" | "END-TEST-SEAM" | "END-TEST-INJECTION" => 1,
            _ if is_section_hdr => i32::from(in_class_section),
            "ELSEIF" | "ELSE" | "CATCH" | "CLEANUP" => 1,
            "WHEN" => 1,
            "END" if second_word == "OF" => 1,
            _ => 0,
        };

        if is_section_hdr {
            in_class_section = true;
        }

        // Special align for `ENDCASE`: if inside `WHEN` body, dedent back to `CASE`
        if first_word == "ENDCASE" {
            indent = (indent - 2).max(0);
        } else {
            indent = (indent - pre_dedent).max(0);
        }

        let effective_indent = (indent + continuation_indent).max(0) as usize * 2;
        for _ in 0..effective_indent {
            out.push(' ');
        }
        out.push_str(trimmed);
        out.push('\n');

        // Track multi-line string templates
        if count_unescaped_pipes(trimmed) % 2 == 1 {
            in_multiline_template = true;
        }

        // Post-indent opening / middle block keywords (only if statement closed or section opened)
        let code_no_comment = strip_inline_quote_comment(trimmed);
        let ends_with_period = code_no_comment.trim_end().ends_with('.');

        let post_indent = match first_word.as_str() {
            "CLASS"
                if !contains_word(code_no_comment, "DEFERRED")
                    && !contains_word(code_no_comment, "FRIENDS") =>
            {
                1
            }
            "INTERFACE" if !contains_word(code_no_comment, "DEFERRED") => 1,
            "PUBLIC" | "PROTECTED" | "PRIVATE" if second_word == "SECTION" => 1,
            "METHOD" => 1,
            "IF" | "ELSEIF" | "ELSE" => 1,
            "CASE" => 2, // `WHEN` dedents 1 and re-indents 1; `ENDCASE` dedents 2
            "WHEN" => 1,
            "DO" | "WHILE" | "LOOP" | "TRY" | "CATCH" | "CLEANUP" | "TEST-SEAM"
            | "TEST-INJECTION" => 1,
            "AT" if matches!(second_word.as_str(), "FIRST" | "LAST" | "NEW" | "END") => 1,
            "TYPES" | "DATA" | "CONSTANTS" | "CLASS-DATA"
                if second_word == "BEGIN" || contains_begin_of(code_no_comment) =>
            {
                1
            }
            _ => 0,
        };

        if ends_with_period {
            continuation_indent = 0;
            indent += post_indent;
        } else if continuation_indent == 0 && !trimmed.starts_with('"') {
            // Multi-line statement continuation (`SELECT ...`, `MODIFY ENTITIES ...`, `METHODS ...`)
            continuation_indent = 1;
            // If `IF cond` / `CLASS name DEFINITION` spans multiple lines before `.`, apply block indent when `.` arrives later
            if post_indent > 0 {
                indent += post_indent;
                continuation_indent = 0;
            }
        }
    }

    // `split('\n')` appends one `\n` per element, which always adds one extra trailing `\n`.
    if out.ends_with('\n') {
        out.pop();
    }
    out
}

fn format_cds_source(src: &SourceText, dialect: abap_cloud_syntax::cds::Dialect) -> String {
    let parse = abap_cloud_syntax::cds::parse(src, dialect);
    let root = parse.syntax();

    // Lowercase CDS keywords (`DEFINE VIEW ENTITY` -> `define view entity`) per ADT CDS conventions
    let mut cased = String::with_capacity(src.text().len());
    for elem in root.descendants_with_tokens() {
        if let NodeOrToken::Token(tok) = elem {
            if tok.kind() == abap_cloud_syntax::cds::SyntaxKind::Keyword {
                cased.push_str(&tok.text().to_ascii_lowercase());
            } else {
                cased.push_str(tok.text());
            }
        }
    }

    let mut out = String::with_capacity(cased.len() + 32);
    let mut brace_depth: i32 = 0;

    for raw_line in cased.split('\n') {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            out.push('\n');
            continue;
        }
        let starts_closing = trimmed.starts_with('}') || trimmed.starts_with(']');
        if starts_closing {
            brace_depth = (brace_depth - 1).max(0);
        }
        let extra = if !starts_closing
            && brace_depth == 0
            && (trimmed.starts_with("as ")
                || trimmed.starts_with("association ")
                || trimmed.starts_with("composition ")
                || trimmed.starts_with("inner ")
                || trimmed.starts_with("left ")
                || trimmed.starts_with("on ")
                || trimmed.starts_with("with "))
        {
            1
        } else {
            0
        };

        for _ in 0..((brace_depth + extra).max(0) as usize * 2) {
            out.push(' ');
        }
        out.push_str(trimmed);
        out.push('\n');

        let opens = trimmed.chars().filter(|&c| c == '{' || c == '[').count() as i32;
        let closes = trimmed.chars().filter(|&c| c == '}' || c == ']').count() as i32;
        let delta = opens - closes + i32::from(starts_closing);
        brace_depth = (brace_depth + delta).max(0);
    }

    if out.ends_with('\n') {
        out.pop();
    }
    out
}

fn leading_abap_word(line: &str) -> String {
    line.chars()
        .take_while(|c| c.is_ascii_alphabetic() || *c == '-')
        .collect::<String>()
        .to_ascii_uppercase()
}

fn second_abap_word(line: &str) -> String {
    let rest = line
        .trim_start_matches(|c: char| c.is_ascii_alphabetic() || c == '-' || c == ':')
        .trim_start();
    leading_abap_word(rest)
}

fn contains_word(line: &str, kw_upper: &str) -> bool {
    line.split(|c: char| !c.is_ascii_alphabetic() && c != '-')
        .any(|w| w.eq_ignore_ascii_case(kw_upper))
}

fn contains_begin_of(line: &str) -> bool {
    let words: Vec<&str> = line
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|s| !s.is_empty())
        .collect();
    words
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case("BEGIN") && w[1].eq_ignore_ascii_case("OF"))
}

fn strip_inline_quote_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_backtick = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_backtick => in_single = !in_single,
            '`' if !in_single => in_backtick = !in_backtick,
            '"' if !in_single && !in_backtick => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn count_unescaped_pipes(line: &str) -> usize {
    let bytes = line.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'|' {
            count += 1;
        }
        i += 1;
    }
    count
}
