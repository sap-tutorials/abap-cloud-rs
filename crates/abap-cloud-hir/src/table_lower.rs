//! ADT DDL Database Table (`DEFINE TABLE <name> { ... }`) lowerer.
//!
//! Lowers ABAP Cloud dictionary table definitions (`.tabl.abap`, `.astabl`, `.tabl`, or
//! `.acds`/`.ddls` files starting with `define table`) into [`DdicTableSchema`] so RAP100
//! custom tables (`zrap100_atrav*`, `zrap100_dtrav*`) work natively in ABAP SQL, CDS views,
//! EML, and OData V4.

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_syntax::{LineIndex, SourceText, Span};
use abap_cloud_value::{AbapType, StructField, StructType};

use crate::diagnostics::{CloudDiagnostic, Severity, SourceLoc, Utf16Map};
use crate::dmo_schema::DdicTableSchema;
use crate::gatekeeper::is_allowed_playground_object_name;
use crate::types_lower::builtin_type_by_name;

/// Returns `true` if the file name or leading non-comment/non-annotation content declares an
/// ADT DDL database table (`define table <name> { ... }`).
#[must_use]
pub fn is_ddic_table_file(file_name: &str, content: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".tabl.abap")
        || lower.ends_with(".astabl")
        || lower.ends_with(".tabl")
        || lower.ends_with(".tabl.acds")
    {
        return true;
    }
    starts_with_define_table(content)
}

fn starts_with_define_table(content: &str) -> bool {
    let stripped = strip_ddl_comments(content);
    let mut in_annot_braces = 0i32;
    let mut in_annot_brackets = 0i32;
    for raw_line in stripped.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if in_annot_braces > 0 || in_annot_brackets > 0 || line.starts_with('@') {
            for ch in line.chars() {
                match ch {
                    '{' => in_annot_braces += 1,
                    '}' => in_annot_braces = (in_annot_braces - 1).max(0),
                    '[' => in_annot_brackets += 1,
                    ']' => in_annot_brackets = (in_annot_brackets - 1).max(0),
                    _ => {}
                }
            }
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        return words.len() >= 2
            && words[0].eq_ignore_ascii_case("define")
            && words[1].eq_ignore_ascii_case("table")
            && !words
                .get(2)
                .is_some_and(|w| w.eq_ignore_ascii_case("function"));
    }
    false
}

/// Lower all workspace `define table` files into [`DdicTableSchema`]s.
pub fn lower_table_files(
    table_sources: &[(String, SourceText)],
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> Vec<DdicTableSchema> {
    let mut out = Vec::new();
    for (file_name, src) in table_sources {
        let u16_map = Utf16Map::new(src.text());
        let li = LineIndex::new(src.text());
        let loc = SourceLoc::from_span_utf16(
            file_name,
            &li,
            &u16_map,
            Span::new(0, src.text().len().min(u32::MAX as usize) as u32),
        );
        match parse_define_table(src.text()) {
            Ok(schema) => {
                if !is_allowed_playground_object_name(&schema.name) {
                    diagnostics.push(CloudDiagnostic {
                        code: "CLOUD_SAP_NAMESPACE".into(),
                        severity: Severity::Error,
                        message: format!(
                            "Declaring DDIC table `{}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name.",
                            schema.name
                        ),
                        loc,
                        quick_fix: None,
                    });
                } else {
                    out.push(schema);
                }
            }
            Err(msg) => diagnostics.push(CloudDiagnostic {
                code: "TABL_LOWER_ERROR".into(),
                severity: Severity::Error,
                message: msg,
                loc,
                quick_fix: None,
            }),
        }
    }
    out
}

fn parse_define_table(text: &str) -> Result<DdicTableSchema, String> {
    let cleaned = strip_ddl_comments(text);
    let open = cleaned
        .find('{')
        .ok_or_else(|| "DDL table definition missing `{ ... }` body".to_string())?;
    let close = cleaned
        .rfind('}')
        .ok_or_else(|| "DDL table definition missing closing `}`".to_string())?;
    if close <= open {
        return Err("Invalid `{ ... }` braces in DDL table definition".into());
    }

    // Header before `{`: find `define table <name>`
    let header = &cleaned[..open];
    let tokens: Vec<&str> = header.split_whitespace().collect();
    let table_name = tokens
        .windows(3)
        .find(|w| w[0].eq_ignore_ascii_case("define") && w[1].eq_ignore_ascii_case("table"))
        .map(|w| w[2].trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '/'))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Expected `define table <name>` header".to_string())?
        .to_ascii_uppercase();

    let body = &cleaned[open + 1..close];
    let mut fields: Vec<StructField> = Vec::new();
    let mut key_fields: Vec<String> = Vec::new();

    for raw_stmt in split_top_level_semicolons(body) {
        let stmt = strip_leading_annotations(raw_stmt.trim());
        if stmt.is_empty() {
            continue;
        }
        let words: Vec<&str> = stmt.split_whitespace().collect();
        if words.is_empty() {
            continue;
        }
        // Standard RAP draft admin include (`include sych_bdl_draft_admin_inc;`)
        if words[0].eq_ignore_ascii_case("include") {
            let inc = words.get(1).copied().unwrap_or("").to_ascii_uppercase();
            if inc.contains("DRAFT_ADMIN") {
                for (fname, fty) in [
                    ("DRAFTUUID", AbapType::Char(36)),
                    ("ISACTIVEENTITY", AbapType::Bool),
                    ("HASACTIVEENTITY", AbapType::Bool),
                ] {
                    if !fields.iter().any(|f| f.name == fname) {
                        fields.push(StructField {
                            name: fname.into(),
                            ty: fty,
                        });
                    }
                }
            }
            continue;
        }

        let Some((lhs, rhs)) = stmt.split_once(':') else {
            continue;
        };
        let lhs_words: Vec<&str> = lhs.split_whitespace().collect();
        if lhs_words.is_empty() {
            continue;
        }
        let is_key = lhs_words[0].eq_ignore_ascii_case("key");
        let col_raw = if is_key {
            lhs_words.get(1).copied().unwrap_or("")
        } else {
            lhs_words[0]
        };
        let col_name = col_raw.trim().to_ascii_uppercase();
        if col_name.is_empty() {
            continue;
        }
        // Skip transparent table `MANDT`/`CLIENT` key so Open SQL & OData behave client-independently
        if col_name == "CLIENT" || col_name == "MANDT" {
            continue;
        }

        // Strip trailing `not null`, `with foreign key ...`, `with value check`
        let type_token = extract_ddl_type_spec(rhs.trim());
        let ty = parse_ddl_column_type(&type_token);

        if is_key && !key_fields.contains(&col_name) {
            key_fields.push(col_name.clone());
        }
        if !fields.iter().any(|f| f.name == col_name) {
            fields.push(StructField { name: col_name, ty });
        }
    }

    Ok(DdicTableSchema {
        name: table_name.clone(),
        external_name: None,
        key_fields,
        row_type: Rc::new(StructType {
            name: Some(table_name),
            fields,
        }),
        external_field_names: HashMap::new(),
    })
}

fn extract_ddl_type_spec(rhs: &str) -> String {
    let mut out = String::new();
    let mut depth = 0i32;
    for tok in rhs.split_whitespace() {
        let low = tok.to_ascii_lowercase();
        if depth == 0 && matches!(low.as_str(), "not" | "null" | "with") {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        for ch in tok.chars() {
            match ch {
                '(' => depth += 1,
                ')' => depth = (depth - 1).max(0),
                _ => {}
            }
        }
        out.push_str(tok);
    }
    out
}

/// Resolve an ADT DDL column type (`abap.char(10)`, `abap.curr(16,2)`, `/dmo/travel_id`, `abp_creation_tstmpl`, ...).
#[must_use]
pub fn parse_ddl_column_type(raw: &str) -> AbapType {
    let trimmed = raw.trim();
    let up = trimmed.to_ascii_uppercase();
    if let Some(bt) = builtin_type_by_name(&up) {
        return bt;
    }
    let clean = up.strip_prefix("ABAP.").unwrap_or(&up);
    if let Some(open) = clean.find('(') {
        let base = clean[..open].trim();
        let inner = clean[open + 1..].trim_end_matches(')');
        let nums: Vec<usize> = inner
            .split(',')
            .filter_map(|p| p.trim().parse::<usize>().ok())
            .collect();
        let n1 = nums.first().copied().unwrap_or(1);
        let n2 = nums.get(1).copied().unwrap_or(0);
        match base {
            "CHAR" | "SSTRING" | "CUKY" | "UNIT" | "CLNT" | "LANG" => AbapType::Char(n1.max(1)),
            "NUMC" => AbapType::Numc(n1.max(1)),
            "DEC" | "CURR" | "QUAN" => {
                // Packed bytes = ceil((digits + 1) / 2), clamped to [1, 16]
                let byte_len = n1.div_ceil(2).clamp(1, 16) as u8;
                let dec = (n2 as u8).min(14);
                AbapType::Packed {
                    len: byte_len,
                    decimals: dec,
                }
            }
            "RAW" => AbapType::XString,
            "STRING" | "RAWSTRING" => AbapType::String,
            _ => AbapType::String,
        }
    } else {
        match clean {
            "CLNT" => AbapType::Char(3),
            "LANG" => AbapType::Char(1),
            "CUKY" => AbapType::Char(5),
            "UNIT" => AbapType::Char(3),
            "DATS" | "DATN" => AbapType::Date,
            "TIMS" | "TIMN" => AbapType::Time,
            "INT1" | "INT2" | "INT4" => AbapType::Int4,
            "INT8" => AbapType::Int8,
            "FLTP" => AbapType::Float,
            "DECFLOAT16" => AbapType::DecFloat16,
            "DECFLOAT34" => AbapType::DecFloat34,
            "RAWSTRING" | "XSTRING" => AbapType::XString,
            "STRING" | "UTCLONG" | "TIMESTAMPL" | "TIMESTAMP" => AbapType::String,
            _ => AbapType::String,
        }
    }
}

fn strip_ddl_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        if !in_str && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !in_str && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        if ch == '\'' {
            in_str = !in_str;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn split_top_level_semicolons(body: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut in_str = false;
    for (idx, ch) in body.char_indices() {
        match ch {
            '\'' => in_str = !in_str,
            '{' | '[' | '(' if !in_str => depth += 1,
            '}' | ']' | ')' if !in_str => depth = (depth - 1).max(0),
            ';' if !in_str && depth == 0 => {
                parts.push(&body[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < body.len() {
        parts.push(&body[start..]);
    }
    parts
}

fn strip_leading_annotations(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if !s.starts_with('@') {
            return s;
        }
        let mut depth = 0i32;
        let mut in_str = false;
        let mut seen_colon = false;
        let mut end = s.len();
        for (idx, ch) in s.char_indices() {
            match ch {
                '\'' => in_str = !in_str,
                ':' if !in_str && depth == 0 => seen_colon = true,
                '{' | '[' | '(' if !in_str => depth += 1,
                '}' | ']' | ')' if !in_str => {
                    depth = (depth - 1).max(0);
                    if seen_colon && depth == 0 {
                        end = idx + ch.len_utf8();
                        break;
                    }
                }
                '\n' if !in_str && depth == 0 => {
                    end = idx + 1;
                    break;
                }
                _ => {}
            }
        }
        s = &s[end..];
    }
}
