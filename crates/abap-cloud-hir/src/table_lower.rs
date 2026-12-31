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
use crate::model::{DataElementDef, DomainDef, ServiceBindingDef};
use crate::types_lower::builtin_type_by_name;

/// Parsed `include <struct> [with suffix <suf>];` directive inside a DDIC table or structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableIncludeSpec {
    /// Uppercase canonical included structure/table name.
    pub name: String,
    /// Optional uppercase suffix from `with suffix <suf>`.
    pub suffix: Option<String>,
}

/// Detailed parsed metadata for an ADT DDL database table or structure.
#[derive(Debug, Clone)]
pub struct ParsedDdicTable {
    pub schema: DdicTableSchema,
    /// `true` when declared via `define structure <name> { ... }`.
    pub is_structure: bool,
    /// Uppercase column names explicitly declared `not null`.
    pub not_null_fields: Vec<String>,
    /// `include <struct>;` directives collected from the body.
    pub includes: Vec<TableIncludeSpec>,
}

/// Returns `true` if the file name or leading non-comment/non-annotation content declares an
/// ADT DDL database table (`define table <name> { ... }`) or DDIC structure (`define structure <name> { ... }`).
#[must_use]
pub fn is_ddic_table_file(file_name: &str, content: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".tabl.abap")
        || lower.ends_with(".astabl")
        || lower.ends_with(".tabl")
        || lower.ends_with(".tabl.acds")
        || lower.ends_with(".stru.abap")
        || lower.ends_with(".stru.acds")
        || lower.ends_with(".asstru")
        || lower.ends_with(".stru")
    {
        return true;
    }
    starts_with_define_table(content) || starts_with_define_structure(content)
}

fn first_non_annotation_words(content: &str) -> Vec<String> {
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
        return line.split_whitespace().map(str::to_string).collect();
    }
    Vec::new()
}

fn starts_with_define_table(content: &str) -> bool {
    let words = first_non_annotation_words(content);
    words.len() >= 2
        && words[0].eq_ignore_ascii_case("define")
        && words[1].eq_ignore_ascii_case("table")
        && !words
            .get(2)
            .is_some_and(|w| w.eq_ignore_ascii_case("function") || w.eq_ignore_ascii_case("entity"))
}

fn starts_with_define_structure(content: &str) -> bool {
    let words = first_non_annotation_words(content);
    words.len() >= 2
        && words[0].eq_ignore_ascii_case("define")
        && words[1].eq_ignore_ascii_case("structure")
}

/// Lower all workspace `define table` / `define structure` files into [`DdicTableSchema`]s,
/// resolving `include <struct>;` directives across workspace tables/structures and built-in schemas.
pub fn lower_table_files(
    table_sources: &[(String, SourceText)],
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> Vec<DdicTableSchema> {
    lower_table_files_with_types(table_sources, &HashMap::new(), diagnostics)
}

/// Lower workspace `define table` / `define structure` files with access to additional `known_types`
/// for resolving `include <struct>;` directives.
pub fn lower_table_files_with_types(
    table_sources: &[(String, SourceText)],
    known_types: &HashMap<String, AbapType>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> Vec<DdicTableSchema> {
    let mut parsed_tables: Vec<ParsedDdicTable> = Vec::new();
    for (file_name, src) in table_sources {
        let u16_map = Utf16Map::new(src.text());
        let li = LineIndex::new(src.text());
        let loc = SourceLoc::from_span_utf16(
            file_name,
            &li,
            &u16_map,
            Span::new(0, src.text().len().min(u32::MAX as usize) as u32),
        );
        match parse_define_table_metadata_with_types(src.text(), known_types) {
            Ok(parsed) => {
                if !is_allowed_playground_object_name(&parsed.schema.name) {
                    diagnostics.push(CloudDiagnostic {
                        code: "CLOUD_SAP_NAMESPACE".into(),
                        severity: Severity::Error,
                        message: format!(
                            "Declaring DDIC {} `{}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name.",
                            if parsed.is_structure {
                                "structure"
                            } else {
                                "table"
                            },
                            parsed.schema.name
                        ),
                        loc,
                        quick_fix: None,
                    });
                } else {
                    parsed_tables.push(parsed);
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

    // Build struct lookup for resolving general `include <struct> [with suffix <suf>];`
    let mut struct_fields_by_name: HashMap<String, Vec<StructField>> = HashMap::new();
    for builtin in crate::dmo_schema::builtin_dmo_schemas() {
        struct_fields_by_name.insert(builtin.name, builtin.row_type.fields.clone());
    }
    for (name, ty) in known_types {
        if let AbapType::Struct(st) = ty {
            struct_fields_by_name.insert(name.to_ascii_uppercase(), st.fields.clone());
        }
    }
    for pt in &parsed_tables {
        struct_fields_by_name.insert(pt.schema.name.clone(), pt.schema.row_type.fields.clone());
    }

    // Iteratively resolve includes (supports nested includes up to 4 levels deep).
    for _pass in 0..4 {
        let mut changed = false;
        for pt in &mut parsed_tables {
            if pt.includes.is_empty() {
                continue;
            }
            let mut fields = pt.schema.row_type.fields.clone();
            let mut added_any = false;
            for inc in &pt.includes {
                if let Some(inc_fields) = struct_fields_by_name.get(&inc.name) {
                    for f in inc_fields {
                        let fname = if let Some(suf) = &inc.suffix {
                            format!("{}{}", f.name, suf)
                        } else {
                            f.name.clone()
                        };
                        if fname == "CLIENT" || fname == "MANDT" {
                            continue;
                        }
                        if !fields.iter().any(|existing| existing.name == fname) {
                            fields.push(StructField {
                                name: fname,
                                ty: f.ty.clone(),
                            });
                            added_any = true;
                        }
                    }
                }
            }
            if added_any {
                pt.schema.row_type = Rc::new(StructType {
                    name: Some(pt.schema.name.clone()),
                    fields: fields.clone(),
                });
                struct_fields_by_name.insert(pt.schema.name.clone(), fields);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    parsed_tables.into_iter().map(|pt| pt.schema).collect()
}

/// Parse an ADT DDL `define table <name> { ... }` or `define structure <name> { ... }`
/// definition into detailed schema + `not null` + `include` metadata.
pub fn parse_define_table_metadata(text: &str) -> Result<ParsedDdicTable, String> {
    parse_define_table_metadata_with_types(text, &HashMap::new())
}

/// Parse an ADT DDL `define table` / `define structure` definition while resolving
/// column types referencing known workspace DDIC data elements, domains, or structures.
pub fn parse_define_table_metadata_with_types(
    text: &str,
    known_types: &HashMap<String, AbapType>,
) -> Result<ParsedDdicTable, String> {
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

    // Header before `{`: find `define table <name>` or `define structure <name>`
    let header = &cleaned[..open];
    let tokens: Vec<&str> = header.split_whitespace().collect();
    let (is_structure, table_name) = tokens
        .windows(3)
        .find_map(|w| {
            if w[0].eq_ignore_ascii_case("define")
                && (w[1].eq_ignore_ascii_case("table") || w[1].eq_ignore_ascii_case("structure"))
            {
                let name =
                    w[2].trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '/');
                if !name.is_empty() {
                    return Some((
                        w[1].eq_ignore_ascii_case("structure"),
                        name.to_ascii_uppercase(),
                    ));
                }
            }
            None
        })
        .ok_or_else(|| {
            "Expected `define table <name>` or `define structure <name>` header".to_string()
        })?;

    let body = &cleaned[open + 1..close];
    let mut fields: Vec<StructField> = Vec::new();
    let mut key_fields: Vec<String> = Vec::new();
    let mut not_null_fields: Vec<String> = Vec::new();
    let mut includes: Vec<TableIncludeSpec> = Vec::new();

    for raw_stmt in split_top_level_semicolons(body) {
        let stmt = strip_leading_annotations(raw_stmt.trim());
        if stmt.is_empty() {
            continue;
        }
        let words: Vec<&str> = stmt.split_whitespace().collect();
        if words.is_empty() {
            continue;
        }
        // `include <struct> [with suffix <suf>];` (including standard RAP draft admin include)
        if words[0].eq_ignore_ascii_case("include") {
            let inc = words
                .get(1)
                .copied()
                .unwrap_or("")
                .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '/')
                .to_ascii_uppercase();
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
            } else if !inc.is_empty() {
                let suffix = words
                    .windows(3)
                    .find(|w| {
                        w[0].eq_ignore_ascii_case("with") && w[1].eq_ignore_ascii_case("suffix")
                    })
                    .map(|w| {
                        w[2].trim_matches(|c: char| !c.is_alphanumeric() && c != '_')
                            .to_ascii_uppercase()
                    })
                    .filter(|s| !s.is_empty());
                includes.push(TableIncludeSpec { name: inc, suffix });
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

        let is_not_null = has_not_null_modifier(rhs.trim());
        // Strip trailing `not null`, `with foreign key ...`, `with value check`
        let type_token = extract_ddl_type_spec(rhs.trim());
        let ty = known_types
            .get(&type_token.trim().to_ascii_uppercase())
            .cloned()
            .unwrap_or_else(|| parse_ddl_column_type(&type_token));

        if is_key && !key_fields.contains(&col_name) {
            key_fields.push(col_name.clone());
        }
        if is_not_null && !not_null_fields.contains(&col_name) {
            not_null_fields.push(col_name.clone());
        }
        if !fields.iter().any(|f| f.name == col_name) {
            fields.push(StructField { name: col_name, ty });
        }
    }

    Ok(ParsedDdicTable {
        schema: DdicTableSchema {
            name: table_name.clone(),
            external_name: None,
            key_fields,
            row_type: Rc::new(StructType {
                name: Some(table_name),
                fields,
            }),
            external_field_names: HashMap::new(),
        },
        is_structure,
        not_null_fields,
        includes,
    })
}

fn has_not_null_modifier(rhs: &str) -> bool {
    let mut depth = 0i32;
    let mut prev_not = false;
    for tok in rhs.split_whitespace() {
        let low = tok.to_ascii_lowercase();
        if depth == 0 {
            if prev_not && low == "null" {
                return true;
            }
            prev_not = low == "not";
        }
        for ch in tok.chars() {
            match ch {
                '(' => depth += 1,
                ')' => depth = (depth - 1).max(0),
                _ => {}
            }
        }
    }
    false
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

// ─── AFF JSON DDIC/Metadata Lowerer (`.doma.json`, `.dtel.json`, `.msag.json`, `.srvb.json`) ──

/// Lowered metadata from AFF JSON objects (`.doma.json`, `.dtel.json`, `.msag.json`, `.srvb.json`).
#[derive(Debug, Clone, Default)]
pub struct LoweredAffObjects {
    pub data_elements: HashMap<String, DataElementDef>,
    pub domains: HashMap<String, DomainDef>,
    pub message_classes: HashMap<(String, String), String>,
    pub service_bindings: Vec<ServiceBindingDef>,
}

/// Returns `true` if `file_name` is an AFF JSON object whose semantics are lowered into HIR.
#[must_use]
pub fn is_lowerable_aff_json_file(file_name: &str) -> bool {
    let low = file_name.to_ascii_lowercase();
    low.ends_with(".dtel.json")
        || low.ends_with(".doma.json")
        || low.ends_with(".msag.json")
        || low.ends_with(".srvb.json")
}

fn aff_stem_upper(file_name: &str, suffix: &str) -> String {
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let low = base.to_ascii_lowercase();
    let stem = low.strip_suffix(suffix).unwrap_or(&low);
    stem.trim().to_ascii_uppercase()
}

fn aff_scalar_abap_type(
    data_type: &str,
    length: Option<usize>,
    decimals: Option<usize>,
) -> AbapType {
    let dt = data_type.trim().to_ascii_uppercase();
    let clean = dt.strip_prefix("ABAP.").unwrap_or(&dt);
    let len = length.unwrap_or(1).max(1);
    let dec = decimals.unwrap_or(0);
    match clean {
        "CHAR" | "SSTRING" | "CUKY" | "UNIT" | "CLNT" | "LANG" => AbapType::Char(len),
        "NUMC" => AbapType::Numc(len),
        "DEC" | "CURR" | "QUAN" => {
            let byte_len = len.div_ceil(2).clamp(1, 16) as u8;
            AbapType::Packed {
                len: byte_len,
                decimals: (dec as u8).min(14),
            }
        }
        "INT1" | "INT2" | "INT4" => AbapType::Int4,
        "INT8" => AbapType::Int8,
        "FLTP" => AbapType::Float,
        "DECFLOAT16" => AbapType::DecFloat16,
        "DECFLOAT34" => AbapType::DecFloat34,
        "DATS" | "DATN" => AbapType::Date,
        "TIMS" | "TIMN" => AbapType::Time,
        "RAW" | "RAWSTRING" | "XSTRING" => AbapType::XString,
        "STRING" | "UTCLONG" | "TIMESTAMPL" | "TIMESTAMP" => AbapType::String,
        _ => parse_ddl_column_type(clean),
    }
}

/// Parse and lower `.doma.json`, `.dtel.json`, `.msag.json`, and `.srvb.json` AFF files.
/// Domains are lowered first so Data Elements with `typeKind: "domain"` resolve cleanly.
pub fn lower_aff_json_files(
    aff_sources: &[(String, SourceText)],
    global_types: &mut HashMap<String, AbapType>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> LoweredAffObjects {
    let mut out = LoweredAffObjects::default();
    let mut parsed_entries: Vec<(String, String, JsonVal, SourceLoc)> = Vec::new();

    for (file_name, src) in aff_sources {
        let u16_map = Utf16Map::new(src.text());
        let li = LineIndex::new(src.text());
        let loc = SourceLoc::from_span_utf16(
            file_name,
            &li,
            &u16_map,
            Span::new(0, src.text().len().min(u32::MAX as usize) as u32),
        );
        let low = file_name.to_ascii_lowercase();
        let kind = if low.ends_with(".doma.json") {
            "DOMA"
        } else if low.ends_with(".dtel.json") {
            "DTEL"
        } else if low.ends_with(".msag.json") {
            "MSAG"
        } else if low.ends_with(".srvb.json") {
            "SRVB"
        } else {
            continue;
        };

        match parse_json(src.text()) {
            Ok(jv) => parsed_entries.push((file_name.clone(), kind.to_string(), jv, loc)),
            Err(msg) => diagnostics.push(CloudDiagnostic {
                code: "AFF_JSON_ERROR".into(),
                severity: Severity::Error,
                message: format!("Invalid AFF JSON in `{file_name}`: {msg}"),
                loc,
                quick_fix: None,
            }),
        }
    }

    // Pass 1: `.doma.json` (Domains)
    for (file_name, kind, jv, loc) in &parsed_entries {
        if kind != "DOMA" {
            continue;
        }
        let name = aff_stem_upper(file_name, ".doma.json");
        if !is_allowed_playground_object_name(&name) {
            diagnostics.push(CloudDiagnostic {
                code: "CLOUD_SAP_NAMESPACE".into(),
                severity: Severity::Error,
                message: format!(
                    "Declaring DDIC domain `{name}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                ),
                loc: loc.clone(),
                quick_fix: None,
            });
            continue;
        }
        let fmt = jv.get("format").unwrap_or(jv);
        let dt = fmt
            .get_str("dataType")
            .or_else(|| jv.get_str("dataType"))
            .unwrap_or("CHAR");
        let length = fmt.get_usize("length").or_else(|| jv.get_usize("length"));
        let decimals = fmt
            .get_usize("decimals")
            .or_else(|| jv.get_usize("decimals"));
        let abap_ty = aff_scalar_abap_type(dt, length, decimals);
        global_types.insert(name.clone(), abap_ty);

        let description = jv
            .get("header")
            .and_then(|h| h.get_str("description"))
            .map(str::to_string);
        let mut fixed_values = Vec::new();
        let fv_arr = jv
            .get("valueInformation")
            .and_then(|vi| vi.get("fixedValues"))
            .or_else(|| jv.get("fixedValues"));
        if let Some(JsonVal::Array(items)) = fv_arr {
            for item in items {
                if let Some(val) = item.get_str("fixedValue").or_else(|| item.get_str("low")) {
                    let desc = item
                        .get_str("description")
                        .or_else(|| item.get_str("text"))
                        .unwrap_or("")
                        .to_string();
                    fixed_values.push((val.to_string(), desc));
                }
            }
        }
        out.domains.insert(
            name.clone(),
            DomainDef {
                name,
                description,
                fixed_values,
            },
        );
    }

    // Pass 2: `.dtel.json` (Data Elements — may reference domains from Pass 1)
    for (file_name, kind, jv, loc) in &parsed_entries {
        if kind != "DTEL" {
            continue;
        }
        let name = aff_stem_upper(file_name, ".dtel.json");
        if !is_allowed_playground_object_name(&name) {
            diagnostics.push(CloudDiagnostic {
                code: "CLOUD_SAP_NAMESPACE".into(),
                severity: Severity::Error,
                message: format!(
                    "Declaring DDIC data element `{name}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                ),
                loc: loc.clone(),
                quick_fix: None,
            });
            continue;
        }
        let dt_obj = jv.get("dataType").unwrap_or(jv);
        let type_kind = dt_obj
            .get_str("typeKind")
            .or_else(|| jv.get_str("typeKind"))
            .unwrap_or("predefinedAbapType");
        let mut domain_ref: Option<String> = None;
        let abap_ty = if type_kind.eq_ignore_ascii_case("domain") {
            let dom_name = dt_obj
                .get_str("typeName")
                .or_else(|| dt_obj.get_str("domainName"))
                .or_else(|| jv.get_str("typeName"))
                .or_else(|| jv.get_str("domainName"))
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            if !dom_name.is_empty() {
                domain_ref = Some(dom_name.clone());
            }
            global_types
                .get(&dom_name)
                .cloned()
                .or_else(|| builtin_type_by_name(&dom_name))
                .unwrap_or(AbapType::String)
        } else {
            let dt = dt_obj
                .get_str("dataType")
                .or_else(|| jv.get_str("dataType"))
                .unwrap_or("CHAR");
            let length = dt_obj
                .get_usize("length")
                .or_else(|| jv.get_usize("length"));
            let decimals = dt_obj
                .get_usize("decimals")
                .or_else(|| jv.get_usize("decimals"));
            aff_scalar_abap_type(dt, length, decimals)
        };
        global_types.insert(name.clone(), abap_ty);

        let description = jv
            .get("header")
            .and_then(|h| h.get_str("description"))
            .map(str::to_string);
        let labels = jv.get("fieldLabels");
        out.data_elements.insert(
            name.clone(),
            DataElementDef {
                name,
                description,
                short_label: labels.and_then(|l| l.get_str("short")).map(str::to_string),
                medium_label: labels.and_then(|l| l.get_str("medium")).map(str::to_string),
                long_label: labels.and_then(|l| l.get_str("long")).map(str::to_string),
                heading_label: labels
                    .and_then(|l| l.get_str("heading"))
                    .map(str::to_string),
                domain: domain_ref,
            },
        );
    }

    // Pass 3: `.msag.json` (Message Classes)
    for (file_name, kind, jv, loc) in &parsed_entries {
        if kind != "MSAG" {
            continue;
        }
        let msgid = aff_stem_upper(file_name, ".msag.json");
        if !is_allowed_playground_object_name(&msgid) {
            diagnostics.push(CloudDiagnostic {
                code: "CLOUD_SAP_NAMESPACE".into(),
                severity: Severity::Error,
                message: format!(
                    "Declaring message class `{msgid}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                ),
                loc: loc.clone(),
                quick_fix: None,
            });
            continue;
        }
        if let Some(JsonVal::Array(msgs)) = jv.get("messages") {
            for m in msgs {
                if let (Some(num), Some(text)) = (m.get_str("number"), m.get_str("text")) {
                    let norm_no = format!("{:0>3}", num.trim());
                    out.message_classes
                        .insert((msgid.clone(), norm_no), text.to_string());
                }
            }
        }
    }

    // Pass 4: `.srvb.json` (Service Bindings)
    for (file_name, kind, jv, loc) in &parsed_entries {
        if kind != "SRVB" {
            continue;
        }
        let name = aff_stem_upper(file_name, ".srvb.json");
        if !is_allowed_playground_object_name(&name) {
            diagnostics.push(CloudDiagnostic {
                code: "CLOUD_SAP_NAMESPACE".into(),
                severity: Severity::Error,
                message: format!(
                    "Declaring service binding `{name}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                ),
                loc: loc.clone(),
                quick_fix: None,
            });
            continue;
        }
        let binding_type = jv.get_str("bindingType").unwrap_or("odataV4Ui").to_string();
        let mut added = false;
        if let Some(JsonVal::Array(svcs)) = jv.get("services") {
            for s in svcs {
                if let Some(srvd) = s.get_str("serviceDefinition") {
                    let version = s.get_str("version").unwrap_or("0001").to_string();
                    out.service_bindings.push(ServiceBindingDef {
                        name: name.clone(),
                        service_definition: srvd.trim().to_ascii_uppercase(),
                        binding_type: binding_type.clone(),
                        version,
                    });
                    added = true;
                }
            }
        }
        if !added && let Some(srvd) = jv.get_str("serviceDefinition") {
            let version = jv.get_str("version").unwrap_or("0001").to_string();
            out.service_bindings.push(ServiceBindingDef {
                name,
                service_definition: srvd.trim().to_ascii_uppercase(),
                binding_type,
                version,
            });
        }
    }

    out
}

#[derive(Debug, Clone)]
enum JsonVal {
    Object(Vec<(String, JsonVal)>),
    Array(Vec<JsonVal>),
    Str(String),
    Num(f64),
    #[allow(dead_code)]
    Bool(bool),
    Null,
}

impl JsonVal {
    fn get(&self, key: &str) -> Option<&JsonVal> {
        match self {
            JsonVal::Object(entries) => entries
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    fn get_str(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn get_usize(&self, key: &str) -> Option<usize> {
        match self.get(key)? {
            JsonVal::Num(n) if *n >= 0.0 => Some(*n as usize),
            JsonVal::Str(s) => s.trim().parse::<usize>().ok(),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => self.parse_str().map(JsonVal::Str),
            Some(b't') => self.expect_kw(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.expect_kw(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.expect_kw(b"null", JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_num(),
            Some(c) => Err(format!(
                "Unexpected character `{}` at byte {}",
                c as char, self.pos
            )),
            None => Err("Unexpected end of JSON input".into()),
        }
    }

    fn expect_kw(&mut self, kw: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(kw) {
            self.pos += kw.len();
            Ok(val)
        } else {
            Err(format!("Invalid JSON token at byte {}", self.pos))
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("Expected `\"` at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.peek().ok_or("Unterminated escape in JSON string")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .and_then(|s| std::str::from_utf8(s).ok())
                            .ok_or("Invalid \\uXXXX escape")?;
                        let code =
                            u32::from_str_radix(hex, 16).map_err(|_| "Invalid hex escape")?;
                        self.pos += 4;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    other => out.push(other as char),
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "Invalid UTF-8 in JSON string")?;
                let ch = s.chars().next().ok_or("Unexpected EOF")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("Unterminated JSON string".into())
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        {
            self.pos += 1;
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "Invalid number UTF-8")?;
        let n = slice
            .parse::<f64>()
            .map_err(|_| format!("Invalid JSON number `{slice}`"))?;
        Ok(JsonVal::Num(n))
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(JsonVal::Array(items));
            }
            items.push(self.parse_val()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(format!("Expected `,` or `]` at byte {}", self.pos)),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(JsonVal::Object(entries));
            }
            let key = self.parse_str()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "Expected `:` after key `{key}` at byte {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_val()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(entries));
                }
                _ => return Err(format!("Expected `,` or `}}` at byte {}", self.pos)),
            }
        }
    }
}

fn parse_json(src: &str) -> Result<JsonVal, String> {
    let mut p = JsonParser::new(src);
    let val = p.parse_val()?;
    p.skip_ws();
    if p.pos < p.bytes.len() {
        return Err(format!("Trailing JSON content at byte {}", p.pos));
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn define_table_entity_is_not_stolen_by_ddic_table_lowerer() {
        let table_entity = "\
@EndUserText.label: 'Travel Table Entity'
define table entity ZTE_TRAVEL {
  key travel_id : abap.numc(8) not null;
}";
        assert!(!is_ddic_table_file("zte_travel.ddls.asddls", table_entity));
        assert!(!is_ddic_table_file("zte_travel.acds", table_entity));

        let root_table_entity = "define root table entity ZTE_ROOT { key id : abap.int4; }";
        assert!(!is_ddic_table_file(
            "zte_root.ddls.asddls",
            root_table_entity
        ));

        let table_fn = "define table function ZTF_STATS returns { id : abap.int4; }";
        assert!(!is_ddic_table_file("ztf_stats.ddls.asddls", table_fn));

        let ddic_tbl =
            "@EndUserText.label: 'Classic'\ndefine table zclassic { key id : abap.int4 not null; }";
        assert!(is_ddic_table_file("zclassic.acds", ddic_tbl));
    }

    #[test]
    fn general_struct_include_with_suffix_and_not_null_metadata() {
        let admin_struct = SourceText::from_normalized(
            r#"
@EndUserText.label : 'Admin Fields'
define structure zst_admin {
  created_by : abap.char(12) not null;
  created_at : abap.utclong;
}
"#,
        );
        let main_table = SourceText::from_normalized(
            r#"
@EndUserText.label : 'Orders'
define table zorders {
  key client   : abap.clnt not null;
  key order_id : abap.numc(10) not null;
  note         : abap.char(40);
  include zst_admin;
  include zst_admin with suffix _upd;
  include /dmo/carrier;
}
"#,
        );

        let parsed = parse_define_table_metadata(main_table.text()).expect("parse zorders");
        assert!(!parsed.is_structure);
        assert_eq!(parsed.not_null_fields, vec!["ORDER_ID".to_string()]);
        assert_eq!(parsed.includes.len(), 3);
        assert_eq!(parsed.includes[0].name, "ZST_ADMIN");
        assert_eq!(parsed.includes[0].suffix, None);
        assert_eq!(parsed.includes[1].name, "ZST_ADMIN");
        assert_eq!(parsed.includes[1].suffix.as_deref(), Some("_UPD"));

        let mut diags = Vec::new();
        let schemas = lower_table_files(
            &[
                ("zorders.tabl.abap".into(), main_table),
                ("zst_admin.stru.abap".into(), admin_struct),
            ],
            &mut diags,
        );
        assert!(diags.is_empty(), "unexpected diags: {diags:?}");
        let orders = schemas
            .iter()
            .find(|s| s.name == "ZORDERS")
            .expect("ZORDERS schema");
        let col_names: Vec<&str> = orders
            .row_type
            .fields
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        assert!(col_names.contains(&"ORDER_ID"));
        assert!(col_names.contains(&"CREATED_BY"));
        assert!(col_names.contains(&"CREATED_AT"));
        assert!(col_names.contains(&"CREATED_BY_UPD"));
        assert!(col_names.contains(&"CREATED_AT_UPD"));
        assert!(col_names.contains(&"CARRIER_ID"));
        assert!(col_names.contains(&"CURRENCY_CODE"));
    }
}
