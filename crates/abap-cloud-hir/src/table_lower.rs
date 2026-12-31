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
        match parse_define_table_metadata(src.text()) {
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
        let ty = parse_ddl_column_type(&type_token);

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
