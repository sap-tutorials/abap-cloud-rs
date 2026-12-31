//! IDE Language Intelligence for ABAP Cloud & CDS:
//! - Context-sensitive semantic token highlighting (`highlight_source`)
//! - Static inline-type inference (`DATA(...)`, `FINAL(...)`, `FIELD-SYMBOL(...)`)
//! - Context-aware code completion with parameter tab-stop snippets (`complete_at`)
//! - Rich hover type & structure-field cards (`hover_at`)

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_syntax::SourceText;
use abap_cloud_syntax::abap::SyntaxKind as AK;
use abap_cloud_syntax::cds::SyntaxKind as CK;
use abap_cloud_value::{AbapType, StructField, StructType};
use rowan::NodeOrToken;
use serde::{Deserialize, Serialize};

use crate::cds_lower::{infer_default_col_name, infer_sql_expr_type};
use crate::diagnostics::{Utf16Map, utf16_to_byte_offset};
use crate::lower::{SCRATCHPAD_CLASS_NAME, detect_cds_dialect_with_content, lower_workspace};
use crate::model::{
    CallReceiver, HirClass, HirExpr, HirMethod, HirMethodSig, HirPlace, HirStmt, HirStmtKind,
    HirWorkspace, LoopTarget, ParamKind, ReadTarget, SourceFileInput,
};
use crate::sql_ir::{QueryPlan, SelectIntoTarget, SelectItem, SqlSourceKind};
use crate::types_lower::builtin_type_by_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HighlightKind {
    Keyword,
    Type,
    Definition,
    Function,
    Variable,
    VariableSpecial,
    String,
    Number,
    Comment,
    DocComment,
    Annotation,
    Enum,
    Operator,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HighlightSpan {
    pub start_utf16: u32,
    pub end_utf16: u32,
    pub kind: HighlightKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompletionItem {
    pub label: String,
    /// `"method"`, `"field"`, `"variable"`, `"class"`, `"interface"`, `"type"`, `"function"`, `"keyword"`, `"snippet"`, `"constant"`
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documentation: Option<String>,
    /// Optional CodeMirror 6 snippet template (`write( ${1:data} )`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub boost: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompletionResponse {
    /// Start UTF-16 offset of the word/prefix being completed.
    pub from_utf16: u32,
    pub to_utf16: u32,
    pub items: Vec<CompletionItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HoverInfo {
    pub start_utf16: u32,
    pub end_utf16: u32,
    pub signature: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documentation: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentSymbol {
    pub name: String,
    /// `"class"`, `"interface"`, `"method"`, `"attribute"`, `"constant"`, `"type"`, `"cds_view"`, `"bdef"`, `"action"`, `"determination"`, `"validation"`
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub line: u32,
    pub col: u32,
}

// ─── 1. Semantic Token Highlighting (ABAP + 5 CDS Dialects) ──────────────────

#[must_use]
pub fn highlight_source(file_name: &str, content: &str) -> Vec<HighlightSpan> {
    let src = SourceText::from_normalized(content);
    let u16_map = Utf16Map::new(src.text());

    if let Some(dialect) = detect_cds_dialect_with_content(file_name, src.text()) {
        return highlight_cds_tree(&src, dialect, &u16_map);
    }
    highlight_abap_tree(&src, &u16_map)
}

fn highlight_abap_tree(src: &SourceText, u16_map: &Utf16Map) -> Vec<HighlightSpan> {
    let parse = abap_cloud_syntax::abap::parse(src);
    let root = parse.syntax();
    let mut spans = Vec::new();

    for elem in root.descendants_with_tokens() {
        let NodeOrToken::Token(tok) = elem else {
            continue;
        };
        let k = tok.kind();
        if matches!(k, AK::Whitespace | AK::Newline) {
            continue;
        }

        let kind_opt = match k {
            AK::StarComment | AK::QuoteComment | AK::PseudoComment => Some(HighlightKind::Comment),
            AK::DocComment => Some(HighlightKind::DocComment),
            AK::Pragma => Some(HighlightKind::Annotation),
            AK::Keyword => Some(HighlightKind::Keyword),
            AK::Number => Some(HighlightKind::Number),
            AK::CharLiteral
            | AK::StringLiteral
            | AK::TemplateFull
            | AK::TemplateHead
            | AK::TemplateMiddle
            | AK::TemplateTail => Some(HighlightKind::String),
            AK::Selector | AK::Operator | AK::At => Some(HighlightKind::Operator),
            AK::Ident | AK::Word => Some(classify_abap_ident(&tok)),
            _ => None,
        };

        if let Some(hkind) = kind_opt {
            let r = tok.text_range();
            let s = u16_map.byte_to_utf16(r.start().into());
            let e = u16_map.byte_to_utf16(r.end().into());
            if s < e {
                spans.push(HighlightSpan {
                    start_utf16: s,
                    end_utf16: e,
                    kind: hkind,
                });
            }
        }
    }

    spans
}

fn classify_abap_ident(tok: &abap_cloud_syntax::abap::SyntaxToken) -> HighlightKind {
    let txt = tok.text();
    if txt.starts_with('<') && txt.ends_with('>') {
        return HighlightKind::VariableSpecial;
    }
    let up = txt.to_ascii_uppercase();
    if matches!(
        up.as_str(),
        "SY" | "SYST" | "ME" | "SUPER" | "OUT" | "ABAP_TRUE" | "ABAP_FALSE" | "SPACE"
    ) {
        return HighlightKind::VariableSpecial;
    }

    // Check ancestors for `TypeName` / `TypeSpec` / `Name`
    for anc in tok.parent_ancestors() {
        match anc.kind() {
            AK::TypeName | AK::TypeSpec => return HighlightKind::Type,
            AK::Name => return HighlightKind::Definition,
            AK::ConstructorExpr => {
                // Type name directly following `VALUE`, `NEW`, `REDUCE`, `COND`, `CONV`, `FILTER`
                if txt != "#" {
                    return HighlightKind::Type;
                }
            }
            _ if anc.kind().is_statement() => break,
            _ => {}
        }
    }

    // Followed immediately by `(` -> method or built-in function call!
    if let Some(next_tok) = tok.next_token()
        && next_tok.kind() == AK::LParen
    {
        return HighlightKind::Function;
    }

    // Preceded by `=>` -> class/interface name on LHS
    if let Some(next_tok) = tok.next_token()
        && next_tok.kind() == AK::Selector
        && next_tok.text() == "=>"
    {
        return HighlightKind::Type;
    }

    // Preceded by `TYPE` / `LIKE` / `TO` (`REF TO`) when CST recovery didn't wrap `TypeName`
    if let Some(prev_sig) = prev_non_trivia_token(tok)
        && prev_sig.kind() == AK::Keyword
        && matches!(
            prev_sig.text().to_ascii_uppercase().as_str(),
            "TYPE" | "OF" | "TO" | "FROM"
        )
        && builtin_type_by_name(&up).is_some()
    {
        return HighlightKind::Type;
    }

    HighlightKind::Variable
}

fn prev_non_trivia_token(
    tok: &abap_cloud_syntax::abap::SyntaxToken,
) -> Option<abap_cloud_syntax::abap::SyntaxToken> {
    let mut cur = tok.prev_token();
    while let Some(t) = cur {
        if !t.kind().is_trivia() {
            return Some(t);
        }
        cur = t.prev_token();
    }
    None
}

fn highlight_cds_tree(
    src: &SourceText,
    dialect: abap_cloud_syntax::cds::Dialect,
    u16_map: &Utf16Map,
) -> Vec<HighlightSpan> {
    let parse = abap_cloud_syntax::cds::parse(src, dialect);
    let root = parse.syntax();
    let mut spans = Vec::new();

    for elem in root.descendants_with_tokens() {
        let NodeOrToken::Token(tok) = elem else {
            continue;
        };
        let k = tok.kind();
        if matches!(k, CK::Whitespace | CK::Newline) {
            continue;
        }

        let kind_opt = match k {
            CK::LineComment | CK::BlockComment => Some(HighlightKind::Comment),
            CK::Keyword => Some(HighlightKind::Keyword),
            CK::String => Some(HighlightKind::String),
            CK::Number => Some(HighlightKind::Number),
            CK::DollarIdent => Some(HighlightKind::VariableSpecial),
            CK::EnumValue => Some(HighlightKind::Enum),
            CK::At | CK::AtLt => Some(HighlightKind::Annotation),
            CK::Punct => Some(HighlightKind::Operator),
            CK::Ident => Some(classify_cds_ident(&tok)),
            _ => None,
        };

        if let Some(hkind) = kind_opt {
            let r = tok.text_range();
            let s = u16_map.byte_to_utf16(r.start().into());
            let e = u16_map.byte_to_utf16(r.end().into());
            if s < e {
                spans.push(HighlightSpan {
                    start_utf16: s,
                    end_utf16: e,
                    kind: hkind,
                });
            }
        }
    }

    spans
}

fn classify_cds_ident(tok: &abap_cloud_syntax::cds::SyntaxToken) -> HighlightKind {
    for anc in tok.parent_ancestors() {
        match anc.kind() {
            CK::AnnotationName | CK::Annotation => return HighlightKind::Annotation,
            CK::TypeRef => return HighlightKind::Type,
            CK::Name | CK::Alias => return HighlightKind::Definition,
            CK::DataSource => return HighlightKind::Type,
            _ => {}
        }
    }
    if tok.text().starts_with('_') {
        return HighlightKind::VariableSpecial; // CDS association `_Booking`
    }
    HighlightKind::Variable
}

// ─── 2. Static Symbol & Inline-Declaration Type Inference ────────────────────

#[derive(Debug, Clone)]
struct SymbolEntry {
    name: String,
    category: &'static str,
    ty: AbapType,
    doc: Option<String>,
}

struct MethodEnv {
    current_class: String,
    symbols: HashMap<String, SymbolEntry>,
    local_types: HashMap<String, AbapType>,
}

fn build_syst_type() -> AbapType {
    AbapType::Struct(Rc::new(StructType {
        name: Some("SYST".into()),
        fields: vec![
            StructField {
                name: "SUBRC".into(),
                ty: AbapType::Int4,
            },
            StructField {
                name: "TABIX".into(),
                ty: AbapType::Int4,
            },
            StructField {
                name: "INDEX".into(),
                ty: AbapType::Int4,
            },
            StructField {
                name: "DBCNT".into(),
                ty: AbapType::Int4,
            },
            StructField {
                name: "DATUM".into(),
                ty: AbapType::Date,
            },
            StructField {
                name: "UZEIT".into(),
                ty: AbapType::Time,
            },
            StructField {
                name: "MANDT".into(),
                ty: AbapType::Char(3),
            },
            StructField {
                name: "UNAME".into(),
                ty: AbapType::Char(12),
            },
            StructField {
                name: "LANGU".into(),
                ty: AbapType::Char(1),
            },
        ],
    }))
}

fn build_method_env(ws: &HirWorkspace, active_file: &str, cursor_byte: u32) -> MethodEnv {
    // Locate enclosing method by span if inside a global/local class implementation,
    // otherwise fall back to `__SCRATCHPAD` or the first class method.
    let mut chosen: Option<(&HirClass, &HirMethod)> = None;

    for cls in &ws.classes {
        if cls.name == SCRATCHPAD_CLASS_NAME {
            continue;
        }
        for m in &cls.methods {
            if m.loc.file == active_file && m.loc.start_byte <= cursor_byte {
                chosen = Some((cls, m));
            }
        }
    }
    if chosen.is_none()
        && let Some(sp) = ws.classes.iter().find(|c| c.name == SCRATCHPAD_CLASS_NAME)
        && let Some(m) = sp.methods.first()
    {
        chosen = Some((sp, m));
    }
    if chosen.is_none()
        && let Some(cls) = ws.classes.first()
        && let Some(m) = cls.methods.first()
    {
        chosen = Some((cls, m));
    }

    let mut symbols = HashMap::new();
    let mut local_types = ws.global_types.clone();

    symbols.insert(
        "SY".into(),
        SymbolEntry {
            name: "sy".into(),
            category: "system structure",
            ty: build_syst_type(),
            doc: Some(
                "ABAP system fields (`sy-subrc`, `sy-tabix`, `sy-index`, `sy-datum`).".into(),
            ),
        },
    );

    let Some((cls, method)) = chosen else {
        symbols.insert(
            "OUT".into(),
            SymbolEntry {
                name: "out".into(),
                category: "parameter",
                ty: AbapType::ObjRef("IF_OO_ADT_CLASSRUN_OUT".into()),
                doc: Some("ADT Console output stream (`out->write( ... )`).".into()),
            },
        );
        return MethodEnv {
            current_class: SCRATCHPAD_CLASS_NAME.into(),
            symbols,
            local_types,
        };
    };

    for (k, v) in &cls.types {
        local_types.insert(k.clone(), v.clone());
    }

    if cls.name != SCRATCHPAD_CLASS_NAME && !method.sig.is_static {
        symbols.insert(
            "ME".into(),
            SymbolEntry {
                name: "me".into(),
                category: "self reference",
                ty: AbapType::ObjRef(cls.name.clone()),
                doc: Some(format!(
                    "Self reference to `{}`.",
                    cls.name.to_ascii_lowercase()
                )),
            },
        );
        if let Some(sup) = &cls.superclass {
            symbols.insert(
                "SUPER".into(),
                SymbolEntry {
                    name: "super".into(),
                    category: "super reference",
                    ty: AbapType::ObjRef(sup.clone()),
                    doc: Some(format!("Superclass `{}`.", sup.to_ascii_lowercase())),
                },
            );
        }
    }

    // Class + superclass attributes
    let mut cur_cls = Some(cls.name.clone());
    while let Some(cname) = cur_cls.take() {
        if let Some(cdef) = ws.classes.iter().find(|c| c.name == cname) {
            for attr in &cdef.attributes {
                symbols
                    .entry(attr.name.clone())
                    .or_insert_with(|| SymbolEntry {
                        name: attr.name.to_ascii_lowercase(),
                        category: if attr.is_constant {
                            "constant"
                        } else if attr.is_static {
                            "static attribute"
                        } else {
                            "attribute"
                        },
                        ty: attr.ty.clone(),
                        doc: None,
                    });
            }
            cur_cls.clone_from(&cdef.superclass);
        }
    }

    // Method parameters
    for p in &method.sig.params {
        symbols.insert(
            p.name.clone(),
            SymbolEntry {
                name: p.name.to_ascii_lowercase(),
                category: "parameter",
                ty: p.ty.clone(),
                doc: if p.name == "OUT" {
                    Some(
                        "ADT Console output stream (`out->write( data = ... name = ... )`).".into(),
                    )
                } else {
                    None
                },
            },
        );
    }

    // Explicit locals
    for loc_decl in &method.locals {
        symbols.insert(
            loc_decl.name.clone(),
            SymbolEntry {
                name: loc_decl.name.to_ascii_lowercase(),
                category: "local variable",
                ty: loc_decl.ty.clone(),
                doc: None,
            },
        );
    }

    let mut env = MethodEnv {
        current_class: cls.name.clone(),
        symbols,
        local_types,
    };

    // Walk method statements to infer inline declarations (`DATA(...)`, `FINAL(...)`, `FIELD-SYMBOL(...)`)!
    infer_stmts_symbols(&method.body, ws, &mut env);
    env
}

fn infer_stmts_symbols(stmts: &[HirStmt], ws: &HirWorkspace, env: &mut MethodEnv) {
    for stmt in stmts {
        match &stmt.kind {
            HirStmtKind::Declare {
                name,
                ty,
                is_readonly,
                ..
            } => {
                env.symbols.insert(
                    name.clone(),
                    SymbolEntry {
                        name: name.to_ascii_lowercase(),
                        category: if *is_readonly {
                            "constant"
                        } else {
                            "local variable"
                        },
                        ty: ty.clone(),
                        doc: None,
                    },
                );
            }
            HirStmtKind::DeclareFieldSymbol { name, ty } => {
                env.symbols.insert(
                    name.clone(),
                    SymbolEntry {
                        name: name.to_ascii_lowercase(),
                        category: "field-symbol",
                        ty: ty.clone(),
                        doc: None,
                    },
                );
            }
            HirStmtKind::Assign {
                target:
                    HirPlace::Ident {
                        name,
                        inline_decl: true,
                        is_final,
                    },
                value,
                ..
            } => {
                let inferred = infer_expr_type(value, ws, env);
                env.symbols.insert(
                    name.clone(),
                    SymbolEntry {
                        name: name.to_ascii_lowercase(),
                        category: if *is_final {
                            "final variable"
                        } else {
                            "inline variable"
                        },
                        ty: inferred,
                        doc: Some(if *is_final {
                            "Immutable inline declaration (`FINAL(...)`).".into()
                        } else {
                            "Inline declaration (`DATA(...)`).".into()
                        }),
                    },
                );
            }
            HirStmtKind::AssignFieldSymbol { fs_name, target } => {
                let ty = infer_place_static_type(target, env);
                env.symbols.insert(
                    fs_name.clone(),
                    SymbolEntry {
                        name: fs_name.to_ascii_lowercase(),
                        ty,
                        category: "field-symbol",
                        doc: None,
                    },
                );
            }
            HirStmtKind::Append {
                table,
                assigning_fs: Some(fs_name),
                ..
            } => {
                let tty = infer_place_static_type(table, env);
                let row_ty = match tty {
                    AbapType::Table(t) => t.row_type.clone(),
                    _ => AbapType::Any,
                };
                env.symbols.insert(
                    fs_name.clone(),
                    SymbolEntry {
                        name: fs_name.to_ascii_lowercase(),
                        category: "field-symbol",
                        ty: row_ty,
                        doc: None,
                    },
                );
            }
            HirStmtKind::ReadTable { table, target, .. } => {
                let row_ty = match infer_expr_type(table, ws, env) {
                    AbapType::Table(t) => t.row_type.clone(),
                    _ => AbapType::Any,
                };
                match target {
                    ReadTarget::Into {
                        place:
                            HirPlace::Ident {
                                name,
                                inline_decl: true,
                                ..
                            },
                        ..
                    } => {
                        env.symbols.insert(
                            name.clone(),
                            SymbolEntry {
                                name: name.to_ascii_lowercase(),
                                category: "inline variable",
                                ty: row_ty,
                                doc: None,
                            },
                        );
                    }
                    ReadTarget::Assigning { fs_name } => {
                        env.symbols.insert(
                            fs_name.clone(),
                            SymbolEntry {
                                name: fs_name.to_ascii_lowercase(),
                                category: "field-symbol",
                                ty: row_ty,
                                doc: None,
                            },
                        );
                    }
                    _ => {}
                }
            }
            HirStmtKind::LoopAt(lp) => {
                let row_ty = match infer_expr_type(&lp.table, ws, env) {
                    AbapType::Table(t) => t.row_type.clone(),
                    _ => AbapType::Any,
                };
                match &lp.target {
                    LoopTarget::Into {
                        place:
                            HirPlace::Ident {
                                name,
                                inline_decl: true,
                                ..
                            },
                        ..
                    } => {
                        env.symbols.insert(
                            name.clone(),
                            SymbolEntry {
                                name: name.to_ascii_lowercase(),
                                category: "loop variable",
                                ty: row_ty,
                                doc: None,
                            },
                        );
                    }
                    LoopTarget::Assigning { fs_name } => {
                        env.symbols.insert(
                            fs_name.clone(),
                            SymbolEntry {
                                name: fs_name.to_ascii_lowercase(),
                                category: "field-symbol",
                                ty: row_ty,
                                doc: None,
                            },
                        );
                    }
                    _ => {}
                }
                infer_stmts_symbols(&lp.body, ws, env);
            }
            HirStmtKind::If {
                branches,
                else_body,
            } => {
                for (_, b) in branches {
                    infer_stmts_symbols(b, ws, env);
                }
                infer_stmts_symbols(else_body, ws, env);
            }
            HirStmtKind::Case {
                arms, others_body, ..
            } => {
                for (_, b) in arms {
                    infer_stmts_symbols(b, ws, env);
                }
                infer_stmts_symbols(others_body, ws, env);
            }
            HirStmtKind::Do { body, .. } | HirStmtKind::While { body, .. } => {
                infer_stmts_symbols(body, ws, env);
            }
            HirStmtKind::Try {
                body,
                catches,
                cleanup,
            } => {
                infer_stmts_symbols(body, ws, env);
                for c in catches {
                    if let Some((vname, _)) = &c.into_var {
                        let exc_cls = c
                            .exception_classes
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "CX_ROOT".into());
                        env.symbols.insert(
                            vname.clone(),
                            SymbolEntry {
                                name: vname.to_ascii_lowercase(),
                                category: "exception variable",
                                ty: AbapType::ObjRef(exc_cls),
                                doc: None,
                            },
                        );
                    }
                    infer_stmts_symbols(&c.body, ws, env);
                }
                infer_stmts_symbols(cleanup, ws, env);
            }
            HirStmtKind::Select(sel) => {
                let row_st = infer_select_row_type(&sel.query, ws, env);
                match &sel.target {
                    SelectIntoTarget::Table {
                        place:
                            HirPlace::Ident {
                                name,
                                inline_decl: true,
                                is_final,
                            },
                        ..
                    } => {
                        let tab_ty = AbapType::Table(Rc::new(abap_cloud_value::TableType {
                            kind: abap_cloud_value::TableKind::Standard,
                            row_type: AbapType::Struct(row_st),
                            key_fields: Vec::new(),
                            unique: false,
                            secondary_keys: Vec::new(),
                        }));
                        env.symbols.insert(
                            name.clone(),
                            SymbolEntry {
                                name: name.to_ascii_lowercase(),
                                category: if *is_final {
                                    "final SQL result table"
                                } else {
                                    "SQL result table"
                                },
                                ty: tab_ty,
                                doc: Some("Inferred from ABAP SQL `SELECT` projection.".into()),
                            },
                        );
                    }
                    SelectIntoTarget::WorkArea {
                        place:
                            HirPlace::Ident {
                                name,
                                inline_decl: true,
                                ..
                            },
                        ..
                    } => {
                        let single_scalar_proj = sel.query.projections.len() == 1
                            && matches!(sel.query.projections[0], SelectItem::Expr { .. });
                        let inferred_ty = if single_scalar_proj && row_st.fields.len() == 1 {
                            row_st.fields[0].ty.clone()
                        } else {
                            AbapType::Struct(row_st)
                        };
                        env.symbols.insert(
                            name.clone(),
                            SymbolEntry {
                                name: name.to_ascii_lowercase(),
                                category: "SQL result",
                                ty: inferred_ty,
                                doc: Some("Inferred from ABAP SQL `SELECT` projection.".into()),
                            },
                        );
                    }
                    _ => {}
                }
                infer_stmts_symbols(&sel.loop_body, ws, env);
            }
            HirStmtKind::EmlModify(eml) => {
                let root = eml.root_bdef.as_deref().unwrap_or("");
                register_inline_eml_response(&eml.mapped_target, "RESPONSE_MAPPED", root, ws, env);
                register_inline_eml_response(&eml.failed_target, "RESPONSE_FAILED", root, ws, env);
                register_inline_eml_response(
                    &eml.reported_target,
                    "RESPONSE_REPORTED",
                    root,
                    ws,
                    env,
                );
                for op in &eml.operations {
                    if let crate::rap_ir::EmlModifyOp::ExecuteAction {
                        entity,
                        result_target:
                            Some(HirPlace::Ident {
                                name,
                                inline_decl: true,
                                ..
                            }),
                        ..
                    } = op
                        && let Some(ty) = ws
                            .global_types
                            .get(&format!("RAP::TABLE_FOR_ACTION_RESULT::{entity}"))
                            .cloned()
                    {
                        env.symbols.insert(
                            name.clone(),
                            SymbolEntry {
                                name: name.to_ascii_lowercase(),
                                category: "RAP action result",
                                ty,
                                doc: Some("Inferred from RAP EML `EXECUTE ... RESULT`.".into()),
                            },
                        );
                    }
                }
            }
            HirStmtKind::EmlRead(eml) => {
                let root = eml.root_bdef.as_deref().unwrap_or("");
                register_inline_eml_response(&eml.failed_target, "RESPONSE_FAILED", root, ws, env);
                register_inline_eml_response(
                    &eml.reported_target,
                    "RESPONSE_REPORTED",
                    root,
                    ws,
                    env,
                );
                for rd in &eml.reads {
                    let res_lookup = if let Some(assoc) = &rd.by_assoc {
                        let a_up = if assoc.starts_with('_') {
                            assoc.clone()
                        } else {
                            format!("_{assoc}")
                        };
                        format!("RAP::TABLE_FOR_READ_RESULT::{}\\{a_up}", rd.entity)
                    } else if rd.with_changes || eml.with_changes {
                        format!("RAP::TABLE_FOR_READ_CHANGES::{}", rd.entity)
                    } else {
                        format!("RAP::TABLE_FOR_READ_RESULT::{}", rd.entity)
                    };
                    if let Some(HirPlace::Ident {
                        name,
                        inline_decl: true,
                        ..
                    }) = &rd.result_target
                        && let Some(ty) = ws.global_types.get(&res_lookup).cloned()
                    {
                        env.symbols.insert(
                            name.clone(),
                            SymbolEntry {
                                name: name.to_ascii_lowercase(),
                                category: "RAP read result",
                                ty,
                                doc: Some(
                                    "Inferred from RAP EML `READ ENTITIES ... RESULT`.".into(),
                                ),
                            },
                        );
                    }
                    if let (
                        Some(assoc),
                        Some(HirPlace::Ident {
                            name,
                            inline_decl: true,
                            ..
                        }),
                    ) = (&rd.by_assoc, &rd.link_target)
                    {
                        let a_up = if assoc.starts_with('_') {
                            assoc.clone()
                        } else {
                            format!("_{assoc}")
                        };
                        if let Some(ty) = ws
                            .global_types
                            .get(&format!("RAP::TABLE_FOR_READ_LINK::{}\\{a_up}", rd.entity))
                            .cloned()
                        {
                            env.symbols.insert(
                                name.clone(),
                                SymbolEntry {
                                    name: name.to_ascii_lowercase(),
                                    category: "RAP read link",
                                    ty,
                                    doc: Some(
                                        "Inferred from RAP EML `READ ENTITIES ... LINK`.".into(),
                                    ),
                                },
                            );
                        }
                    }
                }
            }
            HirStmtKind::EmlCommit(eml) => {
                let root = eml.root_bdef.as_deref().unwrap_or("");
                register_inline_eml_response(&eml.failed_target, "RESPONSE_FAILED", root, ws, env);
                register_inline_eml_response(
                    &eml.reported_target,
                    "RESPONSE_REPORTED",
                    root,
                    ws,
                    env,
                );
            }
            HirStmtKind::EmlSetLocks(eml) => {
                let root = eml.root_bdef.as_deref().unwrap_or("");
                register_inline_eml_response(&eml.failed_target, "RESPONSE_FAILED", root, ws, env);
                register_inline_eml_response(
                    &eml.reported_target,
                    "RESPONSE_REPORTED",
                    root,
                    ws,
                    env,
                );
            }
            HirStmtKind::EmlGetPermissions(eml) => {
                let root = eml.root_bdef.as_deref().unwrap_or("");
                register_inline_eml_response(&eml.failed_target, "RESPONSE_FAILED", root, ws, env);
                register_inline_eml_response(
                    &eml.reported_target,
                    "RESPONSE_REPORTED",
                    root,
                    ws,
                    env,
                );
                for op in &eml.operations {
                    if let Some(HirPlace::Ident {
                        name,
                        inline_decl: true,
                        ..
                    }) = &op.result_target
                        && let Some(ty) = ws
                            .global_types
                            .get(&format!(
                                "RAP::STRUCT_FOR_PERMISSIONS_RESULT::{}",
                                op.entity
                            ))
                            .cloned()
                    {
                        env.symbols.insert(
                            name.clone(),
                            SymbolEntry {
                                name: name.to_ascii_lowercase(),
                                category: "RAP permissions result",
                                ty,
                                doc: Some(
                                    "Inferred from RAP EML `GET PERMISSIONS ... RESULT`.".into(),
                                ),
                            },
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn register_inline_eml_response(
    target: &Option<HirPlace>,
    kind_key: &str,
    root: &str,
    ws: &HirWorkspace,
    env: &mut MethodEnv,
) {
    if let Some(HirPlace::Ident {
        name,
        inline_decl: true,
        ..
    }) = target
    {
        let ty = ws
            .global_types
            .get(&format!("RAP::{kind_key}::{root}"))
            .or_else(|| {
                ws.bdefs.first().and_then(|b| {
                    ws.global_types
                        .get(&format!("RAP::{kind_key}::{}", b.root_entity))
                })
            })
            .cloned()
            .unwrap_or(AbapType::Any);
        env.symbols.insert(
            name.clone(),
            SymbolEntry {
                name: name.to_ascii_lowercase(),
                category: "RAP EML response",
                ty,
                doc: Some(format!("Derived RAP `{kind_key}` structure.")),
            },
        );
    }
}

fn infer_select_row_type(query: &QueryPlan, ws: &HirWorkspace, env: &MethodEnv) -> Rc<StructType> {
    let mut source_structs: HashMap<String, Rc<StructType>> = HashMap::new();
    let resolve_src_st = |kind: &SqlSourceKind| -> Option<Rc<StructType>> {
        match kind {
            SqlSourceKind::NamedEntity { name, .. } => match ws.global_types.get(name) {
                Some(AbapType::Struct(st)) => Some(Rc::clone(st)),
                _ => None,
            },
            SqlSourceKind::HostTable(hexpr) => match infer_expr_type(hexpr, ws, env) {
                AbapType::Table(tt) => match &tt.row_type {
                    AbapType::Struct(st) => Some(Rc::clone(st)),
                    _ => None,
                },
                _ => None,
            },
        }
    };

    let primary_st = resolve_src_st(&query.from.kind);
    if let Some(st) = &primary_st {
        source_structs.insert(query.from.alias.clone(), Rc::clone(st));
    }
    for j in &query.joins {
        if let Some(st) = resolve_src_st(&j.source.kind) {
            source_structs.insert(j.source.alias.clone(), st);
        }
    }
    // Also register associations from primary CDS view if applicable
    if let SqlSourceKind::NamedEntity { name, .. } = &query.from.kind
        && let Some(cv) = ws.cds_views.iter().find(|v| &v.name == name)
    {
        for a in &cv.query.associations {
            if let Some(AbapType::Struct(ast)) = ws.global_types.get(&a.target) {
                source_structs.insert(a.name.clone(), Rc::clone(ast));
            }
        }
    }

    let mut fields = Vec::new();
    for item in &query.projections {
        match item {
            SelectItem::AllColumns => {
                if let Some(ps) = &primary_st {
                    fields.extend(ps.fields.iter().cloned());
                }
            }
            SelectItem::AllFromAlias(al) => {
                if let Some(st) = source_structs.get(al) {
                    fields.extend(st.fields.iter().cloned());
                }
            }
            SelectItem::ExposeAssociation(_) => {}
            SelectItem::Expr { expr, alias, .. } => {
                let col_name = alias
                    .clone()
                    .or_else(|| infer_default_col_name(expr))
                    .unwrap_or_else(|| format!("COL_{}", fields.len() + 1));
                let col_ty = infer_sql_expr_type(
                    expr,
                    primary_st.as_deref(),
                    &source_structs,
                    &HashMap::new(),
                );
                fields.push(StructField {
                    name: col_name,
                    ty: col_ty,
                });
            }
        }
    }
    Rc::new(StructType { name: None, fields })
}

fn infer_place_static_type(place: &HirPlace, env: &MethodEnv) -> AbapType {
    match place {
        HirPlace::Ident { name, .. } => env
            .symbols
            .get(name)
            .map_or(AbapType::Any, |s| s.ty.clone()),
        HirPlace::Field { base, field } => match infer_place_static_type(base, env) {
            AbapType::Struct(s) => s.field_type(field).cloned().unwrap_or(AbapType::Any),
            _ => AbapType::Any,
        },
        HirPlace::TableRow { table, .. } => match infer_place_static_type(table, env) {
            AbapType::Table(t) => t.row_type.clone(),
            _ => AbapType::Any,
        },
        _ => AbapType::Any,
    }
}

fn infer_expr_type(expr: &HirExpr, ws: &HirWorkspace, env: &MethodEnv) -> AbapType {
    match expr {
        HirExpr::Literal(v) => v.abap_type(),
        HirExpr::Template(_) => AbapType::String,
        HirExpr::Var(n) => env.symbols.get(n).map_or(AbapType::Any, |s| s.ty.clone()),
        HirExpr::Substring { base, .. } => match infer_expr_type(base, ws, env) {
            AbapType::XString => AbapType::XString,
            _ => AbapType::String,
        },
        HirExpr::Field { base, field } => match infer_expr_type(base, ws, env) {
            AbapType::Struct(s) => s.field_type(field).cloned().unwrap_or(AbapType::Any),
            AbapType::ObjRef(cls) => find_class_attr_type(ws, &cls, field).unwrap_or(AbapType::Any),
            _ => AbapType::Any,
        },
        HirExpr::StaticMember { class_name, member } => {
            find_class_attr_type(ws, class_name, member).unwrap_or(AbapType::Any)
        }
        HirExpr::TableExpr { table, .. } => match infer_expr_type(table, ws, env) {
            AbapType::Table(t) => t.row_type.clone(),
            _ => AbapType::Any,
        },
        HirExpr::ConstructorNew {
            type_name: Some(cls),
            ..
        } => AbapType::ObjRef(cls.clone()),
        HirExpr::ConstructorNew {
            type_name: None, ..
        } => AbapType::Any,
        HirExpr::Cast { type_name, .. } => AbapType::ObjRef(type_name.clone()),
        HirExpr::ConstructorValue {
            type_spec,
            type_name,
            base,
            ..
        }
        | HirExpr::ConstructorCorresponding {
            type_spec,
            type_name,
            base,
            ..
        } => resolve_named_or_spec(type_spec.as_ref(), type_name.as_deref(), env)
            .or_else(|| base.as_ref().map(|b| infer_expr_type(b, ws, env)))
            .unwrap_or(AbapType::Any),
        HirExpr::ConstructorConv {
            type_spec,
            type_name,
            ..
        }
        | HirExpr::ConstructorCond {
            type_spec,
            type_name,
            ..
        }
        | HirExpr::ConstructorSwitch {
            type_spec,
            type_name,
            ..
        }
        | HirExpr::ConstructorReduce {
            type_spec,
            type_name,
            ..
        }
        | HirExpr::ConstructorExact {
            type_spec,
            type_name,
            ..
        } => resolve_named_or_spec(type_spec.as_ref(), type_name.as_deref(), env)
            .unwrap_or(AbapType::Any),
        HirExpr::ConstructorFilter {
            type_spec,
            type_name,
            table,
            ..
        } => resolve_named_or_spec(type_spec.as_ref(), type_name.as_deref(), env)
            .unwrap_or_else(|| infer_expr_type(table, ws, env)),
        HirExpr::MethodCall {
            receiver, method, ..
        } => {
            let owner = match receiver {
                CallReceiver::Static(c) => Some(c.clone()),
                CallReceiver::ImplicitMe => Some(env.current_class.clone()),
                CallReceiver::Super => ws
                    .classes
                    .iter()
                    .find(|c| c.name == env.current_class)
                    .and_then(|c| c.superclass.clone()),
                CallReceiver::Expr(re) => match infer_expr_type(re, ws, env) {
                    AbapType::ObjRef(c) => Some(c),
                    _ => None,
                },
            };
            owner
                .and_then(|o| find_method_returning_type(ws, &o, method))
                .unwrap_or(AbapType::Any)
        }
        HirExpr::BuiltinCall { name, .. } => match name.as_str() {
            "LINES" | "STRLEN" | "NUMOFCHAR" | "CHARLEN" | "DBMAXLEN" | "FIND" | "FIND_ANY_OF"
            | "FIND_ANY_NOT_OF" | "FIND_END" | "COUNT" | "COUNT_ANY_OF" | "COUNT_ANY_NOT_OF"
            | "CHAR_OFF" | "LINE_INDEX" | "SIGN" | "DISTANCE" | "XSTRLEN" => AbapType::Int4,
            "XSDBOOL"
            | "CONTAINS"
            | "LINE_EXISTS"
            | "MATCHES"
            | "CONTAINS_ANY_OF"
            | "CONTAINS_ANY_NOT_OF" => AbapType::Bool,
            "SIN" | "COS" | "TAN" | "ASIN" | "ACOS" | "ATAN" | "EXP" | "LOG" | "LOG10" | "COSH"
            | "SINH" | "TANH" | "SQRT" | "UTCLONG_DIFF" => AbapType::Float,
            "RESCALE" => AbapType::DecFloat34,
            "BIT-SET" | "BIT_SET" => AbapType::XString,
            _ => AbapType::String,
        },
        HirExpr::Binary { op, lhs, .. } => match op {
            crate::model::BinOp::Concat => AbapType::String,
            crate::model::BinOp::Eq
            | crate::model::BinOp::Ne
            | crate::model::BinOp::Lt
            | crate::model::BinOp::Le
            | crate::model::BinOp::Gt
            | crate::model::BinOp::Ge
            | crate::model::BinOp::Cs
            | crate::model::BinOp::Cp
            | crate::model::BinOp::InRange
            | crate::model::BinOp::NotInRange
            | crate::model::BinOp::And
            | crate::model::BinOp::Or => AbapType::Bool,
            _ => {
                let lt = infer_expr_type(lhs, ws, env);
                if lt == AbapType::Any {
                    AbapType::Int4
                } else {
                    lt
                }
            }
        },
        HirExpr::IsInitial { .. }
        | HirExpr::IsBound { .. }
        | HirExpr::IsAssigned { .. }
        | HirExpr::IsSupplied { .. }
        | HirExpr::IsInstanceOf { .. }
        | HirExpr::IsCompatibleWith { .. }
        | HirExpr::Between { .. } => AbapType::Bool,
        HirExpr::ConstructorRef {
            type_spec,
            type_name,
            expr: inner,
        } => {
            if let Some(ty) = resolve_named_or_spec(type_spec.as_ref(), type_name.as_deref(), env) {
                AbapType::DataRef(Box::new(ty))
            } else {
                AbapType::DataRef(Box::new(infer_expr_type(inner, ws, env)))
            }
        }
        HirExpr::Unary { op, expr: inner } => match op {
            crate::model::UnaryOp::Not => AbapType::Bool,
            crate::model::UnaryOp::BitNot => AbapType::XString,
            crate::model::UnaryOp::Neg => infer_expr_type(inner, ws, env),
        },
        HirExpr::Throw { .. } => AbapType::Any,
        HirExpr::Let { body, .. } => infer_expr_type(body, ws, env),
    }
}

fn resolve_named_or_spec(
    spec: Option<&AbapType>,
    name: Option<&str>,
    env: &MethodEnv,
) -> Option<AbapType> {
    if let Some(s) = spec
        && *s != AbapType::Any
    {
        return Some(s.clone());
    }
    let n = name?;
    env.local_types
        .get(n)
        .cloned()
        .or_else(|| builtin_type_by_name(n))
}

fn find_class_attr_type(ws: &HirWorkspace, cls_or_intf: &str, attr: &str) -> Option<AbapType> {
    let up_f = attr.to_ascii_uppercase();
    let mut cur = Some(cls_or_intf.to_ascii_uppercase());
    while let Some(c) = cur.take() {
        if let Some(cdef) = ws.classes.iter().find(|x| x.name == c) {
            if let Some(a) = cdef.attributes.iter().find(|a| a.name == up_f) {
                return Some(a.ty.clone());
            }
            cur.clone_from(&cdef.superclass);
        }
    }
    if let Some(intf) = ws
        .interfaces
        .iter()
        .find(|i| i.name.eq_ignore_ascii_case(cls_or_intf))
        && let Some(a) = intf.constants.iter().find(|a| a.name == up_f)
    {
        return Some(a.ty.clone());
    }
    None
}

fn find_method_returning_type(
    ws: &HirWorkspace,
    cls_or_intf: &str,
    method: &str,
) -> Option<AbapType> {
    let m_up = method.to_ascii_uppercase();
    if cls_or_intf == "IF_OO_ADT_CLASSRUN_OUT" && m_up == "WRITE" {
        return Some(AbapType::ObjRef("IF_OO_ADT_CLASSRUN_OUT".into()));
    }
    match cls_or_intf {
        "CL_ABAP_CONTEXT_INFO" => {
            return match m_up.as_str() {
                "GET_SYSTEM_DATE" => Some(AbapType::Date),
                "GET_SYSTEM_TIME" => Some(AbapType::Time),
                _ => Some(AbapType::String),
            };
        }
        "/UI2/CL_JSON" if m_up == "SERIALIZE" => return Some(AbapType::String),
        "CL_SYSTEM_UUID" => {
            return match m_up.as_str() {
                "CREATE_UUID_C36_STATIC" => Some(AbapType::Char(36)),
                "CREATE_UUID_C32_STATIC" => Some(AbapType::Char(32)),
                "CREATE_UUID_X16_STATIC" => Some(AbapType::XString),
                _ => Some(AbapType::String),
            };
        }
        "CL_ABAP_TYPEDESCR" => return Some(AbapType::ObjRef("CL_ABAP_TYPEDESCR".into())),
        "CL_ABAP_REGEX" if m_up == "CREATE_PCRE" => {
            return Some(AbapType::ObjRef("CL_ABAP_REGEX".into()));
        }
        "CL_ABAP_REGEX" if m_up == "CREATE_MATCHER" => {
            return Some(AbapType::ObjRef("CL_ABAP_MATCHER".into()));
        }
        "CL_ABAP_MATCHER" => {
            return match m_up.as_str() {
                "MATCH" | "FIND_NEXT" => Some(AbapType::Bool),
                "GET_OFFSET" | "GET_LENGTH" | "REPLACE_ALL" => Some(AbapType::Int4),
                _ => Some(AbapType::String),
            };
        }
        "CL_ABAP_RANDOM_INT" => {
            return match m_up.as_str() {
                "CREATE" => Some(AbapType::ObjRef("CL_ABAP_RANDOM_INT".into())),
                "GET_NEXT" => Some(AbapType::Int4),
                _ => None,
            };
        }
        "CL_ABAP_CONV_CODEPAGE" => {
            return match m_up.as_str() {
                "CREATE_IN" => Some(AbapType::ObjRef("CL_ABAP_CONV_IN".into())),
                "CREATE_OUT" => Some(AbapType::ObjRef("CL_ABAP_CONV_OUT".into())),
                _ => None,
            };
        }
        "CL_ABAP_CONV_IN" if m_up == "CONVERT" => return Some(AbapType::String),
        "CL_ABAP_CONV_OUT" if m_up == "CONVERT" => return Some(AbapType::XString),
        _ => {}
    }
    for sig in collect_nominal_methods(ws, cls_or_intf, None) {
        let short = sig
            .name
            .rsplit_once('~')
            .map_or(sig.name.as_str(), |(_, r)| r);
        if sig.name == m_up || short == m_up {
            return sig
                .params
                .iter()
                .find(|p| p.kind == ParamKind::Returning)
                .map(|p| p.ty.clone());
        }
    }
    None
}

// ─── 3. Context-Aware Code Completion (`complete_at`) ────────────────────────

#[must_use]
pub fn complete_at(
    files: &[SourceFileInput],
    active_file: &str,
    utf16_offset: u32,
) -> CompletionResponse {
    let Some(file) = files
        .iter()
        .find(|f| f.name == active_file)
        .or_else(|| files.first())
    else {
        return CompletionResponse {
            from_utf16: utf16_offset,
            to_utf16: utf16_offset,
            items: Vec::new(),
        };
    };

    let src = SourceText::from_normalized(&file.content);
    let text = src.text();
    let u16_map = Utf16Map::new(text);
    let byte_pos = utf16_to_byte_offset(text, utf16_offset);
    let before = &text[..byte_pos];

    // Extract trailing identifier prefix (`[A-Za-z0-9_@$#]*`, or `<fs` when inside a field-symbol,
    // never swallowing `->` or `=>` selectors!).
    let prefix_bytes = trailing_completion_prefix_len(before);
    let word_start_byte = byte_pos - prefix_bytes;
    let prefix_lower = before[word_start_byte..].to_ascii_lowercase();
    let from_utf16 = u16_map.byte_to_utf16(word_start_byte as u32);

    // CDS Dialect completion
    if detect_cds_dialect_with_content(&file.name, text).is_some() {
        let mut items = cds_completion_items(&before[..word_start_byte]);
        filter_and_sort_completions(&mut items, &prefix_lower);
        return CompletionResponse {
            from_utf16,
            to_utf16: utf16_offset,
            items,
        };
    }

    let ws = lower_workspace(files);
    let env = build_method_env(&ws, &file.name, byte_pos as u32);
    let stem_before_prefix = &before[..word_start_byte];

    let mut items = if let Some(recv_src) = stem_before_prefix.strip_suffix("->") {
        let receiver_ident = extract_trailing_chain(recv_src);
        complete_instance_members(&ws, &env, &receiver_ident)
    } else if let Some(cls_src) = stem_before_prefix.strip_suffix("=>") {
        let cls_ident = extract_trailing_chain(cls_src);
        complete_static_members(&ws, &cls_ident)
    } else if let Some(base_src) = stem_before_prefix.strip_suffix('-') {
        let base_ident = extract_trailing_chain(base_src);
        complete_struct_fields(&env, &base_ident)
    } else if is_after_type_keyword(stem_before_prefix) {
        complete_types_and_classes(&ws, &env)
    } else {
        let mut list = Vec::new();
        // If inside `VALUE ty_or_#( ... )` or `itab[ ... ]` or `WHERE ( ... )`, boost component fields!
        if let Some(enclosing_fields) = find_enclosing_field_context(stem_before_prefix, &env) {
            for sf in enclosing_fields {
                let low = sf.name.to_ascii_lowercase();
                list.push(CompletionItem {
                    label: low.clone(),
                    kind: "field".into(),
                    detail: Some(sf.ty.label()),
                    documentation: Some("Structure / table component assignment.".into()),
                    snippet: Some(format!("{low} = ${{1}}")),
                    boost: 25,
                });
            }
        }
        list.extend(complete_general_scope(&ws, &env));
        list
    };

    filter_and_sort_completions(&mut items, &prefix_lower);
    CompletionResponse {
        from_utf16,
        to_utf16: utf16_offset,
        items,
    }
}

fn complete_instance_members(
    ws: &HirWorkspace,
    env: &MethodEnv,
    receiver_chain: &str,
) -> Vec<CompletionItem> {
    let target_ty = resolve_chain_type(receiver_chain, env);
    let AbapType::ObjRef(nominal) = target_ty else {
        return Vec::new();
    };
    let mut items = Vec::new();

    if nominal == "IF_OO_ADT_CLASSRUN_OUT" {
        items.push(CompletionItem {
            label: "write".into(),
            kind: "method".into(),
            detail: Some("( data = any [name = string] ) -> ref to if_oo_adt_classrun_out".into()),
            documentation: Some(
                "Write text, structure, or internal table to the ADT Console.".into(),
            ),
            snippet: Some("write( ${1:data} )".into()),
            boost: 30,
        });
        items.push(CompletionItem {
            label: "write (named)".into(),
            kind: "snippet".into(),
            detail: Some("out->write( data = ... name = '...' )".into()),
            documentation: Some("Write labeled table/structure to the ADT Console.".into()),
            snippet: Some("write( data = ${1:lt_data} name = '${2:Result}' )".into()),
            boost: 25,
        });
        items.push(CompletionItem {
            label: "get".into(),
            kind: "method".into(),
            detail: Some("( ) -> string".into()),
            documentation: Some("Return accumulated console text.".into()),
            snippet: Some("get( )".into()),
            boost: 10,
        });
        return items;
    }

    if nominal.starts_with("CX_") || is_exception_nominal(ws, &nominal) {
        items.push(CompletionItem {
            label: "get_text".into(),
            kind: "method".into(),
            detail: Some("( ) -> string".into()),
            documentation: Some(
                "Return human-readable exception message (`if_message~get_text`).".into(),
            ),
            snippet: Some("get_text( )".into()),
            boost: 28,
        });
    }

    for sig in collect_nominal_methods(ws, &nominal, Some(false)) {
        let display_name = shorten_interface_method(&sig.name, &nominal);
        items.push(method_sig_to_completion(&display_name, &sig, 20));
    }

    // Instance attributes
    let mut cur = Some(nominal);
    while let Some(c) = cur.take() {
        if let Some(cdef) = ws.classes.iter().find(|x| x.name == c) {
            for attr in &cdef.attributes {
                if !attr.is_static {
                    items.push(CompletionItem {
                        label: attr.name.to_ascii_lowercase(),
                        kind: "field".into(),
                        detail: Some(attr.ty.label()),
                        documentation: None,
                        snippet: None,
                        boost: 15,
                    });
                }
            }
            cur.clone_from(&cdef.superclass);
        }
    }

    items
}

fn complete_static_members(ws: &HirWorkspace, cls_raw: &str) -> Vec<CompletionItem> {
    let up = cls_raw.trim().to_ascii_uppercase();
    let mut items = Vec::new();

    if up == "CL_ABAP_UNIT_ASSERT" {
        let asserts = [
            (
                "assert_equals",
                "( act = any exp = any [msg = csequence] )",
                "Assert two ABAP values are equal.",
                "assert_equals( act = ${1:actual} exp = ${2:expected} )",
            ),
            (
                "assert_differs",
                "( act = any exp = any [msg = csequence] )",
                "Assert two ABAP values differ.",
                "assert_differs( act = ${1:actual} exp = ${2:expected} )",
            ),
            (
                "assert_true",
                "( act = abap_bool [msg = csequence] )",
                "Assert boolean condition is `abap_true` ('X').",
                "assert_true( act = ${1:cond} )",
            ),
            (
                "assert_false",
                "( act = abap_bool [msg = csequence] )",
                "Assert boolean condition is `abap_false`.",
                "assert_false( act = ${1:cond} )",
            ),
            (
                "assert_initial",
                "( act = any [msg = csequence] )",
                "Assert value equals its type's ABAP INITIAL state.",
                "assert_initial( act = ${1:val} )",
            ),
            (
                "assert_not_initial",
                "( act = any [msg = csequence] )",
                "Assert value is not initial.",
                "assert_not_initial( act = ${1:val} )",
            ),
            (
                "assert_bound",
                "( act = ref [msg = csequence] )",
                "Assert data/object reference is bound.",
                "assert_bound( act = ${1:lo_ref} )",
            ),
            (
                "assert_subrc",
                "( [exp = 0] [act = sy-subrc] )",
                "Assert `sy-subrc` matches expected return code.",
                "assert_subrc( exp = ${1:0} )",
            ),
            (
                "fail",
                "( [msg = csequence] )",
                "Unconditionally fail current ABAP Unit test.",
                "fail( msg = '${1:Unexpected state}' )",
            ),
        ];
        for (name, det, doc, snip) in asserts {
            items.push(CompletionItem {
                label: name.into(),
                kind: "method".into(),
                detail: Some(det.into()),
                documentation: Some(doc.into()),
                snippet: Some(snip.into()),
                boost: 25,
            });
        }
        return items;
    }

    if up == "CL_CSV_WRITER" || up == "CL_CSV_FACTORY" {
        for (name, det, snip, doc) in [
            (
                "new",
                "( [separator = ','] [delimiter = '\"'] [header = abap_bool] ) -> ref to if_csv_writer",
                "new( separator = ',' header = abap_true )",
                "Create a fast kernel CSV writer instance (ABAP 2611 / 2027).",
            ),
            (
                "create_writer",
                "( [separator = ','] [header = abap_bool] ) -> ref to if_csv_writer",
                "create_writer( )",
                "Create an IF_CSV_WRITER instance via CL_CSV_FACTORY.",
            ),
            (
                "write",
                "( data = itab [separator = ','] [header = abap_bool] ) -> string",
                "write( data = ${1:lt_data} )",
                "Convert an internal table directly into an RFC 4180 CSV string.",
            ),
        ] {
            items.push(CompletionItem {
                label: name.into(),
                kind: "method".into(),
                detail: Some(det.into()),
                documentation: Some(doc.into()),
                snippet: Some(snip.into()),
                boost: 26,
            });
        }
        return items;
    }

    if up == "IF_ABAP_BEHV" {
        for (name, det) in [
            (
                "cop-create",
                "Change operation: newly created instance ('C')",
            ),
            ("cop-update", "Change operation: updated instance ('U')"),
            ("cop-delete", "Change operation: deleted instance ('D')"),
            ("cop-recreate", "Change operation: recreated instance ('R')"),
            ("mk-on", "%control field mark ON ('01')"),
            ("mk-off", "%control field mark OFF ('00')"),
        ] {
            items.push(CompletionItem {
                label: name.into(),
                kind: "constant".into(),
                detail: Some(det.into()),
                documentation: None,
                snippet: None,
                boost: 26,
            });
        }
        return items;
    }

    if up == "/UI2/CL_JSON" {
        for (name, det, snip, doc) in [
            (
                "serialize",
                "( data = any [pretty_name = c] [compress = abap_bool] ) -> string",
                "serialize( data = ${1:lt_data} pretty_name = /ui2/cl_json=>pretty_mode-camel_case )",
                "Serialize ABAP data/structure/internal table to JSON.",
            ),
            (
                "deserialize",
                "( EXPORTING json = string CHANGING data = any )",
                "deserialize( EXPORTING json = ${1:lv_json} CHANGING data = ${2:lt_target} )",
                "Deserialize JSON string into a typed ABAP variable, structure, or table.",
            ),
        ] {
            items.push(CompletionItem {
                label: name.into(),
                kind: "method".into(),
                detail: Some(det.into()),
                documentation: Some(doc.into()),
                snippet: Some(snip.into()),
                boost: 26,
            });
        }
        items.push(CompletionItem {
            label: "pretty_mode-camel_case".into(),
            kind: "constant".into(),
            detail: Some("camelCase JSON property naming".into()),
            documentation: None,
            snippet: None,
            boost: 22,
        });
        items.push(CompletionItem {
            label: "pretty_mode-low_case".into(),
            kind: "constant".into(),
            detail: Some("lowercase JSON property naming".into()),
            documentation: None,
            snippet: None,
            boost: 20,
        });
        return items;
    }

    if up == "CL_SYSTEM_UUID" {
        for (name, ret) in [
            ("create_uuid_c36_static", "sysuuid_c36 (UUID v4 hyphenated)"),
            ("create_uuid_c32_static", "sysuuid_c32 (32 uppercase hex)"),
            ("create_uuid_x16_static", "sysuuid_x16 (16-byte raw UUID)"),
        ] {
            items.push(CompletionItem {
                label: name.into(),
                kind: "method".into(),
                detail: Some(format!("( ) -> {ret}")),
                documentation: None,
                snippet: Some(format!("{name}( )")),
                boost: 25,
            });
        }
        return items;
    }

    if up == "CL_ABAP_TYPEDESCR" {
        for (name, snip, det) in [
            (
                "describe_by_data",
                "describe_by_data( ${1:lv_data} )",
                "( p_data = any ) -> ref to cl_abap_typedescr",
            ),
            (
                "describe_by_name",
                "describe_by_name( '${1:/DMO/FLIGHT}' )",
                "( p_name = csequence ) -> ref to cl_abap_typedescr",
            ),
        ] {
            items.push(CompletionItem {
                label: name.into(),
                kind: "method".into(),
                detail: Some(det.into()),
                documentation: Some("ABAP Run-Time Type Identification (RTTI).".into()),
                snippet: Some(snip.into()),
                boost: 25,
            });
        }
        return items;
    }

    if up == "CL_ABAP_REGEX" {
        items.push(CompletionItem {
            label: "create_pcre".into(),
            kind: "method".into(),
            detail: Some(
                "( pattern = csequence [ignore_case = abap_bool] ) -> ref to cl_abap_regex".into(),
            ),
            documentation: Some("Compile a PCRE regular expression.".into()),
            snippet: Some("create_pcre( pattern = '${1:\\\\d+}' )".into()),
            boost: 25,
        });
        return items;
    }

    if up == "CL_ABAP_RANDOM_INT" {
        items.push(CompletionItem {
            label: "create".into(),
            kind: "method".into(),
            detail: Some("( [seed = i] min = i max = i ) -> ref to cl_abap_random_int".into()),
            documentation: Some("Create deterministic bounded PRNG.".into()),
            snippet: Some("create( seed = ${1:42} min = ${2:1} max = ${3:100} )".into()),
            boost: 25,
        });
        return items;
    }

    if up == "CL_ABAP_CONTEXT_INFO" {
        for (name, ret, doc) in [
            (
                "get_system_date",
                "d",
                "Current UTC/system date (`YYYYMMDD`).",
            ),
            ("get_system_time", "t", "Current system time (`HHMMSS`)."),
            (
                "get_user_technical_name",
                "string",
                "Technical user ID of current ABAP Cloud session.",
            ),
        ] {
            items.push(CompletionItem {
                label: name.into(),
                kind: "method".into(),
                detail: Some(format!("( ) -> {ret}")),
                documentation: Some(doc.into()),
                snippet: Some(format!("{name}( )")),
                boost: 25,
            });
        }
        return items;
    }

    for sig in collect_nominal_methods(ws, &up, Some(true)) {
        let low = sig.name.to_ascii_lowercase();
        items.push(method_sig_to_completion(&low, &sig, 22));
    }

    if let Some(cdef) = ws.classes.iter().find(|c| c.name == up) {
        for attr in &cdef.attributes {
            if attr.is_static {
                items.push(CompletionItem {
                    label: attr.name.to_ascii_lowercase(),
                    kind: if attr.is_constant {
                        "constant".into()
                    } else {
                        "field".into()
                    },
                    detail: Some(attr.ty.label()),
                    documentation: None,
                    snippet: None,
                    boost: 18,
                });
            }
        }
        for (tname, tty) in &cdef.types {
            items.push(CompletionItem {
                label: tname.to_ascii_lowercase(),
                kind: "type".into(),
                detail: Some(tty.label()),
                documentation: None,
                snippet: None,
                boost: 15,
            });
        }
    }

    if let Some(intf) = ws.interfaces.iter().find(|i| i.name == up) {
        for c in &intf.constants {
            items.push(CompletionItem {
                label: c.name.to_ascii_lowercase(),
                kind: "constant".into(),
                detail: Some(c.ty.label()),
                documentation: None,
                snippet: None,
                boost: 18,
            });
        }
        for (tname, tty) in &intf.types {
            items.push(CompletionItem {
                label: tname.to_ascii_lowercase(),
                kind: "type".into(),
                detail: Some(tty.label()),
                documentation: None,
                snippet: None,
                boost: 15,
            });
        }
    }

    items
}

fn complete_struct_fields(env: &MethodEnv, base_chain: &str) -> Vec<CompletionItem> {
    let ty = resolve_chain_type(base_chain, env);
    let AbapType::Struct(st) = ty else {
        return Vec::new();
    };
    st.fields
        .iter()
        .map(|f| CompletionItem {
            label: f.name.to_ascii_lowercase(),
            kind: "field".into(),
            detail: Some(f.ty.label()),
            documentation: None,
            snippet: None,
            boost: 25,
        })
        .collect()
}

fn complete_types_and_classes(ws: &HirWorkspace, env: &MethodEnv) -> Vec<CompletionItem> {
    let mut items = Vec::new();

    for (tname, tty) in &env.local_types {
        if tname.contains("=>") {
            continue;
        }
        items.push(CompletionItem {
            label: tname.to_ascii_lowercase(),
            kind: "type".into(),
            detail: Some(tty.label()),
            documentation: None,
            snippet: None,
            boost: 22,
        });
    }

    for cls in &ws.classes {
        if cls.name == SCRATCHPAD_CLASS_NAME {
            continue;
        }
        items.push(CompletionItem {
            label: cls.name.to_ascii_lowercase(),
            kind: "class".into(),
            detail: Some("CLASS".into()),
            documentation: None,
            snippet: None,
            boost: 20,
        });
    }

    for intf in &ws.interfaces {
        items.push(CompletionItem {
            label: intf.name.to_ascii_lowercase(),
            kind: "interface".into(),
            detail: Some("INTERFACE".into()),
            documentation: None,
            snippet: None,
            boost: 20,
        });
    }

    for (name, det, snip) in [
        ("i", "32-bit integer", None),
        ("int8", "64-bit integer", None),
        ("string", "Variable-length UTF-8 string", None),
        ("abap_bool", "Boolean ('X' / ' ')", None),
        ("d", "Date (YYYYMMDD)", None),
        ("t", "Time (HHMMSS)", None),
        (
            "p LENGTH 8 DECIMALS 2",
            "Fixed-point BCD packed decimal",
            Some("p LENGTH ${1:8} DECIMALS ${2:2}"),
        ),
        (
            "c LENGTH 10",
            "Fixed-length character field",
            Some("c LENGTH ${1:10}"),
        ),
        (
            "n LENGTH 4",
            "Zero-padded numeric text",
            Some("n LENGTH ${1:4}"),
        ),
        (
            "STANDARD TABLE OF",
            "Internal standard table",
            Some("STANDARD TABLE OF ${1:ty_row} WITH EMPTY KEY"),
        ),
        (
            "SORTED TABLE OF",
            "Sorted internal table",
            Some("SORTED TABLE OF ${1:ty_row} WITH UNIQUE KEY ${2:id}"),
        ),
        (
            "if_oo_adt_classrun",
            "ADT Console execution interface",
            None,
        ),
        (
            "cx_static_check",
            "Checked ABAP Cloud exception base class",
            None,
        ),
        (
            "cx_no_check",
            "Unchecked ABAP Cloud exception base class",
            None,
        ),
    ] {
        items.push(CompletionItem {
            label: name.into(),
            kind: "type".into(),
            detail: Some(det.into()),
            documentation: None,
            snippet: snip.map(str::to_string),
            boost: 14,
        });
    }

    items
}

fn complete_general_scope(ws: &HirWorkspace, env: &MethodEnv) -> Vec<CompletionItem> {
    let mut items = Vec::new();

    // 1. In-scope local variables, parameters, attributes
    for sym in env.symbols.values() {
        items.push(CompletionItem {
            label: sym.name.clone(),
            kind: "variable".into(),
            detail: Some(format!("{} ({})", sym.ty.label(), sym.category)),
            documentation: sym.doc.clone(),
            snippet: None,
            boost: 20,
        });
    }

    // 2. User classes & Tier-1 Cloud classes
    for cls in &ws.classes {
        if cls.name != SCRATCHPAD_CLASS_NAME {
            items.push(CompletionItem {
                label: cls.name.to_ascii_lowercase(),
                kind: "class".into(),
                detail: Some("class".into()),
                documentation: None,
                snippet: None,
                boost: 16,
            });
        }
    }
    for (cls_name, doc) in [
        (
            "cl_abap_unit_assert",
            "ABAP Unit test assertion helper (`cl_abap_unit_assert=>assert_equals( ... )`).",
        ),
        (
            "cl_abap_context_info",
            "Released ABAP Cloud session context API (`get_system_date`, `get_user_technical_name`).",
        ),
        (
            "/ui2/cl_json",
            "JSON serializer & deserializer (`serialize`, `deserialize`).",
        ),
        (
            "xco_cp_json",
            "XCO JSON fluent builder (`xco_cp_json=>data->from_abap( ... )->to_string( )`).",
        ),
        (
            "cl_system_uuid",
            "Released UUID generator (`create_uuid_c36_static`, `create_uuid_x16_static`).",
        ),
        (
            "cl_abap_typedescr",
            "RTTI type introspection (`describe_by_data`, `describe_by_name`).",
        ),
        (
            "cl_abap_regex",
            "PCRE regular expression compiler (`create_pcre`).",
        ),
        (
            "cl_abap_random_int",
            "Bounded integer pseudo-random generator (`create`).",
        ),
        (
            "cl_abap_conv_codepage",
            "UTF-8 string <-> xstring converter (`create_in`, `create_out`).",
        ),
        (
            "cl_abap_char_utilities",
            "Character constants (`newline`, `cr_lf`, `horizontal_tab`).",
        ),
    ] {
        items.push(CompletionItem {
            label: cls_name.into(),
            kind: "class".into(),
            detail: Some("Tier-1 Released Class".into()),
            documentation: Some(doc.into()),
            snippet: None,
            boost: 15,
        });
    }

    // 3. Built-in ABAP Cloud functions
    for (fn_name, sig, snip, doc) in [
        (
            "lines",
            "lines( itab ) -> i",
            "lines( ${1:lt_tab} )",
            "Number of rows in an internal table.",
        ),
        (
            "line_exists",
            "line_exists( itab[ ... ] ) -> abap_bool",
            "line_exists( ${1:lt_tab}[ ${2:key = val} ] )",
            "Check if a matching table row exists without copying it.",
        ),
        (
            "line_index",
            "line_index( itab[ ... ] ) -> i",
            "line_index( ${1:lt_tab}[ ${2:key = val} ] )",
            "1-based index of matching table row (or 0 if not found).",
        ),
        (
            "strlen",
            "strlen( val ) -> i",
            "strlen( ${1:lv_str} )",
            "Character length of string.",
        ),
        (
            "to_upper",
            "to_upper( val ) -> string",
            "to_upper( ${1:lv_str} )",
            "Convert string to uppercase.",
        ),
        (
            "to_lower",
            "to_lower( val ) -> string",
            "to_lower( ${1:lv_str} )",
            "Convert string to lowercase.",
        ),
        (
            "condense",
            "condense( val ) -> string",
            "condense( ${1:lv_str} )",
            "Strip leading/trailing spaces and collapse inner runs of spaces.",
        ),
        (
            "substring",
            "substring( val = ... off = ... len = ... ) -> string",
            "substring( val = ${1:lv_str} off = ${2:0} len = ${3:4} )",
            "Extract substring at 0-based offset.",
        ),
        (
            "replace",
            "replace( val = ... sub = ... with = ... ) -> string",
            "replace( val = ${1:lv_str} sub = '${2:old}' with = '${3:new}' )",
            "String replacement function.",
        ),
        (
            "round",
            "round( val = ... dec = ... ) -> decfloat/p",
            "round( val = ${1:lv_num} dec = ${2:2} )",
            "Commercial decimal rounding.",
        ),
        (
            "xsdbool",
            "xsdbool( cond ) -> abap_bool",
            "xsdbool( ${1:cond} )",
            "Evaluate logical expression to `abap_bool` ('X' or ' ').",
        ),
    ] {
        items.push(CompletionItem {
            label: fn_name.into(),
            kind: "function".into(),
            detail: Some(sig.into()),
            documentation: Some(doc.into()),
            snippet: Some(snip.into()),
            boost: 12,
        });
    }

    // 4. Clean ABAP Cloud keywords & modern idioms (zero legacy R/3 noise!)
    for (kw, det, snip) in [
        (
            "FINAL",
            "Immutable inline declaration",
            Some("FINAL(${1:lv_val}) = ${2:expr}."),
        ),
        (
            "DATA",
            "Mutable variable declaration",
            Some("DATA(${1:lv_val}) = ${2:expr}."),
        ),
        (
            "VALUE",
            "Structure / table constructor expression",
            Some("VALUE ${1:#}( ${2} )"),
        ),
        (
            "REDUCE",
            "Table / loop reduction expression",
            Some(
                "REDUCE ${1:i}( INIT ${2:acc} = 0 FOR ${3:wa} IN ${4:lt_tab} NEXT ${2:acc} = ${2:acc} + ${5:1} )",
            ),
        ),
        (
            "COND",
            "Conditional expression",
            Some("COND ${1:string}( WHEN ${2:cond} THEN ${3:val1} ELSE ${4:val2} )"),
        ),
        (
            "SWITCH",
            "Case-switch expression",
            Some(
                "SWITCH ${1:string}( ${2:lv_val} WHEN ${3:'A'} THEN ${4:`First`} ELSE ${5:`Other`} )",
            ),
        ),
        (
            "FILTER",
            "Filter internal table",
            Some("FILTER #( ${1:lt_tab} WHERE ${2:field = val} )"),
        ),
        (
            "CORRESPONDING",
            "Component-by-name mapping expression",
            Some("CORRESPONDING #( ${1:ls_src} )"),
        ),
        ("NEW", "Instantiate object", Some("NEW ${1:#}( ${2} )")),
        (
            "CONV",
            "Type conversion expression",
            Some("CONV ${1:string}( ${2:expr} )"),
        ),
        (
            "LOOP AT",
            "Iterate internal table",
            Some("LOOP AT ${1:lt_tab} INTO FINAL(${2:ls_row}).\n  ${3}\nENDLOOP."),
        ),
        (
            "TRY",
            "Class-based exception block",
            Some(
                "TRY.\n    ${1}\n  CATCH ${2:cx_root} INTO FINAL(lx_err).\n    out->write( lx_err->get_text( ) ).\nENDTRY.",
            ),
        ),
        (
            "CLASS (ADT Classrun)",
            "Full ABAP Cloud console class template",
            Some(
                "CLASS ${1:zcl_demo} DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\n\nCLASS ${1:zcl_demo} IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    out->write( `${2:Hello ABAP Cloud!}` ).\n  ENDMETHOD.\nENDCLASS.",
            ),
        ),
        ("TYPES", "Define local or structured type", None),
        ("CONSTANTS", "Define constant", None),
        ("FIELD-SYMBOLS", "Declare field-symbol", None),
        ("APPEND", "Append row to standard table", None),
        ("INSERT", "Insert row into internal table", None),
        ("READ TABLE", "Read row from internal table", None),
        ("DELETE", "Delete rows from internal table", None),
        ("SORT", "Sort internal table", None),
        (
            "SELECT",
            "ABAP Cloud SQL query",
            Some(
                "SELECT FROM ${1:/dmo/flight}\n  FIELDS ${2:carrier_id, connection_id, price, currency_code}\n  WHERE ${3:currency_code = 'EUR'}\n  INTO TABLE @FINAL(${4:lt_flights}).",
            ),
        ),
        ("CLEAR", "Reset variable to initial value", None),
        (
            "IF",
            "Conditional branch",
            Some("IF ${1:cond}.\n  ${2}\nENDIF."),
        ),
        ("RETURN", "Exit current method", None),
        (
            "RAISE EXCEPTION",
            "Raise class-based exception",
            Some("RAISE EXCEPTION NEW ${1:lcx_err}( ${2} )."),
        ),
    ] {
        items.push(CompletionItem {
            label: kw.into(),
            kind: if snip.is_some() {
                "snippet".into()
            } else {
                "keyword".into()
            },
            detail: Some(det.into()),
            documentation: None,
            snippet: snip.map(str::to_string),
            boost: 8,
        });
    }

    items
}

fn cds_completion_items(before: &str) -> Vec<CompletionItem> {
    let trimmed = before.trim_end();
    if trimmed.ends_with('@') {
        return vec![
            CompletionItem {
                label: "AccessControl.authorizationCheck".into(),
                kind: "snippet".into(),
                detail: Some("CDS DCL check mode".into()),
                documentation: None,
                snippet: Some("AccessControl.authorizationCheck: #${1:NOT_REQUIRED}".into()),
                boost: 30,
            },
            CompletionItem {
                label: "EndUserText.label".into(),
                kind: "snippet".into(),
                detail: Some("Short human-readable label".into()),
                documentation: None,
                snippet: Some("EndUserText.label: '${1:Travel View}'".into()),
                boost: 28,
            },
            CompletionItem {
                label: "Metadata.ignorePropagatedAnnotations".into(),
                kind: "snippet".into(),
                detail: Some("Boolean annotation".into()),
                documentation: None,
                snippet: Some("Metadata.ignorePropagatedAnnotations: true".into()),
                boost: 25,
            },
            CompletionItem {
                label: "Semantics.amount.currencyCode".into(),
                kind: "snippet".into(),
                detail: Some("Bind currency field to CURR column".into()),
                documentation: None,
                snippet: Some("Semantics.amount.currencyCode: '${1:CurrencyCode}'".into()),
                boost: 24,
            },
            CompletionItem {
                label: "UI.lineItem".into(),
                kind: "snippet".into(),
                detail: Some("Fiori Elements list column".into()),
                documentation: None,
                snippet: Some("UI.lineItem: [{ position: ${1:10} }]".into()),
                boost: 22,
            },
        ];
    }

    vec![
        CompletionItem {
            label: "define view entity".into(),
            kind: "snippet".into(),
            detail: Some("ABAP CDS View Entity template".into()),
            documentation: None,
            snippet: Some(
                "define view entity ${1:ZI_Travel}\n  as select from ${2:/dmo/travel}\n{\n  key ${3:travel_id} as ${4:TravelId}\n}".into(),
            ),
            boost: 25,
        },
        CompletionItem {
            label: "association".into(),
            kind: "snippet".into(),
            detail: Some("CDS association to target entity".into()),
            documentation: None,
            snippet: Some(
                "association [${1:0..*}] to ${2:ZI_Booking} as ${3:_Booking} on \\$projection.${4:TravelId} = ${3:_Booking}.${4:TravelId}".into(),
            ),
            boost: 22,
        },
        CompletionItem {
            label: "$projection".into(),
            kind: "variable".into(),
            detail: Some("Reference projected element in ON condition".into()),
            documentation: None,
            snippet: None,
            boost: 20,
        },
        CompletionItem {
            label: "$session.system_date".into(),
            kind: "variable".into(),
            detail: Some("Current session date".into()),
            documentation: None,
            snippet: None,
            boost: 18,
        },
    ]
}

// ─── 4. Hover Information (`hover_at`) ───────────────────────────────────────

#[must_use]
pub fn hover_at(
    files: &[SourceFileInput],
    active_file: &str,
    utf16_offset: u32,
) -> Option<HoverInfo> {
    let file = files
        .iter()
        .find(|f| f.name == active_file)
        .or_else(|| files.first())?;
    let src = SourceText::from_normalized(&file.content);
    let text = src.text();
    let u16_map = Utf16Map::new(text);
    let byte_pos = utf16_to_byte_offset(text, utf16_offset);

    if detect_cds_dialect_with_content(&file.name, text).is_some() {
        return None;
    }

    let (word_start, word_end) = ident_bounds_at(text, byte_pos)?;
    let word = &text[word_start..word_end];
    let up = word.to_ascii_uppercase();
    let start_utf16 = u16_map.byte_to_utf16(word_start as u32);
    let end_utf16 = u16_map.byte_to_utf16(word_end as u32);

    let ws = lower_workspace(files);
    let env = build_method_env(&ws, &file.name, byte_pos as u32);

    // 1. Preceded by `-` (`ls_flight-price` -> hover `price` field!)
    if word_start > 0 && text.as_bytes()[word_start - 1] == b'-' {
        let base_chain = extract_trailing_chain(&text[..word_start - 1]);
        if let AbapType::Struct(st) = resolve_chain_type(&base_chain, &env)
            && let Some(f) = st.fields.iter().find(|f| f.name == up)
        {
            return Some(HoverInfo {
                start_utf16,
                end_utf16,
                signature: format!("{}: {}", f.name.to_ascii_lowercase(), f.ty.label()),
                category: "structure component".into(),
                documentation: st
                    .name
                    .as_ref()
                    .map(|n| format!("Component of `{}`.", n.to_ascii_lowercase())),
                fields: extract_type_fields(&f.ty),
            });
        }
    }

    // 2. Preceded by `->` or `=>` (`out->write`, `lo_obj->calc`, `cl_abap_unit_assert=>assert_equals`)
    if word_start >= 2 {
        let sep = &text[word_start - 2..word_start];
        if sep == "->" || sep == "=>" {
            let lhs_chain = extract_trailing_chain(&text[..word_start - 2]);
            let owner = if sep == "=>" {
                Some(lhs_chain.to_ascii_uppercase())
            } else {
                match resolve_chain_type(&lhs_chain, &env) {
                    AbapType::ObjRef(c) => Some(c),
                    _ => None,
                }
            };
            if let Some(own) = owner
                && let Some(h) = hover_member_on_nominal(&ws, &own, &up, start_utf16, end_utf16)
            {
                return Some(h);
            }
        }
    }

    // 3. Local variable / parameter / attribute / field-symbol
    if let Some(sym) = env.symbols.get(&up) {
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: format!("{}: {}", sym.name, sym.ty.label()),
            category: sym.category.into(),
            documentation: sym.doc.clone(),
            fields: extract_type_fields(&sym.ty),
        });
    }

    // 4. Local / class / global `TYPES`
    if let Some(ty) = env.local_types.get(&up) {
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: format!("TYPES {} TYPE {}", word.to_ascii_lowercase(), ty.label()),
            category: "type definition".into(),
            documentation: None,
            fields: extract_type_fields(ty),
        });
    }

    // 5. User class or interface
    if let Some(cls) = ws.classes.iter().find(|c| c.name == up) {
        let methods: Vec<(String, String)> = cls
            .methods
            .iter()
            .map(|m| (m.sig.name.to_ascii_lowercase(), format_method_sig(&m.sig)))
            .collect();
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: format!("CLASS {}", cls.name.to_ascii_lowercase()),
            category: if cls.is_for_testing {
                "ABAP Unit test class".into()
            } else {
                "class".into()
            },
            documentation: cls
                .superclass
                .as_ref()
                .map(|s| format!("Inherits from `{}`.", s.to_ascii_lowercase())),
            fields: methods,
        });
    }
    if let Some(intf) = ws.interfaces.iter().find(|i| i.name == up) {
        let methods: Vec<(String, String)> = intf
            .methods
            .iter()
            .map(|m| (m.name.to_ascii_lowercase(), format_method_sig(m)))
            .collect();
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: format!("INTERFACE {}", intf.name.to_ascii_lowercase()),
            category: "interface".into(),
            documentation: None,
            fields: methods,
        });
    }

    None
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn hover_member_on_nominal(
    ws: &HirWorkspace,
    nominal: &str,
    member_up: &str,
    start_utf16: u32,
    end_utf16: u32,
) -> Option<HoverInfo> {
    if nominal == "IF_OO_ADT_CLASSRUN_OUT" && member_up == "WRITE" {
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: "if_oo_adt_classrun_out~write( data = any [name = string] )".into(),
            category: "Tier-1 interface method".into(),
            documentation: Some(
                "Renders elementary values, structures, or internal tables to the ADT Console."
                    .into(),
            ),
            fields: Vec::new(),
        });
    }
    if nominal == "CL_ABAP_UNIT_ASSERT" && member_up == "ASSERT_EQUALS" {
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: "cl_abap_unit_assert=>assert_equals( act = any exp = any [msg = csequence] )".into(),
            category: "ABAP Unit assertion".into(),
            documentation: Some("Verifies `act = exp` using ABAP comparison rules; records a structured test failure on mismatch.".into()),
            fields: Vec::new(),
        });
    }

    for sig in collect_nominal_methods(ws, nominal, None) {
        let short = sig
            .name
            .rsplit_once('~')
            .map_or(sig.name.as_str(), |(_, r)| r);
        if sig.name == member_up || short == member_up {
            return Some(HoverInfo {
                start_utf16,
                end_utf16,
                signature: format!(
                    "{}->{} {}",
                    nominal.to_ascii_lowercase(),
                    short.to_ascii_lowercase(),
                    format_method_sig(&sig)
                ),
                category: if sig.is_static {
                    "static method".into()
                } else {
                    "instance method".into()
                },
                documentation: None,
                fields: Vec::new(),
            });
        }
    }

    if let Some(aty) = find_class_attr_type(ws, nominal, member_up) {
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: format!(
                "{}->{}: {}",
                nominal.to_ascii_lowercase(),
                member_up.to_ascii_lowercase(),
                aty.label()
            ),
            category: "attribute".into(),
            documentation: None,
            fields: extract_type_fields(&aty),
        });
    }
    None
}

fn extract_type_fields(ty: &AbapType) -> Vec<(String, String)> {
    match ty {
        AbapType::Struct(st) => st
            .fields
            .iter()
            .map(|f| (f.name.to_ascii_lowercase(), f.ty.label()))
            .collect(),
        AbapType::Table(tt) => extract_type_fields(&tt.row_type),
        _ => Vec::new(),
    }
}

fn collect_nominal_methods(
    ws: &HirWorkspace,
    nominal: &str,
    static_filter: Option<bool>,
) -> Vec<HirMethodSig> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();

    if let Some(intf) = ws
        .interfaces
        .iter()
        .find(|i| i.name.eq_ignore_ascii_case(nominal))
    {
        for m in &intf.methods {
            if static_filter.is_none_or(|sf| m.is_static == sf) && seen.insert(m.name.clone()) {
                out.push(m.clone());
            }
        }
        return out;
    }

    let mut cur = Some(nominal.to_ascii_uppercase());
    while let Some(c) = cur.take() {
        if let Some(cdef) = ws.classes.iter().find(|x| x.name == c) {
            for m in &cdef.methods {
                if static_filter.is_none_or(|sf| m.sig.is_static == sf)
                    && seen.insert(m.sig.name.clone())
                {
                    out.push(m.sig.clone());
                }
            }
            for iname in &cdef.interfaces {
                if let Some(intf) = ws.interfaces.iter().find(|i| &i.name == iname) {
                    for msig in &intf.methods {
                        let q = format!("{iname}~{}", msig.name);
                        if static_filter.is_none_or(|sf| msig.is_static == sf)
                            && seen.insert(q.clone())
                        {
                            let mut copy: HirMethodSig = msig.clone();
                            copy.name = q;
                            out.push(copy);
                        }
                    }
                }
            }
            cur.clone_from(&cdef.superclass);
        }
    }
    out
}

fn shorten_interface_method(mname: &str, static_nominal: &str) -> String {
    if let Some((intf, short)) = mname.split_once('~')
        && intf.eq_ignore_ascii_case(static_nominal)
    {
        return short.to_ascii_lowercase();
    }
    mname.to_ascii_lowercase()
}

fn method_sig_to_completion(display: &str, sig: &HirMethodSig, boost: i32) -> CompletionItem {
    let imp_params: Vec<_> = sig
        .params
        .iter()
        .filter(|p| p.kind == ParamKind::Importing && !p.is_optional)
        .collect();
    let snippet = if imp_params.is_empty() {
        format!("{display}( )")
    } else if imp_params.len() == 1 {
        let p = imp_params[0].name.to_ascii_lowercase();
        format!("{display}( ${{{}:{} }} )", 1, p)
    } else {
        let parts: Vec<String> = imp_params
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let low = p.name.to_ascii_lowercase();
                format!("{low} = ${{{}:{low}}}", i + 1)
            })
            .collect();
        format!("{display}( {} )", parts.join(" "))
    };

    CompletionItem {
        label: display.into(),
        kind: "method".into(),
        detail: Some(format_method_sig(sig)),
        documentation: None,
        snippet: Some(snippet),
        boost,
    }
}

fn format_method_sig(sig: &HirMethodSig) -> String {
    let mut parts = Vec::new();
    for p in &sig.params {
        if p.kind != ParamKind::Returning {
            parts.push(format!("{}: {}", p.name.to_ascii_lowercase(), p.ty.label()));
        }
    }
    let ret = sig
        .params
        .iter()
        .find(|p| p.kind == ParamKind::Returning)
        .map(|p| format!(" -> {}", p.ty.label()))
        .unwrap_or_default();
    format!("( {} ){ret}", parts.join(", "))
}

fn resolve_chain_type(chain: &str, env: &MethodEnv) -> AbapType {
    let trimmed = chain.trim();
    // `NEW cls( ... )`
    if let Some(rest) = trimmed
        .strip_prefix("NEW ")
        .or_else(|| trimmed.strip_prefix("new "))
    {
        let cls: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !cls.is_empty() {
            return AbapType::ObjRef(cls.to_ascii_uppercase());
        }
    }

    // Handle `itab[ ... ]` base
    if let Some((base, _)) = trimmed.split_once('[')
        && trimmed.ends_with(']')
    {
        let bty = resolve_chain_type(base, env);
        if let AbapType::Table(t) = bty {
            return t.row_type.clone();
        }
    }

    // Split `a-b-c`
    let mut segments = trimmed.split('-');
    let Some(first) = segments.next() else {
        return AbapType::Any;
    };
    let mut cur_ty = env
        .symbols
        .get(&first.to_ascii_uppercase())
        .map_or(AbapType::Any, |s| s.ty.clone());
    for seg in segments {
        if let AbapType::Struct(st) = cur_ty
            && let Some(fty) = st.field_type(seg)
        {
            cur_ty = fty.clone();
        } else {
            return AbapType::Any;
        }
    }
    cur_ty
}

fn extract_trailing_chain(before: &str) -> String {
    let bytes = before.as_bytes();
    let mut i = bytes.len();
    let mut bracket_depth = 0i32;
    let mut paren_depth = 0i32;
    while i > 0 {
        let b = bytes[i - 1];
        match b {
            b']' => bracket_depth += 1,
            b'[' => {
                if bracket_depth == 0 {
                    break;
                }
                bracket_depth -= 1;
            }
            b')' => paren_depth += 1,
            b'(' => {
                if paren_depth == 0 {
                    break;
                }
                paren_depth -= 1;
            }
            _ if bracket_depth > 0 || paren_depth > 0 => {}
            _ if b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'-' | b'<' | b'>' | b'~' | b'%') => {}
            _ => break,
        }
        i -= 1;
    }
    before[i..].trim().to_string()
}

fn is_after_type_keyword(stem: &str) -> bool {
    let up = stem.trim_end().to_ascii_uppercase();
    up.ends_with(" TYPE")
        || up.ends_with("\nTYPE")
        || up.ends_with(" TABLE OF")
        || up.ends_with(" REF TO")
        || up.ends_with(" INHERITING FROM")
        || up.ends_with(" INTERFACES")
        || up.ends_with(" NEW")
        || up.ends_with(" FROM")
        || up.ends_with("\nFROM")
        || up.ends_with(" JOIN")
}

fn find_enclosing_field_context(stem: &str, env: &MethodEnv) -> Option<Vec<StructField>> {
    // 1. Inside `itab[ | ]`
    if let Some(lbrack) = stem.rfind('[')
        && !stem[lbrack..].contains(']')
    {
        let tbl_ident = extract_trailing_chain(&stem[..lbrack]);
        if let AbapType::Table(tt) = resolve_chain_type(&tbl_ident, env)
            && let AbapType::Struct(st) = &tt.row_type
        {
            return Some(st.fields.clone());
        }
    }

    // 2. Inside `VALUE ty_name( ... )`
    let up = stem.to_ascii_uppercase();
    if let Some(vpos) = up.rfind("VALUE ") {
        let after_val = &stem[vpos + 6..];
        if let Some((ty_head, inside)) = after_val.split_once('(') {
            // Check parentheses haven't closed `VALUE` yet
            let depth = inside.bytes().fold(1i32, |d, b| match b {
                b'(' => d + 1,
                b')' => d - 1,
                _ => d,
            });
            if depth > 0 {
                let tname = ty_head.trim().to_ascii_uppercase();
                let resolved = if tname == "#" {
                    // Check LHS `<lhs> = VALUE #(`
                    let before_val = stem[..vpos].trim_end();
                    before_val
                        .strip_suffix('=')
                        .map(|lhs| resolve_chain_type(&extract_trailing_chain(lhs), env))
                } else {
                    env.local_types.get(&tname).cloned()
                };
                match resolved {
                    Some(AbapType::Struct(st)) => return Some(st.fields.clone()),
                    Some(AbapType::Table(tt)) => {
                        if let AbapType::Struct(st) = &tt.row_type {
                            return Some(st.fields.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    None
}

fn is_exception_nominal(ws: &HirWorkspace, nominal: &str) -> bool {
    let mut cur = Some(nominal.to_ascii_uppercase());
    while let Some(c) = cur.take() {
        if c.starts_with("CX_") {
            return true;
        }
        cur = ws
            .classes
            .iter()
            .find(|x| x.name == c)
            .and_then(|x| x.superclass.clone());
    }
    false
}

fn ident_bounds_at(text: &str, byte_pos: usize) -> Option<(usize, usize)> {
    let b = text.as_bytes();
    if b.is_empty() {
        return None;
    }
    let is_id = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'<' | b'>' | b'%');
    let pivot = if byte_pos < b.len() && is_id(b[byte_pos]) {
        byte_pos
    } else if byte_pos > 0 && is_id(b[byte_pos - 1]) {
        byte_pos - 1
    } else {
        return None;
    };
    let mut s = pivot;
    while s > 0 && is_id(b[s - 1]) {
        s -= 1;
    }
    let mut e = pivot + 1;
    while e < b.len() && is_id(b[e]) {
        e += 1;
    }
    Some((s, e))
}

fn trailing_completion_prefix_len(before: &str) -> usize {
    let b = before.as_bytes();
    if b.ends_with(b"->") || b.ends_with(b"=>") {
        return 0;
    }
    let mut i = b.len();
    // Optional closing `>` of a field-symbol `<fs>` (when NOT preceded by `-` or `=`)
    if i >= 2 && b[i - 1] == b'>' && !matches!(b[i - 2], b'-' | b'=') {
        i -= 1;
    }
    while i > 0
        && (b[i - 1].is_ascii_alphanumeric()
            || matches!(b[i - 1], b'_' | b'@' | b'$' | b'#' | b'%'))
    {
        i -= 1;
    }
    if i > 0 && b[i - 1] == b'<' && (i < 2 || b[i - 2] != b'>') {
        i -= 1;
    }
    b.len() - i
}

fn filter_and_sort_completions(items: &mut Vec<CompletionItem>, prefix_lower: &str) {
    if !prefix_lower.is_empty() {
        items.retain(|it| {
            let lbl = it.label.to_ascii_lowercase();
            lbl.starts_with(prefix_lower) || lbl.contains(prefix_lower)
        });
    }
    items.sort_by(|a, b| {
        let a_starts = a.label.to_ascii_lowercase().starts_with(prefix_lower);
        let b_starts = b.label.to_ascii_lowercase().starts_with(prefix_lower);
        b_starts
            .cmp(&a_starts)
            .then_with(|| b.boost.cmp(&a.boost))
            .then_with(|| a.label.cmp(&b.label))
    });
    // Deduplicate by `(label, kind)`
    let mut seen = std::collections::HashSet::new();
    items.retain(|it| seen.insert((it.label.clone(), it.kind.clone())));
}

// ─── 5. Flat Document Symbols (`abap_object_get_document_symbols`) ───────────

/// Return a flat list of symbols declared in a single ABAP or CDS source file
/// (matching the outline shape of `SAPSE.adt-vscode`'s `abap_object_get_document_symbols`).
#[must_use]
pub fn document_symbols(file_name: &str, content: &str) -> Vec<DocumentSymbol> {
    let ws = lower_workspace(&[SourceFileInput {
        name: file_name.to_owned(),
        content: content.to_owned(),
    }]);
    let src = SourceText::from_normalized(content);
    let text = src.text();
    let mut out = Vec::new();

    for intf in &ws.interfaces {
        let (line, col) = find_decl_line_col(text, "INTERFACE", &intf.name);
        out.push(DocumentSymbol {
            name: intf.name.clone(),
            kind: "interface".into(),
            container_name: None,
            detail: None,
            line,
            col,
        });
        let mut type_names: Vec<_> = intf.types.keys().cloned().collect();
        type_names.sort();
        for tname in type_names {
            let (tline, tcol) = find_decl_line_col(text, "TYPES", &tname);
            out.push(DocumentSymbol {
                name: tname.clone(),
                kind: "type".into(),
                container_name: Some(intf.name.clone()),
                detail: intf.types.get(&tname).map(AbapType::label),
                line: tline,
                col: tcol,
            });
        }
        for c in &intf.constants {
            let (cline, ccol) = find_decl_line_col(text, "CONSTANTS", &c.name);
            out.push(DocumentSymbol {
                name: c.name.clone(),
                kind: "constant".into(),
                container_name: Some(intf.name.clone()),
                detail: Some(c.ty.label()),
                line: cline,
                col: ccol,
            });
        }
        for m in &intf.methods {
            let kw = if m.is_static {
                "CLASS-METHODS"
            } else {
                "METHODS"
            };
            let (mline, mcol) = find_decl_line_col(text, kw, &m.name);
            out.push(DocumentSymbol {
                name: m.name.clone(),
                kind: "method".into(),
                container_name: Some(intf.name.clone()),
                detail: Some(format_method_sig(m)),
                line: mline,
                col: mcol,
            });
        }
    }

    for cls in &ws.classes {
        if cls.name == SCRATCHPAD_CLASS_NAME {
            continue;
        }
        let (line, col) = find_decl_line_col(text, "CLASS", &cls.name);
        let detail = if cls.is_for_testing {
            Some("FOR TESTING".into())
        } else {
            cls.superclass
                .as_ref()
                .map(|s| format!("INHERITING FROM {s}"))
        };
        out.push(DocumentSymbol {
            name: cls.name.clone(),
            kind: "class".into(),
            container_name: None,
            detail,
            line,
            col,
        });
        let mut type_names: Vec<_> = cls.types.keys().cloned().collect();
        type_names.sort();
        for tname in type_names {
            let (tline, tcol) = find_decl_line_col(text, "TYPES", &tname);
            out.push(DocumentSymbol {
                name: tname.clone(),
                kind: "type".into(),
                container_name: Some(cls.name.clone()),
                detail: cls.types.get(&tname).map(AbapType::label),
                line: tline,
                col: tcol,
            });
        }
        for attr in &cls.attributes {
            let kind = if attr.is_constant {
                "constant"
            } else {
                "attribute"
            };
            let kw = if attr.is_constant {
                "CONSTANTS"
            } else if attr.is_static {
                "CLASS-DATA"
            } else {
                "DATA"
            };
            let (aline, acol) = find_decl_line_col(text, kw, &attr.name);
            out.push(DocumentSymbol {
                name: attr.name.clone(),
                kind: kind.into(),
                container_name: Some(cls.name.clone()),
                detail: Some(attr.ty.label()),
                line: aline,
                col: acol,
            });
        }
        for m in &cls.methods {
            let (mline, mcol) = if m.loc.line > 0 {
                (m.loc.line, m.loc.column.max(1))
            } else {
                let kw = if m.sig.is_static {
                    "CLASS-METHODS"
                } else {
                    "METHODS"
                };
                find_decl_line_col(text, kw, &m.sig.name)
            };
            out.push(DocumentSymbol {
                name: m.sig.name.clone(),
                kind: "method".into(),
                container_name: Some(cls.name.clone()),
                detail: Some(format_method_sig(&m.sig)),
                line: mline,
                col: mcol,
            });
        }
    }

    for view in &ws.cds_views {
        let (line, col) = find_decl_line_col(text, "ENTITY", &view.name);
        out.push(DocumentSymbol {
            name: view.name.clone(),
            kind: "cds_view".into(),
            container_name: None,
            detail: view.label.clone(),
            line,
            col,
        });
    }

    for bdef in &ws.bdefs {
        for ent in &bdef.entities {
            let (line, col) = find_decl_line_col(text, "FOR", &ent.entity_name);
            let detail = if ent.alias.is_empty() {
                None
            } else {
                Some(format!("alias {}", ent.alias))
            };
            out.push(DocumentSymbol {
                name: ent.entity_name.clone(),
                kind: "bdef".into(),
                container_name: None,
                detail,
                line,
                col,
            });
            for act in &ent.actions {
                let (aline, acol) = find_decl_line_col(text, "ACTION", &act.name);
                out.push(DocumentSymbol {
                    name: act.name.clone(),
                    kind: "action".into(),
                    container_name: Some(ent.entity_name.clone()),
                    detail: None,
                    line: aline,
                    col: acol,
                });
            }
            for det in &ent.determinations {
                let (dline, dcol) = find_decl_line_col(text, "DETERMINATION", &det.name);
                out.push(DocumentSymbol {
                    name: det.name.clone(),
                    kind: "determination".into(),
                    container_name: Some(ent.entity_name.clone()),
                    detail: None,
                    line: dline,
                    col: dcol,
                });
            }
            for val in &ent.validations {
                let (vline, vcol) = find_decl_line_col(text, "VALIDATION", &val.name);
                out.push(DocumentSymbol {
                    name: val.name.clone(),
                    kind: "validation".into(),
                    container_name: Some(ent.entity_name.clone()),
                    detail: None,
                    line: vline,
                    col: vcol,
                });
            }
        }
    }

    out
}

fn find_decl_line_col(text: &str, keyword_upper: &str, ident_upper: &str) -> (u32, u32) {
    let needle = ident_upper.to_ascii_uppercase();
    for (idx, line) in text.lines().enumerate() {
        let up = line.to_ascii_uppercase();
        if up.contains(keyword_upper)
            && let Some(pos) = find_ident_word(&up, &needle)
        {
            return ((idx + 1) as u32, (pos + 1) as u32);
        }
    }
    for (idx, line) in text.lines().enumerate() {
        let up = line.to_ascii_uppercase();
        if let Some(pos) = find_ident_word(&up, &needle) {
            return ((idx + 1) as u32, (pos + 1) as u32);
        }
    }
    (1, 1)
}

fn find_ident_word(haystack_upper: &str, needle_upper: &str) -> Option<usize> {
    let mut start = 0;
    let bytes = haystack_upper.as_bytes();
    while let Some(rel) = haystack_upper[start..].find(needle_upper) {
        let abs = start + rel;
        let end = abs + needle_upper.len();
        let left_ok = abs == 0
            || !(bytes[abs - 1].is_ascii_alphanumeric()
                || matches!(bytes[abs - 1], b'_' | b'/' | b'~'));
        let right_ok = end == bytes.len()
            || !(bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'/'));
        if left_ok && right_ok {
            return Some(abs);
        }
        start = abs + 1;
    }
    None
}
