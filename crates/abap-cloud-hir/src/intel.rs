//! IDE Language Intelligence for ABAP Cloud & CDS:
//! - Context-sensitive semantic token highlighting (`highlight_source`)
//! - Static inline-type inference (`DATA(...)`, `FINAL(...)`, `FIELD-SYMBOL(...)`)
//! - Context-aware code completion with parameter tab-stop snippets (`complete_at`)
//! - Rich hover type & structure-field cards (`hover_at`)

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use abap_cloud_syntax::abap::SyntaxKind as AK;
use abap_cloud_syntax::cds::SyntaxKind as CK;
use abap_cloud_syntax::{LineIndex, SourceText, Span};
use abap_cloud_value::{AbapType, StructField, StructType};
use rowan::NodeOrToken;
use serde::{Deserialize, Serialize};

use crate::cds_lower::{infer_default_col_name, infer_sql_expr_type};
use crate::diagnostics::{Utf16Map, utf16_to_byte_offset};
use crate::dmo_schema::builtin_dmo_schemas;
use crate::lower::{SCRATCHPAD_CLASS_NAME, detect_cds_dialect_with_content, lower_workspace};
use crate::model::{
    CallReceiver, HirClass, HirExpr, HirMethod, HirMethodSig, HirPlace, HirStmt, HirStmtKind,
    HirWorkspace, LoopTarget, ParamKind, ReadTarget, SourceFileInput,
};
use crate::sql_ir::{QueryPlan, SelectIntoTarget, SelectItem, SqlSourceKind};
use crate::table_lower::is_ddic_table_file;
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefinitionLocation {
    pub file: String,
    pub symbol: String,
    /// `"class"` | `"interface"` | `"method"` | `"attribute"` | `"constant"` | `"type"` | `"variable"` | `"parameter"` | `"cds_view"` | `"bdef"` | `"table"`
    pub kind: String,
    /// 1-based start line.
    pub line: u32,
    /// 1-based start UTF-16 column.
    pub column: u32,
    /// 1-based end line.
    pub end_line: u32,
    /// 1-based end UTF-16 column.
    pub end_column: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceLocation {
    pub file: String,
    pub symbol: String,
    /// 1-based start line.
    pub line: u32,
    /// 1-based start UTF-16 column.
    pub column: u32,
    /// 1-based end line.
    pub end_line: u32,
    /// 1-based end UTF-16 column.
    pub end_column: u32,
    pub line_preview: String,
    pub is_definition: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureParamInfo {
    pub name: String,
    /// `"IMPORTING"` | `"EXPORTING"` | `"CHANGING"` | `"RETURNING"`
    pub kind: String,
    pub type_name: String,
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureHelp {
    pub label: String,
    pub callable_name: String,
    pub active_parameter: usize,
    pub parameters: Vec<SignatureParamInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documentation: Option<String>,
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
            HirStmtKind::AssignFieldSymbol {
                fs_name,
                target,
                cast,
            } => {
                let ty = match cast {
                    Some(crate::model::AssignCast::Type(cty)) => cty.clone(),
                    Some(crate::model::AssignCast::Like(e)) => infer_expr_type(e, ws, env),
                    _ => infer_place_static_type(target, env),
                };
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
            HirStmtKind::Do { body, .. }
            | HirStmtKind::While { body, .. }
            | HirStmtKind::TestSeam { body, .. } => {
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
            SqlSourceKind::Hierarchy(hspec) => {
                let mut fields = match &hspec.source.kind {
                    SqlSourceKind::NamedEntity { name, .. } => match ws.global_types.get(name) {
                        Some(AbapType::Struct(st)) => st.fields.clone(),
                        _ => Vec::new(),
                    },
                    SqlSourceKind::HostTable(hexpr) => match infer_expr_type(hexpr, ws, env) {
                        AbapType::Table(tt) => match &tt.row_type {
                            AbapType::Struct(st) => st.fields.clone(),
                            _ => Vec::new(),
                        },
                        _ => Vec::new(),
                    },
                    SqlSourceKind::Hierarchy(_) => Vec::new(),
                };
                for hcol in [
                    "HIERARCHY_RANK",
                    "HIERARCHY_LEVEL",
                    "HIERARCHY_PARENT_RANK",
                    "HIERARCHY_TREE_SIZE",
                    "HIERARCHY_IS_ORPHAN",
                ] {
                    if !fields.iter().any(|f| f.name == hcol) {
                        fields.push(abap_cloud_value::StructField {
                            name: hcol.into(),
                            ty: AbapType::Int4,
                        });
                    }
                }
                Some(Rc::new(StructType {
                    name: Some("HIERARCHY".into()),
                    fields,
                }))
            }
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
        HirExpr::MeshPath { base, assoc, .. } => {
            if let HirExpr::Field {
                base: mesh_base,
                field,
            } = base.as_ref()
                && let AbapType::Struct(st) = infer_expr_type(mesh_base, ws, env)
                && let Some(mname) = st.name.as_deref()
                && let Some(assocs) = ws.mesh_associations.get(mname)
                && let Some(ma) = assocs.iter().find(|a| {
                    a.source_node.eq_ignore_ascii_case(field) && a.name.eq_ignore_ascii_case(assoc)
                })
                && let Some(AbapType::Table(tt)) = st.field_type(&ma.target_node)
            {
                return tt.row_type.clone();
            }
            AbapType::Any
        }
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

    if let Some(dialect) = detect_cds_dialect_with_content(&file.name, text) {
        return hover_cds_at(files, &file.name, text, &u16_map, byte_pos, dialect);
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

// ─── 4b. CDS Hover Intelligence (`DDLS`, `BDEF`, `DDLX`, `DCLS`, `SRVD`) ─────

fn cds_annotation_bounds_at(text: &str, byte_pos: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let pos = byte_pos.min(bytes.len().saturating_sub(1));
    let is_ann_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@');
    let mut probe = pos;
    if !is_ann_char(bytes[probe]) {
        if probe > 0 && is_ann_char(bytes[probe - 1]) {
            probe -= 1;
        } else {
            return None;
        }
    }
    let mut start = probe;
    while start > 0 && is_ann_char(bytes[start - 1]) && bytes[start] != b'@' {
        start -= 1;
    }
    if bytes[start] != b'@' {
        return None;
    }
    let mut end = probe + 1;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'.'))
    {
        end += 1;
    }
    if end <= start + 1 {
        return None;
    }
    Some((start, end))
}

fn cds_ident_bounds_at(text: &str, byte_pos: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let is_id = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/');
    let mut pos = byte_pos.min(bytes.len());
    if pos == bytes.len() || !is_id(bytes[pos]) {
        if pos > 0 && is_id(bytes[pos - 1]) {
            pos -= 1;
        } else {
            return None;
        }
    }
    let mut start = pos;
    while start > 0 && is_id(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = pos + 1;
    while end < bytes.len() && is_id(bytes[end]) {
        end += 1;
    }
    if start >= end {
        return None;
    }
    Some((start, end))
}

fn cds_annotation_doc(ann: &str) -> (&'static str, String) {
    let clean = ann.trim_start_matches('@');
    let low = clean.to_ascii_lowercase();
    let exact: Option<&'static str> = match low.as_str() {
        "accesscontrol.authorizationcheck" => Some(
            "Controls CDS Access Control (DCL) evaluation for this entity: `#CHECK` (enforce DCL roles), `#NOT_REQUIRED` (bypass DCL), `#NOT_ALLOWED` (forbid DCL roles), or `#PRIVILEGED_ONLY` (require `WITH PRIVILEGED ACCESS`).",
        ),
        "endusertext.label" => Some(
            "Short human-readable UI label displayed in Fiori Elements list headers, form fields, and ADT Data Preview.",
        ),
        "endusertext.quickinfo" => {
            Some("Tooltip / quick-info text shown on hover in SAP Fiori Elements UIs.")
        }
        "metadata.allowextensions" => Some(
            "Allows separate CDS Metadata Extension (`.ddlx`) files to layer `@UI` / `@Consumption` annotations onto this entity.",
        ),
        "metadata.ignorepropagatedannotations" => Some(
            "When `true`, prevents automatic propagation of annotations from underlying data sources.",
        ),
        "metadata.layer" => Some(
            "Declares the precedence layer of a Metadata Extension (`#CORE`, `#INDUSTRY`, `#LOCALIZATION`, `#PARTNER`, `#CUSTOMER`).",
        ),
        "semantics.amount.currencycode" => Some(
            "Links a monetary amount column to its currency key (`CUKY`) element for currency-aware display and OData formatting.",
        ),
        "semantics.quantity.unitofmeasure" => {
            Some("Links a quantity column to its unit-of-measure (`UNIT`) element.")
        }
        "semantics.currencycode" => Some("Marks an element as an ISO currency key (`CUKY`)."),
        "semantics.unitofmeasure" => Some("Marks an element as a unit-of-measure key (`UNIT`)."),
        "semantics.systemdatetime.createdat"
        | "semantics.systemdatetime.lastchangedat"
        | "semantics.systemdatetime.localinstancelastchangedat" => Some(
            "System-managed RAP timestamp field automatically stamped on create/update and commonly used as `etag master` or `total etag`.",
        ),
        "semantics.user.createdby" | "semantics.user.lastchangedby" => Some(
            "System-managed user audit field automatically populated with `sy-uname` by the RAP framework.",
        ),
        "semantics.largeobject" => Some(
            "Configures binary/stream Large Object (LOB) attachment metadata (`mimeType`, `fileName`, `contentDispositionPreference`).",
        ),
        "ui.lineitem" => Some(
            "Defines a column (and optional inline action) in a Fiori Elements List Report table (`position`, `importance`, `label`, `criticality`).",
        ),
        "ui.identification" => {
            Some("Defines a field or action button inside an Object Page identification section.")
        }
        "ui.selectionfield" => {
            Some("Adds this element to the Fiori Elements List Report filter bar (`position`).")
        }
        "ui.facet" => Some(
            "Defines Object Page sections and navigation facets (`#IDENTIFICATION_REFERENCE`, `#LINEITEM_REFERENCE`, `#COLLECTION`).",
        ),
        "ui.headerinfo" => Some(
            "Configures the Fiori Elements Object Page header title, typeName, typeNamePlural, and description.",
        ),
        "ui.hidden" => Some(
            "Hides an element from Fiori Elements UI rendering while keeping it in the OData payload.",
        ),
        "objectmodel.query.implementedby" => Some(
            "Binds a CDS Custom Entity to an ABAP Cloud query provider class (`'ABAP:ZCL_...'`) implementing `IF_RAP_QUERY_PROVIDER`.",
        ),
        "objectmodel.virtualelementcalculatedby" => Some(
            "Calculates a virtual CDS element at read time using an ABAP class (`'ABAP:ZCL_...'`) implementing `IF_SADL_EXIT_CALC_ELEMENT_READ`.",
        ),
        "objectmodel.text.element" => Some(
            "Associates a key/code element with its descriptive text element for Fiori Elements text arrangement.",
        ),
        "objectmodel.usageType" | "objectmodel.usagetype" => Some(
            "Declares expected data class, size category, and service quality for a CDS view entity.",
        ),
        "search.searchable" => Some(
            "Enables free-text `$search` across elements annotated with `@Search.defaultSearchElement`.",
        ),
        "search.defaultsearchelement" => {
            Some("Includes this element in OData `$search` free-text matching.")
        }
        "search.fuzzinessthreshold" => {
            Some("Sets fuzzy matching tolerance (`0.0`–`1.0`) for `@Search.defaultSearchElement`.")
        }
        "consumption.valuehelpdefinition" => Some(
            "Binds a Fiori Elements value help (`F4`) popup to a target CDS entity and element.",
        ),
        "consumption.filter" => Some(
            "Configures filter bar behavior for an element (`selectionType`, `mandatory`, `defaultValue`).",
        ),
        "consumption.semanticobject" => {
            Some("Enables intent-based Fiori Launchpad navigation for this element.")
        }
        "aggregation.default" | "defaultaggregation" => Some(
            "Specifies the default analytical aggregation behavior (`#SUM`, `#AVG`, `#MIN`, `#MAX`, `#COUNT_DISTINCT`, `#NONE`).",
        ),
        "analytics.datacategory" => Some(
            "Classifies a CDS view for analytical queries (`#CUBE`, `#DIMENSION`, `#FACT`, `#AGGREGATIONLEVEL`).",
        ),
        "analytics.query" => Some("Marks a CDS view entity as an analytical query view."),
        "mappingrole" => {
            Some("Marks a CDS Access Control (`DEFINE ROLE`) as active for authorization mapping.")
        }
        _ => None,
    };

    if let Some(doc) = exact {
        return ("annotation", doc.to_string());
    }

    let ns = low.split('.').next().unwrap_or("");
    let ns_doc = match ns {
        "accesscontrol" => {
            "CDS Access Control (`@AccessControl.*`) annotation governing DCL authorization checks."
        }
        "ui" => {
            "SAP Fiori Elements UI (`@UI.*`) annotation controlling List Report and Object Page presentation."
        }
        "semantics" => {
            "ABAP CDS Semantics (`@Semantics.*`) annotation declaring currency, unit, audit, or LOB semantics."
        }
        "endusertext" => {
            "End-user text (`@EndUserText.*`) annotation supplying translatable labels and tooltips."
        }
        "objectmodel" => {
            "RAP / SADL Object Model (`@ObjectModel.*`) annotation controlling query providers, virtual elements, text associations, and semantic keys."
        }
        "search" => {
            "Enterprise Search (`@Search.*`) annotation configuring free-text `$search` fields and fuzziness."
        }
        "consumption" => {
            "Consumption (`@Consumption.*`) annotation configuring value helps, filters, and semantic object navigation."
        }
        "metadata" => {
            "CDS Metadata (`@Metadata.*`) annotation controlling metadata extension layering and annotation propagation."
        }
        "aggregation" | "defaultaggregation" => {
            "Analytical Aggregation (`@Aggregation.*`) annotation specifying default rollup behavior."
        }
        "analytics" => {
            "SAP Analytics (`@Analytics.*`) annotation defining analytical data categories and query capabilities."
        }
        "abapcatalog" => "ABAP Dictionary (`@AbapCatalog.*`) catalog metadata annotation.",
        "vdm" => {
            "Virtual Data Model (`@VDM.*`) classification annotation (`#BASIC`, `#COMPOSITE`, `#CONSUMPTION`)."
        }
        "odata" => "OData (`@OData.*`) service exposure and entity-set annotation.",
        _ => "ABAP CDS metadata annotation.",
    };
    ("annotation", ns_doc.to_string())
}

struct EntityHoverData {
    signature: String,
    category: String,
    doc: Option<String>,
    fields: Vec<(String, String)>,
}

fn entity_fields_for_hover(ws: &HirWorkspace, entity_upper: &str) -> Option<EntityHoverData> {
    if let Some(view) = ws.cds_views.iter().find(|v| v.name == entity_upper) {
        let kind = if view.hierarchy.is_some() {
            "CDS hierarchy"
        } else if view.is_custom_entity {
            "CDS custom entity"
        } else if view.is_table_entity {
            "CDS table entity"
        } else if view.is_root {
            "CDS root view entity"
        } else {
            "CDS view entity"
        };
        let fields: Vec<(String, String)> = view
            .row_type
            .fields
            .iter()
            .map(|f| {
                let disp = view
                    .field_display_names
                    .get(&f.name)
                    .cloned()
                    .unwrap_or_else(|| f.name.to_ascii_lowercase());
                (disp, f.ty.label())
            })
            .collect();
        let mut doc_parts = Vec::new();
        if let Some(lbl) = &view.label {
            doc_parts.push(lbl.clone());
        }
        if let Some(prov) = &view.custom_query_provider {
            doc_parts.push(format!("Query provider: `{prov}`."));
        }
        if !view.params.is_empty() {
            let pnames: Vec<String> = view
                .params
                .iter()
                .map(|p| format!("{}: {}", p.name.to_ascii_lowercase(), p.ty.label()))
                .collect();
            doc_parts.push(format!("Parameters: `{}`.", pnames.join(", ")));
        }
        let doc = (!doc_parts.is_empty()).then(|| doc_parts.join("\n"));
        return Some(EntityHoverData {
            signature: format!("{kind} {}", view.name),
            category: kind.into(),
            doc,
            fields,
        });
    }

    if let Some(tbl) = ws.extra_tables.iter().find(|t| t.name == entity_upper) {
        let fields: Vec<(String, String)> = tbl
            .row_type
            .fields
            .iter()
            .map(|f| {
                let is_key = tbl.key_fields.iter().any(|k| k == &f.name);
                let lbl = if is_key {
                    format!("{} (key)", f.ty.label())
                } else {
                    f.ty.label()
                };
                (f.name.to_ascii_lowercase(), lbl)
            })
            .collect();
        let doc = if tbl.key_fields.is_empty() {
            Some("Workspace DDIC structure / table.".into())
        } else {
            Some(format!(
                "Workspace DDIC table (keys: {}).",
                tbl.key_fields.join(", ")
            ))
        };
        return Some(EntityHoverData {
            signature: format!("DDIC table {}", tbl.name),
            category: "DDIC table".into(),
            doc,
            fields,
        });
    }

    if let Some(dmo) = crate::dmo_schema::builtin_dmo_schemas()
        .into_iter()
        .find(|t| t.name == entity_upper)
    {
        let fields: Vec<(String, String)> = dmo
            .row_type
            .fields
            .iter()
            .map(|f| {
                let is_key = dmo.key_fields.iter().any(|k| k == &f.name);
                let lbl = if is_key {
                    format!("{} (key)", f.ty.label())
                } else {
                    f.ty.label()
                };
                (f.name.to_ascii_lowercase(), lbl)
            })
            .collect();
        let doc = Some(format!(
            "Built-in `/DMO/` Flight Reference entity (keys: {}).",
            dmo.key_fields.join(", ")
        ));
        return Some(EntityHoverData {
            signature: format!("table {}", dmo.name),
            category: "DDIC table".into(),
            doc,
            fields,
        });
    }

    None
}

fn find_ddlx_target_entity(text: &str) -> Option<String> {
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, '{' | '}' | ';'))
        .filter(|w| !w.is_empty())
        .collect();
    for w in words.windows(3) {
        if w[0].eq_ignore_ascii_case("annotate")
            && (w[1].eq_ignore_ascii_case("view") || w[1].eq_ignore_ascii_case("entity"))
        {
            return Some(w[2].trim().to_ascii_uppercase());
        }
    }
    None
}

fn format_ui_field_annotations(ui: &crate::ddlx_lower::UiFieldAnnotation) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(lbl) = &ui.label {
        notes.push(format!("@EndUserText.label: '{lbl}'"));
    }
    if let Some(pos) = ui.line_item_position {
        notes.push(format!("@UI.lineItem.position: {pos}"));
    }
    if let Some(pos) = ui.identification_position {
        notes.push(format!("@UI.identification.position: {pos}"));
    }
    if let Some(pos) = ui.selection_field_position {
        notes.push(format!("@UI.selectionField.position: {pos}"));
    }
    if ui.hidden {
        notes.push("@UI.hidden: true".into());
    }
    if let Some(cc) = &ui.currency_code_field {
        notes.push(format!("@Semantics.amount.currencyCode: '{cc}'"));
    }
    if let Some(uom) = &ui.unit_of_measure_field {
        notes.push(format!("@Semantics.quantity.unitOfMeasure: '{uom}'"));
    }
    if let Some(vh) = &ui.value_help {
        notes.push(format!(
            "@Consumption.valueHelpDefinition: {}.{}",
            vh.entity_name, vh.element
        ));
    }
    notes
}

fn extract_source_assoc_cardinality(text: &str, assoc_name: &str) -> Option<String> {
    let lower_text = text.to_ascii_lowercase();
    let needle = format!("as {}", assoc_name.to_ascii_lowercase());
    let pos = lower_text.find(&needle)?;
    let prefix = &text[..pos];
    let open = prefix.rfind('[')?;
    let close = prefix[open..].find(']')?;
    let card = prefix[open..=open + close].trim();
    if card.len() <= 16 {
        Some(card.to_string())
    } else {
        None
    }
}

fn hover_cds_at(
    files: &[SourceFileInput],
    active_file: &str,
    text: &str,
    u16_map: &Utf16Map,
    byte_pos: usize,
    dialect: abap_cloud_syntax::cds::Dialect,
) -> Option<HoverInfo> {
    // 1. `@Annotation` hover (works across DDLS, DDLX, BDEF, DCLS, SRVD)
    if let Some((a_start, a_end)) = cds_annotation_bounds_at(text, byte_pos) {
        let ann = &text[a_start..a_end];
        let (cat, doc) = cds_annotation_doc(ann);
        return Some(HoverInfo {
            start_utf16: u16_map.byte_to_utf16(a_start as u32),
            end_utf16: u16_map.byte_to_utf16(a_end as u32),
            signature: ann.to_string(),
            category: cat.into(),
            documentation: Some(doc),
            fields: Vec::new(),
        });
    }

    let (word_start, word_end) = cds_ident_bounds_at(text, byte_pos)?;
    let word = &text[word_start..word_end];
    let up = word.to_ascii_uppercase();
    let start_utf16 = u16_map.byte_to_utf16(word_start as u32);
    let end_utf16 = u16_map.byte_to_utf16(word_end as u32);

    let ws = lower_workspace(files);

    // 2. BDEF-specific hover (entities, actions, functions, determinations, validations, events)
    if dialect == abap_cloud_syntax::cds::Dialect::Bdef {
        let active_bdefs: Vec<&crate::rap_ir::RapBdef> = ws
            .bdefs
            .iter()
            .filter(|b| b.loc.file.eq_ignore_ascii_case(active_file))
            .collect();
        let search_bdefs: Vec<&crate::rap_ir::RapBdef> = if active_bdefs.is_empty() {
            ws.bdefs.iter().collect()
        } else {
            active_bdefs
        };

        for bdef in &search_bdefs {
            let bdef_kind = if bdef.is_interface {
                "interface BDEF"
            } else if bdef.is_projection {
                "projection BDEF"
            } else if bdef.is_unmanaged {
                "unmanaged BDEF"
            } else if bdef.managed {
                "managed BDEF"
            } else {
                "BDEF"
            };
            for ent in &bdef.entities {
                if ent.entity_name == up || ent.alias == up {
                    let mut fields = Vec::new();
                    if ent.has_create {
                        fields.push(("create".into(), "standard operation".into()));
                    }
                    if ent.has_update {
                        fields.push(("update".into(), "standard operation".into()));
                    }
                    if ent.has_delete {
                        fields.push(("delete".into(), "standard operation".into()));
                    }
                    for a in &ent.actions {
                        fields.push((a.name.to_ascii_lowercase(), "action".into()));
                    }
                    for f in &ent.functions {
                        fields.push((f.name.to_ascii_lowercase(), "function".into()));
                    }
                    for d in &ent.determinations {
                        fields.push((d.name.to_ascii_lowercase(), "determination".into()));
                    }
                    for v in &ent.validations {
                        fields.push((v.name.to_ascii_lowercase(), "validation".into()));
                    }
                    let mut docs = vec![format!("Defined in {bdef_kind} `{}`.", bdef.root_entity)];
                    if let Some(pt) = &ent.persistent_table {
                        docs.push(format!("Persistent table: `{pt}`."));
                    }
                    if let Some(dt) = &ent.draft_table {
                        docs.push(format!("Draft table: `{dt}`."));
                    }
                    if let Some(em) = &ent.etag_master {
                        docs.push(format!("ETag master: `{em}`."));
                    } else if let Some(ed) = &ent.etag_dependent_by {
                        docs.push(format!("ETag dependent by `{ed}`."));
                    }
                    if let Some(ad) = &ent.auth_dependent_by {
                        docs.push(format!("Authorization dependent by `{ad}`."));
                    }
                    return Some(HoverInfo {
                        start_utf16,
                        end_utf16,
                        signature: format!(
                            "define behavior for {} alias {}",
                            ent.entity_name, ent.alias
                        ),
                        category: "RAP behavior entity".into(),
                        documentation: Some(docs.join(" ")),
                        fields,
                    });
                }

                if let Some(act) = ent.actions.iter().find(|a| a.name == up) {
                    let mut sig = String::new();
                    if act.is_static {
                        sig.push_str("static ");
                    }
                    if act.is_internal {
                        sig.push_str("internal ");
                    }
                    if act.is_factory {
                        sig.push_str("factory ");
                    }
                    sig.push_str("action ");
                    sig.push_str(word);
                    if let Some(pe) = &act.param_entity {
                        sig.push_str(&format!(" parameter {pe}"));
                    }
                    let card = act.result_cardinality.as_deref().unwrap_or("[1]");
                    if act.returns_self {
                        sig.push_str(&format!(" result {card} $self"));
                    } else if let Some(re) = &act.result_entity {
                        sig.push_str(&format!(" result {card} {re}"));
                    }
                    let mut docs = vec![format!("Action on RAP entity `{}`.", ent.entity_name)];
                    if act.has_instance_features {
                        docs.push("Dynamic instance feature control enabled.".into());
                    }
                    if let Some(df) = &act.default_function {
                        docs.push(format!("Default function: `{df}`."));
                    }
                    return Some(HoverInfo {
                        start_utf16,
                        end_utf16,
                        signature: sig,
                        category: "RAP action".into(),
                        documentation: Some(docs.join(" ")),
                        fields: Vec::new(),
                    });
                }

                if let Some(func) = ent.functions.iter().find(|f| f.name == up) {
                    let mut sig = String::new();
                    if func.is_static {
                        sig.push_str("static ");
                    }
                    if func.is_internal {
                        sig.push_str("internal ");
                    }
                    sig.push_str("function ");
                    sig.push_str(word);
                    if let Some(pe) = &func.parameter_entity {
                        sig.push_str(&format!(" parameter {pe}"));
                    }
                    let card = func.result_cardinality.as_deref().unwrap_or("[1]");
                    if func.result_self {
                        sig.push_str(&format!(" result {card} $self"));
                    } else if let Some(re) = &func.result_entity {
                        sig.push_str(&format!(" result {card} {re}"));
                    }
                    return Some(HoverInfo {
                        start_utf16,
                        end_utf16,
                        signature: sig,
                        category: "RAP function".into(),
                        documentation: Some(format!(
                            "Read-only RAP function on entity `{}`.",
                            ent.entity_name
                        )),
                        fields: Vec::new(),
                    });
                }

                if let Some(det) = ent.determinations.iter().find(|d| d.name == up) {
                    let timing = if det.on_save { "on save" } else { "on modify" };
                    let mut triggers = Vec::new();
                    if det.on_create {
                        triggers.push("create".to_string());
                    }
                    if det.on_update {
                        triggers.push("update".to_string());
                    }
                    if det.on_delete {
                        triggers.push("delete".to_string());
                    }
                    for tf in &det.trigger_fields {
                        triggers.push(format!("field {tf}"));
                    }
                    return Some(HoverInfo {
                        start_utf16,
                        end_utf16,
                        signature: format!(
                            "determination {word} on {timing} {{ {} }}",
                            triggers.join("; ")
                        ),
                        category: "RAP determination".into(),
                        documentation: Some(format!(
                            "Determination on RAP entity `{}` executed {timing}.",
                            ent.entity_name
                        )),
                        fields: Vec::new(),
                    });
                }

                if let Some(val) = ent.validations.iter().find(|v| v.name == up) {
                    let mut triggers = Vec::new();
                    if val.on_create {
                        triggers.push("create".to_string());
                    }
                    if val.on_update {
                        triggers.push("update".to_string());
                    }
                    if val.on_delete {
                        triggers.push("delete".to_string());
                    }
                    for tf in &val.trigger_fields {
                        triggers.push(format!("field {tf}"));
                    }
                    return Some(HoverInfo {
                        start_utf16,
                        end_utf16,
                        signature: format!(
                            "validation {word} on save {{ {} }}",
                            triggers.join("; ")
                        ),
                        category: "RAP validation".into(),
                        documentation: Some(format!(
                            "Save-time validation on RAP entity `{}`.",
                            ent.entity_name
                        )),
                        fields: Vec::new(),
                    });
                }

                if let Some(ev) = ent.events.iter().find(|e| e.name == up) {
                    let sig = match &ev.param_entity {
                        Some(p) => format!("event {word} parameter {p}"),
                        None => format!("event {word}"),
                    };
                    return Some(HoverInfo {
                        start_utf16,
                        end_utf16,
                        signature: sig,
                        category: "RAP business event".into(),
                        documentation: Some(format!(
                            "Business event declared on RAP entity `{}`.",
                            ent.entity_name
                        )),
                        fields: Vec::new(),
                    });
                }
            }
        }
    }

    // 3. Association hover (`_Customer`, `_Booking`, etc.)
    if up.starts_with('_') {
        let active_views: Vec<&crate::sql_ir::CdsViewDef> = ws
            .cds_views
            .iter()
            .filter(|v| v.loc.file.eq_ignore_ascii_case(active_file))
            .collect();
        for view in active_views.into_iter().chain(ws.cds_views.iter()) {
            if let Some(assoc) = view.query.associations.iter().find(|a| a.name == up) {
                let card = extract_source_assoc_cardinality(text, word).unwrap_or_else(|| {
                    if assoc.is_to_one {
                        "[1..1]".into()
                    } else {
                        "[0..*]".into()
                    }
                });
                let kind_kw = if assoc.is_composition {
                    "composition"
                } else if assoc.is_to_parent {
                    "association to parent"
                } else {
                    "association"
                };
                let target_fields = entity_fields_for_hover(&ws, &assoc.target)
                    .map(|e| e.fields)
                    .unwrap_or_default();
                let mut doc = format!("Target entity: `{}` (cardinality `{card}`).", assoc.target);
                if assoc.default_filter.is_some() {
                    doc.push_str(" Has default filter.");
                }
                return Some(HoverInfo {
                    start_utf16,
                    end_utf16,
                    signature: format!("{kind_kw} {card} to {} as {word}", assoc.target),
                    category: "CDS association".into(),
                    documentation: Some(doc),
                    fields: target_fields,
                });
            }
        }
        for bdef in &ws.bdefs {
            for ent in &bdef.entities {
                if let Some(assoc) = ent.associations.iter().find(|a| a.name == up) {
                    let target_fields = entity_fields_for_hover(&ws, &assoc.target_entity)
                        .map(|e| e.fields)
                        .unwrap_or_default();
                    return Some(HoverInfo {
                        start_utf16,
                        end_utf16,
                        signature: format!("association {word} -> {}", assoc.target_entity),
                        category: "RAP association".into(),
                        documentation: Some(format!(
                            "Association from `{}` to `{}`{}.",
                            ent.entity_name,
                            assoc.target_entity,
                            if assoc.has_create {
                                " (create enabled)"
                            } else {
                                ""
                            }
                        )),
                        fields: target_fields,
                    });
                }
            }
        }
    }

    // 4. CDS View Entity / DDIC Table / Built-in `/DMO/*` entity hover
    if let Some(eh) = entity_fields_for_hover(&ws, &up) {
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: eh.signature,
            category: eh.category,
            documentation: eh.doc,
            fields: eh.fields,
        });
    }

    // 5. Service definition hover (`SRVD`)
    if let Some(srv) = ws.services.iter().find(|s| s.name == up) {
        let fields: Vec<(String, String)> = srv
            .exposures
            .iter()
            .map(|e| (e.alias.clone(), e.entity_name.clone()))
            .collect();
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: format!("define service {}", srv.name),
            category: "CDS service definition".into(),
            documentation: Some(format!("Exposes {} CDS entities.", srv.exposures.len())),
            fields,
        });
    }

    // 6. Field / element / parameter hover inside DDLS or DDLX
    if dialect == abap_cloud_syntax::cds::Dialect::Ddlx
        && let Some(target_ent) = find_ddlx_target_entity(text)
    {
        let ty_label = ws
            .cds_views
            .iter()
            .find(|v| v.name == target_ent)
            .and_then(|v| v.row_type.fields.iter().find(|f| f.name == up))
            .map(|f| f.ty.label())
            .unwrap_or_else(|| "any".into());
        let ui_notes = ws
            .ui_metadata
            .get(&target_ent)
            .and_then(|m| m.fields.iter().find(|f| f.field_upper == up))
            .map(format_ui_field_annotations)
            .unwrap_or_default();
        let doc = if ui_notes.is_empty() {
            Some(format!("Element of annotated entity `{target_ent}`."))
        } else {
            Some(format!(
                "Element of `{target_ent}`.\n{}",
                ui_notes.join("\n")
            ))
        };
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: format!("{word}: {ty_label}"),
            category: "CDS element".into(),
            documentation: doc,
            fields: Vec::new(),
        });
    }

    if dialect == abap_cloud_syntax::cds::Dialect::Ddls {
        for view in ws
            .cds_views
            .iter()
            .filter(|v| v.loc.file.eq_ignore_ascii_case(active_file))
        {
            if let Some(p) = view.params.iter().find(|p| p.name == up) {
                return Some(HoverInfo {
                    start_utf16,
                    end_utf16,
                    signature: format!("$parameters.{}: {}", word, p.ty.label()),
                    category: "CDS parameter".into(),
                    documentation: Some(format!("Input parameter of `{}`.", view.name)),
                    fields: Vec::new(),
                });
            }
            if let Some(f) = view.row_type.fields.iter().find(|f| f.name == up) {
                let mut notes = Vec::new();
                if let Some(ve) = view.virtual_elements.iter().find(|ve| ve.field_name == up) {
                    notes.push(format!(
                        "@ObjectModel.virtualElementCalculatedBy: 'ABAP:{}'",
                        ve.calculator_class
                    ));
                }
                if view.localized_fields.iter().any(|lf| lf == &up) {
                    notes.push("localized element".into());
                }
                if let Some(ui) = ws
                    .ui_metadata
                    .get(&view.name)
                    .and_then(|m| m.fields.iter().find(|f| f.field_upper == up))
                {
                    notes.extend(format_ui_field_annotations(ui));
                }
                let doc = if notes.is_empty() {
                    Some(format!("Element of CDS entity `{}`.", view.name))
                } else {
                    Some(format!(
                        "Element of CDS entity `{}`.\n{}",
                        view.name,
                        notes.join("\n")
                    ))
                };
                return Some(HoverInfo {
                    start_utf16,
                    end_utf16,
                    signature: format!("{word}: {}", f.ty.label()),
                    category: "CDS element".into(),
                    documentation: doc,
                    fields: extract_type_fields(&f.ty),
                });
            }
            // Source column inside `select from <Base>` aliased as something else
            if let crate::sql_ir::SqlSourceKind::NamedEntity { name: base_ent, .. } =
                &view.query.from.kind
                && let Some(eh) = entity_fields_for_hover(&ws, base_ent)
                && let Some((bf_name, bf_ty)) =
                    eh.fields.iter().find(|(n, _)| n.eq_ignore_ascii_case(&up))
            {
                return Some(HoverInfo {
                    start_utf16,
                    end_utf16,
                    signature: format!("{bf_name}: {bf_ty}"),
                    category: "source field".into(),
                    documentation: Some(format!("Column from data source `{base_ent}`.")),
                    fields: Vec::new(),
                });
            }
        }
    }

    // 7. Data element / Domain / Global type hover
    if let Some(de) = ws.data_elements.get(&up) {
        let ty_lbl = ws
            .global_types
            .get(&up)
            .map_or_else(|| "any".into(), AbapType::label);
        let doc = de
            .long_label
            .clone()
            .or_else(|| de.description.clone())
            .or_else(|| de.short_label.clone());
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: format!("data element {} : {ty_lbl}", de.name),
            category: "DDIC data element".into(),
            documentation: doc,
            fields: Vec::new(),
        });
    }
    if let Some(dom) = ws.domains.get(&up) {
        let ty_lbl = ws
            .global_types
            .get(&up)
            .map_or_else(|| "any".into(), AbapType::label);
        return Some(HoverInfo {
            start_utf16,
            end_utf16,
            signature: format!("domain {} : {ty_lbl}", dom.name),
            category: "DDIC domain".into(),
            documentation: dom.description.clone(),
            fields: dom.fixed_values.clone(),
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

// ─── 6. Workspace-Wide Go-to-Definition (`F3`) & Where-Used (`Ctrl+Shift+G`) ─

#[derive(Debug, Clone)]
struct ParamDeclInfo {
    name: String,
    span: Span,
    kind_label: &'static str,
}

#[derive(Debug, Clone)]
struct MethodDeclInfo {
    owner: String,
    name: String,
    file: String,
    span: Span,
    params: Vec<ParamDeclInfo>,
}

#[derive(Debug, Clone)]
struct MethodImplInfo {
    owner: String,
    name: String,
    file: String,
    name_span: Span,
    block_span: Span,
}

#[derive(Debug, Clone)]
struct MemberDeclInfo {
    owner: String,
    name: String,
    kind: &'static str, // "attribute" | "constant" | "type"
    file: String,
    span: Span,
    detail: Option<String>,
}

#[derive(Debug, Clone)]
struct StructFieldDeclInfo {
    struct_name: String,
    field_name: String,
    file: String,
    span: Span,
}

#[derive(Debug, Clone)]
struct TopDeclInfo {
    name: String,
    kind: &'static str, // "class" | "interface" | "cds_view" | "bdef" | "table"
    file: String,
    span: Span,
    detail: Option<String>,
}

#[derive(Debug, Clone)]
struct LocalDeclInfo {
    name: String,
    kind: &'static str, // "variable" | "constant" | "type"
    span: Span,
    detail: Option<String>,
}

struct ParsedAbapFile {
    name: String,
    src: SourceText,
    root: abap_cloud_syntax::abap::SyntaxNode,
}

struct ParsedCdsFile {
    name: String,
    src: SourceText,
    root: abap_cloud_syntax::cds::SyntaxNode,
}

struct WorkspaceNavIndex {
    abap_files: Vec<ParsedAbapFile>,
    cds_files: Vec<ParsedCdsFile>,
    top_decls: Vec<TopDeclInfo>,
    method_decls: Vec<MethodDeclInfo>,
    method_impls: Vec<MethodImplInfo>,
    member_decls: Vec<MemberDeclInfo>,
    struct_fields: Vec<StructFieldDeclInfo>,
    bdef_aliases: Vec<TopDeclInfo>,
}

impl WorkspaceNavIndex {
    fn build(files: &[SourceFileInput]) -> Self {
        let mut idx = Self {
            abap_files: Vec::new(),
            cds_files: Vec::new(),
            top_decls: Vec::new(),
            method_decls: Vec::new(),
            method_impls: Vec::new(),
            member_decls: Vec::new(),
            struct_fields: Vec::new(),
            bdef_aliases: Vec::new(),
        };

        for file in files {
            let src = SourceText::from_normalized(&file.content);
            if is_ddic_table_file(&file.name, src.text()) {
                idx.index_ddic_table_file(&file.name, &src);
                continue;
            }
            if let Some(dialect) = detect_cds_dialect_with_content(&file.name, src.text()) {
                let parse = abap_cloud_syntax::cds::parse(&src, dialect);
                let root = parse.syntax();
                idx.index_cds_file(&file.name, &root);
                idx.cds_files.push(ParsedCdsFile {
                    name: file.name.clone(),
                    src,
                    root,
                });
                continue;
            }
            let parse = abap_cloud_syntax::abap::parse(&src);
            let root = parse.syntax();
            idx.index_abap_file(&file.name, &root);
            idx.abap_files.push(ParsedAbapFile {
                name: file.name.clone(),
                src,
                root,
            });
        }

        idx
    }

    fn source_text(&self, file_name: &str) -> Option<&str> {
        if let Some(f) = self
            .abap_files
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(file_name))
        {
            return Some(f.src.text());
        }
        if let Some(f) = self
            .cds_files
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(file_name))
        {
            return Some(f.src.text());
        }
        None
    }

    fn make_def_loc(
        &self,
        file: &str,
        symbol: String,
        kind: &str,
        span: Span,
        detail: Option<String>,
        files: &[SourceFileInput],
    ) -> DefinitionLocation {
        let text = self
            .source_text(file)
            .or_else(|| {
                files
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(file))
                    .map(|f| f.content.as_str())
            })
            .unwrap_or("");
        let li = LineIndex::new(text);
        let s = li.position(span.start);
        let e = li.position(span.end);
        DefinitionLocation {
            file: file.to_owned(),
            symbol,
            kind: kind.to_owned(),
            line: s.line,
            column: s.column,
            end_line: e.line,
            end_column: e.column,
            detail,
        }
    }

    fn index_ddic_table_file(&mut self, file_name: &str, src: &SourceText) {
        let parse = abap_cloud_syntax::cds::parse(src, abap_cloud_syntax::cds::Dialect::Ddls);
        let root = parse.syntax();
        let tokens = collect_cds_sig_tokens(&root);
        for w in tokens.windows(3) {
            if w[0].text().eq_ignore_ascii_case("DEFINE")
                && w[1].text().eq_ignore_ascii_case("TABLE")
                && !w[2].text().eq_ignore_ascii_case("FUNCTION")
            {
                let r = w[2].text_range();
                self.top_decls.push(TopDeclInfo {
                    name: w[2].text().to_ascii_uppercase(),
                    kind: "table",
                    file: file_name.to_owned(),
                    span: Span::new(r.start().into(), r.end().into()),
                    detail: Some("DDIC Database Table".into()),
                });
                break;
            }
        }
        self.cds_files.push(ParsedCdsFile {
            name: file_name.to_owned(),
            src: src.clone(),
            root,
        });
    }

    fn index_cds_file(&mut self, file_name: &str, root: &abap_cloud_syntax::cds::SyntaxNode) {
        for node in root.descendants() {
            match node.kind() {
                CK::ViewEntityDef
                | CK::ViewDef
                | CK::AbstractEntityDef
                | CK::CustomEntityDef
                | CK::HierarchyDef
                | CK::TableFunctionDef
                | CK::ScalarFunctionDef => {
                    if let Some((name, span)) = first_cds_child_name(&node, CK::Name) {
                        self.top_decls.push(TopDeclInfo {
                            name,
                            kind: "cds_view",
                            file: file_name.to_owned(),
                            span,
                            detail: Some("CDS View Entity".into()),
                        });
                    }
                }
                CK::BehaviorDef => {
                    if let Some((name, span)) = first_cds_child_name(&node, CK::Name) {
                        self.top_decls.push(TopDeclInfo {
                            name: name.clone(),
                            kind: "bdef",
                            file: file_name.to_owned(),
                            span,
                            detail: Some("RAP Behavior Definition".into()),
                        });
                        if let Some((alias, aspan)) = first_cds_child_name(&node, CK::Alias) {
                            self.bdef_aliases.push(TopDeclInfo {
                                name: alias,
                                kind: "bdef",
                                file: file_name.to_owned(),
                                span: aspan,
                                detail: Some(format!("RAP BDEF alias for {name}")),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn index_abap_file(&mut self, file_name: &str, root: &abap_cloud_syntax::abap::SyntaxNode) {
        for node in root.descendants() {
            match node.kind() {
                AK::ClassDefinitionBlock => {
                    let Some((cls_name, cls_span)) =
                        extract_header_name(&node, AK::ClassDefinitionStmt, "CLASS")
                    else {
                        continue;
                    };
                    self.top_decls.push(TopDeclInfo {
                        name: cls_name.clone(),
                        kind: "class",
                        file: file_name.to_owned(),
                        span: cls_span,
                        detail: Some(format!("CLASS {}", cls_name.to_ascii_lowercase())),
                    });
                    self.index_container_declarations(file_name, &cls_name, &node);
                }
                AK::InterfaceBlock => {
                    let Some((intf_name, intf_span)) =
                        extract_header_name(&node, AK::InterfaceStmt, "INTERFACE")
                    else {
                        continue;
                    };
                    self.top_decls.push(TopDeclInfo {
                        name: intf_name.clone(),
                        kind: "interface",
                        file: file_name.to_owned(),
                        span: intf_span,
                        detail: Some(format!("INTERFACE {}", intf_name.to_ascii_lowercase())),
                    });
                    self.index_container_declarations(file_name, &intf_name, &node);
                }
                AK::ClassImplementationBlock => {
                    let Some((cls_name, _)) =
                        extract_header_name(&node, AK::ClassImplementationStmt, "CLASS")
                    else {
                        continue;
                    };
                    for child in node.descendants() {
                        if child.kind() == AK::MethodBlock
                            && let Some((mname, mspan)) = extract_method_impl_name(&child)
                        {
                            let br = child.text_range();
                            self.method_impls.push(MethodImplInfo {
                                owner: cls_name.clone(),
                                name: mname,
                                file: file_name.to_owned(),
                                name_span: mspan,
                                block_span: Span::new(br.start().into(), br.end().into()),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn index_container_declarations(
        &mut self,
        file_name: &str,
        owner: &str,
        container: &abap_cloud_syntax::abap::SyntaxNode,
    ) {
        let mut struct_stack: Vec<String> = Vec::new();
        for stmt in direct_or_body_statements(container) {
            let tokens = collect_abap_sig_tokens(&stmt);
            let Some(first) = tokens.first() else {
                continue;
            };
            let head = first.text().to_ascii_uppercase();
            match head.as_str() {
                "METHODS" | "CLASS-METHODS" => {
                    for entry_tokens in split_chain_entries(&tokens[1..]) {
                        if let Some(mdecl) = parse_method_decl_entry(owner, file_name, entry_tokens)
                        {
                            self.method_decls.push(mdecl);
                        }
                    }
                }
                "DATA" | "CLASS-DATA" | "CONSTANTS" | "TYPES" => {
                    let decl_kind = match head.as_str() {
                        "CONSTANTS" => "constant",
                        "TYPES" => "type",
                        _ => "attribute",
                    };
                    for entry_tokens in split_chain_entries(&tokens[1..]) {
                        index_data_or_type_entry(
                            owner,
                            file_name,
                            decl_kind,
                            entry_tokens,
                            &mut struct_stack,
                            &mut self.member_decls,
                            &mut self.struct_fields,
                        );
                    }
                }
                _ => {}
            }
        }
    }
}

fn line_col_1based_to_byte_offset(text: &str, line: u32, column: u32) -> usize {
    let target_line = line.max(1) as usize;
    let target_col_u16 = column.saturating_sub(1) as usize;
    let mut byte_off = 0usize;
    for (idx, raw_line) in text.split('\n').enumerate() {
        let cur_line = idx + 1;
        if cur_line == target_line {
            let clean_line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let mut u16_acc = 0usize;
            for (rel_byte, ch) in clean_line.char_indices() {
                if u16_acc >= target_col_u16 {
                    return byte_off + rel_byte;
                }
                u16_acc += ch.len_utf16();
            }
            return byte_off + clean_line.len();
        }
        byte_off += raw_line.len() + 1; // +1 for '\n'
    }
    text.len()
}

fn line_preview_at(text: &str, line_1based: u32) -> String {
    let idx = line_1based.saturating_sub(1) as usize;
    text.split('\n')
        .nth(idx)
        .map(|l| l.strip_suffix('\r').unwrap_or(l).trim().to_owned())
        .unwrap_or_default()
}

fn collect_cds_sig_tokens(
    node: &abap_cloud_syntax::cds::SyntaxNode,
) -> Vec<abap_cloud_syntax::cds::SyntaxToken> {
    node.descendants_with_tokens()
        .filter_map(|e| match e {
            NodeOrToken::Token(t) if !t.kind().is_trivia() => Some(t),
            _ => None,
        })
        .collect()
}

fn first_cds_child_name(
    node: &abap_cloud_syntax::cds::SyntaxNode,
    kind: CK,
) -> Option<(String, Span)> {
    let child = node.children().find(|c| c.kind() == kind)?;
    let tok = child.descendants_with_tokens().find_map(|e| match e {
        NodeOrToken::Token(t) if matches!(t.kind(), CK::Ident | CK::Keyword) => Some(t),
        _ => None,
    })?;
    let r = tok.text_range();
    Some((
        tok.text().to_ascii_uppercase(),
        Span::new(r.start().into(), r.end().into()),
    ))
}

fn collect_abap_sig_tokens(
    node: &abap_cloud_syntax::abap::SyntaxNode,
) -> Vec<abap_cloud_syntax::abap::SyntaxToken> {
    node.descendants_with_tokens()
        .filter_map(|e| match e {
            NodeOrToken::Token(t) if !t.kind().is_trivia() => Some(t),
            _ => None,
        })
        .collect()
}

fn direct_or_body_statements(
    container: &abap_cloud_syntax::abap::SyntaxNode,
) -> Vec<abap_cloud_syntax::abap::SyntaxNode> {
    let mut out = Vec::new();
    for child in container.children() {
        if child.kind() == AK::Body {
            for stmt in child.children() {
                if stmt.kind() == AK::ChainStmt || stmt.kind().is_statement() {
                    out.push(stmt);
                }
            }
        } else if child.kind() == AK::ChainStmt || child.kind().is_statement() {
            out.push(child);
        }
    }
    out
}

fn extract_header_name(
    block: &abap_cloud_syntax::abap::SyntaxNode,
    stmt_kind: AK,
    kw_upper: &str,
) -> Option<(String, Span)> {
    let stmt = block.children().find(|c| c.kind() == stmt_kind)?;
    let tokens = collect_abap_sig_tokens(&stmt);
    let mut iter = tokens.iter();
    while let Some(t) = iter.next() {
        if t.text().eq_ignore_ascii_case(kw_upper)
            && let Some(name_tok) = iter.next()
            && matches!(name_tok.kind(), AK::Ident | AK::Word)
        {
            let r = name_tok.text_range();
            return Some((
                name_tok.text().to_ascii_uppercase(),
                Span::new(r.start().into(), r.end().into()),
            ));
        }
    }
    None
}

fn extract_method_impl_name(
    method_block: &abap_cloud_syntax::abap::SyntaxNode,
) -> Option<(String, Span)> {
    let stmt = method_block
        .children()
        .find(|c| c.kind() == AK::MethodStmt)?;
    let tokens = collect_abap_sig_tokens(&stmt);
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i].text().eq_ignore_ascii_case("METHOD") && i + 1 < tokens.len() {
            let first = &tokens[i + 1];
            if !matches!(first.kind(), AK::Ident | AK::Word | AK::Keyword) {
                return None;
            }
            if i + 3 < tokens.len()
                && tokens[i + 2].kind() == AK::Selector
                && tokens[i + 2].text() == "~"
            {
                let second = &tokens[i + 3];
                let name = format!(
                    "{}~{}",
                    first.text().to_ascii_uppercase(),
                    second.text().to_ascii_uppercase()
                );
                let span = Span::new(
                    first.text_range().start().into(),
                    second.text_range().end().into(),
                );
                return Some((name, span));
            }
            let r = first.text_range();
            return Some((
                first.text().to_ascii_uppercase(),
                Span::new(r.start().into(), r.end().into()),
            ));
        }
        i += 1;
    }
    None
}

/// Split tokens following a statement keyword (e.g. `DATA`, `METHODS`, `TYPES`) into
/// individual entries, handling both single statements and `:` / `,` chained statements.
fn split_chain_entries(
    tokens: &[abap_cloud_syntax::abap::SyntaxToken],
) -> Vec<&[abap_cloud_syntax::abap::SyntaxToken]> {
    let slice = if tokens.first().is_some_and(|t| t.kind() == AK::Colon) {
        &tokens[1..]
    } else {
        tokens
    };
    let slice = if slice.last().is_some_and(|t| t.kind() == AK::Period) {
        &slice[..slice.len() - 1]
    } else {
        slice
    };
    if !tokens.first().is_some_and(|t| t.kind() == AK::Colon) {
        return if slice.is_empty() {
            Vec::new()
        } else {
            vec![slice]
        };
    }

    let mut entries = Vec::new();
    let mut start = 0usize;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    for (i, t) in slice.iter().enumerate() {
        match t.kind() {
            AK::LParen => paren += 1,
            AK::RParen => paren = (paren - 1).max(0),
            AK::LBracket => bracket += 1,
            AK::RBracket => bracket = (bracket - 1).max(0),
            AK::Comma if paren == 0 && bracket == 0 => {
                if start < i {
                    entries.push(&slice[start..i]);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < slice.len() {
        entries.push(&slice[start..]);
    }
    entries
}

fn parse_method_decl_entry(
    owner: &str,
    file_name: &str,
    tokens: &[abap_cloud_syntax::abap::SyntaxToken],
) -> Option<MethodDeclInfo> {
    let first = tokens.first()?;
    if !matches!(first.kind(), AK::Ident | AK::Word | AK::Keyword) {
        return None;
    }
    let (name, name_span, mut i) =
        if tokens.len() >= 3 && tokens[1].kind() == AK::Selector && tokens[1].text() == "~" {
            let n = format!(
                "{}~{}",
                first.text().to_ascii_uppercase(),
                tokens[2].text().to_ascii_uppercase()
            );
            let sp = Span::new(
                first.text_range().start().into(),
                tokens[2].text_range().end().into(),
            );
            (n, sp, 3usize)
        } else {
            let r = first.text_range();
            (
                first.text().to_ascii_uppercase(),
                Span::new(r.start().into(), r.end().into()),
                1usize,
            )
        };

    let mut params = Vec::new();
    let mut cur_kind: Option<&'static str> = None;

    while i < tokens.len() {
        let up = tokens[i].text().to_ascii_uppercase();
        match up.as_str() {
            "IMPORTING" => {
                cur_kind = Some("IMPORTING");
                i += 1;
                continue;
            }
            "EXPORTING" => {
                cur_kind = Some("EXPORTING");
                i += 1;
                continue;
            }
            "CHANGING" => {
                cur_kind = Some("CHANGING");
                i += 1;
                continue;
            }
            "RETURNING" => {
                cur_kind = Some("RETURNING");
                i += 1;
                continue;
            }
            "RAISING" | "EXCEPTIONS" => {
                break;
            }
            "VALUE" | "REFERENCE" if cur_kind.is_some() => {
                if i + 3 < tokens.len()
                    && tokens[i + 1].kind() == AK::LParen
                    && tokens[i + 3].kind() == AK::RParen
                {
                    let ptok = &tokens[i + 2];
                    let pr = ptok.text_range();
                    params.push(ParamDeclInfo {
                        name: ptok.text().to_ascii_uppercase(),
                        span: Span::new(pr.start().into(), pr.end().into()),
                        kind_label: cur_kind.unwrap_or("IMPORTING"),
                    });
                    i += 4;
                    continue;
                }
            }
            "RESULT" | "FAILED" | "REPORTED" | "MAPPED" | "LINK"
                if cur_kind.is_some()
                    && i + 1 < tokens.len()
                    && matches!(tokens[i + 1].kind(), AK::Ident | AK::Word) =>
            {
                let ptok = &tokens[i + 1];
                let pr = ptok.text_range();
                params.push(ParamDeclInfo {
                    name: ptok.text().to_ascii_uppercase(),
                    span: Span::new(pr.start().into(), pr.end().into()),
                    kind_label: if up == "RESULT" { "RESULT" } else { "CHANGING" },
                });
                i += 2;
                continue;
            }
            _ => {}
        }

        if let Some(pk) = cur_kind
            && matches!(tokens[i].kind(), AK::Ident | AK::Word)
            && !is_method_param_clause_kw(&up)
        {
            let next_up = tokens
                .get(i + 1)
                .map(|t| t.text().to_ascii_uppercase())
                .unwrap_or_default();
            let prev_up = i
                .checked_sub(1)
                .and_then(|p| tokens.get(p))
                .map(|t| t.text().to_ascii_uppercase())
                .unwrap_or_default();
            let prev_is_type_or_sel = matches!(
                prev_up.as_str(),
                "TYPE" | "LIKE" | "OF" | "TO" | "DEFAULT" | "FOR" | "~" | "=>" | "KEY"
            );
            if !prev_is_type_or_sel && matches!(next_up.as_str(), "TYPE" | "LIKE" | "FOR") {
                let pr = tokens[i].text_range();
                params.push(ParamDeclInfo {
                    name: up,
                    span: Span::new(pr.start().into(), pr.end().into()),
                    kind_label: pk,
                });
            }
        }
        i += 1;
    }

    Some(MethodDeclInfo {
        owner: owner.to_owned(),
        name,
        file: file_name.to_owned(),
        span: name_span,
        params,
    })
}

fn is_method_param_clause_kw(up: &str) -> bool {
    matches!(
        up,
        "PREFERRED"
            | "PARAMETER"
            | "OPTIONAL"
            | "DEFAULT"
            | "TYPE"
            | "LIKE"
            | "REF"
            | "TO"
            | "TABLE"
            | "OF"
            | "STANDARD"
            | "SORTED"
            | "HASHED"
            | "ANY"
            | "INDEX"
            | "WITH"
            | "EMPTY"
            | "UNIQUE"
            | "NON"
            | "KEY"
            | "LENGTH"
            | "DECIMALS"
            | "LINE"
            | "FOR"
            | "ACTION"
            | "MODIFY"
            | "READ"
            | "UPDATE"
            | "CREATE"
            | "DELETE"
            | "LOCK"
            | "FEATURES"
            | "AUTHORIZATION"
            | "PRECHECK"
            | "EVENT"
            | "TESTING"
            | "REDEFINITION"
            | "ABSTRACT"
            | "FINAL"
    )
}

fn index_data_or_type_entry(
    owner: &str,
    file_name: &str,
    decl_kind: &'static str,
    tokens: &[abap_cloud_syntax::abap::SyntaxToken],
    struct_stack: &mut Vec<String>,
    member_decls: &mut Vec<MemberDeclInfo>,
    struct_fields: &mut Vec<StructFieldDeclInfo>,
) {
    if tokens.is_empty() {
        return;
    }
    let first_up = tokens[0].text().to_ascii_uppercase();
    if first_up == "BEGIN"
        && tokens
            .get(1)
            .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
        && let Some(name_tok) = tokens.get(2)
    {
        let sname = name_tok.text().to_ascii_uppercase();
        let r = name_tok.text_range();
        let sp = Span::new(r.start().into(), r.end().into());
        if let Some(parent) = struct_stack.last() {
            struct_fields.push(StructFieldDeclInfo {
                struct_name: parent.clone(),
                field_name: sname.clone(),
                file: file_name.to_owned(),
                span: sp,
            });
        } else {
            member_decls.push(MemberDeclInfo {
                owner: owner.to_owned(),
                name: sname.clone(),
                kind: decl_kind,
                file: file_name.to_owned(),
                span: sp,
                detail: Some(format!("BEGIN OF {}", sname.to_ascii_lowercase())),
            });
        }
        struct_stack.push(sname);
        return;
    }
    if first_up == "END"
        && tokens
            .get(1)
            .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
    {
        struct_stack.pop();
        return;
    }
    if first_up == "INCLUDE" {
        return;
    }

    let name_tok = &tokens[0];
    if !matches!(name_tok.kind(), AK::Ident | AK::Word | AK::Keyword) {
        return;
    }
    let name = name_tok.text().to_ascii_uppercase();
    let r = name_tok.text_range();
    let sp = Span::new(r.start().into(), r.end().into());

    if let Some(parent) = struct_stack.last() {
        struct_fields.push(StructFieldDeclInfo {
            struct_name: parent.clone(),
            field_name: name,
            file: file_name.to_owned(),
            span: sp,
        });
    } else {
        member_decls.push(MemberDeclInfo {
            owner: owner.to_owned(),
            name,
            kind: decl_kind,
            file: file_name.to_owned(),
            span: sp,
            detail: None,
        });
    }
}

/// Extract all local variable / inline `DATA(...)` / `FINAL(...)` / `FIELD-SYMBOL(<...>)` / `TYPES` / `FOR` / `LET` / `INIT` declarations inside a method (or scratchpad file).
fn collect_local_declarations(
    scope_node: &abap_cloud_syntax::abap::SyntaxNode,
) -> Vec<LocalDeclInfo> {
    let mut locals: Vec<LocalDeclInfo> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_local = |name: String, kind: &'static str, span: Span, detail: Option<String>| {
        if seen.insert(name.clone()) {
            locals.push(LocalDeclInfo {
                name,
                kind,
                span,
                detail,
            });
        }
    };

    // 1. Explicit DATA / CONSTANTS / STATICS / FIELD-SYMBOLS / TYPES statements
    let mut struct_depth = 0usize;
    for node in scope_node.descendants() {
        if !matches!(
            node.kind(),
            AK::DataStmt
                | AK::ConstantsStmt
                | AK::StaticsStmt
                | AK::FieldSymbolStmt
                | AK::TypesStmt
                | AK::ChainStmt
        ) {
            continue;
        }
        // Skip statements inside nested Class/Interface blocks when scope is SourceFile
        if scope_node.kind() == AK::SourceFile
            && node.ancestors().skip(1).any(|a| {
                matches!(
                    a.kind(),
                    AK::ClassDefinitionBlock | AK::ClassImplementationBlock | AK::InterfaceBlock
                )
            })
        {
            continue;
        }
        let tokens = collect_abap_sig_tokens(&node);
        let Some(first) = tokens.first() else {
            continue;
        };
        let head = first.text().to_ascii_uppercase();
        let (decl_kind, kw_skip) = match head.as_str() {
            "DATA" | "STATICS" => ("variable", 1usize),
            "CONSTANTS" => ("constant", 1usize),
            "TYPES" => ("type", 1usize),
            "FIELD-SYMBOLS" => ("variable", 1usize),
            "FIELD"
                if tokens.get(1).is_some_and(|t| t.kind() == AK::Dash)
                    && tokens
                        .get(2)
                        .is_some_and(|t| t.text().eq_ignore_ascii_case("SYMBOLS")) =>
            {
                ("variable", 3usize)
            }
            _ => continue,
        };
        for entry in split_chain_entries(&tokens[kw_skip..]) {
            if entry.is_empty() {
                continue;
            }
            let e0 = entry[0].text().to_ascii_uppercase();
            if e0 == "BEGIN"
                && entry
                    .get(1)
                    .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
                && let Some(nt) = entry.get(2)
            {
                if struct_depth == 0 {
                    let r = nt.text_range();
                    push_local(
                        nt.text().to_ascii_uppercase(),
                        decl_kind,
                        Span::new(r.start().into(), r.end().into()),
                        Some(format!("local {decl_kind}")),
                    );
                }
                struct_depth += 1;
                continue;
            }
            if e0 == "END"
                && entry
                    .get(1)
                    .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
            {
                struct_depth = struct_depth.saturating_sub(1);
                continue;
            }
            if struct_depth > 0 || e0 == "INCLUDE" {
                continue;
            }
            let r = entry[0].text_range();
            push_local(
                e0,
                decl_kind,
                Span::new(r.start().into(), r.end().into()),
                Some(format!("local {decl_kind}")),
            );
        }
    }

    // 2. Inline declarations: DATA(x), FINAL(x), FIELD-SYMBOL(<fs>), FOR x IN/=, LET x =, INIT x =
    let all_tokens = collect_abap_sig_tokens(scope_node);
    let mut i = 0usize;
    while i < all_tokens.len() {
        let up = all_tokens[i].text().to_ascii_uppercase();

        // DATA(var) or FINAL(var)
        if (up == "DATA" || up == "FINAL")
            && i + 3 < all_tokens.len()
            && all_tokens[i + 1].kind() == AK::LParen
            && all_tokens[i + 3].kind() == AK::RParen
            && matches!(all_tokens[i + 2].kind(), AK::Ident | AK::Word | AK::Keyword)
        {
            let vtok = &all_tokens[i + 2];
            let r = vtok.text_range();
            let detail = if up == "FINAL" {
                Some("inline FINAL(...)".into())
            } else {
                Some("inline DATA(...)".into())
            };
            push_local(
                vtok.text().to_ascii_uppercase(),
                "variable",
                Span::new(r.start().into(), r.end().into()),
                detail,
            );
            i += 4;
            continue;
        }

        // FIELD-SYMBOL(<fs>) -> `FIELD` `-` `SYMBOL` `(` `<fs>` `)`
        if up == "FIELD"
            && i + 5 < all_tokens.len()
            && all_tokens[i + 1].kind() == AK::Dash
            && all_tokens[i + 2].text().eq_ignore_ascii_case("SYMBOL")
            && all_tokens[i + 3].kind() == AK::LParen
            && all_tokens[i + 5].kind() == AK::RParen
        {
            let vtok = &all_tokens[i + 4];
            let r = vtok.text_range();
            push_local(
                vtok.text().to_ascii_uppercase(),
                "variable",
                Span::new(r.start().into(), r.end().into()),
                Some("inline FIELD-SYMBOL(...)".into()),
            );
            i += 6;
            continue;
        }

        // Constructor expression bindings: `FOR x IN ...`, `FOR x = ...`, `INIT x = ...`, `LET x = ...`
        if matches!(up.as_str(), "FOR" | "INIT" | "LET")
            && i + 2 < all_tokens.len()
            && matches!(all_tokens[i + 1].kind(), AK::Ident | AK::Word)
        {
            let next_txt = all_tokens[i + 2].text().to_ascii_uppercase();
            if next_txt == "IN" || next_txt == "=" {
                let vtok = &all_tokens[i + 1];
                let r = vtok.text_range();
                push_local(
                    vtok.text().to_ascii_uppercase(),
                    "variable",
                    Span::new(r.start().into(), r.end().into()),
                    Some(format!("{up} expression variable")),
                );
                i += 2;
                continue;
            }
        }

        i += 1;
    }

    locals
}

#[derive(Debug, Clone)]
enum NavTokenContext {
    InstanceMember {
        receiver_before_byte: usize,
    },
    StaticMember {
        owner: String,
    },
    InterfaceMember {
        interface_name: String,
        receiver_before_byte: Option<usize>,
    },
    StructField {
        base_before_byte: usize,
    },
    Bare {
        followed_by_lparen: bool,
        followed_by_tilde: bool,
    },
}

#[derive(Debug, Clone)]
struct CursorAbapToken {
    text_upper: String,
    context: NavTokenContext,
    enclosing_class: Option<String>,
    enclosing_method: Option<String>,
    enclosing_method_block: Option<abap_cloud_syntax::abap::SyntaxNode>,
    in_method_decl_header: Option<(String, String)>, // (owner, method_name) if inside METHODS ...
    in_method_impl_header: bool,
    in_class_impl_header: bool,
}

fn find_abap_token_at(
    root: &abap_cloud_syntax::abap::SyntaxNode,
    byte_pos: usize,
) -> Option<abap_cloud_syntax::abap::SyntaxToken> {
    let mut best_exact: Option<abap_cloud_syntax::abap::SyntaxToken> = None;
    let mut best_touch_end: Option<abap_cloud_syntax::abap::SyntaxToken> = None;

    for elem in root.descendants_with_tokens() {
        let NodeOrToken::Token(tok) = elem else {
            continue;
        };
        let s: usize = tok.text_range().start().into();
        let e: usize = tok.text_range().end().into();
        if s <= byte_pos && byte_pos < e {
            best_exact = Some(tok);
            break;
        }
        if e == byte_pos && matches!(tok.kind(), AK::Ident | AK::Word | AK::Keyword) {
            best_touch_end = Some(tok);
        }
    }

    if let Some(tok) = best_exact {
        if matches!(tok.kind(), AK::Ident | AK::Word | AK::Keyword) {
            return Some(tok);
        }
        // Reject comments and string literals outright (don't fall back to touching ident!)
        if is_comment_or_string_abap(tok.kind()) {
            return None;
        }
        // Cursor right after an identifier before `(`, `)`, `.`, `,`, whitespace, `->`, etc.
        if let Some(prev_id) = best_touch_end {
            return Some(prev_id);
        }
        return None;
    }

    best_touch_end
}

fn is_comment_or_string_abap(kind: AK) -> bool {
    matches!(
        kind,
        AK::StarComment
            | AK::QuoteComment
            | AK::DocComment
            | AK::PseudoComment
            | AK::CharLiteral
            | AK::StringLiteral
            | AK::TemplateFull
            | AK::TemplateHead
            | AK::TemplateMiddle
            | AK::TemplateTail
    )
}

fn is_structural_abap_keyword(up: &str) -> bool {
    matches!(
        up,
        "CLASS"
            | "ENDCLASS"
            | "INTERFACE"
            | "ENDINTERFACE"
            | "DEFINITION"
            | "IMPLEMENTATION"
            | "PUBLIC"
            | "PROTECTED"
            | "PRIVATE"
            | "SECTION"
            | "METHODS"
            | "CLASS-METHODS"
            | "METHOD"
            | "ENDMETHOD"
            | "INTERFACES"
            | "ALIASES"
            | "INHERITING"
            | "CREATE"
            | "FINAL"
            | "ABSTRACT"
            | "TESTING"
            | "DATA"
            | "CLASS-DATA"
            | "CONSTANTS"
            | "TYPES"
            | "STATICS"
            | "FIELD-SYMBOLS"
            | "TYPE"
            | "LIKE"
            | "REF"
            | "TO"
            | "TABLE"
            | "OF"
            | "STANDARD"
            | "SORTED"
            | "HASHED"
            | "WITH"
            | "EMPTY"
            | "UNIQUE"
            | "KEY"
            | "VALUE"
            | "REFERENCE"
            | "IMPORTING"
            | "EXPORTING"
            | "CHANGING"
            | "RETURNING"
            | "RAISING"
            | "OPTIONAL"
            | "DEFAULT"
            | "IF"
            | "ELSEIF"
            | "ELSE"
            | "ENDIF"
            | "CASE"
            | "WHEN"
            | "OTHERS"
            | "ENDCASE"
            | "LOOP"
            | "AT"
            | "ENDLOOP"
            | "DO"
            | "TIMES"
            | "ENDDO"
            | "WHILE"
            | "ENDWHILE"
            | "TRY"
            | "CATCH"
            | "CLEANUP"
            | "ENDTRY"
            | "RETURN"
            | "EXIT"
            | "CONTINUE"
            | "CHECK"
            | "CLEAR"
            | "APPEND"
            | "INSERT"
            | "MODIFY"
            | "DELETE"
            | "READ"
            | "SORT"
            | "SELECT"
            | "FROM"
            | "FIELDS"
            | "WHERE"
            | "INTO"
            | "ORDER"
            | "BY"
            | "GROUP"
            | "HAVING"
            | "UP"
            | "ROWS"
            | "SINGLE"
            | "JOIN"
            | "INNER"
            | "LEFT"
            | "OUTER"
            | "ON"
            | "AS"
            | "AND"
            | "OR"
            | "NOT"
            | "IS"
            | "INITIAL"
            | "BOUND"
            | "ASSIGNED"
            | "NEW"
            | "CONV"
            | "COND"
            | "SWITCH"
            | "REDUCE"
            | "FILTER"
            | "CORRESPONDING"
            | "CAST"
            | "EXACT"
            | "LET"
            | "INIT"
            | "NEXT"
            | "FOR"
            | "IN"
            | "THEN"
            | "ENTITIES"
            | "ENTITY"
            | "LOCAL"
            | "MODE"
            | "COMMIT"
            | "ROLLBACK"
            | "RAISE"
            | "EXCEPTION"
            | "ASSIGN"
            | "ASSIGNING"
            | "UNASSIGN"
            | "BEGIN"
            | "END"
            | "LENGTH"
            | "DECIMALS"
    )
}

fn inspect_abap_cursor_token(
    root: &abap_cloud_syntax::abap::SyntaxNode,
    byte_pos: usize,
) -> Option<CursorAbapToken> {
    let tok = find_abap_token_at(root, byte_pos)?;
    let up = tok.text().to_ascii_uppercase();
    let r = tok.text_range();
    let span = Span::new(r.start().into(), r.end().into());

    // Determine selector context from immediate adjacent tokens (no trivia skipped for selectors).
    let prev_imm = tok.prev_token();
    let next_imm = tok.next_token();

    let context = if let Some(ref pt) = prev_imm
        && pt.kind() == AK::Selector
        && pt.text() == "~"
        && let Some(intf_tok) = pt.prev_token()
        && matches!(intf_tok.kind(), AK::Ident | AK::Word | AK::Keyword)
    {
        let receiver_before_byte = intf_tok.prev_token().and_then(|before_intf| {
            if before_intf.kind() == AK::Selector && before_intf.text() == "->" {
                Some(usize::from(before_intf.text_range().start()))
            } else {
                None
            }
        });
        NavTokenContext::InterfaceMember {
            interface_name: intf_tok.text().to_ascii_uppercase(),
            receiver_before_byte,
        }
    } else if let Some(ref pt) = prev_imm
        && pt.kind() == AK::Selector
        && pt.text() == "->"
    {
        NavTokenContext::InstanceMember {
            receiver_before_byte: pt.text_range().start().into(),
        }
    } else if let Some(ref pt) = prev_imm
        && pt.kind() == AK::Selector
        && pt.text() == "=>"
        && let Some(cls_tok) = pt.prev_token()
    {
        NavTokenContext::StaticMember {
            owner: cls_tok.text().to_ascii_uppercase(),
        }
    } else if let Some(ref pt) = prev_imm
        && pt.kind() == AK::Dash
        && pt
            .prev_token()
            .is_some_and(|before_dash| !before_dash.kind().is_trivia())
    {
        NavTokenContext::StructField {
            base_before_byte: pt.text_range().start().into(),
        }
    } else {
        NavTokenContext::Bare {
            followed_by_lparen: next_imm.as_ref().is_some_and(|n| n.kind() == AK::LParen),
            followed_by_tilde: next_imm
                .as_ref()
                .is_some_and(|n| n.kind() == AK::Selector && n.text() == "~"),
        }
    };

    // If token is a pure structural keyword in bare position (not after -> / => / ~ / -), skip it!
    if tok.kind() == AK::Keyword
        && matches!(context, NavTokenContext::Bare { .. })
        && is_structural_abap_keyword(&up)
    {
        return None;
    }

    // Find enclosing class / interface / method block from CST ancestors.
    let mut enclosing_class = None;
    let mut enclosing_method = None;
    let mut enclosing_method_block = None;
    let mut in_method_decl_header = None;
    let mut in_method_impl_header = false;
    let mut in_class_impl_header = false;

    for anc in tok.parent_ancestors() {
        match anc.kind() {
            AK::MethodStmt => {
                in_method_impl_header = true;
            }
            AK::ClassImplementationStmt => {
                in_class_impl_header = true;
            }
            AK::MethodBlock if enclosing_method_block.is_none() => {
                enclosing_method = extract_method_impl_name(&anc).map(|(n, _)| n);
                enclosing_method_block = Some(anc);
            }
            AK::ClassImplementationBlock if enclosing_class.is_none() => {
                enclosing_class =
                    extract_header_name(&anc, AK::ClassImplementationStmt, "CLASS").map(|(n, _)| n);
            }
            AK::ClassDefinitionBlock if enclosing_class.is_none() => {
                enclosing_class =
                    extract_header_name(&anc, AK::ClassDefinitionStmt, "CLASS").map(|(n, _)| n);
            }
            AK::InterfaceBlock if enclosing_class.is_none() => {
                enclosing_class =
                    extract_header_name(&anc, AK::InterfaceStmt, "INTERFACE").map(|(n, _)| n);
            }
            _ => {}
        }
    }

    // Check if cursor is inside a `METHODS` / `CLASS-METHODS` statement (for param/method F3/Where-Used).
    if let Some(ref owner) = enclosing_class {
        for anc in tok.parent_ancestors() {
            if matches!(
                anc.kind(),
                AK::MethodsStmt | AK::ClassMethodsStmt | AK::ChainStmt
            ) {
                let stoks = collect_abap_sig_tokens(&anc);
                if stoks.first().is_some_and(|t| {
                    t.text().eq_ignore_ascii_case("METHODS")
                        || t.text().eq_ignore_ascii_case("CLASS-METHODS")
                }) {
                    for entry in split_chain_entries(&stoks[1..]) {
                        let e_start: u32 =
                            entry.first().map_or(0, |t| t.text_range().start().into());
                        let e_end: u32 = entry.last().map_or(0, |t| t.text_range().end().into());
                        if span.start >= e_start
                            && span.end <= e_end
                            && let Some(md) = parse_method_decl_entry(owner, "", entry)
                        {
                            in_method_decl_header = Some((owner.clone(), md.name));
                            break;
                        }
                    }
                }
                break;
            }
        }
    }

    Some(CursorAbapToken {
        text_upper: up,
        context,
        enclosing_class,
        enclosing_method,
        enclosing_method_block,
        in_method_decl_header,
        in_method_impl_header,
        in_class_impl_header,
    })
}

fn find_cds_token_at(
    root: &abap_cloud_syntax::cds::SyntaxNode,
    byte_pos: usize,
) -> Option<(String, Span)> {
    let mut best_exact: Option<abap_cloud_syntax::cds::SyntaxToken> = None;
    let mut best_touch: Option<abap_cloud_syntax::cds::SyntaxToken> = None;
    for elem in root.descendants_with_tokens() {
        let NodeOrToken::Token(tok) = elem else {
            continue;
        };
        let s: usize = tok.text_range().start().into();
        let e: usize = tok.text_range().end().into();
        if s <= byte_pos && byte_pos < e {
            best_exact = Some(tok);
            break;
        }
        if e == byte_pos && tok.kind() == CK::Ident {
            best_touch = Some(tok);
        }
    }
    let chosen = if let Some(tok) = best_exact {
        if tok.kind() == CK::Ident {
            tok
        } else if matches!(tok.kind(), CK::LineComment | CK::BlockComment | CK::String) {
            return None;
        } else {
            best_touch?
        }
    } else {
        best_touch?
    };
    let r = chosen.text_range();
    Some((
        chosen.text().to_ascii_uppercase(),
        Span::new(r.start().into(), r.end().into()),
    ))
}

fn build_method_env_exact(
    ws: &HirWorkspace,
    active_file: &str,
    cursor_byte: u32,
    enclosing_class: Option<&str>,
    enclosing_method: Option<&str>,
) -> MethodEnv {
    if let (Some(cn), Some(mn)) = (enclosing_class, enclosing_method)
        && let Some(cls) = ws.classes.iter().find(|c| c.name == cn)
        && let Some(m) = cls.methods.iter().find(|m| m.sig.name == mn)
    {
        return build_method_env_for_pair(ws, cls, m);
    }
    build_method_env(ws, active_file, cursor_byte)
}

fn build_method_env_for_pair(ws: &HirWorkspace, cls: &HirClass, method: &HirMethod) -> MethodEnv {
    let mut symbols = HashMap::new();
    let mut local_types = ws.global_types.clone();

    symbols.insert(
        "SY".into(),
        SymbolEntry {
            name: "sy".into(),
            category: "system structure",
            ty: build_syst_type(),
            doc: None,
        },
    );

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
                doc: None,
            },
        );
        if let Some(sup) = &cls.superclass {
            symbols.insert(
                "SUPER".into(),
                SymbolEntry {
                    name: "super".into(),
                    category: "super reference",
                    ty: AbapType::ObjRef(sup.clone()),
                    doc: None,
                },
            );
        }
    }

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

    for p in &method.sig.params {
        symbols.insert(
            p.name.clone(),
            SymbolEntry {
                name: p.name.to_ascii_lowercase(),
                category: "parameter",
                ty: p.ty.clone(),
                doc: None,
            },
        );
    }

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
    infer_stmts_symbols(&method.body, ws, &mut env);
    env
}

fn resolve_receiver_type_nav(
    ws: &HirWorkspace,
    env: &MethodEnv,
    text: &str,
    before_byte: usize,
) -> AbapType {
    let prefix = text[..before_byte.min(text.len())].trim_end();
    if prefix.is_empty() {
        return AbapType::Any;
    }

    // Handle constructor or method call ending with `)`: `NEW zcl( )`, `lo->get_b( )`, `zcl=>create( )`, `get_b( )`
    if let Some(before_rparen) = prefix.strip_suffix(')')
        && let Some(lparen_idx) = find_matching_lparen(before_rparen)
    {
        let before_lparen = prefix[..lparen_idx].trim_end();
        let ident = extract_trailing_ident_nav(before_lparen);
        if !ident.is_empty() {
            let ident_start = before_lparen.len() - ident.len();
            let before_ident = &before_lparen[..ident_start];
            let before_ident_trim = before_ident.trim_end();
            let up_before = before_ident_trim.to_ascii_uppercase();
            if up_before.ends_with("NEW") || up_before.ends_with("CAST") {
                let kw_len = if up_before.ends_with("CAST") { 4 } else { 3 };
                let kw_start = before_ident_trim.len() - kw_len;
                let kw_boundary = kw_start == 0
                    || !before_ident_trim.as_bytes()[kw_start - 1].is_ascii_alphanumeric();
                if kw_boundary {
                    return AbapType::ObjRef(ident.to_ascii_uppercase());
                }
            }
            if let Some(lhs_end) = before_ident.strip_suffix("->") {
                if let AbapType::ObjRef(own) =
                    resolve_receiver_type_nav(ws, env, text, lhs_end.len())
                    && let Some(ret) = find_method_returning_type(ws, &own, &ident)
                {
                    return ret;
                }
            } else if let Some(lhs_end) = before_ident.strip_suffix("=>") {
                let cls_name = extract_trailing_ident_nav(lhs_end).to_ascii_uppercase();
                if !cls_name.is_empty()
                    && let Some(ret) = find_method_returning_type(ws, &cls_name, &ident)
                {
                    return ret;
                }
            } else if let Some(ret) = find_method_returning_type(ws, &env.current_class, &ident) {
                return ret;
            }
        }
    }

    // Handle `lo->attr` chained member access
    let chain = extract_trailing_chain_nav(prefix);
    if let Some((lhs_str, rhs_attr)) = chain.rsplit_once("->") {
        let lhs_len = prefix.len() - rhs_attr.len() - 2;
        if let AbapType::ObjRef(own) = resolve_receiver_type_nav(ws, env, text, lhs_len)
            && let Some(aty) = find_class_attr_type(ws, &own, rhs_attr)
        {
            return aty;
        }
        let _ = lhs_str;
    }

    resolve_chain_type(&chain, env)
}

fn find_matching_lparen(before_rparen: &str) -> Option<usize> {
    let mut depth = 1i32;
    for (idx, b) in before_rparen.bytes().enumerate().rev() {
        match b {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_trailing_ident_nav(before: &str) -> String {
    let bytes = before.as_bytes();
    let mut i = bytes.len();
    while i > 0
        && (bytes[i - 1].is_ascii_alphanumeric()
            || matches!(bytes[i - 1], b'_' | b'/' | b'<' | b'>' | b'%'))
    {
        i -= 1;
    }
    before[i..].to_owned()
}

fn extract_trailing_chain_nav(before: &str) -> String {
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
                || matches!(b, b'_' | b'-' | b'<' | b'>' | b'~' | b'%' | b'/') => {}
            _ => break,
        }
        i -= 1;
    }
    before[i..].trim().to_owned()
}

fn resolve_method_def(
    ws: &HirWorkspace,
    idx: &WorkspaceNavIndex,
    files: &[SourceFileInput],
    nominal: &str,
    method_up: &str,
) -> Option<(DefinitionLocation, String, String)> {
    let nominal_up = nominal.to_ascii_uppercase();
    let m_up = method_up.to_ascii_uppercase();

    // 1. Interface target -> METHODS / CLASS-METHODS declaration (walking interface aliases)
    if let Some(intf) = ws.interfaces.iter().find(|i| i.name == nominal_up) {
        let target_short = m_up.rsplit_once('~').map_or(m_up.as_str(), |(_, r)| r);
        if let Some(decl) = idx
            .method_decls
            .iter()
            .find(|d| d.owner == intf.name && d.name == target_short)
        {
            let detail = intf
                .methods
                .iter()
                .find(|m| m.name == target_short)
                .map(format_method_sig);
            return Some((
                idx.make_def_loc(
                    &decl.file,
                    decl.name.clone(),
                    "method",
                    decl.span,
                    detail,
                    files,
                ),
                intf.name.clone(),
                decl.name.clone(),
            ));
        }
        if let Some(aliased) = intf.aliases.get(target_short)
            && let Some((sub_intf, sub_m)) = aliased.split_once('~')
        {
            return resolve_method_def(ws, idx, files, sub_intf, sub_m);
        }
        return None;
    }

    // 2. Class target -> walk class + superclass hierarchy + ALIASES + interfaces
    let mut cur = Some(nominal_up);
    let mut visited = HashSet::new();
    while let Some(cname) = cur.take() {
        if !visited.insert(cname.clone()) {
            break;
        }
        let Some(cdef) = ws.classes.iter().find(|c| c.name == cname) else {
            break;
        };

        // Candidate names in this class: raw name + resolved ALIASES target
        let mut candidates = vec![m_up.clone()];
        if let Some(aliased) = cdef.aliases.get(&m_up)
            && !candidates.contains(aliased)
        {
            candidates.push(aliased.clone());
        }

        // 2a. Prefer exact `METHOD <name>.` implementation in this class
        for cand in &candidates {
            if let Some(imp) = idx
                .method_impls
                .iter()
                .find(|im| im.owner == cname && im.name == *cand)
            {
                let detail = cdef
                    .methods
                    .iter()
                    .find(|m| m.sig.name == imp.name)
                    .map(|m| format_method_sig(&m.sig));
                return Some((
                    idx.make_def_loc(
                        &imp.file,
                        imp.name.clone(),
                        "method",
                        imp.name_span,
                        detail,
                        files,
                    ),
                    cname.clone(),
                    imp.name.clone(),
                ));
            }
        }

        // Also match `METHOD <intf>~<m_up>.` if `m_up` is unqualified and implemented via interface
        if !m_up.contains('~') {
            for iname in &cdef.interfaces {
                let qualified = format!("{iname}~{m_up}");
                if let Some(imp) = idx
                    .method_impls
                    .iter()
                    .find(|im| im.owner == cname && im.name == qualified)
                {
                    let detail = cdef
                        .methods
                        .iter()
                        .find(|m| m.sig.name == imp.name)
                        .map(|m| format_method_sig(&m.sig));
                    return Some((
                        idx.make_def_loc(
                            &imp.file,
                            imp.name.clone(),
                            "method",
                            imp.name_span,
                            detail,
                            files,
                        ),
                        cname.clone(),
                        imp.name.clone(),
                    ));
                }
            }
        }

        // 2b. Abstract / declaration-only `METHODS <name>.` in this class
        for cand in &candidates {
            if let Some(decl) = idx
                .method_decls
                .iter()
                .find(|d| d.owner == cname && d.name == *cand)
            {
                let detail = cdef
                    .methods
                    .iter()
                    .find(|m| m.sig.name == decl.name)
                    .map(|m| format_method_sig(&m.sig));
                return Some((
                    idx.make_def_loc(
                        &decl.file,
                        decl.name.clone(),
                        "method",
                        decl.span,
                        detail,
                        files,
                    ),
                    cname.clone(),
                    decl.name.clone(),
                ));
            }
        }

        // 2c. Alias pointing to an interface method declaration
        for cand in &candidates {
            if let Some((iname, short_m)) = cand.split_once('~')
                && let Some(found) = resolve_method_def(ws, idx, files, iname, short_m)
            {
                return Some(found);
            }
        }

        // 2d. Implemented interfaces on this class
        for iname in &cdef.interfaces {
            if let Some(found) = resolve_method_def(ws, idx, files, iname, &m_up) {
                return Some(found);
            }
        }

        cur.clone_from(&cdef.superclass);
    }

    None
}

fn resolve_member_def(
    ws: &HirWorkspace,
    idx: &WorkspaceNavIndex,
    files: &[SourceFileInput],
    nominal: &str,
    member_up: &str,
    allow_types: bool,
) -> Option<(DefinitionLocation, String)> {
    let nominal_up = nominal.to_ascii_uppercase();
    let mem_up = member_up.to_ascii_uppercase();

    // Check interface directly
    if let Some(intf) = ws.interfaces.iter().find(|i| i.name == nominal_up) {
        if let Some(decl) = idx
            .member_decls
            .iter()
            .find(|d| d.owner == intf.name && d.name == mem_up && (allow_types || d.kind != "type"))
        {
            let detail = intf
                .constants
                .iter()
                .find(|c| c.name == mem_up)
                .map(|c| c.ty.label())
                .or_else(|| intf.types.get(&mem_up).map(AbapType::label))
                .or_else(|| decl.detail.clone());
            return Some((
                idx.make_def_loc(
                    &decl.file,
                    decl.name.clone(),
                    decl.kind,
                    decl.span,
                    detail,
                    files,
                ),
                intf.name.clone(),
            ));
        }
        return None;
    }

    // Walk class + superclass + aliases + interfaces
    let mut cur = Some(nominal_up);
    let mut visited = HashSet::new();
    while let Some(cname) = cur.take() {
        if !visited.insert(cname.clone()) {
            break;
        }
        let Some(cdef) = ws.classes.iter().find(|c| c.name == cname) else {
            break;
        };

        if let Some(decl) = idx
            .member_decls
            .iter()
            .find(|d| d.owner == cname && d.name == mem_up && (allow_types || d.kind != "type"))
        {
            let detail = cdef
                .attributes
                .iter()
                .find(|a| a.name == mem_up)
                .map(|a| a.ty.label())
                .or_else(|| cdef.types.get(&mem_up).map(AbapType::label))
                .or_else(|| decl.detail.clone());
            return Some((
                idx.make_def_loc(
                    &decl.file,
                    decl.name.clone(),
                    decl.kind,
                    decl.span,
                    detail,
                    files,
                ),
                cname,
            ));
        }

        if let Some(aliased) = cdef.aliases.get(&mem_up)
            && let Some((iname, short_m)) = aliased.split_once('~')
            && let Some(found) = resolve_member_def(ws, idx, files, iname, short_m, allow_types)
        {
            return Some(found);
        }

        for iname in &cdef.interfaces {
            if let Some(found) = resolve_member_def(ws, idx, files, iname, &mem_up, allow_types) {
                return Some(found);
            }
        }

        cur.clone_from(&cdef.superclass);
    }

    None
}

fn resolve_param_def(
    ws: &HirWorkspace,
    idx: &WorkspaceNavIndex,
    files: &[SourceFileInput],
    owner: &str,
    method_name: &str,
    param_up: &str,
) -> Option<(DefinitionLocation, String, String)> {
    let m_up = method_name.to_ascii_uppercase();
    let p_up = param_up.to_ascii_uppercase();

    // If method is `INTF~METH`, look in `INTF` first!
    if let Some((iname, short_m)) = m_up.split_once('~')
        && let Some(decl) = idx
            .method_decls
            .iter()
            .find(|d| d.owner == iname && d.name == short_m)
        && let Some(p) = decl.params.iter().find(|p| p.name == p_up)
    {
        return Some((
            idx.make_def_loc(
                &decl.file,
                p.name.clone(),
                "parameter",
                p.span,
                Some(format!("{} parameter", p.kind_label)),
                files,
            ),
            iname.to_owned(),
            short_m.to_owned(),
        ));
    }

    // Walk class + superclass declarations
    let mut cur = Some(owner.to_ascii_uppercase());
    let mut visited = HashSet::new();
    while let Some(cname) = cur.take() {
        if !visited.insert(cname.clone()) {
            break;
        }
        if let Some(decl) = idx
            .method_decls
            .iter()
            .find(|d| d.owner == cname && d.name == m_up)
            && let Some(p) = decl.params.iter().find(|p| p.name == p_up)
        {
            return Some((
                idx.make_def_loc(
                    &decl.file,
                    p.name.clone(),
                    "parameter",
                    p.span,
                    Some(format!("{} parameter", p.kind_label)),
                    files,
                ),
                cname,
                m_up,
            ));
        }
        if let Some(cdef) = ws.classes.iter().find(|c| c.name == cname) {
            for iname in &cdef.interfaces {
                if let Some(decl) = idx
                    .method_decls
                    .iter()
                    .find(|d| d.owner == *iname && d.name == m_up)
                    && let Some(p) = decl.params.iter().find(|p| p.name == p_up)
                {
                    return Some((
                        idx.make_def_loc(
                            &decl.file,
                            p.name.clone(),
                            "parameter",
                            p.span,
                            Some(format!("{} parameter", p.kind_label)),
                            files,
                        ),
                        iname.clone(),
                        m_up,
                    ));
                }
            }
            cur.clone_from(&cdef.superclass);
        }
    }

    None
}

fn resolve_top_level_symbol(
    idx: &WorkspaceNavIndex,
    files: &[SourceFileInput],
    symbol_up: &str,
    prefer_bdef: bool,
) -> Option<DefinitionLocation> {
    // 1. Class or Interface
    if let Some(td) = idx
        .top_decls
        .iter()
        .find(|d| d.name == symbol_up && matches!(d.kind, "class" | "interface"))
    {
        return Some(idx.make_def_loc(
            &td.file,
            td.name.clone(),
            td.kind,
            td.span,
            td.detail.clone(),
            files,
        ));
    }

    // 2. CDS View Entity / BDEF / Workspace Table
    if prefer_bdef
        && let Some(td) = idx
            .top_decls
            .iter()
            .find(|d| d.name == symbol_up && d.kind == "bdef")
    {
        return Some(idx.make_def_loc(
            &td.file,
            td.name.clone(),
            td.kind,
            td.span,
            td.detail.clone(),
            files,
        ));
    }

    if let Some(td) = idx
        .top_decls
        .iter()
        .find(|d| d.name == symbol_up && d.kind == "cds_view")
    {
        return Some(idx.make_def_loc(
            &td.file,
            td.name.clone(),
            td.kind,
            td.span,
            td.detail.clone(),
            files,
        ));
    }

    if let Some(td) = idx
        .top_decls
        .iter()
        .find(|d| d.name == symbol_up && matches!(d.kind, "bdef" | "table"))
    {
        return Some(idx.make_def_loc(
            &td.file,
            td.name.clone(),
            td.kind,
            td.span,
            td.detail.clone(),
            files,
        ));
    }

    if let Some(ba) = idx.bdef_aliases.iter().find(|d| d.name == symbol_up) {
        return Some(idx.make_def_loc(
            &ba.file,
            ba.name.clone(),
            ba.kind,
            ba.span,
            ba.detail.clone(),
            files,
        ));
    }

    // 3. Built-in /DMO/* Flight Reference DDIC tables
    if let Some(schema) = builtin_dmo_schemas()
        .into_iter()
        .find(|s| s.name == symbol_up)
    {
        return Some(DefinitionLocation {
            file: format!("{}.tabl.abap", schema.name.to_ascii_lowercase()),
            symbol: schema.name,
            kind: "table".into(),
            line: 1,
            column: 1,
            end_line: 1,
            end_column: 1,
            detail: Some("Built-in /DMO/ Flight Reference Table".into()),
        });
    }

    None
}

enum ResolvedTarget {
    LocalVar {
        def: DefinitionLocation,
        scope_file: String,
        scope_span: Span,
    },
    Parameter {
        def: DefinitionLocation,
        owner: String,
        method_name: String,
    },
    Method {
        def: DefinitionLocation,
        owner: String,
        method_name: String,
    },
    Member {
        def: DefinitionLocation,
        owner: String,
    },
    StructField {
        def: DefinitionLocation,
    },
    Global {
        def: DefinitionLocation,
    },
    UnresolvedGlobal {
        symbol: String,
    },
}

impl ResolvedTarget {
    fn into_definition(self) -> Option<DefinitionLocation> {
        match self {
            Self::LocalVar { def, .. }
            | Self::Parameter { def, .. }
            | Self::Method { def, .. }
            | Self::Member { def, .. }
            | Self::StructField { def }
            | Self::Global { def } => Some(def),
            Self::UnresolvedGlobal { .. } => None,
        }
    }
}

fn resolve_target_at(
    ws: &HirWorkspace,
    idx: &WorkspaceNavIndex,
    files: &[SourceFileInput],
    target_file: &str,
    line: u32,
    column: u32,
) -> Option<ResolvedTarget> {
    let resolved_file = if target_file.is_empty() {
        files.first()?.name.as_str()
    } else {
        files
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(target_file))?
            .name
            .as_str()
    };

    // 1. CDS / DDIC table target file
    if let Some(cds) = idx
        .cds_files
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(resolved_file))
    {
        let byte_pos = line_col_1based_to_byte_offset(cds.src.text(), line, column);
        let (sym_up, _) = find_cds_token_at(&cds.root, byte_pos)?;
        if let Some(def) = resolve_top_level_symbol(idx, files, &sym_up, false) {
            return Some(ResolvedTarget::Global { def });
        }
        return Some(ResolvedTarget::UnresolvedGlobal { symbol: sym_up });
    }

    // 2. ABAP target file
    let abap = idx
        .abap_files
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(resolved_file))?;
    let text = abap.src.text();
    let byte_pos = line_col_1based_to_byte_offset(text, line, column);
    let cursor = inspect_abap_cursor_token(&abap.root, byte_pos)?;
    let sym = &cursor.text_upper;
    let env = build_method_env_exact(
        ws,
        &abap.name,
        byte_pos as u32,
        cursor.enclosing_class.as_deref(),
        cursor.enclosing_method.as_deref(),
    );

    // Special case: cursor directly inside `METHODS foo IMPORTING iv_x TYPE i.`
    if let Some((ref decl_owner, ref decl_method)) = cursor.in_method_decl_header {
        if matches!(cursor.context, NavTokenContext::Bare { .. })
            && let Some((def, own, mn)) =
                resolve_param_def(ws, idx, files, decl_owner, decl_method, sym)
        {
            return Some(ResolvedTarget::Parameter {
                def,
                owner: own,
                method_name: mn,
            });
        }
        let short_decl = decl_method
            .rsplit_once('~')
            .map_or(decl_method.as_str(), |(_, r)| r);
        if (sym == decl_method || sym == short_decl)
            && let Some((def, own, mn)) =
                resolve_method_def(ws, idx, files, decl_owner, decl_method)
        {
            return Some(ResolvedTarget::Method {
                def,
                owner: own,
                method_name: mn,
            });
        }
    }

    // Special case: cursor on `METHOD foo.` or `METHOD intf~foo.` header
    if cursor.in_method_impl_header
        && let (Some(cn), Some(mn)) = (&cursor.enclosing_class, &cursor.enclosing_method)
    {
        if matches!(
            cursor.context,
            NavTokenContext::Bare {
                followed_by_tilde: true,
                ..
            }
        ) && let Some(def) = resolve_top_level_symbol(idx, files, sym, false)
        {
            return Some(ResolvedTarget::Global { def });
        }
        if let Some((def, own, mname)) = resolve_method_def(ws, idx, files, cn, mn) {
            return Some(ResolvedTarget::Method {
                def,
                owner: own,
                method_name: mname,
            });
        }
    }

    // Special case: cursor on `CLASS zcl_foo IMPLEMENTATION.`
    if cursor.in_class_impl_header
        && let Some(def) = resolve_top_level_symbol(idx, files, sym, false)
    {
        return Some(ResolvedTarget::Global { def });
    }

    match &cursor.context {
        NavTokenContext::InstanceMember {
            receiver_before_byte,
        } => {
            let rty = resolve_receiver_type_nav(ws, &env, text, *receiver_before_byte);
            if let AbapType::ObjRef(nominal) = rty {
                if let Some((def, own, mn)) = resolve_method_def(ws, idx, files, &nominal, sym) {
                    return Some(ResolvedTarget::Method {
                        def,
                        owner: own,
                        method_name: mn,
                    });
                }
                if let Some((def, own)) = resolve_member_def(ws, idx, files, &nominal, sym, false) {
                    return Some(ResolvedTarget::Member { def, owner: own });
                }
            }
            Some(ResolvedTarget::UnresolvedGlobal {
                symbol: sym.clone(),
            })
        }
        NavTokenContext::StaticMember { owner } => {
            if let Some((def, own, mn)) = resolve_method_def(ws, idx, files, owner, sym) {
                return Some(ResolvedTarget::Method {
                    def,
                    owner: own,
                    method_name: mn,
                });
            }
            if let Some((def, own)) = resolve_member_def(ws, idx, files, owner, sym, true) {
                return Some(ResolvedTarget::Member { def, owner: own });
            }
            Some(ResolvedTarget::UnresolvedGlobal {
                symbol: sym.clone(),
            })
        }
        NavTokenContext::InterfaceMember {
            interface_name,
            receiver_before_byte,
        } => {
            // If `lo->zif~meth`, prefer the implementation in `lo`'s class!
            if let Some(rb) = receiver_before_byte
                && let AbapType::ObjRef(nominal) = resolve_receiver_type_nav(ws, &env, text, *rb)
            {
                let qualified = format!("{interface_name}~{sym}");
                if let Some((def, own, mn)) =
                    resolve_method_def(ws, idx, files, &nominal, &qualified)
                {
                    return Some(ResolvedTarget::Method {
                        def,
                        owner: own,
                        method_name: mn,
                    });
                }
            }
            if let Some((def, own, mn)) = resolve_method_def(ws, idx, files, interface_name, sym) {
                return Some(ResolvedTarget::Method {
                    def,
                    owner: own,
                    method_name: mn,
                });
            }
            if let Some((def, own)) = resolve_member_def(ws, idx, files, interface_name, sym, true)
            {
                return Some(ResolvedTarget::Member { def, owner: own });
            }
            Some(ResolvedTarget::UnresolvedGlobal {
                symbol: format!("{interface_name}~{sym}"),
            })
        }
        NavTokenContext::StructField { base_before_byte } => {
            let bty = resolve_receiver_type_nav(ws, &env, text, *base_before_byte);
            if let AbapType::Struct(st) = bty
                && let Some(sname) = &st.name
            {
                let sname_up = sname.to_ascii_uppercase();
                if let Some(sf) = idx
                    .struct_fields
                    .iter()
                    .find(|f| f.struct_name == sname_up && f.field_name == *sym)
                {
                    return Some(ResolvedTarget::StructField {
                        def: idx.make_def_loc(
                            &sf.file,
                            sf.field_name.clone(),
                            "attribute",
                            sf.span,
                            Some(format!("field of {}", sname.to_ascii_lowercase())),
                            files,
                        ),
                    });
                }
            }
            Some(ResolvedTarget::UnresolvedGlobal {
                symbol: sym.clone(),
            })
        }
        NavTokenContext::Bare {
            followed_by_lparen,
            followed_by_tilde,
        } => {
            // `zif_calc~add` when clicking `zif_calc` -> jump straight to `INTERFACE zif_calc`!
            if *followed_by_tilde
                && let Some(def) = resolve_top_level_symbol(idx, files, sym, false)
            {
                return Some(ResolvedTarget::Global { def });
            }

            // Priority 1: Enclosing method's local variable / inline DATA/FINAL/FIELD-SYMBOL / parameter / local TYPES
            let is_scratchpad = cursor.enclosing_class.is_none()
                && cursor.enclosing_method_block.is_none()
                && ws.mode == crate::model::ExecutionMode::Scratchpad;

            if !*followed_by_lparen
                && let Some(scope_node) = cursor
                    .enclosing_method_block
                    .as_ref()
                    .or(is_scratchpad.then_some(&abap.root))
            {
                let locals = collect_local_declarations(scope_node);
                if let Some(loc_decl) = locals.iter().find(|l| l.name == *sym) {
                    let sr = scope_node.text_range();
                    let detail = env
                        .symbols
                        .get(sym)
                        .map(|s| format!("{}: {}", s.category, s.ty.label()))
                        .or_else(|| loc_decl.detail.clone());
                    let def = idx.make_def_loc(
                        &abap.name,
                        loc_decl.name.clone(),
                        loc_decl.kind,
                        loc_decl.span,
                        detail,
                        files,
                    );
                    return Some(ResolvedTarget::LocalVar {
                        def,
                        scope_file: abap.name.clone(),
                        scope_span: Span::new(sr.start().into(), sr.end().into()),
                    });
                }

                // Check enclosing method's parameters (`IMPORTING`/`EXPORTING`/`CHANGING`/`RETURNING`)
                if let (Some(cn), Some(mn)) = (&cursor.enclosing_class, &cursor.enclosing_method)
                    && let Some((def, own, mname)) = resolve_param_def(ws, idx, files, cn, mn, sym)
                {
                    return Some(ResolvedTarget::Parameter {
                        def,
                        owner: own,
                        method_name: mname,
                    });
                }
            }

            // Priority 2: Bare method call `foo(` on current class (walking inheritance & ALIASES)
            if *followed_by_lparen
                && let Some(cn) = &cursor.enclosing_class
                && let Some((def, own, mn)) = resolve_method_def(ws, idx, files, cn, sym)
            {
                return Some(ResolvedTarget::Method {
                    def,
                    owner: own,
                    method_name: mn,
                });
            }

            // Priority 3: Class / superclass / interface attribute, constant, or local class TYPE
            if let Some(cn) = &cursor.enclosing_class
                && let Some((def, own)) = resolve_member_def(ws, idx, files, cn, sym, true)
            {
                return Some(ResolvedTarget::Member { def, owner: own });
            }

            // Also bare method name without `(` (e.g. inside `CALL METHOD foo` or `ALIASES`)
            if let Some(cn) = &cursor.enclosing_class
                && let Some((def, own, mn)) = resolve_method_def(ws, idx, files, cn, sym)
            {
                return Some(ResolvedTarget::Method {
                    def,
                    owner: own,
                    method_name: mn,
                });
            }

            // Priority 4: Class / interface / CDS View Entity / BDEF / DDIC table / workspace global type
            if let Some(def) = resolve_top_level_symbol(idx, files, sym, false) {
                return Some(ResolvedTarget::Global { def });
            }

            if let Some(decl) = idx
                .member_decls
                .iter()
                .find(|d| d.kind == "type" && d.name == *sym)
            {
                return Some(ResolvedTarget::Global {
                    def: idx.make_def_loc(
                        &decl.file,
                        decl.name.clone(),
                        "type",
                        decl.span,
                        decl.detail.clone(),
                        files,
                    ),
                });
            }

            Some(ResolvedTarget::UnresolvedGlobal {
                symbol: sym.clone(),
            })
        }
    }
}

/// Resolve workspace-wide Go-to-Definition (`F3`) for the symbol at 1-based `(line, column)` in `target_file`.
#[must_use]
pub fn find_definition_at(
    files: &[SourceFileInput],
    target_file: &str,
    line: u32,
    column: u32,
) -> Option<DefinitionLocation> {
    if files.is_empty() {
        return None;
    }
    let ws = lower_workspace(files);
    let idx = WorkspaceNavIndex::build(files);
    resolve_target_at(&ws, &idx, files, target_file, line, column)?.into_definition()
}

/// Resolve workspace-wide Where-Used / Find All References (`Ctrl+Shift+G`) for the symbol at 1-based `(line, column)` in `target_file`.
#[must_use]
pub fn find_references_at(
    files: &[SourceFileInput],
    target_file: &str,
    line: u32,
    column: u32,
) -> Vec<ReferenceLocation> {
    if files.is_empty() {
        return Vec::new();
    }
    let ws = lower_workspace(files);
    let idx = WorkspaceNavIndex::build(files);
    let Some(target) = resolve_target_at(&ws, &idx, files, target_file, line, column) else {
        return Vec::new();
    };

    let mut refs = Vec::new();
    match target {
        ResolvedTarget::LocalVar {
            def,
            scope_file,
            scope_span,
        } => {
            if let Some(abap) = idx
                .abap_files
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(&scope_file))
            {
                collect_abap_local_refs(abap, scope_span, &def.symbol, Some(&def), &mut refs);
            }
        }
        ResolvedTarget::Parameter {
            def,
            owner,
            method_name,
        } => {
            // 1. Declaration occurrence itself
            if let Some(text) = idx.source_text(&def.file) {
                refs.push(ReferenceLocation {
                    file: def.file.clone(),
                    symbol: def.symbol.clone(),
                    line: def.line,
                    column: def.column,
                    end_line: def.end_line,
                    end_column: def.end_column,
                    line_preview: line_preview_at(text, def.line),
                    is_definition: true,
                });
            }
            // 2. All occurrences inside matching MethodBlock(s) (including interface implementors / subclass redefinitions)
            let short_m = method_name
                .rsplit_once('~')
                .map_or(method_name.as_str(), |(_, r)| r);
            let qualified_m = format!("{owner}~{short_m}");
            for imp in &idx.method_impls {
                let owner_match =
                    is_nominal_related(&ws, &imp.owner, &owner) || imp.name == qualified_m;
                let name_match = imp.name == method_name
                    || imp.name == qualified_m
                    || (imp.owner == owner && imp.name == short_m);
                if owner_match
                    && name_match
                    && let Some(abap) = idx
                        .abap_files
                        .iter()
                        .find(|f| f.name.eq_ignore_ascii_case(&imp.file))
                {
                    collect_abap_local_refs(
                        abap,
                        imp.block_span,
                        &def.symbol,
                        Some(&def),
                        &mut refs,
                    );
                }
            }
        }
        ResolvedTarget::Method {
            def,
            owner,
            method_name,
        } => {
            let short_m = method_name
                .rsplit_once('~')
                .map_or(method_name.as_str(), |(_, r)| r)
                .to_owned();
            // Collect aliases in the workspace that map to this method
            let mut match_names: HashSet<String> = HashSet::new();
            match_names.insert(short_m.clone());
            for cls in &ws.classes {
                for (al, tgt) in &cls.aliases {
                    let tgt_short = tgt.rsplit_once('~').map_or(tgt.as_str(), |(_, r)| r);
                    if tgt == &method_name
                        || (tgt_short == short_m
                            && (tgt.starts_with(&format!("{owner}~"))
                                || is_nominal_related(&ws, &cls.name, &owner)))
                    {
                        match_names.insert(al.clone());
                    }
                }
            }
            for abap in &idx.abap_files {
                collect_abap_method_refs(&ws, abap, &owner, &match_names, &def, &mut refs);
            }
        }
        ResolvedTarget::Member { def, owner } => {
            for abap in &idx.abap_files {
                collect_abap_member_refs(&ws, abap, &owner, &def, &mut refs);
            }
        }
        ResolvedTarget::StructField { def } => {
            for abap in &idx.abap_files {
                let li = LineIndex::new(abap.src.text());
                for elem in abap.root.descendants_with_tokens() {
                    let NodeOrToken::Token(tok) = elem else {
                        continue;
                    };
                    if !matches!(tok.kind(), AK::Ident | AK::Word | AK::Keyword)
                        || !tok.text().eq_ignore_ascii_case(&def.symbol)
                    {
                        continue;
                    }
                    let r = tok.text_range();
                    let s = li.position(r.start().into());
                    let e = li.position(r.end().into());
                    let is_def =
                        matches_def_pos(Some(&def), &abap.name, s.line, s.column, e.column);
                    let after_dash = tok.prev_token().is_some_and(|p| p.kind() == AK::Dash);
                    if is_def || after_dash {
                        push_abap_token_ref(abap, &li, &tok, &def.symbol, Some(&def), &mut refs);
                    }
                }
            }
        }
        ResolvedTarget::Global { def } => {
            let allow_after_fat_arrow = def.kind == "type";
            for abap in &idx.abap_files {
                collect_abap_global_refs(
                    abap,
                    &def.symbol,
                    allow_after_fat_arrow,
                    Some(&def),
                    &mut refs,
                );
            }
            for cds in &idx.cds_files {
                collect_cds_refs(cds, &def.symbol, Some(&def), &mut refs);
            }
        }
        ResolvedTarget::UnresolvedGlobal { symbol } => {
            let short = symbol.rsplit_once('~').map_or(symbol.as_str(), |(_, r)| r);
            for abap in &idx.abap_files {
                collect_abap_global_refs(abap, short, true, None, &mut refs);
            }
            for cds in &idx.cds_files {
                collect_cds_refs(cds, short, None, &mut refs);
            }
        }
    }

    // Deduplicate by (file, line, column) preferring `is_definition == true`, then sort deterministically.
    refs.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| b.is_definition.cmp(&a.is_definition))
    });
    refs.dedup_by(|a, b| a.file == b.file && a.line == b.line && a.column == b.column);
    refs
}

fn is_nominal_related(ws: &HirWorkspace, sub: &str, base: &str) -> bool {
    if sub.eq_ignore_ascii_case(base) {
        return true;
    }
    let mut cur = Some(sub.to_ascii_uppercase());
    let base_up = base.to_ascii_uppercase();
    let mut visited = HashSet::new();
    while let Some(c) = cur.take() {
        if !visited.insert(c.clone()) {
            break;
        }
        if c == base_up {
            return true;
        }
        if let Some(cdef) = ws.classes.iter().find(|x| x.name == c) {
            if cdef.interfaces.iter().any(|i| i == &base_up) {
                return true;
            }
            cur.clone_from(&cdef.superclass);
        }
    }
    false
}

fn is_preceded_by_member_selector(tok: &abap_cloud_syntax::abap::SyntaxToken) -> bool {
    let Some(pt) = tok.prev_token() else {
        return false;
    };
    if pt.kind() == AK::Selector && matches!(pt.text(), "->" | "=>" | "~") {
        return true;
    }
    if pt.kind() == AK::Dash
        && pt
            .prev_token()
            .is_some_and(|before| !before.kind().is_trivia())
    {
        return true;
    }
    false
}

fn is_named_call_arg_label(tok: &abap_cloud_syntax::abap::SyntaxToken) -> bool {
    // Check if next non-trivia token is `=` inside `foo( name = val )`
    let mut next = tok.next_token();
    while let Some(t) = next {
        if t.kind().is_trivia() {
            next = t.next_token();
            continue;
        }
        if t.kind() == AK::Operator && t.text() == "=" {
            // Walk back to see if we are inside a call's `(` preceded by a method/func ident
            let mut cur = tok.prev_token();
            let mut depth = 0i32;
            while let Some(p) = cur {
                match p.kind() {
                    AK::RParen => depth += 1,
                    AK::LParen => {
                        if depth == 0 {
                            if let Some(callee) = p.prev_token()
                                && matches!(callee.kind(), AK::Ident | AK::Word | AK::Keyword)
                            {
                                let up = callee.text().to_ascii_uppercase();
                                return !matches!(up.as_str(), "DATA" | "FINAL" | "IF" | "WHERE");
                            }
                            return false;
                        }
                        depth -= 1;
                    }
                    AK::Period => return false,
                    _ => {}
                }
                cur = p.prev_token();
            }
        }
        return false;
    }
    false
}

fn matches_def_pos(
    def: Option<&DefinitionLocation>,
    file: &str,
    line: u32,
    col: u32,
    end_col: u32,
) -> bool {
    let Some(d) = def else {
        return false;
    };
    if !d.file.eq_ignore_ascii_case(file) || d.line != line {
        return false;
    }
    // Exact start match, or token sits inside a qualified def span like `METHOD intf~foo`
    d.column == col || (col >= d.column && end_col <= d.end_column)
}

fn push_abap_token_ref(
    abap: &ParsedAbapFile,
    li: &LineIndex<'_>,
    tok: &abap_cloud_syntax::abap::SyntaxToken,
    symbol: &str,
    def: Option<&DefinitionLocation>,
    refs: &mut Vec<ReferenceLocation>,
) {
    let r = tok.text_range();
    let s = li.position(r.start().into());
    let e = li.position(r.end().into());
    let is_def = matches_def_pos(def, &abap.name, s.line, s.column, e.column);
    refs.push(ReferenceLocation {
        file: abap.name.clone(),
        symbol: symbol.to_owned(),
        line: s.line,
        column: s.column,
        end_line: e.line,
        end_column: e.column,
        line_preview: line_preview_at(abap.src.text(), s.line),
        is_definition: is_def,
    });
}

fn collect_abap_local_refs(
    abap: &ParsedAbapFile,
    scope_span: Span,
    target_up: &str,
    def: Option<&DefinitionLocation>,
    refs: &mut Vec<ReferenceLocation>,
) {
    let li = LineIndex::new(abap.src.text());
    for elem in abap.root.descendants_with_tokens() {
        let NodeOrToken::Token(tok) = elem else {
            continue;
        };
        if !matches!(tok.kind(), AK::Ident | AK::Word | AK::Keyword) {
            continue;
        }
        let s: u32 = tok.text_range().start().into();
        let e: u32 = tok.text_range().end().into();
        if s < scope_span.start || e > scope_span.end {
            continue;
        }
        if !tok.text().eq_ignore_ascii_case(target_up) {
            continue;
        }
        if tok.kind() == AK::Keyword && is_structural_abap_keyword(target_up) {
            continue;
        }
        if is_preceded_by_member_selector(&tok) || is_named_call_arg_label(&tok) {
            continue;
        }
        push_abap_token_ref(abap, &li, &tok, target_up, def, refs);
    }
}

fn collect_abap_method_refs(
    ws: &HirWorkspace,
    abap: &ParsedAbapFile,
    owner: &str,
    match_names: &HashSet<String>,
    def: &DefinitionLocation,
    refs: &mut Vec<ReferenceLocation>,
) {
    let text = abap.src.text();
    let li = LineIndex::new(text);

    for elem in abap.root.descendants_with_tokens() {
        let NodeOrToken::Token(tok) = elem else {
            continue;
        };
        if !matches!(tok.kind(), AK::Ident | AK::Word | AK::Keyword) {
            continue;
        }
        let up = tok.text().to_ascii_uppercase();
        if !match_names.contains(&up) {
            continue;
        }

        let prev_imm = tok.prev_token();
        let next_imm = tok.next_token();

        // 1. Preceded by `=>`
        if let Some(ref pt) = prev_imm
            && pt.kind() == AK::Selector
            && pt.text() == "=>"
        {
            if let Some(cls_tok) = pt.prev_token() {
                let lhs = cls_tok.text().to_ascii_uppercase();
                if is_nominal_related(ws, &lhs, owner) || is_nominal_related(ws, owner, &lhs) {
                    push_abap_token_ref(abap, &li, &tok, &def.symbol, Some(def), refs);
                }
            }
            continue;
        }

        // 2. Preceded by `~`
        if let Some(ref pt) = prev_imm
            && pt.kind() == AK::Selector
            && pt.text() == "~"
        {
            if let Some(intf_tok) = pt.prev_token() {
                let intf = intf_tok.text().to_ascii_uppercase();
                if is_nominal_related(ws, owner, &intf) || is_nominal_related(ws, &intf, owner) {
                    push_abap_token_ref(abap, &li, &tok, &def.symbol, Some(def), refs);
                }
            }
            continue;
        }

        // 3. Preceded by `->`
        if let Some(ref pt) = prev_imm
            && pt.kind() == AK::Selector
            && pt.text() == "->"
        {
            let enclosing = enclosing_class_and_method_for_token(&tok);
            let env = build_method_env_exact(
                ws,
                &abap.name,
                u32::from(tok.text_range().start()),
                enclosing.0.as_deref(),
                enclosing.1.as_deref(),
            );
            let rty = resolve_receiver_type_nav(ws, &env, text, pt.text_range().start().into());
            let compatible = match rty {
                AbapType::ObjRef(nom) => {
                    is_nominal_related(ws, &nom, owner) || is_nominal_related(ws, owner, &nom)
                }
                _ => false,
            };
            if compatible {
                push_abap_token_ref(abap, &li, &tok, &def.symbol, Some(def), refs);
            }
            continue;
        }

        // Skip struct fields (`ls-field`)
        if is_preceded_by_member_selector(&tok) {
            continue;
        }

        // 4. Bare occurrence inside the owning class / interface / subclass:
        //    - `METHODS <name>` / `CLASS-METHODS <name>` / `METHOD <name>`
        //    - `ALIASES <al> FOR ...`
        //    - bare call `<name>(`
        let (enc_cls, _) = enclosing_class_and_method_for_token(&tok);
        let in_related_class = enc_cls
            .as_deref()
            .is_some_and(|c| is_nominal_related(ws, c, owner) || is_nominal_related(ws, owner, c));
        if !in_related_class {
            continue;
        }

        let in_method_stmt = tok.parent_ancestors().any(|a| {
            matches!(
                a.kind(),
                AK::MethodsStmt | AK::ClassMethodsStmt | AK::MethodStmt | AK::AliasesStmt
            ) || (a.kind() == AK::ChainStmt
                && collect_abap_sig_tokens(&a).first().is_some_and(|f| {
                    f.text().eq_ignore_ascii_case("METHODS")
                        || f.text().eq_ignore_ascii_case("CLASS-METHODS")
                        || f.text().eq_ignore_ascii_case("ALIASES")
                }))
        });
        let followed_by_lparen = next_imm.as_ref().is_some_and(|n| n.kind() == AK::LParen);
        if in_method_stmt || followed_by_lparen {
            push_abap_token_ref(abap, &li, &tok, &def.symbol, Some(def), refs);
        }
    }
}

fn collect_abap_member_refs(
    ws: &HirWorkspace,
    abap: &ParsedAbapFile,
    owner: &str,
    def: &DefinitionLocation,
    refs: &mut Vec<ReferenceLocation>,
) {
    let text = abap.src.text();
    let li = LineIndex::new(text);
    let target_up = &def.symbol;

    for elem in abap.root.descendants_with_tokens() {
        let NodeOrToken::Token(tok) = elem else {
            continue;
        };
        if !matches!(tok.kind(), AK::Ident | AK::Word | AK::Keyword) {
            continue;
        }
        if !tok.text().eq_ignore_ascii_case(target_up) {
            continue;
        }

        let prev_imm = tok.prev_token();
        if let Some(ref pt) = prev_imm
            && pt.kind() == AK::Selector
        {
            match pt.text() {
                "=>" | "~" => {
                    if let Some(lhs_tok) = pt.prev_token() {
                        let lhs = lhs_tok.text().to_ascii_uppercase();
                        if is_nominal_related(ws, &lhs, owner)
                            || is_nominal_related(ws, owner, &lhs)
                        {
                            push_abap_token_ref(abap, &li, &tok, target_up, Some(def), refs);
                        }
                    }
                    continue;
                }
                "->" => {
                    let enclosing = enclosing_class_and_method_for_token(&tok);
                    let env = build_method_env_exact(
                        ws,
                        &abap.name,
                        u32::from(tok.text_range().start()),
                        enclosing.0.as_deref(),
                        enclosing.1.as_deref(),
                    );
                    let rty =
                        resolve_receiver_type_nav(ws, &env, text, pt.text_range().start().into());
                    if let AbapType::ObjRef(nom) = rty
                        && (is_nominal_related(ws, &nom, owner)
                            || is_nominal_related(ws, owner, &nom))
                    {
                        push_abap_token_ref(abap, &li, &tok, target_up, Some(def), refs);
                    }
                    continue;
                }
                _ => {}
            }
        }

        // Bare occurrence inside the owning class / interface / subclass (not shadowed by local var!)
        if is_preceded_by_member_selector(&tok) || is_named_call_arg_label(&tok) {
            continue;
        }
        let (enc_cls, _) = enclosing_class_and_method_for_token(&tok);
        let in_related = enc_cls
            .as_deref()
            .is_some_and(|c| is_nominal_related(ws, c, owner) || is_nominal_related(ws, owner, c));
        if !in_related {
            continue;
        }
        if let Some(mblock) = tok.parent_ancestors().find(|a| a.kind() == AK::MethodBlock)
            && collect_local_declarations(&mblock)
                .iter()
                .any(|l| l.name == *target_up)
        {
            continue;
        }
        push_abap_token_ref(abap, &li, &tok, target_up, Some(def), refs);
    }
}

fn collect_abap_global_refs(
    abap: &ParsedAbapFile,
    target_up: &str,
    allow_after_fat_arrow: bool,
    def: Option<&DefinitionLocation>,
    refs: &mut Vec<ReferenceLocation>,
) {
    let li = LineIndex::new(abap.src.text());
    for elem in abap.root.descendants_with_tokens() {
        let NodeOrToken::Token(tok) = elem else {
            continue;
        };
        if !matches!(tok.kind(), AK::Ident | AK::Word) {
            continue;
        }
        if !tok.text().eq_ignore_ascii_case(target_up) {
            continue;
        }
        if let Some(pt) = tok.prev_token() {
            if pt.kind() == AK::Selector {
                if pt.text() == "->" || pt.text() == "~" {
                    continue;
                }
                if pt.text() == "=>" && !allow_after_fat_arrow {
                    continue;
                }
            } else if pt.kind() == AK::Dash
                && pt
                    .prev_token()
                    .is_some_and(|before| !before.kind().is_trivia())
            {
                continue;
            }
        }
        push_abap_token_ref(abap, &li, &tok, target_up, def, refs);
    }
}

fn collect_cds_refs(
    cds: &ParsedCdsFile,
    target_up: &str,
    def: Option<&DefinitionLocation>,
    refs: &mut Vec<ReferenceLocation>,
) {
    let li = LineIndex::new(cds.src.text());
    for elem in cds.root.descendants_with_tokens() {
        let NodeOrToken::Token(tok) = elem else {
            continue;
        };
        if tok.kind() != CK::Ident {
            continue;
        }
        if !tok.text().eq_ignore_ascii_case(target_up) {
            continue;
        }
        let r = tok.text_range();
        let s = li.position(r.start().into());
        let e = li.position(r.end().into());
        let is_def = matches_def_pos(def, &cds.name, s.line, s.column, e.column);
        refs.push(ReferenceLocation {
            file: cds.name.clone(),
            symbol: target_up.to_owned(),
            line: s.line,
            column: s.column,
            end_line: e.line,
            end_column: e.column,
            line_preview: line_preview_at(cds.src.text(), s.line),
            is_definition: is_def,
        });
    }
}

fn enclosing_class_and_method_for_token(
    tok: &abap_cloud_syntax::abap::SyntaxToken,
) -> (Option<String>, Option<String>) {
    let mut cls = None;
    let mut meth = None;
    for anc in tok.parent_ancestors() {
        match anc.kind() {
            AK::MethodBlock if meth.is_none() => {
                meth = extract_method_impl_name(&anc).map(|(n, _)| n);
            }
            AK::ClassImplementationBlock if cls.is_none() => {
                cls =
                    extract_header_name(&anc, AK::ClassImplementationStmt, "CLASS").map(|(n, _)| n);
            }
            AK::ClassDefinitionBlock if cls.is_none() => {
                cls = extract_header_name(&anc, AK::ClassDefinitionStmt, "CLASS").map(|(n, _)| n);
            }
            AK::InterfaceBlock if cls.is_none() => {
                cls = extract_header_name(&anc, AK::InterfaceStmt, "INTERFACE").map(|(n, _)| n);
            }
            _ => {}
        }
    }
    (cls, meth)
}

// ─── 7. Signature Help (`signature_help_at`) ─────────────────────────────────

#[derive(Debug, Clone)]
enum CallSiteKind {
    InstanceMethod {
        receiver_before_byte: usize,
        method_upper: String,
        display_name: String,
    },
    StaticMethod {
        owner_upper: String,
        method_upper: String,
        display_name: String,
    },
    InterfaceMethod {
        interface_upper: String,
        receiver_before_byte: Option<usize>,
        method_upper: String,
        display_name: String,
    },
    Constructor {
        class_upper: String,
        inferred_before_byte: Option<usize>,
    },
    Bare {
        name_upper: String,
        display_name: String,
    },
}

/// Resolve Signature Help for the innermost unclosed call expression enclosing 1-based `(line, column)`.
#[must_use]
pub fn signature_help_at(
    files: &[SourceFileInput],
    target_file: &str,
    line: u32,
    column: u32,
) -> Option<SignatureHelp> {
    if files.is_empty() {
        return None;
    }
    let file = if target_file.is_empty() {
        files.first()?
    } else {
        files
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(target_file))?
    };

    let src = SourceText::from_normalized(&file.content);
    let text = src.text();
    if is_ddic_table_file(&file.name, text)
        || detect_cds_dialect_with_content(&file.name, text).is_some()
    {
        return None;
    }

    let byte_pos = line_col_1based_to_byte_offset(text, line, column);
    let parse = abap_cloud_syntax::abap::parse(&src);
    let root = parse.syntax();

    // Reject if cursor is strictly inside a comment token.
    for elem in root.descendants_with_tokens() {
        let NodeOrToken::Token(tok) = elem else {
            continue;
        };
        let s: usize = tok.text_range().start().into();
        let e: usize = tok.text_range().end().into();
        if s <= byte_pos && byte_pos < e {
            if matches!(
                tok.kind(),
                AK::StarComment | AK::QuoteComment | AK::DocComment | AK::PseudoComment
            ) {
                return None;
            }
            break;
        }
        if s > byte_pos {
            break;
        }
    }

    // Collect all non-trivia tokens whose start byte is strictly before cursor.
    let tokens_before: Vec<abap_cloud_syntax::abap::SyntaxToken> = root
        .descendants_with_tokens()
        .filter_map(|e| match e {
            NodeOrToken::Token(t)
                if !t.kind().is_trivia() && usize::from(t.text_range().start()) < byte_pos =>
            {
                Some(t)
            }
            _ => None,
        })
        .collect();

    if tokens_before.is_empty() {
        return None;
    }

    let (lparen_idx, call_kind) = find_enclosing_call(&tokens_before, text)?;
    let lparen_tok = &tokens_before[lparen_idx];
    let (enc_cls, enc_meth) = enclosing_class_and_method_for_token(lparen_tok);

    let ws = lower_workspace(files);
    let env = build_method_env_exact(
        &ws,
        &file.name,
        u32::from(lparen_tok.text_range().start()),
        enc_cls.as_deref(),
        enc_meth.as_deref(),
    );

    let (callable_name, label, parameters, documentation) =
        resolve_call_signature(&ws, &env, text, enc_cls.as_deref(), &call_kind)?;

    let arg_tokens = &tokens_before[lparen_idx + 1..];
    let active_parameter = compute_active_parameter(arg_tokens, &parameters);

    Some(SignatureHelp {
        label,
        callable_name,
        active_parameter,
        parameters,
        documentation,
    })
}

fn find_enclosing_call(
    tokens: &[abap_cloud_syntax::abap::SyntaxToken],
    text: &str,
) -> Option<(usize, CallSiteKind)> {
    let mut depth = 0i32;
    let mut i = tokens.len();

    while i > 0 {
        i -= 1;
        let tok = &tokens[i];
        match tok.kind() {
            AK::RParen => depth += 1,
            AK::Period if depth == 0 => return None,
            AK::LParen => {
                if depth > 0 {
                    depth -= 1;
                    continue;
                }
                if let Some(kind) = classify_call_before_lparen(tokens, i, text) {
                    return Some((i, kind));
                }
                // Grouping `(` or non-callable constructor like `VALUE #(` — keep scanning outward!
            }
            _ => {}
        }
    }
    None
}

fn classify_call_before_lparen(
    tokens: &[abap_cloud_syntax::abap::SyntaxToken],
    lparen_idx: usize,
    text: &str,
) -> Option<CallSiteKind> {
    if lparen_idx == 0 {
        return None;
    }
    let lparen = &tokens[lparen_idx];
    let callee = &tokens[lparen_idx - 1];

    // In ABAP, a functional call attaches `(` directly to the callee (`foo(`, `NEW cls(`).
    if callee.text_range().end() != lparen.text_range().start() {
        return None;
    }

    let callee_txt = callee.text();
    let callee_up = callee_txt.to_ascii_uppercase();

    // `NEW <class>(` or `NEW #(`
    if lparen_idx >= 2 && tokens[lparen_idx - 2].text().eq_ignore_ascii_case("NEW") {
        if callee_txt == "#" {
            let new_start: usize = tokens[lparen_idx - 2].text_range().start().into();
            return Some(CallSiteKind::Constructor {
                class_upper: "#".into(),
                inferred_before_byte: Some(new_start),
            });
        }
        if matches!(callee.kind(), AK::Ident | AK::Word) {
            return Some(CallSiteKind::Constructor {
                class_upper: callee_up,
                inferred_before_byte: None,
            });
        }
        return None;
    }

    // Reject non-callable constructor expressions (`VALUE ty(`, `CONV ty(`, `COND ty(`, ...)
    if lparen_idx >= 2 {
        let prev2_up = tokens[lparen_idx - 2].text().to_ascii_uppercase();
        if matches!(
            prev2_up.as_str(),
            "VALUE"
                | "CONV"
                | "COND"
                | "SWITCH"
                | "REDUCE"
                | "FILTER"
                | "CORRESPONDING"
                | "EXACT"
                | "CAST"
                | "REF"
        ) {
            return None;
        }
    }

    if !matches!(callee.kind(), AK::Ident | AK::Word | AK::Keyword) {
        return None;
    }

    // Check immediate selector before callee (`~`, `->`, `=>`)
    if let Some(prev_imm) = callee.prev_token()
        && prev_imm.kind() == AK::Selector
    {
        match prev_imm.text() {
            "~" => {
                if let Some(intf_tok) = prev_imm.prev_token()
                    && matches!(intf_tok.kind(), AK::Ident | AK::Word | AK::Keyword)
                {
                    let intf_up = intf_tok.text().to_ascii_uppercase();
                    let receiver_before_byte = intf_tok.prev_token().and_then(|before_intf| {
                        if before_intf.kind() == AK::Selector && before_intf.text() == "->" {
                            Some(usize::from(before_intf.text_range().start()))
                        } else {
                            None
                        }
                    });
                    let display = format!(
                        "{}~{}",
                        intf_tok.text().to_ascii_lowercase(),
                        callee_txt.to_ascii_lowercase()
                    );
                    return Some(CallSiteKind::InterfaceMethod {
                        interface_upper: intf_up,
                        receiver_before_byte,
                        method_upper: callee_up,
                        display_name: display,
                    });
                }
            }
            "->" => {
                return Some(CallSiteKind::InstanceMethod {
                    receiver_before_byte: prev_imm.text_range().start().into(),
                    method_upper: callee_up,
                    display_name: callee_txt.to_ascii_lowercase(),
                });
            }
            "=>" => {
                let arrow_start: usize = prev_imm.text_range().start().into();
                let owner_raw = extract_trailing_ident_nav(&text[..arrow_start]);
                if !owner_raw.is_empty() {
                    return Some(CallSiteKind::StaticMethod {
                        owner_upper: owner_raw.to_ascii_uppercase(),
                        method_upper: callee_up,
                        display_name: callee_txt.to_ascii_lowercase(),
                    });
                }
            }
            _ => {}
        }
    }

    // Reject inline declarations & control-flow keywords (`DATA(`, `FINAL(`, `FIELD-SYMBOL(`, `VALUE(`, ...)
    if matches!(
        callee_up.as_str(),
        "DATA"
            | "FINAL"
            | "SYMBOL"
            | "FIELD-SYMBOL"
            | "VALUE"
            | "REFERENCE"
            | "IF"
            | "ELSEIF"
            | "WHILE"
            | "WHERE"
            | "WHEN"
            | "CASE"
            | "CHECK"
            | "ASSERT"
            | "STRICT"
    ) {
        return None;
    }

    Some(CallSiteKind::Bare {
        name_upper: callee_up,
        display_name: callee_txt.to_ascii_lowercase(),
    })
}

fn resolve_call_signature(
    ws: &HirWorkspace,
    env: &MethodEnv,
    text: &str,
    enclosing_class: Option<&str>,
    call_kind: &CallSiteKind,
) -> Option<(String, String, Vec<SignatureParamInfo>, Option<String>)> {
    match call_kind {
        CallSiteKind::InstanceMethod {
            receiver_before_byte,
            method_upper,
            display_name,
        } => {
            let AbapType::ObjRef(nominal) =
                resolve_receiver_type_nav(ws, env, text, *receiver_before_byte)
            else {
                return None;
            };
            if let Some(res) = lookup_stdlib_method_signature(ws, &nominal, method_upper, false) {
                return Some(res);
            }
            let sig = find_workspace_method_sig(ws, &nominal, method_upper, Some(false))?;
            Some(hir_method_sig_to_signature_tuple(display_name, &sig, None))
        }
        CallSiteKind::StaticMethod {
            owner_upper,
            method_upper,
            display_name,
        } => {
            if let Some(res) = lookup_stdlib_method_signature(ws, owner_upper, method_upper, true) {
                return Some(res);
            }
            let sig = find_workspace_method_sig(ws, owner_upper, method_upper, Some(true))
                .or_else(|| find_workspace_method_sig(ws, owner_upper, method_upper, None))?;
            Some(hir_method_sig_to_signature_tuple(display_name, &sig, None))
        }
        CallSiteKind::InterfaceMethod {
            interface_upper,
            receiver_before_byte,
            method_upper,
            display_name,
        } => {
            if let Some(rb) = receiver_before_byte
                && let AbapType::ObjRef(nominal) = resolve_receiver_type_nav(ws, env, text, *rb)
            {
                let qualified = format!("{interface_upper}~{method_upper}");
                if let Some(sig) = find_workspace_method_sig(ws, &nominal, &qualified, None) {
                    return Some(hir_method_sig_to_signature_tuple(display_name, &sig, None));
                }
            }
            if let Some(res) =
                lookup_stdlib_method_signature(ws, interface_upper, method_upper, false)
            {
                return Some(res);
            }
            let sig = find_workspace_method_sig(ws, interface_upper, method_upper, None)?;
            Some(hir_method_sig_to_signature_tuple(display_name, &sig, None))
        }
        CallSiteKind::Constructor {
            class_upper,
            inferred_before_byte,
        } => {
            let resolved_cls = if class_upper == "#" {
                let before = text[..inferred_before_byte.unwrap_or(0)].trim_end();
                let lhs = before.strip_suffix('=')?;
                match resolve_chain_type(&extract_trailing_chain(lhs), env) {
                    AbapType::ObjRef(c) => c,
                    _ => return None,
                }
            } else {
                class_upper.clone()
            };
            let label_head = format!("NEW {}", resolved_cls.to_ascii_lowercase());
            if let Some(sig) = find_workspace_method_sig(ws, &resolved_cls, "CONSTRUCTOR", None) {
                let (_, label, params, doc) =
                    hir_method_sig_to_signature_tuple(&label_head, &sig, None);
                return Some(("constructor".into(), label, params, doc));
            }
            if ws.classes.iter().any(|c| c.name == resolved_cls) {
                return Some((
                    "constructor".into(),
                    format!("{label_head}( )"),
                    Vec::new(),
                    Some(format!(
                        "Default constructor for `{}`.",
                        resolved_cls.to_ascii_lowercase()
                    )),
                ));
            }
            None
        }
        CallSiteKind::Bare {
            name_upper,
            display_name,
        } => {
            if let Some(cls) = enclosing_class
                && let Some(sig) = find_workspace_method_sig(ws, cls, name_upper, None)
            {
                return Some(hir_method_sig_to_signature_tuple(display_name, &sig, None));
            }
            lookup_builtin_function_signature(name_upper)
        }
    }
}

fn find_workspace_method_sig(
    ws: &HirWorkspace,
    nominal: &str,
    method_up: &str,
    static_filter: Option<bool>,
) -> Option<HirMethodSig> {
    let mut visited = HashSet::new();
    find_workspace_method_sig_inner(ws, nominal, method_up, static_filter, &mut visited)
}

fn find_workspace_method_sig_inner(
    ws: &HirWorkspace,
    nominal: &str,
    method_up: &str,
    static_filter: Option<bool>,
    visited: &mut HashSet<String>,
) -> Option<HirMethodSig> {
    let nominal_up = nominal.to_ascii_uppercase();
    let m_up = method_up.to_ascii_uppercase();

    // 1. Interface lookup (walking aliases and included sub-interfaces)
    if let Some(intf) = ws.interfaces.iter().find(|i| i.name == nominal_up) {
        if !visited.insert(format!("I:{nominal_up}:{m_up}")) {
            return None;
        }
        let target_short = m_up.rsplit_once('~').map_or(m_up.as_str(), |(_, r)| r);
        if let Some(sig) = intf
            .methods
            .iter()
            .find(|m| m.name == target_short && static_filter.is_none_or(|sf| m.is_static == sf))
        {
            return Some(sig.clone());
        }
        if let Some(aliased) = intf.aliases.get(target_short)
            && let Some((sub_intf, sub_m)) = aliased.split_once('~')
            && let Some(sig) =
                find_workspace_method_sig_inner(ws, sub_intf, sub_m, static_filter, visited)
        {
            return Some(sig);
        }
        for sub_i in &intf.interfaces {
            if let Some(sig) =
                find_workspace_method_sig_inner(ws, sub_i, target_short, static_filter, visited)
            {
                return Some(sig);
            }
        }
        return None;
    }

    // 2. Class lookup (walking class -> superclass hierarchy, ALIASES, and implemented interfaces)
    let mut cur = Some(nominal_up);
    let mut fallback_empty_redef: Option<HirMethodSig> = None;

    while let Some(cname) = cur.take() {
        if !visited.insert(format!("C:{cname}:{m_up}")) {
            break;
        }
        let Some(cdef) = ws.classes.iter().find(|c| c.name == cname) else {
            break;
        };

        let mut candidates = vec![m_up.clone()];
        if let Some(aliased) = cdef.aliases.get(&m_up)
            && !candidates.contains(aliased)
        {
            candidates.push(aliased.clone());
        }
        if !m_up.contains('~') {
            for iname in &cdef.interfaces {
                let qualified = format!("{iname}~{m_up}");
                if !candidates.contains(&qualified) {
                    candidates.push(qualified);
                }
            }
        }

        // Check declared/implemented methods on this class
        for cand in &candidates {
            if let Some(m) = cdef.methods.iter().find(|m| {
                m.sig.name == *cand && static_filter.is_none_or(|sf| m.sig.is_static == sf)
            }) {
                if m.sig.is_redefinition && m.sig.params.is_empty() {
                    if fallback_empty_redef.is_none() {
                        fallback_empty_redef = Some(m.sig.clone());
                    }
                } else {
                    return Some(m.sig.clone());
                }
            }
        }

        // Check alias targets referencing an interface method (`INTF~METH`)
        for cand in &candidates {
            if let Some((iname, short_m)) = cand.split_once('~')
                && let Some(sig) =
                    find_workspace_method_sig_inner(ws, iname, short_m, static_filter, visited)
            {
                return Some(sig);
            }
        }

        // Check implemented interfaces directly
        for iname in &cdef.interfaces {
            if let Some(sig) =
                find_workspace_method_sig_inner(ws, iname, &m_up, static_filter, visited)
            {
                return Some(sig);
            }
        }

        cur.clone_from(&cdef.superclass);
    }

    fallback_empty_redef
}

fn hir_method_sig_to_signature_tuple(
    display_name: &str,
    sig: &HirMethodSig,
    documentation: Option<String>,
) -> (String, String, Vec<SignatureParamInfo>, Option<String>) {
    let params: Vec<SignatureParamInfo> = sig
        .params
        .iter()
        .map(|p| SignatureParamInfo {
            name: p.name.to_ascii_lowercase(),
            kind: match p.kind {
                ParamKind::Importing => "IMPORTING".into(),
                ParamKind::Exporting => "EXPORTING".into(),
                ParamKind::Changing => "CHANGING".into(),
                ParamKind::Returning => "RETURNING".into(),
            },
            type_name: p.ty.label(),
            optional: p.is_optional || p.default_expr.is_some(),
        })
        .collect();
    let label = format_signature_label(display_name, &params);
    (display_name.to_owned(), label, params, documentation)
}

fn format_signature_label(callable_name: &str, params: &[SignatureParamInfo]) -> String {
    let non_ret: Vec<&SignatureParamInfo> =
        params.iter().filter(|p| p.kind != "RETURNING").collect();
    let ret = params.iter().find(|p| p.kind == "RETURNING");

    let mut inner = String::new();
    let mut last_kind: Option<&str> = None;
    for p in &non_ret {
        if last_kind != Some(p.kind.as_str()) {
            if !inner.is_empty() {
                inner.push(' ');
            }
            inner.push_str(&p.kind);
            inner.push(' ');
            last_kind = Some(p.kind.as_str());
        } else {
            inner.push_str(", ");
        }
        inner.push_str(&p.name);
        inner.push_str(" TYPE ");
        inner.push_str(&p.type_name);
        if p.optional {
            inner.push_str(" OPTIONAL");
        }
    }

    let ret_suffix = ret
        .map(|r| format!(" -> {}", r.type_name))
        .unwrap_or_default();

    if inner.is_empty() {
        format!("{callable_name}( ){ret_suffix}")
    } else {
        format!("{callable_name}( {inner} ){ret_suffix}")
    }
}

fn sig_param(name: &str, kind: &str, type_name: &str, optional: bool) -> SignatureParamInfo {
    SignatureParamInfo {
        name: name.to_owned(),
        kind: kind.to_owned(),
        type_name: type_name.to_owned(),
        optional,
    }
}

fn make_sig_tuple(
    callable_name: &str,
    params: Vec<SignatureParamInfo>,
    doc: &str,
) -> (String, String, Vec<SignatureParamInfo>, Option<String>) {
    let label = format_signature_label(callable_name, &params);
    (
        callable_name.to_owned(),
        label,
        params,
        Some(doc.to_owned()),
    )
}

fn lookup_stdlib_method_signature(
    ws: &HirWorkspace,
    nominal_up: &str,
    method_up: &str,
    is_static: bool,
) -> Option<(String, String, Vec<SignatureParamInfo>, Option<String>)> {
    if !is_static {
        if nominal_up == "IF_OO_ADT_CLASSRUN_OUT" {
            return match method_up {
                "WRITE" => Some(make_sig_tuple(
                    "write",
                    vec![
                        sig_param("data", "IMPORTING", "any", false),
                        sig_param("name", "IMPORTING", "string", true),
                        sig_param(
                            "output",
                            "RETURNING",
                            "REF TO if_oo_adt_classrun_out",
                            false,
                        ),
                    ],
                    "Write text, structure, or internal table to the ADT Console.",
                )),
                "GET" => Some(make_sig_tuple(
                    "get",
                    vec![sig_param("output", "RETURNING", "string", false)],
                    "Return accumulated ADT Console text.",
                )),
                _ => None,
            };
        }
        if (nominal_up.starts_with("CX_") || is_exception_nominal(ws, nominal_up))
            && method_up == "GET_TEXT"
        {
            return Some(make_sig_tuple(
                "get_text",
                vec![sig_param("result", "RETURNING", "string", false)],
                "Return human-readable exception message (`if_message~get_text`).",
            ));
        }
        if nominal_up == "CL_ABAP_REGEX" && method_up == "CREATE_MATCHER" {
            return Some(make_sig_tuple(
                "create_matcher",
                vec![
                    sig_param("text", "IMPORTING", "csequence", false),
                    sig_param("matcher", "RETURNING", "REF TO cl_abap_matcher", false),
                ],
                "Create a PCRE matcher over `text`.",
            ));
        }
        if nominal_up == "CL_ABAP_MATCHER" {
            return match method_up {
                "MATCH" | "FIND_NEXT" => Some(make_sig_tuple(
                    &method_up.to_ascii_lowercase(),
                    vec![sig_param("success", "RETURNING", "abap_bool", false)],
                    "Execute regex match and return `abap_true` on hit.",
                )),
                "GET_SUBMATCH" => Some(make_sig_tuple(
                    "get_submatch",
                    vec![
                        sig_param("index", "IMPORTING", "i", false),
                        sig_param("submatch", "RETURNING", "string", false),
                    ],
                    "Return captured regex group by 1-based index.",
                )),
                "REPLACE_ALL" => Some(make_sig_tuple(
                    "replace_all",
                    vec![
                        sig_param("newtext", "IMPORTING", "csequence", false),
                        sig_param("count", "RETURNING", "i", false),
                    ],
                    "Replace all matches with `newtext` and return replacement count.",
                )),
                _ => None,
            };
        }
        if nominal_up == "CL_ABAP_RANDOM_INT" && method_up == "GET_NEXT" {
            return Some(make_sig_tuple(
                "get_next",
                vec![sig_param("value", "RETURNING", "i", false)],
                "Return the next pseudo-random integer in `[min, max]`.",
            ));
        }
        if nominal_up == "CL_ABAP_CONV_IN" && method_up == "CONVERT" {
            return Some(make_sig_tuple(
                "convert",
                vec![
                    sig_param("source", "IMPORTING", "xstring", false),
                    sig_param("result", "RETURNING", "string", false),
                ],
                "Decode UTF-8 `xstring` into an ABAP `string`.",
            ));
        }
        if nominal_up == "CL_ABAP_CONV_OUT" && method_up == "CONVERT" {
            return Some(make_sig_tuple(
                "convert",
                vec![
                    sig_param("source", "IMPORTING", "csequence", false),
                    sig_param("result", "RETURNING", "xstring", false),
                ],
                "Encode ABAP `string` into a UTF-8 `xstring`.",
            ));
        }
        return None;
    }

    match nominal_up {
        "CL_ABAP_UNIT_ASSERT" => match method_up {
            "ASSERT_EQUALS" => Some(make_sig_tuple(
                "assert_equals",
                vec![
                    sig_param("act", "IMPORTING", "any", false),
                    sig_param("exp", "IMPORTING", "any", false),
                    sig_param("msg", "IMPORTING", "csequence", true),
                    sig_param("tol", "IMPORTING", "f", true),
                    sig_param("quit", "IMPORTING", "i", true),
                ],
                "Assert that `act` equals `exp` in an ABAP Unit test.",
            )),
            "ASSERT_DIFFERS" => Some(make_sig_tuple(
                "assert_differs",
                vec![
                    sig_param("act", "IMPORTING", "any", false),
                    sig_param("exp", "IMPORTING", "any", false),
                    sig_param("msg", "IMPORTING", "csequence", true),
                ],
                "Assert that `act` differs from `exp`.",
            )),
            "ASSERT_TRUE" | "ASSERT_FALSE" => Some(make_sig_tuple(
                &method_up.to_ascii_lowercase(),
                vec![
                    sig_param("act", "IMPORTING", "abap_bool", false),
                    sig_param("msg", "IMPORTING", "csequence", true),
                ],
                "Assert boolean condition in an ABAP Unit test.",
            )),
            "ASSERT_INITIAL" | "ASSERT_NOT_INITIAL" => Some(make_sig_tuple(
                &method_up.to_ascii_lowercase(),
                vec![
                    sig_param("act", "IMPORTING", "any", false),
                    sig_param("msg", "IMPORTING", "csequence", true),
                ],
                "Assert whether a value is initial.",
            )),
            "ASSERT_BOUND" | "ASSERT_NOT_BOUND" => Some(make_sig_tuple(
                &method_up.to_ascii_lowercase(),
                vec![
                    sig_param("act", "IMPORTING", "ref", false),
                    sig_param("msg", "IMPORTING", "csequence", true),
                ],
                "Assert whether a reference is bound.",
            )),
            "ASSERT_SUBRC" => Some(make_sig_tuple(
                "assert_subrc",
                vec![
                    sig_param("exp", "IMPORTING", "i", true),
                    sig_param("act", "IMPORTING", "i", true),
                    sig_param("msg", "IMPORTING", "csequence", true),
                ],
                "Assert `sy-subrc` matches expected return code.",
            )),
            "FAIL" => Some(make_sig_tuple(
                "fail",
                vec![
                    sig_param("msg", "IMPORTING", "csequence", true),
                    sig_param("detail", "IMPORTING", "csequence", true),
                ],
                "Unconditionally fail the current ABAP Unit test.",
            )),
            _ => None,
        },
        "CL_ABAP_TYPEDESCR" => match method_up {
            "DESCRIBE_BY_DATA" => Some(make_sig_tuple(
                "describe_by_data",
                vec![
                    sig_param("p_data", "IMPORTING", "any", false),
                    sig_param(
                        "p_descr_ref",
                        "RETURNING",
                        "REF TO cl_abap_typedescr",
                        false,
                    ),
                ],
                "Return RTTI type descriptor for a data object.",
            )),
            "DESCRIBE_BY_NAME" => Some(make_sig_tuple(
                "describe_by_name",
                vec![
                    sig_param("p_name", "IMPORTING", "csequence", false),
                    sig_param(
                        "p_descr_ref",
                        "RETURNING",
                        "REF TO cl_abap_typedescr",
                        false,
                    ),
                ],
                "Return RTTI type descriptor by DDIC or local type name.",
            )),
            _ => None,
        },
        "CL_ABAP_REGEX" if method_up == "CREATE_PCRE" => Some(make_sig_tuple(
            "create_pcre",
            vec![
                sig_param("pattern", "IMPORTING", "csequence", false),
                sig_param("ignore_case", "IMPORTING", "abap_bool", true),
                sig_param("extended", "IMPORTING", "abap_bool", true),
                sig_param("regex", "RETURNING", "REF TO cl_abap_regex", false),
            ],
            "Compile a PCRE regular expression.",
        )),
        "CL_ABAP_RANDOM_INT" if method_up == "CREATE" => Some(make_sig_tuple(
            "create",
            vec![
                sig_param("seed", "IMPORTING", "i", true),
                sig_param("min", "IMPORTING", "i", false),
                sig_param("max", "IMPORTING", "i", false),
                sig_param("prng", "RETURNING", "REF TO cl_abap_random_int", false),
            ],
            "Create a deterministic bounded integer pseudo-random generator.",
        )),
        "/UI2/CL_JSON" => match method_up {
            "SERIALIZE" => Some(make_sig_tuple(
                "serialize",
                vec![
                    sig_param("data", "IMPORTING", "any", false),
                    sig_param("compress", "IMPORTING", "abap_bool", true),
                    sig_param("pretty_name", "IMPORTING", "c", true),
                    sig_param("r_json", "RETURNING", "string", false),
                ],
                "Serialize an ABAP value, structure, or internal table to JSON.",
            )),
            "DESERIALIZE" => Some(make_sig_tuple(
                "deserialize",
                vec![
                    sig_param("json", "IMPORTING", "string", false),
                    sig_param("pretty_name", "IMPORTING", "c", true),
                    sig_param("data", "CHANGING", "any", false),
                ],
                "Deserialize JSON text into an ABAP target variable.",
            )),
            _ => None,
        },
        "CL_SYSTEM_UUID" => match method_up {
            "CREATE_UUID_C36_STATIC" => Some(make_sig_tuple(
                "create_uuid_c36_static",
                vec![sig_param("uuid", "RETURNING", "c(36)", false)],
                "Generate a hyphenated 36-character UUID v4.",
            )),
            "CREATE_UUID_C32_STATIC" => Some(make_sig_tuple(
                "create_uuid_c32_static",
                vec![sig_param("uuid", "RETURNING", "c(32)", false)],
                "Generate a 32-character uppercase hex UUID.",
            )),
            "CREATE_UUID_X16_STATIC" => Some(make_sig_tuple(
                "create_uuid_x16_static",
                vec![sig_param("uuid", "RETURNING", "xstring", false)],
                "Generate a 16-byte raw binary UUID.",
            )),
            _ => None,
        },
        "CL_ABAP_CONTEXT_INFO" => match method_up {
            "GET_SYSTEM_DATE" => Some(make_sig_tuple(
                "get_system_date",
                vec![sig_param("rv_date", "RETURNING", "d", false)],
                "Return current system/UTC date (`YYYYMMDD`).",
            )),
            "GET_SYSTEM_TIME" => Some(make_sig_tuple(
                "get_system_time",
                vec![sig_param("rv_time", "RETURNING", "t", false)],
                "Return current system time (`HHMMSS`).",
            )),
            "GET_USER_TECHNICAL_NAME" => Some(make_sig_tuple(
                "get_user_technical_name",
                vec![sig_param("rv_user", "RETURNING", "string", false)],
                "Return technical user ID of the current ABAP Cloud session.",
            )),
            _ => None,
        },
        "CL_ABAP_CONV_CODEPAGE" => match method_up {
            "CREATE_IN" => Some(make_sig_tuple(
                "create_in",
                vec![
                    sig_param("codepage", "IMPORTING", "string", true),
                    sig_param("instance", "RETURNING", "REF TO cl_abap_conv_in", false),
                ],
                "Create a UTF-8 `xstring -> string` decoder.",
            )),
            "CREATE_OUT" => Some(make_sig_tuple(
                "create_out",
                vec![
                    sig_param("codepage", "IMPORTING", "string", true),
                    sig_param("instance", "RETURNING", "REF TO cl_abap_conv_out", false),
                ],
                "Create a UTF-8 `string -> xstring` encoder.",
            )),
            _ => None,
        },
        _ => None,
    }
}

fn lookup_builtin_function_signature(
    name_upper: &str,
) -> Option<(String, String, Vec<SignatureParamInfo>, Option<String>)> {
    match name_upper {
        "ROUND" => Some(make_sig_tuple(
            "round",
            vec![
                sig_param("val", "IMPORTING", "decfloat34", false),
                sig_param("dec", "IMPORTING", "i", true),
                sig_param("prec", "IMPORTING", "i", true),
                sig_param("mode", "IMPORTING", "i", true),
                sig_param("result", "RETURNING", "decfloat34", false),
            ],
            "Round a decimal floating-point or packed number to `dec` decimal places or `prec` significant digits.",
        )),
        "RESCALE" => Some(make_sig_tuple(
            "rescale",
            vec![
                sig_param("val", "IMPORTING", "decfloat34", false),
                sig_param("dec", "IMPORTING", "i", true),
                sig_param("prec", "IMPORTING", "i", true),
                sig_param("mode", "IMPORTING", "i", true),
                sig_param("result", "RETURNING", "decfloat34", false),
            ],
            "Rescale a decimal floating-point number to a target scale (`dec`) or precision (`prec`).",
        )),
        "SUBSTRING" => Some(make_sig_tuple(
            "substring",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("off", "IMPORTING", "i", true),
                sig_param("len", "IMPORTING", "i", true),
                sig_param("result", "RETURNING", "string", false),
            ],
            "Extract a substring starting at 0-based offset `off` with length `len`.",
        )),
        "REPLACE" => Some(make_sig_tuple(
            "replace",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("sub", "IMPORTING", "csequence", true),
                sig_param("pcre", "IMPORTING", "csequence", true),
                sig_param("regex", "IMPORTING", "csequence", true),
                sig_param("with", "IMPORTING", "csequence", false),
                sig_param("case", "IMPORTING", "abap_bool", true),
                sig_param("occ", "IMPORTING", "i", true),
                sig_param("off", "IMPORTING", "i", true),
                sig_param("len", "IMPORTING", "i", true),
                sig_param("result", "RETURNING", "string", false),
            ],
            "Replace occurrences of `sub` or `pcre`/`regex` in `val` with `with`.",
        )),
        "ESCAPE" => Some(make_sig_tuple(
            "escape",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("format", "IMPORTING", "i", false),
                sig_param("result", "RETURNING", "string", false),
            ],
            "Escape special characters in `val` according to `cl_abap_format=>e_*`.",
        )),
        "CONDENSE" => Some(make_sig_tuple(
            "condense",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("del", "IMPORTING", "csequence", true),
                sig_param("from", "IMPORTING", "csequence", true),
                sig_param("to", "IMPORTING", "csequence", true),
                sig_param("result", "RETURNING", "string", false),
            ],
            "Strip leading/trailing `del` characters and replace runs of `from` with `to`.",
        )),
        "SEGMENT" => Some(make_sig_tuple(
            "segment",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("index", "IMPORTING", "i", false),
                sig_param("sep", "IMPORTING", "csequence", true),
                sig_param("space", "IMPORTING", "csequence", true),
                sig_param("result", "RETURNING", "string", false),
            ],
            "Return the `index`-th segment of `val` split by `sep` or `space`.",
        )),
        "SHIFT_LEFT" => Some(make_sig_tuple(
            "shift_left",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("places", "IMPORTING", "i", true),
                sig_param("circular", "IMPORTING", "i", true),
                sig_param("sub", "IMPORTING", "csequence", true),
                sig_param("result", "RETURNING", "string", false),
            ],
            "Shift characters of `val` to the left by `places`, `circular`, or leading `sub`.",
        )),
        "SHIFT_RIGHT" => Some(make_sig_tuple(
            "shift_right",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("places", "IMPORTING", "i", true),
                sig_param("circular", "IMPORTING", "i", true),
                sig_param("sub", "IMPORTING", "csequence", true),
                sig_param("result", "RETURNING", "string", false),
            ],
            "Shift characters of `val` to the right by `places`, `circular`, or trailing `sub`.",
        )),
        "FIND" => Some(make_sig_tuple(
            "find",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("sub", "IMPORTING", "csequence", true),
                sig_param("pcre", "IMPORTING", "csequence", true),
                sig_param("regex", "IMPORTING", "csequence", true),
                sig_param("case", "IMPORTING", "abap_bool", true),
                sig_param("occ", "IMPORTING", "i", true),
                sig_param("off", "IMPORTING", "i", true),
                sig_param("len", "IMPORTING", "i", true),
                sig_param("result", "RETURNING", "i", false),
            ],
            "Return 0-based offset of `sub`/`pcre`/`regex` in `val`, or `-1` if not found.",
        )),
        "COUNT" => Some(make_sig_tuple(
            "count",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("sub", "IMPORTING", "csequence", true),
                sig_param("pcre", "IMPORTING", "csequence", true),
                sig_param("regex", "IMPORTING", "csequence", true),
                sig_param("case", "IMPORTING", "abap_bool", true),
                sig_param("off", "IMPORTING", "i", true),
                sig_param("len", "IMPORTING", "i", true),
                sig_param("result", "RETURNING", "i", false),
            ],
            "Count occurrences of `sub` or `pcre`/`regex` in `val`.",
        )),
        "MATCH" => Some(make_sig_tuple(
            "match",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("pcre", "IMPORTING", "csequence", true),
                sig_param("regex", "IMPORTING", "csequence", true),
                sig_param("case", "IMPORTING", "abap_bool", true),
                sig_param("occ", "IMPORTING", "i", true),
                sig_param("result", "RETURNING", "string", false),
            ],
            "Return the substring of `val` matching `pcre` or `regex`.",
        )),
        "MATCHES" => Some(make_sig_tuple(
            "matches",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("pcre", "IMPORTING", "csequence", true),
                sig_param("regex", "IMPORTING", "csequence", true),
                sig_param("case", "IMPORTING", "abap_bool", true),
                sig_param("off", "IMPORTING", "i", true),
                sig_param("len", "IMPORTING", "i", true),
                sig_param("result", "RETURNING", "abap_bool", false),
            ],
            "Check whether the entire `val` matches `pcre` or `regex`.",
        )),
        "CONTAINS" => Some(make_sig_tuple(
            "contains",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("sub", "IMPORTING", "csequence", true),
                sig_param("start", "IMPORTING", "csequence", true),
                sig_param("end", "IMPORTING", "csequence", true),
                sig_param("pcre", "IMPORTING", "csequence", true),
                sig_param("regex", "IMPORTING", "csequence", true),
                sig_param("case", "IMPORTING", "abap_bool", true),
                sig_param("off", "IMPORTING", "i", true),
                sig_param("len", "IMPORTING", "i", true),
                sig_param("occ", "IMPORTING", "i", true),
                sig_param("result", "RETURNING", "abap_bool", false),
            ],
            "Predicate function checking whether `val` contains `sub`, `start`, `end`, or `pcre`/`regex`.",
        )),
        "LINES" => Some(make_sig_tuple(
            "lines",
            vec![
                sig_param("arg", "IMPORTING", "any table", false),
                sig_param("result", "RETURNING", "i", false),
            ],
            "Return the number of rows in internal table `arg`.",
        )),
        "STRLEN" => Some(make_sig_tuple(
            "strlen",
            vec![
                sig_param("arg", "IMPORTING", "csequence", false),
                sig_param("result", "RETURNING", "i", false),
            ],
            "Return the character length of `arg` (ignoring trailing blanks for `c`).",
        )),
        "CONCAT_LINES_OF" => Some(make_sig_tuple(
            "concat_lines_of",
            vec![
                sig_param("table", "IMPORTING", "string_table", false),
                sig_param("sep", "IMPORTING", "csequence", true),
                sig_param("result", "RETURNING", "string", false),
            ],
            "Concatenate all lines of an internal table separated by optional `sep`.",
        )),
        "REPEAT" => Some(make_sig_tuple(
            "repeat",
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("occ", "IMPORTING", "i", false),
                sig_param("result", "RETURNING", "string", false),
            ],
            "Repeat string `val` `occ` times.",
        )),
        "UTCLONG_ADD" => Some(make_sig_tuple(
            "utclong_add",
            vec![
                sig_param("val", "IMPORTING", "utclong", false),
                sig_param("days", "IMPORTING", "i", true),
                sig_param("hours", "IMPORTING", "i", true),
                sig_param("minutes", "IMPORTING", "i", true),
                sig_param("seconds", "IMPORTING", "decfloat34", true),
                sig_param("result", "RETURNING", "utclong", false),
            ],
            "Add `days`, `hours`, `minutes`, and/or `seconds` to a `utclong` timestamp.",
        )),
        "UTCLONG_DIFF" => Some(make_sig_tuple(
            "utclong_diff",
            vec![
                sig_param("high", "IMPORTING", "utclong", false),
                sig_param("low", "IMPORTING", "utclong", false),
                sig_param("result", "RETURNING", "decfloat34", false),
            ],
            "Return the difference in seconds between two `utclong` timestamps (`high - low`).",
        )),
        "TO_UPPER" | "TO_LOWER" | "REVERSE" => Some(make_sig_tuple(
            &name_upper.to_ascii_lowercase(),
            vec![
                sig_param("val", "IMPORTING", "csequence", false),
                sig_param("result", "RETURNING", "string", false),
            ],
            "Transform string value `val`.",
        )),
        "XSDBOOL" => Some(make_sig_tuple(
            "xsdbool",
            vec![
                sig_param("log_exp", "IMPORTING", "abap_bool", false),
                sig_param("result", "RETURNING", "abap_bool", false),
            ],
            "Evaluate logical expression to `abap_true` ('X') or `abap_false` (' ').",
        )),
        "LINE_EXISTS" => Some(make_sig_tuple(
            "line_exists",
            vec![
                sig_param("table_exp", "IMPORTING", "any", false),
                sig_param("result", "RETURNING", "abap_bool", false),
            ],
            "Check whether the row addressed by a table expression exists.",
        )),
        "LINE_INDEX" => Some(make_sig_tuple(
            "line_index",
            vec![
                sig_param("table_exp", "IMPORTING", "any", false),
                sig_param("result", "RETURNING", "i", false),
            ],
            "Return the 1-based row index of a table expression (or 0 if not found).",
        )),
        _ => None,
    }
}

/// Compute the 0-based `active_parameter` index from tokens between `(` and the cursor.
fn compute_active_parameter(
    arg_tokens: &[abap_cloud_syntax::abap::SyntaxToken],
    params: &[SignatureParamInfo],
) -> usize {
    if params.is_empty() || arg_tokens.is_empty() {
        return 0;
    }

    // Flatten nested `(...)` and `[...]` into top-level argument items.
    #[derive(Debug, Clone)]
    enum TopItem {
        Token { kind: AK, upper: String },
        Group,
    }

    let mut top: Vec<TopItem> = Vec::new();
    let mut paren_depth = 0i32;
    let mut bracket_depth = 0i32;

    for tok in arg_tokens {
        match tok.kind() {
            AK::LParen => {
                if paren_depth == 0 && bracket_depth == 0 {
                    top.push(TopItem::Group);
                }
                paren_depth += 1;
            }
            AK::RParen => {
                paren_depth = (paren_depth - 1).max(0);
            }
            AK::LBracket => {
                if paren_depth == 0 && bracket_depth == 0 {
                    top.push(TopItem::Group);
                }
                bracket_depth += 1;
            }
            AK::RBracket => {
                bracket_depth = (bracket_depth - 1).max(0);
            }
            k if paren_depth == 0 && bracket_depth == 0 => {
                top.push(TopItem::Token {
                    kind: k,
                    upper: tok.text().to_ascii_uppercase(),
                });
            }
            _ => {}
        }
    }

    if top.is_empty() {
        return 0;
    }

    let find_param_idx = |name_up: &str| -> Option<usize> {
        params
            .iter()
            .position(|p| p.name.eq_ignore_ascii_case(name_up))
    };

    // 1. If the very last top-level token is a call-site section keyword (`EXPORTING` / `IMPORTING` / `CHANGING` / `RECEIVING`),
    //    jump straight to the first parameter of the corresponding signature direction!
    if let Some(TopItem::Token { upper, .. }) = top.last() {
        let target_kind = match upper.as_str() {
            "EXPORTING" => Some("IMPORTING"),
            "IMPORTING" => Some("EXPORTING"),
            "CHANGING" => Some("CHANGING"),
            "RECEIVING" => Some("RETURNING"),
            _ => None,
        };
        if let Some(tk) = target_kind
            && let Some(idx) = params.iter().position(|p| p.kind == tk)
        {
            return idx;
        }
    }

    // 2. If the very last top-level token is an identifier matching a parameter name
    //    AND it is NOT immediately following `=` or a binary operator (i.e. user just typed
    //    the parameter name before `=`, e.g. `calc( iv_a = 1 iv_b`), highlight that parameter!
    if let Some(TopItem::Token { kind, upper }) = top.last()
        && matches!(kind, AK::Ident | AK::Word | AK::Keyword)
    {
        let prev_is_eq_or_op = top.len() >= 2
            && matches!(
                &top[top.len() - 2],
                TopItem::Token {
                    kind: AK::Operator | AK::Selector | AK::Dash,
                    ..
                }
            );
        if !prev_is_eq_or_op && let Some(idx) = find_param_idx(upper) {
            return idx;
        }
    }

    // 3. Look backwards for the most recent named argument `<param_name> = ...`.
    let mut has_any_named = false;
    for idx in (1..top.len()).rev() {
        if let TopItem::Token {
            kind: AK::Operator,
            upper,
        } = &top[idx]
            && upper == "="
            && let TopItem::Token {
                kind: pk,
                upper: pname,
            } = &top[idx - 1]
            && matches!(pk, AK::Ident | AK::Word | AK::Keyword)
        {
            has_any_named = true;
            if let Some(pidx) = find_param_idx(pname) {
                return pidx;
            }
        }
    }
    if has_any_named {
        return 0;
    }

    // 4. Positional argument counting:
    //    - If commas are present, comma count determines parameter index.
    //    - Otherwise count distinct top-level positional expressions (tokens connected by
    //      operators/selectors/groups stay part of the same expression).
    let comma_count = top
        .iter()
        .filter(|item| {
            matches!(
                item,
                TopItem::Token {
                    kind: AK::Comma,
                    ..
                }
            )
        })
        .count();
    let non_ret_max = params
        .iter()
        .filter(|p| p.kind != "RETURNING")
        .count()
        .saturating_sub(1);
    let max_idx = if non_ret_max > 0 {
        non_ret_max
    } else {
        params.len().saturating_sub(1)
    };

    if comma_count > 0 {
        return comma_count.min(max_idx);
    }

    let is_expr_connector = |item: &TopItem| -> bool {
        match item {
            TopItem::Token { kind, upper } => {
                matches!(kind, AK::Operator | AK::Selector | AK::Dash)
                    || matches!(
                        upper.as_str(),
                        "MOD"
                            | "DIV"
                            | "AND"
                            | "OR"
                            | "BIT-AND"
                            | "BIT-OR"
                            | "BIT-XOR"
                            | "NEW"
                            | "CONV"
                            | "VALUE"
                            | "COND"
                            | "SWITCH"
                            | "CAST"
                            | "REF"
                            | "EXACT"
                            | "NOT"
                    )
            }
            TopItem::Group => false,
        }
    };
    let is_section_kw = |item: &TopItem| -> bool {
        matches!(
            item,
            TopItem::Token { upper, .. }
                if matches!(upper.as_str(), "EXPORTING" | "IMPORTING" | "CHANGING" | "RECEIVING")
        )
    };

    let mut expr_count = 0usize;
    let mut in_expr = false;
    let mut expecting_rhs = false;
    for item in &top {
        if is_section_kw(item) {
            in_expr = false;
            expecting_rhs = false;
            continue;
        }
        if is_expr_connector(item) {
            if !in_expr {
                expr_count += 1;
                in_expr = true;
            }
            expecting_rhs = true;
            continue;
        }
        if matches!(item, TopItem::Group) {
            if !in_expr {
                expr_count += 1;
                in_expr = true;
            }
            expecting_rhs = false;
            continue;
        }
        if !in_expr {
            expr_count += 1;
            in_expr = true;
            expecting_rhs = false;
        } else if expecting_rhs {
            expecting_rhs = false;
        } else {
            // Two adjacent values with no operator between them -> next positional argument!
            expr_count += 1;
        }
    }

    expr_count.saturating_sub(1).min(max_idx)
}
