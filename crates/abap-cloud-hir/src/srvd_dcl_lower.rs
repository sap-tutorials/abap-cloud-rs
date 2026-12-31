//! ABAP CDS Service Definition (`SRVD`) and Access Control (`DCL`) lowerers.
//!
//! Lowers:
//! - `DEFINE SERVICE <name> { EXPOSE <entity> [AS <alias>]; ... }` -> `ServiceDefinition`
//! - `DEFINE ROLE <name> { GRANT SELECT ON <entity> [WHERE <cond>]; }` -> `DclRoleDef`

use abap_cloud_syntax::cds::SyntaxKind as K;
use abap_cloud_syntax::cds::SyntaxNode;
use abap_cloud_syntax::cds::ast::{AstNode, SourceFile};
use abap_cloud_syntax::{LineIndex, SourceText, Span};
use serde::{Deserialize, Serialize};

use crate::diagnostics::{CloudDiagnostic, Severity, SourceLoc, Utf16Map};
use crate::model::BinOp;

/// Single `EXPOSE <entity> [AS <alias>];` entry inside a CDS Service Definition (`SRVD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceExposure {
    /// Uppercase canonical CDS View Entity or DDIC table name (`ZC_TRAVEL`).
    pub entity_name: String,
    /// Exposed OData V4 EntitySet name (`Travel` if `AS Travel`, else entity name).
    pub alias: String,
}

/// Lowered CDS Service Definition (`DEFINE SERVICE ZUI_TRAVEL { ... }`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceDefinition {
    /// Uppercase canonical service name (`ZUI_TRAVEL`).
    pub name: String,
    /// Original-case display name (`ZUI_Travel`).
    pub display_name: String,
    pub label: Option<String>,
    /// Optional uppercase leading entity name declared via `leading entity <Name>;`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leading_entity: Option<String>,
    pub exposures: Vec<ServiceExposure>,
    pub loc: SourceLoc,
}

/// Single `REPLACING` mapping in `INHERITING CONDITIONS FROM ENTITY <ent> REPLACING { ... }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DclReplacingRule {
    /// Source element or `ROOT` (uppercase).
    pub target: String,
    /// Replacement association or element path (uppercase, e.g. `_TRAVEL` or `_TRAVEL.AGENCYID`).
    pub replacement: String,
}

/// Operand value in a CDS DCL `WHERE` predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum DclValue {
    String(String),
    Int(i64),
    Bool(bool),
    /// `aspect user` or `$session.user` -> matches `sy-uname` / JWT subject.
    SessionUser,
    /// `$session.client` -> matches `sy-mandt` / tenant.
    SessionClient,
}

/// Row-level authorization predicate lowered from a CDS `DEFINE ROLE` (`DCL`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum DclRule {
    /// `WHERE TRUE;` or unconditional `GRANT SELECT ON <entity>;`.
    AllowAll,
    /// `WHERE FALSE;`
    DenyAll,
    /// Scalar predicate: `Field = 'A'`, `_Customer.CountryCode = 'DE'`, `CreatedBy = aspect user`.
    Compare {
        /// Full uppercase field or dotted association path (`COUNTRYCODE` or `_CUSTOMER.COUNTRYCODE`).
        field: String,
        /// Split uppercase path segments (`["COUNTRYCODE"]` or `["_CUSTOMER", "COUNTRYCODE"]`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        path: Vec<String>,
        op: DclCompareOp,
        value: DclValue,
    },
    /// `Field IS [NOT] NULL` / `Field IS [NOT] INITIAL`.
    IsNull {
        field: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        path: Vec<String>,
        negated: bool,
    },
    /// `( Field1, ... ) = aspect pfcg_auth( OBJECT, AUTH_FIELD, ACTVT = '03' )`
    /// Evaluates against caller `RuntimeContext.roles` (e.g. `ZAGENCY`, `ZAGENCY:03`, `ZAGENCY:AGENCY=070001`).
    PfcgAuth {
        fields: Vec<String>,
        auth_object: String,
        auth_fields: Vec<String>,
        filters: Vec<(String, String)>,
    },
    /// `( Field1, ... ) = aspect <custom_aspect_name>` (referencing a `DEFINE ASPECT <name>`).
    CustomAspect {
        fields: Vec<String>,
        aspect_name: String,
    },
    /// `inheriting conditions from entity <target_entity> [default true|false] [replacing { ... }]`
    InheritFromEntity {
        entity_name: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        replacing: Vec<DclReplacingRule>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default_grant: Option<bool>,
    },
    And {
        lhs: Box<DclRule>,
        rhs: Box<DclRule>,
    },
    Or {
        lhs: Box<DclRule>,
        rhs: Box<DclRule>,
    },
    Not {
        inner: Box<DclRule>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DclCompareOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Like,
}

impl DclCompareOp {
    #[must_use]
    pub fn to_bin_op(self) -> Option<BinOp> {
        match self {
            Self::Eq => Some(BinOp::Eq),
            Self::Ne => Some(BinOp::Ne),
            Self::Lt => Some(BinOp::Lt),
            Self::Le => Some(BinOp::Le),
            Self::Gt => Some(BinOp::Gt),
            Self::Ge => Some(BinOp::Ge),
            Self::Like => None,
        }
    }
}

/// Lowered CDS Access Control (`DEFINE ROLE <name> { GRANT SELECT ON <entity> WHERE ... }`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DclRoleDef {
    pub name: String,
    pub target_entity: String,
    pub rule: DclRule,
    pub loc: SourceLoc,
}

/// Lowered CDS DCL User-Defined Aspect (`DEFINE ASPECT <name> AS SELECT FROM <entity> ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DclAspectDef {
    /// Uppercase canonical aspect name (`Z_USER_AGENCY`).
    pub name: String,
    /// Uppercase source CDS entity or DDIC table name (`/DMO/AGENCY`, `ZUSER_AGENCY`).
    pub source_entity: String,
    /// Optional uppercase user element from `WITH USER ELEMENT <elem>`.
    pub user_element: Option<String>,
    /// Selected aspect fields `(source_field, output_alias)`, uppercase.
    pub fields: Vec<(String, String)>,
    /// Optional `WHERE <rule>` predicate on the aspect source.
    pub where_rule: Option<DclRule>,
    pub loc: SourceLoc,
}

// ─── 1. SRVD Lowering ────────────────────────────────────────────────────────

pub fn lower_srvd_files(
    srvd_sources: &[(String, SourceText)],
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> Vec<ServiceDefinition> {
    let mut services = Vec::new();

    for (file_name, src) in srvd_sources {
        let u16_map = Utf16Map::new(src.text());
        let li = LineIndex::new(src.text());
        let parse = abap_cloud_syntax::cds::parse(src, abap_cloud_syntax::cds::Dialect::Srvd);
        let Some(sf) = SourceFile::cast(parse.syntax()) else {
            continue;
        };
        let header_label = extract_label_from_node(sf.syntax());

        for def in sf.definitions() {
            if def.kind() != K::ServiceDef {
                continue;
            }
            let r = def.syntax().text_range();
            let loc = SourceLoc::from_span_utf16(
                file_name,
                &li,
                &u16_map,
                Span::new(r.start().into(), r.end().into()),
            );

            let raw_name = def.name().map(|n| n.trim().to_string()).unwrap_or_default();
            if raw_name.is_empty() {
                continue;
            }
            let up_name = raw_name.to_ascii_uppercase();
            if !crate::gatekeeper::is_allowed_playground_object_name(&up_name) {
                diagnostics.push(CloudDiagnostic {
                    code: "CLOUD_SAP_NAMESPACE".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Declaring CDS service definition `{up_name}` in an SAP-reserved namespace is forbidden. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                    ),
                    loc,
                    quick_fix: None,
                });
                continue;
            }

            let (exposures, leading_entity) = parse_srvd_body(def.syntax());
            let label = extract_label_from_node(def.syntax()).or_else(|| header_label.clone());
            services.push(ServiceDefinition {
                name: up_name,
                display_name: raw_name,
                label,
                leading_entity,
                exposures,
                loc,
            });
        }
    }

    services
}

fn parse_srvd_body(service_node: &SyntaxNode) -> (Vec<ServiceExposure>, Option<String>) {
    let mut exposures = Vec::new();
    let mut leading_entity: Option<String> = None;
    let text = service_node.text().to_string();
    let Some(open) = text.find('{') else {
        return (exposures, leading_entity);
    };
    let Some(close) = text.rfind('}') else {
        return (exposures, leading_entity);
    };
    if close <= open {
        return (exposures, leading_entity);
    }

    // Optional header-level `leading entity <Name>` before `{`
    let header = strip_cds_comments(&text[..open]);
    let header_toks: Vec<&str> = header.split_whitespace().collect();
    for w in header_toks.windows(3) {
        if w[0].eq_ignore_ascii_case("leading") && w[1].eq_ignore_ascii_case("entity") {
            let ent = w[2].trim_matches([',', ';']);
            if !ent.is_empty() {
                leading_entity = Some(ent.to_ascii_uppercase());
            }
        }
    }

    let body = strip_cds_comments(&text[open + 1..close]);
    for stmt in body.split(';') {
        let tokens: Vec<&str> = stmt.split_whitespace().collect();
        if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("leading")
            && tokens[1].eq_ignore_ascii_case("entity")
        {
            let ent = tokens[2].trim_matches(',');
            if !ent.is_empty() {
                leading_entity = Some(ent.to_ascii_uppercase());
            }
            continue;
        }
        if tokens.len() < 2 || !tokens[0].eq_ignore_ascii_case("expose") {
            continue;
        }
        let entity_raw = tokens[1].trim_matches(',');
        if entity_raw.is_empty() {
            continue;
        }
        let entity_name = entity_raw.to_ascii_uppercase();
        let alias = if tokens.len() >= 4 && tokens[2].eq_ignore_ascii_case("as") {
            tokens[3].trim_matches(',').to_string()
        } else {
            entity_raw.to_string()
        };
        exposures.push(ServiceExposure { entity_name, alias });
    }
    (exposures, leading_entity)
}

// ─── 2. DCL Lowering ─────────────────────────────────────────────────────────

pub fn lower_dcl_files(
    dcl_sources: &[(String, SourceText)],
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> Vec<DclRoleDef> {
    lower_dcl_files_with_aspects(dcl_sources, diagnostics).0
}

pub fn lower_dcl_files_with_aspects(
    dcl_sources: &[(String, SourceText)],
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> (Vec<DclRoleDef>, Vec<DclAspectDef>) {
    let mut roles = Vec::new();
    let mut aspects = Vec::new();

    for (file_name, src) in dcl_sources {
        let u16_map = Utf16Map::new(src.text());
        let li = LineIndex::new(src.text());
        let parse = abap_cloud_syntax::cds::parse(src, abap_cloud_syntax::cds::Dialect::Dcl);
        let Some(sf) = SourceFile::cast(parse.syntax()) else {
            continue;
        };

        for def in sf.definitions() {
            if def.kind() != K::RoleDef && def.kind() != K::AspectDef {
                continue;
            }
            let r = def.syntax().text_range();
            let loc = SourceLoc::from_span_utf16(
                file_name,
                &li,
                &u16_map,
                Span::new(r.start().into(), r.end().into()),
            );

            let raw_name = def.name().map(|n| n.trim().to_string()).unwrap_or_default();
            if raw_name.is_empty() {
                continue;
            }
            let up_name = raw_name.to_ascii_uppercase();
            if !crate::gatekeeper::is_allowed_playground_object_name(&up_name) {
                diagnostics.push(CloudDiagnostic {
                    code: "CLOUD_SAP_NAMESPACE".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Declaring CDS access control object `{up_name}` in an SAP-reserved namespace is forbidden. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                    ),
                    loc,
                    quick_fix: None,
                });
                continue;
            }

            if def.kind() == K::AspectDef {
                if let Some(aspect) = parse_dcl_aspect_def(&up_name, def.syntax(), &loc) {
                    aspects.push(aspect);
                }
            } else {
                let parsed_grants = parse_dcl_role_grants(&up_name, def.syntax(), &loc);
                roles.extend(parsed_grants);
            }
        }
    }

    (roles, aspects)
}

fn parse_dcl_aspect_def(
    aspect_name: &str,
    aspect_node: &SyntaxNode,
    loc: &SourceLoc,
) -> Option<DclAspectDef> {
    let raw_text = strip_cds_comments(&aspect_node.text().to_string());
    let text = raw_text.trim().trim_end_matches(';').trim();
    let open = text.find('{')?;
    let close = text.rfind('}')?;
    if close <= open {
        return None;
    }

    let header_toks = tokenize_dcl(&text[..open]);
    let from_idx = header_toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("FROM"))?;
    let source_entity = header_toks.get(from_idx + 1)?.to_ascii_uppercase();

    // Optional `WITH USER ELEMENT <elem>`
    let mut user_element = None;
    let mut header_where_start = None;
    let mut i = from_idx + 2;
    while i < header_toks.len() {
        if header_toks[i].eq_ignore_ascii_case("WITH")
            && header_toks
                .get(i + 1)
                .is_some_and(|t| t.eq_ignore_ascii_case("USER"))
            && header_toks
                .get(i + 2)
                .is_some_and(|t| t.eq_ignore_ascii_case("ELEMENT"))
            && let Some(elem) = header_toks.get(i + 3)
        {
            user_element = Some(elem.to_ascii_uppercase());
            i += 4;
            continue;
        }
        if header_toks[i].eq_ignore_ascii_case("WHERE") {
            header_where_start = Some(i + 1);
            break;
        }
        i += 1;
    }

    // Parse `{ field1 [as alias1], field2 [as alias2], ... }` (or semicolon-separated)
    let body_text = text[open + 1..close].trim();
    let mut fields = Vec::new();
    for item in body_text.split([',', ';']) {
        let item_toks = tokenize_dcl(item.trim());
        if item_toks.is_empty() {
            continue;
        }
        // Skip optional `filter by ...` clauses if present inside `{}`
        if item_toks[0].eq_ignore_ascii_case("FILTER") {
            continue;
        }
        let src_field = item_toks[0].to_ascii_uppercase();
        let alias = if item_toks.len() >= 3 && item_toks[1].eq_ignore_ascii_case("AS") {
            item_toks[2].to_ascii_uppercase()
        } else {
            src_field.clone()
        };
        fields.push((src_field, alias));
    }

    // Optional `WHERE ...` either after `{ ... }` or in the header before `{`
    let tail_toks = tokenize_dcl(text[close + 1..].trim());
    let where_rule = if let Some(w_idx) = tail_toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("WHERE"))
    {
        let mut parser = DclParser::new(&tail_toks[w_idx + 1..]);
        parser.parse_or()
    } else if let Some(hw_start) = header_where_start {
        let mut parser = DclParser::new(&header_toks[hw_start..]);
        parser.parse_or()
    } else {
        None
    };

    Some(DclAspectDef {
        name: aspect_name.to_string(),
        source_entity,
        user_element,
        fields,
        where_rule,
        loc: loc.clone(),
    })
}

fn parse_dcl_role_grants(
    role_name: &str,
    role_node: &SyntaxNode,
    loc: &SourceLoc,
) -> Vec<DclRoleDef> {
    let mut out = Vec::new();
    let text = role_node.text().to_string();
    let Some(open) = text.find('{') else {
        return out;
    };
    let Some(close) = text.rfind('}') else {
        return out;
    };
    if close <= open {
        return out;
    }

    let body = strip_cds_comments(&text[open + 1..close]);
    for stmt in body.split(';') {
        let trimmed = stmt.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens = tokenize_dcl(trimmed);
        // Expect: GRANT SELECT ON <entity> [WHERE <expr>]
        let Some(on_idx) = tokens.iter().position(|t| t.eq_ignore_ascii_case("ON")) else {
            continue;
        };
        if !tokens
            .first()
            .is_some_and(|t| t.eq_ignore_ascii_case("GRANT"))
            || on_idx + 1 >= tokens.len()
        {
            continue;
        }
        let target_entity = tokens[on_idx + 1].to_ascii_uppercase();
        let rule = if let Some(w_idx) = tokens
            .iter()
            .skip(on_idx + 2)
            .position(|t| t.eq_ignore_ascii_case("WHERE"))
        {
            let start = on_idx + 2 + w_idx + 1;
            let mut parser = DclParser::new(&tokens[start..]);
            parser.parse_or().unwrap_or(DclRule::DenyAll)
        } else {
            DclRule::AllowAll
        };

        out.push(DclRoleDef {
            name: role_name.to_string(),
            target_entity,
            rule,
            loc: loc.clone(),
        });
    }
    out
}

#[derive(Debug)]
struct DclParser<'a> {
    tokens: &'a [String],
    pos: usize,
}

impl<'a> DclParser<'a> {
    fn new(tokens: &'a [String]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(String::as_str)
    }

    fn peek_at(&self, offset: usize) -> Option<&str> {
        self.tokens.get(self.pos + offset).map(String::as_str)
    }

    fn next(&mut self) -> Option<String> {
        let t = self.tokens.get(self.pos).cloned()?;
        self.pos += 1;
        Some(t)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.peek().is_some_and(|t| t.eq_ignore_ascii_case(kw)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> Option<DclRule> {
        let mut lhs = self.parse_and()?;
        while self.eat_kw("OR") {
            let rhs = self.parse_and()?;
            lhs = DclRule::Or {
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<DclRule> {
        let mut lhs = self.parse_not()?;
        while self.eat_kw("AND") {
            let rhs = self.parse_not()?;
            lhs = DclRule::And {
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Some(lhs)
    }

    fn parse_not(&mut self) -> Option<DclRule> {
        if self.eat_kw("NOT") {
            let inner = self.parse_not()?;
            return Some(DclRule::Not {
                inner: Box::new(inner),
            });
        }
        self.parse_atom()
    }

    fn parse_atom(&mut self) -> Option<DclRule> {
        let tok = self.peek()?;

        // `TRUE` / `FALSE`
        if tok.eq_ignore_ascii_case("TRUE") {
            self.pos += 1;
            return Some(DclRule::AllowAll);
        }
        if tok.eq_ignore_ascii_case("FALSE") {
            self.pos += 1;
            return Some(DclRule::DenyAll);
        }

        // `inheriting conditions from entity <ENT> [...]`
        if tok.eq_ignore_ascii_case("INHERITING") {
            return self.parse_inheriting();
        }

        // Parenthesized expression OR `( Field1, Field2 ) = aspect pfcg_auth(...)`
        if tok == "(" {
            if let Some(pfcg) = self.try_parse_pfcg_lhs() {
                return Some(pfcg);
            }
            self.pos += 1; // consume '('
            let inner = self.parse_or()?;
            let _ = self.eat_kw(")");
            return Some(inner);
        }

        // Field or association-path predicate: `<path> <op> <val>` or `<path> IS [NOT] NULL|INITIAL`
        let (field, path) = self.parse_field_path()?;
        if self.eat_kw("IS") {
            let negated = self.eat_kw("NOT");
            let _ = self.eat_kw("NULL") || self.eat_kw("INITIAL");
            return Some(DclRule::IsNull {
                field,
                path,
                negated,
            });
        }

        // Single-field `Field = aspect pfcg_auth(...)` OR `Field = aspect <custom_aspect>`
        if self.peek() == Some("=")
            && self
                .peek_at(1)
                .is_some_and(|t| t.eq_ignore_ascii_case("ASPECT"))
            && let Some(asp_tok) = self.peek_at(2)
        {
            if asp_tok.eq_ignore_ascii_case("PFCG_AUTH") {
                self.pos += 3;
                return self.parse_pfcg_args(vec![field]);
            }
            if !asp_tok.eq_ignore_ascii_case("USER") {
                let aspect_name = asp_tok.to_ascii_uppercase();
                self.pos += 3;
                return Some(DclRule::CustomAspect {
                    fields: vec![field],
                    aspect_name,
                });
            }
        }

        let op = match self.next()?.to_ascii_uppercase().as_str() {
            "=" => DclCompareOp::Eq,
            "<>" | "!=" => DclCompareOp::Ne,
            "<" => DclCompareOp::Lt,
            "<=" => DclCompareOp::Le,
            ">" => DclCompareOp::Gt,
            ">=" => DclCompareOp::Ge,
            "LIKE" => DclCompareOp::Like,
            _ => return None,
        };

        let value = self.parse_value()?;
        Some(DclRule::Compare {
            field,
            path,
            op,
            value,
        })
    }

    fn parse_field_path(&mut self) -> Option<(String, Vec<String>)> {
        let mut raw = self.next()?.to_ascii_uppercase();
        // Join spaced dot segments (e.g. `_Customer . CountryCode`)
        while let Some(next_tok) = self.peek() {
            if next_tok == "." {
                self.pos += 1;
                if let Some(seg) = self.next() {
                    raw.push('.');
                    raw.push_str(&seg.to_ascii_uppercase());
                }
            } else if next_tok.starts_with('.') {
                let seg = self.next()?.to_ascii_uppercase();
                raw.push_str(&seg);
            } else {
                break;
            }
        }
        let segments: Vec<String> = raw
            .split('.')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let canonical = segments.join(".");
        if canonical.is_empty() {
            None
        } else {
            Some((canonical, segments))
        }
    }

    fn parse_inheriting(&mut self) -> Option<DclRule> {
        let _ = self.eat_kw("INHERITING");
        let _ = self.eat_kw("CONDITIONS");
        let _ = self.eat_kw("FROM");
        let _ = self.eat_kw("ENTITY");
        let target = self.next()?.to_ascii_uppercase();
        let mut replacing = Vec::new();
        let mut default_grant = None;
        while let Some(t) = self.peek() {
            if t.eq_ignore_ascii_case("DEFAULT") {
                self.pos += 1;
                if let Some(dv) = self.next() {
                    if dv.eq_ignore_ascii_case("TRUE") {
                        default_grant = Some(true);
                    } else if dv.eq_ignore_ascii_case("FALSE") {
                        default_grant = Some(false);
                    }
                }
            } else if t.eq_ignore_ascii_case("REPLACING") {
                self.pos += 1;
                if self.eat_kw("{") {
                    while let Some(cur) = self.peek() {
                        if cur == "}" {
                            self.pos += 1;
                            break;
                        }
                        if cur == "," {
                            self.pos += 1;
                            continue;
                        }
                        let _ = self.eat_kw("ELEMENT");
                        let Some((src_target, _)) = self.parse_field_path() else {
                            break;
                        };
                        if !self.eat_kw("WITH") {
                            // Recover cleanly if malformed
                            if self.peek() == Some("}") {
                                self.pos += 1;
                                break;
                            }
                            continue;
                        }
                        let Some((repl_path, _)) = self.parse_field_path() else {
                            break;
                        };
                        replacing.push(DclReplacingRule {
                            target: src_target,
                            replacement: repl_path,
                        });
                        let _ = self.eat_kw(",");
                    }
                }
            } else {
                break;
            }
        }
        Some(DclRule::InheritFromEntity {
            entity_name: target,
            replacing,
            default_grant,
        })
    }

    fn try_parse_pfcg_lhs(&mut self) -> Option<DclRule> {
        let saved = self.pos;
        if !self.eat_kw("(") {
            return None;
        }
        let mut fields = Vec::new();
        while let Some(t) = self.peek() {
            if t == ")" {
                self.pos += 1;
                break;
            }
            if t == "," {
                self.pos += 1;
                continue;
            }
            if matches!(t, "(" | "=" | "<>" | "<" | ">")
                || t.eq_ignore_ascii_case("AND")
                || t.eq_ignore_ascii_case("OR")
                || t.eq_ignore_ascii_case("INHERITING")
            {
                self.pos = saved;
                return None;
            }
            fields.push(self.next()?.to_ascii_uppercase());
        }
        if self.eat_kw("=") && self.eat_kw("ASPECT") {
            if self.eat_kw("PFCG_AUTH") {
                return self.parse_pfcg_args(fields);
            }
            if let Some(asp_name) = self.next() {
                let up = asp_name.to_ascii_uppercase();
                if up == "USER" && fields.len() == 1 {
                    let f = fields.into_iter().next().unwrap();
                    let p = f.split('.').map(str::to_string).collect();
                    return Some(DclRule::Compare {
                        field: f,
                        path: p,
                        op: DclCompareOp::Eq,
                        value: DclValue::SessionUser,
                    });
                }
                return Some(DclRule::CustomAspect {
                    fields,
                    aspect_name: up,
                });
            }
        }
        self.pos = saved;
        None
    }

    fn parse_pfcg_args(&mut self, fields: Vec<String>) -> Option<DclRule> {
        if !self.eat_kw("(") {
            return None;
        }
        let auth_object = self.next()?.to_ascii_uppercase();
        let mut auth_fields = Vec::new();
        let mut filters = Vec::new();

        while let Some(t) = self.peek() {
            if t == ")" {
                self.pos += 1;
                break;
            }
            if t == "," {
                self.pos += 1;
                continue;
            }
            let item = self.next()?.to_ascii_uppercase();
            if self.eat_kw("=") {
                let raw_val = self.next()?;
                let clean = unquote_single(&raw_val);
                filters.push((item, clean));
            } else {
                auth_fields.push(item);
            }
        }
        Some(DclRule::PfcgAuth {
            fields,
            auth_object,
            auth_fields,
            filters,
        })
    }

    fn parse_value(&mut self) -> Option<DclValue> {
        if self.eat_kw("ASPECT") {
            let aspect_name = self.next()?.to_ascii_uppercase();
            return match aspect_name.as_str() {
                "USER" => Some(DclValue::SessionUser),
                _ => Some(DclValue::String(aspect_name)),
            };
        }
        let tok = self.next()?;
        let up = tok.to_ascii_uppercase();
        if up == "$SESSION.USER" {
            return Some(DclValue::SessionUser);
        }
        if up == "$SESSION.CLIENT" {
            return Some(DclValue::SessionClient);
        }
        if up == "TRUE" {
            return Some(DclValue::Bool(true));
        }
        if up == "FALSE" {
            return Some(DclValue::Bool(false));
        }
        if tok.starts_with('\'') && tok.ends_with('\'') && tok.len() >= 2 {
            return Some(DclValue::String(unquote_single(&tok)));
        }
        if let Ok(n) = tok.parse::<i64>() {
            return Some(DclValue::Int(n));
        }
        Some(DclValue::String(tok))
    }
}

fn unquote_single(s: &str) -> String {
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        s[1..s.len() - 1].replace("''", "'")
    } else {
        s.to_string()
    }
}

fn tokenize_dcl(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '\'' {
            let mut s = String::from("'");
            i += 1;
            while i < chars.len() {
                s.push(chars[i]);
                if chars[i] == '\'' {
                    if i + 1 < chars.len() && chars[i + 1] == '\'' {
                        s.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(s);
            continue;
        }
        if matches!(ch, '(' | ')' | '{' | '}' | ',') {
            out.push(ch.to_string());
            i += 1;
            continue;
        }
        if matches!(ch, '=' | '<' | '>' | '!') {
            let mut op = ch.to_string();
            if i + 1 < chars.len() && matches!(chars[i + 1], '=' | '>') {
                op.push(chars[i + 1]);
                i += 2;
            } else {
                i += 1;
            }
            out.push(op);
            continue;
        }
        let mut word = String::new();
        while i < chars.len()
            && !chars[i].is_whitespace()
            && !matches!(
                chars[i],
                '(' | ')' | '{' | '}' | ',' | '=' | '<' | '>' | '!' | '\''
            )
        {
            word.push(chars[i]);
            i += 1;
        }
        if !word.is_empty() {
            out.push(word);
        }
    }
    out
}

fn strip_cds_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            in_str = !in_str;
            out.push('\'');
            i += 1;
            continue;
        }
        if !in_str && i + 1 < bytes.len() {
            if (bytes[i] == b'/' && bytes[i + 1] == b'/')
                || (bytes[i] == b'-' && bytes[i + 1] == b'-')
            {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn extract_label_from_node(node: &SyntaxNode) -> Option<String> {
    let txt = node.text().to_string();
    for line in txt.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("@EndUserText.label")
            && let Some((_, val)) = rest.split_once(':')
        {
            return Some(unquote_single(val.trim()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dcl_replacing_and_association_paths_and_srvd_leading_entity() {
        let srvd = (
            "zui_lead.srvd.assrvd".to_string(),
            SourceText::from_normalized(
                r#"
@EndUserText.label: 'Lead Travel Service'
define service ZUI_LEAD {
  leading entity ZC_TRAVEL;
  expose ZC_TRAVEL as Travel;
  expose ZC_BOOKING as Booking;
}
"#,
            ),
        );
        let dcl = (
            "zr_booking.dcls.asdcls".to_string(),
            SourceText::from_normalized(
                r#"
@MappingRole: true
define role ZR_BOOKING {
  grant select on ZI_BOOKING
    where _Customer.CountryCode = 'DE'
      and _Booking._Travel.AgencyId is not null
      and inheriting conditions from entity ZI_TRAVEL
          default true
          replacing { ROOT WITH _Travel, element AgencyId WITH _Travel.AgencyId };
}
"#,
            ),
        );

        let mut diags = Vec::new();
        let svcs = lower_srvd_files(&[srvd], &mut diags);
        assert!(diags.is_empty(), "srvd diags: {diags:?}");
        assert_eq!(svcs.len(), 1);
        assert_eq!(svcs[0].leading_entity.as_deref(), Some("ZC_TRAVEL"));
        assert_eq!(svcs[0].exposures.len(), 2);

        let roles = lower_dcl_files(&[dcl], &mut diags);
        assert!(diags.is_empty(), "dcl diags: {diags:?}");
        assert_eq!(roles.len(), 1);

        // Expect: And(And(Compare(_CUSTOMER.COUNTRYCODE), IsNull(_BOOKING._TRAVEL.AGENCYID)), InheritFromEntity(ZI_TRAVEL))
        match &roles[0].rule {
            DclRule::And { lhs, rhs } => {
                match lhs.as_ref() {
                    DclRule::And { lhs: c1, rhs: c2 } => {
                        assert_eq!(
                            **c1,
                            DclRule::Compare {
                                field: "_CUSTOMER.COUNTRYCODE".into(),
                                path: vec!["_CUSTOMER".into(), "COUNTRYCODE".into()],
                                op: DclCompareOp::Eq,
                                value: DclValue::String("DE".into()),
                            }
                        );
                        assert_eq!(
                            **c2,
                            DclRule::IsNull {
                                field: "_BOOKING._TRAVEL.AGENCYID".into(),
                                path: vec!["_BOOKING".into(), "_TRAVEL".into(), "AGENCYID".into(),],
                                negated: true,
                            }
                        );
                    }
                    other => panic!("expected nested And, got {other:?}"),
                }
                assert_eq!(
                    **rhs,
                    DclRule::InheritFromEntity {
                        entity_name: "ZI_TRAVEL".into(),
                        replacing: vec![
                            DclReplacingRule {
                                target: "ROOT".into(),
                                replacement: "_TRAVEL".into(),
                            },
                            DclReplacingRule {
                                target: "AGENCYID".into(),
                                replacement: "_TRAVEL.AGENCYID".into(),
                            },
                        ],
                        default_grant: Some(true),
                    }
                );
            }
            other => panic!("expected top-level And, got {other:?}"),
        }
    }
}
