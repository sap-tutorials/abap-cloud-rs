//! ABAP CDS View Entity (`DDLS`) CST-to-`CdsViewDef` lowerer & static column type resolver.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use abap_cloud_syntax::cds::SyntaxKind as K;
use abap_cloud_syntax::cds::SyntaxNode;
use abap_cloud_syntax::cds::ast::{Annotation, Association, AstNode, Definition, Element};
use abap_cloud_syntax::{LineIndex, SourceText, Span};
use abap_cloud_value::{AbapType, AbapValue, StructField, StructType};
use rowan::NodeOrToken;

use crate::diagnostics::{CloudDiagnostic, Severity, SourceLoc, Utf16Map};
use crate::model::BinOp;
use crate::sql_ir::{
    CdsAssociation, CdsParamDef, CdsViewDef, JoinKind, PathSegment, QueryPlan, SelectItem,
    SetOpKind, SqlAggFn, SqlCond, SqlExpr, SqlJoin, SqlSource, SqlSourceKind, UnionBranch,
};

pub fn lower_cds_files(
    cds_sources: &[(String, SourceText)],
    global_types: &mut HashMap<String, AbapType>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> Vec<CdsViewDef> {
    // Also register standard `/DMO/I_*` released interface view & VH aliases on top of `/DMO/*` tables
    for (view_alias, base_tab) in [
        ("/DMO/I_CARRIER", "/DMO/CARRIER"),
        ("/DMO/I_CONNECTION", "/DMO/CONNECTION"),
        ("/DMO/I_FLIGHT", "/DMO/FLIGHT"),
        ("/DMO/I_AGENCY", "/DMO/AGENCY"),
        ("/DMO/I_AGENCY_STDVH", "/DMO/AGENCY"),
        ("/DMO/I_CUSTOMER", "/DMO/CUSTOMER"),
        ("/DMO/I_CUSTOMER_STDVH", "/DMO/CUSTOMER"),
        ("/DMO/I_TRAVEL_U", "/DMO/TRAVEL"),
        ("/DMO/I_BOOKING_U", "/DMO/BOOKING"),
        ("I_CURRENCYSTDVH", "I_CURRENCY"),
    ] {
        if let Some(ty) = global_types.get(base_tab).cloned() {
            global_types.insert(view_alias.to_string(), ty);
        }
    }

    let mut raw_views = Vec::new();

    for (file_name, src) in cds_sources {
        let u16_map = Utf16Map::new(src.text());
        let li = LineIndex::new(src.text());
        let parse = abap_cloud_syntax::cds::parse(src, abap_cloud_syntax::cds::Dialect::Ddls);

        let sf = abap_cloud_syntax::cds::ast::SourceFile::from_node(parse.syntax());
        let header_label = extract_end_user_label(sf.annotations());

        for def in sf.definitions() {
            if def.kind() == K::AbstractEntityDef {
                let r = def.syntax().text_range();
                let loc = SourceLoc::from_span_utf16(
                    file_name,
                    &li,
                    &u16_map,
                    Span::new(r.start().into(), r.end().into()),
                );
                if let Some((aname, st)) = lower_abstract_entity(&def) {
                    if !crate::gatekeeper::is_allowed_playground_object_name(&aname) {
                        diagnostics.push(CloudDiagnostic {
                            code: "CLOUD_SAP_NAMESPACE".into(),
                            severity: Severity::Error,
                            message: format!(
                                "Declaring CDS abstract entity `{aname}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                            ),
                            loc,
                            quick_fix: None,
                        });
                    } else {
                        global_types.insert(aname, AbapType::Struct(Rc::new(st)));
                    }
                }
                continue;
            }
            if !matches!(def.kind(), K::ViewEntityDef | K::ViewDef) {
                continue;
            }
            let r = def.syntax().text_range();
            let loc = SourceLoc::from_span_utf16(
                file_name,
                &li,
                &u16_map,
                Span::new(r.start().into(), r.end().into()),
            );

            match lower_view_def(&def, header_label.clone(), loc.clone()) {
                Ok(v) => {
                    if !crate::gatekeeper::is_allowed_playground_object_name(&v.name) {
                        diagnostics.push(CloudDiagnostic {
                            code: "CLOUD_SAP_NAMESPACE".into(),
                            severity: Severity::Error,
                            message: format!(
                                "Declaring CDS view entity `{}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` view name.",
                                v.name
                            ),
                            loc,
                            quick_fix: None,
                        });
                    } else {
                        raw_views.push(v);
                    }
                }
                Err(msg) => diagnostics.push(CloudDiagnostic {
                    code: "CDS_LOWER_ERROR".into(),
                    severity: Severity::Error,
                    message: msg,
                    loc,
                    quick_fix: None,
                }),
            }
        }
    }

    // Topological sort so views built on top of other CDS views resolve their base columns first!
    let sorted = topo_sort_views(raw_views);
    let mut finalized: Vec<CdsViewDef> = Vec::with_capacity(sorted.len());
    let mut assoc_map: HashMap<String, Vec<CdsAssociation>> = HashMap::new();

    for mut v in sorted {
        // Inherit exposed associations from base view if `AS PROJECTION ON` or `ExposeAssociation`
        let base_entity = match &v.query.from.kind {
            SqlSourceKind::NamedEntity { name, .. } => Some(name.clone()),
            SqlSourceKind::HostTable(_) => None,
        };
        if let Some(bname) = &base_entity
            && let Some(base_assocs) = assoc_map.get(bname)
        {
            for ba in base_assocs {
                if !v.query.associations.iter().any(|a| a.name == ba.name) {
                    v.query.associations.push(ba.clone());
                }
            }
        }

        let row_type = derive_cds_row_type(&v, global_types, &assoc_map);
        global_types.insert(v.name.clone(), AbapType::Struct(Rc::clone(&row_type)));
        assoc_map.insert(v.name.clone(), v.query.associations.clone());
        v.row_type = row_type;
        finalized.push(v);
    }

    backfill_composition_conditions(&mut finalized);
    finalized
}

/// In ABAP CDS View Entities, `composition [0..*] of Child as _Child` omits `on ...` because
/// the foreign-key `on` clause is declared on `Child`'s `association to parent Parent as _Parent`.
/// Synthesize `a.on` on any `SqlCond::True` association whose target entity shares key columns!
fn backfill_composition_conditions(views: &mut [CdsViewDef]) {
    let view_keys: HashMap<String, (Vec<String>, HashSet<String>)> = views
        .iter()
        .map(|v| {
            let mut keys = Vec::new();
            for (idx, item) in v.query.projections.iter().enumerate() {
                if let SelectItem::Expr {
                    is_key: true,
                    alias,
                    expr,
                } = item
                    && let Some(k) = alias
                        .clone()
                        .or_else(|| infer_default_col_name(expr))
                        .or_else(|| v.row_type.fields.get(idx).map(|f| f.name.clone()))
                {
                    keys.push(k);
                }
            }
            let cols: HashSet<String> = v.row_type.fields.iter().map(|f| f.name.clone()).collect();
            (v.name.clone(), (keys, cols))
        })
        .collect();

    for v in views.iter_mut() {
        let Some((my_keys, _)) = view_keys.get(&v.name) else {
            continue;
        };
        for a in &mut v.query.associations {
            if !matches!(a.on, SqlCond::True) {
                continue;
            }
            let Some((_, target_cols)) = view_keys.get(&a.target) else {
                continue;
            };
            let mut conds = Vec::new();
            for pk in my_keys {
                if target_cols.contains(pk) {
                    conds.push(SqlCond::Compare {
                        op: BinOp::Eq,
                        lhs: SqlExpr::ProjectionRef(pk.clone()),
                        rhs: SqlExpr::ColumnPath {
                            segments: vec![
                                PathSegment {
                                    name: a.name.clone(),
                                    filter: None,
                                },
                                PathSegment {
                                    name: pk.clone(),
                                    filter: None,
                                },
                            ],
                        },
                    });
                }
            }
            if let Some(merged) = conds
                .into_iter()
                .reduce(|acc, c| SqlCond::And(Box::new(acc), Box::new(c)))
            {
                a.on = merged;
            }
        }
    }
}

trait SourceFileExt {
    fn from_node(root: SyntaxNode) -> abap_cloud_syntax::cds::ast::SourceFile;
}

impl SourceFileExt for abap_cloud_syntax::cds::ast::SourceFile {
    fn from_node(root: SyntaxNode) -> Self {
        Self::cast(root).expect("CDS root is SourceFile")
    }
}

fn extract_end_user_label(annos: impl Iterator<Item = Annotation>) -> Option<String> {
    for a in annos {
        if a.name().eq_ignore_ascii_case("EndUserText.label")
            && let Some(v) = a.value()
        {
            let raw = v.text().to_string();
            let trimmed = raw.trim().trim_matches('\'');
            return Some(trimmed.to_string());
        }
    }
    None
}

fn lower_view_def(
    def: &Definition,
    label: Option<String>,
    loc: SourceLoc,
) -> Result<CdsViewDef, String> {
    let raw_name = def.name().ok_or("CDS view entity is missing a name")?;
    let name = raw_name.trim().to_ascii_uppercase();
    let is_root = def.is_root();

    // 1. Parameters (`with parameters p1 : type, ...`)
    let mut params = Vec::new();
    if let Some(plist) = def.syntax().children().find(|n| n.kind() == K::ParamList) {
        for pnode in plist.children().filter(|n| n.kind() == K::Param) {
            let p_toks = non_trivia_tokens(&pnode);
            if let Some(first) = p_toks.first() {
                let pname = first.text().to_ascii_uppercase();
                let ty = pnode
                    .children()
                    .find(|n| n.kind() == K::TypeRef)
                    .map_or(AbapType::String, |tn| {
                        parse_cds_type_ref(&tn.text().to_string())
                    });
                params.push(CdsParamDef { name: pname, ty });
            }
        }
    }

    // 2. Primary source (`SelectSource` or `ProjectionSource`)
    let src_node = def
        .syntax()
        .children()
        .find(|n| matches!(n.kind(), K::SelectSource | K::ProjectionSource))
        .ok_or_else(|| {
            format!("CDS view `{name}` missing `as select from` or `as projection on`")
        })?;

    let distinct = non_trivia_tokens(&src_node)
        .iter()
        .any(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("distinct"));

    let ds_node = src_node
        .children()
        .find(|n| n.kind() == K::DataSource)
        .ok_or_else(|| format!("CDS view `{name}` missing data source"))?;
    let from = lower_cds_data_source(&ds_node)?;

    // 3. Joins (`JoinClause`)
    let mut joins = Vec::new();
    for jnode in def
        .syntax()
        .children()
        .filter(|n| n.kind() == K::JoinClause)
    {
        joins.push(lower_cds_join(&jnode)?);
    }

    // 4. Associations (`AssociationDef` in header or inside block)
    let mut associations = Vec::new();
    for assoc in def.associations() {
        if let Some(ca) = lower_cds_association(&assoc) {
            associations.push(ca);
        }
    }
    let assoc_names: HashSet<String> = associations.iter().map(|a| a.name.clone()).collect();

    // 5. Select / Projection elements inside `{ ... }`
    let mut projections = Vec::new();
    let mut field_display_names = HashMap::new();
    for elem in def.elements() {
        if let Some(raw_alias) = elem.alias().or_else(|| elem.name()) {
            let trimmed = raw_alias.trim().to_string();
            if !trimmed.is_empty() {
                field_display_names.insert(trimmed.to_ascii_uppercase(), trimmed);
            }
        }
        if let Some(item) = lower_cds_element(&elem, &assoc_names)? {
            projections.push(item);
        }
    }

    // 6. Clauses after `{ ... }`: `WHERE`, `GROUP BY`, `HAVING`, `UNION`
    let where_clause = def
        .syntax()
        .children()
        .find(|n| n.kind() == K::WhereClause)
        .and_then(|w| w.children().next())
        .map(|n| lower_cds_cond(&n));

    let mut group_by = Vec::new();
    if let Some(gb) = def
        .syntax()
        .children()
        .find(|n| n.kind() == K::GroupByClause)
    {
        for child in gb.children() {
            group_by.push(lower_cds_expr(&child));
        }
    }

    let having = def
        .syntax()
        .children()
        .find(|n| n.kind() == K::HavingClause)
        .and_then(|h| h.children().next())
        .map(|n| lower_cds_cond(&n));

    let mut unions = Vec::new();
    for unode in def
        .syntax()
        .children()
        .filter(|n| n.kind() == K::UnionClause)
    {
        let u_toks = non_trivia_tokens(&unode);
        let has_intersect = u_toks
            .iter()
            .any(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("intersect"));
        let has_except = u_toks
            .iter()
            .any(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("except"));
        let has_all = u_toks
            .iter()
            .any(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("all"));
        let op = if has_intersect {
            SetOpKind::Intersect
        } else if has_except {
            SetOpKind::Except
        } else if has_all {
            SetOpKind::UnionAll
        } else {
            SetOpKind::UnionDistinct
        };
        if let Some(branch_plan) = lower_union_branch(&unode)? {
            unions.push(UnionBranch {
                op,
                query: Box::new(branch_plan),
            });
        }
    }

    let query = QueryPlan {
        ctes: Vec::new(),
        distinct,
        from,
        joins,
        associations,
        for_all_entries: None,
        projections,
        where_clause,
        group_by,
        having,
        order_by: Vec::new(),
        up_to_rows: None,
        unions,
    };

    let placeholder_row = Rc::new(StructType {
        name: Some(name.clone()),
        fields: Vec::new(),
    });

    Ok(CdsViewDef {
        name,
        label,
        is_root,
        params,
        query,
        row_type: placeholder_row,
        field_display_names,
        loc,
    })
}

fn lower_cds_data_source(ds_node: &SyntaxNode) -> Result<SqlSource, String> {
    let toks = non_trivia_tokens(ds_node);
    let entity_name = toks
        .first()
        .ok_or("empty CDS data source")?
        .text()
        .to_ascii_uppercase();

    // Optional parameter arguments `( p1 : expr, ... )` inside `ArgList`
    let mut args = Vec::new();
    if let Some(alist) = ds_node.children().find(|n| n.kind() == K::ArgList) {
        for narg in alist.children().filter(|n| n.kind() == K::NamedArg) {
            let ntoks = non_trivia_tokens(&narg);
            if let Some(ptok) = ntoks.first()
                && let Some(val_node) = narg.children().next()
            {
                args.push((ptok.text().to_ascii_uppercase(), lower_cds_expr(&val_node)));
            }
        }
    }

    let explicit_alias = ds_node
        .children()
        .find(|n| n.kind() == K::Alias)
        .and_then(|a| {
            non_trivia_tokens(&a)
                .into_iter()
                .rfind(|t| t.kind() == K::Ident)
                .map(|t| t.text().to_ascii_uppercase())
        });

    let alias = explicit_alias.unwrap_or_else(|| default_entity_alias(&entity_name));

    Ok(SqlSource {
        kind: SqlSourceKind::NamedEntity {
            name: entity_name,
            args,
        },
        alias,
    })
}

fn lower_cds_join(jnode: &SyntaxNode) -> Result<SqlJoin, String> {
    let kw_words: Vec<String> = non_trivia_tokens(jnode)
        .into_iter()
        .filter(|t| t.kind() == K::Keyword)
        .map(|t| t.text().to_ascii_uppercase())
        .collect();
    let kind = if kw_words.iter().any(|w| w == "LEFT") {
        JoinKind::LeftOuter
    } else if kw_words.iter().any(|w| w == "RIGHT") {
        JoinKind::RightOuter
    } else {
        JoinKind::Inner
    };

    let ds = jnode
        .children()
        .find(|n| n.kind() == K::DataSource)
        .ok_or("CDS join missing target data source")?;
    let source = lower_cds_data_source(&ds)?;

    let on = jnode
        .children()
        .find(|n| n.kind() == K::OnClause)
        .and_then(|o| o.children().next())
        .map_or(SqlCond::True, |c| lower_cds_cond(&c));

    Ok(SqlJoin { kind, source, on })
}

fn lower_cds_association(assoc: &Association) -> Option<CdsAssociation> {
    let target = assoc.target()?.trim().to_ascii_uppercase();
    let name = assoc.name()?.trim().to_ascii_uppercase();
    let card = assoc.cardinality().unwrap_or_default();
    let is_to_one =
        card.contains("..1") || card == "[1]" || card.to_ascii_lowercase().contains("to one");
    let on = assoc
        .condition()
        .map_or(SqlCond::True, |c| lower_cds_cond(&c));
    Some(CdsAssociation {
        name,
        target,
        is_to_one,
        on,
    })
}

fn lower_cds_element(
    elem: &Element,
    declared_assocs: &HashSet<String>,
) -> Result<Option<SelectItem>, String> {
    // Inline association definition inside `{ ... }` is already collected via `def.associations()`
    if elem
        .syntax()
        .children()
        .any(|n| n.kind() == K::AssociationDef)
    {
        return Ok(None);
    }

    let Some(expr_node) = elem.expression() else {
        return Ok(None);
    };
    let is_key = elem.is_key();
    let alias = elem.alias().map(|a| a.to_ascii_uppercase());

    // Bare `_Booking` association exposure (`_Booking` with no alias & single segment starting with `_`)
    if alias.is_none() && expr_node.kind() == K::PathExpr {
        let txt = expr_node.text().to_string();
        let trimmed = txt.trim();
        let up = trimmed.to_ascii_uppercase();
        if trimmed.starts_with('_') && !trimmed.contains('.') {
            return Ok(Some(SelectItem::ExposeAssociation(up)));
        }
        if declared_assocs.contains(&up) {
            return Ok(Some(SelectItem::ExposeAssociation(up)));
        }
    }

    let expr = lower_cds_expr(&expr_node);
    let inferred_alias = alias.or_else(|| elem.name().map(|n| n.to_ascii_uppercase()));

    Ok(Some(SelectItem::Expr {
        expr,
        alias: inferred_alias,
        is_key,
    }))
}

fn lower_union_branch(unode: &SyntaxNode) -> Result<Option<QueryPlan>, String> {
    let Some(src_node) = unode
        .children()
        .find(|n| matches!(n.kind(), K::SelectSource | K::ProjectionSource))
    else {
        return Ok(None);
    };
    let distinct = non_trivia_tokens(&src_node)
        .iter()
        .any(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("distinct"));
    let Some(ds_node) = src_node.children().find(|n| n.kind() == K::DataSource) else {
        return Ok(None);
    };
    let from = lower_cds_data_source(&ds_node)?;
    let mut joins = Vec::new();
    for j in unode.children().filter(|n| n.kind() == K::JoinClause) {
        joins.push(lower_cds_join(&j)?);
    }
    let mut projections = Vec::new();
    if let Some(blk) = unode.children().find(|n| n.kind() == K::Block) {
        for el in blk.children().filter_map(Element::cast) {
            if let Some(it) = lower_cds_element(&el, &HashSet::new())? {
                projections.push(it);
            }
        }
    }
    let where_clause = unode
        .children()
        .find(|n| n.kind() == K::WhereClause)
        .and_then(|w| w.children().next())
        .map(|c| lower_cds_cond(&c));

    Ok(Some(QueryPlan {
        ctes: Vec::new(),
        distinct,
        from,
        joins,
        associations: Vec::new(),
        for_all_entries: None,
        projections,
        where_clause,
        group_by: Vec::new(),
        having: None,
        order_by: Vec::new(),
        up_to_rows: None,
        unions: Vec::new(),
    }))
}

fn lower_cds_expr(node: &SyntaxNode) -> SqlExpr {
    match node.kind() {
        K::ParenExpr => node
            .children()
            .next()
            .map_or(SqlExpr::Literal(AbapValue::Int4(0)), |c| lower_cds_expr(&c)),
        K::Literal => parse_cds_literal(node),
        K::ParamRef => {
            let name = non_trivia_tokens(node)
                .last()
                .map_or_else(String::new, |t| t.text().to_ascii_uppercase());
            SqlExpr::ParameterRef(name)
        }
        K::PathExpr => lower_cds_path_expr(node),
        K::UnaryExpr => {
            let inner = node
                .children()
                .next()
                .map_or(SqlExpr::Literal(AbapValue::Int4(0)), |c| lower_cds_expr(&c));
            SqlExpr::Neg(Box::new(inner))
        }
        K::BinaryExpr => {
            let mut kids = node.children();
            let lhs = kids
                .next()
                .map_or(SqlExpr::Literal(AbapValue::Int4(0)), |c| lower_cds_expr(&c));
            let rhs = kids
                .next()
                .map_or(SqlExpr::Literal(AbapValue::Int4(0)), |c| lower_cds_expr(&c));
            let op_tok = non_trivia_tokens(node)
                .into_iter()
                .find(|t| t.kind() == K::Punct)
                .map(|t| t.text().to_string())
                .unwrap_or_else(|| "+".into());
            let op = match op_tok.as_str() {
                "-" => BinOp::Sub,
                "*" => BinOp::Mul,
                "/" => BinOp::Div,
                _ => BinOp::Add,
            };
            SqlExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            }
        }
        K::CallExpr => lower_cds_call_expr(node),
        K::CastExpr => {
            let inner = node
                .children()
                .find(|n| n.kind() != K::TypeRef)
                .map_or(SqlExpr::Literal(AbapValue::Int4(0)), |c| lower_cds_expr(&c));
            let target_type = node
                .children()
                .find(|n| n.kind() == K::TypeRef)
                .map_or(AbapType::String, |tn| {
                    parse_cds_type_ref(&tn.text().to_string())
                });
            SqlExpr::Cast {
                expr: Box::new(inner),
                target_type,
            }
        }
        K::CaseExpr => lower_cds_case_expr(node),
        _ => SqlExpr::Literal(AbapValue::Str(Rc::from(node.text().to_string().trim()))),
    }
}

fn lower_cds_path_expr(node: &SyntaxNode) -> SqlExpr {
    // Walk direct children & tokens: `Ident`/`DollarIdent` separated by `.`, with optional `PathFilter` `[ cond ]`
    let mut segments: Vec<PathSegment> = Vec::new();
    for elem in node.children_with_tokens() {
        match elem {
            NodeOrToken::Token(t) if matches!(t.kind(), K::Ident | K::DollarIdent | K::Keyword) => {
                if t.text() != "." {
                    segments.push(PathSegment {
                        name: t.text().to_ascii_uppercase(),
                        filter: None,
                    });
                }
            }
            NodeOrToken::Node(n) if n.kind() == K::PathFilter => {
                if let Some(last) = segments.last_mut()
                    && let Some(cond_node) = n.children().next()
                {
                    last.filter = Some(Box::new(lower_cds_cond(&cond_node)));
                }
            }
            _ => {}
        }
    }

    if segments.len() == 2 {
        match segments[0].name.as_str() {
            "$PROJECTION" => return SqlExpr::ProjectionRef(segments[1].name.clone()),
            "$PARAMETERS" => return SqlExpr::ParameterRef(segments[1].name.clone()),
            "$SESSION" => return SqlExpr::SessionVar(segments[1].name.clone()),
            _ => {}
        }
    }

    SqlExpr::ColumnPath { segments }
}

fn lower_cds_call_expr(node: &SyntaxNode) -> SqlExpr {
    let fname = non_trivia_tokens(node)
        .first()
        .map_or_else(String::new, |t| t.text().to_ascii_uppercase());

    let mut args = Vec::new();
    let mut named_args = Vec::new();
    let mut has_distinct = false;
    let mut has_star = false;

    if let Some(alist) = node.children().find(|n| n.kind() == K::ArgList) {
        for t in non_trivia_tokens(&alist) {
            if t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("distinct") {
                has_distinct = true;
            }
            if t.text() == "*" {
                has_star = true;
            }
        }
        for child in alist.children() {
            if child.kind() == K::NamedArg {
                let pname = non_trivia_tokens(&child)
                    .first()
                    .map_or_else(String::new, |t| t.text().to_ascii_uppercase());
                if let Some(v) = child.children().next() {
                    let lowered = lower_cds_expr(&v);
                    named_args.push((pname, lowered.clone()));
                    args.push(lowered);
                }
            } else {
                args.push(lower_cds_expr(&child));
            }
        }
    }

    if !named_args.is_empty() && named_args.len() == args.len() {
        return SqlExpr::NamedFuncCall {
            name: fname,
            named_args,
        };
    }

    match fname.as_str() {
        "COUNT" => {
            if has_star || args.is_empty() {
                SqlExpr::Aggregate {
                    func: SqlAggFn::CountAll,
                    arg: None,
                }
            } else {
                SqlExpr::Aggregate {
                    func: if has_distinct {
                        SqlAggFn::CountDistinct
                    } else {
                        SqlAggFn::CountAll
                    },
                    arg: args.into_iter().next().map(Box::new),
                }
            }
        }
        "SUM" => SqlExpr::Aggregate {
            func: SqlAggFn::Sum,
            arg: args.into_iter().next().map(Box::new),
        },
        "AVG" => SqlExpr::Aggregate {
            func: SqlAggFn::Avg,
            arg: args.into_iter().next().map(Box::new),
        },
        "MIN" => SqlExpr::Aggregate {
            func: SqlAggFn::Min,
            arg: args.into_iter().next().map(Box::new),
        },
        "MAX" => SqlExpr::Aggregate {
            func: SqlAggFn::Max,
            arg: args.into_iter().next().map(Box::new),
        },
        _ => SqlExpr::FuncCall { name: fname, args },
    }
}

fn lower_cds_case_expr(node: &SyntaxNode) -> SqlExpr {
    // Searched `case when cond then res ...` vs simple `case op when val then res ...`
    let first_child = node.children().next();
    let is_searched = first_child
        .as_ref()
        .is_some_and(|c| c.kind() == K::WhenClause);

    let else_expr = node
        .children()
        .find(|n| n.kind() == K::ElseClause)
        .and_then(|e| e.children().next())
        .map(|c| Box::new(lower_cds_expr(&c)));

    if is_searched {
        let mut branches = Vec::new();
        for w in node.children().filter(|n| n.kind() == K::WhenClause) {
            let mut kids = w.children();
            if let (Some(cnode), Some(vnode)) = (kids.next(), kids.next()) {
                branches.push((lower_cds_cond(&cnode), lower_cds_expr(&vnode)));
            }
        }
        SqlExpr::CaseSearched {
            branches,
            else_expr,
        }
    } else {
        let operand =
            first_child.map_or(SqlExpr::Literal(AbapValue::Int4(0)), |c| lower_cds_expr(&c));
        let mut branches = Vec::new();
        for w in node.children().filter(|n| n.kind() == K::WhenClause) {
            let mut kids = w.children();
            if let (Some(mnode), Some(vnode)) = (kids.next(), kids.next()) {
                branches.push((lower_cds_expr(&mnode), lower_cds_expr(&vnode)));
            }
        }
        SqlExpr::CaseSimple {
            operand: Box::new(operand),
            branches,
            else_expr,
        }
    }
}

fn lower_cds_cond(node: &SyntaxNode) -> SqlCond {
    match node.kind() {
        K::ParenExpr => node
            .children()
            .next()
            .map_or(SqlCond::True, |c| lower_cds_cond(&c)),
        K::NotExpr => {
            let inner = node
                .children()
                .next()
                .map_or(SqlCond::True, |c| lower_cds_cond(&c));
            SqlCond::Not(Box::new(inner))
        }
        K::LogicalExpr => {
            let is_or = non_trivia_tokens(node)
                .iter()
                .any(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("or"));
            let mut kids = node.children();
            let a = kids.next().map_or(SqlCond::True, |c| lower_cds_cond(&c));
            let b = kids.next().map_or(SqlCond::True, |c| lower_cds_cond(&c));
            if is_or {
                SqlCond::Or(Box::new(a), Box::new(b))
            } else {
                SqlCond::And(Box::new(a), Box::new(b))
            }
        }
        K::ComparisonExpr => {
            let kws: Vec<String> = non_trivia_tokens(node)
                .into_iter()
                .filter(|t| t.kind() == K::Keyword)
                .map(|t| t.text().to_ascii_uppercase())
                .collect();
            let negated = kws.iter().any(|w| w == "NOT");
            let mut kids: Vec<SyntaxNode> = node.children().collect();

            if kws.iter().any(|w| w == "NULL") {
                let e = kids
                    .first()
                    .map_or(SqlExpr::Literal(AbapValue::Int4(0)), lower_cds_expr);
                return SqlCond::IsNull { expr: e, negated };
            }
            if kws.iter().any(|w| w == "INITIAL") {
                let e = kids
                    .first()
                    .map_or(SqlExpr::Literal(AbapValue::Int4(0)), lower_cds_expr);
                return SqlCond::IsInitial { expr: e, negated };
            }
            if kws.iter().any(|w| w == "BETWEEN") && kids.len() >= 3 {
                return SqlCond::Between {
                    expr: lower_cds_expr(&kids[0]),
                    low: lower_cds_expr(&kids[1]),
                    high: lower_cds_expr(&kids[2]),
                    negated,
                };
            }
            if kws.iter().any(|w| w == "LIKE") && kids.len() >= 2 {
                return SqlCond::Like {
                    expr: lower_cds_expr(&kids[0]),
                    pattern: lower_cds_expr(&kids[1]),
                    negated,
                };
            }
            if kws.iter().any(|w| w == "IN") && !kids.is_empty() {
                let expr = lower_cds_expr(&kids.remove(0));
                let values = kids.iter().map(lower_cds_expr).collect();
                return SqlCond::InList {
                    expr,
                    values,
                    negated,
                };
            }

            let lhs = kids
                .first()
                .map_or(SqlExpr::Literal(AbapValue::Int4(0)), lower_cds_expr);
            let rhs = kids
                .get(1)
                .map_or(SqlExpr::Literal(AbapValue::Int4(0)), lower_cds_expr);
            let punct: String = non_trivia_tokens(node)
                .into_iter()
                .filter(|t| t.kind() == K::Punct)
                .map(|t| t.text().to_string())
                .collect();
            let op = match punct.as_str() {
                "<>" | "!=" => BinOp::Ne,
                "<" => BinOp::Lt,
                "<=" => BinOp::Le,
                ">" => BinOp::Gt,
                ">=" => BinOp::Ge,
                _ => BinOp::Eq,
            };
            SqlCond::Compare { op, lhs, rhs }
        }
        _ => SqlCond::True,
    }
}

fn parse_cds_literal(node: &SyntaxNode) -> SqlExpr {
    let toks = non_trivia_tokens(node);
    // Typed literal `abap.dats'20261227'` or plain `'EUR'` / `42`
    if let Some(str_tok) = toks.iter().find(|t| t.kind() == K::String) {
        let raw = str_tok.text();
        let unquoted = raw
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .unwrap_or(raw)
            .replace("''", "'");
        let len = unquoted.chars().count().max(1);
        return SqlExpr::Literal(AbapValue::Char {
            value: unquoted.trim_end_matches(' ').to_string(),
            len,
        });
    }
    if let Some(num_tok) = toks.iter().find(|t| t.kind() == K::Number) {
        let txt = num_tok.text();
        if let Ok(i) = txt.parse::<i32>() {
            return SqlExpr::Literal(AbapValue::Int4(i));
        }
        if let Ok(p) = abap_cloud_value::PackedDecimal::parse_str(txt, 16, 4) {
            return SqlExpr::Literal(AbapValue::Packed(p));
        }
    }
    let txt = node.text().to_string();
    match txt.trim().to_ascii_uppercase().as_str() {
        "TRUE" => SqlExpr::Literal(AbapValue::Bool(true)),
        "FALSE" => SqlExpr::Literal(AbapValue::Bool(false)),
        _ => SqlExpr::Literal(AbapValue::Str(Rc::from(txt.trim()))),
    }
}

#[must_use]
pub fn parse_cds_type_ref(raw: &str) -> AbapType {
    let clean = raw
        .trim()
        .trim_start_matches(':')
        .trim()
        .to_ascii_uppercase();
    let base = clean.strip_prefix("ABAP.").unwrap_or(&clean);

    // Extract `(len)` or `(len, dec)`
    let (head, nums) = match base.split_once('(') {
        Some((h, rest)) => {
            let inner = rest.trim_end_matches(')');
            let parsed: Vec<usize> = inner
                .split(',')
                .filter_map(|p| p.trim().parse::<usize>().ok())
                .collect();
            (h.trim(), parsed)
        }
        None => (base, Vec::new()),
    };

    match head {
        "INT1" | "INT2" | "INT4" => AbapType::Int4,
        "INT8" => AbapType::Int8,
        "FLTP" => AbapType::Float,
        "DECFLOAT16" => AbapType::DecFloat16,
        "DECFLOAT34" => AbapType::DecFloat34,
        "DEC" | "CURR" | "QUAN" => {
            let digits = nums.first().copied().unwrap_or(15);
            let dec = nums.get(1).copied().unwrap_or(2) as u8;
            let byte_len = digits.div_ceil(2).clamp(1, 16) as u8;
            AbapType::Packed {
                len: byte_len,
                decimals: dec.min(14),
            }
        }
        "CHAR" | "CUKY" | "UNIT" | "CLNT" | "LANG" => {
            AbapType::Char(nums.first().copied().unwrap_or(1))
        }
        "NUMC" => AbapType::Numc(nums.first().copied().unwrap_or(1)),
        "DATS" | "DATN" => AbapType::Date,
        "TIMS" | "TIMN" => AbapType::Time,
        "STRING" | "SSTRING" => AbapType::String,
        "RAW" | "RAWSTRING" => AbapType::XString,
        _ => AbapType::String,
    }
}

#[must_use]
pub fn default_entity_alias(entity_upper: &str) -> String {
    entity_upper
        .rsplit_once('/')
        .map_or(entity_upper, |(_, tail)| tail)
        .to_string()
}

fn derive_cds_row_type(
    view: &CdsViewDef,
    global_types: &HashMap<String, AbapType>,
    assoc_map: &HashMap<String, Vec<CdsAssociation>>,
) -> Rc<StructType> {
    // Build alias -> StructType lookup for `from`, `joins`, and `associations`
    let mut source_structs: HashMap<String, Rc<StructType>> = HashMap::new();
    let mut primary_struct: Option<Rc<StructType>> = None;

    if let SqlSourceKind::NamedEntity { name, .. } = &view.query.from.kind
        && let Some(AbapType::Struct(st)) = global_types.get(name)
    {
        primary_struct = Some(Rc::clone(st));
        source_structs.insert(view.query.from.alias.clone(), Rc::clone(st));
        source_structs.insert(name.clone(), Rc::clone(st));
    }

    for j in &view.query.joins {
        if let SqlSourceKind::NamedEntity { name, .. } = &j.source.kind
            && let Some(AbapType::Struct(st)) = global_types.get(name)
        {
            source_structs.insert(j.source.alias.clone(), Rc::clone(st));
        }
    }

    let mut all_assocs = view.query.associations.clone();
    if let SqlSourceKind::NamedEntity { name, .. } = &view.query.from.kind
        && let Some(inherited) = assoc_map.get(name)
    {
        for a in inherited {
            if !all_assocs.iter().any(|x| x.name == a.name) {
                all_assocs.push(a.clone());
            }
        }
    }
    for a in &all_assocs {
        if let Some(AbapType::Struct(st)) = global_types.get(&a.target) {
            source_structs.insert(a.name.clone(), Rc::clone(st));
        }
    }

    let param_types: HashMap<String, AbapType> = view
        .params
        .iter()
        .map(|p| (p.name.clone(), p.ty.clone()))
        .collect();

    let mut fields = Vec::new();
    for item in &view.query.projections {
        match item {
            SelectItem::AllColumns => {
                if let Some(ps) = &primary_struct {
                    fields.extend(ps.fields.iter().cloned());
                }
            }
            SelectItem::AllFromAlias(al) => {
                if let Some(st) = source_structs.get(&al.to_ascii_uppercase()) {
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
                    primary_struct.as_deref(),
                    &source_structs,
                    &param_types,
                );
                fields.push(StructField {
                    name: col_name,
                    ty: col_ty,
                });
            }
        }
    }

    Rc::new(StructType {
        name: Some(view.name.clone()),
        fields,
    })
}

pub fn infer_default_col_name(expr: &SqlExpr) -> Option<String> {
    match expr {
        SqlExpr::ColumnPath { segments } => segments.last().map(|s| s.name.clone()),
        SqlExpr::ProjectionRef(n) | SqlExpr::ParameterRef(n) => Some(n.clone()),
        _ => None,
    }
}

fn lower_abstract_entity(def: &Definition) -> Option<(String, StructType)> {
    let raw_name = def.name()?.trim().to_ascii_uppercase();
    if raw_name.is_empty() {
        return None;
    }
    let mut fields = Vec::new();
    let text = def.syntax().text().to_string();
    if let (Some(open), Some(close)) = (text.find('{'), text.rfind('}'))
        && close > open
    {
        for raw_stmt in text[open + 1..close].split(';') {
            let cleaned = raw_stmt.trim();
            if cleaned.is_empty() {
                continue;
            }
            // Strip any leading `@...` annotation lines
            let mut body_line = cleaned;
            while let Some(pos) = body_line.find('@') {
                if body_line[..pos].trim().is_empty()
                    && let Some(nl) = body_line[pos..].find('\n')
                {
                    body_line = body_line[pos + nl + 1..].trim();
                    continue;
                }
                break;
            }
            if let Some((lhs, rhs)) = body_line.split_once(':') {
                let words: Vec<&str> = lhs.split_whitespace().collect();
                let fname = words
                    .last()
                    .copied()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_uppercase();
                if fname.is_empty() {
                    continue;
                }
                let ty = crate::table_lower::parse_ddl_column_type(rhs.trim());
                fields.push(StructField { name: fname, ty });
            }
        }
    }
    Some((
        raw_name.clone(),
        StructType {
            name: Some(raw_name),
            fields,
        },
    ))
}

fn fuzzy_field_type<'a>(st: &'a StructType, col: &str) -> Option<&'a AbapType> {
    if let Some(ty) = st.field_type(col) {
        return Some(ty);
    }
    let norm: String = col
        .chars()
        .filter(|c| *c != '_')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    st.fields
        .iter()
        .find(|f| {
            let fn_norm: String = f
                .name
                .chars()
                .filter(|c| *c != '_')
                .map(|c| c.to_ascii_uppercase())
                .collect();
            fn_norm == norm
        })
        .map(|f| &f.ty)
}

pub fn infer_sql_expr_type(
    expr: &SqlExpr,
    primary_struct: Option<&StructType>,
    source_structs: &HashMap<String, Rc<StructType>>,
    param_types: &HashMap<String, AbapType>,
) -> AbapType {
    match expr {
        SqlExpr::Literal(v) => v.abap_type(),
        SqlExpr::ParameterRef(p) => param_types.get(p).cloned().unwrap_or(AbapType::String),
        SqlExpr::SessionVar(s) => match s.as_str() {
            "SYSTEM_DATE" => AbapType::Date,
            "CLIENT" => AbapType::Char(3),
            "SYSTEM_LANGUAGE" => AbapType::Char(1),
            _ => AbapType::String,
        },
        SqlExpr::ColumnPath { segments } => {
            if segments.len() == 1 {
                let col = &segments[0].name;
                if let Some(ps) = primary_struct
                    && let Some(ty) = fuzzy_field_type(ps, col)
                {
                    return ty.clone();
                }
                for st in source_structs.values() {
                    if let Some(ty) = fuzzy_field_type(st, col) {
                        return ty.clone();
                    }
                }
                AbapType::String
            } else if segments.len() >= 2 {
                let qualifier = &segments[segments.len() - 2].name;
                let col = &segments[segments.len() - 1].name;
                if let Some(st) = source_structs.get(qualifier)
                    && let Some(ty) = fuzzy_field_type(st, col)
                {
                    return ty.clone();
                }
                if segments.len() >= 3
                    && let Some(st) = source_structs.get(&segments[0].name)
                    && let Some(ty) = fuzzy_field_type(st, col)
                {
                    return ty.clone();
                }
                AbapType::String
            } else {
                AbapType::String
            }
        }
        SqlExpr::Cast { target_type, .. } => target_type.clone(),
        SqlExpr::Aggregate { func, arg } => match func {
            SqlAggFn::CountAll | SqlAggFn::CountDistinct => AbapType::Int4,
            SqlAggFn::Avg => AbapType::Packed {
                len: 8,
                decimals: 2,
            },
            SqlAggFn::Sum | SqlAggFn::Min | SqlAggFn::Max => {
                arg.as_ref().map_or(AbapType::Int4, |inner| {
                    infer_sql_expr_type(inner, primary_struct, source_structs, param_types)
                })
            }
        },
        SqlExpr::Binary { lhs, rhs, op } => {
            let lt = infer_sql_expr_type(lhs, primary_struct, source_structs, param_types);
            let rt = infer_sql_expr_type(rhs, primary_struct, source_structs, param_types);
            if matches!(lt, AbapType::Packed { .. }) {
                lt
            } else if matches!(rt, AbapType::Packed { .. }) {
                rt
            } else if *op == BinOp::Div {
                AbapType::Packed {
                    len: 8,
                    decimals: 2,
                }
            } else {
                lt
            }
        }
        SqlExpr::FuncCall { name, args } => match name.as_str() {
            "LENGTH" | "INSTR" | "DATS_DAYS_BETWEEN" | "DATS_IS_VALID" | "TIMS_IS_VALID"
            | "DIV" | "MOD" => AbapType::Int4,
            "DATS_ADD_DAYS" => AbapType::Date,
            "DIVISION" | "CURRENCY_CONVERSION" => AbapType::Packed {
                len: 8,
                decimals: 2,
            },
            "COALESCE" => args.first().map_or(AbapType::String, |a| {
                infer_sql_expr_type(a, primary_struct, source_structs, param_types)
            }),
            "ROUND" | "ABS" => args.first().map_or(
                AbapType::Packed {
                    len: 8,
                    decimals: 2,
                },
                |a| infer_sql_expr_type(a, primary_struct, source_structs, param_types),
            ),
            _ => AbapType::String,
        },
        SqlExpr::NamedFuncCall { name, .. } => match name.as_str() {
            "CURRENCY_CONVERSION" | "UNIT_CONVERSION" | "DECIMAL_SHIFT" => AbapType::Packed {
                len: 8,
                decimals: 2,
            },
            "DATS_ADD_DAYS" => AbapType::Date,
            "DATS_DAYS_BETWEEN" | "DATS_IS_VALID" => AbapType::Int4,
            _ => AbapType::String,
        },
        SqlExpr::Window { func, arg, .. } => match func {
            crate::sql_ir::SqlWindowFn::RowNumber
            | crate::sql_ir::SqlWindowFn::Rank
            | crate::sql_ir::SqlWindowFn::DenseRank => AbapType::Int4,
            crate::sql_ir::SqlWindowFn::Agg(SqlAggFn::CountAll | SqlAggFn::CountDistinct) => {
                AbapType::Int4
            }
            crate::sql_ir::SqlWindowFn::Agg(SqlAggFn::Avg) => AbapType::Packed {
                len: 8,
                decimals: 2,
            },
            crate::sql_ir::SqlWindowFn::Agg(_) => arg.as_ref().map_or(AbapType::Int4, |inner| {
                infer_sql_expr_type(inner, primary_struct, source_structs, param_types)
            }),
        },
        SqlExpr::CaseSearched {
            branches,
            else_expr,
        } => branches
            .first()
            .map(|(_, v)| infer_sql_expr_type(v, primary_struct, source_structs, param_types))
            .or_else(|| {
                else_expr
                    .as_ref()
                    .map(|e| infer_sql_expr_type(e, primary_struct, source_structs, param_types))
            })
            .unwrap_or(AbapType::String),
        SqlExpr::CaseSimple {
            branches,
            else_expr,
            ..
        } => branches
            .first()
            .map(|(_, v)| infer_sql_expr_type(v, primary_struct, source_structs, param_types))
            .or_else(|| {
                else_expr
                    .as_ref()
                    .map(|e| infer_sql_expr_type(e, primary_struct, source_structs, param_types))
            })
            .unwrap_or(AbapType::String),
        _ => AbapType::String,
    }
}

fn topo_sort_views(views: Vec<CdsViewDef>) -> Vec<CdsViewDef> {
    let by_name: HashMap<String, CdsViewDef> =
        views.into_iter().map(|v| (v.name.clone(), v)).collect();
    let mut visited = HashSet::new();
    let mut ordered = Vec::with_capacity(by_name.len());

    fn visit(
        name: &str,
        by_name: &HashMap<String, CdsViewDef>,
        visited: &mut HashSet<String>,
        ordered: &mut Vec<CdsViewDef>,
    ) {
        if !visited.insert(name.to_string()) {
            return;
        }
        let Some(v) = by_name.get(name) else {
            return;
        };
        if let SqlSourceKind::NamedEntity { name: dep, .. } = &v.query.from.kind
            && by_name.contains_key(dep)
        {
            visit(dep, by_name, visited, ordered);
        }
        for j in &v.query.joins {
            if let SqlSourceKind::NamedEntity { name: dep, .. } = &j.source.kind
                && by_name.contains_key(dep)
            {
                visit(dep, by_name, visited, ordered);
            }
        }
        for a in &v.query.associations {
            if by_name.contains_key(&a.target) {
                visit(&a.target, by_name, visited, ordered);
            }
        }
        ordered.push(v.clone());
    }

    let mut names: Vec<String> = by_name.keys().cloned().collect();
    names.sort();
    for n in names {
        visit(&n, &by_name, &mut visited, &mut ordered);
    }
    ordered
}

fn non_trivia_tokens(node: &SyntaxNode) -> Vec<abap_cloud_syntax::cds::SyntaxToken> {
    node.children_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| !t.kind().is_trivia())
        .collect()
}
