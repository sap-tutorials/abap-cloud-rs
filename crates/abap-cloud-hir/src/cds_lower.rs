//! ABAP CDS View Entity (`DDLS`) CST-to-`CdsViewDef` lowerer & static column type resolver.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use abap_cloud_syntax::cds::SyntaxKind as K;
use abap_cloud_syntax::cds::SyntaxNode;
use abap_cloud_syntax::cds::ast::{Annotation, Association, AstNode, Definition, Element};
use abap_cloud_syntax::{LineIndex, SourceText, Span};
use abap_cloud_value::{
    AbapType, AbapValue, DecFloat, DecFloatKind, PackedDecimal, StructField, StructType,
};
use rowan::NodeOrToken;

use crate::diagnostics::{CloudDiagnostic, QuickFix, Severity, SourceLoc, Utf16Map};
use crate::dmo_schema::DdicTableSchema;
use crate::model::BinOp;
use crate::sql_ir::{
    AccessControlCheck, CdsAssociation, CdsHierarchySpec, CdsParamDef, CdsViewDef, JoinKind,
    OrderByItem, PathSegment, QueryPlan, SelectItem, SetOpKind, SqlAggFn, SqlCond, SqlExpr,
    SqlJoin, SqlSource, SqlSourceKind, SqlWindowFn, UnionBranch, VirtualElementDef, WindowFrame,
    WindowFrameBound,
};
use crate::types_lower::builtin_type_by_name;

/// Lowered metadata for a CDS enumerated type (`DEFINE TYPE <name> : <base> ENUM { ... }`).
#[derive(Debug, Clone)]
pub struct CdsEnumTypeDef {
    /// Uppercase canonical type name (`ZTY_STATUS`).
    pub name: String,
    /// Underlying elementary ABAP type (`AbapType::Char(1)`, etc.).
    pub base_type: AbapType,
    /// Enumerated members `(MEMBER_UPPER, coerced_value)` in declaration order.
    pub members: Vec<(String, AbapValue)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtendTargetKind {
    View,
    AbstractEntity,
    CustomEntity,
}

#[derive(Debug, Clone)]
struct AssocRedirection {
    orig_name: String,
    alias: Option<String>,
    target: String,
    is_parent: bool,
}

#[derive(Debug, Clone)]
struct CdsViewExtension {
    kind: ExtendTargetKind,
    target_view: String,
    associations: Vec<CdsAssociation>,
    projections: Vec<SelectItem>,
    field_display_names: HashMap<String, String>,
    virtual_elements: Vec<VirtualElementDef>,
    localized_fields: Vec<String>,
    redirections: Vec<AssocRedirection>,
    /// Typed fields for `EXTEND ABSTRACT ENTITY` / `EXTEND CUSTOM ENTITY`: `(UPPER_NAME, display_name, ty, is_key)`.
    typed_fields: Vec<(String, String, AbapType, bool)>,
    loc: SourceLoc,
}

/// Emit ABAP Cloud LV5 Gatekeeper diagnostics for classic DDIC-based `DEFINE VIEW`
/// (obsolete in Language Version 5; use `DEFINE VIEW ENTITY` instead) and `@AbapCatalog.sqlViewName`.
pub fn check_classic_cds_view_diagnostics(
    file_name: &str,
    src_text: &str,
    li: &LineIndex<'_>,
    u16_map: &Utf16Map,
    sf: &abap_cloud_syntax::cds::ast::SourceFile,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    let mut has_classic_view = false;
    for def in sf.definitions() {
        if def.kind() != K::ViewDef {
            continue;
        }
        has_classic_view = true;

        // Locate `define [root] view` tokens for an exact 1-click Quick Fix span
        let toks = non_trivia_tokens(def.syntax());
        let define_tok = toks
            .iter()
            .find(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("define"));
        let view_tok = toks
            .iter()
            .find(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("view"));

        let (span, replacement) = if let (Some(dt), Some(vt)) = (define_tok, view_tok) {
            let start: u32 = dt.text_range().start().into();
            let end: u32 = vt.text_range().end().into();
            let repl = if def.is_root() {
                "define root view entity"
            } else {
                "define view entity"
            };
            (Span::new(start, end), repl.to_string())
        } else {
            let r = def.syntax().text_range();
            (
                Span::new(r.start().into(), r.end().into()),
                "define view entity".to_string(),
            )
        };

        let loc = SourceLoc::from_span_utf16(file_name, li, u16_map, span);
        let qf = QuickFix {
            title: format!("Replace classic `define view` with `{replacement}`"),
            start_byte: loc.start_byte,
            end_byte: loc.end_byte,
            start_utf16: loc.start_utf16,
            end_utf16: loc.end_utf16,
            replacement,
        };
        let vname = def.name().unwrap_or_else(|| "<view>".into());
        diagnostics.push(CloudDiagnostic {
            code: "CLOUD_OBSOLETE_CDS_VIEW".into(),
            severity: Severity::Error,
            message: format!(
                "Classic DDIC-based CDS `DEFINE VIEW {vname}` is obsolete in ABAP Cloud (Language Version 5). Migrate to `DEFINE VIEW ENTITY {vname}`."
            ),
            loc,
            quick_fix: Some(qf),
        });
    }

    // Flag `@AbapCatalog.sqlViewName` on classic views (or anywhere in a DDLS file)
    let all_annots: Vec<Annotation> = sf
        .annotations()
        .chain(sf.definitions().flat_map(|d| {
            d.syntax()
                .children()
                .filter_map(Annotation::cast)
                .collect::<Vec<_>>()
        }))
        .collect();
    for an in all_annots {
        if an.name().eq_ignore_ascii_case("AbapCatalog.sqlViewName") {
            let r = an.syntax().text_range();
            let start: u32 = r.start().into();
            let mut end: u32 = r.end().into();
            // Include a single trailing newline in the removal Quick Fix so no blank line is left behind
            if src_text.as_bytes().get(end as usize) == Some(&b'\n') {
                end += 1;
            }
            let span = Span::new(start, r.end().into());
            let loc = SourceLoc::from_span_utf16(file_name, li, u16_map, span);
            let qf_loc = SourceLoc::from_span_utf16(file_name, li, u16_map, Span::new(start, end));
            let msg = if has_classic_view {
                "Annotation `@AbapCatalog.sqlViewName` is only valid for obsolete DDIC-based CDS views and must be removed when migrating to `DEFINE VIEW ENTITY`."
            } else {
                "Annotation `@AbapCatalog.sqlViewName` is forbidden in ABAP Cloud (Language Version 5) CDS View Entities."
            };
            diagnostics.push(CloudDiagnostic {
                code: "CLOUD_OBSOLETE_CDS_VIEW".into(),
                severity: Severity::Error,
                message: msg.into(),
                loc,
                quick_fix: Some(QuickFix {
                    title: "Remove obsolete `@AbapCatalog.sqlViewName` annotation".into(),
                    start_byte: qf_loc.start_byte,
                    end_byte: qf_loc.end_byte,
                    start_utf16: qf_loc.start_utf16,
                    end_utf16: qf_loc.end_utf16,
                    replacement: String::new(),
                }),
            });
        }
    }
}

/// Extract lowered CDS enumerated type metadata (`DEFINE TYPE <name> : <base> ENUM { ... }`)
/// from workspace DDLS files.
#[must_use]
pub fn lower_cds_enum_types(
    cds_sources: &[(String, SourceText)],
    global_types: &HashMap<String, AbapType>,
) -> Vec<CdsEnumTypeDef> {
    let mut enums = Vec::new();
    for (_file_name, src) in cds_sources {
        let parse = abap_cloud_syntax::cds::parse(src, abap_cloud_syntax::cds::Dialect::Ddls);
        let sf = abap_cloud_syntax::cds::ast::SourceFile::from_node(parse.syntax());
        for def in sf.definitions() {
            if def.kind() == K::TypeDef
                && let Some(edef) = lower_cds_enum_type_def(&def, global_types)
            {
                enums.push(edef);
            }
        }
    }
    enums
}

pub fn lower_cds_files(
    cds_sources: &[(String, SourceText)],
    global_types: &mut HashMap<String, AbapType>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> Vec<CdsViewDef> {
    lower_cds_files_with_tables(cds_sources, global_types, diagnostics).0
}

pub fn lower_cds_files_with_tables(
    cds_sources: &[(String, SourceText)],
    global_types: &mut HashMap<String, AbapType>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> (Vec<CdsViewDef>, Vec<DdicTableSchema>) {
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

    // Pre-pass: lower all `DEFINE TYPE` (simple, enumerated, structured) in two sub-passes
    // so structured types can reference simple/enum types declared in any file order.
    let parsed_files: Vec<(
        &str,
        &SourceText,
        LineIndex<'_>,
        Utf16Map,
        abap_cloud_syntax::cds::Parse,
    )> = cds_sources
        .iter()
        .map(|(file_name, src)| {
            let u16_map = Utf16Map::new(src.text());
            let li = LineIndex::new(src.text());
            let parse = abap_cloud_syntax::cds::parse(src, abap_cloud_syntax::cds::Dialect::Ddls);
            (file_name.as_str(), src, li, u16_map, parse)
        })
        .collect();

    // Pass 0a: simple & enumerated `DEFINE TYPE`s
    for (file_name, _src, li, u16_map, parse) in &parsed_files {
        let sf = abap_cloud_syntax::cds::ast::SourceFile::from_node(parse.syntax());
        for def in sf.definitions() {
            if def.kind() != K::TypeDef {
                continue;
            }
            if def.syntax().children().any(|n| n.kind() == K::TypeRef) {
                let r = def.syntax().text_range();
                let loc = SourceLoc::from_span_utf16(
                    file_name,
                    li,
                    u16_map,
                    Span::new(r.start().into(), r.end().into()),
                );
                if let Some((tname, ty)) = lower_cds_type_def(&def, global_types) {
                    if !crate::gatekeeper::is_allowed_playground_object_name(&tname) {
                        diagnostics.push(CloudDiagnostic {
                            code: "CLOUD_SAP_NAMESPACE".into(),
                            severity: Severity::Error,
                            message: format!(
                                "Declaring CDS type `{tname}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                            ),
                            loc,
                            quick_fix: None,
                        });
                    } else {
                        global_types.insert(tname, ty);
                    }
                }
            }
        }
    }

    // Pass 0b: structured `DEFINE TYPE`s (may reference simple/enum types registered in Pass 0a)
    for (file_name, _src, li, u16_map, parse) in &parsed_files {
        let sf = abap_cloud_syntax::cds::ast::SourceFile::from_node(parse.syntax());
        for def in sf.definitions() {
            if def.kind() != K::TypeDef {
                continue;
            }
            if !def.syntax().children().any(|n| n.kind() == K::TypeRef) {
                let r = def.syntax().text_range();
                let loc = SourceLoc::from_span_utf16(
                    file_name,
                    li,
                    u16_map,
                    Span::new(r.start().into(), r.end().into()),
                );
                if let Some((tname, ty)) = lower_cds_type_def(&def, global_types) {
                    if !crate::gatekeeper::is_allowed_playground_object_name(&tname) {
                        diagnostics.push(CloudDiagnostic {
                            code: "CLOUD_SAP_NAMESPACE".into(),
                            severity: Severity::Error,
                            message: format!(
                                "Declaring CDS type `{tname}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                            ),
                            loc,
                            quick_fix: None,
                        });
                    } else {
                        global_types.insert(tname, ty);
                    }
                }
            }
        }
    }

    let mut raw_views = Vec::new();
    let mut table_entity_schemas: Vec<DdicTableSchema> = Vec::new();
    let mut extensions: Vec<CdsViewExtension> = Vec::new();
    let mut redirections_by_view: HashMap<String, Vec<AssocRedirection>> = HashMap::new();

    for (file_name, src, li, u16_map, parse) in &parsed_files {
        let sf = abap_cloud_syntax::cds::ast::SourceFile::from_node(parse.syntax());
        check_classic_cds_view_diagnostics(file_name, src.text(), li, u16_map, &sf, diagnostics);

        let header_label = extract_end_user_label(sf.annotations());
        let header_auth_check = extract_access_control_check(sf.annotations());
        let query_provider =
            extract_abap_class_annotation(sf.annotations(), "ObjectModel.query.implementedBy");

        for def in sf.definitions() {
            let r = def.syntax().text_range();
            let loc = SourceLoc::from_span_utf16(
                file_name,
                li,
                u16_map,
                Span::new(r.start().into(), r.end().into()),
            );

            match def.kind() {
                K::TypeDef => {
                    // Already lowered in Pass 0a/0b
                }
                K::TableEntityDef => {
                    let def_auth_check = extract_access_control_check(
                        def.syntax().children().filter_map(Annotation::cast),
                    )
                    .or(header_auth_check)
                    .unwrap_or_default();
                    match lower_table_entity(
                        &def,
                        header_label.clone(),
                        def_auth_check,
                        global_types,
                        loc.clone(),
                    ) {
                        Ok((view, schema)) => {
                            if !crate::gatekeeper::is_allowed_playground_object_name(&view.name) {
                                diagnostics.push(CloudDiagnostic {
                                    code: "CLOUD_SAP_NAMESPACE".into(),
                                    severity: Severity::Error,
                                    message: format!(
                                        "Declaring CDS table entity `{}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name.",
                                        view.name
                                    ),
                                    loc,
                                    quick_fix: None,
                                });
                            } else {
                                global_types.insert(
                                    view.name.clone(),
                                    AbapType::Struct(Rc::clone(&view.row_type)),
                                );
                                table_entity_schemas.push(schema);
                                raw_views.push(view);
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
                K::AbstractEntityDef => {
                    if let Some((aname, st)) = lower_abstract_entity(&def, global_types) {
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
                }
                K::CustomEntityDef => {
                    let def_auth_check = extract_access_control_check(
                        def.syntax().children().filter_map(Annotation::cast),
                    )
                    .or(header_auth_check)
                    .unwrap_or_default();
                    match lower_custom_entity(
                        &def,
                        header_label.clone(),
                        def_auth_check,
                        query_provider.clone(),
                        global_types,
                        loc.clone(),
                    ) {
                        Ok(v) => {
                            if !crate::gatekeeper::is_allowed_playground_object_name(&v.name) {
                                diagnostics.push(CloudDiagnostic {
                                    code: "CLOUD_SAP_NAMESPACE".into(),
                                    severity: Severity::Error,
                                    message: format!(
                                        "Declaring CDS custom entity `{}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name.",
                                        v.name
                                    ),
                                    loc,
                                    quick_fix: None,
                                });
                            } else {
                                global_types.insert(
                                    v.name.clone(),
                                    AbapType::Struct(Rc::clone(&v.row_type)),
                                );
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
                K::HierarchyDef => {
                    let def_auth_check = extract_access_control_check(
                        def.syntax().children().filter_map(Annotation::cast),
                    )
                    .or(header_auth_check)
                    .unwrap_or_default();
                    match lower_hierarchy_def(
                        &def,
                        header_label.clone(),
                        def_auth_check,
                        loc.clone(),
                    ) {
                        Ok(v) => {
                            if !crate::gatekeeper::is_allowed_playground_object_name(&v.name) {
                                diagnostics.push(CloudDiagnostic {
                                    code: "CLOUD_SAP_NAMESPACE".into(),
                                    severity: Severity::Error,
                                    message: format!(
                                        "Declaring CDS hierarchy `{}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name.",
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
                K::ExtendViewDef => match lower_extend_view_def(&def, global_types, loc.clone()) {
                    Ok(ext) => extensions.push(ext),
                    Err(msg) => diagnostics.push(CloudDiagnostic {
                        code: "CDS_LOWER_ERROR".into(),
                        severity: Severity::Error,
                        message: msg,
                        loc,
                        quick_fix: None,
                    }),
                },
                K::TableFunctionDef => {
                    if let Some((tf_name, st)) = lower_abstract_entity(&def, global_types) {
                        if !crate::gatekeeper::is_allowed_playground_object_name(&tf_name) {
                            diagnostics.push(CloudDiagnostic {
                                code: "CLOUD_SAP_NAMESPACE".into(),
                                severity: Severity::Error,
                                message: format!(
                                    "Declaring CDS table function `{tf_name}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                                ),
                                loc,
                                quick_fix: None,
                            });
                        } else {
                            global_types.insert(tf_name, AbapType::Struct(Rc::new(st)));
                        }
                    }
                }
                K::ScalarFunctionDef => {
                    if let Some(raw_name) = def.name() {
                        let sf_name = raw_name.trim().to_ascii_uppercase();
                        if !sf_name.is_empty() {
                            if !crate::gatekeeper::is_allowed_playground_object_name(&sf_name) {
                                diagnostics.push(CloudDiagnostic {
                                    code: "CLOUD_SAP_NAMESPACE".into(),
                                    severity: Severity::Error,
                                    message: format!(
                                        "Declaring CDS scalar function `{sf_name}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                                    ),
                                    loc,
                                    quick_fix: None,
                                });
                            } else {
                                let ret_ty = def
                                    .syntax()
                                    .children()
                                    .find(|n| n.kind() == K::TypeRef)
                                    .map_or(AbapType::String, |tn| {
                                        parse_cds_type_ref_with_globals(
                                            &tn.text().to_string(),
                                            global_types,
                                        )
                                    });
                                global_types.insert(sf_name, ret_ty);
                            }
                        }
                    }
                }
                K::ViewEntityDef | K::ViewDef => {
                    let def_auth_check = extract_access_control_check(
                        def.syntax().children().filter_map(Annotation::cast),
                    )
                    .or(header_auth_check)
                    .unwrap_or_default();
                    match lower_view_def(&def, header_label.clone(), def_auth_check, loc.clone()) {
                        Ok((v, redirs)) => {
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
                                if !redirs.is_empty() {
                                    redirections_by_view
                                        .entry(v.name.clone())
                                        .or_default()
                                        .extend(redirs);
                                }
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
                _ => {}
            }
        }
    }

    // Apply `EXTEND VIEW ENTITY`, `EXTEND ABSTRACT ENTITY`, and `EXTEND CUSTOM ENTITY` extensions
    // before topological sort & row type derivation, emitting `CDS_EXTEND_TARGET_NOT_FOUND` on missing targets!
    for ext in extensions {
        match ext.kind {
            ExtendTargetKind::AbstractEntity => {
                if let Some(AbapType::Struct(existing_st)) = global_types.get(&ext.target_view) {
                    let mut fields = existing_st.fields.clone();
                    for (fname, _disp, fty, _is_key) in ext.typed_fields {
                        if !fields.iter().any(|f| f.name == fname) {
                            fields.push(StructField {
                                name: fname,
                                ty: fty,
                            });
                        }
                    }
                    let updated = Rc::new(StructType {
                        name: existing_st
                            .name
                            .clone()
                            .or_else(|| Some(ext.target_view.clone())),
                        fields,
                    });
                    global_types.insert(ext.target_view, AbapType::Struct(updated));
                } else {
                    diagnostics.push(CloudDiagnostic {
                        code: "CDS_EXTEND_TARGET_NOT_FOUND".into(),
                        severity: Severity::Error,
                        message: format!(
                            "CDS abstract entity extension target `{}` was not found in the workspace.",
                            ext.target_view
                        ),
                        loc: ext.loc,
                        quick_fix: None,
                    });
                }
            }
            ExtendTargetKind::CustomEntity => {
                if let Some(target) = raw_views
                    .iter_mut()
                    .find(|v| v.name == ext.target_view && v.is_custom_entity)
                {
                    for a in ext.associations {
                        if !target.query.associations.iter().any(|ex| ex.name == a.name) {
                            target.query.associations.push(a);
                        }
                    }
                    let mut fields = target.row_type.fields.clone();
                    for (fname, disp, fty, is_key) in ext.typed_fields {
                        target
                            .field_display_names
                            .entry(fname.clone())
                            .or_insert(disp);
                        if !fields.iter().any(|f| f.name == fname) {
                            fields.push(StructField {
                                name: fname.clone(),
                                ty: fty,
                            });
                            target.query.projections.push(SelectItem::Expr {
                                expr: SqlExpr::ColumnPath {
                                    segments: vec![PathSegment {
                                        name: fname.clone(),
                                        filter: None,
                                        join_kind: None,
                                    }],
                                },
                                alias: Some(fname),
                                is_key,
                            });
                        }
                    }
                    let updated = Rc::new(StructType {
                        name: Some(target.name.clone()),
                        fields,
                    });
                    target.row_type = Rc::clone(&updated);
                    global_types.insert(target.name.clone(), AbapType::Struct(updated));
                } else {
                    diagnostics.push(CloudDiagnostic {
                        code: "CDS_EXTEND_TARGET_NOT_FOUND".into(),
                        severity: Severity::Error,
                        message: format!(
                            "CDS custom entity extension target `{}` was not found in the workspace.",
                            ext.target_view
                        ),
                        loc: ext.loc,
                        quick_fix: None,
                    });
                }
            }
            ExtendTargetKind::View => {
                if let Some(target) = raw_views.iter_mut().find(|v| v.name == ext.target_view) {
                    for a in ext.associations {
                        if !target.query.associations.iter().any(|ex| ex.name == a.name) {
                            target.query.associations.push(a);
                        }
                    }
                    for item in ext.projections {
                        let dup = match &item {
                            SelectItem::ExposeAssociation(an) => {
                                target.query.projections.iter().any(
                                    |p| matches!(p, SelectItem::ExposeAssociation(x) if x == an),
                                )
                            }
                            SelectItem::Expr {
                                alias: Some(al), ..
                            } => target.query.projections.iter().any(
                                |p| matches!(p, SelectItem::Expr { alias: Some(x), .. } if x == al),
                            ),
                            _ => false,
                        };
                        if !dup {
                            target.query.projections.push(item);
                        }
                    }
                    for (k, disp) in ext.field_display_names {
                        target.field_display_names.entry(k).or_insert(disp);
                    }
                    for lf in ext.localized_fields {
                        if !target.localized_fields.contains(&lf) {
                            target.localized_fields.push(lf);
                        }
                    }
                    for ve in ext.virtual_elements {
                        if !target
                            .virtual_elements
                            .iter()
                            .any(|x| x.field_name == ve.field_name)
                        {
                            target.virtual_elements.push(ve);
                        }
                    }
                    if !ext.redirections.is_empty() {
                        redirections_by_view
                            .entry(target.name.clone())
                            .or_default()
                            .extend(ext.redirections);
                    }
                } else {
                    diagnostics.push(CloudDiagnostic {
                        code: "CDS_EXTEND_TARGET_NOT_FOUND".into(),
                        severity: Severity::Error,
                        message: format!(
                            "CDS view extension target `{}` was not found in the workspace.",
                            ext.target_view
                        ),
                        loc: ext.loc,
                        quick_fix: None,
                    });
                }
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
            SqlSourceKind::HostTable(_) | SqlSourceKind::Hierarchy(_) => None,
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

        // Apply `redirected to parent` / `redirected to composition child` target resolutions!
        if let Some(redirs) = redirections_by_view.get(&v.name) {
            for r in redirs {
                let exposed_name = r.alias.as_deref().unwrap_or(&r.orig_name);
                if let Some(existing) = v
                    .query
                    .associations
                    .iter()
                    .position(|a| a.name == r.orig_name)
                {
                    if exposed_name == r.orig_name {
                        v.query.associations[existing].target = r.target.clone();
                        if r.is_parent {
                            v.query.associations[existing].is_to_one = true;
                        }
                    } else {
                        let mut cloned = v.query.associations[existing].clone();
                        cloned.name = exposed_name.to_string();
                        cloned.target = r.target.clone();
                        if r.is_parent {
                            cloned.is_to_one = true;
                        }
                        if !v.query.associations.iter().any(|a| a.name == cloned.name) {
                            v.query.associations.push(cloned);
                        }
                    }
                } else {
                    v.query.associations.push(CdsAssociation {
                        name: exposed_name.to_string(),
                        target: r.target.clone(),
                        is_to_one: r.is_parent,
                        is_composition: !r.is_parent,
                        is_to_parent: r.is_parent,
                        on: SqlCond::True,
                        default_filter: None,
                    });
                }
            }
        }

        if !v.is_custom_entity && !v.is_table_entity {
            let row_type = derive_cds_row_type(&v, global_types, &assoc_map);
            global_types.insert(v.name.clone(), AbapType::Struct(Rc::clone(&row_type)));
            v.row_type = row_type;
        } else {
            global_types.insert(v.name.clone(), AbapType::Struct(Rc::clone(&v.row_type)));
        }
        assoc_map.insert(v.name.clone(), v.query.associations.clone());
        finalized.push(v);
    }

    backfill_composition_conditions(&mut finalized);
    apply_association_default_filters(&mut finalized);
    (finalized, table_entity_schemas)
}

/// Apply `[WITH] DEFAULT FILTER <cond>` predicates into each association's `on` condition
/// after composition foreign-key backfill, while preserving `a.default_filter` metadata.
fn apply_association_default_filters(views: &mut [CdsViewDef]) {
    for v in views.iter_mut() {
        for a in &mut v.query.associations {
            if let Some(df) = &a.default_filter {
                a.on = if matches!(a.on, SqlCond::True) {
                    df.clone()
                } else {
                    SqlCond::And(Box::new(a.on.clone()), Box::new(df.clone()))
                };
            }
        }
    }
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
                                    join_kind: None,
                                },
                                PathSegment {
                                    name: pk.clone(),
                                    filter: None,
                                    join_kind: None,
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

fn extract_access_control_check(
    annos: impl Iterator<Item = Annotation>,
) -> Option<AccessControlCheck> {
    let mut found = None;
    for a in annos {
        if a.name()
            .eq_ignore_ascii_case("AccessControl.authorizationCheck")
            && let Some(v) = a.value()
        {
            let raw = v.text().to_string();
            let trimmed = raw.trim().trim_start_matches('#');
            if trimmed.eq_ignore_ascii_case("CHECK") {
                found = Some(AccessControlCheck::Check);
            } else if trimmed.eq_ignore_ascii_case("NOT_REQUIRED") {
                found = Some(AccessControlCheck::NotRequired);
            } else if trimmed.eq_ignore_ascii_case("NOT_ALLOWED") {
                found = Some(AccessControlCheck::NotAllowed);
            } else if trimmed.eq_ignore_ascii_case("PRIVILEGED_ONLY") {
                found = Some(AccessControlCheck::PrivilegedOnly);
            }
        }
    }
    found
}

fn lower_cds_type_def(
    def: &Definition,
    global_types: &HashMap<String, AbapType>,
) -> Option<(String, AbapType)> {
    let name = def.name()?.trim().to_ascii_uppercase();
    if name.is_empty() {
        return None;
    }
    // Simple or enumerated type: `define type ZTY_NAME : abap.char(40) [enum { ... }];`
    if let Some(tref) = def.syntax().children().find(|n| n.kind() == K::TypeRef) {
        let base_ty = parse_cds_type_ref_with_globals(&tref.text().to_string(), global_types);
        return Some((name, base_ty));
    }
    // Structured type: `define type ZTY_ADDR { street : abap.char(60); city : abap.char(40); }`
    let mut fields = Vec::new();
    for elem in def.elements() {
        let Some(raw_fname) = elem.name() else {
            continue;
        };
        let fname = raw_fname.trim().to_ascii_uppercase();
        if fname.is_empty() {
            continue;
        }
        let ty = elem
            .syntax()
            .children()
            .find(|n| n.kind() == K::TypeRef)
            .map_or(AbapType::String, |tn| {
                parse_cds_type_ref_with_globals(&tn.text().to_string(), global_types)
            });
        fields.push(StructField { name: fname, ty });
    }
    Some((
        name.clone(),
        AbapType::Struct(Rc::new(StructType {
            name: Some(name),
            fields,
        })),
    ))
}

fn lower_cds_enum_type_def(
    def: &Definition,
    global_types: &HashMap<String, AbapType>,
) -> Option<CdsEnumTypeDef> {
    let has_enum_kw = non_trivia_tokens(def.syntax())
        .iter()
        .any(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("enum"));
    if !has_enum_kw {
        return None;
    }
    let name = def.name()?.trim().to_ascii_uppercase();
    if name.is_empty() {
        return None;
    }
    let base_type = def
        .syntax()
        .children()
        .find(|n| n.kind() == K::TypeRef)
        .map_or(AbapType::String, |tn| {
            parse_cds_type_ref_with_globals(&tn.text().to_string(), global_types)
        });

    let mut members = Vec::new();
    for elem in def.elements() {
        let toks = non_trivia_tokens(elem.syntax());
        let Some(mname) = toks
            .iter()
            .find(|t| t.kind() == K::Ident)
            .map(|t| t.text().to_ascii_uppercase())
        else {
            continue;
        };
        let is_initial = toks
            .iter()
            .any(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("initial"));
        let val = if is_initial {
            AbapValue::initial_for(&base_type)
        } else if let Some(expr_node) = elem.expression() {
            match lower_cds_expr(&expr_node) {
                SqlExpr::Literal(v) => v
                    .convert_to(&base_type)
                    .unwrap_or_else(|_| AbapValue::initial_for(&base_type)),
                _ => AbapValue::initial_for(&base_type),
            }
        } else {
            AbapValue::initial_for(&base_type)
        };
        members.push((mname, val));
    }

    Some(CdsEnumTypeDef {
        name,
        base_type,
        members,
    })
}

fn lower_table_entity(
    def: &Definition,
    label: Option<String>,
    access_control_check: AccessControlCheck,
    global_types: &HashMap<String, AbapType>,
    loc: SourceLoc,
) -> Result<(CdsViewDef, DdicTableSchema), String> {
    let raw_name = def.name().ok_or("CDS table entity is missing a name")?;
    let name = raw_name.trim().to_ascii_uppercase();
    let is_root = def.is_root();
    let params = lower_cds_params(def);

    let mut fields = Vec::new();
    let mut key_fields = Vec::new();
    let mut projections = Vec::new();
    let mut field_display_names = HashMap::new();
    let mut associations = Vec::new();

    for elem in def.elements() {
        if let Some(anode) = elem
            .syntax()
            .children()
            .find(|n| n.kind() == K::AssociationDef)
            && let Some(assoc) = Association::cast(anode)
        {
            if let Some(ca) = lower_cds_association(&assoc) {
                projections.push(SelectItem::ExposeAssociation(ca.name.clone()));
                associations.push(ca);
            }
            continue;
        }
        let Some(raw_fname) = elem.name() else {
            continue;
        };
        let trimmed = raw_fname.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        let fname = trimmed.to_ascii_uppercase();
        if fname == "CLIENT" || fname == "MANDT" {
            continue;
        }
        field_display_names.insert(fname.clone(), trimmed);
        let ty = elem
            .syntax()
            .children()
            .find(|n| n.kind() == K::TypeRef)
            .map_or(AbapType::String, |tn| {
                parse_cds_type_ref_with_globals(&tn.text().to_string(), global_types)
            });
        let is_key = elem.is_key();
        if is_key && !key_fields.contains(&fname) {
            key_fields.push(fname.clone());
        }
        if !fields.iter().any(|f: &StructField| f.name == fname) {
            fields.push(StructField {
                name: fname.clone(),
                ty,
            });
            projections.push(SelectItem::Expr {
                expr: SqlExpr::ColumnPath {
                    segments: vec![PathSegment {
                        name: fname.clone(),
                        filter: None,
                        join_kind: None,
                    }],
                },
                alias: Some(fname),
                is_key,
            });
        }
    }

    let row_type = Rc::new(StructType {
        name: Some(name.clone()),
        fields,
    });

    let schema = DdicTableSchema {
        name: name.clone(),
        external_name: None,
        key_fields,
        row_type: Rc::clone(&row_type),
        external_field_names: HashMap::new(),
    };

    let query = QueryPlan {
        ctes: Vec::new(),
        distinct: false,
        from: SqlSource {
            kind: SqlSourceKind::NamedEntity {
                name: name.clone(),
                args: Vec::new(),
            },
            alias: default_entity_alias(&name),
        },
        joins: Vec::new(),
        associations,
        for_all_entries: None,
        projections,
        where_clause: None,
        group_by: Vec::new(),
        grouping_sets: Vec::new(),
        having: None,
        order_by: Vec::new(),
        up_to_rows: None,
        offset: None,
        unions: Vec::new(),
        privileged_access: false,
    };

    let view = CdsViewDef {
        name,
        label,
        is_root,
        is_custom_entity: false,
        is_table_entity: true,
        access_control_check,
        custom_query_provider: None,
        hierarchy: None,
        virtual_elements: Vec::new(),
        localized_fields: Vec::new(),
        params,
        query,
        row_type,
        field_display_names,
        loc,
    };

    Ok((view, schema))
}

fn extract_abap_class_annotation(
    annos: impl Iterator<Item = Annotation>,
    target_name: &str,
) -> Option<String> {
    for a in annos {
        if a.name().eq_ignore_ascii_case(target_name)
            && let Some(v) = a.value()
        {
            let raw = v.text().to_string();
            let trimmed = raw.trim().trim_matches('\'').trim();
            let cls = trimmed
                .strip_prefix("ABAP:")
                .or_else(|| trimmed.strip_prefix("abap:"))
                .or_else(|| trimmed.strip_prefix("Abap:"))
                .unwrap_or(trimmed)
                .trim()
                .to_ascii_uppercase();
            if !cls.is_empty() {
                return Some(cls);
            }
        }
    }
    None
}

fn lower_cds_params(def: &Definition) -> Vec<CdsParamDef> {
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
    params
}

fn lower_custom_entity(
    def: &Definition,
    label: Option<String>,
    access_control_check: AccessControlCheck,
    query_provider: Option<String>,
    global_types: &HashMap<String, AbapType>,
    loc: SourceLoc,
) -> Result<CdsViewDef, String> {
    let raw_name = def.name().ok_or("CDS custom entity is missing a name")?;
    let name = raw_name.trim().to_ascii_uppercase();
    let is_root = def.is_root();
    let params = lower_cds_params(def);

    let mut fields = Vec::new();
    let mut projections = Vec::new();
    let mut field_display_names = HashMap::new();
    let mut associations = Vec::new();

    for elem in def.elements() {
        // Collect association/composition elements in custom entity
        if let Some(anode) = elem
            .syntax()
            .children()
            .find(|n| n.kind() == K::AssociationDef)
            && let Some(assoc) = Association::cast(anode)
        {
            if let Some(ca) = lower_cds_association(&assoc) {
                associations.push(ca);
            }
            continue;
        }
        let Some(raw_fname) = elem.name() else {
            continue;
        };
        let trimmed = raw_fname.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        let fname = trimmed.to_ascii_uppercase();
        field_display_names.insert(fname.clone(), trimmed);
        let ty = elem
            .syntax()
            .children()
            .find(|n| n.kind() == K::TypeRef)
            .map_or(AbapType::String, |tn| {
                parse_cds_type_ref_with_globals(&tn.text().to_string(), global_types)
            });
        let is_key = elem.is_key();
        fields.push(StructField {
            name: fname.clone(),
            ty,
        });
        projections.push(SelectItem::Expr {
            expr: SqlExpr::ColumnPath {
                segments: vec![PathSegment {
                    name: fname.clone(),
                    filter: None,
                    join_kind: None,
                }],
            },
            alias: Some(fname),
            is_key,
        });
    }

    let row_type = Rc::new(StructType {
        name: Some(name.clone()),
        fields,
    });

    let query = QueryPlan {
        ctes: Vec::new(),
        distinct: false,
        from: SqlSource {
            kind: SqlSourceKind::NamedEntity {
                name: name.clone(),
                args: Vec::new(),
            },
            alias: default_entity_alias(&name),
        },
        joins: Vec::new(),
        associations,
        for_all_entries: None,
        projections,
        where_clause: None,
        group_by: Vec::new(),
        grouping_sets: Vec::new(),
        having: None,
        order_by: Vec::new(),
        up_to_rows: None,
        offset: None,
        unions: Vec::new(),
        privileged_access: false,
    };

    Ok(CdsViewDef {
        name,
        label,
        is_root,
        is_custom_entity: true,
        is_table_entity: false,
        access_control_check,
        custom_query_provider: query_provider,
        hierarchy: None,
        virtual_elements: Vec::new(),
        localized_fields: Vec::new(),
        params,
        query,
        row_type,
        field_display_names,
        loc,
    })
}

fn lower_hierarchy_def(
    def: &Definition,
    label: Option<String>,
    access_control_check: AccessControlCheck,
    loc: SourceLoc,
) -> Result<CdsViewDef, String> {
    let raw_name = def.name().ok_or("CDS hierarchy is missing a name")?;
    let name = raw_name.trim().to_ascii_uppercase();
    let is_root = def.is_root();
    let params = lower_cds_params(def);

    let grp = def
        .syntax()
        .children()
        .find(|n| n.kind() == K::Group)
        .ok_or_else(|| {
            format!("CDS hierarchy `{name}` missing parent child hierarchy `( ... )`")
        })?;

    let src_node = grp
        .children()
        .find(|n| n.kind() == K::SelectSource)
        .and_then(|s| s.children().find(|n| n.kind() == K::DataSource))
        .ok_or_else(|| format!("CDS hierarchy `{name}` missing `source <entity>`"))?;
    let source = lower_cds_data_source(&src_node)?;

    let assoc_name = grp
        .children()
        .find(|n| n.kind() == K::AssociationDef)
        .and_then(|a| a.children().find(|n| n.kind() == K::DataSource))
        .and_then(|ds| non_trivia_tokens(&ds).into_iter().next())
        .map(|t| t.text().to_ascii_uppercase())
        .ok_or_else(|| {
            format!("CDS hierarchy `{name}` missing `child to parent association <assoc>`")
        })?;

    let start_where = grp
        .children()
        .find(|n| n.kind() == K::WhereClause)
        .and_then(|w| w.children().next())
        .map(|c| lower_cds_cond(&c));

    let mut siblings_order_by = Vec::new();
    if let Some(sob) = grp.children().find(|n| n.kind() == K::GroupByClause) {
        let mut exprs_with_desc: Vec<(SqlExpr, bool)> = Vec::new();
        for item in sob.children_with_tokens() {
            match item {
                NodeOrToken::Node(n) => {
                    exprs_with_desc.push((lower_cds_expr(&n), false));
                }
                NodeOrToken::Token(t)
                    if t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("descending") =>
                {
                    if let Some(last) = exprs_with_desc.last_mut() {
                        last.1 = true;
                    }
                }
                _ => {}
            }
        }
        for (expr, descending) in exprs_with_desc {
            siblings_order_by.push(OrderByItem { expr, descending });
        }
    }

    let grp_toks = non_trivia_tokens(&grp);
    let orphans_as_root = grp_toks.windows(2).any(|w| {
        w[0].text().eq_ignore_ascii_case("orphans") && w[1].text().eq_ignore_ascii_case("root")
    });
    let multiple_parents = grp_toks.windows(3).any(|w| {
        w[0].text().eq_ignore_ascii_case("multiple")
            && w[1].text().eq_ignore_ascii_case("parents")
            && w[2].text().eq_ignore_ascii_case("allowed")
    });
    let spantree = grp_toks
        .iter()
        .any(|t| t.text().eq_ignore_ascii_case("spantree"));
    let cycles_breakup = grp_toks.windows(2).any(|w| {
        w[0].text().eq_ignore_ascii_case("cycles") && w[1].text().eq_ignore_ascii_case("breakup")
    });

    let mut projections = Vec::new();
    let mut field_display_names = HashMap::new();
    for elem in def.elements() {
        if let Some(raw_alias) = elem.alias().or_else(|| elem.name()) {
            let trimmed = raw_alias.trim().to_string();
            if !trimmed.is_empty() {
                field_display_names.insert(trimmed.to_ascii_uppercase(), trimmed);
            }
        }
        if let Some(item) = lower_cds_element(&elem, &HashSet::new())? {
            projections.push(item);
        }
    }

    let query = QueryPlan {
        ctes: Vec::new(),
        distinct: false,
        from: source.clone(),
        joins: Vec::new(),
        associations: Vec::new(),
        for_all_entries: None,
        projections,
        where_clause: None,
        group_by: Vec::new(),
        grouping_sets: Vec::new(),
        having: None,
        order_by: Vec::new(),
        up_to_rows: None,
        offset: None,
        unions: Vec::new(),
        privileged_access: false,
    };

    let placeholder_row = Rc::new(StructType {
        name: Some(name.clone()),
        fields: Vec::new(),
    });

    Ok(CdsViewDef {
        name,
        label,
        is_root,
        is_custom_entity: false,
        is_table_entity: false,
        access_control_check,
        custom_query_provider: None,
        hierarchy: Some(CdsHierarchySpec {
            source,
            child_to_parent_assoc: assoc_name,
            start_where,
            siblings_order_by,
            orphans_as_root,
            multiple_parents,
            spantree,
            cycles_breakup,
        }),
        virtual_elements: Vec::new(),
        localized_fields: Vec::new(),
        params,
        query,
        row_type: placeholder_row,
        field_display_names,
        loc,
    })
}

fn lower_extend_view_def(
    def: &Definition,
    global_types: &HashMap<String, AbapType>,
    loc: SourceLoc,
) -> Result<CdsViewExtension, String> {
    let raw_target = def
        .name()
        .ok_or("CDS extension missing target entity name")?;
    let target_view = raw_target.trim().to_ascii_uppercase();

    let header_kws: Vec<String> = non_trivia_tokens(def.syntax())
        .into_iter()
        .filter(|t| t.kind() == K::Keyword)
        .map(|t| t.text().to_ascii_uppercase())
        .collect();
    let kind = if header_kws.iter().any(|w| w == "ABSTRACT") {
        ExtendTargetKind::AbstractEntity
    } else if header_kws.iter().any(|w| w == "CUSTOM") {
        ExtendTargetKind::CustomEntity
    } else {
        ExtendTargetKind::View
    };

    let mut associations = Vec::new();
    for assoc in def.associations() {
        if let Some(ca) = lower_cds_association(&assoc) {
            associations.push(ca);
        }
    }
    let assoc_names: HashSet<String> = associations.iter().map(|a| a.name.clone()).collect();

    let mut projections = Vec::new();
    let mut field_display_names = HashMap::new();
    let mut virtual_elements = Vec::new();
    let mut localized_fields = Vec::new();
    let mut redirections = Vec::new();
    let mut typed_fields = Vec::new();

    if matches!(
        kind,
        ExtendTargetKind::AbstractEntity | ExtendTargetKind::CustomEntity
    ) {
        for elem in def.elements() {
            if elem
                .syntax()
                .children()
                .any(|n| n.kind() == K::AssociationDef)
            {
                continue;
            }
            let Some(raw_fname) = elem.name() else {
                continue;
            };
            let disp = raw_fname.trim().to_string();
            if disp.is_empty() {
                continue;
            }
            let fname = disp.to_ascii_uppercase();
            let ty = elem
                .syntax()
                .children()
                .find(|n| n.kind() == K::TypeRef)
                .map_or(AbapType::String, |tn| {
                    parse_cds_type_ref_with_globals(&tn.text().to_string(), global_types)
                });
            typed_fields.push((fname, disp, ty, elem.is_key()));
        }
    } else {
        for elem in def.elements() {
            if let Some(raw_alias) = elem.alias().or_else(|| elem.name()) {
                let trimmed = raw_alias.trim().to_string();
                if !trimmed.is_empty() {
                    let up = trimmed.to_ascii_uppercase();
                    if elem.is_localized() && !localized_fields.contains(&up) {
                        localized_fields.push(up.clone());
                    }
                    field_display_names.insert(up, trimmed);
                }
            }
            if let Some(redir) = extract_assoc_redirection(&elem) {
                let exposed = redir
                    .alias
                    .clone()
                    .unwrap_or_else(|| redir.orig_name.clone());
                redirections.push(redir);
                projections.push(SelectItem::ExposeAssociation(exposed));
                continue;
            }
            if let Some((item, opt_ve)) = try_lower_virtual_element(&elem) {
                projections.push(item);
                if let Some(ve) = opt_ve {
                    virtual_elements.push(ve);
                }
                continue;
            }
            if let Some(item) = lower_cds_element(&elem, &assoc_names)? {
                projections.push(item);
            }
        }
    }

    Ok(CdsViewExtension {
        kind,
        target_view,
        associations,
        projections,
        field_display_names,
        virtual_elements,
        localized_fields,
        redirections,
        typed_fields,
        loc,
    })
}

fn extract_assoc_redirection(elem: &Element) -> Option<AssocRedirection> {
    let toks = non_trivia_tokens(elem.syntax());
    let redir_idx = toks
        .iter()
        .position(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("redirected"))?;
    let mut is_parent = false;
    let mut target = None;
    for t in &toks[redir_idx + 1..] {
        if t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("parent") {
            is_parent = true;
        } else if t.kind() == K::Ident {
            target = Some(t.text().to_ascii_uppercase());
            break;
        }
    }
    let target = target?;
    let expr_node = elem.expression()?;
    let orig_name = expr_node.text().to_string().trim().to_ascii_uppercase();
    if orig_name.is_empty() {
        return None;
    }
    let alias = elem.alias().map(|a| a.to_ascii_uppercase());
    Some(AssocRedirection {
        orig_name,
        alias,
        target,
        is_parent,
    })
}

fn try_lower_virtual_element(elem: &Element) -> Option<(SelectItem, Option<VirtualElementDef>)> {
    let has_virtual_kw = non_trivia_tokens(elem.syntax())
        .iter()
        .any(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("virtual"));
    let calc_cls =
        extract_abap_class_annotation(elem.annotations(), "ObjectModel.virtualElementCalculatedBy");
    if !has_virtual_kw && calc_cls.is_none() {
        return None;
    }
    let col_name = elem
        .alias()
        .or_else(|| elem.name())?
        .trim()
        .to_ascii_uppercase();
    let ty = elem
        .syntax()
        .children()
        .find(|n| n.kind() == K::TypeRef)
        .map_or(AbapType::String, |tn| {
            parse_cds_type_ref(&tn.text().to_string())
        });
    let item = SelectItem::Expr {
        expr: SqlExpr::Literal(AbapValue::initial_for(&ty)),
        alias: Some(col_name.clone()),
        is_key: false,
    };
    let ve = calc_cls.map(|calculator_class| VirtualElementDef {
        field_name: col_name,
        ty,
        calculator_class,
    });
    Some((item, ve))
}

fn lower_view_def(
    def: &Definition,
    label: Option<String>,
    access_control_check: AccessControlCheck,
    loc: SourceLoc,
) -> Result<(CdsViewDef, Vec<AssocRedirection>), String> {
    let raw_name = def.name().ok_or("CDS view entity is missing a name")?;
    let name = raw_name.trim().to_ascii_uppercase();
    let is_root = def.is_root();

    // 1. Parameters (`with parameters p1 : type, ...`)
    let params = lower_cds_params(def);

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
    let mut virtual_elements = Vec::new();
    let mut localized_fields = Vec::new();
    let mut redirections = Vec::new();
    for elem in def.elements() {
        if let Some(raw_alias) = elem.alias().or_else(|| elem.name()) {
            let trimmed = raw_alias.trim().to_string();
            if !trimmed.is_empty() {
                let up = trimmed.to_ascii_uppercase();
                if elem.is_localized() && !localized_fields.contains(&up) {
                    localized_fields.push(up.clone());
                }
                field_display_names.insert(up, trimmed);
            }
        }
        if let Some(redir) = extract_assoc_redirection(&elem) {
            let exposed = redir
                .alias
                .clone()
                .unwrap_or_else(|| redir.orig_name.clone());
            redirections.push(redir);
            projections.push(SelectItem::ExposeAssociation(exposed));
            continue;
        }
        if let Some((item, opt_ve)) = try_lower_virtual_element(&elem) {
            projections.push(item);
            if let Some(ve) = opt_ve {
                virtual_elements.push(ve);
            }
            continue;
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
        grouping_sets: Vec::new(),
        having,
        order_by: Vec::new(),
        up_to_rows: None,
        offset: None,
        unions,
        privileged_access: false,
    };

    let placeholder_row = Rc::new(StructType {
        name: Some(name.clone()),
        fields: Vec::new(),
    });

    Ok((
        CdsViewDef {
            name,
            label,
            is_root,
            is_custom_entity: false,
            is_table_entity: false,
            access_control_check,
            custom_query_provider: None,
            hierarchy: None,
            virtual_elements,
            localized_fields,
            params,
            query,
            row_type: placeholder_row,
            field_display_names,
            loc,
        },
        redirections,
    ))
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
    } else if kw_words.iter().any(|w| w == "CROSS") {
        JoinKind::Cross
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

fn is_cardinality_to_one(raw_card: &str, is_to_parent: bool) -> bool {
    if is_to_parent {
        return true;
    }
    let trimmed = raw_card.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Bracket form: `[1]`, `[0..1]`, `[1..1]`, `[..1]`
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let inner: String = trimmed[1..trimmed.len() - 1]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        return inner == "1" || inner.ends_with("..1");
    }
    // Word form: normalize whitespace & case, strip trailing preposition (`to`/`of`)
    let norm: String = trimmed
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(" ");
    let clean = norm
        .strip_suffix(" to")
        .or_else(|| norm.strip_suffix(" of"))
        .unwrap_or(&norm);
    if clean.contains("to many") || clean.ends_with("many") {
        return false;
    }
    clean.contains("to one")
        || clean.contains("to exact one")
        || matches!(clean, "of exact one" | "of one" | "exact one" | "one")
}

fn lower_cds_association(assoc: &Association) -> Option<CdsAssociation> {
    let target = assoc.target()?.trim().to_ascii_uppercase();
    let name = assoc.name()?.trim().to_ascii_uppercase();
    let card = assoc.cardinality().unwrap_or_default();
    let is_composition = assoc.is_composition();
    let is_to_parent = assoc.is_to_parent();
    let is_to_one = is_cardinality_to_one(&card, is_to_parent);
    let on = assoc
        .condition()
        .map_or(SqlCond::True, |c| lower_cds_cond(&c));
    let default_filter = assoc.default_filter().map(|c| lower_cds_cond(&c));
    Some(CdsAssociation {
        name,
        target,
        is_to_one,
        is_composition,
        is_to_parent,
        on,
        default_filter,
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

    // Bare `*` wildcard in CDS select list
    if expr_node.kind() == K::WildcardExpr {
        return Ok(Some(SelectItem::AllColumns));
    }

    // Qualified `alias.*` wildcard in CDS select list
    if expr_node.kind() == K::PathExpr {
        let ptoks = non_trivia_tokens(&expr_node);
        if ptoks.last().is_some_and(|t| t.text() == "*") {
            if ptoks.len() == 1 {
                return Ok(Some(SelectItem::AllColumns));
            }
            if let Some(alias_tok) = ptoks
                .iter()
                .rev()
                .skip(1)
                .find(|t| matches!(t.kind(), K::Ident | K::Keyword | K::DollarIdent))
            {
                return Ok(Some(SelectItem::AllFromAlias(
                    alias_tok.text().to_ascii_uppercase(),
                )));
            }
            return Ok(Some(SelectItem::AllColumns));
        }
    }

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

    let mut group_by = Vec::new();
    if let Some(gb) = unode.children().find(|n| n.kind() == K::GroupByClause) {
        for child in gb.children() {
            group_by.push(lower_cds_expr(&child));
        }
    }

    let having = unode
        .children()
        .find(|n| n.kind() == K::HavingClause)
        .and_then(|h| h.children().next())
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
        group_by,
        grouping_sets: Vec::new(),
        having,
        order_by: Vec::new(),
        up_to_rows: None,
        offset: None,
        unions: Vec::new(),
        privileged_access: false,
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

fn extract_path_filter_join_kind(pf_node: &SyntaxNode) -> Option<JoinKind> {
    let kws: Vec<String> = non_trivia_tokens(pf_node)
        .into_iter()
        .filter(|t| t.kind() == K::Keyword)
        .map(|t| t.text().to_ascii_uppercase())
        .collect();
    if kws.iter().any(|w| w == "RIGHT") {
        Some(JoinKind::RightOuter)
    } else if kws.iter().any(|w| w == "LEFT") {
        Some(JoinKind::LeftOuter)
    } else if kws.iter().any(|w| w == "INNER") {
        Some(JoinKind::Inner)
    } else {
        None
    }
}

fn lower_cds_path_expr(node: &SyntaxNode) -> SqlExpr {
    // Walk direct children & tokens: `Ident`/`DollarIdent` separated by `.`, with optional `PathFilter` `[ attr: cond ]`
    let mut segments: Vec<PathSegment> = Vec::new();
    for elem in node.children_with_tokens() {
        match elem {
            NodeOrToken::Token(t) if matches!(t.kind(), K::Ident | K::DollarIdent | K::Keyword) => {
                if t.text() != "." {
                    segments.push(PathSegment {
                        name: t.text().to_ascii_uppercase(),
                        filter: None,
                        join_kind: None,
                    });
                }
            }
            NodeOrToken::Node(n) if n.kind() == K::PathFilter => {
                if let Some(last) = segments.last_mut() {
                    last.join_kind = extract_path_filter_join_kind(&n);
                    if let Some(cond_node) = n.children().next() {
                        last.filter = Some(Box::new(lower_cds_cond(&cond_node)));
                    }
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
            "$NODE" => {
                return SqlExpr::ColumnPath {
                    segments: vec![PathSegment {
                        name: segments[1].name.clone(),
                        filter: None,
                        join_kind: None,
                    }],
                };
            }
            _ => {}
        }
    }

    SqlExpr::ColumnPath { segments }
}

fn lower_cds_window_frame(frame_node: &SyntaxNode) -> Option<WindowFrame> {
    let toks: Vec<String> = non_trivia_tokens(frame_node)
        .into_iter()
        .map(|t| t.text().to_ascii_uppercase())
        .collect();
    if toks.len() < 2 {
        return None;
    }
    // Skip leading `ROWS` or `RANGE`
    let rest = &toks[1..];
    if rest.first().map(String::as_str) == Some("BETWEEN") {
        let and_pos = rest.iter().position(|w| w == "AND")?;
        let start = parse_window_bound(&rest[1..and_pos])?;
        let end = parse_window_bound(&rest[and_pos + 1..])?;
        Some(WindowFrame { start, end })
    } else {
        let start = parse_window_bound(rest)?;
        Some(WindowFrame {
            start,
            end: WindowFrameBound::CurrentRow,
        })
    }
}

fn parse_window_bound(words: &[String]) -> Option<WindowFrameBound> {
    match words {
        [a, b] if a == "UNBOUNDED" && b == "PRECEDING" => {
            Some(WindowFrameBound::UnboundedPreceding)
        }
        [a, b] if a == "UNBOUNDED" && b == "FOLLOWING" => {
            Some(WindowFrameBound::UnboundedFollowing)
        }
        [a, b] if a == "CURRENT" && b == "ROW" => Some(WindowFrameBound::CurrentRow),
        [n, dir] if dir == "PRECEDING" => n.parse::<usize>().ok().map(WindowFrameBound::Preceding),
        [n, dir] if dir == "FOLLOWING" => n.parse::<usize>().ok().map(WindowFrameBound::Following),
        _ => None,
    }
}

fn lower_cds_window_call(
    fname: &str,
    args: Vec<SqlExpr>,
    has_distinct: bool,
    has_star: bool,
    wspec: &SyntaxNode,
) -> SqlExpr {
    let func = match fname {
        "ROW_NUMBER" => SqlWindowFn::RowNumber,
        "RANK" => SqlWindowFn::Rank,
        "DENSE_RANK" => SqlWindowFn::DenseRank,
        "LEAD" => SqlWindowFn::Lead,
        "LAG" => SqlWindowFn::Lag,
        "FIRST_VALUE" => SqlWindowFn::FirstValue,
        "LAST_VALUE" => SqlWindowFn::LastValue,
        "NTILE" => SqlWindowFn::Ntile,
        "COUNT" => SqlWindowFn::Agg(if has_distinct {
            SqlAggFn::CountDistinct
        } else {
            SqlAggFn::CountAll
        }),
        "SUM" => SqlWindowFn::Agg(SqlAggFn::Sum),
        "AVG" => SqlWindowFn::Agg(SqlAggFn::Avg),
        "MIN" => SqlWindowFn::Agg(SqlAggFn::Min),
        "MAX" => SqlWindowFn::Agg(SqlAggFn::Max),
        "STRING_AGG" => SqlWindowFn::Agg(SqlAggFn::StringAgg),
        _ => SqlWindowFn::Agg(SqlAggFn::CountAll),
    };

    let mut arg_iter = args.into_iter();
    let arg = if has_star {
        None
    } else {
        arg_iter.next().map(Box::new)
    };
    let extra_args: Vec<SqlExpr> = arg_iter.collect();

    let mut partition_by = Vec::new();
    if let Some(pb) = wspec.children().find(|n| n.kind() == K::PartitionByClause) {
        for child in pb.children() {
            partition_by.push(lower_cds_expr(&child));
        }
    }

    let mut order_by = Vec::new();
    if let Some(ob) = wspec.children().find(|n| n.kind() == K::OrderByClause) {
        let mut items: Vec<(SqlExpr, bool)> = Vec::new();
        for elem in ob.children_with_tokens() {
            match elem {
                NodeOrToken::Node(n) => items.push((lower_cds_expr(&n), false)),
                NodeOrToken::Token(t)
                    if t.kind() == K::Keyword
                        && (t.text().eq_ignore_ascii_case("descending")
                            || t.text().eq_ignore_ascii_case("desc")) =>
                {
                    if let Some(last) = items.last_mut() {
                        last.1 = true;
                    }
                }
                _ => {}
            }
        }
        for (expr, descending) in items {
            order_by.push(OrderByItem { expr, descending });
        }
    }

    let frame = wspec
        .children()
        .find(|n| n.kind() == K::WindowFrameClause)
        .and_then(|fn_| lower_cds_window_frame(&fn_));

    SqlExpr::Window {
        func,
        arg,
        extra_args,
        partition_by,
        order_by,
        frame,
    }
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

    if let Some(wspec) = node.children().find(|n| n.kind() == K::WindowSpec) {
        return lower_cds_window_call(&fname, args, has_distinct, has_star, &wspec);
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
                    separator: None,
                    order_by: Vec::new(),
                }
            } else {
                SqlExpr::Aggregate {
                    func: if has_distinct {
                        SqlAggFn::CountDistinct
                    } else {
                        SqlAggFn::CountAll
                    },
                    arg: args.into_iter().next().map(Box::new),
                    separator: None,
                    order_by: Vec::new(),
                }
            }
        }
        "SUM" => SqlExpr::Aggregate {
            func: SqlAggFn::Sum,
            arg: args.into_iter().next().map(Box::new),
            separator: None,
            order_by: Vec::new(),
        },
        "AVG" => SqlExpr::Aggregate {
            func: SqlAggFn::Avg,
            arg: args.into_iter().next().map(Box::new),
            separator: None,
            order_by: Vec::new(),
        },
        "MIN" => SqlExpr::Aggregate {
            func: SqlAggFn::Min,
            arg: args.into_iter().next().map(Box::new),
            separator: None,
            order_by: Vec::new(),
        },
        "MAX" => SqlExpr::Aggregate {
            func: SqlAggFn::Max,
            arg: args.into_iter().next().map(Box::new),
            separator: None,
            order_by: Vec::new(),
        },
        "STRING_AGG" => {
            let mut it = args.into_iter();
            let arg = it.next().map(Box::new);
            let separator = it.next().map(Box::new);
            SqlExpr::Aggregate {
                func: SqlAggFn::StringAgg,
                arg,
                separator,
                order_by: Vec::new(),
            }
        }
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
    // Typed literal: `abap.<type>[(len[,dec])]'...'`
    if toks.len() >= 4
        && toks[0].text().eq_ignore_ascii_case("abap")
        && toks[1].text() == "."
        && let Some(str_tok) = toks.last().filter(|t| t.kind() == K::String)
    {
        let ty_name = toks[2].text().to_ascii_uppercase();
        let nums: Vec<usize> = toks[3..toks.len() - 1]
            .iter()
            .filter(|t| t.kind() == K::Number)
            .filter_map(|t| t.text().parse::<usize>().ok())
            .collect();
        let raw = str_tok.text();
        let unquoted = raw
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .unwrap_or(raw)
            .replace("''", "'");
        let val = parse_cds_typed_literal_value(&ty_name, &nums, &unquoted);
        return SqlExpr::Literal(val);
    }

    // Plain string literal `'EUR'`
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
        if let Ok(p) = PackedDecimal::parse_str(txt, 16, 4) {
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

fn parse_cds_typed_literal_value(ty_name: &str, nums: &[usize], raw: &str) -> AbapValue {
    let trimmed = raw.trim();
    match ty_name {
        "INT1" | "INT2" | "INT4" => AbapValue::Int4(trimmed.parse::<i32>().unwrap_or(0)),
        "INT8" => AbapValue::Int8(trimmed.parse::<i64>().unwrap_or(0)),
        "FLTP" => AbapValue::Float(trimmed.parse::<f64>().unwrap_or(0.0)),
        "DECFLOAT16" => DecFloat::parse_str(trimmed, DecFloatKind::DecFloat16)
            .map(AbapValue::DecFloat)
            .unwrap_or_else(|_| AbapValue::DecFloat(DecFloat::zero(DecFloatKind::DecFloat16))),
        "DECFLOAT34" => DecFloat::parse_str(trimmed, DecFloatKind::DecFloat34)
            .map(AbapValue::DecFloat)
            .unwrap_or_else(|_| AbapValue::DecFloat(DecFloat::zero(DecFloatKind::DecFloat34))),
        "DEC" | "QUAN" => {
            let digits = nums.first().copied().unwrap_or(15);
            let dec = nums
                .get(1)
                .copied()
                .unwrap_or_else(|| trimmed.split_once('.').map_or(0, |(_, frac)| frac.len()))
                as u8;
            let byte_len = digits.div_ceil(2).clamp(1, 16) as u8;
            let pd = PackedDecimal::parse_str(trimmed, byte_len, dec.min(14))
                .unwrap_or_else(|_| PackedDecimal::zero(byte_len, dec.min(14)));
            AbapValue::Packed(pd)
        }
        "CURR" => {
            // `abap.curr(10,2)'12.34'` -> Packed decimal; `abap.curr'EUR'` -> Char currency code
            if !nums.is_empty()
                || (!trimmed.is_empty()
                    && trimmed
                        .chars()
                        .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+')))
            {
                let digits = nums.first().copied().unwrap_or(15);
                let dec = nums.get(1).copied().unwrap_or(2) as u8;
                let byte_len = digits.div_ceil(2).clamp(1, 16) as u8;
                let pd = PackedDecimal::parse_str(trimmed, byte_len, dec.min(14))
                    .unwrap_or_else(|_| PackedDecimal::zero(byte_len, dec.min(14)));
                AbapValue::Packed(pd)
            } else {
                let len = raw.chars().count().max(3);
                AbapValue::Char {
                    value: raw.trim_end_matches(' ').to_string(),
                    len,
                }
            }
        }
        "DATS" | "DATN" => {
            let clean: String = trimmed.chars().filter(char::is_ascii_digit).collect();
            let mut out = *b"00000000";
            for (i, b) in clean.as_bytes().iter().take(8).enumerate() {
                out[i] = *b;
            }
            AbapValue::Date(out)
        }
        "TIMS" | "TIMN" => {
            let clean: String = trimmed.chars().filter(char::is_ascii_digit).collect();
            let mut out = *b"000000";
            for (i, b) in clean.as_bytes().iter().take(6).enumerate() {
                out[i] = *b;
            }
            AbapValue::Time(out)
        }
        "NUMC" => {
            let len = nums
                .first()
                .copied()
                .unwrap_or_else(|| trimmed.chars().count().max(1));
            let digits_only: String = trimmed.chars().filter(char::is_ascii_digit).collect();
            let padded = if digits_only.len() >= len {
                digits_only[digits_only.len() - len..].to_string()
            } else {
                format!("{digits_only:0>len$}")
            };
            AbapValue::Numc {
                digits: padded,
                len,
            }
        }
        "STRING" | "SSTRING" => AbapValue::Str(Rc::from(raw)),
        "RAW" | "RAWSTRING" => {
            let hex: String = trimmed.chars().filter(char::is_ascii_hexdigit).collect();
            let mut bytes = Vec::with_capacity(hex.len() / 2);
            let (pairs, _) = hex.as_bytes().as_chunks::<2>();
            for pair in pairs {
                if let Ok(s) = std::str::from_utf8(pair)
                    && let Ok(b) = u8::from_str_radix(s, 16)
                {
                    bytes.push(b);
                }
            }
            AbapValue::XString(bytes)
        }
        "CHAR" | "CUKY" | "UNIT" | "CLNT" | "LANG" => {
            let len = nums
                .first()
                .copied()
                .unwrap_or_else(|| raw.chars().count().max(1));
            AbapValue::Char {
                value: raw.trim_end_matches(' ').to_string(),
                len,
            }
        }
        _ => {
            let len = nums
                .first()
                .copied()
                .unwrap_or_else(|| raw.chars().count().max(1));
            AbapValue::Char {
                value: raw.trim_end_matches(' ').to_string(),
                len,
            }
        }
    }
}

#[must_use]
pub fn parse_cds_type_ref_with_globals(
    raw: &str,
    global_types: &HashMap<String, AbapType>,
) -> AbapType {
    let clean = raw
        .trim()
        .trim_start_matches(':')
        .trim()
        .to_ascii_uppercase();
    if let Some(existing) = global_types.get(&clean) {
        return existing.clone();
    }
    if let Some(bt) = builtin_type_by_name(&clean) {
        return bt;
    }
    parse_cds_type_ref(raw)
}

#[must_use]
pub fn parse_cds_type_ref(raw: &str) -> AbapType {
    let clean = raw
        .trim()
        .trim_start_matches(':')
        .trim()
        .to_ascii_uppercase();
    if let Some(bt) = builtin_type_by_name(&clean) {
        return bt;
    }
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

    if view.hierarchy.is_some() {
        let hnode_st = Rc::new(StructType {
            name: Some("$NODE".into()),
            fields: vec![
                StructField {
                    name: "HIERARCHY_RANK".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "HIERARCHY_LEVEL".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "HIERARCHY_PARENT_RANK".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "HIERARCHY_TREE_SIZE".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "HIERARCHY_IS_ORPHAN".into(),
                    ty: AbapType::Int4,
                },
                StructField {
                    name: "HIERARCHY_IS_CYCLE".into(),
                    ty: AbapType::Int4,
                },
            ],
        });
        source_structs.insert("$NODE".into(), hnode_st);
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

    if view.hierarchy.is_some() {
        for hcol in [
            "HIERARCHY_RANK",
            "HIERARCHY_LEVEL",
            "HIERARCHY_PARENT_RANK",
            "HIERARCHY_TREE_SIZE",
            "HIERARCHY_IS_ORPHAN",
            "HIERARCHY_IS_CYCLE",
        ] {
            if !fields.iter().any(|f| f.name == hcol) {
                fields.push(StructField {
                    name: hcol.into(),
                    ty: AbapType::Int4,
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

fn lower_abstract_entity(
    def: &Definition,
    global_types: &HashMap<String, AbapType>,
) -> Option<(String, StructType)> {
    let raw_name = def.name()?.trim().to_ascii_uppercase();
    if raw_name.is_empty() {
        return None;
    }
    let mut fields = Vec::new();
    for elem in def.elements() {
        if elem
            .syntax()
            .children()
            .any(|n| n.kind() == K::AssociationDef)
        {
            continue;
        }
        let Some(raw_fname) = elem.name() else {
            continue;
        };
        let fname = raw_fname.trim().to_ascii_uppercase();
        if fname.is_empty() {
            continue;
        }
        let ty = elem
            .syntax()
            .children()
            .find(|n| n.kind() == K::TypeRef)
            .map_or(AbapType::String, |tn| {
                parse_cds_type_ref_with_globals(&tn.text().to_string(), global_types)
            });
        fields.push(StructField { name: fname, ty });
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
        SqlExpr::Aggregate { func, arg, .. } => match func {
            SqlAggFn::CountAll | SqlAggFn::CountDistinct | SqlAggFn::Grouping => AbapType::Int4,
            SqlAggFn::StringAgg => AbapType::String,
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
            | "TSTMP_IS_VALID" | "DIV" | "MOD" => AbapType::Int4,
            "TSTMP_SECONDS_BETWEEN" => AbapType::Int8,
            "UTCLONG_DIFF" => AbapType::Any,
            "UUID" | "HEXTOBIN" => AbapType::XString,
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
            "DATS_DAYS_BETWEEN" | "DATS_IS_VALID" | "TSTMP_IS_VALID" => AbapType::Int4,
            "TSTMP_SECONDS_BETWEEN" => AbapType::Int8,
            "UTCLONG_DIFF" => AbapType::Any,
            "HEXTOBIN" => AbapType::XString,
            _ => AbapType::String,
        },
        SqlExpr::Window { func, arg, .. } => match func {
            crate::sql_ir::SqlWindowFn::RowNumber
            | crate::sql_ir::SqlWindowFn::Rank
            | crate::sql_ir::SqlWindowFn::DenseRank
            | crate::sql_ir::SqlWindowFn::Ntile => AbapType::Int4,
            crate::sql_ir::SqlWindowFn::Lead
            | crate::sql_ir::SqlWindowFn::Lag
            | crate::sql_ir::SqlWindowFn::FirstValue
            | crate::sql_ir::SqlWindowFn::LastValue => {
                arg.as_ref().map_or(AbapType::String, |inner| {
                    infer_sql_expr_type(inner, primary_struct, source_structs, param_types)
                })
            }
            crate::sql_ir::SqlWindowFn::Agg(
                SqlAggFn::CountAll | SqlAggFn::CountDistinct | SqlAggFn::Grouping,
            ) => AbapType::Int4,
            crate::sql_ir::SqlWindowFn::Agg(SqlAggFn::StringAgg) => AbapType::String,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::apply_quick_fixes;
    use crate::lower::{lint_file, lower_workspace};
    use crate::model::SourceFileInput;

    #[test]
    fn table_entity_lowers_to_both_ddic_schema_and_cds_view_with_associations() {
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "zte_travel.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Travel Table Entity'
define root table entity ZTE_TRAVEL {
  key travel_id     : abap.numc(8) not null;
      agency_id     : /dmo/agency_id;
      total_price   : abap.curr(16, 2);
      currency_code : abap.cuky;
      _Booking      : composition of exact one to many ZTE_BOOKING;
      _Agency       : association to exact one /DMO/I_Agency
                        on $projection.agency_id = _Agency.AgencyID;
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zte_booking.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define table entity ZTE_BOOKING {
  key travel_id  : abap.numc(8) not null;
  key booking_id : abap.numc(4) not null;
      _Travel    : association to parent ZTE_TRAVEL
                     on $projection.travel_id = _Travel.travel_id;
}
"#
                .into(),
            },
        ]);
        assert!(!ws.has_errors(), "unexpected diags: {:?}", ws.diagnostics);

        // 1. Registered as DDIC table schemas (NOT named "ENTITY"!)
        let tbl = ws
            .extra_tables
            .iter()
            .find(|t| t.name == "ZTE_TRAVEL")
            .expect("ZTE_TRAVEL DdicTableSchema");
        assert_eq!(tbl.key_fields, vec!["TRAVEL_ID".to_string()]);
        assert!(tbl.row_type.field_type("TOTAL_PRICE").is_some());

        // 2. Registered as CdsViewDefs with associations & composition/parent flags
        let view = ws
            .cds_views
            .iter()
            .find(|v| v.name == "ZTE_TRAVEL")
            .expect("ZTE_TRAVEL CdsViewDef");
        assert!(view.is_table_entity);
        assert!(view.is_root);
        let comp = view
            .query
            .associations
            .iter()
            .find(|a| a.name == "_BOOKING")
            .expect("_BOOKING composition");
        assert!(comp.is_composition);
        assert!(!comp.is_to_parent);
        assert!(!comp.is_to_one);

        let agency = view
            .query
            .associations
            .iter()
            .find(|a| a.name == "_AGENCY")
            .expect("_AGENCY assoc");
        assert!(!agency.is_composition);
        assert!(agency.is_to_one);

        let bkg = ws
            .cds_views
            .iter()
            .find(|v| v.name == "ZTE_BOOKING")
            .expect("ZTE_BOOKING CdsViewDef");
        let parent = bkg
            .query
            .associations
            .iter()
            .find(|a| a.name == "_TRAVEL")
            .expect("_TRAVEL to-parent assoc");
        assert!(parent.is_to_parent);
        assert!(parent.is_to_one);
    }

    #[test]
    fn cds_define_type_simple_enum_and_structured_lower_into_global_types() {
        let src = r#"
define type ZTY_NAME : abap.char(40);
define type ZTY_STATUS : abap.char(1) enum {
  Open     = initial;
  Accepted = 'A';
  Rejected = 'X';
}
define type ZTY_ADDR {
  street : abap.char(60);
  city   : ZTY_NAME;
  status : ZTY_STATUS;
}
"#;
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "zty_types.ddls.asddls".into(),
                content: src.into(),
            },
            SourceFileInput {
                name: "zcl_use_types.clas.abap".into(),
                content: r#"
CLASS zcl_use_types DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_use_types IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lv_name TYPE zty_name VALUE 'Berlin'.
    DATA lv_stat TYPE zty_status VALUE 'A'.
    DATA ls_addr TYPE zty_addr.
    ls_addr-street = 'Unter den Linden'.
    ls_addr-city = lv_name.
    ls_addr-status = lv_stat.
    out->write( ls_addr-city ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ]);
        assert!(!ws.has_errors(), "unexpected diags: {:?}", ws.diagnostics);
        assert_eq!(ws.global_types.get("ZTY_NAME"), Some(&AbapType::Char(40)));
        assert_eq!(ws.global_types.get("ZTY_STATUS"), Some(&AbapType::Char(1)));
        match ws.global_types.get("ZTY_ADDR") {
            Some(AbapType::Struct(st)) => {
                assert_eq!(st.field_type("STREET"), Some(&AbapType::Char(60)));
                assert_eq!(st.field_type("CITY"), Some(&AbapType::Char(40)));
                assert_eq!(st.field_type("STATUS"), Some(&AbapType::Char(1)));
            }
            other => panic!("expected struct ZTY_ADDR, got {other:?}"),
        }

        let enums = lower_cds_enum_types(
            &[(
                "zty_types.ddls.asddls".into(),
                SourceText::from_normalized(src),
            )],
            &ws.global_types,
        );
        assert_eq!(enums.len(), 1);
        assert_eq!(enums[0].name, "ZTY_STATUS");
        assert_eq!(enums[0].base_type, AbapType::Char(1));
        assert_eq!(enums[0].members.len(), 3);
        assert_eq!(enums[0].members[0].0, "OPEN");
        assert!(enums[0].members[0].1.is_initial());
        assert_eq!(enums[0].members[1].0, "ACCEPTED");
        assert_eq!(enums[0].members[1].1.to_abap_string(), "A");
        assert_eq!(enums[0].members[2].0, "REJECTED");
        assert_eq!(enums[0].members[2].1.to_abap_string(), "X");
    }

    #[test]
    fn classic_define_view_emits_obsolete_diagnostic_and_quick_fix_roundtrips() {
        let classic = concat!(
            "@AbapCatalog.sqlViewName: 'ZV_CLASSIC'\n",
            "@EndUserText.label: 'Classic View'\n",
            "define view ZI_Classic_Travel\n",
            "  as select from /dmo/travel\n",
            "{\n",
            "  key travel_id as TravelId\n",
            "}\n",
        );
        let diags = lint_file("zi_classic_travel.ddls.asddls", classic);
        let obs: Vec<&CloudDiagnostic> = diags
            .iter()
            .filter(|d| d.code == "CLOUD_OBSOLETE_CDS_VIEW")
            .collect();
        assert_eq!(
            obs.len(),
            2,
            "expected define view + sqlViewName diags: {diags:?}"
        );
        assert!(obs.iter().all(|d| d.quick_fix.is_some()));

        let (fixed, applied) = apply_quick_fixes(classic, &diags, &[]);
        assert_eq!(applied.len(), 2);
        assert!(!fixed.contains("sqlViewName"));
        assert!(fixed.contains("define view entity ZI_Classic_Travel"));

        let recheck = lint_file("zi_classic_travel.ddls.asddls", &fixed);
        assert!(
            recheck.is_empty(),
            "fixed CDS View Entity should have zero diagnostics: {recheck:?}"
        );
    }

    #[test]
    fn select_star_alias_star_window_functions_cardinality_joins_paths_localized_unions_and_extensions()
     {
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "zi_star.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_ALLOWED
define view entity ZI_STAR
  as select from /dmo/travel as Travel
    left outer join to exact one /dmo/customer as Customer
      on Travel.customer_id = Customer.customer_id
{
  *,
  Customer.*
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_win.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #PRIVILEGED_ONLY
define view entity ZI_WIN
  as select from /dmo/travel as Travel
  association of exact one to /dmo/agency as _ExactOne
    on $projection.AgencyId = _ExactOne.agency_id
    with default filter _ExactOne.country_code = 'DE'
  association of many to exact one /dmo/customer as _ManyToExactOne
    on $projection.CustomerId = _ManyToExactOne.customer_id
  association [1..1] to /dmo/carrier as _BracketOne
    on $projection.AgencyId = _BracketOne.carrier_id
  association of one to many /dmo/booking as _ToMany
    on $projection.TravelId = _ToMany.travel_id
{
  key Travel.travel_id as TravelId,
      Travel.agency_id as AgencyId,
      Travel.customer_id as CustomerId,
      localized _ExactOne.name as AgencyName,
      _ManyToExactOne[ right outer: city = 'Berlin' ].last_name as CustName,
      _BracketOne[ inner: currency_code = 'EUR' ].name as CarrName,
      row_number( ) over( partition by Travel.agency_id order by Travel.total_price descending ) as RowNum,
      sum( Travel.total_price ) over( partition by Travel.agency_id order by Travel.travel_id rows between unbounded preceding and current row ) as RunSum,
      lag( Travel.total_price, 1, 0 ) over( order by Travel.travel_id rows 2 preceding ) as PrevPrice
}
group by Travel.travel_id, Travel.agency_id, Travel.customer_id, _ExactOne.name, _ManyToExactOne.last_name, _BracketOne.name, Travel.total_price
having sum( Travel.total_price ) > 0
union all
select from /dmo/travel as T2
{
  key T2.travel_id as TravelId,
      T2.agency_id as AgencyId,
      T2.customer_id as CustomerId
}
group by T2.travel_id, T2.agency_id, T2.customer_id
having count( * ) >= 1
"#
                .into(),
            },
            SourceFileInput {
                name: "za_param.ddls.asddls".into(),
                content: "define abstract entity ZA_PARAM { base_id : abap.int4; }".into(),
            },
            SourceFileInput {
                name: "zce_ext.ddls.asddls".into(),
                content: "define custom entity ZCE_EXT { key id : abap.char(4); }".into(),
            },
            SourceFileInput {
                name: "ze_abs.ddls.asddls".into(),
                content: "extend abstract entity ZA_PARAM with { extra_txt : abap.char(20); }".into(),
            },
            SourceFileInput {
                name: "ze_cust.ddls.asddls".into(),
                content: "extend custom entity ZCE_EXT with { extra_cnt : abap.int4; }".into(),
            },
        ]);
        assert!(!ws.has_errors(), "unexpected diags: {:?}", ws.diagnostics);

        // 1. SELECT * & alias.* + join `to exact one` + `#NOT_ALLOWED`
        let star_view = ws.cds_views.iter().find(|v| v.name == "ZI_STAR").unwrap();
        assert_eq!(
            star_view.access_control_check,
            AccessControlCheck::NotAllowed
        );
        assert!(star_view.is_auth_not_required());
        assert!(matches!(
            star_view.query.projections[0],
            SelectItem::AllColumns
        ));
        assert!(matches!(
            &star_view.query.projections[1],
            SelectItem::AllFromAlias(al) if al == "CUSTOMER"
        ));
        assert!(star_view.row_type.field_type("TRAVEL_ID").is_some());
        assert!(star_view.row_type.field_type("LAST_NAME").is_some());
        assert_eq!(star_view.query.joins.len(), 1);
        assert!(matches!(
            &star_view.query.joins[0].source.kind,
            SqlSourceKind::NamedEntity { name, .. } if name == "/DMO/CUSTOMER"
        ));

        // 2. Window functions, cardinality, default filter, path join_kind, localized, union GROUP BY/HAVING
        let win_view = ws.cds_views.iter().find(|v| v.name == "ZI_WIN").unwrap();
        assert_eq!(
            win_view.access_control_check,
            AccessControlCheck::PrivilegedOnly
        );
        assert!(!win_view.is_auth_not_required());
        assert_eq!(win_view.localized_fields, vec!["AGENCYNAME".to_string()]);

        let exact_one = win_view
            .query
            .associations
            .iter()
            .find(|a| a.name == "_EXACTONE")
            .unwrap();
        assert!(exact_one.is_to_one);
        assert!(exact_one.default_filter.is_some());
        assert!(matches!(exact_one.on, SqlCond::And(_, _)));

        let many_to_exact_one = win_view
            .query
            .associations
            .iter()
            .find(|a| a.name == "_MANYTOEXACTONE")
            .unwrap();
        assert!(many_to_exact_one.is_to_one);

        let bracket_one = win_view
            .query
            .associations
            .iter()
            .find(|a| a.name == "_BRACKETONE")
            .unwrap();
        assert!(bracket_one.is_to_one);

        let to_many = win_view
            .query
            .associations
            .iter()
            .find(|a| a.name == "_TOMANY")
            .unwrap();
        assert!(!to_many.is_to_one);

        // Path join_kind attributes (`right outer:` and `inner:`)
        let cust_proj = win_view
            .query
            .projections
            .iter()
            .find_map(|p| match p {
                SelectItem::Expr {
                    expr,
                    alias: Some(al),
                    ..
                } if al == "CUSTNAME" => Some(expr),
                _ => None,
            })
            .unwrap();
        match cust_proj {
            SqlExpr::ColumnPath { segments } => {
                assert_eq!(segments[0].join_kind, Some(JoinKind::RightOuter));
                assert!(segments[0].filter.is_some());
            }
            other => panic!("expected ColumnPath, got {other:?}"),
        }

        let carr_proj = win_view
            .query
            .projections
            .iter()
            .find_map(|p| match p {
                SelectItem::Expr {
                    expr,
                    alias: Some(al),
                    ..
                } if al == "CARRNAME" => Some(expr),
                _ => None,
            })
            .unwrap();
        match carr_proj {
            SqlExpr::ColumnPath { segments } => {
                assert_eq!(segments[0].join_kind, Some(JoinKind::Inner));
            }
            other => panic!("expected ColumnPath, got {other:?}"),
        }

        // Window function lowering
        let run_sum = win_view
            .query
            .projections
            .iter()
            .find_map(|p| match p {
                SelectItem::Expr {
                    expr,
                    alias: Some(al),
                    ..
                } if al == "RUNSUM" => Some(expr),
                _ => None,
            })
            .unwrap();
        match run_sum {
            SqlExpr::Window {
                func,
                partition_by,
                order_by,
                frame,
                ..
            } => {
                assert_eq!(*func, SqlWindowFn::Agg(SqlAggFn::Sum));
                assert_eq!(partition_by.len(), 1);
                assert_eq!(order_by.len(), 1);
                assert_eq!(
                    *frame,
                    Some(WindowFrame {
                        start: WindowFrameBound::UnboundedPreceding,
                        end: WindowFrameBound::CurrentRow,
                    })
                );
            }
            other => panic!("expected Window expr, got {other:?}"),
        }

        let prev_price = win_view
            .query
            .projections
            .iter()
            .find_map(|p| match p {
                SelectItem::Expr {
                    expr,
                    alias: Some(al),
                    ..
                } if al == "PREVPRICE" => Some(expr),
                _ => None,
            })
            .unwrap();
        match prev_price {
            SqlExpr::Window {
                func,
                extra_args,
                frame,
                ..
            } => {
                assert_eq!(*func, SqlWindowFn::Lag);
                assert_eq!(extra_args.len(), 2);
                assert_eq!(
                    *frame,
                    Some(WindowFrame {
                        start: WindowFrameBound::Preceding(2),
                        end: WindowFrameBound::CurrentRow,
                    })
                );
            }
            other => panic!("expected Lag Window expr, got {other:?}"),
        }

        // Union branch GROUP BY & HAVING
        assert_eq!(win_view.query.unions.len(), 1);
        assert_eq!(win_view.query.unions[0].query.group_by.len(), 3);
        assert!(win_view.query.unions[0].query.having.is_some());

        // EXTEND ABSTRACT ENTITY & EXTEND CUSTOM ENTITY
        match ws.global_types.get("ZA_PARAM") {
            Some(AbapType::Struct(st)) => {
                assert_eq!(st.field_type("BASE_ID"), Some(&AbapType::Int4));
                assert_eq!(st.field_type("EXTRA_TXT"), Some(&AbapType::Char(20)));
            }
            other => panic!("expected extended ZA_PARAM struct, got {other:?}"),
        }
        let ce = ws.cds_views.iter().find(|v| v.name == "ZCE_EXT").unwrap();
        assert_eq!(ce.row_type.field_type("ID"), Some(&AbapType::Char(4)));
        assert_eq!(ce.row_type.field_type("EXTRA_CNT"), Some(&AbapType::Int4));
    }

    #[test]
    fn extend_missing_target_emits_diagnostic() {
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "ze_missing_view.ddls.asddls".into(),
                content: "extend view entity ZI_DOES_NOT_EXIST with { Travel.travel_id as Id }"
                    .into(),
            },
            SourceFileInput {
                name: "ze_missing_abs.ddls.asddls".into(),
                content: "extend abstract entity ZA_MISSING with { extra : abap.int4; }".into(),
            },
            SourceFileInput {
                name: "ze_missing_cust.ddls.asddls".into(),
                content: "extend custom entity ZCE_MISSING with { extra : abap.int4; }".into(),
            },
        ]);
        let missing_diags: Vec<&CloudDiagnostic> = ws
            .diagnostics
            .iter()
            .filter(|d| d.code == "CDS_EXTEND_TARGET_NOT_FOUND")
            .collect();
        assert_eq!(missing_diags.len(), 3, "diags: {:?}", ws.diagnostics);
    }
}
