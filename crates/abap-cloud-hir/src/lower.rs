//! Multi-file CST-to-HIR lowerer supporting both Strict ADT Class Mode and Scratchpad Mode.

use std::collections::{HashMap, HashSet};

use abap_cloud_syntax::abap::SyntaxKind as K;
use abap_cloud_syntax::abap::SyntaxNode;
use abap_cloud_syntax::abap::ast::{AstNode, Block, ChainStmt, Statement};
use abap_cloud_syntax::{LineIndex, SourceText, Span};
use abap_cloud_value::AbapType;

use crate::bdef_lower::lower_bdef_files;
use crate::cds_lower::{check_classic_cds_view_diagnostics, lower_cds_files_with_tables};
use crate::ddlx_lower::{collect_projection_bases, lower_ui_metadata};
use crate::diagnostics::{CloudDiagnostic, Severity, SourceLoc, Utf16Map};
use crate::dmo_schema::{DdicTableSchema, register_dmo_types, register_table_schemas};
use crate::eml_lower::{
    lower_commit_entities, lower_commit_entities_multi, lower_get_permissions,
    lower_modify_entities, lower_read_entities, lower_set_locks,
};
use crate::expr_lower::ExprParser;
use crate::gatekeeper::check_abap_cloud_rules;
use crate::model::{
    AssignCast, AssignOp, AtBreakKind, DeleteSelector, DynamicCallTarget, DynamicName,
    ExecutionMode, HirAttrDecl, HirCallArg, HirCatch, HirClass, HirEventDecl, HirExpr,
    HirInterface, HirLocalDecl, HirLoopAt, HirMethod, HirMethodSig, HirParam, HirPlace, HirStmt,
    HirStmtKind, HirWorkspace, InsertSource, LoopGroupBySpec, LoopTarget, MeshAssociation,
    MethodDefault, ParamKind, RaiseMessageSpec, RapAugmentOp, RapHandlerKind, RapPrecheckOp,
    ReadTarget, SourceFileInput, StructGroup, TableLookup, Visibility,
};
use crate::sql_lower::{
    lower_abap_db_dml, lower_abap_select, lower_abap_with_select, lower_close_cursor,
    lower_fetch_cursor, lower_open_cursor,
};
use crate::srvd_dcl_lower::{lower_dcl_files, lower_dcl_files_with_aspects, lower_srvd_files};
use crate::table_lower::{
    is_ddic_table_file, is_lowerable_aff_json_file, lower_aff_json_files, lower_table_files,
    lower_table_files_with_types,
};
use crate::types_lower::{
    ParsedEnumType, TypeScope, kw_at, parse_type_spec_tokens, read_component_ident,
    read_qualified_name, try_parse_begin_of_enum, try_parse_begin_of_mesh,
    try_parse_begin_of_struct_with_groups,
};

pub const SCRATCHPAD_CLASS_NAME: &str = "__SCRATCHPAD";

/// Hard compile-time ceiling on the number of files in a playground workspace.
pub const MAX_WORKSPACE_FILES: usize = 20;

/// Hard compile-time ceiling on total source size across all workspace files (256 KiB).
pub const MAX_WORKSPACE_SOURCE_BYTES: usize = 256 * 1024;

#[derive(Clone)]
enum BodyItem {
    Stmt(Statement),
    Block(Block),
}

struct ParsedUnit {
    name: String,
    source: SourceText,
    u16_map: Utf16Map,
    parse: abap_cloud_syntax::abap::Parse,
}

fn empty_error_workspace(diag: CloudDiagnostic) -> HirWorkspace {
    HirWorkspace {
        mode: ExecutionMode::Scratchpad,
        entrypoint_class: None,
        test_classes: Vec::new(),
        interfaces: Vec::new(),
        classes: Vec::new(),
        cds_views: Vec::new(),
        bdefs: Vec::new(),
        services: Vec::new(),
        dcl_roles: Vec::new(),
        dcl_aspects: Vec::new(),
        ui_metadata: HashMap::new(),
        extra_tables: Vec::new(),
        global_types: HashMap::new(),
        data_elements: HashMap::new(),
        domains: HashMap::new(),
        message_classes: HashMap::new(),
        service_bindings: Vec::new(),
        mesh_associations: HashMap::new(),
        struct_groups: HashMap::new(),
        diagnostics: vec![diag],
    }
}

#[must_use]
pub fn lower_workspace(files: &[SourceFileInput]) -> HirWorkspace {
    lower_workspace_with_tables(files, &[])
}

/// Per-file static syntax & ABAP Cloud (`abap_for_cloud_development`, Language Version 5)
/// Gatekeeper check without cross-file HIR lowering or VM sandbox file-count/size ceilings.
///
/// Intended for repo-scale Clean Core linting (`abap-cloud check`) while keeping all execution
/// paths (`lower_workspace`, `compile_workspace`, `Vm`) strictly bounded by compile-time caps.
#[must_use]
pub fn lint_file(file_name: &str, content: &str) -> Vec<CloudDiagnostic> {
    let mut diagnostics = Vec::new();
    let src = SourceText::from_normalized(content);
    let u16_map = Utf16Map::new(src.text());

    if is_ddic_table_file(file_name, src.text()) {
        let _ = lower_table_files(&[(file_name.to_owned(), src)], &mut diagnostics);
        return diagnostics;
    }

    if is_lowerable_aff_json_file(file_name) {
        let mut dummy_types = HashMap::new();
        let _ = lower_aff_json_files(
            &[(file_name.to_owned(), src)],
            &mut dummy_types,
            &mut diagnostics,
        );
        return diagnostics;
    }

    if is_aff_metadata_file(file_name, src.text()) {
        return diagnostics;
    }

    if let Some(dialect) = detect_cds_dialect_with_content(file_name, src.text()) {
        let cds_parse = abap_cloud_syntax::cds::parse(&src, dialect);
        let li = LineIndex::new(src.text());
        for err in cds_parse.errors() {
            diagnostics.push(CloudDiagnostic {
                code: "CDS_SYNTAX_ERROR".into(),
                severity: Severity::Error,
                message: err.message.clone(),
                loc: SourceLoc::from_span_utf16(file_name, &li, &u16_map, err.span),
                quick_fix: None,
            });
        }
        match dialect {
            abap_cloud_syntax::cds::Dialect::Ddls => {
                use abap_cloud_syntax::cds::SyntaxKind as CK;
                use abap_cloud_syntax::cds::ast::AstNode as CdsAstNode;
                if let Some(sf) = abap_cloud_syntax::cds::ast::SourceFile::cast(cds_parse.syntax())
                {
                    check_classic_cds_view_diagnostics(
                        file_name,
                        src.text(),
                        &li,
                        &u16_map,
                        &sf,
                        &mut diagnostics,
                    );
                    for def in sf.definitions() {
                        let kind_label = match def.kind() {
                            CK::AbstractEntityDef => Some("CDS abstract entity"),
                            CK::CustomEntityDef => Some("CDS custom entity"),
                            CK::TableEntityDef => Some("CDS table entity"),
                            CK::TypeDef => Some("CDS type"),
                            CK::HierarchyDef => Some("CDS hierarchy"),
                            CK::TableFunctionDef => Some("CDS table function"),
                            CK::ScalarFunctionDef => Some("CDS scalar function"),
                            CK::ViewEntityDef | CK::ViewDef => Some("CDS view entity"),
                            _ => None,
                        };
                        if let (Some(label), Some(raw_name)) = (kind_label, def.name()) {
                            let name = raw_name.trim().to_ascii_uppercase();
                            if !crate::gatekeeper::is_allowed_playground_object_name(&name) {
                                let r = def.syntax().text_range();
                                let loc = SourceLoc::from_span_utf16(
                                    file_name,
                                    &li,
                                    &u16_map,
                                    Span::new(r.start().into(), r.end().into()),
                                );
                                diagnostics.push(CloudDiagnostic {
                                    code: "CLOUD_SAP_NAMESPACE".into(),
                                    severity: Severity::Error,
                                    message: format!(
                                        "Declaring {label} `{name}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`) or `/DMO/*` name."
                                    ),
                                    loc,
                                    quick_fix: None,
                                });
                            }
                        }
                    }
                }
            }
            abap_cloud_syntax::cds::Dialect::Srvd => {
                let _ = lower_srvd_files(&[(file_name.to_owned(), src)], &mut diagnostics);
            }
            abap_cloud_syntax::cds::Dialect::Dcl => {
                let _ = lower_dcl_files(&[(file_name.to_owned(), src)], &mut diagnostics);
            }
            abap_cloud_syntax::cds::Dialect::Bdef | abap_cloud_syntax::cds::Dialect::Ddlx => {}
        }
        return diagnostics;
    }

    let parse = abap_cloud_syntax::abap::parse(&src);
    let li = LineIndex::new(src.text());
    for err in parse.errors() {
        diagnostics.push(CloudDiagnostic {
            code: "SYNTAX_ERROR".into(),
            severity: Severity::Error,
            message: err.message.clone(),
            loc: SourceLoc::from_span_utf16(file_name, &li, &u16_map, err.span),
            quick_fix: None,
        });
    }
    let sf = parse.source_file();
    diagnostics.extend(check_abap_cloud_rules(
        file_name,
        src.text(),
        &li,
        &u16_map,
        &sf,
    ));
    diagnostics
}

#[must_use]
pub fn lower_workspace_with_tables(
    files: &[SourceFileInput],
    extra_tables: &[DdicTableSchema],
) -> HirWorkspace {
    if files.len() > MAX_WORKSPACE_FILES {
        let first_file = files.first().map_or("workspace", |f| f.name.as_str());
        return empty_error_workspace(CloudDiagnostic {
            code: "SANDBOX_LIMIT_FILES".into(),
            severity: Severity::Error,
            message: format!(
                "Workspace exceeds the educational playground ceiling of {MAX_WORKSPACE_FILES} files (received {}). Use SAP BTP ABAP Environment / ADT for full multi-package projects.",
                files.len()
            ),
            loc: SourceLoc::synthetic(first_file),
            quick_fix: None,
        });
    }

    let total_bytes: usize = files.iter().map(|f| f.content.len()).sum();
    if total_bytes > MAX_WORKSPACE_SOURCE_BYTES {
        let first_file = files.first().map_or("workspace", |f| f.name.as_str());
        return empty_error_workspace(CloudDiagnostic {
            code: "SANDBOX_LIMIT_SIZE".into(),
            severity: Severity::Error,
            message: format!(
                "Workspace source size ({total_bytes} bytes) exceeds the educational playground ceiling of {MAX_WORKSPACE_SOURCE_BYTES} bytes (256 KiB). Use SAP BTP ABAP Environment / ADT for larger codebases."
            ),
            loc: SourceLoc::synthetic(first_file),
            quick_fix: None,
        });
    }

    let mut diagnostics = Vec::new();
    let mut units = Vec::new();
    let mut table_sources: Vec<(String, SourceText)> = Vec::new();
    let mut aff_json_sources: Vec<(String, SourceText)> = Vec::new();
    let mut cds_sources: Vec<(String, SourceText)> = Vec::new();
    let mut ddlx_sources: Vec<(String, SourceText)> = Vec::new();
    let mut bdef_sources: Vec<(String, SourceText)> = Vec::new();
    let mut srvd_sources: Vec<(String, SourceText)> = Vec::new();
    let mut dcl_sources: Vec<(String, SourceText)> = Vec::new();

    for f in files {
        let src = SourceText::from_normalized(f.content.clone());
        let u16_map = Utf16Map::new(src.text());

        // ADT DDL Database Tables & Structures (`define table`, `define structure`, `.tabl.abap`, `.stru.abap`, `.stru.acds`)
        if is_ddic_table_file(&f.name, src.text()) {
            table_sources.push((f.name.clone(), src));
            continue;
        }

        // Lowerable AFF JSON DDIC/metadata objects (`.doma.json`, `.dtel.json`, `.msag.json`, `.srvb.json`)
        if is_lowerable_aff_json_file(&f.name) {
            aff_json_sources.push((f.name.clone(), src));
            continue;
        }

        // Skip unrelated AFF JSON/XML metadata-only files (`.clas.json`, `.intf.json`, `.ddls.json`, etc.)
        if is_aff_metadata_file(&f.name, src.text()) {
            continue;
        }

        // For CDS files (`.asddls`, `.ddls`, `.acds`, `.asbdef`, `.bdef`, `.asdcls`, `.asddlx`, `.asddlxs`, `.assrvd`, `.srvdsrv`),
        // run the CDS parser for syntax diagnostics and collect DDLS + DDLX + BDEF + SRVD + DCL sources.
        if let Some(dialect) = detect_cds_dialect_with_content(&f.name, src.text()) {
            let cds_parse = abap_cloud_syntax::cds::parse(&src, dialect);
            let li = LineIndex::new(src.text());
            for err in cds_parse.errors() {
                diagnostics.push(CloudDiagnostic {
                    code: "CDS_SYNTAX_ERROR".into(),
                    severity: Severity::Error,
                    message: err.message.clone(),
                    loc: SourceLoc::from_span_utf16(&f.name, &li, &u16_map, err.span),
                    quick_fix: None,
                });
            }
            if dialect == abap_cloud_syntax::cds::Dialect::Ddls {
                cds_sources.push((f.name.clone(), src));
            } else if dialect == abap_cloud_syntax::cds::Dialect::Ddlx {
                ddlx_sources.push((f.name.clone(), src));
            } else if dialect == abap_cloud_syntax::cds::Dialect::Bdef {
                bdef_sources.push((f.name.clone(), src));
            } else if dialect == abap_cloud_syntax::cds::Dialect::Srvd {
                srvd_sources.push((f.name.clone(), src));
            } else if dialect == abap_cloud_syntax::cds::Dialect::Dcl {
                dcl_sources.push((f.name.clone(), src));
            }
            continue;
        }

        let parse = abap_cloud_syntax::abap::parse(&src);
        let li = LineIndex::new(src.text());

        for err in parse.errors() {
            diagnostics.push(CloudDiagnostic {
                code: "SYNTAX_ERROR".into(),
                severity: Severity::Error,
                message: err.message.clone(),
                loc: SourceLoc::from_span_utf16(&f.name, &li, &u16_map, err.span),
                quick_fix: None,
            });
        }

        let sf = parse.source_file();
        diagnostics.extend(check_abap_cloud_rules(
            &f.name,
            src.text(),
            &li,
            &u16_map,
            &sf,
        ));

        units.push(ParsedUnit {
            name: f.name.clone(),
            source: src,
            u16_map,
            parse,
        });
    }

    // Pass 1: Collect known class/interface names & top-level/interface/class types
    let mut known_nominals: HashSet<String> = [
        "IF_OO_ADT_CLASSRUN",
        "IF_OO_ADT_CLASSRUN_OUT",
        "IF_HTTP_SERVICE_EXTENSION",
        "IF_WEB_HTTP_REQUEST",
        "IF_WEB_HTTP_RESPONSE",
        "CL_HTTP_DESTINATION_PROVIDER",
        "IF_HTTP_DESTINATION",
        "CL_WEB_HTTP_CLIENT_MANAGER",
        "IF_WEB_HTTP_CLIENT",
        "CX_WEB_HTTP_CLIENT_ERROR",
        "CX_HTTP_DEST_PROVIDER_ERROR",
        "CL_ABAP_UNIT_ASSERT",
        "IF_AUNIT_CONSTANTS",
        "IF_CONSTRAINT",
        "CL_ABAP_TESTDOUBLE",
        "IF_ABAP_TESTDOUBLE_CONFIG",
        "IF_ABAP_TESTDOUBLE_MATCHER",
        "CX_ROOT",
        "CX_STATIC_CHECK",
        "CX_DYNAMIC_CHECK",
        "CX_NO_CHECK",
        "CX_SY_ZERODIVIDE",
        "CX_SY_ITAB_LINE_NOT_FOUND",
        "CX_SY_CONVERSION_NO_NUMBER",
        "CX_SY_MOVE_CAST_ERROR",
        "CX_SY_REF_IS_INITIAL",
        "CX_SY_ARITHMETIC_OVERFLOW",
        "CL_ABAP_BEHAVIOR_HANDLER",
        "CL_ABAP_BEHAVIOR_SAVER",
        "CL_ABAP_BEHV",
        "CL_ABAP_BEHV_EVENT_HANDLER",
        "CL_ABAP_BEHAVIOR_SAVER_FAILED",
        "IF_ABAP_BEHV_MESSAGE",
        "IF_ABAP_BEHV",
        "CL_CSV_WRITER",
        "CL_CSV_FACTORY",
        "IF_CSV_WRITER",
        "/UI2/CL_JSON",
        "XCO_CP_JSON",
        "CL_SYSTEM_UUID",
        "CL_ABAP_CONTEXT_INFO",
        "CL_ABAP_TYPEDESCR",
        "CL_ABAP_DATADESCR",
        "CL_ABAP_COMPLEXDESCR",
        "CL_ABAP_ELEMDESCR",
        "CL_ABAP_STRUCTDESCR",
        "CL_ABAP_TABLEDESCR",
        "CL_ABAP_CLASSDESCR",
        "CL_ABAP_INTFDESCR",
        "CL_ABAP_OBJECTDESCR",
        "CL_ABAP_REFDESCR",
        "CL_ABAP_REGEX",
        "CL_ABAP_MATCHER",
        "CL_ABAP_RANDOM_INT",
        "CL_ABAP_CONV_CODEPAGE",
        "CL_ABAP_CHAR_UTILITIES",
        "CL_ABAP_TSTMP",
        "/DMO/CM_FLIGHT_MESSAGES",
        "CL_CDS_TEST_ENVIRONMENT",
        "IF_CDS_TEST_ENVIRONMENT",
        "CL_OSQL_TEST_ENVIRONMENT",
        "IF_OSQL_TEST_ENVIRONMENT",
        "CL_NUMBERRANGE_RUNTIME",
        "CX_NUMBER_RANGES",
        "CL_ABAP_MATH",
        "CL_ABAP_FORMAT",
        "XCO_CP",
        "XCO_CP_UUID",
        "XCO_CP_DATE",
        "XCO_CP_TIME",
        "CL_ABAP_STRING_UTILITIES",
        "IF_RAP_QUERY_PROVIDER",
        "IF_RAP_QUERY_REQUEST",
        "IF_RAP_QUERY_RESPONSE",
        "IF_RAP_QUERY_PAGING",
        "IF_RAP_QUERY_FILTER",
        "IF_SADL_EXIT_CALC_ELEMENT_READ",
        "CL_WEB_HTTP_UTILITY",
        "CL_ABAP_MESSAGE_DIGEST",
        "CL_ABAP_HMAC",
        "CX_ABAP_MESSAGE_DIGEST",
        "CL_ABAP_ZIP",
        "CL_ABAP_CORRESPONDING",
        "CX_CORR_DYN_ERROR",
        "CL_SXML_STRING_WRITER",
        "CL_SXML_STRING_READER",
        "IF_SXML",
        "IF_SXML_NODE",
        "IF_SXML_WRITER",
        "IF_SXML_READER",
        "CL_ABAP_GZIP",
        "CL_ABAP_RUNTIME",
        "IF_ABAP_RUNTIME",
        "CL_ABAP_EXCEPTIONAL_VALUES",
        "CL_ABAP_RANDOM_FLOAT",
        "CL_ABAP_RANDOM_PACKED",
        "CL_ABAP_RANDOM_DECFLOAT34",
        "CL_ABAP_DATFM",
        "CL_ABAP_TIMEFM",
        "CL_ABAP_BEHV_AUX",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    for u in &units {
        for blk in u.parse.source_file().blocks() {
            if matches!(blk.kind(), K::ClassDefinitionBlock | K::InterfaceBlock)
                && let Some(n) = blk.name()
            {
                known_nominals.insert(n.to_ascii_uppercase());
            }
        }
    }

    let mut global_types: HashMap<String, AbapType> = HashMap::new();
    register_dmo_types(&mut global_types);
    let aff_lowered = lower_aff_json_files(&aff_json_sources, &mut global_types, &mut diagnostics);

    let mut all_extra_tables: Vec<DdicTableSchema> = extra_tables.to_vec();
    let workspace_tables =
        lower_table_files_with_types(&table_sources, &global_types, &mut diagnostics);
    for wt in workspace_tables {
        if !all_extra_tables.iter().any(|t| t.name == wt.name) {
            all_extra_tables.push(wt);
        }
    }

    register_table_schemas(&mut global_types, &all_extra_tables);
    let (cds_views, table_entity_schemas) =
        lower_cds_files_with_tables(&cds_sources, &mut global_types, &mut diagnostics);
    for tes in table_entity_schemas {
        register_table_schemas(&mut global_types, std::slice::from_ref(&tes));
        if !all_extra_tables.iter().any(|t| t.name == tes.name) {
            all_extra_tables.push(tes);
        }
    }
    let bdefs = lower_bdef_files(
        &bdef_sources,
        &cds_views,
        &mut global_types,
        &mut diagnostics,
    );

    // Auto-register draft tables declared in BDEF `draft table <name>` if not already defined
    for bdef in &bdefs {
        for eb in &bdef.entities {
            if let Some(dtab) = &eb.draft_table {
                let dtab_up = dtab.to_ascii_uppercase();
                if !all_extra_tables.iter().any(|t| t.name == dtab_up)
                    && !crate::dmo_schema::builtin_dmo_schemas()
                        .iter()
                        .any(|t| t.name == dtab_up)
                {
                    let mut fields: Vec<abap_cloud_value::StructField> = eb
                        .all_fields
                        .iter()
                        .map(|(n, ty)| abap_cloud_value::StructField {
                            name: n.clone(),
                            ty: ty.clone(),
                        })
                        .collect();
                    fields.push(abap_cloud_value::StructField {
                        name: "DRAFTUUID".into(),
                        ty: AbapType::Char(36),
                    });
                    let schema = DdicTableSchema {
                        name: dtab_up.clone(),
                        external_name: None,
                        key_fields: eb.key_fields.clone(),
                        row_type: std::rc::Rc::new(abap_cloud_value::StructType {
                            name: Some(dtab_up),
                            fields,
                        }),
                        external_field_names: HashMap::new(),
                    };
                    register_table_schemas(&mut global_types, std::slice::from_ref(&schema));
                    all_extra_tables.push(schema);
                }
            }
        }
    }

    let services = lower_srvd_files(&srvd_sources, &mut diagnostics);
    let (dcl_roles, dcl_aspects) = lower_dcl_files_with_aspects(&dcl_sources, &mut diagnostics);
    let projection_bases = collect_projection_bases(&cds_sources);
    let ui_metadata = lower_ui_metadata(
        &cds_sources,
        &ddlx_sources,
        &projection_bases,
        &mut diagnostics,
    );

    let mut interfaces: Vec<HirInterface> = Vec::new();
    let mut class_defs: HashMap<String, HirClass> = HashMap::new();
    let mut class_order: Vec<String> = Vec::new();
    let mut mesh_associations: HashMap<String, Vec<MeshAssociation>> = HashMap::new();
    let mut struct_groups: HashMap<String, Vec<StructGroup>> = HashMap::new();

    // Collect interfaces & class definitions first so cross-class types & signatures exist
    let mut local_friends_map: HashMap<String, Vec<String>> = HashMap::new();
    for u in &units {
        let file_pool_hint = u
            .name
            .rsplit('/')
            .next()
            .unwrap_or(&u.name)
            .split(".clas.")
            .next()
            .filter(|stem| {
                let low = stem.to_ascii_lowercase();
                low.starts_with("zbp_") || low.starts_with("ybp_")
            })
            .map(str::to_ascii_uppercase);
        let li = LineIndex::new(u.source.text());
        let items = collect_body_items(u.parse.source_file().syntax());
        let mut unit_classes: Vec<String> = Vec::new();
        let mut unit_behavior_root: Option<String> = None;
        for item in &items {
            match item {
                BodyItem::Block(blk) => match blk.kind() {
                    K::InterfaceBlock => {
                        let intf = lower_interface_block(
                            blk,
                            &mut global_types,
                            &mut mesh_associations,
                            &mut struct_groups,
                            &known_nominals,
                        );
                        interfaces.push(intf);
                    }
                    K::ClassDefinitionBlock => {
                        let cls = lower_class_def_block(
                            &u.name,
                            &li,
                            &u.u16_map,
                            blk,
                            &mut global_types,
                            &mut mesh_associations,
                            &mut struct_groups,
                            &known_nominals,
                        );
                        if unit_behavior_root.is_none() && cls.behavior_pool_for.is_some() {
                            unit_behavior_root = cls.behavior_pool_for.clone();
                        }
                        let cname = cls.name.clone();
                        if !class_defs.contains_key(&cname) {
                            class_order.push(cname.clone());
                        }
                        unit_classes.push(cname.clone());
                        class_defs.insert(cname, cls);
                    }
                    _ => {}
                },
                BodyItem::Stmt(stmt) if stmt.kind() == K::ClassLocalFriendsStmt => {
                    // `CLASS <cls> DEFINITION LOCAL FRIENDS <f1> <f2> ...`
                    let toks = stmt.tokens();
                    if let Some(cls_tok) = toks.get(1)
                        && let Some(fpos) = toks
                            .iter()
                            .position(|t| t.text().eq_ignore_ascii_case("FRIENDS"))
                    {
                        let target = cls_tok.text().to_ascii_uppercase();
                        let entry = local_friends_map.entry(target).or_default();
                        for ft in &toks[fpos + 1..] {
                            let fup = ft.text().to_ascii_uppercase();
                            if !entry.contains(&fup) {
                                entry.push(fup);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let unit_pool = unit_behavior_root.or(file_pool_hint);
        if let Some(pool) = unit_pool {
            for cname in unit_classes {
                if let Some(c) = class_defs.get_mut(&cname)
                    && c.behavior_pool_for.is_none()
                {
                    c.behavior_pool_for = Some(pool.clone());
                }
            }
        }
    }
    for (target, f_list) in local_friends_map {
        if let Some(c) = class_defs.get_mut(&target) {
            for f in f_list {
                if !c.friends.contains(&f) {
                    c.friends.push(f);
                }
            }
        }
    }

    // Pass 2: Lower `CLASS ... IMPLEMENTATION` method bodies and top-level Scratchpad items
    let mut scratchpad_items: Vec<(usize, BodyItem)> = Vec::new();

    for (u_idx, u) in units.iter().enumerate() {
        let li = LineIndex::new(u.source.text());
        let items = collect_body_items(u.parse.source_file().syntax());
        for item in items {
            match &item {
                BodyItem::Block(blk) => match blk.kind() {
                    K::InterfaceBlock | K::ClassDefinitionBlock => {}
                    K::ClassImplementationBlock => {
                        lower_class_impl_block(
                            &u.name,
                            &li,
                            &u.u16_map,
                            blk,
                            &mut class_defs,
                            &interfaces,
                            &global_types,
                            &mut mesh_associations,
                            &mut struct_groups,
                            &known_nominals,
                            &mut diagnostics,
                        );
                    }
                    _ => {
                        // Top-level control-flow block (`IF`, `DO`, `LOOP`, `TRY`, ...) -> Scratchpad!
                        scratchpad_items.push((u_idx, item));
                    }
                },
                BodyItem::Stmt(stmt) => {
                    if matches!(
                        stmt.kind(),
                        K::EmptyStmt
                            | K::ClassDeferredStmt
                            | K::InterfaceDeferredStmt
                            | K::ClassLocalFriendsStmt
                    ) {
                        continue;
                    }
                    scratchpad_items.push((u_idx, item));
                }
            }
        }
    }

    let mut classes: Vec<HirClass> = class_order
        .into_iter()
        .filter_map(|n| class_defs.remove(&n))
        .collect();

    // Determine ExecutionMode (Scratchpad vs AdtClass)
    let explicit_runner = classes
        .iter()
        .find(|c| {
            c.interfaces
                .iter()
                .any(|i| i.eq_ignore_ascii_case("IF_OO_ADT_CLASSRUN"))
                || c.methods.iter().any(|m| {
                    m.sig.name == "IF_OO_ADT_CLASSRUN~MAIN" || m.sig.name.ends_with("~MAIN")
                })
        })
        .map(|c| c.name.clone());

    let (mode, entrypoint_class) = if !scratchpad_items.is_empty() && explicit_runner.is_none() {
        // Synthesize `__SCRATCHPAD` class wrapping top-level items with ZERO line-offset shift!
        let first_file = units
            .first()
            .map_or_else(|| "scratchpad.abap".to_string(), |u| u.name.clone());
        let mut local_types: HashMap<String, AbapType> = HashMap::new();
        let mut locals: Vec<HirLocalDecl> = Vec::new();
        let mut body: Vec<HirStmt> = Vec::new();

        // Group consecutive scratchpad items by file unit so spans & types resolve accurately
        let mut idx = 0;
        while idx < scratchpad_items.len() {
            let u_idx = scratchpad_items[idx].0;
            let mut chunk = Vec::new();
            while idx < scratchpad_items.len() && scratchpad_items[idx].0 == u_idx {
                chunk.push(scratchpad_items[idx].1.clone());
                idx += 1;
            }
            let u = &units[u_idx];
            let li = LineIndex::new(u.source.text());
            let mut ctx = MethodLowerCtx {
                file_name: &u.name,
                line_index: &li,
                u16_map: &u.u16_map,
                local_types: &mut local_types,
                class_types: &HashMap::new(),
                global_types: &global_types,
                mesh_associations: &mut mesh_associations,
                struct_groups: &mut struct_groups,
                known_nominals: &known_nominals,
                locals: &mut locals,
                diagnostics: &mut diagnostics,
            };
            body.extend(lower_body_items(&chunk, &mut ctx));
        }

        for (k, v) in &local_types {
            global_types.entry(k.clone()).or_insert_with(|| v.clone());
        }

        let main_method = HirMethod {
            sig: HirMethodSig {
                name: "IF_OO_ADT_CLASSRUN~MAIN".into(),
                is_static: false,
                is_abstract: false,
                is_final: false,
                is_redefinition: false,
                is_for_testing: false,
                visibility: Visibility::Public,
                params: vec![HirParam {
                    name: "OUT".into(),
                    ty: AbapType::ObjRef("IF_OO_ADT_CLASSRUN_OUT".into()),
                    kind: ParamKind::Importing,
                    is_optional: false,
                    default_expr: None,
                }],
                preferred_param: None,
                raising: Vec::new(),
                rap_handler: None,
                rap_event_handler: None,
                event_handler: None,
                default_behavior: MethodDefault::None,
            },
            locals,
            body,
            loc: SourceLoc::synthetic(&first_file),
            decl_loc: None,
        };

        classes.push(HirClass {
            name: SCRATCHPAD_CLASS_NAME.into(),
            superclass: None,
            interfaces: vec!["IF_OO_ADT_CLASSRUN".into()],
            friends: Vec::new(),
            aliases: HashMap::new(),
            create_visibility: Visibility::Public,
            is_for_testing: false,
            is_abstract: false,
            is_final: true,
            attributes: Vec::new(),
            methods: vec![main_method],
            types: local_types,
            behavior_pool_for: None,
        });

        (
            ExecutionMode::Scratchpad,
            Some(SCRATCHPAD_CLASS_NAME.into()),
        )
    } else {
        (ExecutionMode::AdtClass, explicit_runner)
    };

    // Static ABAP OO visibility & semantic enforcement (`PRIVATE`/`PROTECTED`/`READ-ONLY`/`CREATE PRIVATE`/`ABSTRACT`/`FINAL`/mandatory & unknown params/types/fields/CX_STATIC_CHECK)
    let sources: HashMap<&str, &SourceText> =
        units.iter().map(|u| (u.name.as_str(), &u.source)).collect();
    crate::visibility::check_oo_visibility(
        &classes,
        &interfaces,
        &global_types,
        &sources,
        &mesh_associations,
        &struct_groups,
        &mut diagnostics,
    );

    let test_classes = classes
        .iter()
        .filter(|c| c.is_for_testing)
        .map(|c| c.name.clone())
        .collect();

    HirWorkspace {
        mode,
        entrypoint_class,
        test_classes,
        interfaces,
        classes,
        cds_views,
        bdefs,
        services,
        dcl_roles,
        dcl_aspects,
        ui_metadata,
        extra_tables: all_extra_tables,
        global_types,
        data_elements: aff_lowered.data_elements,
        domains: aff_lowered.domains,
        message_classes: aff_lowered.message_classes,
        service_bindings: aff_lowered.service_bindings,
        mesh_associations,
        struct_groups,
        diagnostics,
    }
}

fn is_aff_metadata_file(file_name: &str, content: &str) -> bool {
    let low = file_name.to_ascii_lowercase();
    let is_meta_ext = low.ends_with(".clas.json")
        || low.ends_with(".intf.json")
        || low.ends_with(".ddls.json")
        || low.ends_with(".bdef.json")
        || low.ends_with(".ddlx.json")
        || low.ends_with(".dcls.json")
        || low.ends_with(".srvd.json")
        || low.ends_with(".devc.json")
        || low.ends_with(".dtel.json")
        || low.ends_with(".dtel.xml")
        || low.ends_with(".doma.json")
        || low.ends_with(".doma.xml")
        || low.ends_with(".msag.json")
        || low.ends_with(".msag.xml")
        || low.ends_with(".srvb.json")
        || low.ends_with(".srvb.xml")
        || low.ends_with(".tabl.json")
        || low.ends_with(".stru.json")
        || low.ends_with(".clas.xml")
        || low.ends_with(".intf.xml")
        || low.ends_with(".ddls.xml")
        || low.ends_with(".bdef.xml")
        || low.ends_with(".ddlx.xml")
        || low.ends_with(".dcls.xml")
        || low.ends_with(".srvd.xml");
    if !is_meta_ext {
        return false;
    }
    let trimmed = content.trim_start();
    trimmed.is_empty() || trimmed.starts_with('{') || trimmed.starts_with('<')
}

#[must_use]
pub fn detect_cds_dialect(file_name: &str) -> Option<abap_cloud_syntax::cds::Dialect> {
    use abap_cloud_syntax::cds::Dialect;
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".asddls")
        || lower.ends_with(".ddls")
        || lower.ends_with(".ddls.acds")
        || lower.ends_with(".cds")
    {
        Some(Dialect::Ddls)
    } else if lower.ends_with(".asddlx")
        || lower.ends_with(".asddlxs")
        || lower.ends_with(".ddlx")
        || lower.ends_with(".ddlx.acds")
    {
        Some(Dialect::Ddlx)
    } else if lower.ends_with(".asdcls")
        || lower.ends_with(".dcl")
        || lower.ends_with(".dcls")
        || lower.ends_with(".dcls.acds")
        || lower.ends_with(".dcl.acds")
    {
        Some(Dialect::Dcl)
    } else if lower.ends_with(".asbdef")
        || lower.ends_with(".bdef")
        || lower.ends_with(".bdef.acds")
    {
        Some(Dialect::Bdef)
    } else if lower.ends_with(".assrvd")
        || lower.ends_with(".srvdsrv")
        || lower.ends_with(".srvd")
        || lower.ends_with(".srvd.acds")
    {
        Some(Dialect::Srvd)
    } else if lower.ends_with(".acds") {
        // Generic `SAPSE.adt-vscode` `.acds` extension defaults to DDLS when content isn't available.
        Some(Dialect::Ddls)
    } else {
        None
    }
}

/// Detect CDS dialect from filename, refining generic `*.acds` files (used by `SAPSE.adt-vscode`)
/// by inspecting leading non-comment, non-annotation declarations.
pub fn detect_cds_dialect_with_content(
    file_name: &str,
    content: &str,
) -> Option<abap_cloud_syntax::cds::Dialect> {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".acds")
        && !lower.ends_with(".ddls.acds")
        && !lower.ends_with(".ddlx.acds")
        && !lower.ends_with(".dcls.acds")
        && !lower.ends_with(".dcl.acds")
        && !lower.ends_with(".bdef.acds")
        && !lower.ends_with(".srvd.acds")
    {
        return Some(sniff_acds_dialect(content));
    }
    detect_cds_dialect(file_name)
}

fn sniff_acds_dialect(content: &str) -> abap_cloud_syntax::cds::Dialect {
    use abap_cloud_syntax::cds::Dialect;
    let mut in_block_comment = false;
    for raw_line in content.lines() {
        let mut line = raw_line.trim();
        if in_block_comment {
            if let Some(end) = line.find("*/") {
                in_block_comment = false;
                line = line[end + 2..].trim();
            } else {
                continue;
            }
        }
        while line.starts_with("/*") {
            if let Some(end) = line.find("*/") {
                line = line[end + 2..].trim();
            } else {
                in_block_comment = true;
                line = "";
                break;
            }
        }
        if line.is_empty() || line.starts_with("//") || line.starts_with('@') {
            continue;
        }
        let low = line.to_ascii_lowercase();
        if low.starts_with("managed")
            || low.starts_with("unmanaged")
            || low.starts_with("projection")
            || low.starts_with("abstract")
            || low.starts_with("interface;")
            || low.starts_with("interface ")
            || low.starts_with("extension")
            || low.starts_with("extend behavior")
            || low.starts_with("interface;")
            || low.starts_with("define behavior")
        {
            return Dialect::Bdef;
        }
        if low.starts_with("annotate ") {
            return Dialect::Ddlx;
        }
        if low.starts_with("define role")
            || low.starts_with("define accesspolicy")
            || low.starts_with("define aspect")
        {
            return Dialect::Dcl;
        }
        if low.starts_with("define service") {
            return Dialect::Srvd;
        }
        return Dialect::Ddls;
    }
    Dialect::Ddls
}

fn collect_body_items(container: &SyntaxNode) -> Vec<BodyItem> {
    let mut out = Vec::new();
    for child in container.children() {
        if let Some(s) = Statement::cast(child.clone()) {
            out.push(BodyItem::Stmt(s));
        } else if let Some(chain) = ChainStmt::cast(child.clone()) {
            for part in chain.parts() {
                out.push(BodyItem::Stmt(part));
            }
        } else if let Some(blk) = Block::cast(child) {
            out.push(BodyItem::Block(blk));
        }
    }
    out
}

fn register_struct_groups(
    owner: Option<&str>,
    groups: Vec<(String, Vec<StructGroup>)>,
    out: &mut HashMap<String, Vec<StructGroup>>,
) {
    for (sname, gs) in groups {
        if let Some(cls) = owner {
            out.insert(format!("{cls}=>{sname}"), gs.clone());
        }
        out.insert(sname, gs);
    }
}

fn lower_interface_block(
    blk: &Block,
    global_types: &mut HashMap<String, AbapType>,
    mesh_associations: &mut HashMap<String, Vec<MeshAssociation>>,
    struct_groups: &mut HashMap<String, Vec<StructGroup>>,
    known_nominals: &HashSet<String>,
) -> HirInterface {
    let intf_name = blk
        .name()
        .unwrap_or_else(|| "ZIF_ANON".into())
        .to_ascii_uppercase();
    let mut interfaces = Vec::new();
    let mut types: HashMap<String, AbapType> = HashMap::new();
    let mut methods = Vec::new();
    let mut attributes = Vec::new();
    let mut constants = Vec::new();
    let mut events = Vec::new();
    let mut aliases: HashMap<String, String> = HashMap::new();

    let stmts = blk.body_statements();
    let mut i = 0;
    while i < stmts.len() {
        let scope = TypeScope {
            local_types: &HashMap::new(),
            class_types: &types,
            global_types,
            known_classes_and_intfs: known_nominals,
        };
        if let Some((mname, mty, massocs, next_i)) = try_parse_begin_of_mesh(&stmts, i, &scope) {
            global_types.insert(format!("{intf_name}=>{mname}"), mty.clone());
            mesh_associations.insert(format!("{intf_name}=>{mname}"), massocs.clone());
            mesh_associations.insert(mname.clone(), massocs);
            types.insert(mname, mty);
            i = next_i;
            continue;
        }
        if let Some((sname, sty, sgroups, next_i)) =
            try_parse_begin_of_struct_with_groups(&stmts, i, "TYPES", &scope)
        {
            register_struct_groups(Some(&intf_name), sgroups, struct_groups);
            global_types.insert(format!("{intf_name}=>{sname}"), sty.clone());
            types.insert(sname, sty);
            i = next_i;
            continue;
        }
        if let Some((dname, dty, sgroups, next_i)) =
            try_parse_begin_of_struct_with_groups(&stmts, i, "CONSTANTS", &scope)
        {
            register_struct_groups(Some(&intf_name), sgroups, struct_groups);
            let init_expr =
                extract_begin_of_struct_init(&stmts[i + 1..next_i.saturating_sub(1)], &dty, &scope);
            constants.push(HirAttrDecl {
                name: dname,
                ty: dty,
                is_static: true,
                is_constant: true,
                is_read_only: true,
                visibility: Visibility::Public,
                initial_expr: init_expr,
            });
            i = next_i;
            continue;
        }
        if let Some((dname, dty, sgroups, next_i)) =
            try_parse_begin_of_struct_with_groups(&stmts, i, "CLASS-DATA", &scope)
        {
            register_struct_groups(Some(&intf_name), sgroups, struct_groups);
            let is_ro = stmts[i]
                .tokens()
                .iter()
                .any(|t| t.text().eq_ignore_ascii_case("READ-ONLY"));
            let init_expr =
                extract_begin_of_struct_init(&stmts[i + 1..next_i.saturating_sub(1)], &dty, &scope);
            attributes.push(HirAttrDecl {
                name: dname,
                ty: dty,
                is_static: true,
                is_constant: false,
                is_read_only: is_ro,
                visibility: Visibility::Public,
                initial_expr: init_expr,
            });
            i = next_i;
            continue;
        }
        if let Some((dname, dty, sgroups, next_i)) =
            try_parse_begin_of_struct_with_groups(&stmts, i, "DATA", &scope)
        {
            register_struct_groups(Some(&intf_name), sgroups, struct_groups);
            let is_ro = stmts[i]
                .tokens()
                .iter()
                .any(|t| t.text().eq_ignore_ascii_case("READ-ONLY"));
            let init_expr =
                extract_begin_of_struct_init(&stmts[i + 1..next_i.saturating_sub(1)], &dty, &scope);
            attributes.push(HirAttrDecl {
                name: dname,
                ty: dty,
                is_static: false,
                is_constant: false,
                is_read_only: is_ro,
                visibility: Visibility::Public,
                initial_expr: init_expr,
            });
            i = next_i;
            continue;
        }
        let s = &stmts[i];
        match s.kind() {
            K::InterfacesStmt => {
                let toks = s.tokens();
                if toks.len() >= 2 {
                    let parent = toks[1].text().to_ascii_uppercase();
                    if !interfaces.contains(&parent) {
                        interfaces.push(parent);
                    }
                }
            }
            K::TypesStmt => {
                if let Some((tname, ty)) = parse_single_types_stmt(s, &scope) {
                    global_types.insert(format!("{intf_name}=>{tname}"), ty.clone());
                    types.insert(tname, ty);
                }
            }
            K::DataStmt => {
                if let Some(attr) = parse_attr_decl_stmt(s, false, false, &scope) {
                    attributes.push(attr);
                }
            }
            K::ClassDataStmt => {
                if let Some(attr) = parse_attr_decl_stmt(s, true, false, &scope) {
                    attributes.push(attr);
                }
            }
            K::ConstantsStmt => {
                if let Some(attr) = parse_attr_decl_stmt(s, true, true, &scope) {
                    constants.push(attr);
                }
            }
            K::EventsStmt | K::ClassEventsStmt => {
                let is_static = s.kind() == K::ClassEventsStmt;
                if let Some(ev) = parse_event_decl_stmt(s, is_static, &scope) {
                    events.push(ev);
                }
            }
            K::AliasesStmt => {
                if let Some((alias, target)) = parse_alias_stmt(s) {
                    aliases.insert(alias, target);
                }
            }
            K::MethodsStmt | K::ClassMethodsStmt => {
                let is_static = s.kind() == K::ClassMethodsStmt;
                for sig in parse_method_sig_stmt(s, is_static, &scope) {
                    methods.push(sig);
                }
            }
            _ => {}
        }
        i += 1;
    }

    HirInterface {
        name: intf_name,
        interfaces,
        methods,
        attributes,
        constants,
        events,
        aliases,
        types,
    }
}

/// Find the exclusive end token index of a multi-token `DEFAULT <expr>` in a `METHODS` / `EVENTS` signature.
fn find_default_expr_end(toks: &[abap_cloud_syntax::abap::SyntaxToken], start: usize) -> usize {
    let mut i = start;
    let mut depth = 0usize;
    while i < toks.len() {
        let t = &toks[i];
        match t.kind() {
            K::LParen | K::LBracket => {
                depth += 1;
                i += 1;
                continue;
            }
            K::RParen | K::RBracket => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                i += 1;
                continue;
            }
            K::Comma | K::Period if depth == 0 => break,
            _ => {}
        }
        if depth == 0 && i > start {
            let txt = t.text();
            if txt.eq_ignore_ascii_case("IMPORTING")
                || txt.eq_ignore_ascii_case("EXPORTING")
                || txt.eq_ignore_ascii_case("CHANGING")
                || txt.eq_ignore_ascii_case("RETURNING")
                || txt.eq_ignore_ascii_case("RAISING")
                || txt.eq_ignore_ascii_case("EXCEPTIONS")
                || txt.eq_ignore_ascii_case("OPTIONAL")
                || txt.eq_ignore_ascii_case("PREFERRED")
                || txt.eq_ignore_ascii_case("TYPE")
                || txt.eq_ignore_ascii_case("LIKE")
                || txt.eq_ignore_ascii_case("FOR")
                || txt.eq_ignore_ascii_case("FINAL")
                || txt.eq_ignore_ascii_case("ABSTRACT")
                || txt.eq_ignore_ascii_case("REDEFINITION")
            {
                break;
            }
            // Start of next parameter: `VALUE(p)` or `REFERENCE(p)` (distinct from `VALUE #( ... )`)
            if (txt.eq_ignore_ascii_case("VALUE") || txt.eq_ignore_ascii_case("REFERENCE"))
                && toks.get(i + 1).is_some_and(|nt| nt.kind() == K::LParen)
            {
                break;
            }
            // Start of next parameter: `<pname> TYPE|LIKE ...` or `!<pname> TYPE|LIKE ...`
            if toks.get(i + 1).is_some_and(|nt| {
                nt.text().eq_ignore_ascii_case("TYPE") || nt.text().eq_ignore_ascii_case("LIKE")
            }) {
                break;
            }
            if txt == "!"
                && toks.get(i + 2).is_some_and(|nt| {
                    nt.text().eq_ignore_ascii_case("TYPE") || nt.text().eq_ignore_ascii_case("LIKE")
                })
            {
                break;
            }
        }
        i += 1;
    }
    i
}

fn parse_event_decl_stmt(
    s: &Statement,
    is_static: bool,
    scope: &TypeScope<'_>,
) -> Option<HirEventDecl> {
    let toks = s.tokens();
    if toks.len() < 2 {
        return None;
    }
    let name = toks[1].text().to_ascii_uppercase();
    let mut params = Vec::new();
    let mut cur = 2;
    while cur < toks.len() {
        if kw_at(&toks, cur, "EXPORTING") {
            cur += 1;
            continue;
        }
        let pname = if (kw_at(&toks, cur, "VALUE") || kw_at(&toks, cur, "REFERENCE"))
            && cur + 3 < toks.len()
            && toks[cur + 1].kind() == K::LParen
            && toks[cur + 3].kind() == K::RParen
        {
            let p = toks[cur + 2].text().to_ascii_uppercase();
            cur += 4;
            p
        } else {
            let (p, next_c) = read_component_ident(&toks, cur);
            if p.is_empty() {
                cur += 1;
                continue;
            }
            cur = next_c;
            p.to_ascii_uppercase()
        };
        let pty = if kw_at(&toks, cur, "TYPE") {
            let (t, next_c) = parse_type_spec_tokens(&toks, cur + 1, scope);
            cur = next_c;
            t
        } else {
            AbapType::Any
        };
        let mut is_optional = false;
        let mut default_expr = None;
        if kw_at(&toks, cur, "OPTIONAL") {
            is_optional = true;
            cur += 1;
        } else if kw_at(&toks, cur, "DEFAULT") && cur + 1 < toks.len() {
            is_optional = true;
            cur += 1;
            let end = find_default_expr_end(&toks, cur);
            let mut ep = ExprParser::new(&toks[cur..end], scope);
            if let Ok(e) = ep.parse_expr() {
                default_expr = Some(e);
            }
            cur = end;
        }
        params.push(HirParam {
            name: pname,
            ty: pty,
            kind: ParamKind::Exporting,
            is_optional,
            default_expr,
        });
    }
    Some(HirEventDecl {
        name,
        is_static,
        params,
    })
}

#[allow(clippy::too_many_arguments)]
fn lower_class_def_block(
    file_name: &str,
    line_index: &LineIndex<'_>,
    u16_map: &Utf16Map,
    blk: &Block,
    global_types: &mut HashMap<String, AbapType>,
    mesh_associations: &mut HashMap<String, Vec<MeshAssociation>>,
    struct_groups: &mut HashMap<String, Vec<StructGroup>>,
    known_nominals: &HashSet<String>,
) -> HirClass {
    let cls_name = blk
        .name()
        .unwrap_or_else(|| "ZCL_ANON".into())
        .to_ascii_uppercase();

    let mut superclass = None;
    let mut behavior_pool_for = None;
    let mut friends = Vec::new();
    let mut create_visibility = Visibility::Public;
    let mut is_for_testing = false;
    let mut is_abstract = false;
    let mut is_final = false;

    if let Some(opener) = blk.opener() {
        let toks = opener.tokens();
        let mut idx = 0;
        while idx < toks.len() {
            if kw_at(&toks, idx, "INHERITING")
                && kw_at(&toks, idx + 1, "FROM")
                && idx + 2 < toks.len()
            {
                superclass = Some(toks[idx + 2].text().to_ascii_uppercase());
                idx += 3;
                continue;
            }
            if kw_at(&toks, idx, "FOR")
                && kw_at(&toks, idx + 1, "BEHAVIOR")
                && kw_at(&toks, idx + 2, "OF")
                && idx + 3 < toks.len()
            {
                let (root, next_i) = read_qualified_name(&toks, idx + 3);
                behavior_pool_for = Some(root.to_ascii_uppercase());
                idx = next_i;
                continue;
            }
            if kw_at(&toks, idx, "CREATE") && idx + 1 < toks.len() {
                if kw_at(&toks, idx + 1, "PRIVATE") {
                    create_visibility = Visibility::Private;
                } else if kw_at(&toks, idx + 1, "PROTECTED") {
                    create_visibility = Visibility::Protected;
                } else if kw_at(&toks, idx + 1, "PUBLIC") {
                    create_visibility = Visibility::Public;
                }
                idx += 2;
                continue;
            }
            if kw_at(&toks, idx, "FRIENDS") {
                idx += 1;
                while idx < toks.len() {
                    let w = toks[idx].text().to_ascii_uppercase();
                    if matches!(
                        w.as_str(),
                        "PUBLIC"
                            | "FINAL"
                            | "ABSTRACT"
                            | "CREATE"
                            | "FOR"
                            | "RISK"
                            | "DURATION"
                            | "INHERITING"
                            | "SHARED"
                    ) {
                        break;
                    }
                    if !friends.contains(&w) {
                        friends.push(w);
                    }
                    idx += 1;
                }
                continue;
            }
            if kw_at(&toks, idx, "FOR") && kw_at(&toks, idx + 1, "TESTING") {
                is_for_testing = true;
                idx += 2;
                continue;
            }
            if kw_at(&toks, idx, "ABSTRACT") {
                is_abstract = true;
            }
            if kw_at(&toks, idx, "FINAL") {
                is_final = true;
            }
            idx += 1;
        }
    }

    let mut interfaces = Vec::new();
    let mut aliases: HashMap<String, String> = HashMap::new();
    let mut attributes = Vec::new();
    let mut method_sigs: Vec<(HirMethodSig, SourceLoc)> = Vec::new();
    let mut types: HashMap<String, AbapType> = HashMap::new();

    // Collect statements from optional body AND any clauses
    let mut all_stmts = blk.body_statements();
    for clause in blk.clauses() {
        all_stmts.extend(clause.body_statements());
    }

    let mut current_vis = Visibility::Public;
    let mut i = 0;
    while i < all_stmts.len() {
        match all_stmts[i].kind() {
            K::PublicSectionStmt => {
                current_vis = Visibility::Public;
                i += 1;
                continue;
            }
            K::ProtectedSectionStmt => {
                current_vis = Visibility::Protected;
                i += 1;
                continue;
            }
            K::PrivateSectionStmt => {
                current_vis = Visibility::Private;
                i += 1;
                continue;
            }
            _ => {}
        }

        let scope = TypeScope {
            local_types: &HashMap::new(),
            class_types: &types,
            global_types,
            known_classes_and_intfs: known_nominals,
        };
        if let Some(parsed_enum) = try_parse_begin_of_enum(&all_stmts, i, &scope) {
            register_class_enum(
                &cls_name,
                current_vis,
                &parsed_enum,
                &mut types,
                global_types,
                &mut attributes,
            );
            i = parsed_enum.next_idx;
            continue;
        }
        if let Some((mname, mty, massocs, next_i)) = try_parse_begin_of_mesh(&all_stmts, i, &scope)
        {
            global_types.insert(format!("{cls_name}=>{mname}"), mty.clone());
            mesh_associations.insert(format!("{cls_name}=>{mname}"), massocs.clone());
            mesh_associations.insert(mname.clone(), massocs);
            types.insert(mname, mty);
            i = next_i;
            continue;
        }
        if let Some((sname, sty, sgroups, next_i)) =
            try_parse_begin_of_struct_with_groups(&all_stmts, i, "TYPES", &scope)
        {
            register_struct_groups(Some(&cls_name), sgroups, struct_groups);
            global_types.insert(format!("{cls_name}=>{sname}"), sty.clone());
            types.insert(sname, sty);
            i = next_i;
            continue;
        }
        if let Some((dname, dty, sgroups, next_i)) =
            try_parse_begin_of_struct_with_groups(&all_stmts, i, "CONSTANTS", &scope)
        {
            register_struct_groups(Some(&cls_name), sgroups, struct_groups);
            let init_expr = extract_begin_of_struct_init(
                &all_stmts[i + 1..next_i.saturating_sub(1)],
                &dty,
                &scope,
            );
            attributes.push(HirAttrDecl {
                name: dname,
                ty: dty,
                is_static: true,
                is_constant: true,
                is_read_only: true,
                visibility: current_vis,
                initial_expr: init_expr,
            });
            i = next_i;
            continue;
        }
        if let Some((dname, dty, sgroups, next_i)) =
            try_parse_begin_of_struct_with_groups(&all_stmts, i, "CLASS-DATA", &scope)
        {
            register_struct_groups(Some(&cls_name), sgroups, struct_groups);
            let is_ro = all_stmts[i]
                .tokens()
                .iter()
                .any(|t| t.text().eq_ignore_ascii_case("READ-ONLY"));
            let init_expr = extract_begin_of_struct_init(
                &all_stmts[i + 1..next_i.saturating_sub(1)],
                &dty,
                &scope,
            );
            attributes.push(HirAttrDecl {
                name: dname,
                ty: dty,
                is_static: true,
                is_constant: false,
                is_read_only: is_ro,
                visibility: current_vis,
                initial_expr: init_expr,
            });
            i = next_i;
            continue;
        }
        if let Some((dname, dty, sgroups, next_i)) =
            try_parse_begin_of_struct_with_groups(&all_stmts, i, "DATA", &scope)
        {
            register_struct_groups(Some(&cls_name), sgroups, struct_groups);
            let is_ro = all_stmts[i]
                .tokens()
                .iter()
                .any(|t| t.text().eq_ignore_ascii_case("READ-ONLY"));
            let init_expr = extract_begin_of_struct_init(
                &all_stmts[i + 1..next_i.saturating_sub(1)],
                &dty,
                &scope,
            );
            attributes.push(HirAttrDecl {
                name: dname,
                ty: dty,
                is_static: false,
                is_constant: false,
                is_read_only: is_ro,
                visibility: current_vis,
                initial_expr: init_expr,
            });
            i = next_i;
            continue;
        }

        let s = &all_stmts[i];
        match s.kind() {
            K::InterfacesStmt => {
                let toks = s.tokens();
                if toks.len() >= 2 {
                    interfaces.push(toks[1].text().to_ascii_uppercase());
                }
            }
            K::AliasesStmt => {
                if let Some((alias, target)) = parse_alias_stmt(s) {
                    aliases.insert(alias, target);
                }
            }
            K::TypesStmt => {
                if let Some((tname, ty)) = parse_single_types_stmt(s, &scope) {
                    global_types.insert(format!("{cls_name}=>{tname}"), ty.clone());
                    types.insert(tname, ty);
                }
            }
            K::DataStmt => {
                if let Some(mut attr) = parse_attr_decl_stmt(s, false, false, &scope) {
                    attr.visibility = current_vis;
                    attributes.push(attr);
                }
            }
            K::ClassDataStmt => {
                if let Some(mut attr) = parse_attr_decl_stmt(s, true, false, &scope) {
                    attr.visibility = current_vis;
                    attributes.push(attr);
                }
            }
            K::ConstantsStmt => {
                if let Some(mut attr) = parse_attr_decl_stmt(s, true, true, &scope) {
                    attr.visibility = current_vis;
                    attributes.push(attr);
                }
            }
            K::MethodsStmt | K::ClassMethodsStmt => {
                let is_static = s.kind() == K::ClassMethodsStmt;
                let r = s.trimmed_range();
                let end_b: u32 = if s.chain().is_some() {
                    r.end().into()
                } else {
                    s.period()
                        .map_or_else(|| r.end().into(), |p| p.text_range().end().into())
                };
                let decl_loc = SourceLoc::from_span_utf16(
                    file_name,
                    line_index,
                    u16_map,
                    Span::new(r.start().into(), end_b),
                );
                for mut sig in parse_method_sig_stmt(s, is_static, &scope) {
                    if !sig.name.contains('~') {
                        sig.visibility = current_vis;
                    }
                    method_sigs.push((sig, decl_loc.clone()));
                }
            }
            _ => {}
        }
        i += 1;
    }

    let methods = method_sigs
        .into_iter()
        .map(|(sig, decl_loc)| HirMethod {
            sig,
            locals: Vec::new(),
            body: Vec::new(),
            loc: decl_loc.clone(),
            decl_loc: Some(decl_loc),
        })
        .collect();

    HirClass {
        name: cls_name,
        superclass,
        interfaces,
        friends,
        aliases,
        create_visibility,
        is_for_testing,
        is_abstract,
        is_final,
        attributes,
        methods,
        types,
        behavior_pool_for,
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_class_impl_block(
    file_name: &str,
    line_index: &LineIndex<'_>,
    u16_map: &Utf16Map,
    blk: &Block,
    class_defs: &mut HashMap<String, HirClass>,
    interfaces: &[HirInterface],
    global_types: &HashMap<String, AbapType>,
    mesh_associations: &mut HashMap<String, Vec<MeshAssociation>>,
    struct_groups: &mut HashMap<String, Vec<StructGroup>>,
    known_nominals: &HashSet<String>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) {
    let Some(raw_name) = blk.name() else {
        return;
    };
    let cls_name = raw_name.to_ascii_uppercase();

    // Ensure class entry exists
    if !class_defs.contains_key(&cls_name) {
        class_defs.insert(
            cls_name.clone(),
            HirClass {
                name: cls_name.clone(),
                superclass: None,
                interfaces: Vec::new(),
                friends: Vec::new(),
                aliases: HashMap::new(),
                create_visibility: Visibility::Public,
                is_for_testing: false,
                is_abstract: false,
                is_final: false,
                attributes: Vec::new(),
                methods: Vec::new(),
                types: HashMap::new(),
                behavior_pool_for: None,
            },
        );
    }

    // Collect inherited types & method signatures so `REDEFINITION` and `if_...~meth` have parameter lists!
    let inherited_sigs = collect_inherited_sigs(&cls_name, class_defs, interfaces);
    let class_types = class_defs
        .get(&cls_name)
        .map(|c| c.types.clone())
        .unwrap_or_default();

    let Some(body_node) = blk.body() else {
        return;
    };

    for child in body_node.children() {
        let Some(mblk) = Block::cast(child) else {
            continue;
        };
        if mblk.kind() != K::MethodBlock {
            continue;
        }
        let Some(opener) = mblk.opener() else {
            continue;
        };
        let toks = opener.tokens();
        let (raw_mname, _) = read_qualified_name(&toks, 1);
        let mname = raw_mname.to_ascii_uppercase();

        let range = opener.trimmed_range();
        let loc = SourceLoc::from_span_utf16(
            file_name,
            line_index,
            u16_map,
            Span::new(range.start().into(), range.end().into()),
        );

        let mut local_types: HashMap<String, AbapType> = HashMap::new();
        let mut locals: Vec<HirLocalDecl> = Vec::new();

        let body_items = mblk
            .body()
            .map(|b| collect_body_items(&b))
            .unwrap_or_default();

        let mut ctx = MethodLowerCtx {
            file_name,
            line_index,
            u16_map,
            local_types: &mut local_types,
            class_types: &class_types,
            global_types,
            mesh_associations,
            struct_groups,
            known_nominals,
            locals: &mut locals,
            diagnostics,
        };
        let stmts = lower_body_items(&body_items, &mut ctx);

        let cls = class_defs.get_mut(&cls_name).unwrap();
        let is_rap_saver = matches!(
            cls.superclass.as_deref(),
            Some("CL_ABAP_BEHAVIOR_SAVER" | "CL_ABAP_BEHAVIOR_SAVER_FAILED")
        );
        for (k, v) in local_types {
            cls.types.entry(k).or_insert(v);
        }
        if let Some(existing) = cls.methods.iter_mut().find(|m| m.sig.name == mname) {
            // If `METHODS foo REDEFINITION.` had empty params, populate from superclass or built-in!
            if existing.sig.params.is_empty() {
                if let Some(inh) = inherited_sigs.get(&mname) {
                    existing.sig.params.clone_from(&inh.params);
                } else if is_rap_saver && let Some(saver_sig) = default_rap_saver_sig(&mname) {
                    existing.sig.params = saver_sig.params;
                } else {
                    existing.sig.params = default_known_interface_sig(&mname).params;
                }
            }
            if existing.sig.is_redefinition
                && existing.sig.raising.is_empty()
                && let Some(inh) = inherited_sigs.get(&mname)
            {
                existing.sig.raising.clone_from(&inh.raising);
            }
            existing.locals = locals;
            existing.body = stmts;
            existing.loc = loc;
        } else {
            // Interface method (`IF_OO_ADT_CLASSRUN~MAIN` or custom `ZIF_FOO~BAR`)!
            let sig = inherited_sigs
                .get(&mname)
                .cloned()
                .or_else(|| {
                    is_rap_saver
                        .then(|| default_rap_saver_sig(&mname))
                        .flatten()
                })
                .unwrap_or_else(|| default_known_interface_sig(&mname));
            cls.methods.push(HirMethod {
                sig,
                locals,
                body: stmts,
                loc,
                decl_loc: None,
            });
        }
    }
}

fn collect_transitive_interfaces(direct: &[String], interfaces: &[HirInterface]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack: Vec<String> = direct.iter().rev().cloned().collect();
    while let Some(iname) = stack.pop() {
        if !seen.insert(iname.clone()) {
            continue;
        }
        out.push(iname.clone());
        if let Some(idef) = interfaces.iter().find(|i| i.name == iname) {
            for parent in idef.interfaces.iter().rev() {
                if !seen.contains(parent) {
                    stack.push(parent.clone());
                }
            }
        }
    }
    out
}

fn collect_inherited_sigs(
    cls_name: &str,
    class_defs: &HashMap<String, HirClass>,
    interfaces: &[HirInterface],
) -> HashMap<String, HirMethodSig> {
    let mut map = HashMap::new();
    let Some(cls) = class_defs.get(cls_name) else {
        return map;
    };
    // Interfaces on this class (including transitively composed parent interfaces!)
    for intf_name in collect_transitive_interfaces(&cls.interfaces, interfaces) {
        if let Some(intf) = interfaces.iter().find(|i| i.name == intf_name) {
            for msig in &intf.methods {
                let mut qual = msig.clone();
                qual.name = format!("{intf_name}~{}", msig.name);
                map.insert(qual.name.clone(), qual);
            }
        }
    }
    // Walk superclass chain
    let mut cur_super = cls.superclass.clone();
    let mut visited = HashSet::new();
    while let Some(sup) = cur_super.take() {
        if !visited.insert(sup.clone()) {
            break;
        }
        if let Some(scls) = class_defs.get(&sup) {
            for m in &scls.methods {
                map.entry(m.sig.name.clone())
                    .or_insert_with(|| m.sig.clone());
            }
            for intf_name in collect_transitive_interfaces(&scls.interfaces, interfaces) {
                if let Some(intf) = interfaces.iter().find(|i| i.name == intf_name) {
                    for msig in &intf.methods {
                        let qname = format!("{intf_name}~{}", msig.name);
                        let mut qual = msig.clone();
                        qual.name.clone_from(&qname);
                        map.entry(qname).or_insert(qual);
                    }
                }
            }
            cur_super.clone_from(&scls.superclass);
        } else {
            break;
        }
    }
    map
}

fn default_rap_saver_sig(mname: &str) -> Option<HirMethodSig> {
    let opt_param = |name: &str, kind: ParamKind| HirParam {
        name: name.into(),
        ty: AbapType::Any,
        kind,
        is_optional: true,
        default_expr: None,
    };
    let params = match mname {
        "SAVE" => vec![
            opt_param("FAILED", ParamKind::Changing),
            opt_param("REPORTED", ParamKind::Changing),
        ],
        "SAVE_MODIFIED" => vec![
            opt_param("CREATE", ParamKind::Importing),
            opt_param("UPDATE", ParamKind::Importing),
            opt_param("DELETE", ParamKind::Importing),
            opt_param("FAILED", ParamKind::Changing),
            opt_param("REPORTED", ParamKind::Changing),
        ],
        "ADJUST_NUMBERS" => vec![
            opt_param("MAPPED", ParamKind::Changing),
            opt_param("FAILED", ParamKind::Changing),
            opt_param("REPORTED", ParamKind::Changing),
        ],
        "FINALIZE" | "CHECK_BEFORE_SAVE" => vec![
            opt_param("FAILED", ParamKind::Changing),
            opt_param("REPORTED", ParamKind::Changing),
        ],
        "CLEANUP" | "CLEANUP_FINALIZE" => Vec::new(),
        _ => return None,
    };
    Some(HirMethodSig {
        name: mname.into(),
        is_static: false,
        is_abstract: false,
        is_final: false,
        is_redefinition: true,
        is_for_testing: false,
        visibility: Visibility::Protected,
        params,
        preferred_param: None,
        raising: Vec::new(),
        rap_handler: None,
        rap_event_handler: None,
        event_handler: None,
        default_behavior: MethodDefault::None,
    })
}

fn default_known_interface_sig(mname: &str) -> HirMethodSig {
    if mname == "IF_OO_ADT_CLASSRUN~MAIN" {
        return HirMethodSig {
            name: mname.into(),
            is_static: false,
            is_abstract: false,
            is_final: false,
            is_redefinition: false,
            is_for_testing: false,
            visibility: Visibility::Public,
            params: vec![HirParam {
                name: "OUT".into(),
                ty: AbapType::ObjRef("IF_OO_ADT_CLASSRUN_OUT".into()),
                kind: ParamKind::Importing,
                is_optional: false,
                default_expr: None,
            }],
            preferred_param: None,
            raising: Vec::new(),
            rap_handler: None,
            rap_event_handler: None,
            event_handler: None,
            default_behavior: MethodDefault::None,
        };
    }
    if mname == "IF_HTTP_SERVICE_EXTENSION~HANDLE_REQUEST" {
        return HirMethodSig {
            name: mname.into(),
            is_static: false,
            is_abstract: false,
            is_final: false,
            is_redefinition: false,
            is_for_testing: false,
            visibility: Visibility::Public,
            params: vec![
                HirParam {
                    name: "REQUEST".into(),
                    ty: AbapType::ObjRef("IF_WEB_HTTP_REQUEST".into()),
                    kind: ParamKind::Importing,
                    is_optional: false,
                    default_expr: None,
                },
                HirParam {
                    name: "RESPONSE".into(),
                    ty: AbapType::ObjRef("IF_WEB_HTTP_RESPONSE".into()),
                    kind: ParamKind::Importing,
                    is_optional: false,
                    default_expr: None,
                },
            ],
            preferred_param: None,
            raising: Vec::new(),
            rap_handler: None,
            rap_event_handler: None,
            event_handler: None,
            default_behavior: MethodDefault::None,
        };
    }
    if mname == "IF_RAP_QUERY_PROVIDER~SELECT" {
        return HirMethodSig {
            name: mname.into(),
            is_static: false,
            is_abstract: false,
            is_final: false,
            is_redefinition: false,
            is_for_testing: false,
            visibility: Visibility::Public,
            params: vec![
                HirParam {
                    name: "IO_REQUEST".into(),
                    ty: AbapType::ObjRef("IF_RAP_QUERY_REQUEST".into()),
                    kind: ParamKind::Importing,
                    is_optional: false,
                    default_expr: None,
                },
                HirParam {
                    name: "IO_RESPONSE".into(),
                    ty: AbapType::ObjRef("IF_RAP_QUERY_RESPONSE".into()),
                    kind: ParamKind::Importing,
                    is_optional: false,
                    default_expr: None,
                },
            ],
            preferred_param: None,
            raising: Vec::new(),
            rap_handler: None,
            rap_event_handler: None,
            event_handler: None,
            default_behavior: MethodDefault::None,
        };
    }
    if mname == "IF_SADL_EXIT_CALC_ELEMENT_READ~CALCULATE" {
        return HirMethodSig {
            name: mname.into(),
            is_static: false,
            is_abstract: false,
            is_final: false,
            is_redefinition: false,
            is_for_testing: false,
            visibility: Visibility::Public,
            params: vec![
                HirParam {
                    name: "IT_ORIGINAL_DATA".into(),
                    ty: AbapType::Any,
                    kind: ParamKind::Importing,
                    is_optional: false,
                    default_expr: None,
                },
                HirParam {
                    name: "CT_CALCULATED_DATA".into(),
                    ty: AbapType::Any,
                    kind: ParamKind::Changing,
                    is_optional: false,
                    default_expr: None,
                },
            ],
            preferred_param: None,
            raising: Vec::new(),
            rap_handler: None,
            rap_event_handler: None,
            event_handler: None,
            default_behavior: MethodDefault::None,
        };
    }
    if mname == "IF_SADL_EXIT_CALC_ELEMENT_READ~GET_CALCULATION_INFO" {
        return HirMethodSig {
            name: mname.into(),
            is_static: false,
            is_abstract: false,
            is_final: false,
            is_redefinition: false,
            is_for_testing: false,
            visibility: Visibility::Public,
            params: vec![
                HirParam {
                    name: "IT_REQUESTED_CALC_ELEMENTS".into(),
                    ty: AbapType::Any,
                    kind: ParamKind::Importing,
                    is_optional: false,
                    default_expr: None,
                },
                HirParam {
                    name: "IV_ENTITY".into(),
                    ty: AbapType::String,
                    kind: ParamKind::Importing,
                    is_optional: false,
                    default_expr: None,
                },
                HirParam {
                    name: "ET_REQUESTED_ORIG_ELEMENTS".into(),
                    ty: AbapType::Any,
                    kind: ParamKind::Exporting,
                    is_optional: false,
                    default_expr: None,
                },
            ],
            preferred_param: None,
            raising: Vec::new(),
            rap_handler: None,
            rap_event_handler: None,
            event_handler: None,
            default_behavior: MethodDefault::None,
        };
    }
    if mname == "GET_TEXT" || mname == "IF_MESSAGE~GET_TEXT" {
        return HirMethodSig {
            name: mname.into(),
            is_static: false,
            is_abstract: false,
            is_final: false,
            is_redefinition: false,
            is_for_testing: false,
            visibility: Visibility::Public,
            params: vec![HirParam {
                name: "RESULT".into(),
                ty: AbapType::String,
                kind: ParamKind::Returning,
                is_optional: false,
                default_expr: None,
            }],
            preferred_param: None,
            raising: Vec::new(),
            rap_handler: None,
            rap_event_handler: None,
            event_handler: None,
            default_behavior: MethodDefault::None,
        };
    }
    HirMethodSig {
        name: mname.into(),
        is_static: false,
        is_abstract: false,
        is_final: false,
        is_redefinition: false,
        is_for_testing: false,
        visibility: Visibility::Public,
        params: Vec::new(),
        preferred_param: None,
        raising: Vec::new(),
        rap_handler: None,
        rap_event_handler: None,
        event_handler: None,
        default_behavior: MethodDefault::None,
    }
}

fn parse_alias_stmt(s: &Statement) -> Option<(String, String)> {
    // `ALIASES <short_name> FOR <intf>~<member>.`
    let toks = s.tokens();
    let for_pos = toks
        .iter()
        .position(|t| t.text().eq_ignore_ascii_case("FOR"))?;
    if for_pos < 2 || for_pos + 1 >= toks.len() {
        return None;
    }
    let alias = toks[1].text().to_ascii_uppercase();
    let (target, _) = read_qualified_name(&toks, for_pos + 1);
    if alias.is_empty() || target.is_empty() {
        return None;
    }
    Some((alias, target.to_ascii_uppercase()))
}

fn register_class_enum(
    cls_name: &str,
    vis: Visibility,
    parsed: &ParsedEnumType,
    types: &mut HashMap<String, AbapType>,
    global_types: &mut HashMap<String, AbapType>,
    attributes: &mut Vec<HirAttrDecl>,
) {
    global_types.insert(
        format!("{cls_name}=>{}", parsed.enum_name),
        parsed.base_type.clone(),
    );
    types.insert(parsed.enum_name.clone(), parsed.base_type.clone());
    if let Some(sname) = &parsed.structure_name {
        let st_ty = std::rc::Rc::new(abap_cloud_value::StructType {
            name: Some(sname.clone()),
            fields: parsed
                .members
                .iter()
                .map(|(m, _)| abap_cloud_value::StructField {
                    name: m.clone(),
                    ty: parsed.base_type.clone(),
                })
                .collect(),
        });
        let sv = abap_cloud_value::AbapValue::Struct(Box::new(abap_cloud_value::StructValue {
            ty: std::rc::Rc::clone(&st_ty),
            fields: parsed.members.iter().map(|(_, v)| v.clone()).collect(),
        }));
        attributes.push(HirAttrDecl {
            name: sname.clone(),
            ty: AbapType::Struct(st_ty),
            is_static: true,
            is_constant: true,
            is_read_only: true,
            visibility: vis,
            initial_expr: Some(HirExpr::Literal(sv)),
        });
    } else {
        for (mname, mval) in &parsed.members {
            attributes.push(HirAttrDecl {
                name: mname.clone(),
                ty: parsed.base_type.clone(),
                is_static: true,
                is_constant: true,
                is_read_only: true,
                visibility: vis,
                initial_expr: Some(HirExpr::Literal(mval.clone())),
            });
        }
    }
}

fn extract_begin_of_struct_init(
    field_stmts: &[Statement],
    struct_ty: &AbapType,
    scope: &TypeScope<'_>,
) -> Option<HirExpr> {
    let mut init_fields: Vec<(String, HirExpr)> = Vec::new();
    for s in field_stmts {
        let toks = s.tokens();
        if toks.len() < 3 {
            continue;
        }
        let (fname, _) = read_component_ident(&toks, 1);
        if fname.is_empty() {
            continue;
        }
        if let Some(vpos) = toks
            .iter()
            .position(|t| t.text().eq_ignore_ascii_case("VALUE"))
            && vpos + 1 < toks.len()
        {
            let mut ep = ExprParser::new(&toks[vpos + 1..], scope);
            if let Ok(expr) = ep.parse_expr() {
                init_fields.push((fname, expr));
            }
        }
    }
    if init_fields.is_empty() {
        None
    } else {
        Some(HirExpr::ConstructorValue {
            type_spec: Some(struct_ty.clone()),
            type_name: None,
            base: None,
            fields: init_fields,
            rows: Vec::new(),
            for_clauses: Vec::new(),
        })
    }
}

fn parse_single_types_stmt(s: &Statement, scope: &TypeScope<'_>) -> Option<(String, AbapType)> {
    let toks = s.tokens();
    if toks.len() < 3 {
        return None;
    }
    let (name, mut cur) = read_component_ident(&toks, 1);
    let mut inline_len = None;
    if cur + 2 < toks.len()
        && toks[cur].kind() == K::LParen
        && toks[cur + 2].kind() == K::RParen
        && let Ok(n) = toks[cur + 1].text().parse::<usize>()
    {
        inline_len = Some(n);
        cur += 3;
    }
    if kw_at(&toks, cur, "TYPE") {
        let up_name = name.to_ascii_uppercase();
        let (mut ty, _) = parse_type_spec_tokens(&toks, cur + 1, scope);
        if let Some(n) = inline_len {
            match &mut ty {
                AbapType::Char(l) | AbapType::Numc(l) => *l = n,
                _ => {}
            }
        }
        if let AbapType::PolymorphicStruct(rc_st) = &mut ty {
            std::rc::Rc::make_mut(rc_st).name = Some(up_name.clone());
        }
        return Some((up_name, ty));
    }
    None
}

fn parse_attr_decl_stmt(
    s: &Statement,
    is_static: bool,
    is_constant: bool,
    scope: &TypeScope<'_>,
) -> Option<HirAttrDecl> {
    let toks = s.tokens();
    if toks.len() < 2 {
        return None;
    }
    let (name, mut cur) = read_component_ident(&toks, 1);
    let mut inline_len = None;
    if cur + 2 < toks.len()
        && toks[cur].kind() == K::LParen
        && toks[cur + 2].kind() == K::RParen
        && let Ok(n) = toks[cur + 1].text().parse::<usize>()
    {
        inline_len = Some(n);
        cur += 3;
    }
    let mut ty = AbapType::Char(inline_len.unwrap_or(1));
    if kw_at(&toks, cur, "TYPE") {
        let (parsed_ty, next_i) = parse_type_spec_tokens(&toks, cur + 1, scope);
        ty = parsed_ty;
        if let Some(n) = inline_len {
            match &mut ty {
                AbapType::Char(l) | AbapType::Numc(l) => *l = n,
                _ => {}
            }
        }
        cur = next_i;
    }
    let mut initial_expr = None;
    while cur < toks.len() {
        if kw_at(&toks, cur, "VALUE") {
            cur += 1;
            if kw_at(&toks, cur, "IS") && kw_at(&toks, cur + 1, "INITIAL") {
                cur += 2;
            } else {
                let end = toks[cur..]
                    .iter()
                    .position(|t| t.text().eq_ignore_ascii_case("READ-ONLY"))
                    .map_or(toks.len(), |p| cur + p);
                let mut ep = ExprParser::new(&toks[cur..end], scope);
                if let Ok(e) = ep.parse_expr() {
                    initial_expr = Some(e);
                }
                cur = end;
            }
        } else {
            cur += 1;
        }
    }
    let is_read_only = is_constant
        || toks
            .iter()
            .any(|t| t.text().eq_ignore_ascii_case("READ-ONLY"));
    Some(HirAttrDecl {
        name: name.to_ascii_uppercase(),
        ty,
        is_static,
        is_constant,
        is_read_only,
        visibility: Visibility::Public,
        initial_expr,
    })
}

fn parse_method_sig_stmt(
    s: &Statement,
    is_static: bool,
    scope: &TypeScope<'_>,
) -> Vec<HirMethodSig> {
    let toks = s.tokens();
    if toks.len() < 2 {
        return Vec::new();
    }
    let (mname_raw, mut cur) = read_qualified_name(&toks, 1);
    let mname = mname_raw.to_ascii_uppercase();

    // RAP Behavior Handler method signature:
    // `METHODS <m> FOR (MODIFY | DETERMINE ON MODIFY|SAVE | VALIDATE ON SAVE | READ | LOCK | PRECHECK | INSTANCE AUTHORIZATION|FEATURES | GLOBAL AUTHORIZATION | NUMBERING)`
    if kw_at(&toks, cur, "FOR")
        && toks.get(cur + 1).is_some_and(|t| {
            matches!(
                t.text().to_ascii_uppercase().as_str(),
                "MODIFY"
                    | "DETERMINE"
                    | "VALIDATE"
                    | "READ"
                    | "FUNCTION"
                    | "LOCK"
                    | "PRECHECK"
                    | "AUGMENT"
                    | "INSTANCE"
                    | "GLOBAL"
                    | "NUMBERING"
                    | "ENTITY"
            )
        })
    {
        return vec![parse_rap_handler_method_sig(&mname, &toks[cur..], scope)];
    }

    let mut is_for_testing = false;
    let mut is_abstract = false;
    let mut is_final = false;
    let mut is_redefinition = false;
    let mut default_behavior = MethodDefault::None;
    let mut event_handler = None;
    let mut preferred_param = None;
    let mut params = Vec::new();
    let mut raising = Vec::new();
    let mut current_kind = ParamKind::Importing;

    while cur < toks.len() {
        if kw_at(&toks, cur, "PREFERRED")
            && kw_at(&toks, cur + 1, "PARAMETER")
            && cur + 2 < toks.len()
        {
            let mut p_idx = cur + 2;
            if toks[p_idx].text() == "!" && p_idx + 1 < toks.len() {
                p_idx += 1;
            }
            preferred_param = Some(toks[p_idx].text().to_ascii_uppercase());
            cur = p_idx + 1;
            continue;
        }
        if kw_at(&toks, cur, "DEFAULT") && kw_at(&toks, cur + 1, "IGNORE") {
            default_behavior = MethodDefault::Ignore;
            cur += 2;
            continue;
        }
        if kw_at(&toks, cur, "DEFAULT") && kw_at(&toks, cur + 1, "FAIL") {
            default_behavior = MethodDefault::Fail;
            cur += 2;
            continue;
        }
        if kw_at(&toks, cur, "FOR") && kw_at(&toks, cur + 1, "TESTING") {
            is_for_testing = true;
            cur += 2;
            continue;
        }
        if kw_at(&toks, cur, "FOR") && kw_at(&toks, cur + 1, "EVENT") && cur + 2 < toks.len() {
            let (raw_evt, next_evt) = read_qualified_name(&toks, cur + 2);
            let evt = raw_evt.to_ascii_uppercase();
            cur = next_evt;
            let src_cls = if kw_at(&toks, cur, "OF") && cur + 1 < toks.len() {
                let (c, next_c) = read_qualified_name(&toks, cur + 1);
                cur = next_c;
                c.to_ascii_uppercase()
            } else {
                String::new()
            };
            event_handler = Some((evt, src_cls));
            continue;
        }
        if kw_at(&toks, cur, "ABSTRACT") {
            is_abstract = true;
            cur += 1;
            continue;
        }
        if kw_at(&toks, cur, "FINAL") {
            is_final = true;
            cur += 1;
            continue;
        }
        if kw_at(&toks, cur, "REDEFINITION") {
            is_redefinition = true;
            cur += 1;
            continue;
        }
        if kw_at(&toks, cur, "IMPORTING") {
            current_kind = ParamKind::Importing;
            cur += 1;
            continue;
        }
        if kw_at(&toks, cur, "EXPORTING") {
            current_kind = ParamKind::Exporting;
            cur += 1;
            continue;
        }
        if kw_at(&toks, cur, "CHANGING") {
            current_kind = ParamKind::Changing;
            cur += 1;
            continue;
        }
        if kw_at(&toks, cur, "RETURNING") {
            current_kind = ParamKind::Returning;
            cur += 1;
            continue;
        }
        if kw_at(&toks, cur, "RAISING") {
            cur += 1;
            while cur < toks.len() {
                if kw_at(&toks, cur, "RESUMABLE") && cur + 3 < toks.len() {
                    cur += 2; // `RESUMABLE (`
                    raising.push(toks[cur].text().to_ascii_uppercase());
                    cur += 2; // `<cls> )`
                } else {
                    let (ename, next_c) = read_qualified_name(&toks, cur);
                    if ename.is_empty() {
                        break;
                    }
                    raising.push(ename.to_ascii_uppercase());
                    cur = next_c;
                }
            }
            break;
        }

        // Parameter: `[VALUE(p) | REFERENCE(p) | !p | p] TYPE <ty> [OPTIONAL | DEFAULT <expr>]`
        let pname = if (kw_at(&toks, cur, "VALUE") || kw_at(&toks, cur, "REFERENCE"))
            && cur + 3 < toks.len()
            && toks[cur + 1].kind() == K::LParen
            && toks[cur + 3].kind() == K::RParen
        {
            let p = toks[cur + 2].text().to_ascii_uppercase();
            cur += 4;
            p
        } else {
            if toks[cur].text() == "!" {
                cur += 1;
            }
            let (p, next_c) = read_component_ident(&toks, cur);
            if p.is_empty() {
                cur += 1;
                continue;
            }
            cur = next_c;
            p.to_ascii_uppercase()
        };

        let pty = if kw_at(&toks, cur, "TYPE") {
            let (t, next_c) = parse_type_spec_tokens(&toks, cur + 1, scope);
            cur = next_c;
            t
        } else {
            AbapType::Any
        };

        let mut is_optional = false;
        let mut default_expr = None;
        if kw_at(&toks, cur, "OPTIONAL") {
            is_optional = true;
            cur += 1;
        } else if kw_at(&toks, cur, "DEFAULT")
            && cur + 1 < toks.len()
            && !kw_at(&toks, cur + 1, "IGNORE")
            && !kw_at(&toks, cur + 1, "FAIL")
        {
            is_optional = true;
            cur += 1;
            let end = find_default_expr_end(&toks, cur);
            let mut ep = ExprParser::new(&toks[cur..end], scope);
            if let Ok(e) = ep.parse_expr() {
                default_expr = Some(e);
            }
            cur = end;
        }

        params.push(HirParam {
            name: pname,
            ty: pty,
            kind: current_kind,
            is_optional,
            default_expr,
        });
    }

    vec![HirMethodSig {
        name: mname,
        is_static,
        is_abstract,
        is_final,
        is_redefinition,
        is_for_testing,
        visibility: Visibility::Public,
        params,
        preferred_param,
        raising,
        rap_handler: None,
        rap_event_handler: None,
        event_handler,
        default_behavior,
    }]
}

fn parse_rap_handler_method_sig(
    mname: &str,
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    scope: &TypeScope<'_>,
) -> HirMethodSig {
    // Examples:
    // 1. `FOR MODIFY [IMPORTING] keys FOR ACTION Travel~acceptTravel [RESULT result]`
    // 2. `FOR MODIFY IMPORTING entities FOR CREATE Travel` / `FOR UPDATE Travel` / `FOR DELETE Travel` / `FOR CREATE Travel\_Booking`
    // 3. `FOR READ IMPORTING keys FOR READ Travel RESULT result` / `FOR READ Travel\_Booking [FULL full] RESULT result [LINK link]`
    // 4. `FOR LOCK IMPORTING keys FOR LOCK Travel`
    // 5. `FOR DETERMINE ON MODIFY [IMPORTING] keys FOR Travel~setInitialStatus`
    // 6. `FOR VALIDATE ON SAVE [IMPORTING] keys FOR Travel~validateDates`
    // 7. `FOR NUMBERING IMPORTING entities FOR CREATE Travel`
    // 8. `FOR INSTANCE FEATURES IMPORTING keys REQUEST requested_features FOR Travel RESULT result`
    // 9. `FOR INSTANCE AUTHORIZATION IMPORTING keys REQUEST requested_authorizations FOR Travel RESULT result`
    // 10. `FOR GLOBAL AUTHORIZATION IMPORTING REQUEST requested_authorizations FOR Travel RESULT result`
    // 11. `FOR PRECHECK IMPORTING entities FOR CREATE|UPDATE|DELETE Travel` / `FOR ACTION Travel~act`
    let kind_word = toks.get(1).map_or("", |t| t.text()).to_ascii_uppercase();
    let sub_kind_word = toks.get(2).map_or("", |t| t.text()).to_ascii_uppercase();
    let on_save = toks.iter().any(|t| t.text().eq_ignore_ascii_case("SAVE"));

    let mut keys_param_name: Option<String> = None;
    let mut request_param_name: Option<String> = None;
    let mut full_param_name: Option<String> = None;
    let mut result_param_name: Option<String> = None;
    let mut link_param_name: Option<String> = None;
    let mut target_op = String::new();
    let mut target_entity = String::new();
    let mut target_item = String::new();
    let mut target_assoc = String::new();

    let mut i = 2;
    while i < toks.len() {
        if kw_at(toks, i, "ON") && i + 1 < toks.len() {
            i += 2;
            continue;
        }
        if kw_at(toks, i, "FEATURES")
            || kw_at(toks, i, "AUTHORIZATION")
            || kw_at(toks, i, "AUTHORIZATIONS")
            || kw_at(toks, i, "EVENT")
        {
            i += 1;
            continue;
        }
        if kw_at(toks, i, "IMPORTING") {
            i += 1;
            if i < toks.len()
                && !kw_at(toks, i, "FOR")
                && !kw_at(toks, i, "OF")
                && !kw_at(toks, i, "REQUEST")
            {
                keys_param_name = Some(toks[i].text().to_ascii_uppercase());
                i += 1;
            }
            continue;
        }
        if kw_at(toks, i, "REQUEST") && i + 1 < toks.len() {
            request_param_name = Some(toks[i + 1].text().to_ascii_uppercase());
            i += 2;
            continue;
        }
        if kw_at(toks, i, "FULL") && i + 1 < toks.len() {
            full_param_name = Some(toks[i + 1].text().to_ascii_uppercase());
            i += 2;
            continue;
        }
        if kw_at(toks, i, "FOR")
            || (kind_word == "ENTITY" && sub_kind_word == "EVENT" && kw_at(toks, i, "OF"))
        {
            i += 1;
            if kw_at(toks, i, "ACTION")
                || kw_at(toks, i, "FUNCTION")
                || kw_at(toks, i, "CREATE")
                || kw_at(toks, i, "UPDATE")
                || kw_at(toks, i, "DELETE")
                || kw_at(toks, i, "READ")
                || kw_at(toks, i, "LOCK")
            {
                target_op = toks[i].text().to_ascii_uppercase();
                i += 1;
            }
            let (qual, next_i) = read_qualified_name(toks, i);
            let qual_up = qual.replace("\\\\", "\\").to_ascii_uppercase();
            if let Some((ent, item)) = qual_up.split_once('~') {
                target_entity = ent.to_string();
                target_item = item.to_string();
            } else if let Some((ent, assoc)) = qual_up.split_once('\\') {
                target_entity = ent.to_string();
                target_assoc = assoc.to_string();
            } else {
                target_entity = qual_up;
            }
            i = next_i;
            continue;
        }
        if kw_at(toks, i, "RESULT") && i + 1 < toks.len() {
            result_param_name = Some(toks[i + 1].text().to_ascii_uppercase());
            i += 2;
            continue;
        }
        if kw_at(toks, i, "LINK") && i + 1 < toks.len() {
            link_param_name = Some(toks[i + 1].text().to_ascii_uppercase());
            i += 2;
            continue;
        }
        // Implicit `keys` parameter without `IMPORTING` keyword (`FOR MODIFY keys FOR ACTION ...` / `FOR ENTITY EVENT ev OF ...`)
        if keys_param_name.is_none()
            && i + 1 < toks.len()
            && (kw_at(toks, i + 1, "FOR")
                || kw_at(toks, i + 1, "OF")
                || kw_at(toks, i + 1, "REQUEST"))
        {
            keys_param_name = Some(toks[i].text().to_ascii_uppercase());
        }
        i += 1;
    }

    let rap_handler = match (kind_word.as_str(), sub_kind_word.as_str()) {
        ("MODIFY", _) if !target_item.is_empty() => Some(RapHandlerKind::Action {
            entity: target_entity.clone(),
            action: target_item.clone(),
        }),
        ("MODIFY", _) if target_op == "CREATE" && !target_assoc.is_empty() => {
            Some(RapHandlerKind::CreateByAssoc {
                entity: target_entity.clone(),
                assoc: target_assoc.clone(),
            })
        }
        ("MODIFY", _) if target_op == "CREATE" => Some(RapHandlerKind::Create {
            entity: target_entity.clone(),
        }),
        ("MODIFY", _) if target_op == "UPDATE" => Some(RapHandlerKind::Update {
            entity: target_entity.clone(),
        }),
        ("MODIFY", _) if target_op == "DELETE" => Some(RapHandlerKind::Delete {
            entity: target_entity.clone(),
        }),
        ("READ", _) if target_op == "FUNCTION" || !target_item.is_empty() => {
            Some(RapHandlerKind::Function {
                entity: target_entity.clone(),
                function: target_item.clone(),
            })
        }
        ("FUNCTION", _) => Some(RapHandlerKind::Function {
            entity: target_entity.clone(),
            function: target_item.clone(),
        }),
        ("READ", _) if !target_assoc.is_empty() => Some(RapHandlerKind::ReadByAssoc {
            entity: target_entity.clone(),
            assoc: target_assoc.clone(),
        }),
        ("READ", _) => Some(RapHandlerKind::Read {
            entity: target_entity.clone(),
        }),
        ("LOCK", _) => Some(RapHandlerKind::Lock {
            entity: target_entity.clone(),
        }),
        ("PRECHECK", _) => {
            let op = match target_op.as_str() {
                "CREATE" => Some(RapPrecheckOp::Create),
                "UPDATE" => Some(RapPrecheckOp::Update),
                "DELETE" => Some(RapPrecheckOp::Delete),
                "ACTION" if !target_item.is_empty() => {
                    Some(RapPrecheckOp::Action(target_item.clone()))
                }
                _ => None,
            };
            op.map(|op| RapHandlerKind::Precheck {
                entity: target_entity.clone(),
                op,
            })
        }
        ("AUGMENT", _) => {
            let op = match target_op.as_str() {
                "CREATE" => Some(RapAugmentOp::Create),
                "UPDATE" => Some(RapAugmentOp::Update),
                _ => None,
            };
            op.map(|op| RapHandlerKind::Augment {
                entity: target_entity.clone(),
                op,
            })
        }
        ("DETERMINE", _) => Some(RapHandlerKind::Determination {
            entity: target_entity.clone(),
            name: target_item.clone(),
            on_save,
        }),
        ("VALIDATE", _) => Some(RapHandlerKind::Validation {
            entity: target_entity.clone(),
            name: target_item.clone(),
        }),
        ("NUMBERING", _) => Some(RapHandlerKind::Numbering {
            entity: target_entity.clone(),
        }),
        ("GLOBAL", "FEATURES") => Some(RapHandlerKind::GlobalFeatures {
            entity: target_entity.clone(),
        }),
        ("INSTANCE", "FEATURES") => Some(RapHandlerKind::InstanceFeatures {
            entity: target_entity.clone(),
        }),
        ("INSTANCE", "AUTHORIZATION" | "AUTHORIZATIONS") => {
            Some(RapHandlerKind::InstanceAuthorization {
                entity: target_entity.clone(),
            })
        }
        ("GLOBAL", "AUTHORIZATION" | "AUTHORIZATIONS") => {
            Some(RapHandlerKind::GlobalAuthorization {
                entity: target_entity.clone(),
            })
        }
        _ => None,
    };
    let rap_event_handler = if kind_word == "ENTITY" && sub_kind_word == "EVENT" {
        Some((target_entity.clone(), target_item.clone()))
    } else {
        None
    };

    let keys_ty = if rap_event_handler.is_some() {
        AbapType::Any
    } else {
        match &rap_handler {
            Some(
                RapHandlerKind::Numbering { .. }
                | RapHandlerKind::Create { .. }
                | RapHandlerKind::Precheck {
                    op: RapPrecheckOp::Create,
                    ..
                }
                | RapHandlerKind::Augment {
                    op: RapAugmentOp::Create,
                    ..
                },
            ) => scope
                .resolve_named(&format!("RAP::TABLE_FOR_CREATE::{target_entity}"))
                .unwrap_or(AbapType::Any),
            Some(
                RapHandlerKind::Update { .. }
                | RapHandlerKind::Precheck {
                    op: RapPrecheckOp::Update,
                    ..
                }
                | RapHandlerKind::Augment {
                    op: RapAugmentOp::Update,
                    ..
                },
            ) => scope
                .resolve_named(&format!("RAP::TABLE_FOR_UPDATE::{target_entity}"))
                .unwrap_or(AbapType::Any),
            Some(
                RapHandlerKind::Delete { .. }
                | RapHandlerKind::Precheck {
                    op: RapPrecheckOp::Delete,
                    ..
                },
            ) => scope
                .resolve_named(&format!("RAP::TABLE_FOR_DELETE::{target_entity}"))
                .or_else(|| scope.resolve_named(&format!("RAP::TABLE_FOR_KEY::{target_entity}")))
                .unwrap_or(AbapType::Any),
            Some(RapHandlerKind::CreateByAssoc { assoc, .. }) => scope
                .resolve_named(&format!("RAP::TABLE_FOR_CREATE::{target_entity}\\{assoc}"))
                .unwrap_or(AbapType::Any),
            Some(RapHandlerKind::ReadByAssoc { assoc, .. }) => scope
                .resolve_named(&format!(
                    "RAP::TABLE_FOR_READ_IMPORT::{target_entity}\\{assoc}"
                ))
                .or_else(|| scope.resolve_named(&format!("RAP::TABLE_FOR_KEY::{target_entity}")))
                .unwrap_or(AbapType::Any),
            Some(RapHandlerKind::Read { .. }) => scope
                .resolve_named(&format!("RAP::TABLE_FOR_READ_IMPORT::{target_entity}"))
                .or_else(|| scope.resolve_named(&format!("RAP::TABLE_FOR_KEY::{target_entity}")))
                .unwrap_or(AbapType::Any),
            Some(
                RapHandlerKind::Action { action, .. }
                | RapHandlerKind::Precheck {
                    op: RapPrecheckOp::Action(action),
                    ..
                },
            ) => scope
                .resolve_named(&format!(
                    "RAP::TABLE_FOR_ACTION_IMPORT::{target_entity}~{action}"
                ))
                .or_else(|| scope.resolve_named(&format!("RAP::TABLE_FOR_KEY::{target_entity}")))
                .unwrap_or(AbapType::Any),
            Some(RapHandlerKind::Function { function, .. }) => scope
                .resolve_named(&format!(
                    "RAP::TABLE_FOR_FUNCTION_IMPORT::{target_entity}~{function}"
                ))
                .or_else(|| scope.resolve_named(&format!("RAP::TABLE_FOR_KEY::{target_entity}")))
                .unwrap_or(AbapType::Any),
            _ => scope
                .resolve_named(&format!("RAP::TABLE_FOR_KEY::{target_entity}"))
                .unwrap_or(AbapType::Any),
        }
    };
    let mapped_ty = scope
        .resolve_named(&format!("RAP::RESPONSE_MAPPED::{target_entity}"))
        .unwrap_or(AbapType::Any);
    let failed_ty = scope
        .resolve_named(&format!("RAP::RESPONSE_FAILED::{target_entity}"))
        .unwrap_or(AbapType::Any);
    let reported_ty = scope
        .resolve_named(&format!("RAP::RESPONSE_REPORTED::{target_entity}"))
        .unwrap_or(AbapType::Any);

    let mut params = Vec::new();
    if let Some(kp) = keys_param_name.or_else(|| {
        (!matches!(
            rap_handler,
            Some(
                RapHandlerKind::GlobalAuthorization { .. } | RapHandlerKind::GlobalFeatures { .. }
            )
        ))
        .then(|| "KEYS".to_string())
    }) {
        params.push(HirParam {
            name: kp,
            ty: keys_ty,
            kind: ParamKind::Importing,
            is_optional: false,
            default_expr: None,
        });
    }

    if let Some(req_p) = request_param_name {
        let req_ty = scope
            .resolve_named(&format!(
                "RAP::STRUCT_FOR_REQUESTED_FEATURES::{target_entity}"
            ))
            .unwrap_or(AbapType::Any);
        params.push(HirParam {
            name: req_p,
            ty: req_ty,
            kind: ParamKind::Importing,
            is_optional: true,
            default_expr: None,
        });
    }

    if let Some(full_p) = full_param_name {
        params.push(HirParam {
            name: full_p,
            ty: AbapType::Char(1),
            kind: ParamKind::Importing,
            is_optional: true,
            default_expr: None,
        });
    }

    if let Some(res_p) = result_param_name {
        let res_ty = match &rap_handler {
            Some(
                RapHandlerKind::InstanceFeatures { .. }
                | RapHandlerKind::InstanceAuthorization { .. },
            ) => scope
                .resolve_named(&format!(
                    "RAP::TABLE_FOR_INSTANCE_FEATURES::{target_entity}"
                ))
                .unwrap_or(AbapType::Any),
            Some(
                RapHandlerKind::GlobalAuthorization { .. } | RapHandlerKind::GlobalFeatures { .. },
            ) => scope
                .resolve_named(&format!(
                    "RAP::STRUCT_FOR_REQUESTED_FEATURES::{target_entity}"
                ))
                .unwrap_or(AbapType::Any),
            Some(RapHandlerKind::Action { action, .. }) => scope
                .resolve_named(&format!(
                    "RAP::TABLE_FOR_ACTION_RESULT::{target_entity}~{action}"
                ))
                .or_else(|| {
                    scope.resolve_named(&format!("RAP::TABLE_FOR_ACTION_RESULT::{target_entity}"))
                })
                .unwrap_or(AbapType::Any),
            Some(RapHandlerKind::Function { function, .. }) => scope
                .resolve_named(&format!(
                    "RAP::TABLE_FOR_FUNCTION_RESULT::{target_entity}~{function}"
                ))
                .or_else(|| {
                    scope.resolve_named(&format!("RAP::TABLE_FOR_ACTION_RESULT::{target_entity}"))
                })
                .unwrap_or(AbapType::Any),
            Some(RapHandlerKind::Read { .. }) => scope
                .resolve_named(&format!("RAP::TABLE_FOR_READ_RESULT::{target_entity}"))
                .unwrap_or(AbapType::Any),
            Some(RapHandlerKind::ReadByAssoc { assoc, .. }) => scope
                .resolve_named(&format!(
                    "RAP::TABLE_FOR_READ_RESULT::{target_entity}\\{assoc}"
                ))
                .unwrap_or(AbapType::Any),
            _ => scope
                .resolve_named(&format!("RAP::TABLE_FOR_ACTION_RESULT::{target_entity}"))
                .unwrap_or(AbapType::Any),
        };
        params.push(HirParam {
            name: res_p,
            ty: res_ty,
            kind: ParamKind::Changing,
            is_optional: true,
            default_expr: None,
        });
    }

    if let Some(link_p) = link_param_name {
        let link_ty = if !target_assoc.is_empty() {
            scope
                .resolve_named(&format!(
                    "RAP::TABLE_FOR_READ_LINK::{target_entity}\\{target_assoc}"
                ))
                .unwrap_or(AbapType::Any)
        } else {
            AbapType::Any
        };
        params.push(HirParam {
            name: link_p,
            ty: link_ty,
            kind: ParamKind::Changing,
            is_optional: true,
            default_expr: None,
        });
    }

    // Standard implicit RAP changing response parameters (`mapped`, `failed`, `reported`)!
    params.push(HirParam {
        name: "MAPPED".into(),
        ty: mapped_ty,
        kind: ParamKind::Changing,
        is_optional: true,
        default_expr: None,
    });
    params.push(HirParam {
        name: "FAILED".into(),
        ty: failed_ty,
        kind: ParamKind::Changing,
        is_optional: true,
        default_expr: None,
    });
    params.push(HirParam {
        name: "REPORTED".into(),
        ty: reported_ty,
        kind: ParamKind::Changing,
        is_optional: true,
        default_expr: None,
    });

    HirMethodSig {
        name: mname.to_string(),
        is_static: false,
        is_abstract: false,
        is_final: false,
        is_redefinition: false,
        is_for_testing: false,
        visibility: Visibility::Public,
        params,
        preferred_param: None,
        raising: Vec::new(),
        rap_handler,
        rap_event_handler,
        event_handler: None,
        default_behavior: MethodDefault::None,
    }
}

struct MethodLowerCtx<'a> {
    file_name: &'a str,
    line_index: &'a LineIndex<'a>,
    u16_map: &'a Utf16Map,
    local_types: &'a mut HashMap<String, AbapType>,
    class_types: &'a HashMap<String, AbapType>,
    global_types: &'a HashMap<String, AbapType>,
    mesh_associations: &'a mut HashMap<String, Vec<MeshAssociation>>,
    struct_groups: &'a mut HashMap<String, Vec<StructGroup>>,
    known_nominals: &'a HashSet<String>,
    locals: &'a mut Vec<HirLocalDecl>,
    diagnostics: &'a mut Vec<CloudDiagnostic>,
}

impl MethodLowerCtx<'_> {
    fn loc_of(&self, stmt: &Statement) -> SourceLoc {
        let r = stmt.trimmed_range();
        let end_b: u32 = if stmt.chain().is_some() {
            r.end().into()
        } else {
            stmt.period()
                .map_or_else(|| r.end().into(), |p| p.text_range().end().into())
        };
        SourceLoc::from_span_utf16(
            self.file_name,
            self.line_index,
            self.u16_map,
            Span::new(r.start().into(), end_b),
        )
    }

    fn report_err(&mut self, loc: SourceLoc, msg: impl Into<String>) {
        self.diagnostics.push(CloudDiagnostic {
            code: "HIR_LOWER_ERROR".into(),
            severity: Severity::Error,
            message: msg.into(),
            loc,
            quick_fix: None,
        });
    }
}

fn lower_body_items(items: &[BodyItem], ctx: &mut MethodLowerCtx<'_>) -> Vec<HirStmt> {
    let mut out = Vec::new();
    let mut i = 0;

    while i < items.len() {
        // Check for multi-statement `TYPES BEGIN OF` or `DATA BEGIN OF` / `CONSTANTS BEGIN OF`
        if let BodyItem::Stmt(s) = &items[i] {
            let toks = s.tokens();
            if toks.len() >= 4
                && toks[1].text().eq_ignore_ascii_case("BEGIN")
                && toks[2].text().eq_ignore_ascii_case("OF")
            {
                let head = toks[0].text().to_ascii_uppercase();
                // Extract contiguous Statement slice for `try_parse_begin_of_struct`
                let mut flat_stmts = Vec::new();
                let mut j = i;
                while j < items.len() {
                    if let BodyItem::Stmt(st) = &items[j] {
                        flat_stmts.push(st.clone());
                        j += 1;
                    } else {
                        break;
                    }
                }
                let scope = TypeScope {
                    local_types: ctx.local_types,
                    class_types: ctx.class_types,
                    global_types: ctx.global_types,
                    known_classes_and_intfs: ctx.known_nominals,
                };
                if head == "TYPES"
                    && let Some(parsed_enum) = try_parse_begin_of_enum(&flat_stmts, 0, &scope)
                {
                    let loc = ctx.loc_of(s);
                    ctx.local_types
                        .insert(parsed_enum.enum_name.clone(), parsed_enum.base_type.clone());
                    if let Some(sname) = &parsed_enum.structure_name {
                        let st_ty = std::rc::Rc::new(abap_cloud_value::StructType {
                            name: Some(sname.clone()),
                            fields: parsed_enum
                                .members
                                .iter()
                                .map(|(m, _)| abap_cloud_value::StructField {
                                    name: m.clone(),
                                    ty: parsed_enum.base_type.clone(),
                                })
                                .collect(),
                        });
                        let sv = abap_cloud_value::AbapValue::Struct(Box::new(
                            abap_cloud_value::StructValue {
                                ty: std::rc::Rc::clone(&st_ty),
                                fields: parsed_enum
                                    .members
                                    .iter()
                                    .map(|(_, v)| v.clone())
                                    .collect(),
                            },
                        ));
                        let sty = AbapType::Struct(st_ty);
                        ctx.locals.push(HirLocalDecl {
                            name: sname.clone(),
                            ty: sty.clone(),
                        });
                        out.push(HirStmt {
                            kind: HirStmtKind::Declare {
                                name: sname.clone(),
                                ty: sty,
                                init: Some(HirExpr::Literal(sv)),
                                is_readonly: true,
                                is_static_local: false,
                            },
                            loc,
                        });
                    } else {
                        for (mname, mval) in &parsed_enum.members {
                            ctx.locals.push(HirLocalDecl {
                                name: mname.clone(),
                                ty: parsed_enum.base_type.clone(),
                            });
                            out.push(HirStmt {
                                kind: HirStmtKind::Declare {
                                    name: mname.clone(),
                                    ty: parsed_enum.base_type.clone(),
                                    init: Some(HirExpr::Literal(mval.clone())),
                                    is_readonly: true,
                                    is_static_local: false,
                                },
                                loc: loc.clone(),
                            });
                        }
                    }
                    i += parsed_enum.next_idx;
                    continue;
                }
                if head == "TYPES"
                    && let Some((mname, mty, massocs, consumed)) =
                        try_parse_begin_of_mesh(&flat_stmts, 0, &scope)
                {
                    ctx.local_types.insert(mname.clone(), mty);
                    ctx.mesh_associations.insert(mname, massocs);
                    i += consumed;
                    continue;
                }
                if let Some((sname, sty, sgroups, consumed)) =
                    try_parse_begin_of_struct_with_groups(&flat_stmts, 0, &head, &scope)
                {
                    register_struct_groups(None, sgroups, ctx.struct_groups);
                    if head == "TYPES" {
                        ctx.local_types.insert(sname, sty);
                    } else {
                        let loc = ctx.loc_of(s);
                        ctx.locals.push(HirLocalDecl {
                            name: sname.clone(),
                            ty: sty.clone(),
                        });
                        out.push(HirStmt {
                            kind: HirStmtKind::Declare {
                                name: sname,
                                ty: sty,
                                init: None,
                                is_readonly: head == "CONSTANTS",
                                is_static_local: head == "STATICS",
                            },
                            loc,
                        });
                    }
                    i += consumed;
                    continue;
                }
            }
        }

        // Handle `COMMIT ENTITIES` (including multi-response and multi-statement `COMMIT ENTITIES BEGIN ... . ... COMMIT ENTITIES END [OF ...].`)
        if let BodyItem::Stmt(stmt) = &items[i]
            && stmt.kind() == K::CommitEntitiesStmt
        {
            let loc = ctx.loc_of(stmt);
            let toks = stmt.tokens();
            let scope = TypeScope {
                local_types: ctx.local_types,
                class_types: ctx.class_types,
                global_types: ctx.global_types,
                known_classes_and_intfs: ctx.known_nominals,
            };
            let has_begin = toks.iter().any(|t| t.text().eq_ignore_ascii_case("BEGIN"));
            let has_end = toks.iter().any(|t| t.text().eq_ignore_ascii_case("END"));

            if has_begin && !has_end {
                let mut combined_toks = toks;
                let mut body_items: Vec<BodyItem> = Vec::new();
                let mut j = i + 1;
                while j < items.len() {
                    if let BodyItem::Stmt(next_s) = &items[j] {
                        let ntoks = next_s.tokens();
                        if next_s.kind() == K::CommitEntitiesStmt
                            && ntoks.iter().any(|t| t.text().eq_ignore_ascii_case("END"))
                        {
                            j += 1;
                            break;
                        }
                        if ntoks
                            .first()
                            .is_some_and(|t| t.text().eq_ignore_ascii_case("RESPONSE"))
                            && ntoks
                                .get(1)
                                .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
                        {
                            combined_toks.extend(ntoks);
                            j += 1;
                            continue;
                        }
                    }
                    body_items.push(items[j].clone());
                    j += 1;
                }
                match lower_commit_entities_multi(&combined_toks, &scope) {
                    Ok(commits) => {
                        for eml in commits {
                            out.push(HirStmt {
                                kind: HirStmtKind::EmlCommit(Box::new(eml)),
                                loc: loc.clone(),
                            });
                        }
                    }
                    Err(err) => ctx.report_err(loc, err),
                }
                if !body_items.is_empty() {
                    out.extend(lower_body_items(&body_items, ctx));
                }
                i = j;
                continue;
            }

            match lower_commit_entities_multi(&toks, &scope) {
                Ok(commits) => {
                    for eml in commits {
                        out.push(HirStmt {
                            kind: HirStmtKind::EmlCommit(Box::new(eml)),
                            loc: loc.clone(),
                        });
                    }
                }
                Err(err) => ctx.report_err(loc, err),
            }
            i += 1;
            continue;
        }

        match &items[i] {
            BodyItem::Block(blk) => {
                if let Some(hstmt) = lower_control_block(blk, ctx) {
                    out.push(hstmt);
                }
            }
            BodyItem::Stmt(stmt) => {
                if let Some(hstmt) = lower_single_stmt(stmt, ctx) {
                    out.push(hstmt);
                }
            }
        }
        i += 1;
    }

    out
}

fn lower_control_block(blk: &Block, ctx: &mut MethodLowerCtx<'_>) -> Option<HirStmt> {
    let opener = blk.opener()?;
    let loc = ctx.loc_of(&opener);

    match blk.kind() {
        K::IfBlock => {
            let mut branches = Vec::new();
            let cond = parse_stmt_cond_slice(&opener, 1, None, ctx)?;
            let then_items = blk
                .body()
                .map(|b| collect_body_items(&b))
                .unwrap_or_default();
            let then_body = lower_body_items(&then_items, ctx);
            branches.push((cond, then_body));

            let mut else_body = Vec::new();
            for clause in blk.clauses() {
                let c_items = clause
                    .body()
                    .map(|b| collect_body_items(&b))
                    .unwrap_or_default();
                let c_stmts = lower_body_items(&c_items, ctx);
                match clause.kind() {
                    K::ElseIfClause => {
                        if let Some(cop) = clause.opener()
                            && let Some(econd) = parse_stmt_cond_slice(&cop, 1, None, ctx)
                        {
                            branches.push((econd, c_stmts));
                        }
                    }
                    K::ElseClause => {
                        else_body = c_stmts;
                    }
                    _ => {}
                }
            }
            Some(HirStmt {
                kind: HirStmtKind::If {
                    branches,
                    else_body,
                },
                loc,
            })
        }
        K::CaseBlock => {
            let op_toks = opener.tokens();
            // ABAP 9.21 / 2611: `CASE DATA TYPE OF <dobj>. WHEN COMPATIBLE WITH <spec> [ASSIGNING <fs>]. ... ENDCASE.`
            if opener.kind() == K::CaseTypeStmt && kw_at(&op_toks, 1, "DATA") {
                let operand = parse_stmt_expr_slice(&opener, 4, None, ctx)?;
                let mut arms = Vec::new();
                let mut others_body = Vec::new();

                for clause in blk.clauses() {
                    if clause.kind() != K::WhenClause {
                        continue;
                    }
                    let Some(wop) = clause.opener() else {
                        continue;
                    };
                    let c_items = clause
                        .body()
                        .map(|b| collect_body_items(&b))
                        .unwrap_or_default();
                    let c_stmts = lower_body_items(&c_items, ctx);

                    if wop.kind() == K::WhenOthersStmt {
                        others_body = c_stmts;
                    } else {
                        let wtoks = wop.tokens();
                        // `WHEN COMPATIBLE WITH <spec> [ASSIGNING <fs>]`
                        if kw_at(&wtoks, 1, "COMPATIBLE") && kw_at(&wtoks, 2, "WITH") {
                            let assign_pos = wtoks
                                .iter()
                                .position(|t| t.text().eq_ignore_ascii_case("ASSIGNING"));
                            let spec_end = assign_pos.unwrap_or(wtoks.len());
                            let scope = TypeScope {
                                local_types: ctx.local_types,
                                class_types: ctx.class_types,
                                global_types: ctx.global_types,
                                known_classes_and_intfs: ctx.known_nominals,
                            };
                            let mut ep = ExprParser::new(&wtoks[3..spec_end], &scope);
                            if let Ok(target_spec) = ep.parse_compatible_target() {
                                let fs_opt = assign_pos.and_then(|ap| {
                                    let mut fep = ExprParser::new(&wtoks[ap + 1..], &scope);
                                    match fep.parse_place().ok()? {
                                        HirPlace::Ident { name, .. } => Some(name),
                                        _ => None,
                                    }
                                });
                                arms.push((target_spec, fs_opt, c_stmts));
                            }
                        }
                    }
                }
                return Some(HirStmt {
                    kind: HirStmtKind::CaseDataTypeOf {
                        operand,
                        arms,
                        others_body,
                    },
                    loc,
                });
            }

            // Standard ABAP OO: `CASE TYPE OF <oref>. WHEN TYPE <cls> [INTO [DATA(|FINAL(]lo[)]]. ... ENDCASE.`
            if opener.kind() == K::CaseTypeStmt && kw_at(&op_toks, 1, "TYPE") {
                let operand = parse_stmt_expr_slice(&opener, 3, None, ctx)?;
                let mut arms = Vec::new();
                let mut others_body = Vec::new();

                for clause in blk.clauses() {
                    if clause.kind() != K::WhenClause {
                        continue;
                    }
                    let Some(wop) = clause.opener() else {
                        continue;
                    };
                    let c_items = clause
                        .body()
                        .map(|b| collect_body_items(&b))
                        .unwrap_or_default();
                    let c_stmts = lower_body_items(&c_items, ctx);

                    if wop.kind() == K::WhenOthersStmt {
                        others_body = c_stmts;
                    } else {
                        let wtoks = wop.tokens();
                        if kw_at(&wtoks, 1, "TYPE") && wtoks.len() >= 3 {
                            let (cls_raw, next_i) = read_qualified_name(&wtoks, 2);
                            let cls_up = cls_raw.to_ascii_uppercase();
                            let into_opt = if kw_at(&wtoks, next_i, "INTO") {
                                let i2 = next_i + 1;
                                if (kw_at(&wtoks, i2, "DATA") || kw_at(&wtoks, i2, "FINAL"))
                                    && i2 + 3 < wtoks.len()
                                    && wtoks[i2 + 1].kind() == K::LParen
                                {
                                    Some((
                                        wtoks[i2 + 2].text().to_ascii_uppercase(),
                                        kw_at(&wtoks, i2, "FINAL"),
                                    ))
                                } else {
                                    wtoks
                                        .get(i2)
                                        .map(|t| (t.text().to_ascii_uppercase(), false))
                                }
                            } else {
                                None
                            };
                            arms.push(crate::model::CaseTypeArm {
                                class_name: cls_up,
                                into_var: into_opt,
                                body: c_stmts,
                            });
                        }
                    }
                }
                return Some(HirStmt {
                    kind: HirStmtKind::CaseTypeOf {
                        operand,
                        arms,
                        others_body,
                    },
                    loc,
                });
            }

            let operand = parse_stmt_expr_slice(&opener, 1, None, ctx)?;
            let mut arms: Vec<(Vec<HirExpr>, Vec<HirStmt>)> = Vec::new();
            let mut others_body = Vec::new();

            for clause in blk.clauses() {
                if clause.kind() != K::WhenClause {
                    continue;
                }
                let Some(wop) = clause.opener() else {
                    continue;
                };
                let c_items = clause
                    .body()
                    .map(|b| collect_body_items(&b))
                    .unwrap_or_default();
                let c_stmts = lower_body_items(&c_items, ctx);

                if wop.kind() == K::WhenOthersStmt {
                    others_body = c_stmts;
                } else {
                    // `WHEN val1 OR val2 ...`
                    let vals = parse_when_values(&wop, ctx);
                    arms.push((vals, c_stmts));
                }
            }
            Some(HirStmt {
                kind: HirStmtKind::Case {
                    operand,
                    arms,
                    others_body,
                },
                loc,
            })
        }
        K::DoBlock => {
            let toks = opener.tokens();
            let times = if toks.len() >= 3
                && toks
                    .last()
                    .is_some_and(|t| t.text().eq_ignore_ascii_case("TIMES"))
            {
                parse_stmt_expr_slice(&opener, 1, Some(toks.len() - 1), ctx)
            } else {
                None
            };
            let b_items = blk
                .body()
                .map(|b| collect_body_items(&b))
                .unwrap_or_default();
            let body = lower_body_items(&b_items, ctx);
            Some(HirStmt {
                kind: HirStmtKind::Do { times, body },
                loc,
            })
        }
        K::WhileBlock => {
            let cond = parse_stmt_cond_slice(&opener, 1, None, ctx)?;
            let b_items = blk
                .body()
                .map(|b| collect_body_items(&b))
                .unwrap_or_default();
            let body = lower_body_items(&b_items, ctx);
            Some(HirStmt {
                kind: HirStmtKind::While { cond, body },
                loc,
            })
        }
        K::LoopBlock => lower_loop_block(blk, &opener, loc, ctx),
        K::AtBlock => {
            let toks = opener.tokens();
            let kind = if kw_at(&toks, 1, "FIRST") {
                AtBreakKind::First
            } else if kw_at(&toks, 1, "LAST") {
                AtBreakKind::Last
            } else if kw_at(&toks, 1, "NEW") && toks.len() > 2 {
                AtBreakKind::New(toks[2].text().to_ascii_uppercase())
            } else if kw_at(&toks, 1, "END") && kw_at(&toks, 2, "OF") && toks.len() > 3 {
                AtBreakKind::EndOf(toks[3].text().to_ascii_uppercase())
            } else {
                return None;
            };
            let b_items = blk
                .body()
                .map(|b| collect_body_items(&b))
                .unwrap_or_default();
            let body = lower_body_items(&b_items, ctx);
            Some(HirStmt {
                kind: HirStmtKind::AtBreak { kind, body },
                loc,
            })
        }
        K::TestSeamBlock => {
            let name = opener
                .tokens()
                .get(1)
                .map(|t| t.text().to_ascii_uppercase())
                .unwrap_or_default();
            let b_items = blk
                .body()
                .map(|b| collect_body_items(&b))
                .unwrap_or_default();
            let body = lower_body_items(&b_items, ctx);
            Some(HirStmt {
                kind: HirStmtKind::TestSeam { name, body },
                loc,
            })
        }
        K::TestInjectionBlock => {
            let name = opener
                .tokens()
                .get(1)
                .map(|t| t.text().to_ascii_uppercase())
                .unwrap_or_default();
            let b_items = blk
                .body()
                .map(|b| collect_body_items(&b))
                .unwrap_or_default();
            let body = lower_body_items(&b_items, ctx);
            Some(HirStmt {
                kind: HirStmtKind::TestInjection { name, body },
                loc,
            })
        }
        K::SelectBlock | K::WithBlock => {
            let b_items = blk
                .body()
                .map(|b| collect_body_items(&b))
                .unwrap_or_default();
            let loop_body = lower_body_items(&b_items, ctx);
            let scope = TypeScope {
                local_types: ctx.local_types,
                class_types: ctx.class_types,
                global_types: ctx.global_types,
                known_classes_and_intfs: ctx.known_nominals,
            };
            let toks = opener.tokens();
            let res = if blk.kind() == K::WithBlock {
                lower_abap_with_select(&toks, &scope, loop_body, true)
            } else {
                lower_abap_select(&toks, &scope, loop_body, true)
            };
            match res {
                Ok(sel) => Some(HirStmt {
                    kind: HirStmtKind::Select(Box::new(sel)),
                    loc,
                }),
                Err(err) => {
                    ctx.report_err(loc, err);
                    None
                }
            }
        }
        K::TryBlock => {
            let b_items = blk
                .body()
                .map(|b| collect_body_items(&b))
                .unwrap_or_default();
            let body = lower_body_items(&b_items, ctx);
            let mut catches = Vec::new();
            let mut cleanup = Vec::new();

            for clause in blk.clauses() {
                let c_items = clause
                    .body()
                    .map(|b| collect_body_items(&b))
                    .unwrap_or_default();
                let c_stmts = lower_body_items(&c_items, ctx);
                match clause.kind() {
                    K::CatchClause => {
                        if let Some(cop) = clause.opener() {
                            let (classes, into_var, before_unwind) = parse_catch_header(&cop);
                            catches.push(HirCatch {
                                exception_classes: classes,
                                into_var,
                                before_unwind,
                                body: c_stmts,
                            });
                        }
                    }
                    K::CleanupClause => {
                        cleanup = c_stmts;
                    }
                    _ => {}
                }
            }
            Some(HirStmt {
                kind: HirStmtKind::Try {
                    body,
                    catches,
                    cleanup,
                },
                loc,
            })
        }
        _ => None,
    }
}

fn lower_loop_block(
    blk: &Block,
    opener: &Statement,
    loc: SourceLoc,
    ctx: &mut MethodLowerCtx<'_>,
) -> Option<HirStmt> {
    // `LOOP AT [GROUP] <table_or_group> [INTO <place> | ASSIGNING <fs> | TRANSPORTING NO FIELDS]
    //   [FROM i] [TO j] [WHERE cond] [GROUP BY ( k1 = e1 ... ) [WITHOUT MEMBERS] [INTO <grp> | ASSIGNING <fs_g>]]`
    let toks = opener.tokens();
    if toks.len() < 3 || !kw_at(&toks, 0, "LOOP") || !kw_at(&toks, 1, "AT") {
        return None;
    }

    let is_group_member_loop = kw_at(&toks, 2, "GROUP");
    let table_start = if is_group_member_loop { 3 } else { 2 };

    let scope = TypeScope {
        local_types: ctx.local_types,
        class_types: ctx.class_types,
        global_types: ctx.global_types,
        known_classes_and_intfs: ctx.known_nominals,
    };
    let mut ep = ExprParser::new(&toks[table_start..], &scope);
    let table = match ep.parse_expr() {
        Ok(e) => e,
        Err(err) => {
            ctx.report_err(loc, err);
            return None;
        }
    };

    let mut cur = table_start + ep.pos();
    let mut target = LoopTarget::TransportingNoFields;
    let mut using_key = None;
    let mut where_cond = None;
    let mut from_idx = None;
    let mut to_idx = None;
    let mut step = None;
    let mut group_by = None;

    while cur < toks.len() {
        if kw_at(&toks, cur, "USING") && kw_at(&toks, cur + 1, "KEY") && cur + 2 < toks.len() {
            using_key = Some(toks[cur + 2].text().to_ascii_uppercase());
            cur += 3;
        } else if kw_at(&toks, cur, "GROUP") && kw_at(&toks, cur + 1, "BY") {
            cur += 2;
            let (g_spec, next_c) = parse_loop_group_by(&toks, cur, &scope);
            group_by = g_spec;
            cur = next_c;
        } else if kw_at(&toks, cur, "REFERENCE") && kw_at(&toks, cur + 1, "INTO") {
            cur += 2;
            let mut pep = ExprParser::new(&toks[cur..], &scope);
            if let Ok(place) = pep.parse_place() {
                let inline_decl = matches!(
                    &place,
                    HirPlace::Ident {
                        inline_decl: true,
                        ..
                    }
                );
                target = LoopTarget::ReferenceInto { place, inline_decl };
                cur += pep.pos();
            } else {
                break;
            }
        } else if kw_at(&toks, cur, "INTO") {
            cur += 1;
            let mut pep = ExprParser::new(&toks[cur..], &scope);
            if let Ok(place) = pep.parse_place() {
                let inline_decl = matches!(
                    &place,
                    HirPlace::Ident {
                        inline_decl: true,
                        ..
                    }
                );
                target = LoopTarget::Into { place, inline_decl };
                cur += pep.pos();
            } else {
                break;
            }
        } else if kw_at(&toks, cur, "ASSIGNING") {
            cur += 1;
            let mut pep = ExprParser::new(&toks[cur..], &scope);
            if let Ok(HirPlace::Ident { name, .. }) = pep.parse_place() {
                target = LoopTarget::Assigning { fs_name: name };
                cur += pep.pos();
            } else {
                break;
            }
        } else if kw_at(&toks, cur, "TRANSPORTING")
            && kw_at(&toks, cur + 1, "NO")
            && kw_at(&toks, cur + 2, "FIELDS")
        {
            target = LoopTarget::TransportingNoFields;
            cur += 3;
        } else if kw_at(&toks, cur, "FROM") {
            cur += 1;
            let mut fep = ExprParser::new(&toks[cur..], &scope);
            if let Ok(fe) = fep.parse_expr() {
                from_idx = Some(fe);
                cur += fep.pos();
            } else {
                break;
            }
        } else if kw_at(&toks, cur, "TO") {
            cur += 1;
            let mut tep = ExprParser::new(&toks[cur..], &scope);
            if let Ok(te) = tep.parse_expr() {
                to_idx = Some(te);
                cur += tep.pos();
            } else {
                break;
            }
        } else if kw_at(&toks, cur, "STEP") {
            cur += 1;
            let mut sep = ExprParser::new(&toks[cur..], &scope);
            if let Ok(se) = sep.parse_expr() {
                step = Some(se);
                cur += sep.pos();
            } else {
                break;
            }
        } else if kw_at(&toks, cur, "WHERE") {
            cur += 1;
            // Stop WHERE slice before trailing `GROUP BY` if present!
            let where_end = toks[cur..]
                .windows(2)
                .position(|w| {
                    w[0].text().eq_ignore_ascii_case("GROUP")
                        && w[1].text().eq_ignore_ascii_case("BY")
                })
                .map_or(toks.len(), |p| cur + p);
            let mut wep = ExprParser::new(&toks[cur..where_end], &scope);
            if let Ok(wc) = wep.parse_cond() {
                where_cond = Some(wc);
            }
            cur = where_end;
        } else {
            cur += 1;
        }
    }

    let b_items = blk
        .body()
        .map(|b| collect_body_items(&b))
        .unwrap_or_default();
    let body = lower_body_items(&b_items, ctx);

    Some(HirStmt {
        kind: HirStmtKind::LoopAt(Box::new(HirLoopAt {
            is_group_member_loop,
            table,
            target,
            using_key,
            where_cond,
            from_idx,
            to_idx,
            step,
            group_by,
            body,
        })),
        loc,
    })
}

fn parse_loop_group_by(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    mut cur: usize,
    scope: &TypeScope<'_>,
) -> (Option<LoopGroupBySpec>, usize) {
    let mut key_fields = Vec::new();

    if toks.get(cur).is_some_and(|t| t.kind() == K::LParen) {
        cur += 1;
        while cur < toks.len() && toks[cur].kind() != K::RParen {
            // `k = expr` or special `size = GROUP SIZE` / `index = GROUP INDEX`
            let kname = toks[cur].text().to_ascii_uppercase();
            if toks.get(cur + 1).is_some_and(|t| t.text() == "=") {
                cur += 2;
                if kw_at(toks, cur, "GROUP") && kw_at(toks, cur + 1, "SIZE") {
                    key_fields.push((kname, HirExpr::Var("__GROUP_SIZE".into())));
                    cur += 2;
                } else if kw_at(toks, cur, "GROUP") && kw_at(toks, cur + 1, "INDEX") {
                    key_fields.push((kname, HirExpr::Var("__GROUP_INDEX".into())));
                    cur += 2;
                } else {
                    let mut kep = ExprParser::new(&toks[cur..], scope);
                    if let Ok(ke) = kep.parse_expr() {
                        key_fields.push((kname, ke));
                        cur += kep.pos();
                    } else {
                        break;
                    }
                }
            } else {
                cur += 1;
            }
        }
        if cur < toks.len() && toks[cur].kind() == K::RParen {
            cur += 1;
        }
    } else {
        let mut kep = ExprParser::new(&toks[cur..], scope);
        if let Ok(ke) = kep.parse_expr() {
            key_fields.push((String::new(), ke));
            cur += kep.pos();
        }
    }

    let mut without_members = false;
    let mut into_group = None;
    let mut assigning_group_fs = None;

    while cur < toks.len() {
        if kw_at(toks, cur, "ASCENDING") || kw_at(toks, cur, "DESCENDING") {
            cur += 1;
        } else if kw_at(toks, cur, "WITHOUT") && kw_at(toks, cur + 1, "MEMBERS") {
            without_members = true;
            cur += 2;
        } else if kw_at(toks, cur, "INTO") {
            cur += 1;
            let mut pep = ExprParser::new(&toks[cur..], scope);
            if let Ok(p) = pep.parse_place() {
                into_group = Some(p);
                cur += pep.pos();
            } else {
                break;
            }
        } else if kw_at(toks, cur, "ASSIGNING") {
            cur += 1;
            let mut pep = ExprParser::new(&toks[cur..], scope);
            if let Ok(HirPlace::Ident { name, .. }) = pep.parse_place() {
                assigning_group_fs = Some(name);
                cur += pep.pos();
            } else {
                break;
            }
        } else {
            break;
        }
    }

    (
        Some(LoopGroupBySpec {
            key_fields,
            into_group,
            assigning_group_fs,
            without_members,
        }),
        cur,
    )
}

fn parse_catch_header(clause_opener: &Statement) -> (Vec<String>, Option<(String, bool)>, bool) {
    let toks = clause_opener.tokens();
    let mut classes = Vec::new();
    let mut into_var = None;
    let mut before_unwind = false;
    let mut i = 1; // skip `CATCH`
    if kw_at(&toks, i, "BEFORE") && kw_at(&toks, i + 1, "UNWIND") {
        before_unwind = true;
        i += 2;
    }
    while i < toks.len() {
        if kw_at(&toks, i, "INTO") && i + 1 < toks.len() {
            i += 1;
            if (kw_at(&toks, i, "DATA") || kw_at(&toks, i, "FINAL"))
                && i + 3 < toks.len()
                && toks[i + 1].kind() == K::LParen
            {
                into_var = Some((toks[i + 2].text().to_ascii_uppercase(), true));
            } else {
                into_var = Some((toks[i].text().to_ascii_uppercase(), false));
            }
            break;
        }
        let (cname, next_i) = read_qualified_name(&toks, i);
        if cname.is_empty() {
            break;
        }
        classes.push(cname.to_ascii_uppercase());
        i = next_i;
    }
    (classes, into_var, before_unwind)
}

fn parse_when_values(wop: &Statement, ctx: &mut MethodLowerCtx<'_>) -> Vec<HirExpr> {
    let toks = wop.tokens();
    let scope = TypeScope {
        local_types: ctx.local_types,
        class_types: ctx.class_types,
        global_types: ctx.global_types,
        known_classes_and_intfs: ctx.known_nominals,
    };
    let mut vals = Vec::new();
    let mut cur = 1; // skip `WHEN`
    while cur < toks.len() {
        let mut ep = ExprParser::new(&toks[cur..], &scope);
        match ep.parse_expr() {
            Ok(v) => {
                vals.push(v);
                cur += ep.pos();
                if kw_at(&toks, cur, "OR") {
                    cur += 1;
                }
            }
            Err(_) => break,
        }
    }
    vals
}

fn lower_single_stmt(stmt: &Statement, ctx: &mut MethodLowerCtx<'_>) -> Option<HirStmt> {
    let loc = ctx.loc_of(stmt);
    let toks = stmt.tokens();
    if toks.is_empty() {
        return None;
    }

    let scope = TypeScope {
        local_types: ctx.local_types,
        class_types: ctx.class_types,
        global_types: ctx.global_types,
        known_classes_and_intfs: ctx.known_nominals,
    };

    match stmt.kind() {
        K::EmptyStmt => None,
        K::TypesStmt => {
            if let Some((tname, ty)) = parse_single_types_stmt(stmt, &scope) {
                ctx.local_types.insert(tname, ty);
            }
            None
        }
        K::DataStmt | K::ConstantsStmt | K::StaticsStmt => {
            // Note: `DATA(lv) = expr.` is parsed by `abap-cloud-syntax` as `AssignmentStmt`, NOT `DataStmt`!
            let is_const = stmt.kind() == K::ConstantsStmt;
            let is_static_local = stmt.kind() == K::StaticsStmt;
            let mut attr = parse_attr_decl_stmt(stmt, false, is_const, &scope)?;
            // Support `LIKE <var>` / `LIKE LINE OF <itab>` / `LIKE [STANDARD|SORTED|HASHED] TABLE OF <var>`
            if let Some(like_pos) = toks
                .iter()
                .position(|t| t.text().eq_ignore_ascii_case("LIKE"))
                && let Some(resolved_like) =
                    resolve_like_type(&toks, like_pos + 1, &scope, ctx.locals)
            {
                attr.ty = resolved_like;
            }
            ctx.locals.push(HirLocalDecl {
                name: attr.name.clone(),
                ty: attr.ty.clone(),
            });
            Some(HirStmt {
                kind: HirStmtKind::Declare {
                    name: attr.name,
                    ty: attr.ty,
                    init: attr.initial_expr,
                    is_readonly: is_const,
                    is_static_local,
                },
                loc,
            })
        }
        K::FieldSymbolStmt => {
            // `FIELD-SYMBOLS <fs> TYPE ... | LIKE ...`
            let mut ep = ExprParser::new(&toks[1..], &scope);
            let fs_name = ep.read_fs_name().ok()?;
            let mut cur = 1 + ep.pos();
            let ty = if kw_at(&toks, cur, "TYPE") {
                let (t, _) = parse_type_spec_tokens(&toks, cur + 1, &scope);
                t
            } else if kw_at(&toks, cur, "LIKE") {
                resolve_like_type(&toks, cur + 1, &scope, ctx.locals).unwrap_or(AbapType::Any)
            } else {
                cur += 0;
                let _ = cur;
                AbapType::Any
            };
            Some(HirStmt {
                kind: HirStmtKind::DeclareFieldSymbol { name: fs_name, ty },
                loc,
            })
        }
        K::AssignStmt => {
            // 1. `ASSIGN COMPONENT <expr> OF STRUCTURE <place> TO <fs>`
            let to_pos = toks
                .iter()
                .position(|t| t.text().eq_ignore_ascii_case("TO"))?;
            let mut dst_ep = ExprParser::new(&toks[to_pos + 1..], &scope);
            let fs_place = dst_ep.parse_place().ok()?;
            let after_fs = to_pos + 1 + dst_ep.pos();
            let fs_name = match fs_place {
                HirPlace::Ident { name, .. } => name,
                _ => return None,
            };
            // Optional `CASTING [TYPE <ty> | LIKE <var>]`
            let cast = if kw_at(&toks, after_fs, "CASTING") {
                if kw_at(&toks, after_fs + 1, "TYPE") && after_fs + 2 < toks.len() {
                    let (cty, _) = parse_type_spec_tokens(&toks, after_fs + 2, &scope);
                    Some(AssignCast::Type(cty))
                } else if kw_at(&toks, after_fs + 1, "LIKE") && after_fs + 2 < toks.len() {
                    let mut lep = ExprParser::new(&toks[after_fs + 2..], &scope);
                    lep.parse_expr().ok().map(|e| AssignCast::Like(Box::new(e)))
                } else {
                    Some(AssignCast::Implicit)
                }
            } else {
                None
            };
            if kw_at(&toks, 1, "COMPONENT")
                && let Some(of_pos) = toks[2..to_pos]
                    .windows(2)
                    .position(|w| {
                        w[0].text().eq_ignore_ascii_case("OF")
                            && w[1].text().eq_ignore_ascii_case("STRUCTURE")
                    })
                    .map(|p| 2 + p)
            {
                let mut comp_ep = ExprParser::new(&toks[2..of_pos], &scope);
                let component = comp_ep.parse_expr().ok()?;
                let mut st_ep = ExprParser::new(&toks[of_pos + 2..to_pos], &scope);
                let structure = st_ep.parse_place().ok()?;
                return Some(HirStmt {
                    kind: HirStmtKind::AssignComponent {
                        component,
                        structure,
                        fs_name,
                    },
                    loc,
                });
            }
            // 2. Dynamic `ASSIGN (<lv_name>) TO <fs>`, `ASSIGN <lo_obj>->(<lv_attr>) TO <fs>`,
            //    `ASSIGN (<lv_cls>)=>(<lv_attr>) TO <fs>`, or `ASSIGN <cls>=>(<lv_attr>) TO <fs>`
            if let Some(dyn_stmt) =
                try_lower_dynamic_assign(&toks[1..to_pos], &fs_name, &loc, &scope)
            {
                return Some(dyn_stmt);
            }
            // 3. Static `ASSIGN <place> TO <fs> [CASTING ...]` or `ASSIGN <place> TO FIELD-SYMBOL(<fs>) [CASTING ...]`
            let mut src_ep = ExprParser::new(&toks[1..to_pos], &scope);
            let target = src_ep.parse_place().ok()?;
            Some(HirStmt {
                kind: HirStmtKind::AssignFieldSymbol {
                    fs_name,
                    target,
                    cast,
                },
                loc,
            })
        }
        K::UnassignStmt => {
            let mut ep = ExprParser::new(&toks[1..], &scope);
            let fs_name = ep.read_fs_name().ok()?;
            Some(HirStmt {
                kind: HirStmtKind::UnassignFieldSymbol { fs_name },
                loc,
            })
        }
        K::AssignmentStmt => {
            // `<place> (= | += | -= | *= | /= | &&= | ?=) <expr>`
            let mut ep = ExprParser::new(&toks, &scope);
            let target = match ep.parse_place() {
                Ok(p) => p,
                Err(e) => {
                    ctx.report_err(loc, e);
                    return None;
                }
            };
            let op_idx = ep.pos();
            let Some(op_tok) = toks.get(op_idx) else {
                ctx.report_err(loc, "missing assignment operator");
                return None;
            };
            let is_cast_assign = op_tok.text() == "?=";
            let op = match op_tok.text() {
                "=" | "?=" => AssignOp::Assign,
                "+=" => AssignOp::AddAssign,
                "-=" => AssignOp::SubAssign,
                "*=" => AssignOp::MulAssign,
                "/=" => AssignOp::DivAssign,
                "&&=" => AssignOp::ConcatAssign,
                other => {
                    ctx.report_err(loc, format!("unsupported assignment operator `{other}`"));
                    return None;
                }
            };
            let mut rhs_ep = ExprParser::new(&toks[op_idx + 1..], &scope);
            let value = match rhs_ep.parse_expr() {
                Ok(v) => v,
                Err(e) => {
                    ctx.report_err(loc, e);
                    return None;
                }
            };
            let value = if is_cast_assign && !matches!(value, HirExpr::Cast { .. }) {
                HirExpr::Cast {
                    type_name: "#".into(),
                    type_spec: None,
                    expr: Box::new(value),
                }
            } else {
                value
            };
            Some(HirStmt {
                kind: HirStmtKind::Assign { target, op, value },
                loc,
            })
        }
        K::CallStmt => {
            let mut ep = ExprParser::new(&toks, &scope);
            let expr = match ep.parse_expr() {
                Ok(e) => e,
                Err(err) => {
                    ctx.report_err(loc, err);
                    return None;
                }
            };
            Some(HirStmt {
                kind: HirStmtKind::Expr(expr),
                loc,
            })
        }
        K::CallMethodStmt => match lower_call_method_stmt(&toks, loc.clone(), &scope) {
            Ok(s) => s,
            Err(err) => {
                ctx.report_err(loc, err);
                None
            }
        },
        K::CreateObjectStmt => lower_create_object_stmt(&toks, loc, &scope),
        K::ClearStmt => {
            let mut ep = ExprParser::new(&toks[1..], &scope);
            let target = ep.parse_place().ok()?;
            let cur = 1 + ep.pos();
            let mut with_val = None;
            let mut byte_mode = false;
            if kw_at(&toks, cur, "WITH") {
                let mut val_end = toks.len();
                for idx in (cur + 1)..toks.len() {
                    if kw_at(&toks, idx, "IN")
                        && (kw_at(&toks, idx + 1, "CHARACTER") || kw_at(&toks, idx + 1, "BYTE"))
                        && kw_at(&toks, idx + 2, "MODE")
                    {
                        byte_mode = kw_at(&toks, idx + 1, "BYTE");
                        val_end = idx;
                        break;
                    }
                }
                let mut wep = ExprParser::new(&toks[cur + 1..val_end], &scope);
                with_val = wep.parse_expr().ok();
            }
            Some(HirStmt {
                kind: HirStmtKind::Clear {
                    target,
                    with_val,
                    byte_mode,
                },
                loc,
            })
        }
        K::RefreshStmt | K::FreeStmt => {
            let mut ep = ExprParser::new(&toks[1..], &scope);
            let target = ep.parse_place().ok()?;
            Some(HirStmt {
                kind: HirStmtKind::Clear {
                    target,
                    with_val: None,
                    byte_mode: false,
                },
                loc,
            })
        }
        K::ReturnStmt => {
            let val = if toks.len() > 1 {
                let mut ep = ExprParser::new(&toks[1..], &scope);
                ep.parse_expr().ok()
            } else {
                None
            };
            Some(HirStmt {
                kind: HirStmtKind::Return(val),
                loc,
            })
        }
        K::ExitStmt => Some(HirStmt {
            kind: HirStmtKind::Exit,
            loc,
        }),
        K::ContinueStmt => Some(HirStmt {
            kind: HirStmtKind::Continue,
            loc,
        }),
        K::CheckStmt => {
            let cond = parse_stmt_cond_slice(stmt, 1, None, ctx)?;
            Some(HirStmt {
                kind: HirStmtKind::Check(cond),
                loc,
            })
        }
        K::AssertStmt => {
            // `ASSERT [ID <group>] [SUBKEY <expr>] [FIELDS <f1> ...] [CONDITION] <expr>.`
            let mut cur = 1;
            if kw_at(&toks, cur, "ID") && cur + 1 < toks.len() {
                cur += 2;
            }
            if kw_at(&toks, cur, "SUBKEY") {
                cur += 1;
                while cur < toks.len()
                    && !kw_at(&toks, cur, "FIELDS")
                    && !kw_at(&toks, cur, "CONDITION")
                {
                    cur += 1;
                }
            }
            if kw_at(&toks, cur, "FIELDS") {
                cur += 1;
                while cur < toks.len() && !kw_at(&toks, cur, "CONDITION") {
                    cur += 1;
                }
            }
            if kw_at(&toks, cur, "CONDITION") {
                cur += 1;
            }
            let cond = parse_stmt_cond_slice(stmt, cur, None, ctx)?;
            Some(HirStmt {
                kind: HirStmtKind::Assert(cond),
                loc,
            })
        }
        K::LogPointStmt => Some(HirStmt {
            kind: HirStmtKind::LogPoint,
            loc,
        }),
        K::WaitStmt => {
            // `WAIT UP TO <n> SECONDS.`
            let mut cur = 1;
            if kw_at(&toks, cur, "UP") {
                cur += 1;
            }
            if kw_at(&toks, cur, "TO") {
                cur += 1;
            }
            let end = toks[cur..]
                .iter()
                .position(|t| t.text().eq_ignore_ascii_case("SECONDS"))
                .map_or(toks.len(), |p| cur + p);
            let secs = if cur < end {
                let mut ep = ExprParser::new(&toks[cur..end], &scope);
                ep.parse_expr()
                    .unwrap_or(HirExpr::Literal(abap_cloud_value::AbapValue::Int4(0)))
            } else {
                HirExpr::Literal(abap_cloud_value::AbapValue::Int4(0))
            };
            Some(HirStmt {
                kind: HirStmtKind::Wait(secs),
                loc,
            })
        }
        K::GetBitStmt => {
            // `GET BIT <pos> OF <xstr> INTO <target>.`
            let of_pos = toks[2..]
                .iter()
                .position(|t| t.text().eq_ignore_ascii_case("OF"))
                .map(|p| 2 + p)?;
            let into_pos = toks[of_pos + 1..]
                .iter()
                .position(|t| t.text().eq_ignore_ascii_case("INTO"))
                .map(|p| of_pos + 1 + p)?;
            let mut pos_ep = ExprParser::new(&toks[2..of_pos], &scope);
            let pos = pos_ep.parse_expr().ok()?;
            let mut src_ep = ExprParser::new(&toks[of_pos + 1..into_pos], &scope);
            let source = src_ep.parse_expr().ok()?;
            let mut dst_ep = ExprParser::new(&toks[into_pos + 1..], &scope);
            let target = dst_ep.parse_place().ok()?;
            Some(HirStmt {
                kind: HirStmtKind::GetBit {
                    pos,
                    source,
                    target,
                },
                loc,
            })
        }
        K::SetBitStmt => {
            // `SET BIT <pos> OF <xstr> [TO <val>].`
            let of_pos = toks[2..]
                .iter()
                .position(|t| t.text().eq_ignore_ascii_case("OF"))
                .map(|p| 2 + p)?;
            let to_pos = toks[of_pos + 1..]
                .iter()
                .position(|t| t.text().eq_ignore_ascii_case("TO"))
                .map(|p| of_pos + 1 + p);
            let mut pos_ep = ExprParser::new(&toks[2..of_pos], &scope);
            let pos = pos_ep.parse_expr().ok()?;
            let target_end = to_pos.unwrap_or(toks.len());
            let mut dst_ep = ExprParser::new(&toks[of_pos + 1..target_end], &scope);
            let target = dst_ep.parse_place().ok()?;
            let value = if let Some(tp) = to_pos {
                let mut vep = ExprParser::new(&toks[tp + 1..], &scope);
                vep.parse_expr().ok()
            } else {
                None
            };
            Some(HirStmt {
                kind: HirStmtKind::SetBit { pos, target, value },
                loc,
            })
        }
        K::MessageStmt => {
            // `MESSAGE <e001(zmsg) | ID id TYPE ty NUMBER num> [WITH v1..v4] [INTO <target>].`
            // Also handles `MESSAGE <text_expr> TYPE <ty> [INTO <target>].`
            let is_t100_form = kw_at(&toks, 1, "ID")
                || (toks
                    .get(1)
                    .is_some_and(|t| matches!(t.kind(), K::Word | K::Ident | K::Keyword))
                    && !kw_at(&toks, 2, "TYPE"));
            let mut ep = ExprParser::new(&toks, &scope);
            let spec = if is_t100_form && let Ok(sp) = ep.parse_raise_message_spec() {
                sp
            } else {
                // Fallback: `MESSAGE <text> TYPE <ty> [INTO <target>]`
                let mut tep = ExprParser::new(&toks[1..], &scope);
                let txt_e = tep.parse_expr().ok()?;
                let mut cur = 1 + tep.pos();
                let ty_e = if kw_at(&toks, cur, "TYPE") {
                    cur += 1;
                    let mut tyep = ExprParser::new(&toks[cur..], &scope);
                    let t = tyep.parse_expr().unwrap_or_else(|_| {
                        HirExpr::Literal(abap_cloud_value::AbapValue::Str(std::rc::Rc::from("I")))
                    });
                    cur += tyep.pos();
                    t
                } else {
                    HirExpr::Literal(abap_cloud_value::AbapValue::Str(std::rc::Rc::from("I")))
                };
                ep.set_pos(cur);
                RaiseMessageSpec::Explicit {
                    msg_id: Box::new(HirExpr::Literal(abap_cloud_value::AbapValue::Str(
                        std::rc::Rc::from(""),
                    ))),
                    msg_ty: Box::new(ty_e),
                    msg_no: Box::new(HirExpr::Literal(abap_cloud_value::AbapValue::Str(
                        std::rc::Rc::from("000"),
                    ))),
                    with_args: vec![txt_e],
                }
            };
            let after_spec = ep.pos();
            let into_target = if kw_at(&toks, after_spec, "INTO") {
                let mut iep = ExprParser::new(&toks[after_spec + 1..], &scope);
                iep.parse_place().ok()
            } else {
                None
            };
            Some(HirStmt {
                kind: HirStmtKind::Message {
                    spec: Box::new(spec),
                    into_target,
                },
                loc,
            })
        }
        K::RetryStmt => Some(HirStmt {
            kind: HirStmtKind::Retry,
            loc,
        }),
        K::ResumeStmt => Some(HirStmt {
            kind: HirStmtKind::Resume,
            loc,
        }),
        K::RaiseEventStmt => lower_raise_event_stmt(&toks, loc, &scope),
        K::SetHandlerStmt => lower_set_handler_stmt(&toks, loc, &scope),
        K::GetTimeStampStmt => lower_get_time_stamp_stmt(&toks, loc, &scope),
        K::ConvertStmt => lower_convert_stmt(&toks, loc, &scope),
        K::ShiftStmt => lower_shift_stmt(&toks, loc, &scope),
        K::TranslateStmt => lower_translate_stmt(&toks, loc, &scope),
        K::FindStmt => lower_find_stmt(&toks, loc, &scope),
        K::RaiseExceptionStmt => {
            // `RAISE [RESUMABLE] [EXCEPTION | SHORTDUMP] TYPE <cx> [MESSAGE ... | USING MESSAGE] [EXPORTING ...]`
            // OR `RAISE [RESUMABLE] [EXCEPTION | SHORTDUMP] NEW <cx>( ... )` / `<lo_cx>`
            let mut cur = 1; // skip `RAISE`
            let mut is_resumable = false;
            let mut is_shortdump = false;
            loop {
                if kw_at(&toks, cur, "RESUMABLE") {
                    is_resumable = true;
                    cur += 1;
                } else if kw_at(&toks, cur, "EXCEPTION") {
                    cur += 1;
                } else if kw_at(&toks, cur, "SHORTDUMP") {
                    is_shortdump = true;
                    cur += 1;
                } else {
                    break;
                }
            }
            if kw_at(&toks, cur, "TYPE") && cur + 1 < toks.len() {
                let (cname, next_c) = read_qualified_name(&toks, cur + 1);
                let mut aep = ExprParser::new(&toks[next_c..], &scope);
                let (args, message) = aep
                    .parse_exception_args_and_message()
                    .unwrap_or_else(|_| (Vec::new(), None));
                Some(HirStmt {
                    kind: HirStmtKind::RaiseException {
                        class_name: Some(cname.to_ascii_uppercase()),
                        args,
                        instance: None,
                        is_resumable,
                        is_shortdump,
                        message: message.map(Box::new),
                    },
                    loc,
                })
            } else {
                let mut ep = ExprParser::new(&toks[cur..], &scope);
                let expr = ep.parse_expr().ok()?;
                let mut rest_ep = ExprParser::new(&toks[cur + ep.pos()..], &scope);
                let (_, message) = rest_ep
                    .parse_exception_args_and_message()
                    .unwrap_or_else(|_| (Vec::new(), None));
                Some(HirStmt {
                    kind: HirStmtKind::RaiseException {
                        class_name: None,
                        args: Vec::new(),
                        instance: Some(expr),
                        is_resumable,
                        is_shortdump,
                        message: message.map(Box::new),
                    },
                    loc,
                })
            }
        }
        K::AppendStmt => lower_append_stmt(&toks, loc, &scope),
        K::InsertInternalStmt => lower_insert_stmt(&toks, loc, &scope),
        K::ReadTableStmt => lower_read_table_stmt(&toks, loc, &scope),
        K::ModifyInternalStmt => lower_modify_table_stmt(&toks, loc, &scope),
        K::DeleteInternalStmt => lower_delete_table_stmt(&toks, loc, &scope),
        K::SortStmt => lower_sort_stmt(&toks, loc, &scope),
        K::CollectStmt => lower_collect_stmt(&toks, loc, &scope),
        K::SplitStmt => lower_split_stmt(&toks, loc, &scope),
        K::ConcatenateStmt => lower_concatenate_stmt(&toks, loc, &scope),
        K::CondenseStmt => {
            let no_gaps = toks.windows(2).any(|w| {
                w[0].text().eq_ignore_ascii_case("NO-GAPS")
                    || (w[0].text().eq_ignore_ascii_case("NO")
                        && w.get(1).is_some_and(|x| x.text() == "-"))
            }) || toks
                .iter()
                .any(|t| t.text().eq_ignore_ascii_case("NO-GAPS"));
            let mut ep = ExprParser::new(&toks[1..], &scope);
            let target = ep.parse_place().ok()?;
            Some(HirStmt {
                kind: HirStmtKind::Condense { target, no_gaps },
                loc,
            })
        }
        K::ReplaceStmt => lower_replace_stmt(&toks, loc, &scope),
        K::SelectStmt => match lower_abap_select(&toks, &scope, Vec::new(), false) {
            Ok(sel) => Some(HirStmt {
                kind: HirStmtKind::Select(Box::new(sel)),
                loc,
            }),
            Err(err) => {
                ctx.report_err(loc, err);
                None
            }
        },
        K::WithStmt => match lower_abap_with_select(&toks, &scope, Vec::new(), false) {
            Ok(sel) => Some(HirStmt {
                kind: HirStmtKind::Select(Box::new(sel)),
                loc,
            }),
            Err(err) => {
                ctx.report_err(loc, err);
                None
            }
        },
        K::OpenCursorStmt => match lower_open_cursor(&toks, &scope) {
            Ok((cursor, sel)) => Some(HirStmt {
                kind: HirStmtKind::OpenCursor {
                    cursor,
                    select: Box::new(sel),
                },
                loc,
            }),
            Err(err) => {
                ctx.report_err(loc, err);
                None
            }
        },
        K::FetchCursorStmt => match lower_fetch_cursor(&toks, &scope) {
            Ok((cursor, target, package_size)) => Some(HirStmt {
                kind: HirStmtKind::FetchNextCursor {
                    cursor,
                    target,
                    package_size,
                },
                loc,
            }),
            Err(err) => {
                ctx.report_err(loc, err);
                None
            }
        },
        K::CloseCursorStmt => match lower_close_cursor(&toks, &scope) {
            Ok(cursor) => Some(HirStmt {
                kind: HirStmtKind::CloseCursor { cursor },
                loc,
            }),
            Err(err) => {
                ctx.report_err(loc, err);
                None
            }
        },
        K::InsertDatabaseStmt | K::ModifyDatabaseStmt | K::UpdateDatabaseStmt => {
            match lower_abap_db_dml(stmt.kind(), &toks, &scope) {
                Ok(dml) => Some(HirStmt {
                    kind: HirStmtKind::DbDml(Box::new(dml)),
                    loc,
                }),
                Err(err) => {
                    ctx.report_err(loc, err);
                    None
                }
            }
        }
        K::DeleteDatabaseStmt => {
            // Disambiguate `DELETE <itab> FROM <lv_idx>` (internal table range delete without `TO`)
            // from `DELETE <dbtab> FROM [TABLE] @<wa_or_itab>` (DB DML):
            let looks_like_itab_range = toks.len() >= 4
                && !kw_at(&toks, 1, "FROM")
                && !toks
                    .iter()
                    .any(|t| t.text() == "@" || t.text().eq_ignore_ascii_case("TABLE"))
                && !ctx
                    .global_types
                    .contains_key(&toks[1].text().to_ascii_uppercase())
                && !toks[1].text().starts_with('/');
            if looks_like_itab_range
                && let Some(itab_del) = lower_delete_table_stmt(&toks, loc.clone(), &scope)
            {
                return Some(itab_del);
            }
            match lower_abap_db_dml(stmt.kind(), &toks, &scope) {
                Ok(dml) => Some(HirStmt {
                    kind: HirStmtKind::DbDml(Box::new(dml)),
                    loc,
                }),
                Err(err) => {
                    ctx.report_err(loc, err);
                    None
                }
            }
        }
        K::ModifyEntitiesStmt => match lower_modify_entities(&toks, &scope) {
            Ok(eml) => Some(HirStmt {
                kind: HirStmtKind::EmlModify(Box::new(eml)),
                loc,
            }),
            Err(err) => {
                ctx.report_err(loc, err);
                None
            }
        },
        K::ReadEntitiesStmt => match lower_read_entities(&toks, &scope) {
            Ok(eml) => Some(HirStmt {
                kind: HirStmtKind::EmlRead(Box::new(eml)),
                loc,
            }),
            Err(err) => {
                ctx.report_err(loc, err);
                None
            }
        },
        K::CommitEntitiesStmt => match lower_commit_entities(&toks, &scope) {
            Ok(eml) => Some(HirStmt {
                kind: HirStmtKind::EmlCommit(Box::new(eml)),
                loc,
            }),
            Err(err) => {
                ctx.report_err(loc, err);
                None
            }
        },
        K::RollbackEntitiesStmt => Some(HirStmt {
            kind: HirStmtKind::EmlRollback,
            loc,
        }),
        K::SetLocksStmt => match lower_set_locks(&toks, &scope) {
            Ok(eml) => Some(HirStmt {
                kind: HirStmtKind::EmlSetLocks(Box::new(eml)),
                loc,
            }),
            Err(err) => {
                ctx.report_err(loc, err);
                None
            }
        },
        K::GetPermissionsStmt => match lower_get_permissions(&toks, &scope) {
            Ok(eml) => Some(HirStmt {
                kind: HirStmtKind::EmlGetPermissions(Box::new(eml)),
                loc,
            }),
            Err(err) => {
                ctx.report_err(loc, err);
                None
            }
        },
        K::RaiseEntityEventStmt => lower_raise_entity_event_stmt(&toks, loc, &scope),
        K::CreateDataStmt => lower_create_data_stmt(&toks, loc, &scope),
        K::GetReferenceStmt => lower_get_reference_stmt(&toks, loc, &scope),
        K::CallTransformationStmt => lower_call_transformation_stmt(&toks, loc, &scope),
        K::CommitWorkStmt => Some(HirStmt {
            kind: HirStmtKind::CommitWork,
            loc,
        }),
        K::RollbackWorkStmt => Some(HirStmt {
            kind: HirStmtKind::RollbackWork,
            loc,
        }),
        K::BreakPointStmt | K::BreakStmt => Some(HirStmt {
            kind: HirStmtKind::BreakPoint,
            loc,
        }),
        // Statements already flagged by Gatekeeper (`WriteStmt`, `MoveStmt`, etc.) skip silently here
        K::WriteStmt
        | K::UlineStmt
        | K::SkipStmt
        | K::FormatStmt
        | K::NewLineStmt
        | K::NewPageStmt
        | K::ReportStmt
        | K::ProgramStmt
        | K::FormStmt
        | K::FormDefinitionStmt
        | K::EndFormStmt
        | K::PerformStmt
        | K::TablesStmt
        | K::NodesStmt
        | K::ParametersStmt
        | K::SelectOptionsStmt
        | K::SelectionScreenStmt
        | K::CallScreenStmt
        | K::CallSelectionScreenStmt
        | K::CallTransactionStmt
        | K::SetScreenStmt
        | K::SetPfStatusStmt
        | K::SetTitlebarStmt
        | K::MoveStmt
        | K::MoveCorrespondingStmt
        | K::ComputeStmt
        | K::AddStmt
        | K::SubtractStmt
        | K::MultiplyStmt
        | K::DivideStmt
        | K::ExecSqlStmt
        | K::EndExecStmt
        | K::DefineStmt
        | K::EndOfDefinitionStmt
        | K::MacroCallStmt
        | K::CallFunctionStmt
        | K::SubmitStmt
        | K::LeaveStmt
        | K::OpenDatasetStmt
        | K::ReadDatasetStmt
        | K::TransferStmt
        | K::CloseDatasetStmt
        | K::DeleteDatasetStmt
        | K::ExportStmt
        | K::ImportStmt
        | K::FieldGroupsStmt
        | K::ExtractStmt
        | K::OnChangeOfStmt
        | K::EndOnStmt
        | K::RangesStmt
        | K::SearchStmt
        | K::OverlayStmt
        | K::GenerateSubroutinePoolStmt
        | K::InsertReportStmt
        | K::ReadReportStmt
        | K::SystemCallStmt => None,
        other => {
            // Check if statement is an unknown standalone call/assignment or unsupported statement
            if stmt.has_error() {
                ctx.report_err(
                    loc,
                    format!("unrecognized or malformed ABAP Cloud statement (`{other:?}`)"),
                );
            }
            None
        }
    }
}

fn resolve_like_type(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    mut cur: usize,
    scope: &TypeScope<'_>,
    locals: &[HirLocalDecl],
) -> Option<AbapType> {
    let lookup_var = |name: &str| -> Option<AbapType> {
        let up = name.to_ascii_uppercase();
        if let Some((base, field)) = up.split_once('-') {
            if base == "SY" || base == "SYST" {
                return Some(match field {
                    "DATUM" => AbapType::Date,
                    "UZEIT" => AbapType::Time,
                    "MANDT" => AbapType::Char(3),
                    "UNAME" => AbapType::Char(12),
                    "LANGU" => AbapType::Char(1),
                    _ => AbapType::Int4,
                });
            }
            if let Some(AbapType::Struct(st)) = locals
                .iter()
                .rev()
                .find(|l| l.name.eq_ignore_ascii_case(base))
                .map(|l| &l.ty)
            {
                return st.field_type(field).cloned();
            }
        }
        locals
            .iter()
            .rev()
            .find(|l| l.name.eq_ignore_ascii_case(&up))
            .map(|l| l.ty.clone())
            .or_else(|| scope.resolve_named(&up))
    };

    if kw_at(toks, cur, "LINE") && kw_at(toks, cur + 1, "OF") {
        let (vname, _) = read_component_ident(toks, cur + 2);
        return match lookup_var(&vname)? {
            AbapType::Table(tt) => Some(tt.row_type.clone()),
            other => Some(other),
        };
    }
    if kw_at(toks, cur, "REF") && kw_at(toks, cur + 1, "TO") {
        let (vname, _) = read_component_ident(toks, cur + 2);
        return Some(AbapType::DataRef(Box::new(lookup_var(&vname)?)));
    }
    let tab_kind = if kw_at(toks, cur, "STANDARD") && kw_at(toks, cur + 1, "TABLE") {
        cur += 2;
        Some(abap_cloud_value::TableKind::Standard)
    } else if kw_at(toks, cur, "SORTED") && kw_at(toks, cur + 1, "TABLE") {
        cur += 2;
        Some(abap_cloud_value::TableKind::Sorted)
    } else if kw_at(toks, cur, "HASHED") && kw_at(toks, cur + 1, "TABLE") {
        cur += 2;
        Some(abap_cloud_value::TableKind::Hashed)
    } else if kw_at(toks, cur, "TABLE") && kw_at(toks, cur + 1, "OF") {
        cur += 1;
        Some(abap_cloud_value::TableKind::Standard)
    } else {
        None
    };
    if let Some(kind) = tab_kind {
        if kw_at(toks, cur, "OF") {
            cur += 1;
        }
        let (vname, _) = read_component_ident(toks, cur);
        let row_type = lookup_var(&vname)?;
        let is_hashed = matches!(kind, abap_cloud_value::TableKind::Hashed);
        return Some(AbapType::Table(std::rc::Rc::new(
            abap_cloud_value::TableType {
                kind,
                row_type,
                key_fields: Vec::new(),
                unique: is_hashed,
                secondary_keys: Vec::new(),
            },
        )));
    }
    let (vname, _) = read_component_ident(toks, cur);
    lookup_var(&vname)
}

fn lower_append_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `APPEND INITIAL LINE TO lt_tab [ASSIGNING <fs> | REFERENCE INTO <dref>]`
    // OR `APPEND <expr> TO lt_tab [ASSIGNING <fs> | REFERENCE INTO <dref>]`
    let to_pos = toks
        .iter()
        .position(|t| t.text().eq_ignore_ascii_case("TO"))?;
    let is_initial_line = kw_at(toks, 1, "INITIAL") && kw_at(toks, 2, "LINE");
    let value = if is_initial_line {
        None
    } else {
        let start = if kw_at(toks, 1, "LINES") && kw_at(toks, 2, "OF") {
            3
        } else {
            1
        };
        let mut ep = ExprParser::new(&toks[start..to_pos], scope);
        Some(ep.parse_expr().ok()?)
    };
    let mut tep = ExprParser::new(&toks[to_pos + 1..], scope);
    let table = tep.parse_place().ok()?;
    let mut cur = to_pos + 1 + tep.pos();
    let mut assigning_fs = None;
    let mut reference_into = None;
    while cur < toks.len() {
        if kw_at(toks, cur, "ASSIGNING") {
            cur += 1;
            let mut fep = ExprParser::new(&toks[cur..], scope);
            if let Ok(HirPlace::Ident { name, .. }) = fep.parse_place() {
                assigning_fs = Some(name);
                cur += fep.pos();
            } else {
                break;
            }
        } else if kw_at(toks, cur, "REFERENCE") && kw_at(toks, cur + 1, "INTO") {
            cur += 2;
            let mut rep = ExprParser::new(&toks[cur..], scope);
            if let Ok(place) = rep.parse_place() {
                reference_into = Some(place);
                cur += rep.pos();
            } else {
                break;
            }
        } else {
            cur += 1;
        }
    }
    Some(HirStmt {
        kind: HirStmtKind::Append {
            value,
            table,
            assigning_fs,
            reference_into,
        },
        loc,
    })
}

fn lower_insert_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `INSERT INITIAL LINE INTO [TABLE] <itab> [INDEX <idx>] [ASSIGNING <fs> | REFERENCE INTO <dref>]`
    // `INSERT LINES OF <src> [FROM i] [TO j] INTO [TABLE] <dst> [INDEX <idx>]`
    // `INSERT <expr> INTO [TABLE] <table_place> [INDEX <idx>] [ASSIGNING <fs> | REFERENCE INTO <dref>]`
    let into_pos = find_top_level_kw(toks, 1, "INTO")?;
    let source = if kw_at(toks, 1, "INITIAL") && kw_at(toks, 2, "LINE") {
        InsertSource::InitialLine
    } else if kw_at(toks, 1, "LINES") && kw_at(toks, 2, "OF") {
        let mut s_cur = 3;
        let mut sep = ExprParser::new(&toks[s_cur..into_pos], scope);
        let src = sep.parse_expr().ok()?;
        s_cur += sep.pos();
        let mut from_idx = None;
        let mut to_idx = None;
        while s_cur < into_pos {
            if kw_at(toks, s_cur, "FROM") {
                s_cur += 1;
                let mut fep = ExprParser::new(&toks[s_cur..into_pos], scope);
                if let Ok(fe) = fep.parse_expr() {
                    from_idx = Some(fe);
                    s_cur += fep.pos();
                } else {
                    break;
                }
            } else if kw_at(toks, s_cur, "TO") {
                s_cur += 1;
                let mut tep = ExprParser::new(&toks[s_cur..into_pos], scope);
                if let Ok(te) = tep.parse_expr() {
                    to_idx = Some(te);
                    s_cur += tep.pos();
                } else {
                    break;
                }
            } else {
                s_cur += 1;
            }
        }
        InsertSource::LinesOf {
            source: Box::new(src),
            from_idx: from_idx.map(Box::new),
            to_idx: to_idx.map(Box::new),
        }
    } else {
        let mut vep = ExprParser::new(&toks[1..into_pos], scope);
        InsertSource::Row(vep.parse_expr().ok()?)
    };

    let mut cur = into_pos + 1;
    if kw_at(toks, cur, "TABLE") {
        cur += 1;
    }
    let mut tep = ExprParser::new(&toks[cur..], scope);
    let table = tep.parse_place().ok()?;
    cur += tep.pos();

    let mut index = None;
    let mut assigning_fs = None;
    let mut reference_into = None;
    while cur < toks.len() {
        if kw_at(toks, cur, "INDEX") {
            cur += 1;
            let mut iep = ExprParser::new(&toks[cur..], scope);
            if let Ok(ie) = iep.parse_expr() {
                index = Some(ie);
                cur += iep.pos();
            } else {
                break;
            }
        } else if kw_at(toks, cur, "ASSIGNING") {
            cur += 1;
            let mut fep = ExprParser::new(&toks[cur..], scope);
            if let Ok(HirPlace::Ident { name, .. }) = fep.parse_place() {
                assigning_fs = Some(name);
                cur += fep.pos();
            } else {
                break;
            }
        } else if kw_at(toks, cur, "REFERENCE") && kw_at(toks, cur + 1, "INTO") {
            cur += 2;
            let mut rep = ExprParser::new(&toks[cur..], scope);
            if let Ok(place) = rep.parse_place() {
                reference_into = Some(place);
                cur += rep.pos();
            } else {
                break;
            }
        } else {
            cur += 1;
        }
    }
    Some(HirStmt {
        kind: HirStmtKind::InsertTable {
            source,
            table,
            index,
            assigning_fs,
            reference_into,
        },
        loc,
    })
}

fn lower_collect_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `COLLECT <wa> INTO <itab> [ASSIGNING <fs> | REFERENCE INTO <dref>]`
    let into_pos = find_top_level_kw(toks, 1, "INTO")?;
    let mut vep = ExprParser::new(&toks[1..into_pos], scope);
    let value = vep.parse_expr().ok()?;
    let mut cur = into_pos + 1;
    let mut tep = ExprParser::new(&toks[cur..], scope);
    let table = tep.parse_place().ok()?;
    cur += tep.pos();
    let mut assigning_fs = None;
    let mut reference_into = None;
    while cur < toks.len() {
        if kw_at(toks, cur, "ASSIGNING") {
            cur += 1;
            let mut fep = ExprParser::new(&toks[cur..], scope);
            if let Ok(HirPlace::Ident { name, .. }) = fep.parse_place() {
                assigning_fs = Some(name);
                cur += fep.pos();
            } else {
                break;
            }
        } else if kw_at(toks, cur, "REFERENCE") && kw_at(toks, cur + 1, "INTO") {
            cur += 2;
            let mut rep = ExprParser::new(&toks[cur..], scope);
            if let Ok(place) = rep.parse_place() {
                reference_into = Some(place);
                cur += rep.pos();
            } else {
                break;
            }
        } else {
            cur += 1;
        }
    }
    Some(HirStmt {
        kind: HirStmtKind::Collect {
            value,
            table,
            assigning_fs,
            reference_into,
        },
        loc,
    })
}

fn find_top_level_kw(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    start: usize,
    kw: &str,
) -> Option<usize> {
    let mut p = 0i32;
    let mut b = 0i32;
    for (i, t) in toks.iter().enumerate().skip(start) {
        match t.kind() {
            K::LParen => p += 1,
            K::RParen => p = (p - 1).max(0),
            K::LBracket => b += 1,
            K::RBracket => b = (b - 1).max(0),
            _ if p == 0 && b == 0 && t.text().eq_ignore_ascii_case(kw) => return Some(i),
            _ => {}
        }
    }
    None
}

fn lower_read_table_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `READ TABLE <table> (INDEX <idx> | WITH [TABLE] KEY [<k> COMPONENTS] k1 = v1 ...) [USING KEY <k>] (INTO <place> | ASSIGNING <fs> | REFERENCE INTO <place> | TRANSPORTING NO FIELDS)`
    let mut ep = ExprParser::new(&toks[2..], scope);
    let table = ep.parse_expr().ok()?;
    let mut cur = 2 + ep.pos();

    let mut lookup = TableLookup::Index {
        index: Box::new(HirExpr::Literal(abap_cloud_value::AbapValue::Int4(1))),
        using_key: None,
    };
    let mut using_key: Option<String> = None;
    let mut target = ReadTarget::TransportingNoFields;

    while cur < toks.len() {
        if kw_at(toks, cur, "USING") && kw_at(toks, cur + 1, "KEY") && cur + 2 < toks.len() {
            using_key = Some(toks[cur + 2].text().to_ascii_uppercase());
            cur += 3;
        } else if kw_at(toks, cur, "INDEX") {
            cur += 1;
            let mut iep = ExprParser::new(&toks[cur..], scope);
            let idx_e = iep.parse_expr().ok()?;
            cur += iep.pos();
            lookup = TableLookup::Index {
                index: Box::new(idx_e),
                using_key: None,
            };
        } else if kw_at(toks, cur, "WITH") {
            cur += 1;
            if kw_at(toks, cur, "TABLE") {
                cur += 1;
            }
            if kw_at(toks, cur, "KEY") {
                cur += 1;
            }
            // Optional secondary key specifier: `WITH [TABLE] KEY <sec_key> COMPONENTS f1 = v1 ...`
            if cur + 1 < toks.len()
                && toks[cur + 1].text() != "="
                && kw_at(toks, cur + 1, "COMPONENTS")
            {
                using_key = Some(toks[cur].text().to_ascii_uppercase());
                cur += 2;
            }
            let mut keys = Vec::new();
            while cur < toks.len()
                && !kw_at(toks, cur, "INTO")
                && !kw_at(toks, cur, "ASSIGNING")
                && !kw_at(toks, cur, "REFERENCE")
                && !kw_at(toks, cur, "TRANSPORTING")
                && !kw_at(toks, cur, "BINARY")
                && !kw_at(toks, cur, "USING")
            {
                let fname = toks[cur].text().to_ascii_uppercase();
                if toks.get(cur + 1).is_some_and(|t| t.text() == "=") {
                    cur += 2;
                    let mut kep = ExprParser::new(&toks[cur..], scope);
                    let kv = kep.parse_expr().ok()?;
                    cur += kep.pos();
                    keys.push((fname, kv));
                } else {
                    cur += 1;
                }
            }
            lookup = TableLookup::Keys {
                keys,
                using_key: None,
            };
        } else if kw_at(toks, cur, "REFERENCE") && kw_at(toks, cur + 1, "INTO") {
            cur += 2;
            let mut pep = ExprParser::new(&toks[cur..], scope);
            let place = pep.parse_place().ok()?;
            let inline_decl = matches!(
                &place,
                HirPlace::Ident {
                    inline_decl: true,
                    ..
                }
            );
            cur += pep.pos();
            target = ReadTarget::ReferenceInto { place, inline_decl };
        } else if kw_at(toks, cur, "INTO") {
            cur += 1;
            let mut pep = ExprParser::new(&toks[cur..], scope);
            let place = pep.parse_place().ok()?;
            let inline_decl = matches!(
                &place,
                HirPlace::Ident {
                    inline_decl: true,
                    ..
                }
            );
            cur += pep.pos();
            target = ReadTarget::Into { place, inline_decl };
        } else if kw_at(toks, cur, "ASSIGNING") {
            cur += 1;
            let mut pep = ExprParser::new(&toks[cur..], scope);
            if let Ok(HirPlace::Ident { name, .. }) = pep.parse_place() {
                target = ReadTarget::Assigning { fs_name: name };
                cur += pep.pos();
            } else {
                break;
            }
        } else if kw_at(toks, cur, "TRANSPORTING")
            && kw_at(toks, cur + 1, "NO")
            && kw_at(toks, cur + 2, "FIELDS")
        {
            target = ReadTarget::TransportingNoFields;
            cur += 3;
        } else {
            cur += 1;
        }
    }

    match &mut lookup {
        TableLookup::Index { using_key: uk, .. } | TableLookup::Keys { using_key: uk, .. } => {
            *uk = using_key;
        }
    }

    Some(HirStmt {
        kind: HirStmtKind::ReadTable {
            table,
            lookup,
            target,
        },
        loc,
    })
}

fn lower_modify_table_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `MODIFY [TABLE] <itab> FROM <wa> [INDEX <idx>] [TRANSPORTING f1 f2 ...] [WHERE <cond>]`
    let mut cur = 1;
    let is_table_key = kw_at(toks, cur, "TABLE");
    if is_table_key {
        cur += 1;
    }
    let mut tep = ExprParser::new(&toks[cur..], scope);
    let table = tep.parse_place().ok()?;
    cur += tep.pos();

    let mut value = None;
    let mut index = None;
    let mut transporting = Vec::new();
    let mut where_cond = None;
    while cur < toks.len() {
        if kw_at(toks, cur, "FROM") {
            cur += 1;
            let mut vep = ExprParser::new(&toks[cur..], scope);
            value = vep.parse_expr().ok();
            cur += vep.pos();
        } else if kw_at(toks, cur, "INDEX") {
            cur += 1;
            let mut iep = ExprParser::new(&toks[cur..], scope);
            index = iep.parse_expr().ok();
            cur += iep.pos();
        } else if kw_at(toks, cur, "TRANSPORTING") {
            cur += 1;
            if kw_at(toks, cur, "ALL") && kw_at(toks, cur + 1, "FIELDS") {
                cur += 2;
            } else {
                while cur < toks.len()
                    && !kw_at(toks, cur, "WHERE")
                    && !kw_at(toks, cur, "INDEX")
                    && !kw_at(toks, cur, "FROM")
                    && !kw_at(toks, cur, "USING")
                {
                    let fname = toks[cur].text().to_ascii_uppercase();
                    if fname != "," {
                        transporting.push(fname);
                    }
                    cur += 1;
                }
            }
        } else if kw_at(toks, cur, "WHERE") {
            cur += 1;
            let where_end = find_top_level_kw(toks, cur, "TRANSPORTING").unwrap_or(toks.len());
            let mut wep = ExprParser::new(&toks[cur..where_end], scope);
            where_cond = wep.parse_cond().ok();
            cur = where_end;
        } else {
            cur += 1;
        }
    }
    Some(HirStmt {
        kind: HirStmtKind::ModifyTable {
            table,
            index,
            value: value?,
            transporting,
            where_cond,
            is_table_key,
        },
        loc,
    })
}

fn lower_delete_table_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `DELETE [ADJACENT] DUPLICATES FROM <itab> [USING KEY <k>] [COMPARING ALL FIELDS | f1 f2 ...] [USING KEY <k>]`
    let is_adj =
        kw_at(toks, 1, "ADJACENT") && kw_at(toks, 2, "DUPLICATES") && kw_at(toks, 3, "FROM");
    let is_non_adj = kw_at(toks, 1, "DUPLICATES") && kw_at(toks, 2, "FROM");
    if is_adj || is_non_adj {
        let start = if is_adj { 4 } else { 3 };
        let mut tep = ExprParser::new(&toks[start..], scope);
        let table = tep.parse_place().ok()?;
        let mut cur = start + tep.pos();
        let mut using_key = None;
        let mut fields = Vec::new();
        let mut all_fields = false;
        while cur < toks.len() {
            if kw_at(toks, cur, "USING") && kw_at(toks, cur + 1, "KEY") && cur + 2 < toks.len() {
                using_key = Some(toks[cur + 2].text().to_ascii_uppercase());
                cur += 3;
            } else if kw_at(toks, cur, "COMPARING") {
                cur += 1;
                if kw_at(toks, cur, "ALL") && kw_at(toks, cur + 1, "FIELDS") {
                    all_fields = true;
                    cur += 2;
                } else {
                    while cur < toks.len() && !kw_at(toks, cur, "USING") {
                        fields.push(toks[cur].text().to_ascii_uppercase());
                        cur += 1;
                    }
                }
            } else {
                cur += 1;
            }
        }
        let selector = if is_adj {
            DeleteSelector::AdjacentDuplicates {
                fields,
                all_fields,
                using_key,
            }
        } else {
            DeleteSelector::Duplicates {
                fields,
                all_fields,
                using_key,
            }
        };
        return Some(HirStmt {
            kind: HirStmtKind::DeleteTable { table, selector },
            loc,
        });
    }

    // `DELETE [TABLE] <itab> [USING KEY <k>] (INDEX <idx> | FROM <f> [TO <t>] | WHERE <cond> | WITH TABLE KEY [<k> COMPONENTS] f1 = v1 ...) [USING KEY <k>]`
    let mut cur = 1;
    if kw_at(toks, cur, "TABLE") {
        cur += 1;
    }
    let mut tep = ExprParser::new(&toks[cur..], scope);
    let table = tep.parse_place().ok()?;
    cur += tep.pos();

    let mut using_key = None;
    if kw_at(toks, cur, "USING") && kw_at(toks, cur + 1, "KEY") && cur + 2 < toks.len() {
        using_key = Some(toks[cur + 2].text().to_ascii_uppercase());
        cur += 3;
    }

    if kw_at(toks, cur, "INDEX") {
        cur += 1;
        let mut iep = ExprParser::new(&toks[cur..], scope);
        let idx = iep.parse_expr().ok()?;
        cur += iep.pos();
        if kw_at(toks, cur, "USING") && kw_at(toks, cur + 1, "KEY") && cur + 2 < toks.len() {
            using_key = Some(toks[cur + 2].text().to_ascii_uppercase());
        }
        return Some(HirStmt {
            kind: HirStmtKind::DeleteTable {
                table,
                selector: DeleteSelector::Index {
                    index: idx,
                    using_key,
                },
            },
            loc,
        });
    }
    if kw_at(toks, cur, "WITH") {
        cur += 1;
        if kw_at(toks, cur, "TABLE") {
            cur += 1;
        }
        if kw_at(toks, cur, "KEY") {
            cur += 1;
        }
        if cur + 1 < toks.len() && toks[cur + 1].text() != "=" && kw_at(toks, cur + 1, "COMPONENTS")
        {
            using_key = Some(toks[cur].text().to_ascii_uppercase());
            cur += 2;
        }
        let mut keys = Vec::new();
        while cur < toks.len() && !kw_at(toks, cur, "USING") {
            let fname = toks[cur].text().to_ascii_uppercase();
            if toks.get(cur + 1).is_some_and(|t| t.text() == "=") {
                cur += 2;
                let mut kep = ExprParser::new(&toks[cur..], scope);
                let kv = kep.parse_expr().ok()?;
                cur += kep.pos();
                keys.push((fname, kv));
            } else {
                cur += 1;
            }
        }
        if kw_at(toks, cur, "USING") && kw_at(toks, cur + 1, "KEY") && cur + 2 < toks.len() {
            using_key = Some(toks[cur + 2].text().to_ascii_uppercase());
        }
        return Some(HirStmt {
            kind: HirStmtKind::DeleteTable {
                table,
                selector: DeleteSelector::TableKey { keys, using_key },
            },
            loc,
        });
    }
    if kw_at(toks, cur, "WHERE") {
        let where_end = find_top_level_kw(toks, cur + 1, "USING").unwrap_or(toks.len());
        let mut wep = ExprParser::new(&toks[cur + 1..where_end], scope);
        let cond = wep.parse_cond().ok()?;
        if where_end + 2 < toks.len()
            && kw_at(toks, where_end, "USING")
            && kw_at(toks, where_end + 1, "KEY")
        {
            using_key = Some(toks[where_end + 2].text().to_ascii_uppercase());
        }
        return Some(HirStmt {
            kind: HirStmtKind::DeleteTable {
                table,
                selector: DeleteSelector::Where { cond, using_key },
            },
            loc,
        });
    }
    if kw_at(toks, cur, "FROM") || kw_at(toks, cur, "TO") {
        let mut from = None;
        let mut to = None;
        while cur < toks.len() {
            if kw_at(toks, cur, "FROM") {
                cur += 1;
                let mut fep = ExprParser::new(&toks[cur..], scope);
                let fe = fep.parse_expr().ok()?;
                from = Some(fe);
                cur += fep.pos();
            } else if kw_at(toks, cur, "TO") {
                cur += 1;
                let mut tep = ExprParser::new(&toks[cur..], scope);
                let te = tep.parse_expr().ok()?;
                to = Some(te);
                cur += tep.pos();
            } else if kw_at(toks, cur, "USING")
                && kw_at(toks, cur + 1, "KEY")
                && cur + 2 < toks.len()
            {
                using_key = Some(toks[cur + 2].text().to_ascii_uppercase());
                cur += 3;
            } else {
                break;
            }
        }
        return Some(HirStmt {
            kind: HirStmtKind::DeleteTable {
                table,
                selector: DeleteSelector::Range {
                    from,
                    to,
                    using_key,
                },
            },
            loc,
        });
    }
    None
}

fn lower_sort_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `SORT <itab> [ASCENDING|DESCENDING] [BY f1 [ASCENDING|DESCENDING] f2 ...]`
    let mut tep = ExprParser::new(&toks[1..], scope);
    let table = tep.parse_place().ok()?;
    let mut cur = 1 + tep.pos();
    let mut default_descending = false;
    if kw_at(toks, cur, "DESCENDING") {
        default_descending = true;
        cur += 1;
    } else if kw_at(toks, cur, "ASCENDING") {
        cur += 1;
    }
    if kw_at(toks, cur, "AS") && kw_at(toks, cur + 1, "TEXT") {
        cur += 2;
    }

    let mut specs = Vec::new();
    if kw_at(toks, cur, "BY") {
        cur += 1;
        while cur < toks.len() {
            if kw_at(toks, cur, "AS") && kw_at(toks, cur + 1, "TEXT") {
                cur += 2;
                continue;
            }
            let fname = toks[cur].text().to_ascii_uppercase();
            cur += 1;
            let mut desc = default_descending;
            if kw_at(toks, cur, "DESCENDING") {
                desc = true;
                cur += 1;
            } else if kw_at(toks, cur, "ASCENDING") {
                desc = false;
                cur += 1;
            }
            specs.push((Some(fname), desc));
        }
    }

    Some(HirStmt {
        kind: HirStmtKind::SortTable {
            table,
            specs,
            default_descending,
        },
        loc,
    })
}

fn lower_split_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `SPLIT <src> AT <sep> INTO TABLE <itab>` OR `SPLIT <src> AT <sep> INTO <v1> <v2> ...`
    let at_pos = toks
        .iter()
        .position(|t| t.text().eq_ignore_ascii_case("AT"))?;
    let into_pos = toks
        .iter()
        .position(|t| t.text().eq_ignore_ascii_case("INTO"))?;
    let mut sep_src = ExprParser::new(&toks[1..at_pos], scope);
    let source = sep_src.parse_expr().ok()?;
    let mut sep_ep = ExprParser::new(&toks[at_pos + 1..into_pos], scope);
    let sep = sep_ep.parse_expr().ok()?;

    let mut cur = into_pos + 1;
    if kw_at(toks, cur, "TABLE") {
        let mut tep = ExprParser::new(&toks[cur + 1..], scope);
        let into_table = Some(tep.parse_place().ok()?);
        return Some(HirStmt {
            kind: HirStmtKind::Split {
                source,
                sep,
                into_table,
                into_vars: Vec::new(),
            },
            loc,
        });
    }

    let mut into_vars = Vec::new();
    while cur < toks.len() && !kw_at(toks, cur, "IN") {
        let mut pep = ExprParser::new(&toks[cur..], scope);
        if let Ok(p) = pep.parse_place() {
            into_vars.push(p);
            cur += pep.pos();
        } else {
            break;
        }
    }
    Some(HirStmt {
        kind: HirStmtKind::Split {
            source,
            sep,
            into_table: None,
            into_vars,
        },
        loc,
    })
}

fn lower_concatenate_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    let into_pos = toks
        .iter()
        .position(|t| t.text().eq_ignore_ascii_case("INTO"))?;
    let mut parts = Vec::new();
    let mut cur = 1;
    while cur < into_pos {
        let mut ep = ExprParser::new(&toks[cur..into_pos], scope);
        let e = ep.parse_expr().ok()?;
        parts.push(e);
        cur += ep.pos();
    }
    let mut tep = ExprParser::new(&toks[into_pos + 1..], scope);
    let target = tep.parse_place().ok()?;
    cur = into_pos + 1 + tep.pos();
    let mut sep = None;
    if kw_at(toks, cur, "SEPARATED") && kw_at(toks, cur + 1, "BY") {
        let mut sep_ep = ExprParser::new(&toks[cur + 2..], scope);
        sep = sep_ep.parse_expr().ok();
    }
    Some(HirStmt {
        kind: HirStmtKind::Concatenate { parts, target, sep },
        loc,
    })
}

fn lower_replace_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `REPLACE [FIRST|ALL OCCURRENCES OF] [PCRE|REGEX|SUBSTRING] <pat> IN [TABLE] <target> WITH <repl>
    //   [IGNORING CASE | RESPECTING CASE] [REPLACEMENT COUNT <c>] [REPLACEMENT OFFSET <o>] [REPLACEMENT LENGTH <l>] [REPLACEMENT LINE <ln>]`
    let mut cur = 1;
    let mut all = false;
    let mut is_regex = false;
    if kw_at(toks, cur, "ALL") {
        all = true;
        cur += 1;
        if kw_at(toks, cur, "OCCURRENCES") {
            cur += 1;
        }
        if kw_at(toks, cur, "OF") {
            cur += 1;
        }
    } else if kw_at(toks, cur, "FIRST") {
        cur += 1;
        if kw_at(toks, cur, "OCCURRENCE") {
            cur += 1;
        }
        if kw_at(toks, cur, "OF") {
            cur += 1;
        }
    }
    if kw_at(toks, cur, "PCRE") || kw_at(toks, cur, "REGEX") {
        is_regex = true;
        cur += 1;
    } else if kw_at(toks, cur, "SUBSTRING") {
        cur += 1;
    }

    let in_pos = find_top_level_kw(toks, cur, "IN")?;
    let with_pos = find_top_level_kw(toks, in_pos + 1, "WITH")?;

    let mut pep = ExprParser::new(&toks[cur..in_pos], scope);
    let pattern = pep.parse_expr().ok()?;

    let mut t_start = in_pos + 1;
    let in_table = if kw_at(toks, t_start, "TABLE") {
        t_start += 1;
        true
    } else {
        false
    };
    let mut tep = ExprParser::new(&toks[t_start..with_pos], scope);
    let target = tep.parse_place().ok()?;

    let repl_start = with_pos + 1;
    let repl_end = (repl_start..toks.len())
        .find(|&p| {
            kw_at(toks, p, "IGNORING")
                || kw_at(toks, p, "RESPECTING")
                || kw_at(toks, p, "REPLACEMENT")
        })
        .unwrap_or(toks.len());
    let mut wep = ExprParser::new(&toks[repl_start..repl_end], scope);
    let with = wep.parse_expr().ok()?;

    let mut ignoring_case = false;
    let mut replacement_count = None;
    let mut replacement_offset = None;
    let mut replacement_length = None;
    let mut replacement_line = None;
    let mut opt_cur = repl_end;
    while opt_cur < toks.len() {
        if kw_at(toks, opt_cur, "IGNORING") && kw_at(toks, opt_cur + 1, "CASE") {
            ignoring_case = true;
            opt_cur += 2;
        } else if kw_at(toks, opt_cur, "RESPECTING") && kw_at(toks, opt_cur + 1, "CASE") {
            ignoring_case = false;
            opt_cur += 2;
        } else if kw_at(toks, opt_cur, "REPLACEMENT") && opt_cur + 1 < toks.len() {
            let sub = toks[opt_cur + 1].text().to_ascii_uppercase();
            opt_cur += 2;
            let mut oep = ExprParser::new(&toks[opt_cur..], scope);
            if let Ok(p) = oep.parse_place() {
                match sub.as_str() {
                    "COUNT" => replacement_count = Some(p),
                    "OFFSET" => replacement_offset = Some(p),
                    "LENGTH" => replacement_length = Some(p),
                    "LINE" => replacement_line = Some(p),
                    _ => {}
                }
                opt_cur += oep.pos();
            }
        } else {
            opt_cur += 1;
        }
    }

    Some(HirStmt {
        kind: HirStmtKind::ReplaceIn {
            pattern,
            with,
            target,
            all,
            is_regex,
            ignoring_case,
            in_table,
            replacement_count,
            replacement_offset,
            replacement_length,
            replacement_line,
        },
        loc,
    })
}

fn lower_create_data_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `CREATE DATA <target> [TYPE HANDLE <rtti_expr> | TYPE <type_spec>]`
    if toks.len() < 3 {
        return None;
    }
    let mut tep = ExprParser::new(&toks[2..], scope);
    let target = tep.parse_place().ok()?;
    let mut cur = 2 + tep.pos();
    let mut type_spec = None;
    let mut handle = None;
    if kw_at(toks, cur, "TYPE") {
        cur += 1;
        if kw_at(toks, cur, "HANDLE") {
            cur += 1;
            let mut hep = ExprParser::new(&toks[cur..], scope);
            handle = hep.parse_expr().ok();
        } else {
            let (mut ty, next_i) = parse_type_spec_tokens(toks, cur, scope);
            if ty == AbapType::Any && next_i > cur && !kw_at(toks, cur, "DATA") {
                let (raw_n, _) = read_component_ident(toks, cur);
                ty = AbapType::NamedDataType(raw_n.to_ascii_uppercase());
            }
            type_spec = Some(ty);
        }
    }
    Some(HirStmt {
        kind: HirStmtKind::CreateData {
            target,
            type_spec,
            handle,
        },
        loc,
    })
}

fn lower_get_reference_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `GET REFERENCE OF <src> INTO <dst>`
    let into_pos = toks
        .iter()
        .position(|t| t.text().eq_ignore_ascii_case("INTO"))?;
    if into_pos <= 3 {
        return None;
    }
    let mut sep = ExprParser::new(&toks[3..into_pos], scope);
    let src_expr = sep.parse_expr().ok()?;
    let mut dep = ExprParser::new(&toks[into_pos + 1..], scope);
    let dst_place = dep.parse_place().ok()?;
    Some(HirStmt {
        kind: HirStmtKind::Assign {
            target: dst_place,
            op: AssignOp::Assign,
            value: HirExpr::ConstructorRef {
                type_spec: None,
                type_name: None,
                expr: Box::new(src_expr),
            },
        },
        loc,
    })
}

fn lower_call_transformation_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `CALL TRANSFORMATION <name> [OPTIONS (k = expr)+] [SOURCE (JSON|XML) expr | (k = expr)+] [RESULT (JSON|XML) target | (k = target)+]`
    if toks.len() < 3 {
        return None;
    }
    let trafo_name = toks[2].text().to_ascii_uppercase();
    let mut cur = 3;
    let mut options = Vec::new();
    let mut source_raw = None;
    let mut sources = Vec::new();
    let mut result_is_json = true;
    let mut result_raw = None;
    let mut results = Vec::new();

    let is_section_kw = |idx: usize| -> bool {
        kw_at(toks, idx, "OPTIONS")
            || kw_at(toks, idx, "SOURCE")
            || kw_at(toks, idx, "RESULT")
            || kw_at(toks, idx, "PARAMETERS")
            || kw_at(toks, idx, "OBJECTS")
    };

    while cur < toks.len() {
        if kw_at(toks, cur, "OPTIONS") {
            cur += 1;
            while cur + 2 < toks.len() && !is_section_kw(cur) && toks[cur + 1].text() == "=" {
                let k = toks[cur].text().to_ascii_uppercase();
                cur += 2;
                let end = (cur..toks.len())
                    .find(|&p| {
                        is_section_kw(p)
                            || (p > cur && toks.get(p + 1).is_some_and(|t| t.text() == "="))
                    })
                    .unwrap_or(toks.len());
                let mut ep = ExprParser::new(&toks[cur..end], scope);
                if let Ok(v) = ep.parse_expr() {
                    options.push((k, v));
                }
                cur = end;
            }
            continue;
        }
        if kw_at(toks, cur, "SOURCE") {
            cur += 1;
            if kw_at(toks, cur, "JSON") || kw_at(toks, cur, "XML") {
                cur += 1;
                let end = (cur..toks.len())
                    .find(|&p| is_section_kw(p))
                    .unwrap_or(toks.len());
                let mut ep = ExprParser::new(&toks[cur..end], scope);
                source_raw = ep.parse_expr().ok();
                cur = end;
            } else {
                while cur + 2 < toks.len() && !is_section_kw(cur) && toks[cur + 1].text() == "=" {
                    let k = toks[cur].text().to_string();
                    cur += 2;
                    let end = (cur..toks.len())
                        .find(|&p| {
                            is_section_kw(p)
                                || (p > cur && toks.get(p + 1).is_some_and(|t| t.text() == "="))
                        })
                        .unwrap_or(toks.len());
                    let mut ep = ExprParser::new(&toks[cur..end], scope);
                    if let Ok(v) = ep.parse_expr() {
                        sources.push((k, v));
                    }
                    cur = end;
                }
            }
            continue;
        }
        if kw_at(toks, cur, "RESULT") {
            cur += 1;
            if kw_at(toks, cur, "JSON") || kw_at(toks, cur, "XML") {
                result_is_json = kw_at(toks, cur, "JSON");
                cur += 1;
                let end = (cur..toks.len())
                    .find(|&p| is_section_kw(p))
                    .unwrap_or(toks.len());
                let mut ep = ExprParser::new(&toks[cur..end], scope);
                result_raw = ep.parse_place().ok();
                cur = end;
            } else {
                while cur + 2 < toks.len() && !is_section_kw(cur) && toks[cur + 1].text() == "=" {
                    let k = toks[cur].text().to_string();
                    cur += 2;
                    let end = (cur..toks.len())
                        .find(|&p| {
                            is_section_kw(p)
                                || (p > cur && toks.get(p + 1).is_some_and(|t| t.text() == "="))
                        })
                        .unwrap_or(toks.len());
                    let mut ep = ExprParser::new(&toks[cur..end], scope);
                    if let Ok(p) = ep.parse_place() {
                        results.push((k, p));
                    }
                    cur = end;
                }
            }
            continue;
        }
        cur += 1;
    }

    Some(HirStmt {
        kind: HirStmtKind::CallTransformation {
            name: trafo_name,
            options,
            source_raw,
            sources,
            result_is_json,
            result_raw,
            results,
        },
        loc,
    })
}

fn lower_raise_event_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `RAISE EVENT <evt | zif_x~evt> [EXPORTING p1 = v1 ...]`
    if toks.len() < 3 {
        return None;
    }
    let (raw_evt, mut cur) = read_qualified_name(toks, 2);
    let event_name = raw_evt.to_ascii_uppercase();
    if kw_at(toks, cur, "EXPORTING") {
        cur += 1;
    }
    let mut ep = ExprParser::new(&toks[cur..], scope);
    let args = ep.parse_call_args_until_rparen().unwrap_or_default();
    Some(HirStmt {
        kind: HirStmtKind::RaiseEvent { event_name, args },
        loc,
    })
}

fn lower_raise_entity_event_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `RAISE ENTITY EVENT <Entity>~<Event> FROM <lt_events>.`
    if toks.len() < 5 {
        return None;
    }
    let (qual, mut cur) = read_qualified_name(toks, 3);
    let qual_up = qual.to_ascii_uppercase();
    let (entity, event) = qual_up
        .split_once('~')
        .map_or((qual_up.clone(), String::new()), |(e, ev)| {
            (e.to_string(), ev.to_string())
        });
    if kw_at(toks, cur, "FROM") {
        cur += 1;
    }
    let mut ep = ExprParser::new(&toks[cur..], scope);
    let from_expr = ep.parse_expr().ok()?;
    Some(HirStmt {
        kind: HirStmtKind::RaiseEntityEvent {
            entity,
            event,
            from_expr,
        },
        loc,
    })
}

fn lower_set_handler_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `SET HANDLER <h1 [h2 ...]> [FOR <sender> | FOR ALL INSTANCES] [ACTIVATION <flag>]`
    let mut cur = 2; // skip `SET HANDLER`
    let mut handlers: Vec<(crate::model::CallReceiver, String)> = Vec::new();
    while cur < toks.len() && !kw_at(toks, cur, "FOR") && !kw_at(toks, cur, "ACTIVATION") {
        if cur + 2 < toks.len()
            && toks[cur + 1].kind() == K::Selector
            && matches!(toks[cur + 1].text(), "->" | "=>")
        {
            let lhs = toks[cur].text().to_ascii_uppercase();
            let sel = toks[cur + 1].text();
            let (raw_meth, next_c) = read_qualified_name(toks, cur + 2);
            let meth = raw_meth.to_ascii_uppercase();
            let recv = if sel == "=>" {
                crate::model::CallReceiver::Static(lhs)
            } else {
                crate::model::CallReceiver::Expr(Box::new(HirExpr::Var(lhs)))
            };
            handlers.push((recv, meth));
            cur = next_c;
        } else {
            let (raw_meth, next_c) = read_qualified_name(toks, cur);
            let meth = raw_meth.to_ascii_uppercase();
            handlers.push((crate::model::CallReceiver::ImplicitMe, meth));
            cur = next_c.max(cur + 1);
        }
    }

    let mut target = None;
    let mut all_instances = false;
    let mut activation = None;
    while cur < toks.len() {
        if kw_at(toks, cur, "FOR") {
            cur += 1;
            if kw_at(toks, cur, "ALL") && kw_at(toks, cur + 1, "INSTANCES") {
                all_instances = true;
                cur += 2;
            } else {
                let end = toks[cur..]
                    .iter()
                    .position(|t| t.text().eq_ignore_ascii_case("ACTIVATION"))
                    .map_or(toks.len(), |p| cur + p);
                let mut ep = ExprParser::new(&toks[cur..end], scope);
                target = ep.parse_expr().ok();
                cur = end;
            }
        } else if kw_at(toks, cur, "ACTIVATION") {
            cur += 1;
            let mut ep = ExprParser::new(&toks[cur..], scope);
            activation = ep.parse_expr().ok();
            cur = toks.len();
        } else {
            cur += 1;
        }
    }

    Some(HirStmt {
        kind: HirStmtKind::SetHandler {
            handlers,
            target,
            all_instances,
            activation,
        },
        loc,
    })
}

fn lower_get_time_stamp_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `GET TIME STAMP FIELD <target>`
    let fpos = toks
        .iter()
        .position(|t| t.text().eq_ignore_ascii_case("FIELD"))?;
    let mut ep = ExprParser::new(&toks[fpos + 1..], scope);
    let target = ep.parse_place().ok()?;
    Some(HirStmt {
        kind: HirStmtKind::GetTimeStamp { target },
        loc,
    })
}

fn lower_convert_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // 1. `CONVERT TIME STAMP <ts> TIME ZONE <tz> INTO [DATE <d>] [TIME <t>]`
    if kw_at(toks, 1, "TIME") && kw_at(toks, 2, "STAMP") {
        let tz_pos = toks[3..]
            .windows(2)
            .position(|w| {
                w[0].text().eq_ignore_ascii_case("TIME") && w[1].text().eq_ignore_ascii_case("ZONE")
            })
            .map(|p| 3 + p)?;
        let into_pos = toks[tz_pos + 2..]
            .iter()
            .position(|t| t.text().eq_ignore_ascii_case("INTO"))
            .map(|p| tz_pos + 2 + p)?;
        let mut ts_ep = ExprParser::new(&toks[3..tz_pos], scope);
        let timestamp = ts_ep.parse_expr().ok()?;
        let mut tz_ep = ExprParser::new(&toks[tz_pos + 2..into_pos], scope);
        let time_zone = tz_ep.parse_expr().ok()?;
        let mut into_date = None;
        let mut into_time = None;
        let mut cur = into_pos + 1;
        while cur < toks.len() {
            if kw_at(toks, cur, "DATE") {
                cur += 1;
                let mut pep = ExprParser::new(&toks[cur..], scope);
                if let Ok(p) = pep.parse_place() {
                    into_date = Some(p);
                    cur += pep.pos();
                } else {
                    break;
                }
            } else if kw_at(toks, cur, "TIME") {
                cur += 1;
                let mut pep = ExprParser::new(&toks[cur..], scope);
                if let Ok(p) = pep.parse_place() {
                    into_time = Some(p);
                    cur += pep.pos();
                } else {
                    break;
                }
            } else {
                cur += 1;
            }
        }
        return Some(HirStmt {
            kind: HirStmtKind::ConvertTimeStamp {
                timestamp,
                time_zone,
                into_date,
                into_time,
            },
            loc,
        });
    }

    // 2. `CONVERT DATE <d> [TIME <t>] INTO TIME STAMP <ts> TIME ZONE <tz>`
    if kw_at(toks, 1, "DATE") {
        let into_pos = toks[2..]
            .iter()
            .position(|t| t.text().eq_ignore_ascii_case("INTO"))
            .map(|p| 2 + p)?;
        let time_pos = toks[2..into_pos]
            .iter()
            .position(|t| t.text().eq_ignore_ascii_case("TIME"))
            .map(|p| 2 + p);
        let date_end = time_pos.unwrap_or(into_pos);
        let mut d_ep = ExprParser::new(&toks[2..date_end], scope);
        let date = d_ep.parse_expr().ok()?;
        let time = time_pos.and_then(|tp| {
            let mut t_ep = ExprParser::new(&toks[tp + 1..into_pos], scope);
            t_ep.parse_expr().ok()
        });
        let mut cur = into_pos + 1;
        if kw_at(toks, cur, "TIME") && kw_at(toks, cur + 1, "STAMP") {
            cur += 2;
        }
        let tz_pos = toks[cur..]
            .windows(2)
            .position(|w| {
                w[0].text().eq_ignore_ascii_case("TIME") && w[1].text().eq_ignore_ascii_case("ZONE")
            })
            .map(|p| cur + p)?;
        let mut ts_ep = ExprParser::new(&toks[cur..tz_pos], scope);
        let into_timestamp = ts_ep.parse_place().ok()?;
        let mut tz_ep = ExprParser::new(&toks[tz_pos + 2..], scope);
        let time_zone = tz_ep.parse_expr().ok()?;
        return Some(HirStmt {
            kind: HirStmtKind::ConvertDateToTimeStamp {
                date,
                time,
                into_timestamp,
                time_zone,
            },
            loc,
        });
    }
    None
}

fn lower_shift_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `SHIFT <target> [BY <n> PLACES] [LEFT|RIGHT] [CIRCULAR] [DELETING LEADING|TRAILING <pat>] [UP TO <pat>]`
    let mut ep = ExprParser::new(&toks[1..], scope);
    let target = ep.parse_place().ok()?;
    let mut cur = 1 + ep.pos();
    let mut places = None;
    let mut right = false;
    let mut circular = false;
    let mut deleting_leading = None;
    let mut deleting_trailing = None;
    let mut up_to = None;

    while cur < toks.len() {
        if kw_at(toks, cur, "BY") {
            cur += 1;
            let mut pep = ExprParser::new(&toks[cur..], scope);
            if let Ok(e) = pep.parse_expr() {
                places = Some(e);
                cur += pep.pos();
            }
            if kw_at(toks, cur, "PLACES") {
                cur += 1;
            }
        } else if kw_at(toks, cur, "RIGHT") {
            right = true;
            cur += 1;
        } else if kw_at(toks, cur, "LEFT") {
            right = false;
            cur += 1;
        } else if kw_at(toks, cur, "CIRCULAR") {
            circular = true;
            cur += 1;
        } else if kw_at(toks, cur, "LEFT") && kw_at(toks, cur + 1, "DELETING") {
            cur += 1;
        } else if kw_at(toks, cur, "DELETING") {
            cur += 1;
            let trailing = kw_at(toks, cur, "TRAILING");
            if kw_at(toks, cur, "LEADING") || trailing {
                cur += 1;
            }
            let mut pep = ExprParser::new(&toks[cur..], scope);
            if let Ok(e) = pep.parse_expr() {
                if trailing {
                    deleting_trailing = Some(e);
                } else {
                    deleting_leading = Some(e);
                }
                cur += pep.pos();
            } else {
                break;
            }
        } else if kw_at(toks, cur, "UP") && kw_at(toks, cur + 1, "TO") {
            cur += 2;
            let mut pep = ExprParser::new(&toks[cur..], scope);
            if let Ok(e) = pep.parse_expr() {
                up_to = Some(e);
                cur += pep.pos();
            } else {
                break;
            }
        } else {
            cur += 1;
        }
    }

    Some(HirStmt {
        kind: HirStmtKind::Shift {
            target,
            places,
            right,
            circular,
            deleting_leading,
            deleting_trailing,
            up_to,
        },
        loc,
    })
}

fn lower_translate_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `TRANSLATE <target> TO UPPER|LOWER CASE.`
    let mut ep = ExprParser::new(&toks[1..], scope);
    let target = ep.parse_place().ok()?;
    let to_upper = toks.iter().any(|t| t.text().eq_ignore_ascii_case("UPPER"));
    Some(HirStmt {
        kind: HirStmtKind::Translate { target, to_upper },
        loc,
    })
}

fn lower_find_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `FIND [FIRST OCCURRENCE OF | ALL OCCURRENCES OF] [PCRE | REGEX | SUBSTRING] <pat> IN [TABLE] <src>
    //   [IGNORING CASE | RESPECTING CASE] [RESULTS <lt_matches>] [SUBMATCHES <v1> <v2> ...]
    //   [MATCH LINE <ln>] [MATCH OFFSET <o>] [MATCH LENGTH <l>] [MATCH COUNT <c>]`
    let mut cur = 1;
    let mut all_occurrences = false;
    let mut is_regex = false;
    if kw_at(toks, cur, "ALL") {
        all_occurrences = true;
        cur += 1;
        if kw_at(toks, cur, "OCCURRENCES") {
            cur += 1;
        }
        if kw_at(toks, cur, "OF") {
            cur += 1;
        }
    } else if kw_at(toks, cur, "FIRST") {
        cur += 1;
        if kw_at(toks, cur, "OCCURRENCE") {
            cur += 1;
        }
        if kw_at(toks, cur, "OF") {
            cur += 1;
        }
    }
    if kw_at(toks, cur, "PCRE") || kw_at(toks, cur, "REGEX") {
        is_regex = true;
        cur += 1;
    } else if kw_at(toks, cur, "SUBSTRING") {
        cur += 1;
    }

    let in_pos = find_top_level_kw(toks, cur, "IN")?;
    let mut pat_ep = ExprParser::new(&toks[cur..in_pos], scope);
    let pattern = pat_ep.parse_expr().ok()?;

    cur = in_pos + 1;
    let in_table = if kw_at(toks, cur, "TABLE") {
        cur += 1;
        true
    } else {
        false
    };
    let src_end = (cur..toks.len())
        .find(|&p| {
            kw_at(toks, p, "IGNORING")
                || kw_at(toks, p, "RESPECTING")
                || kw_at(toks, p, "MATCH")
                || kw_at(toks, p, "RESULTS")
                || kw_at(toks, p, "SUBMATCHES")
        })
        .unwrap_or(toks.len());
    let mut src_ep = ExprParser::new(&toks[cur..src_end], scope);
    let source = src_ep.parse_expr().ok()?;

    let mut ignoring_case = false;
    let mut results = None;
    let mut submatches = Vec::new();
    let mut match_line = None;
    let mut match_offset = None;
    let mut match_length = None;
    let mut match_count = None;
    cur = src_end;
    while cur < toks.len() {
        if kw_at(toks, cur, "IGNORING") && kw_at(toks, cur + 1, "CASE") {
            ignoring_case = true;
            cur += 2;
        } else if kw_at(toks, cur, "RESPECTING") && kw_at(toks, cur + 1, "CASE") {
            ignoring_case = false;
            cur += 2;
        } else if kw_at(toks, cur, "RESULTS") {
            cur += 1;
            let mut pep = ExprParser::new(&toks[cur..], scope);
            if let Ok(p) = pep.parse_place() {
                results = Some(p);
                cur += pep.pos();
            }
        } else if kw_at(toks, cur, "SUBMATCHES") {
            cur += 1;
            while cur < toks.len()
                && !kw_at(toks, cur, "IGNORING")
                && !kw_at(toks, cur, "RESPECTING")
                && !kw_at(toks, cur, "MATCH")
                && !kw_at(toks, cur, "RESULTS")
            {
                let mut pep = ExprParser::new(&toks[cur..], scope);
                if let Ok(p) = pep.parse_place() {
                    submatches.push(p);
                    cur += pep.pos();
                } else {
                    break;
                }
            }
        } else if kw_at(toks, cur, "MATCH") && cur + 1 < toks.len() {
            let sub = toks[cur + 1].text().to_ascii_uppercase();
            cur += 2;
            let mut pep = ExprParser::new(&toks[cur..], scope);
            if let Ok(p) = pep.parse_place() {
                match sub.as_str() {
                    "LINE" => match_line = Some(p),
                    "OFFSET" => match_offset = Some(p),
                    "LENGTH" => match_length = Some(p),
                    "COUNT" => match_count = Some(p),
                    _ => {}
                }
                cur += pep.pos();
            }
        } else {
            cur += 1;
        }
    }

    Some(HirStmt {
        kind: HirStmtKind::Find {
            all_occurrences,
            is_regex,
            ignoring_case,
            in_table,
            pattern,
            source,
            results,
            submatches,
            match_line,
            match_offset,
            match_length,
            match_count,
        },
        loc,
    })
}

fn find_matching_rparen(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    lparen_idx: usize,
) -> Option<usize> {
    if toks.get(lparen_idx).map(|t| t.kind()) != Some(K::LParen) {
        return None;
    }
    let mut depth = 0i32;
    for (i, t) in toks.iter().enumerate().skip(lparen_idx) {
        match t.kind() {
            K::LParen => depth += 1,
            K::RParen => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn try_lower_dynamic_assign(
    src_toks: &[abap_cloud_syntax::abap::SyntaxToken],
    fs_name: &str,
    loc: &SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    if src_toks.is_empty() {
        return None;
    }
    // Form 1: `ASSIGN (<lv_name>) TO <fs>`
    if src_toks[0].kind() == K::LParen
        && let Some(rp) = find_matching_rparen(src_toks, 0)
    {
        if rp + 1 == src_toks.len() {
            let mut ep = ExprParser::new(&src_toks[1..rp], scope);
            let name_expr = ep.parse_expr().ok()?;
            return Some(HirStmt {
                kind: HirStmtKind::AssignDynamic {
                    receiver: None,
                    is_static: false,
                    name_expr,
                    fs_name: fs_name.to_string(),
                },
                loc: loc.clone(),
            });
        }
        // Form 2: `ASSIGN (<lv_cls>)=>(<lv_attr>) TO <fs>` or `ASSIGN (<lv_cls>)=>attr TO <fs>`
        if src_toks
            .get(rp + 1)
            .is_some_and(|t| t.kind() == K::Selector && t.text() == "=>")
        {
            let mut cep = ExprParser::new(&src_toks[1..rp], scope);
            let cls_expr = cep.parse_expr().ok()?;
            let rhs = &src_toks[rp + 2..];
            let name_expr = if rhs.first().is_some_and(|t| t.kind() == K::LParen)
                && let Some(r2) = find_matching_rparen(rhs, 0)
            {
                let mut aep = ExprParser::new(&rhs[1..r2], scope);
                aep.parse_expr().ok()?
            } else {
                let tok = rhs.first()?;
                HirExpr::Literal(abap_cloud_value::AbapValue::Str(std::rc::Rc::from(
                    tok.text().to_ascii_uppercase(),
                )))
            };
            return Some(HirStmt {
                kind: HirStmtKind::AssignDynamic {
                    receiver: Some(cls_expr),
                    is_static: true,
                    name_expr,
                    fs_name: fs_name.to_string(),
                },
                loc: loc.clone(),
            });
        }
    }

    // Form 3: `ASSIGN <lo_obj>->(<lv_attr>) TO <fs>` or `ASSIGN <cls>=>(<lv_attr>) TO <fs>`
    let mut p = 0i32;
    let mut b = 0i32;
    for (i, t) in src_toks.iter().enumerate() {
        match t.kind() {
            K::LParen => p += 1,
            K::RParen => p = (p - 1).max(0),
            K::LBracket => b += 1,
            K::RBracket => b = (b - 1).max(0),
            K::Selector
                if p == 0
                    && b == 0
                    && (t.text() == "->" || t.text() == "=>")
                    && src_toks.get(i + 1).is_some_and(|n| n.kind() == K::LParen) =>
            {
                let rp = find_matching_rparen(src_toks, i + 1)?;
                let mut aep = ExprParser::new(&src_toks[i + 2..rp], scope);
                let name_expr = aep.parse_expr().ok()?;
                if t.text() == "=>" {
                    let (cname, _) = read_qualified_name(src_toks, 0);
                    return Some(HirStmt {
                        kind: HirStmtKind::AssignDynamic {
                            receiver: Some(HirExpr::Literal(abap_cloud_value::AbapValue::Str(
                                std::rc::Rc::from(cname.to_ascii_uppercase()),
                            ))),
                            is_static: true,
                            name_expr,
                            fs_name: fs_name.to_string(),
                        },
                        loc: loc.clone(),
                    });
                }
                let mut rep = ExprParser::new(&src_toks[..i], scope);
                let recv_expr = rep.parse_expr().ok()?;
                return Some(HirStmt {
                    kind: HirStmtKind::AssignDynamic {
                        receiver: Some(recv_expr),
                        is_static: false,
                        name_expr,
                        fs_name: fs_name.to_string(),
                    },
                    loc: loc.clone(),
                });
            }
            _ => {}
        }
    }
    None
}

fn parse_dynamic_call_clauses(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    mut cur: usize,
    scope: &TypeScope<'_>,
) -> (Vec<HirCallArg>, Option<HirExpr>, Option<HirExpr>) {
    let mut args = Vec::new();
    let mut param_table = None;
    let mut exception_table = None;

    if toks.get(cur).is_some_and(|t| t.kind() == K::LParen) {
        let mut ep = ExprParser::new(&toks[cur..], scope);
        if let Ok(a) = ep.parse_call_parens() {
            args.extend(a);
            cur += ep.pos();
        }
    }

    let mut writeback_section = false;
    while cur < toks.len() {
        if kw_at(toks, cur, "PARAMETER-TABLE") {
            cur += 1;
            let mut ep = ExprParser::new(&toks[cur..], scope);
            if let Ok(pe) = ep.parse_expr() {
                param_table = Some(pe);
                cur += ep.pos();
            } else {
                break;
            }
        } else if kw_at(toks, cur, "EXCEPTION-TABLE") {
            cur += 1;
            let mut ep = ExprParser::new(&toks[cur..], scope);
            if let Ok(ee) = ep.parse_expr() {
                exception_table = Some(ee);
                cur += ep.pos();
            } else {
                break;
            }
        } else if kw_at(toks, cur, "EXPORTING") {
            writeback_section = false;
            cur += 1;
        } else if kw_at(toks, cur, "IMPORTING")
            || kw_at(toks, cur, "CHANGING")
            || kw_at(toks, cur, "RECEIVING")
        {
            writeback_section = true;
            cur += 1;
        } else if kw_at(toks, cur, "EXCEPTIONS") {
            break;
        } else if toks.get(cur + 1).is_some_and(|t| t.text() == "=") {
            let pname = toks[cur].text().to_ascii_uppercase();
            cur += 2;
            let mut ep = ExprParser::new(&toks[cur..], scope);
            if writeback_section {
                if let Ok(place) = ep.parse_place() {
                    args.push(HirCallArg {
                        name: Some(pname),
                        expr: HirExpr::Literal(abap_cloud_value::AbapValue::Int4(0)),
                        target_place: Some(place),
                    });
                    cur += ep.pos();
                } else {
                    break;
                }
            } else if let Ok(val) = ep.parse_expr() {
                args.push(HirCallArg {
                    name: Some(pname),
                    expr: val,
                    target_place: None,
                });
                cur += ep.pos();
            } else {
                break;
            }
        } else {
            cur += 1;
        }
    }
    (args, param_table, exception_table)
}

fn lower_call_method_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Result<Option<HirStmt>, String> {
    let Some(body) = toks.get(2..) else {
        return Ok(None);
    };
    if body.is_empty() {
        return Ok(None);
    }

    // Detect dynamic target OR PARAMETER-TABLE / EXCEPTION-TABLE OR non-parenthesized EXPORTING/IMPORTING/CHANGING/RECEIVING
    let has_dyn_table = body.iter().any(|t| {
        t.text().eq_ignore_ascii_case("PARAMETER-TABLE")
            || t.text().eq_ignore_ascii_case("EXCEPTION-TABLE")
    });
    let starts_with_paren = body[0].kind() == K::LParen;
    let has_sel_paren = body.windows(2).any(|w| {
        w[0].kind() == K::Selector
            && (w[0].text() == "->" || w[0].text() == "=>")
            && w[1].kind() == K::LParen
    });
    let has_kw_section = body.iter().enumerate().any(|(i, t)| {
        i > 0
            && (t.text().eq_ignore_ascii_case("EXPORTING")
                || t.text().eq_ignore_ascii_case("IMPORTING")
                || t.text().eq_ignore_ascii_case("CHANGING")
                || t.text().eq_ignore_ascii_case("RECEIVING"))
    }) && !body.iter().any(|t| t.kind() == K::LParen);

    if !has_dyn_table && !starts_with_paren && !has_sel_paren && !has_kw_section {
        let mut ep = ExprParser::new(body, scope);
        let expr = ep.parse_expr()?;
        return Ok(Some(HirStmt {
            kind: HirStmtKind::Expr(expr),
            loc,
        }));
    }

    // Parse dynamic target:
    // 1. `(cls_expr)=>(meth_expr)` or `(cls_expr)=>meth` or `(obj_expr)->(meth_expr)` or `(meth_expr)`
    let (target, next_cur) = if body[0].kind() == K::LParen
        && let Some(rp) = find_matching_rparen(body, 0)
    {
        let mut ep = ExprParser::new(&body[1..rp], scope);
        let first_expr = ep.parse_expr()?;
        let after = rp + 1;
        if body
            .get(after)
            .is_some_and(|t| t.kind() == K::Selector && t.text() == "=>")
        {
            let Some((meth, after_m)) = parse_dyn_name_at(body, after + 1, scope) else {
                return Ok(None);
            };
            (
                DynamicCallTarget::Static {
                    class_name: DynamicName::Dynamic(first_expr),
                    method: meth,
                },
                after_m,
            )
        } else if body
            .get(after)
            .is_some_and(|t| t.kind() == K::Selector && t.text() == "->")
        {
            let Some((meth, after_m)) = parse_dyn_name_at(body, after + 1, scope) else {
                return Ok(None);
            };
            (
                DynamicCallTarget::Instance {
                    receiver: first_expr,
                    method: meth,
                },
                after_m,
            )
        } else {
            (
                DynamicCallTarget::ImplicitMe {
                    method: DynamicName::Dynamic(first_expr),
                },
                after,
            )
        }
    } else {
        // Scan up to first clause keyword for `=>` or `->`
        let clause_end = body
            .iter()
            .position(|t| {
                t.text().eq_ignore_ascii_case("EXPORTING")
                    || t.text().eq_ignore_ascii_case("IMPORTING")
                    || t.text().eq_ignore_ascii_case("CHANGING")
                    || t.text().eq_ignore_ascii_case("RECEIVING")
                    || t.text().eq_ignore_ascii_case("PARAMETER-TABLE")
                    || t.text().eq_ignore_ascii_case("EXCEPTION-TABLE")
                    || t.text().eq_ignore_ascii_case("EXCEPTIONS")
            })
            .unwrap_or(body.len());
        let head = &body[..clause_end];
        let mut sel_pos = None;
        let mut depth = 0i32;
        for (i, t) in head.iter().enumerate() {
            match t.kind() {
                K::LParen | K::LBracket => depth += 1,
                K::RParen | K::RBracket => depth = (depth - 1).max(0),
                K::Selector if depth == 0 && (t.text() == "->" || t.text() == "=>") => {
                    sel_pos = Some((i, t.text().to_string()));
                }
                _ => {}
            }
        }
        if let Some((sp, sel_txt)) = sel_pos {
            let Some((meth, after_m)) = parse_dyn_name_at(body, sp + 1, scope) else {
                return Ok(None);
            };
            if sel_txt == "=>" {
                let (cname, _) = read_qualified_name(head, 0);
                (
                    DynamicCallTarget::Static {
                        class_name: DynamicName::Static(cname.to_ascii_uppercase()),
                        method: meth,
                    },
                    after_m,
                )
            } else {
                let mut rep = ExprParser::new(&head[..sp], scope);
                let recv = rep.parse_expr()?;
                (
                    DynamicCallTarget::Instance {
                        receiver: recv,
                        method: meth,
                    },
                    after_m,
                )
            }
        } else {
            let Some((meth, after_m)) = parse_dyn_name_at(body, 0, scope) else {
                return Ok(None);
            };
            (DynamicCallTarget::ImplicitMe { method: meth }, after_m)
        }
    };

    let (args, param_table, exception_table) = parse_dynamic_call_clauses(body, next_cur, scope);
    Ok(Some(HirStmt {
        kind: HirStmtKind::DynamicCallMethod {
            target,
            args,
            param_table,
            exception_table,
        },
        loc,
    }))
}

fn parse_dyn_name_at(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    pos: usize,
    scope: &TypeScope<'_>,
) -> Option<(DynamicName, usize)> {
    if toks.get(pos).is_some_and(|t| t.kind() == K::LParen)
        && let Some(rp) = find_matching_rparen(toks, pos)
    {
        let mut ep = ExprParser::new(&toks[pos + 1..rp], scope);
        let e = ep.parse_expr().ok()?;
        return Some((DynamicName::Dynamic(e), rp + 1));
    }
    let mut name = toks.get(pos)?.text().to_ascii_uppercase();
    let mut next = pos + 1;
    if toks
        .get(next)
        .is_some_and(|t| t.kind() == K::Selector && t.text() == "~")
        && let Some(rhs) = toks.get(next + 1)
    {
        name.push('~');
        name.push_str(&rhs.text().to_ascii_uppercase());
        next += 2;
    }
    Some((DynamicName::Static(name), next))
}

fn lower_create_object_stmt(
    toks: &[abap_cloud_syntax::abap::SyntaxToken],
    loc: SourceLoc,
    scope: &TypeScope<'_>,
) -> Option<HirStmt> {
    // `CREATE OBJECT <lo_ref> [TYPE <cls> | TYPE (<lv_cls>)] [EXPORTING ... | PARAMETER-TABLE <lt_ptab>] [EXCEPTION-TABLE <lt_etab>]`
    let mut ep = ExprParser::new(&toks[2..], scope);
    let target = ep.parse_place().ok()?;
    let mut cur = 2 + ep.pos();

    let mut dyn_cls: Option<DynamicName> = None;
    if kw_at(toks, cur, "TYPE") && cur + 1 < toks.len() {
        cur += 1;
        if toks[cur].kind() == K::LParen
            && let Some(rp) = find_matching_rparen(toks, cur)
        {
            let mut cep = ExprParser::new(&toks[cur + 1..rp], scope);
            let cls_expr = cep.parse_expr().ok()?;
            dyn_cls = Some(DynamicName::Dynamic(cls_expr));
            cur = rp + 1;
        } else {
            let (cname, next_c) = read_qualified_name(toks, cur);
            dyn_cls = Some(DynamicName::Static(cname.to_ascii_uppercase()));
            cur = next_c;
        }
    }

    let has_dyn_tables = toks[cur..].iter().any(|t| {
        t.text().eq_ignore_ascii_case("PARAMETER-TABLE")
            || t.text().eq_ignore_ascii_case("EXCEPTION-TABLE")
    });
    let is_dyn_cls = matches!(dyn_cls, Some(DynamicName::Dynamic(_)));

    if is_dyn_cls || has_dyn_tables {
        let (args, param_table, exception_table) = parse_dynamic_call_clauses(toks, cur, scope);
        let class_name = dyn_cls.unwrap_or_else(|| DynamicName::Static(String::new()));
        return Some(HirStmt {
            kind: HirStmtKind::CreateObjectDynamic {
                target,
                class_name,
                args,
                param_table,
                exception_table,
            },
            loc,
        });
    }

    let explicit_cls = match dyn_cls {
        Some(DynamicName::Static(s)) => Some(s),
        _ => None,
    };
    let mut args_ep = ExprParser::new(&toks[cur..], scope);
    let args = args_ep.parse_call_args_until_rparen().unwrap_or_default();
    Some(HirStmt {
        kind: HirStmtKind::Assign {
            target,
            op: AssignOp::Assign,
            value: HirExpr::ConstructorNew {
                type_name: explicit_cls,
                args,
            },
        },
        loc,
    })
}

fn parse_stmt_cond_slice(
    stmt: &Statement,
    start: usize,
    end: Option<usize>,
    ctx: &mut MethodLowerCtx<'_>,
) -> Option<HirExpr> {
    let toks = stmt.tokens();
    let e = end.unwrap_or(toks.len());
    if start >= e {
        return None;
    }
    let scope = TypeScope {
        local_types: ctx.local_types,
        class_types: ctx.class_types,
        global_types: ctx.global_types,
        known_classes_and_intfs: ctx.known_nominals,
    };
    let mut ep = ExprParser::new(&toks[start..e], &scope);
    match ep.parse_cond() {
        Ok(cond) => Some(cond),
        Err(err) => {
            let loc = ctx.loc_of(stmt);
            ctx.report_err(loc, err);
            None
        }
    }
}

fn parse_stmt_expr_slice(
    stmt: &Statement,
    start: usize,
    end: Option<usize>,
    ctx: &mut MethodLowerCtx<'_>,
) -> Option<HirExpr> {
    let toks = stmt.tokens();
    let e = end.unwrap_or(toks.len());
    if start >= e {
        return None;
    }
    let scope = TypeScope {
        local_types: ctx.local_types,
        class_types: ctx.class_types,
        global_types: ctx.global_types,
        known_classes_and_intfs: ctx.known_nominals,
    };
    let mut ep = ExprParser::new(&toks[start..e], &scope);
    match ep.parse_expr() {
        Ok(expr) => Some(expr),
        Err(err) => {
            let loc = ctx.loc_of(stmt);
            ctx.report_err(loc, err);
            None
        }
    }
}
