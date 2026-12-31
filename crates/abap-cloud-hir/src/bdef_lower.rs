//! RAP Behavior Definition (`BDEF`) lowerer and Derived BDEF Type synthesizer.
//!
//! Parses `.bdef.asbdef` / `.bdef` sources (`abap_cloud_syntax::cds::Dialect::Bdef`) and
//! registers all RAP `TABLE FOR ...` / `STRUCTURE FOR ...` / `RESPONSE FOR ...` types
//! into `HirWorkspace::global_types` so ABAP code, EML, hover, and autocomplete see
//! `%cid`, `%tky`, `%control`, `mapped`, `failed`, and `reported` natively!

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_syntax::cds::SyntaxKind as K;
use abap_cloud_syntax::cds::SyntaxNode;
use abap_cloud_syntax::cds::ast::{AstNode, Definition, Stmt};
use abap_cloud_syntax::{LineIndex, SourceText, Span};
use abap_cloud_value::{AbapType, StructField, StructType, TableKind, TableType};
use rowan::NodeOrToken;

use crate::diagnostics::{CloudDiagnostic, Severity, SourceLoc, Utf16Map};
use crate::rap_ir::{
    RapActionDef, RapAssocDef, RapBdef, RapDerivedTypes, RapDeterminationDef, RapEntityBehavior,
    RapEventDef, RapFunctionDef, RapSideEffectDef, RapSideEffectSource, RapSideEffectTarget,
    RapValidationDef,
};
use crate::sql_ir::{CdsViewDef, SelectItem};

fn register_dynamic_eml_types(global_types: &mut HashMap<String, AbapType>) {
    let changes_row = Rc::new(StructType {
        name: Some("ABP_BEHV_CHANGES".into()),
        fields: vec![
            StructField {
                name: "OP".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "ENTITY_NAME".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "SUB_NAME".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "INSTANCES".into(),
                ty: AbapType::DataRef(Box::new(AbapType::Any)),
            },
            StructField {
                name: "RESULTS".into(),
                ty: AbapType::DataRef(Box::new(AbapType::Any)),
            },
        ],
    });
    let retrievals_row = Rc::new(StructType {
        name: Some("ABP_BEHV_RETRIEVALS".into()),
        fields: vec![
            StructField {
                name: "OP".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "ENTITY_NAME".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "SUB_NAME".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "INSTANCES".into(),
                ty: AbapType::DataRef(Box::new(AbapType::Any)),
            },
            StructField {
                name: "RESULTS".into(),
                ty: AbapType::DataRef(Box::new(AbapType::Any)),
            },
            StructField {
                name: "LINKS".into(),
                ty: AbapType::DataRef(Box::new(AbapType::Any)),
            },
            StructField {
                name: "FULL".into(),
                ty: AbapType::Char(1),
            },
        ],
    });
    global_types
        .entry("ABP_BEHV_CHANGES".into())
        .or_insert_with(|| AbapType::Struct(Rc::clone(&changes_row)));
    global_types
        .entry("ABP_BEHV_CHANGES_TAB".into())
        .or_insert_with(|| std_tab(AbapType::Struct(changes_row)));
    global_types
        .entry("ABP_BEHV_RETRIEVALS".into())
        .or_insert_with(|| AbapType::Struct(Rc::clone(&retrievals_row)));
    global_types
        .entry("ABP_BEHV_RETRIEVALS_TAB".into())
        .or_insert_with(|| std_tab(AbapType::Struct(retrievals_row)));
}

pub fn lower_bdef_files(
    bdef_sources: &[(String, SourceText)],
    cds_views: &[CdsViewDef],
    global_types: &mut HashMap<String, AbapType>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> Vec<RapBdef> {
    register_dynamic_eml_types(global_types);

    let mut base_bdefs = Vec::new();
    let mut ext_bdefs = Vec::new();
    let mut proj_bdefs = Vec::new();

    for (file_name, src) in bdef_sources {
        let u16_map = Utf16Map::new(src.text());
        let li = LineIndex::new(src.text());
        let parse = abap_cloud_syntax::cds::parse(src, abap_cloud_syntax::cds::Dialect::Bdef);
        let Some(sf) = abap_cloud_syntax::cds::ast::SourceFile::cast(parse.syntax()) else {
            continue;
        };

        let r = sf.syntax().text_range();
        let loc = SourceLoc::from_span_utf16(
            file_name,
            &li,
            &u16_map,
            Span::new(r.start().into(), r.end().into()),
        );

        match lower_single_bdef(&sf, cds_views, global_types, diagnostics, loc.clone()) {
            Ok(Some(bdef)) => {
                if bdef.is_extension {
                    ext_bdefs.push(bdef);
                } else if bdef.is_projection || bdef.is_interface {
                    proj_bdefs.push(bdef);
                } else {
                    base_bdefs.push(bdef);
                }
            }
            Ok(None) => {}
            Err(msg) => diagnostics.push(CloudDiagnostic {
                code: "BDEF_LOWER_ERROR".into(),
                severity: Severity::Error,
                message: msg,
                loc,
                quick_fix: None,
            }),
        }
    }

    // Merge BDEF extensions (`extend behavior for <Entity> { ... }`) into base BDEFs before
    // linking projections so projection BDEFs also see extended actions/functions/events/side effects!
    for ext in &ext_bdefs {
        merge_extension_into_base_bdefs(ext, &mut base_bdefs, global_types);
    }

    // Re-register action/function import & result & event derived types after all base/abstract BDEFs are lowered
    // so `parameter <AbstractEntity>` resolves `STRUCTURE FOR HIERARCHY` regardless of file order!
    for b in &base_bdefs {
        register_bdef_action_import_types(&b.root_entity, &b.entities, global_types);
        register_bdef_function_types(&b.root_entity, &b.entities, global_types);
        register_bdef_event_types(&b.root_entity, &b.entities, global_types);
    }

    // Resolve projection BDEFs against their underlying base BDEFs so `SRVD` exposing `ZC_*`
    // inherits `persistent_table`, `draft_table`, `impl_class`, `early_numbering`, determinations,
    // validations, mappings, and typed actions/functions while honoring `use create/update/delete/action/function`!
    for pb in &mut proj_bdefs {
        link_projection_to_base_bdef(pb, &base_bdefs, cds_views, global_types);
    }

    base_bdefs.extend(proj_bdefs);
    base_bdefs
}

fn merge_extension_into_base_bdefs(
    ext: &RapBdef,
    base_bdefs: &mut [RapBdef],
    global_types: &mut HashMap<String, AbapType>,
) {
    for ext_eb in &ext.entities {
        for base in base_bdefs.iter_mut() {
            let Some(base_eb) = base
                .entities
                .iter_mut()
                .find(|e| e.entity_name == ext_eb.entity_name || e.alias == ext_eb.alias)
            else {
                continue;
            };
            for act in &ext_eb.actions {
                if !base_eb.actions.iter().any(|a| a.name == act.name) {
                    base_eb.actions.push(act.clone());
                }
            }
            for func in &ext_eb.functions {
                if !base_eb.functions.iter().any(|f| f.name == func.name) {
                    base_eb.functions.push(func.clone());
                }
            }
            for det in &ext_eb.determinations {
                if !base_eb.determinations.iter().any(|d| d.name == det.name) {
                    base_eb.determinations.push(det.clone());
                }
            }
            for val in &ext_eb.validations {
                if !base_eb.validations.iter().any(|v| v.name == val.name) {
                    base_eb.validations.push(val.clone());
                }
            }
            for ev in &ext_eb.events {
                if !base_eb.events.iter().any(|e| e.name == ev.name) {
                    base_eb.events.push(ev.clone());
                }
            }
            base_eb
                .side_effects
                .extend(ext_eb.side_effects.iter().cloned());
            for f in &ext_eb.readonly_fields {
                if !base_eb.readonly_fields.contains(f) {
                    base_eb.readonly_fields.push(f.clone());
                }
            }
            for f in &ext_eb.readonly_update_fields {
                if !base_eb.readonly_update_fields.contains(f) {
                    base_eb.readonly_update_fields.push(f.clone());
                }
            }
            for f in &ext_eb.mandatory_fields {
                if !base_eb.mandatory_fields.contains(f) {
                    base_eb.mandatory_fields.push(f.clone());
                }
            }
            for f in &ext_eb.mandatory_create_fields {
                if !base_eb.mandatory_create_fields.contains(f) {
                    base_eb.mandatory_create_fields.push(f.clone());
                }
            }
            for f in &ext_eb.suppressed_fields {
                if !base_eb.suppressed_fields.contains(f) {
                    base_eb.suppressed_fields.push(f.clone());
                }
            }
            for f in &ext_eb.features_instance_fields {
                if !base_eb.features_instance_fields.contains(f) {
                    base_eb.features_instance_fields.push(f.clone());
                }
            }
            for f in &ext_eb.numbering_managed_fields {
                if !base_eb.numbering_managed_fields.contains(f) {
                    base_eb.numbering_managed_fields.push(f.clone());
                }
            }
            if ext_eb.mapping_corresponding {
                base_eb.mapping_corresponding = true;
            }
            for (c, d) in &ext_eb.field_mapping {
                if !base_eb.field_mapping.iter().any(|(ec, _)| ec == c) {
                    base_eb.field_mapping.push((c.clone(), d.clone()));
                }
            }
            for pv in &ext_eb.prepare_validations {
                if !base_eb.prepare_validations.contains(pv) {
                    base_eb.prepare_validations.push(pv.clone());
                }
            }
            for pd in &ext_eb.prepare_determinations {
                if !base_eb.prepare_determinations.contains(pd) {
                    base_eb.prepare_determinations.push(pd.clone());
                }
            }
            for (fname, fty) in &ext_eb.all_fields {
                if !base_eb.all_fields.iter().any(|(ef, _)| ef == fname) {
                    base_eb.all_fields.push((fname.clone(), fty.clone()));
                }
            }
            // Rebuild derived types for the extended base entity so extended actions/fields appear in `%ACTION` / `%CONTROL`
            let assoc_names: Vec<String> = base_eb
                .associations
                .iter()
                .map(|a| a.name.clone())
                .collect();
            base_eb.derived = build_entity_derived_types(
                &base_eb.entity_name,
                &base_eb.key_fields,
                &base_eb.all_fields,
                &base_eb.actions,
                &assoc_names,
                base.with_draft,
            );
            attach_path_components(&mut base.entities);
            register_bdef_derived_types(
                &base.root_entity,
                base.is_projection,
                &base.entities,
                &base.mapped_response_type,
                &base.failed_response_type,
                &base.reported_response_type,
                global_types,
            );
        }
    }
}

fn link_projection_to_base_bdef(
    proj: &mut RapBdef,
    base_bdefs: &[RapBdef],
    cds_views: &[CdsViewDef],
    global_types: &mut HashMap<String, AbapType>,
) {
    for ent in &mut proj.entities {
        // Find base CDS view name from `AS PROJECTION ON <BaseEntity>`
        let base_entity = cds_views
            .iter()
            .find(|v| v.name == ent.entity_name)
            .and_then(|v| match &v.query.from.kind {
                crate::sql_ir::SqlSourceKind::NamedEntity { name, .. } => Some(name.clone()),
                _ => None,
            });
        let Some(base_ent_name) = base_entity else {
            continue;
        };
        let Some((base_bdef, base_eb)) = base_bdefs
            .iter()
            .find_map(|b| b.find_entity(&base_ent_name).map(|eb| (b, eb)))
        else {
            continue;
        };

        if proj.base_bdef_root.is_none() {
            proj.base_bdef_root = Some(base_bdef.root_entity.clone());
        }
        proj.is_unmanaged = proj.is_unmanaged || base_bdef.is_unmanaged;
        proj.with_additional_save = proj.with_additional_save || base_bdef.with_additional_save;
        proj.with_unmanaged_save = proj.with_unmanaged_save || base_bdef.with_unmanaged_save;
        ent.base_entity_name = Some(base_eb.entity_name.clone());
        if ent.persistent_table.is_none() {
            ent.persistent_table = base_eb.persistent_table.clone();
        }
        if ent.draft_table.is_none() {
            ent.draft_table = base_eb.draft_table.clone();
        }
        if ent.impl_class.is_none() {
            ent.impl_class = base_eb.impl_class.clone();
        }
        ent.is_unmanaged = base_eb.is_unmanaged;
        ent.with_additional_save = ent.with_additional_save || base_eb.with_additional_save;
        ent.with_unmanaged_save = ent.with_unmanaged_save || base_eb.with_unmanaged_save;
        ent.early_numbering = base_eb.early_numbering;
        ent.late_numbering = base_eb.late_numbering;
        ent.lock_master = ent.lock_master || base_eb.lock_master;
        if ent.lock_dependent_by.is_none() {
            ent.lock_dependent_by = base_eb.lock_dependent_by.clone();
        }
        if ent.etag_master.is_none() {
            ent.etag_master = base_eb.etag_master.clone();
        }
        if ent.etag_dependent_by.is_none() {
            ent.etag_dependent_by = base_eb.etag_dependent_by.clone();
        }
        if ent.total_etag.is_none() {
            ent.total_etag = base_eb.total_etag.clone();
        }
        ent.global_authorization = ent.global_authorization || base_eb.global_authorization;
        ent.instance_authorization = ent.instance_authorization || base_eb.instance_authorization;
        if ent.auth_dependent_by.is_none() {
            ent.auth_dependent_by = base_eb.auth_dependent_by.clone();
        }
        ent.create_precheck = ent.create_precheck || base_eb.create_precheck;
        ent.update_precheck = ent.update_precheck || base_eb.update_precheck;
        ent.delete_precheck = ent.delete_precheck || base_eb.delete_precheck;
        ent.update_instance_features = base_eb.update_instance_features;
        ent.delete_instance_features = base_eb.delete_instance_features;
        ent.draft_edit_instance_features = base_eb.draft_edit_instance_features;
        if ent.readonly_fields.is_empty() {
            ent.readonly_fields = base_eb.readonly_fields.clone();
        }
        if ent.readonly_update_fields.is_empty() {
            ent.readonly_update_fields = base_eb.readonly_update_fields.clone();
        }
        if ent.mandatory_fields.is_empty() {
            ent.mandatory_fields = base_eb.mandatory_fields.clone();
        }
        if ent.mandatory_create_fields.is_empty() {
            ent.mandatory_create_fields = base_eb.mandatory_create_fields.clone();
        }
        if ent.suppressed_fields.is_empty() {
            ent.suppressed_fields = base_eb.suppressed_fields.clone();
        }
        if ent.features_instance_fields.is_empty() {
            ent.features_instance_fields = base_eb.features_instance_fields.clone();
        }
        if ent.numbering_managed_fields.is_empty() {
            ent.numbering_managed_fields = base_eb.numbering_managed_fields.clone();
        }
        ent.determinations = base_eb.determinations.clone();
        ent.validations = base_eb.validations.clone();
        if ent.events.is_empty() {
            ent.events = base_eb.events.clone();
        }
        if ent.side_effects.is_empty() {
            ent.side_effects = base_eb.side_effects.clone();
        }
        ent.prepare_validations = base_eb.prepare_validations.clone();
        ent.prepare_determinations = base_eb.prepare_determinations.clone();
        ent.mapping_corresponding = ent.mapping_corresponding || base_eb.mapping_corresponding;
        if ent.field_mapping.is_empty() {
            ent.field_mapping = base_eb.field_mapping.clone();
        }

        // Enrich `use action <Name>` entries with base action metadata (factory, param_entity, features)
        let allowed_actions: Vec<String> = ent.actions.iter().map(|a| a.name.clone()).collect();
        let mut resolved_actions = Vec::new();
        for name in allowed_actions {
            if let Some(ba) = base_eb.actions.iter().find(|a| a.name == name) {
                resolved_actions.push(ba.clone());
            } else {
                resolved_actions.push(RapActionDef {
                    name,
                    returns_self: true,
                    is_factory: false,
                    is_static: false,
                    is_internal: false,
                    is_selective: false,
                    has_instance_features: false,
                    has_precheck: false,
                    param_entity: None,
                    result_entity: None,
                    result_cardinality: None,
                    authorization: None,
                    default_function: None,
                });
            }
        }
        ent.actions = resolved_actions;

        // Enrich `use function <Name>` entries with base function metadata
        let allowed_funcs: Vec<String> = ent.functions.iter().map(|f| f.name.clone()).collect();
        let mut resolved_funcs = Vec::new();
        for name in allowed_funcs {
            if let Some(bf) = base_eb.functions.iter().find(|f| f.name == name) {
                resolved_funcs.push(bf.clone());
            } else {
                resolved_funcs.push(RapFunctionDef {
                    name,
                    is_static: false,
                    is_internal: false,
                    is_instance_features: false,
                    parameter_entity: None,
                    result_entity: None,
                    result_self: true,
                    result_cardinality: None,
                    authorization: None,
                });
            }
        }
        ent.functions = resolved_funcs;
    }

    // Re-register action/function-specific derived types for projection entities
    register_bdef_action_import_types(&proj.root_entity, &proj.entities, global_types);
    register_bdef_function_types(&proj.root_entity, &proj.entities, global_types);
}

fn lower_single_bdef(
    sf: &abap_cloud_syntax::cds::ast::SourceFile,
    cds_views: &[CdsViewDef],
    global_types: &mut HashMap<String, AbapType>,
    diagnostics: &mut Vec<CloudDiagnostic>,
    loc: SourceLoc,
) -> Result<Option<RapBdef>, String> {
    let mut managed = false;
    let mut is_unmanaged = false;
    let mut is_interface = false;
    let mut is_projection = false;
    let mut is_abstract = false;
    let mut is_extension = false;
    let mut strict_mode: Option<u8> = None;
    let mut is_unique = false;
    let mut is_extensible = false;
    let mut with_privileged_mode = false;
    let mut with_cross_associations = false;
    let mut default_impl_class = None;
    let mut with_draft = false;
    let mut top_additional_save = false;
    let mut top_unmanaged_save = false;

    for stmt in sf.statements() {
        let toks = stmt_tokens(stmt.syntax());
        let first = toks.first().map(|t| t.to_ascii_lowercase());
        match first.as_deref() {
            Some("managed") => {
                managed = true;
                is_unmanaged = false;
            }
            Some("unmanaged") => {
                managed = false;
                is_unmanaged = true;
            }
            Some("projection") => {
                managed = false;
                is_projection = true;
            }
            Some("interface") => {
                managed = false;
                is_interface = true;
            }
            Some("abstract") => {
                managed = false;
                is_abstract = true;
            }
            Some("extension") => {
                managed = false;
                is_extension = true;
            }
            Some("extensible") => {
                is_extensible = true;
            }
            Some("strict") => {
                // `strict;` -> Some(1), `strict ( 1 );` -> Some(1), `strict ( 2 );` -> Some(2)
                if let Some(lp) = toks.iter().position(|t| t == "(") {
                    if let Some(level_tok) = toks.get(lp + 1) {
                        match level_tok.parse::<u8>() {
                            Ok(1) => strict_mode = Some(1),
                            Ok(2) => strict_mode = Some(2),
                            _ => {
                                diagnostics.push(CloudDiagnostic {
                                    code: "BDEF_INVALID_STRICT_LEVEL".into(),
                                    severity: Severity::Error,
                                    message: format!(
                                        "Invalid BDEF strict level `{level_tok}` (expected 1 or 2)"
                                    ),
                                    loc: loc.clone(),
                                    quick_fix: None,
                                });
                            }
                        }
                    } else {
                        strict_mode = Some(1);
                    }
                } else {
                    strict_mode = Some(1);
                }
            }
            _ => {}
        }
        if toks.iter().any(|t| t.eq_ignore_ascii_case("unique")) {
            is_unique = true;
        }
        if toks.iter().any(|t| t.eq_ignore_ascii_case("extensible")) {
            is_extensible = true;
        }
        if has_kw_pair(&toks, "with", "draft") || has_kw_pair(&toks, "use", "draft") {
            with_draft = true;
        }
        if has_kw_triple(&toks, "with", "privileged", "mode") {
            with_privileged_mode = true;
        }
        if has_kw_triple(&toks, "with", "cross", "associations") {
            with_cross_associations = true;
        }
        if has_kw_pair(&toks, "additional", "save") {
            top_additional_save = true;
        }
        if has_kw_pair(&toks, "unmanaged", "save") {
            top_unmanaged_save = true;
        }
        if let Some(cls) = find_word_after(&toks, "class") {
            default_impl_class = Some(cls.to_ascii_uppercase());
        }
    }

    let behavior_defs: Vec<Definition> = sf
        .definitions()
        .filter(|d| d.kind() == K::BehaviorDef)
        .collect();
    if behavior_defs.is_empty() {
        return Ok(None);
    }

    // Detect `extend behavior for <Entity>` even without leading `extension ...;` statement
    for def in &behavior_defs {
        let htoks = header_tokens_before_block(def.syntax());
        if htoks
            .first()
            .is_some_and(|t| t.eq_ignore_ascii_case("extend"))
        {
            is_extension = true;
            managed = false;
        }
    }

    // Default to `managed` only when no explicit implementation type keyword was given
    if !managed && !is_unmanaged && !is_projection && !is_interface && !is_abstract && !is_extension
    {
        managed = true;
    }

    let mut entities = Vec::with_capacity(behavior_defs.len());
    let mut raw_assocs_per_entity: Vec<Vec<(String, bool, bool)>> =
        Vec::with_capacity(behavior_defs.len());
    let mut entity_strict_meta: Vec<(bool, bool)> = Vec::with_capacity(behavior_defs.len());
    for def in &behavior_defs {
        let (ent, raw_assocs, has_explicit_alias, has_draft_prepare) = lower_entity_behavior(
            def,
            default_impl_class.as_deref(),
            is_unmanaged,
            top_additional_save,
            top_unmanaged_save,
            with_draft,
            cds_views,
            global_types,
        )?;
        entities.push(ent);
        raw_assocs_per_entity.push(raw_assocs);
        entity_strict_meta.push((has_explicit_alias, has_draft_prepare));
    }

    populate_entity_associations(&mut entities, &raw_assocs_per_entity, cds_views, with_draft);

    // `strict ( 2 )` validation checks (for non-abstract, non-extension BDEFs)
    if strict_mode == Some(2) && !is_abstract && !is_extension {
        for (ent, &(has_explicit_alias, _)) in entities.iter().zip(&entity_strict_meta) {
            if !has_explicit_alias {
                diagnostics.push(CloudDiagnostic {
                    code: "BDEF_STRICT2_MISSING_ALIAS".into(),
                    severity: Severity::Warning,
                    message: format!(
                        "Under `strict ( 2 )`, `define behavior for {}` should declare an `alias`.",
                        ent.entity_name
                    ),
                    loc: loc.clone(),
                    quick_fix: None,
                });
            }
            if (managed || is_unmanaged) && !ent.lock_master && ent.lock_dependent_by.is_none() {
                diagnostics.push(CloudDiagnostic {
                    code: "BDEF_STRICT2_MISSING_LOCK".into(),
                    severity: Severity::Warning,
                    message: format!(
                        "Under `strict ( 2 )`, entity `{}` must declare `lock master` or `lock dependent by`.",
                        ent.entity_name
                    ),
                    loc: loc.clone(),
                    quick_fix: None,
                });
            }
        }
        if with_draft
            && (managed || is_unmanaged)
            && !entity_strict_meta.iter().any(|(_, has_prep)| *has_prep)
        {
            diagnostics.push(CloudDiagnostic {
                code: "BDEF_STRICT2_MISSING_DRAFT_PREPARE".into(),
                severity: Severity::Warning,
                message: format!(
                    "Under `strict ( 2 )` with `with draft`, root entity `{}` must declare `draft determine action Prepare`.",
                    entities[0].entity_name
                ),
                loc: loc.clone(),
                quick_fix: None,
            });
        }
    }

    let root_entity = entities[0].entity_name.clone();
    let with_additional_save =
        top_additional_save || entities.iter().any(|e| e.with_additional_save);
    let with_unmanaged_save = top_unmanaged_save || entities.iter().any(|e| e.with_unmanaged_save);

    // Build `RESPONSE FOR MAPPED / FAILED / REPORTED <RootEntity>` composite structures
    // containing one table field per entity alias (`mapped-travel`, `failed-travel`, `reported-travel`)!
    let mut mapped_fields = Vec::with_capacity(entities.len());
    let mut failed_fields = Vec::with_capacity(entities.len());
    let mut reported_fields = Vec::with_capacity(entities.len());

    for ent in &entities {
        mapped_fields.push(StructField {
            name: ent.alias.clone(),
            ty: std_tab(AbapType::Struct(Rc::clone(&ent.derived.mapped_row))),
        });
        failed_fields.push(StructField {
            name: ent.alias.clone(),
            ty: std_tab(AbapType::Struct(Rc::clone(&ent.derived.failed_row))),
        });
        reported_fields.push(StructField {
            name: ent.alias.clone(),
            ty: std_tab(AbapType::Struct(Rc::clone(&ent.derived.reported_row))),
        });
    }

    let mapped_response_type = Rc::new(StructType {
        name: Some(format!("RESPONSE FOR MAPPED {root_entity}")),
        fields: mapped_fields,
    });
    let failed_response_type = Rc::new(StructType {
        name: Some(format!("RESPONSE FOR FAILED {root_entity}")),
        fields: failed_fields,
    });
    let reported_response_type = Rc::new(StructType {
        name: Some(format!("RESPONSE FOR REPORTED {root_entity}")),
        fields: reported_fields,
    });

    // Register derived RAP types under canonical lookup keys in `global_types`!
    // Projection & extension BDEFs do not overwrite base BDEF alias keys (`TRAVEL`).
    if !is_extension {
        register_bdef_derived_types(
            &root_entity,
            is_projection || is_interface,
            &entities,
            &mapped_response_type,
            &failed_response_type,
            &reported_response_type,
            global_types,
        );
    }

    Ok(Some(RapBdef {
        root_entity,
        managed,
        is_unmanaged,
        is_interface,
        is_projection,
        is_abstract,
        is_extension,
        strict_mode,
        is_unique,
        is_extensible,
        with_privileged_mode,
        with_cross_associations,
        with_additional_save,
        with_unmanaged_save,
        base_bdef_root: None,
        default_impl_class,
        with_draft,
        entities,
        mapped_response_type,
        failed_response_type,
        reported_response_type,
        loc,
    }))
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn lower_entity_behavior(
    def: &Definition,
    default_impl: Option<&str>,
    is_unmanaged: bool,
    top_additional_save: bool,
    top_unmanaged_save: bool,
    with_draft: bool,
    cds_views: &[CdsViewDef],
    global_types: &HashMap<String, AbapType>,
) -> Result<(RapEntityBehavior, Vec<(String, bool, bool)>, bool, bool), String> {
    let entity_name = def
        .name()
        .ok_or("`define behavior for` missing entity name")?
        .trim()
        .to_ascii_uppercase();
    let has_explicit_alias = def.alias().is_some();
    let alias = def
        .alias()
        .map_or_else(|| entity_name.clone(), |a| a.trim().to_ascii_uppercase());

    // Header tokens before `{`: `persistent table /dmo/travel`, `draft table zrap_d_travel`,
    // `early numbering`, `late numbering`, `with additional save`, `with unmanaged save`,
    // `lock master [total etag <Field>]`, `lock dependent by <Assoc>`,
    // `etag master <Field>`, `etag dependent by <Assoc>`,
    // `authorization master ( global, instance )`, `authorization dependent by <Assoc>`,
    // `implementation in class zbp_...`
    let header_toks = header_tokens_before_block(def.syntax());
    let persistent_table = find_table_after_kw_pair(&header_toks, "persistent", "table");
    let mut draft_table = find_table_after_kw_pair(&header_toks, "draft", "table");
    let impl_class = find_word_after(&header_toks, "class")
        .map(|s| s.to_ascii_uppercase())
        .or_else(|| default_impl.map(str::to_string));
    let mut early_numbering = has_kw_pair(&header_toks, "early", "numbering");
    let mut late_numbering = has_kw_pair(&header_toks, "late", "numbering");
    let mut with_additional_save =
        top_additional_save || has_kw_pair(&header_toks, "additional", "save");
    let mut with_unmanaged_save =
        top_unmanaged_save || has_kw_pair(&header_toks, "unmanaged", "save");
    let mut lock_master = has_kw_pair(&header_toks, "lock", "master");
    let mut lock_dependent_by = find_assoc_after_kw_triple(&header_toks, "lock", "dependent", "by");
    let mut total_etag = find_field_after_kw_pair(&header_toks, "total", "etag");
    let mut etag_master = find_field_after_kw_pair(&header_toks, "etag", "master");
    let mut etag_dependent_by = find_assoc_after_kw_triple(&header_toks, "etag", "dependent", "by");
    let (mut global_authorization, mut instance_authorization) =
        parse_authorization_flags(&header_toks);
    let mut auth_dependent_by =
        find_assoc_after_kw_triple(&header_toks, "authorization", "dependent", "by");

    let mut has_create = false;
    let mut has_update = false;
    let mut has_delete = false;
    let mut create_precheck = false;
    let mut update_precheck = false;
    let mut delete_precheck = false;
    let mut create_augment = false;
    let mut update_augment = false;
    let mut update_instance_features = false;
    let mut delete_instance_features = false;
    let mut draft_edit_instance_features = false;
    let mut has_draft_prepare = false;
    let mut readonly_fields = Vec::new();
    let mut readonly_update_fields = Vec::new();
    let mut mandatory_fields = Vec::new();
    let mut mandatory_create_fields = Vec::new();
    let mut suppressed_fields = Vec::new();
    let mut features_instance_fields = Vec::new();
    let mut numbering_managed_fields = Vec::new();
    let mut actions = Vec::new();
    let mut functions = Vec::new();
    let mut events = Vec::new();
    let mut side_effects = Vec::new();
    let mut determinations = Vec::new();
    let mut validations = Vec::new();
    let mut prepare_validations = Vec::new();
    let mut prepare_determinations = Vec::new();
    let mut raw_assocs: Vec<(String, bool, bool)> = Vec::new();
    let mut mapping_corresponding = false;
    let mut field_mapping = Vec::new();

    for stmt in def.statements() {
        let words = stmt.words();
        let toks = stmt_tokens(stmt.syntax());
        let has_inst_feat = stmt_has_instance_features(&toks);
        let has_precheck = stmt_has_precheck(&toks);
        let has_augment = stmt_has_augment(&toks);

        if words == "create"
            || words.starts_with("create ")
            || words == "use create"
            || words.starts_with("use create ")
        {
            has_create = true;
            if has_precheck {
                create_precheck = true;
            }
            if has_augment {
                create_augment = true;
            }
        } else if words == "update"
            || words.starts_with("update ")
            || words == "use update"
            || words.starts_with("use update ")
        {
            has_update = true;
            if has_inst_feat {
                update_instance_features = true;
            }
            if has_precheck {
                update_precheck = true;
            }
            if has_augment {
                update_augment = true;
            }
        } else if words == "delete"
            || words.starts_with("delete ")
            || words == "use delete"
            || words.starts_with("use delete ")
        {
            has_delete = true;
            if has_inst_feat {
                delete_instance_features = true;
            }
            if has_precheck {
                delete_precheck = true;
            }
        } else if words == "early numbering" || words.starts_with("early numbering ") {
            early_numbering = true;
        } else if words == "late numbering" || words.starts_with("late numbering ") {
            late_numbering = true;
        } else if has_kw_pair(&toks, "additional", "save") {
            with_additional_save = true;
        } else if has_kw_pair(&toks, "unmanaged", "save") {
            with_unmanaged_save = true;
        } else if words.starts_with("lock") {
            if has_kw_pair(&toks, "lock", "master") {
                lock_master = true;
            }
            if let Some(te) = find_field_after_kw_pair(&toks, "total", "etag") {
                total_etag = Some(te);
            }
            if let Some(dep) = find_assoc_after_kw_triple(&toks, "lock", "dependent", "by") {
                lock_dependent_by = Some(dep);
            }
        } else if words.starts_with("etag") {
            if let Some(em) = find_field_after_kw_pair(&toks, "etag", "master") {
                etag_master = Some(em);
            }
            if let Some(dep) = find_assoc_after_kw_triple(&toks, "etag", "dependent", "by") {
                etag_dependent_by = Some(dep);
            }
        } else if words.starts_with("authorization") {
            let (g, i) = parse_authorization_flags(&toks);
            global_authorization = global_authorization || g;
            instance_authorization = instance_authorization || i;
            if let Some(dep) = find_assoc_after_kw_triple(&toks, "authorization", "dependent", "by")
            {
                auth_dependent_by = Some(dep);
            }
        } else if words.starts_with("draft table") {
            if draft_table.is_none() {
                draft_table = find_table_after_kw_pair(&toks, "draft", "table");
            }
        } else if words.starts_with("draft determine action") {
            has_draft_prepare = true;
            parse_prepare_block(&stmt, &mut prepare_validations, &mut prepare_determinations);
        } else if words.starts_with("draft action") {
            if let Some(act) = parse_action_stmt(&stmt, &toks, false) {
                if act.name == "EDIT" && act.has_instance_features {
                    draft_edit_instance_features = true;
                }
                actions.push(act);
            }
        } else if words.starts_with("use action") {
            if let Some(act) = parse_action_stmt(&stmt, &toks, false) {
                actions.push(act);
            }
        } else if words == "function"
            || words.starts_with("use function")
            || words.starts_with("function ")
            || words.starts_with("function(")
            || words.starts_with("static function")
            || words.starts_with("internal function")
            || words.starts_with("internal static function")
            || words.starts_with("static internal function")
        {
            if let Some(func) = parse_function_stmt(&toks) {
                functions.push(func);
            }
        } else if words.starts_with("factory action")
            || words.starts_with("internal factory action")
            || words.starts_with("static factory action")
            || words.starts_with("internal static factory action")
        {
            if let Some(act) = parse_action_stmt(&stmt, &toks, true) {
                actions.push(act);
            }
        } else if words.starts_with("event ")
            || words.starts_with("managed event ")
            || words.starts_with("use event ")
        {
            if let Some(ev) = parse_event_stmt(&toks) {
                events.push(ev);
            }
        } else if words.starts_with("side effects") {
            side_effects.extend(parse_side_effects_block(&stmt));
        } else if words.starts_with("association") || words.starts_with("use association") {
            if let Some(assoc_name) = find_word_after(&toks, "association") {
                let norm = assoc_name.trim_start_matches('\\').to_ascii_uppercase();
                let assoc_has_create = stmt.statements().into_iter().any(|s| {
                    let sw = s.words();
                    sw == "create" || sw.starts_with("create ")
                }) || toks
                    .iter()
                    .skip(2)
                    .any(|t| t.eq_ignore_ascii_case("create"));
                let assoc_with_draft = stmt.statements().into_iter().any(|s| {
                    let st = stmt_tokens(s.syntax());
                    has_kw_pair(&st, "with", "draft")
                }) || has_kw_pair(&toks, "with", "draft");
                raw_assocs.push((norm, assoc_has_create, assoc_with_draft));
            }
        } else if words.starts_with("field") {
            parse_field_characteristics(
                stmt.syntax(),
                &mut readonly_fields,
                &mut readonly_update_fields,
                &mut mandatory_fields,
                &mut mandatory_create_fields,
                &mut suppressed_fields,
                &mut features_instance_fields,
                &mut numbering_managed_fields,
            );
        } else if words.starts_with("action")
            || words.starts_with("internal action")
            || words.starts_with("static action")
            || words.starts_with("internal static action")
            || words.starts_with("static internal action")
        {
            if let Some(act) = parse_action_stmt(&stmt, &toks, false) {
                actions.push(act);
            }
        } else if words.starts_with("determination") {
            if let Some(det) = parse_determination_stmt(&stmt, &toks) {
                determinations.push(det);
            }
        } else if words.starts_with("validation") {
            if let Some(val) = parse_validation_stmt(&stmt, &toks) {
                validations.push(val);
            }
        } else if words.starts_with("mapping for") {
            if toks.iter().any(|t| t.eq_ignore_ascii_case("corresponding")) {
                mapping_corresponding = true;
            }
            field_mapping.extend(parse_mapping_block(&stmt));
        }
    }

    // Resolve entity fields & key fields from `CdsViewDef` or `global_types`
    let (key_fields, all_fields) = resolve_entity_fields(&entity_name, cds_views, global_types);
    let init_assoc_names: Vec<String> = raw_assocs
        .iter()
        .map(|(n, _, _)| {
            if n.starts_with('_') {
                n.clone()
            } else {
                format!("_{n}")
            }
        })
        .collect();
    let derived = build_entity_derived_types(
        &entity_name,
        &key_fields,
        &all_fields,
        &actions,
        &init_assoc_names,
        with_draft,
    );

    Ok((
        RapEntityBehavior {
            entity_name,
            alias,
            base_entity_name: None,
            persistent_table,
            draft_table,
            impl_class,
            is_unmanaged,
            with_additional_save,
            with_unmanaged_save,
            early_numbering,
            late_numbering,
            lock_master,
            lock_dependent_by,
            etag_master,
            etag_dependent_by,
            total_etag,
            global_authorization,
            instance_authorization,
            auth_dependent_by,
            has_create,
            has_update,
            has_delete,
            create_precheck,
            update_precheck,
            delete_precheck,
            create_augment,
            update_augment,
            update_instance_features,
            delete_instance_features,
            draft_edit_instance_features,
            readonly_fields,
            readonly_update_fields,
            mandatory_fields,
            mandatory_create_fields,
            suppressed_fields,
            features_instance_fields,
            numbering_managed_fields,
            actions,
            functions,
            events,
            side_effects,
            determinations,
            validations,
            prepare_validations,
            prepare_determinations,
            associations: Vec::new(),
            mapping_corresponding,
            field_mapping,
            key_fields,
            all_fields,
            derived,
        },
        raw_assocs,
        has_explicit_alias,
        has_draft_prepare,
    ))
}

fn resolve_entity_fields(
    entity_name: &str,
    cds_views: &[CdsViewDef],
    global_types: &HashMap<String, AbapType>,
) -> (Vec<String>, Vec<(String, AbapType)>) {
    if let Some(cv) = cds_views.iter().find(|v| v.name == entity_name) {
        let all: Vec<(String, AbapType)> = cv
            .row_type
            .fields
            .iter()
            .map(|f| (f.name.clone(), f.ty.clone()))
            .collect();
        let mut keys = Vec::new();
        for (idx, item) in cv.query.projections.iter().enumerate() {
            if let SelectItem::Expr {
                is_key: true,
                alias,
                expr,
            } = item
            {
                let kname = alias
                    .clone()
                    .or_else(|| crate::cds_lower::infer_default_col_name(expr))
                    .or_else(|| all.get(idx).map(|(n, _)| n.clone()));
                if let Some(k) = kname {
                    keys.push(k);
                }
            }
        }
        if keys.is_empty()
            && let Some((first_n, _)) = all.first()
        {
            keys.push(first_n.clone());
        }
        return (keys, all);
    }

    if let Some(AbapType::Struct(st)) = global_types.get(entity_name) {
        let all: Vec<(String, AbapType)> = st
            .fields
            .iter()
            .map(|f| (f.name.clone(), f.ty.clone()))
            .collect();
        let keys = all
            .first()
            .map(|(n, _)| vec![n.clone()])
            .unwrap_or_default();
        return (keys, all);
    }

    (Vec::new(), Vec::new())
}

fn build_entity_derived_types(
    entity_name: &str,
    key_fields: &[String],
    all_fields: &[(String, AbapType)],
    actions: &[RapActionDef],
    assoc_names: &[String],
    with_draft: bool,
) -> RapDerivedTypes {
    let pure_key_fields: Vec<StructField> = all_fields
        .iter()
        .filter(|(n, _)| key_fields.contains(n))
        .map(|(n, ty)| StructField {
            name: n.clone(),
            ty: ty.clone(),
        })
        .collect();
    let key_struct = Rc::new(StructType {
        name: Some(format!("%KEY_{entity_name}")),
        fields: pure_key_fields.clone(),
    });

    let mut key_struct_fields = pure_key_fields;
    if with_draft {
        key_struct_fields.push(StructField {
            name: "%IS_DRAFT".into(),
            ty: AbapType::Numc(2),
        });
    }

    let tky_struct = Rc::new(StructType {
        name: Some(format!("%TKY_{entity_name}")),
        fields: key_struct_fields.clone(),
    });

    let data_struct = Rc::new(StructType {
        name: Some(format!("%DATA_{entity_name}")),
        fields: all_fields
            .iter()
            .map(|(n, ty)| StructField {
                name: n.clone(),
                ty: ty.clone(),
            })
            .collect(),
    });

    // `%CONTROL` / `%ELEMENT`: one `n(2)` flag field per entity attribute (`01` = enabled, `00` = initial)
    let control_fields: Vec<StructField> = all_fields
        .iter()
        .map(|(n, _)| StructField {
            name: n.clone(),
            ty: AbapType::Numc(2),
        })
        .collect();
    let control_struct = Rc::new(StructType {
        name: Some(format!("%CONTROL_{entity_name}")),
        fields: control_fields,
    });

    // `%ACTION` flags struct for `%OP-%ACTION-<act>` and `%FEATURES-%ACTION-<act>` / `%ACTION-<act>`
    let mut action_flag_fields: Vec<StructField> = actions
        .iter()
        .map(|a| StructField {
            name: a.name.clone(),
            ty: AbapType::Numc(2),
        })
        .collect();
    for builtin_act in ["EDIT", "ACTIVATE", "DISCARD", "RESUME", "PREPARE"] {
        if !action_flag_fields.iter().any(|f| f.name == builtin_act) {
            action_flag_fields.push(StructField {
                name: builtin_act.into(),
                ty: AbapType::Numc(2),
            });
        }
    }
    let action_flags_struct = Rc::new(StructType {
        name: Some(format!("%ACTION_{entity_name}")),
        fields: action_flag_fields,
    });

    // `%ASSOC` flags struct for `%OP-%ASSOC-<assoc>` and `%FEATURES-%ASSOC-<assoc>` / `%ASSOC-<assoc>`
    let mut assoc_flag_fields: Vec<StructField> = Vec::with_capacity(assoc_names.len());
    for an in assoc_names {
        let norm = if an.starts_with('_') {
            an.clone()
        } else {
            format!("_{an}")
        };
        if !assoc_flag_fields.iter().any(|f| f.name == norm) {
            assoc_flag_fields.push(StructField {
                name: norm,
                ty: AbapType::Numc(2),
            });
        }
    }
    let assoc_flags_struct = Rc::new(StructType {
        name: Some(format!("%ASSOC_{entity_name}")),
        fields: assoc_flag_fields,
    });

    let op_struct = Rc::new(StructType {
        name: Some(format!("%OP_{entity_name}")),
        fields: vec![
            StructField {
                name: "%CREATE".into(),
                ty: AbapType::Numc(2),
            },
            StructField {
                name: "%UPDATE".into(),
                ty: AbapType::Numc(2),
            },
            StructField {
                name: "%DELETE".into(),
                ty: AbapType::Numc(2),
            },
            StructField {
                name: "%ACTION".into(),
                ty: AbapType::Struct(Rc::clone(&action_flags_struct)),
            },
            StructField {
                name: "%ASSOC".into(),
                ty: AbapType::Struct(Rc::clone(&assoc_flags_struct)),
            },
        ],
    });

    let features_sub_struct = Rc::new(StructType {
        name: Some(format!("%FEATURES_{entity_name}")),
        fields: vec![
            StructField {
                name: "%CREATE".into(),
                ty: AbapType::Numc(2),
            },
            StructField {
                name: "%UPDATE".into(),
                ty: AbapType::Numc(2),
            },
            StructField {
                name: "%DELETE".into(),
                ty: AbapType::Numc(2),
            },
            StructField {
                name: "%ACTION".into(),
                ty: AbapType::Struct(Rc::clone(&action_flags_struct)),
            },
            StructField {
                name: "%FIELD".into(),
                ty: AbapType::Struct(Rc::clone(&control_struct)),
            },
            StructField {
                name: "%ASSOC".into(),
                ty: AbapType::Struct(Rc::clone(&assoc_flags_struct)),
            },
        ],
    });

    // `key_row` (`TYPE LINE OF TABLE FOR DELETE / ACTION IMPORT / KEY`)
    let mut key_row_fields = vec![
        StructField {
            name: "%CID".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%CID_REF".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
        StructField {
            name: "%KEY".into(),
            ty: AbapType::Struct(Rc::clone(&key_struct)),
        },
    ];
    key_row_fields.extend(key_struct_fields.clone());
    // Default `%PARAM` struct containing `%IS_DRAFT` (for factory actions like `copyTravel`)
    let default_param_struct = Rc::new(StructType {
        name: Some(format!("%PARAM_{entity_name}")),
        fields: vec![StructField {
            name: "%IS_DRAFT".into(),
            ty: AbapType::Numc(2),
        }],
    });
    key_row_fields.push(StructField {
        name: "%PARAM".into(),
        ty: AbapType::Struct(default_param_struct),
    });
    let key_row = Rc::new(StructType {
        name: Some(format!("KEY FOR {entity_name}")),
        fields: key_row_fields,
    });

    // `create_row` (`%CID`, `%KEY`, `%TKY`, `%DATA`, `%IS_DRAFT`?, all entity fields, `%CONTROL`)
    let mut create_fields = vec![
        StructField {
            name: "%CID".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
        StructField {
            name: "%KEY".into(),
            ty: AbapType::Struct(Rc::clone(&key_struct)),
        },
        StructField {
            name: "%DATA".into(),
            ty: AbapType::Struct(Rc::clone(&data_struct)),
        },
    ];
    if with_draft {
        create_fields.push(StructField {
            name: "%IS_DRAFT".into(),
            ty: AbapType::Numc(2),
        });
    }
    for (n, ty) in all_fields {
        create_fields.push(StructField {
            name: n.clone(),
            ty: ty.clone(),
        });
    }
    create_fields.push(StructField {
        name: "%CONTROL".into(),
        ty: AbapType::Struct(Rc::clone(&control_struct)),
    });
    let create_row = Rc::new(StructType {
        name: Some(format!("STRUCTURE FOR CREATE {entity_name}")),
        fields: create_fields,
    });

    // `update_row` (`%CID_REF`, `%TKY`, `%KEY`, `%DATA`, `%IS_DRAFT`?, all entity fields, `%CONTROL`)
    let mut update_fields = vec![
        StructField {
            name: "%CID_REF".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
        StructField {
            name: "%KEY".into(),
            ty: AbapType::Struct(Rc::clone(&key_struct)),
        },
        StructField {
            name: "%DATA".into(),
            ty: AbapType::Struct(Rc::clone(&data_struct)),
        },
    ];
    if with_draft {
        update_fields.push(StructField {
            name: "%IS_DRAFT".into(),
            ty: AbapType::Numc(2),
        });
    }
    for (n, ty) in all_fields {
        update_fields.push(StructField {
            name: n.clone(),
            ty: ty.clone(),
        });
    }
    update_fields.push(StructField {
        name: "%CONTROL".into(),
        ty: AbapType::Struct(Rc::clone(&control_struct)),
    });
    let update_row = Rc::new(StructType {
        name: Some(format!("STRUCTURE FOR UPDATE {entity_name}")),
        fields: update_fields,
    });

    // `read_result_row` (`%TKY`, `%KEY`, `%DATA`, `%IS_DRAFT`?, + all entity fields)
    let mut read_res_fields = vec![
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
        StructField {
            name: "%KEY".into(),
            ty: AbapType::Struct(Rc::clone(&key_struct)),
        },
        StructField {
            name: "%DATA".into(),
            ty: AbapType::Struct(Rc::clone(&data_struct)),
        },
    ];
    if with_draft {
        read_res_fields.push(StructField {
            name: "%IS_DRAFT".into(),
            ty: AbapType::Numc(2),
        });
    }
    for (n, ty) in all_fields {
        read_res_fields.push(StructField {
            name: n.clone(),
            ty: ty.clone(),
        });
    }
    let read_result_row = Rc::new(StructType {
        name: Some(format!("STRUCTURE FOR READ RESULT {entity_name}")),
        fields: read_res_fields.clone(),
    });

    // ABAP 2611/2027 `read_changes_row` (`%TKY`, `%IS_DRAFT`?, `%CHG` c(1), all entity fields, `%CONTROL`)
    let mut read_chg_fields = vec![StructField {
        name: "%TKY".into(),
        ty: AbapType::Struct(Rc::clone(&tky_struct)),
    }];
    if with_draft {
        read_chg_fields.push(StructField {
            name: "%IS_DRAFT".into(),
            ty: AbapType::Numc(2),
        });
    }
    read_chg_fields.push(StructField {
        name: "%CHG".into(),
        ty: AbapType::Char(1),
    });
    for (n, ty) in all_fields {
        read_chg_fields.push(StructField {
            name: n.clone(),
            ty: ty.clone(),
        });
    }
    read_chg_fields.push(StructField {
        name: "%CONTROL".into(),
        ty: AbapType::Struct(Rc::clone(&control_struct)),
    });
    let read_changes_row = Rc::new(StructType {
        name: Some(format!("STRUCTURE FOR READ CHANGES {entity_name}")),
        fields: read_chg_fields,
    });

    // `action_result_row` (`%CID_REF`, `%TKY`, `%KEY`, `%PARAM` = entity structure, plus direct key fields)
    let param_struct = Rc::new(StructType {
        name: Some(entity_name.to_string()),
        fields: read_res_fields,
    });
    let mut act_res_fields = vec![
        StructField {
            name: "%CID_REF".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
        StructField {
            name: "%KEY".into(),
            ty: AbapType::Struct(Rc::clone(&key_struct)),
        },
    ];
    act_res_fields.extend(key_struct_fields.clone());
    act_res_fields.push(StructField {
        name: "%PARAM".into(),
        ty: AbapType::Struct(param_struct),
    });
    let action_result_row = Rc::new(StructType {
        name: Some(format!("STRUCTURE FOR ACTION RESULT {entity_name}")),
        fields: act_res_fields,
    });

    // `instance_features_row` (`%TKY`, `%KEY`, `%IS_DRAFT`?, `%FEATURES`, `%CREATE`, `%UPDATE`, `%DELETE`, `%ACTION`, `%FIELD`)
    let mut feat_row_fields = vec![
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
        StructField {
            name: "%KEY".into(),
            ty: AbapType::Struct(Rc::clone(&key_struct)),
        },
    ];
    feat_row_fields.extend(key_struct_fields.clone());
    feat_row_fields.push(StructField {
        name: "%FEATURES".into(),
        ty: AbapType::Struct(Rc::clone(&features_sub_struct)),
    });
    feat_row_fields.push(StructField {
        name: "%CREATE".into(),
        ty: AbapType::Numc(2),
    });
    feat_row_fields.push(StructField {
        name: "%UPDATE".into(),
        ty: AbapType::Numc(2),
    });
    feat_row_fields.push(StructField {
        name: "%DELETE".into(),
        ty: AbapType::Numc(2),
    });
    feat_row_fields.push(StructField {
        name: "%ACTION".into(),
        ty: AbapType::Struct(Rc::clone(&action_flags_struct)),
    });
    feat_row_fields.push(StructField {
        name: "%FIELD".into(),
        ty: AbapType::Struct(Rc::clone(&control_struct)),
    });
    feat_row_fields.push(StructField {
        name: "%ASSOC".into(),
        ty: AbapType::Struct(Rc::clone(&assoc_flags_struct)),
    });
    let instance_features_row = Rc::new(StructType {
        name: Some(format!("STRUCTURE FOR INSTANCE FEATURES {entity_name}")),
        fields: feat_row_fields,
    });

    // `permissions_result_struct` (`GLOBAL`, `%GLOBAL`, `INSTANCES`, plus mirrored `%CREATE`, `%UPDATE`, `%DELETE`, `%ACTION`, `%FIELD`, `%ASSOC`)
    let permissions_result_struct = Rc::new(StructType {
        name: Some(format!("STRUCTURE FOR PERMISSIONS RESULT {entity_name}")),
        fields: vec![
            StructField {
                name: "GLOBAL".into(),
                ty: AbapType::Struct(Rc::clone(&features_sub_struct)),
            },
            StructField {
                name: "%GLOBAL".into(),
                ty: AbapType::Struct(Rc::clone(&features_sub_struct)),
            },
            StructField {
                name: "INSTANCES".into(),
                ty: std_tab(AbapType::Struct(Rc::clone(&instance_features_row))),
            },
            StructField {
                name: "%CREATE".into(),
                ty: AbapType::Numc(2),
            },
            StructField {
                name: "%UPDATE".into(),
                ty: AbapType::Numc(2),
            },
            StructField {
                name: "%DELETE".into(),
                ty: AbapType::Numc(2),
            },
            StructField {
                name: "%ACTION".into(),
                ty: AbapType::Struct(Rc::clone(&action_flags_struct)),
            },
            StructField {
                name: "%FIELD".into(),
                ty: AbapType::Struct(Rc::clone(&control_struct)),
            },
            StructField {
                name: "%ASSOC".into(),
                ty: AbapType::Struct(Rc::clone(&assoc_flags_struct)),
            },
        ],
    });

    // `hierarchy_struct` (all entity fields; child association tables appended in `populate_entity_associations`)
    let hierarchy_struct = Rc::new(StructType {
        name: Some(format!("STRUCTURE FOR HIERARCHY {entity_name}")),
        fields: all_fields
            .iter()
            .map(|(n, ty)| StructField {
                name: n.clone(),
                ty: ty.clone(),
            })
            .collect(),
    });

    // `mapped_row` (`%CID`, `%PID`, `%TMP`, `%TKY`, `%KEY`, key fields)
    let mut mapped_fields = vec![
        StructField {
            name: "%CID".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%PID".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TMP".into(),
            ty: AbapType::Struct(Rc::clone(&key_struct)),
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
        StructField {
            name: "%KEY".into(),
            ty: AbapType::Struct(Rc::clone(&key_struct)),
        },
    ];
    mapped_fields.extend(key_struct_fields.clone());
    let mapped_row = Rc::new(StructType {
        name: Some(format!("MAPPED LINE FOR {entity_name}")),
        fields: mapped_fields,
    });

    // `failed_row` (`%CID`, `%TKY`, `%KEY`, key fields, `%FAIL` = struct { CAUSE })
    let fail_struct = Rc::new(StructType {
        name: Some(format!("%FAIL_{entity_name}")),
        fields: vec![StructField {
            name: "CAUSE".into(),
            ty: AbapType::String,
        }],
    });
    let mut failed_fields = vec![
        StructField {
            name: "%CID".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
        StructField {
            name: "%KEY".into(),
            ty: AbapType::Struct(Rc::clone(&key_struct)),
        },
    ];
    failed_fields.extend(key_struct_fields.clone());
    failed_fields.push(StructField {
        name: "%FAIL".into(),
        ty: AbapType::Struct(fail_struct),
    });
    let failed_row = Rc::new(StructType {
        name: Some(format!("FAILED LINE FOR {entity_name}")),
        fields: failed_fields,
    });

    // `reported_row` (`%CID`, `%TKY`, `%KEY`, key fields, `%STATE_AREA`, `%MSG`, `%ELEMENT`, `%OP`)
    let mut reported_fields = vec![
        StructField {
            name: "%CID".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
        StructField {
            name: "%KEY".into(),
            ty: AbapType::Struct(Rc::clone(&key_struct)),
        },
    ];
    reported_fields.extend(key_struct_fields);
    reported_fields.push(StructField {
        name: "%STATE_AREA".into(),
        ty: AbapType::String,
    });
    reported_fields.push(StructField {
        name: "%MSG".into(),
        ty: AbapType::String,
    });
    reported_fields.push(StructField {
        name: "%ELEMENT".into(),
        ty: AbapType::Struct(Rc::clone(&control_struct)),
    });
    reported_fields.push(StructField {
        name: "%OP".into(),
        ty: AbapType::Struct(op_struct),
    });
    let reported_row = Rc::new(StructType {
        name: Some(format!("REPORTED LINE FOR {entity_name}")),
        fields: reported_fields,
    });

    RapDerivedTypes {
        tky_struct,
        key_struct,
        data_struct,
        control_struct,
        key_row,
        create_row,
        update_row,
        read_result_row,
        read_changes_row,
        action_result_row,
        instance_features_row,
        requested_features_struct: features_sub_struct,
        permissions_result_struct,
        hierarchy_struct,
        mapped_row,
        failed_row,
        reported_row,
    }
}

fn populate_entity_associations(
    entities: &mut [RapEntityBehavior],
    raw_assocs_per_entity: &[Vec<(String, bool, bool)>],
    cds_views: &[CdsViewDef],
    with_draft: bool,
) {
    let snapshot: Vec<RapEntityBehavior> = entities.to_vec();

    for (idx, ent) in entities.iter_mut().enumerate() {
        let cds_assocs = cds_views
            .iter()
            .find(|v| v.name == ent.entity_name)
            .map(|v| v.query.associations.clone())
            .unwrap_or_default();

        let mut pairs = raw_assocs_per_entity.get(idx).cloned().unwrap_or_default();
        // Also expose any CDS composition/association pointing to another entity in this BDEF
        for ca in &cds_assocs {
            if snapshot
                .iter()
                .any(|e| e.entity_name == ca.target || e.alias == ca.target)
                && !pairs.iter().any(|(n, _, _)| n == &ca.name)
            {
                pairs.push((ca.name.clone(), false, false));
            }
        }

        let mut built_assocs = Vec::new();
        for (raw_name, has_create, assoc_with_draft) in pairs {
            let assoc_name = if raw_name.starts_with('_') {
                raw_name
            } else {
                format!("_{raw_name}")
            };
            let Some(target_ent) = cds_assocs
                .iter()
                .find(|ca| ca.name == assoc_name)
                .and_then(|ca| {
                    snapshot
                        .iter()
                        .find(|e| e.entity_name == ca.target || e.alias == ca.target)
                })
                .or_else(|| {
                    let guess = assoc_name.trim_start_matches('_');
                    let singular = guess.strip_suffix('S').unwrap_or(guess);
                    snapshot.iter().find(|e| {
                        e.alias == guess
                            || e.entity_name.ends_with(guess)
                            || (!singular.is_empty()
                                && (e.alias == singular || e.entity_name.ends_with(singular)))
                    })
                })
            else {
                continue;
            };

            // Determine `(source_key, target_key)` join pairs from shared key/attribute names
            let mut join_keys = Vec::new();
            for sk in &ent.key_fields {
                if target_ent.all_fields.iter().any(|(tf, _)| tf == sk) {
                    join_keys.push((sk.clone(), sk.clone()));
                }
            }
            if join_keys.is_empty() {
                for tk in &target_ent.key_fields {
                    if ent.all_fields.iter().any(|(sf, _)| sf == tk) {
                        join_keys.push((tk.clone(), tk.clone()));
                    }
                }
            }

            // `STRUCTURE FOR CREATE <Parent>\<Assoc>`: `%CID_REF`, `%TKY`, parent keys (`%IS_DRAFT`?), `%TARGET`
            let mut cba_fields = vec![
                StructField {
                    name: "%CID_REF".into(),
                    ty: AbapType::String,
                },
                StructField {
                    name: "%TKY".into(),
                    ty: AbapType::Struct(Rc::clone(&ent.derived.tky_struct)),
                },
            ];
            for (n, ty) in &ent.all_fields {
                if ent.key_fields.contains(n) {
                    cba_fields.push(StructField {
                        name: n.clone(),
                        ty: ty.clone(),
                    });
                }
            }
            if with_draft {
                cba_fields.push(StructField {
                    name: "%IS_DRAFT".into(),
                    ty: AbapType::Numc(2),
                });
            }
            cba_fields.push(StructField {
                name: "%TARGET".into(),
                ty: std_tab(AbapType::Struct(Rc::clone(&target_ent.derived.create_row))),
            });
            let create_by_assoc_row = Rc::new(StructType {
                name: Some(format!(
                    "STRUCTURE FOR CREATE {}\\{assoc_name}",
                    ent.entity_name
                )),
                fields: cba_fields,
            });

            // `STRUCTURE FOR READ LINK <Parent>\<Assoc>`: `SOURCE` + `TARGET`
            let read_link_row = Rc::new(StructType {
                name: Some(format!(
                    "STRUCTURE FOR READ LINK {}\\{assoc_name}",
                    ent.entity_name
                )),
                fields: vec![
                    StructField {
                        name: "SOURCE".into(),
                        ty: AbapType::Struct(Rc::clone(&ent.derived.key_row)),
                    },
                    StructField {
                        name: "TARGET".into(),
                        ty: AbapType::Struct(Rc::clone(&target_ent.derived.key_row)),
                    },
                ],
            });

            built_assocs.push(RapAssocDef {
                name: assoc_name,
                target_entity: target_ent.entity_name.clone(),
                has_create,
                with_draft: assoc_with_draft,
                join_keys,
                create_by_assoc_row,
                read_link_row,
            });
        }
        ent.associations = built_assocs;

        // Rebuild derived types with final resolved association names so `%ASSOC` contains all associations
        if !ent.associations.is_empty() {
            let assoc_names: Vec<String> =
                ent.associations.iter().map(|a| a.name.clone()).collect();
            ent.derived = build_entity_derived_types(
                &ent.entity_name,
                &ent.key_fields,
                &ent.all_fields,
                &ent.actions,
                &assoc_names,
                with_draft,
            );
        }

        // Enrich `hierarchy_struct` with child association table components (for `abstract; with hierarchy;`)
        if !ent.associations.is_empty() {
            let mut hfields = ent.derived.hierarchy_struct.fields.clone();
            for assoc in &ent.associations {
                if let Some(te) = snapshot
                    .iter()
                    .find(|e| e.entity_name == assoc.target_entity)
                    && !hfields.iter().any(|f| f.name == assoc.name)
                {
                    hfields.push(StructField {
                        name: assoc.name.clone(),
                        ty: std_tab(AbapType::Struct(Rc::clone(&te.derived.hierarchy_struct))),
                    });
                }
            }
            ent.derived.hierarchy_struct = Rc::new(StructType {
                name: ent.derived.hierarchy_struct.name.clone(),
                fields: hfields,
            });
        }
    }

    attach_path_components(entities);
}

/// Synthesize `%PATH` (containing one `%TKY`-typed field per entity alias in the BDEF)
/// onto `reported_row` and `failed_row` for every entity in the BDEF.
fn attach_path_components(entities: &mut [RapEntityBehavior]) {
    let path_fields: Vec<StructField> = entities
        .iter()
        .map(|e| StructField {
            name: e.alias.clone(),
            ty: AbapType::Struct(Rc::clone(&e.derived.tky_struct)),
        })
        .collect();
    if path_fields.is_empty() {
        return;
    }
    for ent in entities.iter_mut() {
        let path_struct = Rc::new(StructType {
            name: Some(format!("%PATH_{}", ent.entity_name)),
            fields: path_fields.clone(),
        });
        let mut rep_fields = ent.derived.reported_row.fields.clone();
        if !rep_fields.iter().any(|f| f.name == "%PATH") {
            rep_fields.push(StructField {
                name: "%PATH".into(),
                ty: AbapType::Struct(Rc::clone(&path_struct)),
            });
            ent.derived.reported_row = Rc::new(StructType {
                name: ent.derived.reported_row.name.clone(),
                fields: rep_fields,
            });
        }
        let mut fail_fields = ent.derived.failed_row.fields.clone();
        if !fail_fields.iter().any(|f| f.name == "%PATH") {
            fail_fields.push(StructField {
                name: "%PATH".into(),
                ty: AbapType::Struct(path_struct),
            });
            ent.derived.failed_row = Rc::new(StructType {
                name: ent.derived.failed_row.name.clone(),
                fields: fail_fields,
            });
        }
    }
}

fn register_bdef_derived_types(
    root_entity: &str,
    is_projection: bool,
    entities: &[RapEntityBehavior],
    mapped_resp: &Rc<StructType>,
    failed_resp: &Rc<StructType>,
    reported_resp: &Rc<StructType>,
    global_types: &mut HashMap<String, AbapType>,
) {
    let mut insert_type = |k: String, v: AbapType| {
        if is_projection {
            global_types.entry(k).or_insert(v);
        } else {
            global_types.insert(k, v);
        }
    };

    for key_root in std::iter::once(root_entity.to_string()).chain(
        entities
            .iter()
            .flat_map(|e| [e.entity_name.clone(), e.alias.clone()]),
    ) {
        insert_type(
            format!("RAP::RESPONSE_MAPPED::{key_root}"),
            AbapType::Struct(Rc::clone(mapped_resp)),
        );
        insert_type(
            format!("RAP::RESPONSE_FAILED::{key_root}"),
            AbapType::Struct(Rc::clone(failed_resp)),
        );
        insert_type(
            format!("RAP::RESPONSE_REPORTED::{key_root}"),
            AbapType::Struct(Rc::clone(reported_resp)),
        );
    }

    for ent in entities {
        for key in [
            ent.entity_name.clone(),
            ent.alias.clone(),
            format!("{root_entity}\\{}", ent.alias),
            format!("{root_entity}~{}", ent.alias),
        ] {
            insert_type(
                format!("RAP::TABLE_FOR_CREATE::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.create_row))),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_CREATE::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.create_row)),
            );
            insert_type(
                format!("RAP::TABLE_FOR_UPDATE::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.update_row))),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_UPDATE::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.update_row)),
            );
            insert_type(
                format!("RAP::TABLE_FOR_DELETE::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.key_row))),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_DELETE::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.key_row)),
            );
            insert_type(
                format!("RAP::TABLE_FOR_READ_IMPORT::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.key_row))),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_READ_IMPORT::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.key_row)),
            );
            insert_type(
                format!("RAP::TABLE_FOR_READ_RESULT::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.read_result_row))),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_READ_RESULT::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.read_result_row)),
            );
            insert_type(
                format!("RAP::TABLE_FOR_READ_CHANGES::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.read_changes_row))),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_READ_CHANGES::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.read_changes_row)),
            );
            insert_type(
                format!("RAP::TABLE_FOR_KEY::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.key_row))),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_KEY::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.key_row)),
            );
            insert_type(
                format!("RAP::TABLE_FOR_ACTION_RESULT::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.action_result_row))),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_ACTION_RESULT::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.action_result_row)),
            );
            insert_type(
                format!("RAP::TABLE_FOR_INSTANCE_FEATURES::{key}"),
                std_tab(AbapType::Struct(Rc::clone(
                    &ent.derived.instance_features_row,
                ))),
            );
            insert_type(
                format!("RAP::TABLE_FOR_INSTANCE_AUTHORIZATION::{key}"),
                std_tab(AbapType::Struct(Rc::clone(
                    &ent.derived.instance_features_row,
                ))),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_REQUESTED_FEATURES::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.requested_features_struct)),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_GLOBAL_AUTHORIZATION::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.requested_features_struct)),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_GLOBAL_FEATURES::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.requested_features_struct)),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_PERMISSIONS_REQUEST::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.requested_features_struct)),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_PERMISSIONS_RESULT::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.permissions_result_struct)),
            );
            insert_type(
                format!("RAP::TABLE_FOR_PERMISSIONS_RESULT::{key}"),
                std_tab(AbapType::Struct(Rc::clone(
                    &ent.derived.instance_features_row,
                ))),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_HIERARCHY::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.hierarchy_struct)),
            );
            insert_type(
                format!("RAP::TABLE_FOR_HIERARCHY::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.hierarchy_struct))),
            );
        }

        // Register `TABLE / STRUCTURE FOR (CREATE | READ LINK | READ RESULT | READ IMPORT) <Parent>\<Assoc>`
        for assoc in &ent.associations {
            let target_ent = entities
                .iter()
                .find(|e| e.entity_name == assoc.target_entity);
            let bare_assoc = assoc.name.trim_start_matches('_');
            for parent_key in [&ent.entity_name, &ent.alias] {
                for assoc_suffix in [assoc.name.as_str(), bare_assoc] {
                    let qual = format!("{parent_key}\\{assoc_suffix}");
                    insert_type(
                        format!("RAP::TABLE_FOR_CREATE::{qual}"),
                        std_tab(AbapType::Struct(Rc::clone(&assoc.create_by_assoc_row))),
                    );
                    insert_type(
                        format!("RAP::STRUCT_FOR_CREATE::{qual}"),
                        AbapType::Struct(Rc::clone(&assoc.create_by_assoc_row)),
                    );
                    insert_type(
                        format!("RAP::TABLE_FOR_READ_LINK::{qual}"),
                        std_tab(AbapType::Struct(Rc::clone(&assoc.read_link_row))),
                    );
                    insert_type(
                        format!("RAP::STRUCT_FOR_READ_LINK::{qual}"),
                        AbapType::Struct(Rc::clone(&assoc.read_link_row)),
                    );
                    insert_type(
                        format!("RAP::TABLE_FOR_READ_IMPORT::{qual}"),
                        std_tab(AbapType::Struct(Rc::clone(&ent.derived.key_row))),
                    );
                    if let Some(te) = target_ent {
                        insert_type(
                            format!("RAP::TABLE_FOR_READ_RESULT::{qual}"),
                            std_tab(AbapType::Struct(Rc::clone(&te.derived.read_result_row))),
                        );
                    }
                }
            }
        }
    }

    register_bdef_action_import_types(root_entity, entities, global_types);
    register_bdef_function_types(root_entity, entities, global_types);
    register_bdef_event_types(root_entity, entities, global_types);
}

fn register_bdef_action_import_types(
    root_entity: &str,
    entities: &[RapEntityBehavior],
    global_types: &mut HashMap<String, AbapType>,
) {
    for ent in entities {
        for act in &ent.actions {
            if let Some(param_ent_name) = &act.param_entity
                && let Some(param_ty) = global_types
                    .get(&format!("RAP::STRUCT_FOR_HIERARCHY::{param_ent_name}"))
                    .or_else(|| global_types.get(param_ent_name))
                    .cloned()
            {
                let mut fields: Vec<StructField> = ent
                    .derived
                    .key_row
                    .fields
                    .iter()
                    .filter(|f| f.name != "%PARAM")
                    .cloned()
                    .collect();
                fields.push(StructField {
                    name: "%PARAM".into(),
                    ty: param_ty,
                });
                let act_imp_row = Rc::new(StructType {
                    name: Some(format!("ACTION IMPORT {}~{}", ent.entity_name, act.name)),
                    fields,
                });
                let tab = std_tab(AbapType::Struct(Rc::clone(&act_imp_row)));
                let struc = AbapType::Struct(act_imp_row);
                for key in [
                    ent.entity_name.clone(),
                    ent.alias.clone(),
                    format!("{root_entity}\\{}", ent.alias),
                ] {
                    global_types.insert(
                        format!("RAP::TABLE_FOR_ACTION_IMPORT::{key}~{}", act.name),
                        tab.clone(),
                    );
                    global_types.insert(
                        format!("RAP::STRUCT_FOR_ACTION_IMPORT::{key}~{}", act.name),
                        struc.clone(),
                    );
                }
            }
            if let Some(res_ent_name) = &act.result_entity
                && let Some(res_param_ty) = global_types
                    .get(&format!("RAP::STRUCT_FOR_HIERARCHY::{res_ent_name}"))
                    .or_else(|| global_types.get(res_ent_name))
                    .cloned()
            {
                let mut fields: Vec<StructField> = ent
                    .derived
                    .action_result_row
                    .fields
                    .iter()
                    .filter(|f| f.name != "%PARAM")
                    .cloned()
                    .collect();
                fields.push(StructField {
                    name: "%PARAM".into(),
                    ty: res_param_ty,
                });
                let act_res_row = Rc::new(StructType {
                    name: Some(format!("ACTION RESULT {}~{}", ent.entity_name, act.name)),
                    fields,
                });
                let tab = std_tab(AbapType::Struct(Rc::clone(&act_res_row)));
                let struc = AbapType::Struct(act_res_row);
                for key in [
                    ent.entity_name.clone(),
                    ent.alias.clone(),
                    format!("{root_entity}\\{}", ent.alias),
                ] {
                    global_types.insert(
                        format!("RAP::TABLE_FOR_ACTION_RESULT::{key}~{}", act.name),
                        tab.clone(),
                    );
                    global_types.insert(
                        format!("RAP::STRUCT_FOR_ACTION_RESULT::{key}~{}", act.name),
                        struc.clone(),
                    );
                }
            }
        }
    }
}

fn register_bdef_function_types(
    root_entity: &str,
    entities: &[RapEntityBehavior],
    global_types: &mut HashMap<String, AbapType>,
) {
    for ent in entities {
        for func in &ent.functions {
            // Import row type: key_row (with optional custom `%PARAM`)
            let imp_row = if let Some(param_ent_name) = &func.parameter_entity
                && let Some(param_ty) = global_types
                    .get(&format!("RAP::STRUCT_FOR_HIERARCHY::{param_ent_name}"))
                    .or_else(|| global_types.get(param_ent_name))
                    .cloned()
            {
                let mut fields: Vec<StructField> = ent
                    .derived
                    .key_row
                    .fields
                    .iter()
                    .filter(|f| f.name != "%PARAM")
                    .cloned()
                    .collect();
                fields.push(StructField {
                    name: "%PARAM".into(),
                    ty: param_ty,
                });
                Rc::new(StructType {
                    name: Some(format!("FUNCTION IMPORT {}~{}", ent.entity_name, func.name)),
                    fields,
                })
            } else {
                Rc::clone(&ent.derived.key_row)
            };

            // Result row type: action_result_row (with optional custom `result_entity` `%PARAM`)
            let res_row = if let Some(res_ent_name) = &func.result_entity
                && let Some(res_param_ty) = global_types
                    .get(&format!("RAP::STRUCT_FOR_HIERARCHY::{res_ent_name}"))
                    .or_else(|| global_types.get(res_ent_name))
                    .cloned()
            {
                let mut fields: Vec<StructField> = ent
                    .derived
                    .action_result_row
                    .fields
                    .iter()
                    .filter(|f| f.name != "%PARAM")
                    .cloned()
                    .collect();
                fields.push(StructField {
                    name: "%PARAM".into(),
                    ty: res_param_ty,
                });
                Rc::new(StructType {
                    name: Some(format!("FUNCTION RESULT {}~{}", ent.entity_name, func.name)),
                    fields,
                })
            } else {
                Rc::clone(&ent.derived.action_result_row)
            };

            let imp_tab = std_tab(AbapType::Struct(Rc::clone(&imp_row)));
            let imp_struct = AbapType::Struct(imp_row);
            let res_tab = std_tab(AbapType::Struct(Rc::clone(&res_row)));
            let res_struct = AbapType::Struct(res_row);
            for key in [
                ent.entity_name.clone(),
                ent.alias.clone(),
                format!("{root_entity}\\{}", ent.alias),
            ] {
                global_types.insert(
                    format!("RAP::TABLE_FOR_FUNCTION_IMPORT::{key}~{}", func.name),
                    imp_tab.clone(),
                );
                global_types.insert(
                    format!("RAP::STRUCT_FOR_FUNCTION_IMPORT::{key}~{}", func.name),
                    imp_struct.clone(),
                );
                global_types.insert(
                    format!("RAP::TABLE_FOR_FUNCTION_RESULT::{key}~{}", func.name),
                    res_tab.clone(),
                );
                global_types.insert(
                    format!("RAP::STRUCT_FOR_FUNCTION_RESULT::{key}~{}", func.name),
                    res_struct.clone(),
                );
            }
        }
    }
}

fn register_bdef_event_types(
    root_entity: &str,
    entities: &[RapEntityBehavior],
    global_types: &mut HashMap<String, AbapType>,
) {
    for ent in entities {
        for ev in &ent.events {
            let mut fields: Vec<StructField> = ent
                .derived
                .key_row
                .fields
                .iter()
                .filter(|f| f.name != "%PARAM")
                .cloned()
                .collect();
            if let Some(param_ent_name) = &ev.param_entity
                && let Some(param_ty) = global_types
                    .get(&format!("RAP::STRUCT_FOR_HIERARCHY::{param_ent_name}"))
                    .or_else(|| global_types.get(param_ent_name))
                    .cloned()
            {
                if let AbapType::Struct(pst) = &param_ty {
                    for pf in &pst.fields {
                        if !fields.iter().any(|ef| ef.name == pf.name) {
                            fields.push(pf.clone());
                        }
                    }
                }
                fields.push(StructField {
                    name: "%PARAM".into(),
                    ty: param_ty,
                });
            }
            let ev_row = Rc::new(StructType {
                name: Some(format!("EVENT {}~{}", ent.entity_name, ev.name)),
                fields,
            });
            let tab = std_tab(AbapType::Struct(Rc::clone(&ev_row)));
            let struc = AbapType::Struct(ev_row);
            for key in [
                ent.entity_name.clone(),
                ent.alias.clone(),
                format!("{root_entity}\\{}", ent.alias),
            ] {
                global_types.insert(
                    format!("RAP::TABLE_FOR_EVENT::{key}~{}", ev.name),
                    tab.clone(),
                );
                global_types.insert(
                    format!("RAP::STRUCT_FOR_EVENT::{key}~{}", ev.name),
                    struc.clone(),
                );
            }
        }
    }
}

fn std_tab(row_type: AbapType) -> AbapType {
    AbapType::Table(Rc::new(TableType {
        kind: TableKind::Standard,
        row_type,
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    }))
}

#[allow(clippy::too_many_arguments)]
fn parse_field_characteristics(
    node: &SyntaxNode,
    readonly: &mut Vec<String>,
    readonly_update: &mut Vec<String>,
    mandatory: &mut Vec<String>,
    mandatory_create: &mut Vec<String>,
    suppressed: &mut Vec<String>,
    features_instance: &mut Vec<String>,
    numbering_managed: &mut Vec<String>,
) {
    // `field ( readonly, readonly : update, mandatory : create, suppress, features : instance, numbering : managed ) TravelId, ...;`
    let mut inside_parens = String::new();
    let mut after_parens = Vec::new();
    let mut seen_group = false;

    for child in node.children_with_tokens() {
        match child {
            NodeOrToken::Node(n) if n.kind() == K::Group => {
                if !inside_parens.is_empty() {
                    inside_parens.push(',');
                }
                let raw = n.text().to_string();
                let trimmed = raw
                    .trim()
                    .strip_prefix('(')
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or(&raw);
                inside_parens.push_str(&trimmed.to_ascii_lowercase());
                seen_group = true;
            }
            NodeOrToken::Token(t) if seen_group && t.kind() == K::Ident => {
                after_parens.push(t.text().to_ascii_uppercase());
            }
            _ => {}
        }
    }

    let mut is_ro = false;
    let mut is_ro_upd = false;
    let mut is_mand = false;
    let mut is_mand_create = false;
    let mut is_suppress = false;
    let mut is_feat_inst = false;
    let mut is_num_managed = false;

    for item in inside_parens.split(',') {
        let parts: Vec<&str> = item
            .split(|c: char| c.is_whitespace() || c == ':')
            .filter(|s| !s.is_empty())
            .collect();
        match parts.as_slice() {
            ["readonly"] => is_ro = true,
            ["readonly", "update"] => is_ro_upd = true,
            ["mandatory"] => is_mand = true,
            ["mandatory", "create"] => is_mand_create = true,
            ["suppress"] => is_suppress = true,
            ["features", "instance"] => is_feat_inst = true,
            ["numbering", "managed"] => is_num_managed = true,
            _ => {
                if parts.first().copied() == Some("readonly") {
                    if parts.contains(&"update") {
                        is_ro_upd = true;
                    } else {
                        is_ro = true;
                    }
                } else if parts.first().copied() == Some("mandatory") {
                    if parts.contains(&"create") {
                        is_mand_create = true;
                    } else {
                        is_mand = true;
                    }
                } else if parts.first().copied() == Some("suppress") {
                    is_suppress = true;
                } else if parts.contains(&"features") && parts.contains(&"instance") {
                    is_feat_inst = true;
                } else if parts.contains(&"numbering") && parts.contains(&"managed") {
                    is_num_managed = true;
                }
            }
        }
    }

    for f in after_parens {
        if is_ro && !readonly.contains(&f) {
            readonly.push(f.clone());
        }
        if is_ro_upd && !readonly_update.contains(&f) {
            readonly_update.push(f.clone());
        }
        if is_mand && !mandatory.contains(&f) {
            mandatory.push(f.clone());
        }
        if is_mand_create && !mandatory_create.contains(&f) {
            mandatory_create.push(f.clone());
        }
        if is_suppress && !suppressed.contains(&f) {
            suppressed.push(f.clone());
        }
        if is_feat_inst && !features_instance.contains(&f) {
            features_instance.push(f.clone());
        }
        if is_num_managed && !numbering_managed.contains(&f) {
            numbering_managed.push(f);
        }
    }
}

fn stmt_has_instance_features(toks: &[String]) -> bool {
    toks.iter().any(|t| t.eq_ignore_ascii_case("features"))
        && toks.iter().any(|t| t.eq_ignore_ascii_case("instance"))
}

fn stmt_has_precheck(toks: &[String]) -> bool {
    toks.iter().any(|t| t.eq_ignore_ascii_case("precheck"))
}

fn stmt_has_augment(toks: &[String]) -> bool {
    toks.iter().any(|t| t.eq_ignore_ascii_case("augment"))
}

fn has_kw_pair(toks: &[String], kw1: &str, kw2: &str) -> bool {
    toks.windows(2)
        .any(|w| w[0].eq_ignore_ascii_case(kw1) && w[1].eq_ignore_ascii_case(kw2))
}

fn has_kw_triple(toks: &[String], kw1: &str, kw2: &str, kw3: &str) -> bool {
    toks.windows(3).any(|w| {
        w[0].eq_ignore_ascii_case(kw1)
            && w[1].eq_ignore_ascii_case(kw2)
            && w[2].eq_ignore_ascii_case(kw3)
    })
}

fn find_field_after_kw_pair(toks: &[String], kw1: &str, kw2: &str) -> Option<String> {
    let pos = toks
        .windows(2)
        .position(|w| w[0].eq_ignore_ascii_case(kw1) && w[1].eq_ignore_ascii_case(kw2))?;
    let cand = toks.get(pos + 2)?;
    if matches!(cand.as_str(), ";" | "{" | "(" | ")" | ",") {
        return None;
    }
    Some(cand.to_ascii_uppercase())
}

fn find_assoc_after_kw_triple(toks: &[String], kw1: &str, kw2: &str, kw3: &str) -> Option<String> {
    let pos = toks.windows(3).position(|w| {
        w[0].eq_ignore_ascii_case(kw1)
            && w[1].eq_ignore_ascii_case(kw2)
            && w[2].eq_ignore_ascii_case(kw3)
    })?;
    let cand = toks.get(pos + 3)?;
    if matches!(cand.as_str(), ";" | "{" | "(" | ")" | ",") {
        return None;
    }
    let norm = cand.trim_start_matches('\\').to_ascii_uppercase();
    if norm.starts_with('_') {
        Some(norm)
    } else {
        Some(format!("_{norm}"))
    }
}

fn parse_modifier_authorization(toks: &[String], start_idx: usize) -> Option<String> {
    let mut cur = start_idx;
    if !toks.get(cur).is_some_and(|t| t == "(") {
        return None;
    }
    let mut depth = 0i32;
    while cur < toks.len() {
        if toks[cur] == "(" {
            depth += 1;
        } else if toks[cur] == ")" {
            depth -= 1;
            if depth == 0 {
                break;
            }
        } else if toks[cur].eq_ignore_ascii_case("authorization") {
            let mut j = cur + 1;
            if toks.get(j).is_some_and(|t| t == ":") {
                j += 1;
            }
            if let Some(val) = toks.get(j)
                && !matches!(val.as_str(), ")" | ",")
            {
                return Some(val.to_ascii_uppercase());
            }
        }
        cur += 1;
    }
    None
}

fn parse_result_clause(toks: &[String]) -> (bool, bool, Option<String>, Option<String>) {
    // Returns `(returns_self, is_selective, result_entity, result_cardinality)`.
    let mut returns_self = toks.iter().any(|t| t.eq_ignore_ascii_case("$self"));
    let mut is_selective = false;
    let mut result_entity = None;
    let mut result_cardinality = None;

    if let Some(rpos) = toks.iter().position(|t| t.eq_ignore_ascii_case("result")) {
        let mut i = rpos + 1;
        while i < toks.len() {
            let t = &toks[i];
            if matches!(t.as_str(), ";" | "{") {
                break;
            }
            if t.eq_ignore_ascii_case("selective") {
                is_selective = true;
                i += 1;
                continue;
            }
            if t == "[" {
                let mut card = String::from("[");
                i += 1;
                while i < toks.len() && toks[i] != "]" {
                    card.push_str(&toks[i]);
                    i += 1;
                }
                if i < toks.len() && toks[i] == "]" {
                    card.push(']');
                    i += 1;
                }
                result_cardinality = Some(card);
                continue;
            }
            if t.eq_ignore_ascii_case("$self") {
                returns_self = true;
                i += 1;
                continue;
            }
            if t.eq_ignore_ascii_case("entity") {
                i += 1;
                continue;
            }
            if result_entity.is_none() && !returns_self {
                // Collect qualified entity name (supporting `/dmo/...` namespaces)
                let mut ename = String::new();
                while i < toks.len() && !matches!(toks[i].as_str(), ";" | "{" | "}") {
                    ename.push_str(&toks[i].to_ascii_uppercase());
                    let cur_t = &toks[i];
                    i += 1;
                    if !cur_t.ends_with('/') && toks.get(i).is_none_or(|nxt| !nxt.starts_with('/'))
                    {
                        break;
                    }
                }
                if !ename.is_empty() {
                    result_entity = Some(ename);
                }
                continue;
            }
            i += 1;
        }
    } else if let Some(bpos) = toks.iter().position(|t| t == "[") {
        // e.g. `factory action copyTravel [1];`
        let mut card = String::from("[");
        let mut i = bpos + 1;
        while i < toks.len() && toks[i] != "]" {
            card.push_str(&toks[i]);
            i += 1;
        }
        if i < toks.len() && toks[i] == "]" {
            card.push(']');
        }
        result_cardinality = Some(card);
    }

    (
        returns_self,
        is_selective,
        result_entity,
        result_cardinality,
    )
}

fn find_entity_after_parameter(toks: &[String]) -> Option<String> {
    let pos = toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("parameter"))?;
    let mut i = pos + 1;
    if toks
        .get(i)
        .is_some_and(|t| t.eq_ignore_ascii_case("entity"))
    {
        i += 1;
    }
    let mut name = String::new();
    while let Some(t) = toks.get(i) {
        if matches!(
            t.to_ascii_lowercase().as_str(),
            "result" | ";" | "{" | "}" | "selective"
        ) {
            break;
        }
        name.push_str(&t.to_ascii_uppercase());
        i += 1;
        if !t.ends_with('/') && toks.get(i).is_none_or(|nxt| !nxt.starts_with('/')) {
            break;
        }
    }
    (!name.is_empty()).then_some(name)
}

fn parse_authorization_flags(toks: &[String]) -> (bool, bool) {
    let Some(pos) = toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("authorization"))
    else {
        return (false, false);
    };
    let mut global = false;
    let mut instance = false;
    let mut i = pos + 1;
    // Skip optional `master` / `dependent` / `by`
    if toks
        .get(i)
        .is_some_and(|t| t.eq_ignore_ascii_case("master"))
    {
        i += 1;
    }
    if toks.get(i).is_some_and(|t| t == "(") {
        i += 1;
        while let Some(t) = toks.get(i) {
            if t == ")" {
                break;
            }
            if t.eq_ignore_ascii_case("global") {
                global = true;
            } else if t.eq_ignore_ascii_case("instance") {
                instance = true;
            }
            i += 1;
        }
    }
    (global, instance)
}

fn parse_event_stmt(toks: &[String]) -> Option<RapEventDef> {
    let ev_pos = toks.iter().position(|t| t.eq_ignore_ascii_case("event"))?;
    let name = toks.get(ev_pos + 1)?.to_ascii_uppercase();
    if name == ";" || name.is_empty() {
        return None;
    }
    let param_entity = toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("parameter"))
        .and_then(|p| toks.get(p + 1))
        .filter(|s| *s != ";")
        .map(|s| s.to_ascii_uppercase());
    Some(RapEventDef { name, param_entity })
}

fn parse_side_effects_block(stmt: &Stmt) -> Vec<RapSideEffectDef> {
    let mut out = Vec::new();
    for sub in stmt.statements() {
        let stoks = stmt_tokens(sub.syntax());
        let Some(aff_pos) = stoks.iter().position(|t| t.eq_ignore_ascii_case("affects")) else {
            continue;
        };
        let lhs = &stoks[..aff_pos];
        let rhs = &stoks[aff_pos + 1..];

        let mut sources = Vec::new();
        let mut src_kind = "field";
        let mut i = 0;
        while i < lhs.len() {
            let t = &lhs[i];
            if t == "," || t == "(" || t == ")" || t == ";" {
                i += 1;
                continue;
            }
            if t.eq_ignore_ascii_case("field") {
                src_kind = "field";
                i += 1;
                continue;
            }
            if t.eq_ignore_ascii_case("determine")
                && lhs
                    .get(i + 1)
                    .is_some_and(|n| n.eq_ignore_ascii_case("action"))
            {
                src_kind = "determine_action";
                i += 2;
                continue;
            }
            if t.eq_ignore_ascii_case("action") {
                src_kind = "action";
                i += 1;
                continue;
            }
            if t.eq_ignore_ascii_case("event") {
                src_kind = "event";
                i += 1;
                continue;
            }
            if t.eq_ignore_ascii_case("entity") {
                src_kind = "entity";
                i += 1;
                continue;
            }
            if t.eq_ignore_ascii_case("executed") || t.eq_ignore_ascii_case("on") {
                i += 1;
                continue;
            }
            let up = t.trim_start_matches('\\').to_ascii_uppercase();
            match src_kind {
                "field" => sources.push(RapSideEffectSource::Field(up)),
                "action" => sources.push(RapSideEffectSource::Action(up)),
                "determine_action" => sources.push(RapSideEffectSource::DetermineAction(up)),
                "event" => sources.push(RapSideEffectSource::Event(up)),
                "entity" => sources.push(RapSideEffectSource::Entity(up)),
                _ => {}
            }
            i += 1;
        }

        let mut targets = Vec::new();
        let mut tgt_kind = "field";
        let mut j = 0;
        while j < rhs.len() {
            let t = &rhs[j];
            if t == "," || t == ";" {
                j += 1;
                continue;
            }
            if t.eq_ignore_ascii_case("$self") {
                targets.push(RapSideEffectTarget::SelfEntity);
                j += 1;
                continue;
            }
            if t.eq_ignore_ascii_case("messages") {
                targets.push(RapSideEffectTarget::Messages);
                j += 1;
                continue;
            }
            if t.eq_ignore_ascii_case("field") {
                tgt_kind = "field";
                j += 1;
                continue;
            }
            if t.eq_ignore_ascii_case("entity") {
                tgt_kind = "entity";
                j += 1;
                continue;
            }
            if t.eq_ignore_ascii_case("permissions") {
                j += 1;
                if rhs.get(j).is_some_and(|n| n == "(") {
                    j += 1;
                    let mut inner = Vec::new();
                    let mut depth = 1i32;
                    while j < rhs.len() && depth > 0 {
                        if rhs[j] == "(" {
                            depth += 1;
                        } else if rhs[j] == ")" {
                            depth -= 1;
                            if depth == 0 {
                                j += 1;
                                break;
                            }
                        } else {
                            inner.push(rhs[j].clone());
                        }
                        j += 1;
                    }
                    targets.push(RapSideEffectTarget::Permissions(Some(inner.join(" "))));
                } else {
                    targets.push(RapSideEffectTarget::Permissions(None));
                }
                continue;
            }
            if t == "(" || t == ")" {
                j += 1;
                continue;
            }
            let up = t.trim_start_matches('\\').to_ascii_uppercase();
            match tgt_kind {
                "field" => targets.push(RapSideEffectTarget::Field(up)),
                "entity" => targets.push(RapSideEffectTarget::Entity(up)),
                _ => {}
            }
            j += 1;
        }

        if !sources.is_empty() && !targets.is_empty() {
            out.push(RapSideEffectDef { sources, targets });
        }
    }
    out
}

fn parse_action_stmt(stmt: &Stmt, toks: &[String], is_factory: bool) -> Option<RapActionDef> {
    let act_pos = toks.iter().position(|t| t.eq_ignore_ascii_case("action"))?;
    let prefix = &toks[..act_pos];
    let is_static = prefix.iter().any(|t| t.eq_ignore_ascii_case("static"));
    let is_internal = prefix.iter().any(|t| t.eq_ignore_ascii_case("internal"));
    let is_factory = is_factory || prefix.iter().any(|t| t.eq_ignore_ascii_case("factory"));

    let mut cur = act_pos + 1;
    let authorization = parse_modifier_authorization(toks, cur);
    // Skip optional `( features : instance, precheck, authorization : none, ... )` modifier group before action name!
    if toks.get(cur).is_some_and(|t| t == "(") {
        let mut depth = 0i32;
        while cur < toks.len() {
            if toks[cur] == "(" {
                depth += 1;
            } else if toks[cur] == ")" {
                depth -= 1;
                if depth == 0 {
                    cur += 1;
                    break;
                }
            }
            cur += 1;
        }
    }
    let name = toks.get(cur)?.to_ascii_uppercase();
    let (returns_self, is_selective, result_entity, result_cardinality) = parse_result_clause(toks);
    let has_instance_features = stmt_has_instance_features(toks);
    let has_precheck = stmt_has_precheck(toks);
    let param_entity = find_entity_after_parameter(toks);
    let mut default_function = None;
    for sub in stmt.statements() {
        let stoks = stmt_tokens(sub.syntax());
        if let Some(df) = find_field_after_kw_pair(&stoks, "default", "function") {
            default_function = Some(df);
        }
    }
    if default_function.is_none() {
        default_function = find_field_after_kw_pair(toks, "default", "function");
    }
    Some(RapActionDef {
        name,
        returns_self,
        is_factory,
        is_static,
        is_internal,
        is_selective,
        has_instance_features,
        has_precheck,
        param_entity,
        result_entity,
        result_cardinality,
        authorization,
        default_function,
    })
}

fn parse_function_stmt(toks: &[String]) -> Option<RapFunctionDef> {
    let fn_pos = toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("function"))?;
    let prefix = &toks[..fn_pos];
    let is_static = prefix.iter().any(|t| t.eq_ignore_ascii_case("static"));
    let is_internal = prefix.iter().any(|t| t.eq_ignore_ascii_case("internal"));

    let mut cur = fn_pos + 1;
    let authorization = parse_modifier_authorization(toks, cur);
    if toks.get(cur).is_some_and(|t| t == "(") {
        let mut depth = 0i32;
        while cur < toks.len() {
            if toks[cur] == "(" {
                depth += 1;
            } else if toks[cur] == ")" {
                depth -= 1;
                if depth == 0 {
                    cur += 1;
                    break;
                }
            }
            cur += 1;
        }
    }
    let name = toks.get(cur)?.to_ascii_uppercase();
    if name == ";" || name.is_empty() {
        return None;
    }
    let is_instance_features = stmt_has_instance_features(toks);
    let parameter_entity = find_entity_after_parameter(toks);
    let (result_self, _, result_entity, result_cardinality) = parse_result_clause(toks);

    Some(RapFunctionDef {
        name,
        is_static,
        is_internal,
        is_instance_features,
        parameter_entity,
        result_entity,
        result_self,
        result_cardinality,
        authorization,
    })
}

fn parse_determination_stmt(stmt: &Stmt, toks: &[String]) -> Option<RapDeterminationDef> {
    let dpos = toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("determination"))?;
    let name = toks.get(dpos + 1)?.to_ascii_uppercase();
    let on_save = toks.iter().any(|t| t.eq_ignore_ascii_case("save"));

    let (on_create, on_update, on_delete, trigger_fields) = parse_trigger_block(stmt);
    Some(RapDeterminationDef {
        name,
        on_save,
        on_create,
        on_update,
        on_delete,
        trigger_fields,
    })
}

fn parse_validation_stmt(stmt: &Stmt, toks: &[String]) -> Option<RapValidationDef> {
    let vpos = toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("validation"))?;
    let name = toks.get(vpos + 1)?.to_ascii_uppercase();
    let (on_create, on_update, on_delete, trigger_fields) = parse_trigger_block(stmt);
    Some(RapValidationDef {
        name,
        on_create,
        on_update,
        on_delete,
        trigger_fields,
    })
}

fn parse_trigger_block(stmt: &Stmt) -> (bool, bool, bool, Vec<String>) {
    let mut on_create = false;
    let mut on_update = false;
    let mut on_delete = false;
    let mut fields = Vec::new();
    for sub in stmt.statements() {
        let w = sub.words();
        if w == "create" {
            on_create = true;
        } else if w == "update" {
            on_update = true;
        } else if w == "delete" {
            on_delete = true;
        } else if w.starts_with("field") {
            let stoks = stmt_tokens(sub.syntax());
            for f in stoks.into_iter().skip(1) {
                if f != "," && f != ";" {
                    fields.push(f.to_ascii_uppercase());
                }
            }
        }
    }
    (on_create, on_update, on_delete, fields)
}

fn parse_mapping_block(stmt: &Stmt) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for sub in stmt.statements() {
        let stoks = stmt_tokens(sub.syntax());
        if let Some(eq_pos) = stoks.iter().position(|t| t == "=")
            && eq_pos >= 1
            && eq_pos + 1 < stoks.len()
        {
            let cds_f = stoks[eq_pos - 1].to_ascii_uppercase();
            let db_f = stoks[eq_pos + 1].to_ascii_uppercase();
            pairs.push((cds_f, db_f));
        }
    }
    pairs
}

fn stmt_tokens(node: &SyntaxNode) -> Vec<String> {
    node.descendants_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| !t.kind().is_trivia())
        .map(|t| t.text().to_string())
        .collect()
}

fn header_tokens_before_block(node: &SyntaxNode) -> Vec<String> {
    let mut out = Vec::new();
    for elem in node.children_with_tokens() {
        match elem {
            NodeOrToken::Node(n) if n.kind() == K::Block => break,
            NodeOrToken::Node(n) => out.extend(stmt_tokens(&n)),
            NodeOrToken::Token(t) if !t.kind().is_trivia() => out.push(t.text().to_string()),
            _ => {}
        }
    }
    out
}

fn find_word_after(toks: &[String], kw: &str) -> Option<String> {
    let pos = toks.iter().position(|t| t.eq_ignore_ascii_case(kw))?;
    toks.get(pos + 1).cloned()
}

fn parse_prepare_block(
    stmt: &Stmt,
    validations: &mut Vec<String>,
    determinations: &mut Vec<String>,
) {
    for sub in stmt.statements() {
        let stoks = stmt_tokens(sub.syntax());
        if let Some(v) = find_word_after(&stoks, "validation") {
            let v_up = v.trim_end_matches(';').to_ascii_uppercase();
            if !validations.contains(&v_up) {
                validations.push(v_up);
            }
        }
        if let Some(d) = find_word_after(&stoks, "determination") {
            let d_up = d.trim_end_matches(';').to_ascii_uppercase();
            if !determinations.contains(&d_up) {
                determinations.push(d_up);
            }
        }
    }
}

fn find_table_after_kw_pair(toks: &[String], kw1: &str, kw2: &str) -> Option<String> {
    let pos = toks
        .windows(2)
        .position(|w| w[0].eq_ignore_ascii_case(kw1) && w[1].eq_ignore_ascii_case(kw2))?;
    // Handle `/dmo/travel` whether 1 token or `/` `dmo` `/` `travel`
    let mut i = pos + 2;
    let mut name = String::new();
    while let Some(t) = toks.get(i) {
        let low = t.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "lock"
                | "authorization"
                | "etag"
                | "draft"
                | "persistent"
                | "late"
                | "early"
                | "implementation"
                | "{"
                | ";"
        ) {
            break;
        }
        name.push_str(&t.to_ascii_uppercase());
        i += 1;
        // Stop unless `/` namespace continuation
        if !t.ends_with('/') && toks.get(i).is_none_or(|nxt| !nxt.starts_with('/')) {
            break;
        }
    }
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use crate::diagnostics::Severity;
    use crate::{SourceFileInput, lower_workspace};
    use abap_cloud_value::AbapType;

    #[test]
    fn gap_rap_01_bdef_impl_types_flags_and_strict2_validation() {
        // 1. Managed BDEF with class name containing "draft" must NOT set `with_draft`,
        //    while setting all header flags accurately.
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "zi_hdr_travel.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_HDR_TRAVEL as select from /dmo/travel {
  key travel_id as TravelId,
      description as Description
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_hdr_travel.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_draft_named_cls unique;
strict ( 2 );
extensible;
with privileged mode;
with cross associations;

define behavior for ZI_HDR_TRAVEL alias Travel
persistent table /dmo/travel
lock master
authorization master ( global )
{
  create;
  update;
  delete;
}
"#
                .into(),
            },
        ]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        assert!(
            ws.diagnostics.is_empty(),
            "valid strict(2) BDEF should have no warnings: {:?}",
            ws.diagnostics
        );
        let b = &ws.bdefs[0];
        assert!(b.managed);
        assert!(!b.is_unmanaged);
        assert!(!b.is_interface);
        assert!(!b.is_projection);
        assert!(!b.is_abstract);
        assert!(
            !b.with_draft,
            "class name containing 'draft' must not set with_draft"
        );
        assert_eq!(b.strict_mode, Some(2));
        assert!(b.is_unique);
        assert!(b.is_extensible);
        assert!(b.with_privileged_mode);
        assert!(b.with_cross_associations);

        // 2. Interface BDEF classification
        let ws_intf = lower_workspace(&[SourceFileInput {
            name: "zi_intf_bo.bdef.asbdef".into(),
            content: r#"
interface;
strict ( 1 );
define behavior for ZI_INTF_BO alias Bo
{
  use create;
  use update;
}
"#
            .into(),
        }]);
        assert!(!ws_intf.has_errors(), "{:?}", ws_intf.diagnostics);
        assert!(ws_intf.bdefs[0].is_interface);
        assert!(!ws_intf.bdefs[0].managed);
        assert_eq!(ws_intf.bdefs[0].strict_mode, Some(1));

        // 3. strict ( 2 ) warnings: missing alias, missing lock, missing draft Prepare
        let ws_warn = lower_workspace(&[SourceFileInput {
            name: "zi_strict_warn.bdef.asbdef".into(),
            content: r#"
managed implementation in class zbp_strict_warn unique;
strict ( 2 );
with draft;

define behavior for ZI_STRICT_WARN
persistent table /dmo/travel
{
  create;
  update;
}
"#
            .into(),
        }]);
        assert!(!ws_warn.has_errors());
        let codes: Vec<&str> = ws_warn
            .diagnostics
            .iter()
            .map(|d| d.code.as_str())
            .collect();
        assert!(codes.contains(&"BDEF_STRICT2_MISSING_ALIAS"), "{codes:?}");
        assert!(codes.contains(&"BDEF_STRICT2_MISSING_LOCK"), "{codes:?}");
        assert!(
            codes.contains(&"BDEF_STRICT2_MISSING_DRAFT_PREPARE"),
            "{codes:?}"
        );
        assert!(ws_warn.bdefs[0].with_draft);

        // 4. Invalid strict level emits Error
        let ws_bad = lower_workspace(&[SourceFileInput {
            name: "zi_bad_strict.bdef.asbdef".into(),
            content: r#"
managed;
strict ( 9 );
define behavior for ZI_BAD_STRICT alias Bad { create; }
"#
            .into(),
        }]);
        assert!(
            ws_bad
                .diagnostics
                .iter()
                .any(|d| d.code == "BDEF_INVALID_STRICT_LEVEL" && d.severity == Severity::Error),
            "{:?}",
            ws_bad.diagnostics
        );
    }

    #[test]
    fn gap_rap_02_functions_actions_lock_etag_fields_triggers_and_derived_types() {
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "za_param.ddls.asddls".into(),
                content: "define abstract entity ZA_PARAM { Discount : abap.int4; }\n".into(),
            },
            SourceFileInput {
                name: "za_res.ddls.asddls".into(),
                content: "define abstract entity ZA_RES { Score : abap.int4; }\n".into(),
            },
            SourceFileInput {
                name: "zi_full_trv.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_FULL_TRV as select from /dmo/travel
  composition [0..*] of ZI_FULL_BKG as _Booking
{
  key travel_id as TravelId,
      agency_id as AgencyId,
      customer_id as CustomerId,
      description as Description,
      overall_status as OverallStatus,
      lastchangedat as LastChangedAt,
      _Booking
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_full_bkg.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_FULL_BKG as select from /dmo/booking
  association to parent ZI_FULL_TRV as _Travel on $projection.TravelId = _Travel.TravelId
{
  key travel_id as TravelId,
  key booking_id as BookingId,
      carrier_id as CarrierId,
      _Travel
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_full_trv.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_full_trv unique;
strict ( 2 );
with draft;

define behavior for ZI_FULL_TRV alias Travel
persistent table /dmo/travel
draft table z_d_full_trv
lock master total etag LastChangedAt
etag master LastChangedAt
authorization master ( global, instance )
{
  create;
  update;
  delete;

  field ( readonly, numbering : managed ) TravelId;
  field ( readonly : update ) AgencyId;
  field ( mandatory : create ) CustomerId;
  field ( mandatory ) Description;
  field ( suppress ) OverallStatus;
  field ( features : instance ) LastChangedAt;

  static internal action ( authorization : none ) calcSummary
    parameter ZA_PARAM
    result selective [0..*] ZA_RES
  {
    default function getSummaryDefaults;
  }

  function ( features : instance, authorization : update ) getScore
    parameter ZA_PARAM
    result [1] $self;
  static internal function getStats result [0..1] ZA_RES;

  determination logDelete on modify { delete; }
  validation guardDelete on save { create; update; delete; field Description; }

  association _Booking { create; with draft; }

  draft action Edit;
  draft action Activate optimized;
  draft action Discard;
  draft action Resume;
  draft determine action Prepare { validation guardDelete; }

  mapping for /dmo/travel corresponding
  {
    TravelId = travel_id;
  }
}

define behavior for ZI_FULL_BKG alias Booking
persistent table /dmo/booking
draft table z_d_full_bkg
lock dependent by _Travel
etag dependent by _Travel
authorization dependent by _Travel
{
  update;
  delete;
  association _Travel { with draft; }
}
"#
                .into(),
            },
        ]);

        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let b = &ws.bdefs[0];
        let trv = b.find_entity("TRAVEL").unwrap();
        let bkg = b.find_entity("BOOKING").unwrap();

        // Lock, ETag, Auth dependent by, mapping corresponding
        assert!(trv.lock_master);
        assert_eq!(trv.total_etag.as_deref(), Some("LASTCHANGEDAT"));
        assert_eq!(trv.etag_master.as_deref(), Some("LASTCHANGEDAT"));
        assert!(trv.mapping_corresponding);
        assert!(!bkg.lock_master);
        assert_eq!(bkg.lock_dependent_by.as_deref(), Some("_TRAVEL"));
        assert_eq!(bkg.etag_dependent_by.as_deref(), Some("_TRAVEL"));
        assert_eq!(bkg.auth_dependent_by.as_deref(), Some("_TRAVEL"));

        // Field characteristics (strict separation of `readonly` vs `readonly : update` and `mandatory` vs `mandatory : create`)
        assert_eq!(trv.readonly_fields, vec!["TRAVELID"]);
        assert_eq!(trv.numbering_managed_fields, vec!["TRAVELID"]);
        assert_eq!(trv.readonly_update_fields, vec!["AGENCYID"]);
        assert_eq!(trv.mandatory_create_fields, vec!["CUSTOMERID"]);
        assert_eq!(trv.mandatory_fields, vec!["DESCRIPTION"]);
        assert_eq!(trv.suppressed_fields, vec!["OVERALLSTATUS"]);
        assert_eq!(trv.features_instance_fields, vec!["LASTCHANGEDAT"]);

        // Association `with_draft`
        let bkg_assoc = trv.find_assoc("_BOOKING").unwrap();
        assert!(bkg_assoc.has_create);
        assert!(bkg_assoc.with_draft);

        // Action metadata
        let act = trv.find_action("CALCSUMMARY").unwrap();
        assert!(act.is_static);
        assert!(act.is_internal);
        assert!(act.is_selective);
        assert_eq!(act.authorization.as_deref(), Some("NONE"));
        assert_eq!(act.param_entity.as_deref(), Some("ZA_PARAM"));
        assert_eq!(act.result_entity.as_deref(), Some("ZA_RES"));
        assert_eq!(act.result_cardinality.as_deref(), Some("[0..*]"));
        assert_eq!(act.default_function.as_deref(), Some("GETSUMMARYDEFAULTS"));

        // Function metadata
        assert_eq!(trv.functions.len(), 2);
        let f1 = trv.find_function("GETSCORE").unwrap();
        assert!(!f1.is_static);
        assert!(!f1.is_internal);
        assert!(f1.is_instance_features);
        assert_eq!(f1.authorization.as_deref(), Some("UPDATE"));
        assert_eq!(f1.parameter_entity.as_deref(), Some("ZA_PARAM"));
        assert!(f1.result_self);
        assert_eq!(f1.result_cardinality.as_deref(), Some("[1]"));

        let f2 = trv.find_function("GETSTATS").unwrap();
        assert!(f2.is_static);
        assert!(f2.is_internal);
        assert_eq!(f2.result_entity.as_deref(), Some("ZA_RES"));
        assert_eq!(f2.result_cardinality.as_deref(), Some("[0..1]"));

        // `on_delete` trigger on determination & validation
        assert!(trv.determinations[0].on_delete);
        assert!(trv.validations[0].on_delete);
        assert!(trv.validations[0].on_create);
        assert!(trv.validations[0].on_update);
        assert_eq!(trv.validations[0].trigger_fields, vec!["DESCRIPTION"]);

        // Derived types: `%PATH`, `%ASSOC`, `%GLOBAL`
        let path_field = bkg
            .derived
            .reported_row
            .fields
            .iter()
            .find(|f| f.name == "%PATH")
            .expect("%PATH must exist on reported_row");
        if let AbapType::Struct(pst) = &path_field.ty {
            assert!(pst.fields.iter().any(|f| f.name == "TRAVEL"));
            assert!(pst.fields.iter().any(|f| f.name == "BOOKING"));
        } else {
            panic!("%PATH must be a Struct");
        }

        let assoc_field = trv
            .derived
            .requested_features_struct
            .fields
            .iter()
            .find(|f| f.name == "%ASSOC")
            .expect("%ASSOC must exist on requested_features_struct");
        if let AbapType::Struct(ast) = &assoc_field.ty {
            assert!(ast.fields.iter().any(|f| f.name == "_BOOKING"));
        } else {
            panic!("%ASSOC must be a Struct");
        }

        assert!(
            trv.derived
                .permissions_result_struct
                .fields
                .iter()
                .any(|f| f.name == "%GLOBAL")
        );
    }
}
