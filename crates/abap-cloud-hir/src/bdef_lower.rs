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
    RapValidationDef,
};
use crate::sql_ir::{CdsViewDef, SelectItem};

pub fn lower_bdef_files(
    bdef_sources: &[(String, SourceText)],
    cds_views: &[CdsViewDef],
    global_types: &mut HashMap<String, AbapType>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> Vec<RapBdef> {
    let mut base_bdefs = Vec::new();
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

        match lower_single_bdef(&sf, cds_views, global_types, loc.clone()) {
            Ok(Some(bdef)) => {
                if bdef.is_projection {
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

    // Resolve projection BDEFs against their underlying base BDEFs so `SRVD` exposing `ZC_*`
    // inherits `persistent_table`, `draft_table`, `impl_class`, `early_numbering`, determinations,
    // validations, mappings, and typed actions while honoring `use create/update/delete/action`!
    for pb in &mut proj_bdefs {
        link_projection_to_base_bdef(pb, &base_bdefs, cds_views, global_types);
    }

    base_bdefs.extend(proj_bdefs);
    base_bdefs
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
        ent.early_numbering = base_eb.early_numbering;
        ent.update_instance_features = base_eb.update_instance_features;
        ent.delete_instance_features = base_eb.delete_instance_features;
        ent.draft_edit_instance_features = base_eb.draft_edit_instance_features;
        if ent.readonly_fields.is_empty() {
            ent.readonly_fields = base_eb.readonly_fields.clone();
        }
        if ent.mandatory_fields.is_empty() {
            ent.mandatory_fields = base_eb.mandatory_fields.clone();
        }
        if ent.managed_numbering_fields.is_empty() {
            ent.managed_numbering_fields = base_eb.managed_numbering_fields.clone();
        }
        ent.determinations = base_eb.determinations.clone();
        ent.validations = base_eb.validations.clone();
        ent.prepare_validations = base_eb.prepare_validations.clone();
        ent.prepare_determinations = base_eb.prepare_determinations.clone();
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
                    has_instance_features: false,
                    param_entity: None,
                });
            }
        }
        ent.actions = resolved_actions;
    }

    // Re-register action-specific derived types for projection entities
    register_bdef_action_import_types(&proj.root_entity, &proj.entities, global_types);
}

fn lower_single_bdef(
    sf: &abap_cloud_syntax::cds::ast::SourceFile,
    cds_views: &[CdsViewDef],
    global_types: &mut HashMap<String, AbapType>,
    loc: SourceLoc,
) -> Result<Option<RapBdef>, String> {
    let mut managed = true;
    let mut is_projection = false;
    let mut default_impl_class = None;
    let mut with_draft = false;

    for stmt in sf.statements() {
        let toks = stmt_tokens(stmt.syntax());
        if toks
            .first()
            .is_some_and(|t| t.eq_ignore_ascii_case("unmanaged"))
        {
            managed = false;
        }
        if toks
            .first()
            .is_some_and(|t| t.eq_ignore_ascii_case("projection"))
        {
            is_projection = true;
        }
        if toks.iter().any(|t| t.eq_ignore_ascii_case("draft")) {
            with_draft = true;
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

    let mut entities = Vec::with_capacity(behavior_defs.len());
    let mut raw_assocs_per_entity: Vec<Vec<(String, bool)>> =
        Vec::with_capacity(behavior_defs.len());
    for def in &behavior_defs {
        let (ent, raw_assocs) = lower_entity_behavior(
            def,
            default_impl_class.as_deref(),
            with_draft,
            cds_views,
            global_types,
        )?;
        entities.push(ent);
        raw_assocs_per_entity.push(raw_assocs);
    }

    populate_entity_associations(&mut entities, &raw_assocs_per_entity, cds_views, with_draft);

    let root_entity = entities[0].entity_name.clone();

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
    // Projection BDEFs do not overwrite base BDEF alias keys (`TRAVEL`).
    register_bdef_derived_types(
        &root_entity,
        is_projection,
        &entities,
        &mapped_response_type,
        &failed_response_type,
        &reported_response_type,
        global_types,
    );

    Ok(Some(RapBdef {
        root_entity,
        managed,
        is_projection,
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

fn lower_entity_behavior(
    def: &Definition,
    default_impl: Option<&str>,
    with_draft: bool,
    cds_views: &[CdsViewDef],
    global_types: &HashMap<String, AbapType>,
) -> Result<(RapEntityBehavior, Vec<(String, bool)>), String> {
    let entity_name = def
        .name()
        .ok_or("`define behavior for` missing entity name")?
        .trim()
        .to_ascii_uppercase();
    let alias = def
        .alias()
        .map_or_else(|| entity_name.clone(), |a| a.trim().to_ascii_uppercase());

    // Header tokens before `{`: `persistent table /dmo/travel`, `draft table zrap_d_travel`, `early numbering`, `implementation in class zbp_...`
    let header_toks = header_tokens_before_block(def.syntax());
    let persistent_table = find_table_after_kw_pair(&header_toks, "persistent", "table");
    let mut draft_table = find_table_after_kw_pair(&header_toks, "draft", "table");
    let impl_class = find_word_after(&header_toks, "class")
        .map(|s| s.to_ascii_uppercase())
        .or_else(|| default_impl.map(str::to_string));
    let mut early_numbering = header_toks
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case("early") && w[1].eq_ignore_ascii_case("numbering"));

    let mut has_create = false;
    let mut has_update = false;
    let mut has_delete = false;
    let mut update_instance_features = false;
    let mut delete_instance_features = false;
    let mut draft_edit_instance_features = false;
    let mut readonly_fields = Vec::new();
    let mut mandatory_fields = Vec::new();
    let mut managed_numbering_fields = Vec::new();
    let mut actions = Vec::new();
    let mut determinations = Vec::new();
    let mut validations = Vec::new();
    let mut prepare_validations = Vec::new();
    let mut prepare_determinations = Vec::new();
    let mut raw_assocs: Vec<(String, bool)> = Vec::new();
    let mut field_mapping = Vec::new();

    for stmt in def.statements() {
        let words = stmt.words();
        let toks = stmt_tokens(stmt.syntax());
        let has_inst_feat = stmt_has_instance_features(&toks);

        if words == "create"
            || words.starts_with("create ")
            || words == "use create"
            || words.starts_with("use create ")
        {
            has_create = true;
        } else if words == "update"
            || words.starts_with("update ")
            || words == "use update"
            || words.starts_with("use update ")
        {
            has_update = true;
            if has_inst_feat {
                update_instance_features = true;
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
        } else if words == "early numbering" || words.starts_with("early numbering ") {
            early_numbering = true;
        } else if words.starts_with("draft table") {
            if draft_table.is_none() {
                draft_table = find_table_after_kw_pair(&toks, "draft", "table");
            }
        } else if words.starts_with("draft determine action") {
            parse_prepare_block(&stmt, &mut prepare_validations, &mut prepare_determinations);
        } else if words.starts_with("draft action") {
            if let Some(act) = parse_action_stmt(&toks, false) {
                if act.name == "EDIT" && act.has_instance_features {
                    draft_edit_instance_features = true;
                }
                actions.push(act);
            }
        } else if words.starts_with("use action") {
            if let Some(act) = parse_action_stmt(&toks, false) {
                actions.push(act);
            }
        } else if words.starts_with("factory action")
            || words.starts_with("internal factory action")
        {
            if let Some(act) = parse_action_stmt(&toks, true) {
                actions.push(act);
            }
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
                raw_assocs.push((norm, assoc_has_create));
            }
        } else if words.starts_with("field") {
            parse_field_characteristics(
                stmt.syntax(),
                &mut readonly_fields,
                &mut mandatory_fields,
                &mut managed_numbering_fields,
            );
        } else if words.starts_with("action")
            || words.starts_with("internal action")
            || words.starts_with("static action")
        {
            if let Some(act) = parse_action_stmt(&toks, false) {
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
            field_mapping.extend(parse_mapping_block(&stmt));
        }
    }

    // Resolve entity fields & key fields from `CdsViewDef` or `global_types`
    let (key_fields, all_fields) = resolve_entity_fields(&entity_name, cds_views, global_types);
    let derived =
        build_entity_derived_types(&entity_name, &key_fields, &all_fields, &actions, with_draft);

    Ok((
        RapEntityBehavior {
            entity_name,
            alias,
            base_entity_name: None,
            persistent_table,
            draft_table,
            impl_class,
            early_numbering,
            has_create,
            has_update,
            has_delete,
            update_instance_features,
            delete_instance_features,
            draft_edit_instance_features,
            readonly_fields,
            mandatory_fields,
            managed_numbering_fields,
            actions,
            determinations,
            validations,
            prepare_validations,
            prepare_determinations,
            associations: Vec::new(),
            field_mapping,
            key_fields,
            all_fields,
            derived,
        },
        raw_assocs,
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
        ],
    });

    let features_sub_struct = Rc::new(StructType {
        name: Some(format!("%FEATURES_{entity_name}")),
        fields: vec![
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

    // `instance_features_row` (`%TKY`, `%KEY`, `%IS_DRAFT`?, `%FEATURES`, `%UPDATE`, `%DELETE`, `%ACTION`, `%FIELD`)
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
    let instance_features_row = Rc::new(StructType {
        name: Some(format!("STRUCTURE FOR INSTANCE FEATURES {entity_name}")),
        fields: feat_row_fields,
    });

    // `mapped_row` (`%CID`, `%TKY`, `%KEY`, key fields)
    let mut mapped_fields = vec![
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
        mapped_row,
        failed_row,
        reported_row,
    }
}

fn populate_entity_associations(
    entities: &mut [RapEntityBehavior],
    raw_assocs_per_entity: &[Vec<(String, bool)>],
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
                && !pairs.iter().any(|(n, _)| n == &ca.name)
            {
                pairs.push((ca.name.clone(), false));
            }
        }

        let mut built_assocs = Vec::new();
        for (raw_name, has_create) in pairs {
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
                    snapshot
                        .iter()
                        .find(|e| e.alias == guess || e.entity_name.ends_with(guess))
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
                join_keys,
                create_by_assoc_row,
                read_link_row,
            });
        }
        ent.associations = built_assocs;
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
                format!("RAP::TABLE_FOR_READ_IMPORT::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.key_row))),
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
                format!("RAP::TABLE_FOR_ACTION_RESULT::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.action_result_row))),
            );
            insert_type(
                format!("RAP::TABLE_FOR_INSTANCE_FEATURES::{key}"),
                std_tab(AbapType::Struct(Rc::clone(
                    &ent.derived.instance_features_row,
                ))),
            );
            insert_type(
                format!("RAP::STRUCT_FOR_REQUESTED_FEATURES::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.requested_features_struct)),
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
}

fn register_bdef_action_import_types(
    root_entity: &str,
    entities: &[RapEntityBehavior],
    global_types: &mut HashMap<String, AbapType>,
) {
    for ent in entities {
        for act in &ent.actions {
            let Some(param_ent_name) = &act.param_entity else {
                continue;
            };
            let Some(param_ty) = global_types.get(param_ent_name).cloned() else {
                continue;
            };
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
            let tab = std_tab(AbapType::Struct(act_imp_row));
            for key in [
                ent.entity_name.clone(),
                ent.alias.clone(),
                format!("{root_entity}\\{}", ent.alias),
            ] {
                global_types.insert(
                    format!("RAP::TABLE_FOR_ACTION_IMPORT::{key}~{}", act.name),
                    tab.clone(),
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

fn parse_field_characteristics(
    node: &SyntaxNode,
    readonly: &mut Vec<String>,
    mandatory: &mut Vec<String>,
    managed_numbering: &mut Vec<String>,
) {
    // `field ( readonly, numbering : managed ) TravelId, ...;`
    let mut inside_parens = String::new();
    let mut after_parens = Vec::new();
    let mut seen_group = false;

    for child in node.children_with_tokens() {
        match child {
            NodeOrToken::Node(n) if n.kind() == K::Group => {
                inside_parens.push_str(&n.text().to_string().to_ascii_lowercase());
                seen_group = true;
            }
            NodeOrToken::Token(t) if seen_group && t.kind() == K::Ident => {
                after_parens.push(t.text().to_ascii_uppercase());
            }
            _ => {}
        }
    }

    let is_ro = inside_parens.contains("readonly");
    let is_mand = inside_parens.contains("mandatory");
    let is_num = inside_parens.contains("numbering") && inside_parens.contains("managed");

    for f in after_parens {
        if is_ro && !readonly.contains(&f) {
            readonly.push(f.clone());
        }
        if is_mand && !mandatory.contains(&f) {
            mandatory.push(f.clone());
        }
        if is_num && !managed_numbering.contains(&f) {
            managed_numbering.push(f);
        }
    }
}

fn stmt_has_instance_features(toks: &[String]) -> bool {
    toks.iter().any(|t| t.eq_ignore_ascii_case("features"))
        && toks.iter().any(|t| t.eq_ignore_ascii_case("instance"))
}

fn parse_action_stmt(toks: &[String], is_factory: bool) -> Option<RapActionDef> {
    let act_pos = toks.iter().position(|t| t.eq_ignore_ascii_case("action"))?;
    let mut cur = act_pos + 1;
    // Skip optional `( features : instance, ... )` modifier group before action name!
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
    let returns_self = toks.iter().any(|t| t.eq_ignore_ascii_case("$self"));
    let has_instance_features = stmt_has_instance_features(toks);
    let param_entity = toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("parameter"))
        .and_then(|p| toks.get(p + 1))
        .map(|s| s.to_ascii_uppercase());
    Some(RapActionDef {
        name,
        returns_self,
        is_factory,
        has_instance_features,
        param_entity,
    })
}

fn parse_determination_stmt(stmt: &Stmt, toks: &[String]) -> Option<RapDeterminationDef> {
    let dpos = toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("determination"))?;
    let name = toks.get(dpos + 1)?.to_ascii_uppercase();
    let on_save = toks.iter().any(|t| t.eq_ignore_ascii_case("save"));

    let (on_create, on_update, trigger_fields) = parse_trigger_block(stmt);
    Some(RapDeterminationDef {
        name,
        on_save,
        on_create,
        on_update,
        trigger_fields,
    })
}

fn parse_validation_stmt(stmt: &Stmt, toks: &[String]) -> Option<RapValidationDef> {
    let vpos = toks
        .iter()
        .position(|t| t.eq_ignore_ascii_case("validation"))?;
    let name = toks.get(vpos + 1)?.to_ascii_uppercase();
    let (on_create, on_update, trigger_fields) = parse_trigger_block(stmt);
    Some(RapValidationDef {
        name,
        on_create,
        on_update,
        trigger_fields,
    })
}

fn parse_trigger_block(stmt: &Stmt) -> (bool, bool, Vec<String>) {
    let mut on_create = false;
    let mut on_update = false;
    let mut fields = Vec::new();
    for sub in stmt.statements() {
        let w = sub.words();
        if w == "create" {
            on_create = true;
        } else if w == "update" {
            on_update = true;
        } else if w.starts_with("field") {
            let stoks = stmt_tokens(sub.syntax());
            for f in stoks.into_iter().skip(1) {
                if f != "," && f != ";" {
                    fields.push(f.to_ascii_uppercase());
                }
            }
        }
    }
    (on_create, on_update, fields)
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
