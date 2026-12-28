//! RAP Behavior Definition (`BDEF`) lowerer and Derived BDEF Type synthesizer.
//!
//! Parses `.bdef.asbdef` / `.bdef` sources (`kirigami_parser::cds::Dialect::Bdef`) and
//! registers all RAP `TABLE FOR ...` / `STRUCTURE FOR ...` / `RESPONSE FOR ...` types
//! into `HirWorkspace::global_types` so ABAP code, EML, hover, and autocomplete see
//! `%cid`, `%tky`, `%control`, `mapped`, `failed`, and `reported` natively!

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_value::{AbapType, StructField, StructType, TableKind, TableType};
use abap_syntax::{LineIndex, SourceText, Span};
use kirigami_parser::cds::SyntaxKind as K;
use kirigami_parser::cds::SyntaxNode;
use kirigami_parser::cds::ast::{AstNode, Definition, Stmt};
use rowan::NodeOrToken;

use crate::diagnostics::{CloudDiagnostic, Severity, SourceLoc, Utf16Map};
use crate::rap_ir::{
    RapActionDef, RapBdef, RapDerivedTypes, RapDeterminationDef, RapEntityBehavior,
    RapValidationDef,
};
use crate::sql_ir::{CdsViewDef, SelectItem};

pub fn lower_bdef_files(
    bdef_sources: &[(String, SourceText)],
    cds_views: &[CdsViewDef],
    global_types: &mut HashMap<String, AbapType>,
    diagnostics: &mut Vec<CloudDiagnostic>,
) -> Vec<RapBdef> {
    let mut out = Vec::new();

    for (file_name, src) in bdef_sources {
        let u16_map = Utf16Map::new(src.text());
        let li = LineIndex::new(src.text());
        let parse = kirigami_parser::cds::parse(src, abap_syntax::cds::Dialect::Bdef);
        let Some(sf) = kirigami_parser::cds::ast::SourceFile::cast(parse.syntax()) else {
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
            Ok(Some(bdef)) => out.push(bdef),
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

    out
}

fn lower_single_bdef(
    sf: &kirigami_parser::cds::ast::SourceFile,
    cds_views: &[CdsViewDef],
    global_types: &mut HashMap<String, AbapType>,
    loc: SourceLoc,
) -> Result<Option<RapBdef>, String> {
    let mut managed = true;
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
    for def in &behavior_defs {
        entities.push(lower_entity_behavior(
            def,
            default_impl_class.as_deref(),
            cds_views,
            global_types,
        )?);
    }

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
    register_bdef_derived_types(
        &root_entity,
        &entities,
        &mapped_response_type,
        &failed_response_type,
        &reported_response_type,
        global_types,
    );

    Ok(Some(RapBdef {
        root_entity,
        managed,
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
    cds_views: &[CdsViewDef],
    global_types: &HashMap<String, AbapType>,
) -> Result<RapEntityBehavior, String> {
    let entity_name = def
        .name()
        .ok_or("`define behavior for` missing entity name")?
        .trim()
        .to_ascii_uppercase();
    let alias = def
        .alias()
        .map_or_else(|| entity_name.clone(), |a| a.trim().to_ascii_uppercase());

    // Header tokens before `{`: `persistent table /dmo/travel`, `implementation in class zbp_...`
    let header_toks = header_tokens_before_block(def.syntax());
    let persistent_table = find_table_after_persistent(&header_toks);
    let impl_class = find_word_after(&header_toks, "class")
        .map(|s| s.to_ascii_uppercase())
        .or_else(|| default_impl.map(str::to_string));

    let mut has_create = false;
    let mut has_update = false;
    let mut has_delete = false;
    let mut readonly_fields = Vec::new();
    let mut mandatory_fields = Vec::new();
    let mut managed_numbering_fields = Vec::new();
    let mut actions = Vec::new();
    let mut determinations = Vec::new();
    let mut validations = Vec::new();
    let mut field_mapping = Vec::new();

    for stmt in def.statements() {
        let words = stmt.words();
        let toks = stmt_tokens(stmt.syntax());

        if words == "create" || words.starts_with("create ") {
            has_create = true;
        } else if words == "update" || words.starts_with("update ") {
            has_update = true;
        } else if words == "delete" || words.starts_with("delete ") {
            has_delete = true;
        } else if words.starts_with("field") {
            parse_field_characteristics(
                stmt.syntax(),
                &mut readonly_fields,
                &mut mandatory_fields,
                &mut managed_numbering_fields,
            );
        } else if words.starts_with("action") || words.starts_with("internal action") {
            if let Some(act) = parse_action_stmt(&toks) {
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
    let derived = build_entity_derived_types(&entity_name, &key_fields, &all_fields);

    Ok(RapEntityBehavior {
        entity_name,
        alias,
        persistent_table,
        impl_class,
        has_create,
        has_update,
        has_delete,
        readonly_fields,
        mandatory_fields,
        managed_numbering_fields,
        actions,
        determinations,
        validations,
        field_mapping,
        key_fields,
        all_fields,
        derived,
    })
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
) -> RapDerivedTypes {
    let key_struct_fields: Vec<StructField> = all_fields
        .iter()
        .filter(|(n, _)| key_fields.contains(n))
        .map(|(n, ty)| StructField {
            name: n.clone(),
            ty: ty.clone(),
        })
        .collect();

    let tky_struct = Rc::new(StructType {
        name: Some(format!("%TKY_{entity_name}")),
        fields: key_struct_fields.clone(),
    });

    // `%CONTROL`: one `x(1)` / `n(2)` flag field per entity attribute (`01` = enabled, `00` = initial)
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

    // `key_row` (`TYPE LINE OF TABLE FOR DELETE / ACTION IMPORT / KEY`)
    let mut key_row_fields = vec![
        StructField {
            name: "%CID_REF".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
    ];
    key_row_fields.extend(key_struct_fields.clone());
    let key_row = Rc::new(StructType {
        name: Some(format!("KEY FOR {entity_name}")),
        fields: key_row_fields,
    });

    // `create_row` (`%CID`, all entity fields, `%CONTROL`)
    let mut create_fields = vec![StructField {
        name: "%CID".into(),
        ty: AbapType::String,
    }];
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

    // `update_row` (`%CID_REF`, `%TKY`, all entity fields, `%CONTROL`)
    let mut update_fields = vec![
        StructField {
            name: "%CID_REF".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
    ];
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

    // `read_result_row` (`%TKY` + all entity fields)
    let mut read_res_fields = vec![StructField {
        name: "%TKY".into(),
        ty: AbapType::Struct(Rc::clone(&tky_struct)),
    }];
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

    // ABAP 2611/2027 `read_changes_row` (`%TKY`, `%CHG` c(1), all entity fields, `%CONTROL`)
    let mut read_chg_fields = vec![
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
        StructField {
            name: "%CHG".into(),
            ty: AbapType::Char(1),
        },
    ];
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

    // `action_result_row` (`%CID_REF`, `%TKY`, `%PARAM` = entity structure, plus direct key fields)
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

    // `mapped_row` (`%CID`, `%TKY`, key fields)
    let mut mapped_fields = vec![
        StructField {
            name: "%CID".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
    ];
    mapped_fields.extend(key_struct_fields.clone());
    let mapped_row = Rc::new(StructType {
        name: Some(format!("MAPPED LINE FOR {entity_name}")),
        fields: mapped_fields,
    });

    // `failed_row` (`%CID`, `%TKY`, key fields, `%FAIL`)
    let mut failed_fields = vec![
        StructField {
            name: "%CID".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
    ];
    failed_fields.extend(key_struct_fields.clone());
    failed_fields.push(StructField {
        name: "%FAIL".into(),
        ty: AbapType::String,
    });
    let failed_row = Rc::new(StructType {
        name: Some(format!("FAILED LINE FOR {entity_name}")),
        fields: failed_fields,
    });

    // `reported_row` (`%CID`, `%TKY`, key fields, `%MSG`)
    let mut reported_fields = vec![
        StructField {
            name: "%CID".into(),
            ty: AbapType::String,
        },
        StructField {
            name: "%TKY".into(),
            ty: AbapType::Struct(Rc::clone(&tky_struct)),
        },
    ];
    reported_fields.extend(key_struct_fields);
    reported_fields.push(StructField {
        name: "%MSG".into(),
        ty: AbapType::String,
    });
    let reported_row = Rc::new(StructType {
        name: Some(format!("REPORTED LINE FOR {entity_name}")),
        fields: reported_fields,
    });

    RapDerivedTypes {
        tky_struct,
        control_struct,
        key_row,
        create_row,
        update_row,
        read_result_row,
        read_changes_row,
        action_result_row,
        mapped_row,
        failed_row,
        reported_row,
    }
}

fn register_bdef_derived_types(
    root_entity: &str,
    entities: &[RapEntityBehavior],
    mapped_resp: &Rc<StructType>,
    failed_resp: &Rc<StructType>,
    reported_resp: &Rc<StructType>,
    global_types: &mut HashMap<String, AbapType>,
) {
    for key_root in
        std::iter::once(root_entity.to_string()).chain(entities.first().map(|e| e.alias.clone()))
    {
        global_types.insert(
            format!("RAP::RESPONSE_MAPPED::{key_root}"),
            AbapType::Struct(Rc::clone(mapped_resp)),
        );
        global_types.insert(
            format!("RAP::RESPONSE_FAILED::{key_root}"),
            AbapType::Struct(Rc::clone(failed_resp)),
        );
        global_types.insert(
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
            global_types.insert(
                format!("RAP::TABLE_FOR_CREATE::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.create_row))),
            );
            global_types.insert(
                format!("RAP::STRUCT_FOR_CREATE::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.create_row)),
            );
            global_types.insert(
                format!("RAP::TABLE_FOR_UPDATE::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.update_row))),
            );
            global_types.insert(
                format!("RAP::STRUCT_FOR_UPDATE::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.update_row)),
            );
            global_types.insert(
                format!("RAP::TABLE_FOR_DELETE::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.key_row))),
            );
            global_types.insert(
                format!("RAP::TABLE_FOR_READ_IMPORT::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.key_row))),
            );
            global_types.insert(
                format!("RAP::TABLE_FOR_READ_RESULT::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.read_result_row))),
            );
            global_types.insert(
                format!("RAP::STRUCT_FOR_READ_RESULT::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.read_result_row)),
            );
            global_types.insert(
                format!("RAP::TABLE_FOR_READ_CHANGES::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.read_changes_row))),
            );
            global_types.insert(
                format!("RAP::STRUCT_FOR_READ_CHANGES::{key}"),
                AbapType::Struct(Rc::clone(&ent.derived.read_changes_row)),
            );
            global_types.insert(
                format!("RAP::TABLE_FOR_KEY::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.key_row))),
            );
            global_types.insert(
                format!("RAP::TABLE_FOR_ACTION_RESULT::{key}"),
                std_tab(AbapType::Struct(Rc::clone(&ent.derived.action_result_row))),
            );
        }
    }
}

fn std_tab(row_type: AbapType) -> AbapType {
    AbapType::Table(Rc::new(TableType {
        kind: TableKind::Standard,
        row_type,
        key_fields: Vec::new(),
        unique: false,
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

fn parse_action_stmt(toks: &[String]) -> Option<RapActionDef> {
    let act_pos = toks.iter().position(|t| t.eq_ignore_ascii_case("action"))?;
    let name = toks.get(act_pos + 1)?.to_ascii_uppercase();
    let returns_self = toks.iter().any(|t| t.eq_ignore_ascii_case("$self"));
    Some(RapActionDef { name, returns_self })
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

fn find_table_after_persistent(toks: &[String]) -> Option<String> {
    let pos = toks.windows(2).position(|w| {
        w[0].eq_ignore_ascii_case("persistent") && w[1].eq_ignore_ascii_case("table")
    })?;
    // Handle `/dmo/travel` whether 1 token or `/` `dmo` `/` `travel`
    let mut i = pos + 2;
    let mut name = String::new();
    while let Some(t) = toks.get(i) {
        let low = t.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "lock" | "authorization" | "etag" | "draft" | "late" | "early" | "implementation" | "{"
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
