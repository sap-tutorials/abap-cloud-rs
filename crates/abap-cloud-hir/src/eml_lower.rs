//! ABAP Entity Manipulation Language (`MODIFY / READ / COMMIT / ROLLBACK ENTITIES`) lowerer.

use abap_cloud_syntax::abap::SyntaxKind as K;
use abap_cloud_syntax::abap::SyntaxToken;

use crate::expr_lower::ExprParser;
use crate::model::{HirExpr, HirPlace};
use crate::rap_ir::{
    EmlGetPermissionsOp, EmlModifyOp, EmlPermissionsAspect, EmlPermissionsScope, EmlReadOp,
    EmlSetLockOp, HirEmlCommit, HirEmlGetPermissions, HirEmlModify, HirEmlRead, HirEmlSetLocks,
};
use crate::types_lower::{TypeScope, kw_at, read_qualified_name};

pub fn lower_modify_entities(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<HirEmlModify, String> {
    // `MODIFY [AUGMENTING] ENTITIES [IN LOCAL MODE] [PRIVILEGED | FORWARDING PRIVILEGED] OF <RootBdef> ...`
    // OR `MODIFY ENTITIES [IN LOCAL MODE] [PRIVILEGED | FORWARDING PRIVILEGED] OPERATIONS <lt_ops> ...`
    // OR `MODIFY [AUGMENTING] ENTITY [IN LOCAL MODE] [PRIVILEGED | FORWARDING PRIVILEGED] <Entity> ...`
    let mut cur = 1; // skip `MODIFY`
    let mut root_bdef = None;
    let mut in_local_mode = false;
    let mut privileged = false;
    let mut forwarding_privileged = false;
    let mut is_augmenting = false;

    if kw_at(toks, cur, "AUGMENTING") {
        is_augmenting = true;
        cur += 1;
    }

    if kw_at(toks, cur, "ENTITIES") {
        cur += 1;
        cur = consume_eml_mode_modifiers(
            toks,
            cur,
            &mut in_local_mode,
            &mut privileged,
            &mut forwarding_privileged,
        );
        if kw_at(toks, cur, "OF") {
            cur += 1;
            let (rname, next_c) = read_qualified_name(toks, cur);
            root_bdef = Some(rname.to_ascii_uppercase());
            cur = next_c;
            cur = consume_eml_mode_modifiers(
                toks,
                cur,
                &mut in_local_mode,
                &mut privileged,
                &mut forwarding_privileged,
            );
        }
    } else if kw_at(toks, cur, "ENTITY") {
        cur += 1;
        cur = consume_eml_mode_modifiers(
            toks,
            cur,
            &mut in_local_mode,
            &mut privileged,
            &mut forwarding_privileged,
        );
    }

    let mut operations = Vec::new();
    let mut current_entity = root_bdef.clone().unwrap_or_default();
    let mut current_entity_expr: Option<HirExpr> = None;
    let mut mapped_target = None;
    let mut failed_target = None;
    let mut reported_target = None;

    while cur < toks.len() {
        let next_mod = consume_eml_mode_modifiers(
            toks,
            cur,
            &mut in_local_mode,
            &mut privileged,
            &mut forwarding_privileged,
        );
        if next_mod != cur {
            cur = next_mod;
            continue;
        }

        if kw_at(toks, cur, "OPERATIONS") {
            let (ops_table, next_c) = parse_eml_operand_expr(toks, cur + 1, scope)?;
            operations.push(EmlModifyOp::DynamicOperations { ops_table });
            cur = next_c;
            continue;
        }

        if kw_at(toks, cur, "ENTITY") {
            let (ename, eexpr, next_c) = parse_eml_entity_spec(toks, cur + 1, scope)?;
            current_entity = ename;
            current_entity_expr = eexpr;
            if root_bdef.is_none() && !current_entity.is_empty() {
                root_bdef = Some(current_entity.clone());
            }
            cur = next_c;
            continue;
        }

        if kw_at(toks, cur, "MAPPED") {
            let (p, next_c) = parse_eml_place(toks, cur + 1, scope)?;
            mapped_target = Some(p);
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "FAILED") {
            let (p, next_c) = parse_eml_place(toks, cur + 1, scope)?;
            failed_target = Some(p);
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "REPORTED") {
            let (p, next_c) = parse_eml_place(toks, cur + 1, scope)?;
            reported_target = Some(p);
            cur = next_c;
            continue;
        }

        if kw_at(toks, cur, "CREATE") {
            cur += 1;
            let mut by_assoc = None;
            if kw_at(toks, cur, "BY") {
                let assoc_raw = toks
                    .get(cur + 1)
                    .ok_or("expected association name after CREATE BY")?
                    .text()
                    .trim_start_matches('\\')
                    .to_ascii_uppercase();
                by_assoc = Some(assoc_raw);
                cur += 2;
            }
            let mut auto_fill_cid = false;
            if kw_at(toks, cur, "AUTO")
                && kw_at(toks, cur + 1, "FILL")
                && kw_at(toks, cur + 2, "CID")
            {
                auto_fill_cid = true;
                cur += 3;
            }
            let (fields, next_c) = parse_optional_fields_list(toks, cur);
            cur = next_c;
            if kw_at(toks, cur, "WITH") || kw_at(toks, cur, "FROM") {
                cur += 1;
            }
            let (rows, next_c2) = parse_eml_operand_expr(toks, cur, scope)?;
            cur = next_c2;
            let op = if let Some(assoc) = by_assoc {
                EmlModifyOp::CreateByAssoc {
                    entity: current_entity.clone(),
                    assoc,
                    auto_fill_cid,
                    fields,
                    rows,
                }
            } else {
                EmlModifyOp::Create {
                    entity: current_entity.clone(),
                    auto_fill_cid,
                    fields,
                    rows,
                }
            };
            operations.push(wrap_dynamic_modify_op(&current_entity_expr, op));
            continue;
        }

        if kw_at(toks, cur, "RELATING") && kw_at(toks, cur + 1, "TO") {
            // `RELATING TO <entities> BY <relate_tab>` in `MODIFY AUGMENTING ENTITIES`
            cur += 2;
            if let Ok((_, next_c)) = parse_eml_operand_expr(toks, cur, scope) {
                cur = next_c;
            }
            if kw_at(toks, cur, "BY") {
                cur += 1;
                if let Ok((_, next_c)) = parse_eml_operand_expr(toks, cur, scope) {
                    cur = next_c;
                }
            }
            continue;
        }

        if kw_at(toks, cur, "UPDATE") {
            cur += 1;
            let mut by_assoc = None;
            if kw_at(toks, cur, "BY") {
                let assoc_raw = toks
                    .get(cur + 1)
                    .ok_or("expected association name after UPDATE BY")?
                    .text()
                    .trim_start_matches('\\')
                    .to_ascii_uppercase();
                by_assoc = Some(assoc_raw);
                cur += 2;
            }
            let mut set_fields = false;
            if kw_at(toks, cur, "SET") && kw_at(toks, cur + 1, "FIELDS") {
                set_fields = true;
                cur += 2;
            }
            let (fields, next_c) = parse_optional_fields_list(toks, cur);
            cur = next_c;
            if kw_at(toks, cur, "WITH") || kw_at(toks, cur, "FROM") {
                cur += 1;
            }
            let (rows, next_c2) = parse_eml_operand_expr(toks, cur, scope)?;
            cur = next_c2;
            let op = if let Some(assoc) = by_assoc {
                EmlModifyOp::UpdateByAssoc {
                    entity: current_entity.clone(),
                    assoc,
                    fields,
                    set_fields,
                    rows,
                }
            } else {
                EmlModifyOp::Update {
                    entity: current_entity.clone(),
                    fields,
                    set_fields,
                    rows,
                }
            };
            operations.push(wrap_dynamic_modify_op(&current_entity_expr, op));
            continue;
        }

        if kw_at(toks, cur, "DELETE") {
            cur += 1;
            let mut by_assoc = None;
            if kw_at(toks, cur, "BY") {
                let assoc_raw = toks
                    .get(cur + 1)
                    .ok_or("expected association name after DELETE BY")?
                    .text()
                    .trim_start_matches('\\')
                    .to_ascii_uppercase();
                by_assoc = Some(assoc_raw);
                cur += 2;
            }
            if kw_at(toks, cur, "FROM") || kw_at(toks, cur, "WITH") {
                cur += 1;
            }
            let (keys, next_c) = parse_eml_operand_expr(toks, cur, scope)?;
            cur = next_c;
            let op = if let Some(assoc) = by_assoc {
                EmlModifyOp::DeleteByAssoc {
                    entity: current_entity.clone(),
                    assoc,
                    keys,
                }
            } else {
                EmlModifyOp::Delete {
                    entity: current_entity.clone(),
                    keys,
                }
            };
            operations.push(wrap_dynamic_modify_op(&current_entity_expr, op));
            continue;
        }

        if kw_at(toks, cur, "EXECUTE") {
            cur += 1;
            let action = toks
                .get(cur)
                .ok_or("expected action name after EXECUTE")?
                .text()
                .to_ascii_uppercase();
            cur += 1;
            if kw_at(toks, cur, "AUTO")
                && kw_at(toks, cur + 1, "FILL")
                && kw_at(toks, cur + 2, "CID")
            {
                cur += 3;
            }
            if kw_at(toks, cur, "FROM") || kw_at(toks, cur, "WITH") {
                cur += 1;
            }
            let (keys, mut next_c) = parse_eml_operand_expr(toks, cur, scope)?;
            let mut result_target = None;
            if kw_at(toks, next_c, "RESULT") {
                let (rp, after_r) = parse_eml_place(toks, next_c + 1, scope)?;
                result_target = Some(rp);
                next_c = after_r;
            }
            cur = next_c;
            let op = EmlModifyOp::ExecuteAction {
                entity: current_entity.clone(),
                action,
                keys,
                result_target,
            };
            operations.push(wrap_dynamic_modify_op(&current_entity_expr, op));
            continue;
        }

        // First entity name after `MODIFY ENTITY [IN LOCAL MODE] <Entity>`
        if current_entity.is_empty() && current_entity_expr.is_none() {
            let (ename, eexpr, next_c) = parse_eml_entity_spec(toks, cur, scope)?;
            if !ename.is_empty() || eexpr.is_some() {
                current_entity = ename;
                current_entity_expr = eexpr;
                if !current_entity.is_empty() {
                    root_bdef = Some(current_entity.clone());
                }
                cur = next_c;
                continue;
            }
        }

        cur += 1;
    }

    if privileged || forwarding_privileged {
        operations.insert(
            0,
            EmlModifyOp::SetPrivileged {
                forwarding: forwarding_privileged && !privileged,
            },
        );
    }

    Ok(HirEmlModify {
        root_bdef,
        in_local_mode,
        is_augmenting,
        operations,
        mapped_target,
        failed_target,
        reported_target,
    })
}

pub fn lower_read_entities(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<HirEmlRead, String> {
    let mut cur = 1; // skip `READ`
    let mut root_bdef = None;
    let mut in_local_mode = false;
    let mut privileged = false;
    let mut forwarding_privileged = false;
    let mut dynamic_ops = None;

    if kw_at(toks, cur, "ENTITIES") {
        cur += 1;
        cur = consume_eml_mode_modifiers(
            toks,
            cur,
            &mut in_local_mode,
            &mut privileged,
            &mut forwarding_privileged,
        );
        if kw_at(toks, cur, "OF") {
            cur += 1;
            let (rname, next_c) = read_qualified_name(toks, cur);
            root_bdef = Some(rname.to_ascii_uppercase());
            cur = next_c;
            cur = consume_eml_mode_modifiers(
                toks,
                cur,
                &mut in_local_mode,
                &mut privileged,
                &mut forwarding_privileged,
            );
        }
    } else if kw_at(toks, cur, "ENTITY") {
        cur += 1;
        cur = consume_eml_mode_modifiers(
            toks,
            cur,
            &mut in_local_mode,
            &mut privileged,
            &mut forwarding_privileged,
        );
    }

    let mut reads = Vec::new();
    let mut current_entity = root_bdef.clone().unwrap_or_default();
    let mut current_entity_expr: Option<HirExpr> = None;
    let mut stmt_with_changes = false;
    let mut cur_with_changes = false;
    let mut failed_target = None;
    let mut reported_target = None;

    while cur < toks.len() {
        let next_mod = consume_eml_mode_modifiers(
            toks,
            cur,
            &mut in_local_mode,
            &mut privileged,
            &mut forwarding_privileged,
        );
        if next_mod != cur {
            cur = next_mod;
            continue;
        }
        if kw_at(toks, cur, "OPERATIONS") {
            let (ops_expr, next_c) = parse_eml_operand_expr(toks, cur + 1, scope)?;
            dynamic_ops = Some(ops_expr);
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "WITH") && kw_at(toks, cur + 1, "CHANGES") {
            stmt_with_changes = true;
            cur_with_changes = true;
            cur += 2;
            continue;
        }
        if kw_at(toks, cur, "ENTITY") {
            let (ename, eexpr, next_c) = parse_eml_entity_spec(toks, cur + 1, scope)?;
            current_entity = ename;
            current_entity_expr = eexpr;
            if root_bdef.is_none() && !current_entity.is_empty() {
                root_bdef = Some(current_entity.clone());
            }
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "FAILED") {
            let (p, next_c) = parse_eml_place(toks, cur + 1, scope)?;
            failed_target = Some(p);
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "REPORTED") {
            let (p, next_c) = parse_eml_place(toks, cur + 1, scope)?;
            reported_target = Some(p);
            cur = next_c;
            continue;
        }

        if kw_at(toks, cur, "EXECUTE") {
            cur += 1;
            let func_name = toks
                .get(cur)
                .ok_or("expected function name after READ ... EXECUTE")?
                .text()
                .to_ascii_uppercase();
            cur += 1;
            if kw_at(toks, cur, "FROM") || kw_at(toks, cur, "WITH") {
                cur += 1;
            }
            let (keys, mut next_c) = parse_eml_operand_expr(toks, cur, scope)?;
            let mut result_target = None;
            if kw_at(toks, next_c, "RESULT") {
                let (rp, after_r) = parse_eml_place(toks, next_c + 1, scope)?;
                result_target = Some(rp);
                next_c = after_r;
            }
            cur = next_c;
            reads.push(EmlReadOp {
                entity: current_entity.clone(),
                entity_expr: current_entity_expr.clone(),
                by_assoc: None,
                execute_function: Some(func_name),
                fields: None,
                with_changes: false,
                keys,
                result_target,
                link_target: None,
            });
            continue;
        }

        if current_entity.is_empty()
            && current_entity_expr.is_none()
            && !kw_at(toks, cur, "BY")
            && !kw_at(toks, cur, "ALL")
            && !kw_at(toks, cur, "FIELDS")
            && !kw_at(toks, cur, "FROM")
            && !kw_at(toks, cur, "WITH")
            && !kw_at(toks, cur, "EXECUTE")
            && !kw_at(toks, cur, "OPERATIONS")
        {
            let (ename, eexpr, next_c) = parse_eml_entity_spec(toks, cur, scope)?;
            if !ename.is_empty() || eexpr.is_some() {
                current_entity = ename;
                current_entity_expr = eexpr;
                if !current_entity.is_empty() {
                    root_bdef = Some(current_entity.clone());
                }
                cur = next_c;
                continue;
            }
        }

        if kw_at(toks, cur, "BY")
            || kw_at(toks, cur, "ALL")
            || kw_at(toks, cur, "FIELDS")
            || kw_at(toks, cur, "WITH")
            || kw_at(toks, cur, "FROM")
        {
            let mut by_assoc = None;
            if kw_at(toks, cur, "BY") {
                let assoc_raw = toks
                    .get(cur + 1)
                    .ok_or("expected association name after BY")?
                    .text()
                    .trim_start_matches('\\')
                    .to_ascii_uppercase();
                by_assoc = Some(assoc_raw);
                cur += 2;
            }
            let (fields, mut next_c) = parse_optional_fields_list(toks, cur);
            if kw_at(toks, next_c, "WITH") && kw_at(toks, next_c + 1, "CHANGES") {
                stmt_with_changes = true;
                cur_with_changes = true;
                next_c += 2;
            }
            cur = next_c;
            if kw_at(toks, cur, "WITH") || kw_at(toks, cur, "FROM") {
                cur += 1;
            }
            let (keys, mut next_c2) = parse_eml_operand_expr(toks, cur, scope)?;
            if kw_at(toks, next_c2, "WITH") && kw_at(toks, next_c2 + 1, "CHANGES") {
                stmt_with_changes = true;
                cur_with_changes = true;
                next_c2 += 2;
            }
            let mut result_target = None;
            let mut link_target = None;
            loop {
                if kw_at(toks, next_c2, "RESULT") {
                    let (rp, after_r) = parse_eml_place(toks, next_c2 + 1, scope)?;
                    result_target = Some(rp);
                    next_c2 = after_r;
                } else if kw_at(toks, next_c2, "LINK") {
                    let (lp, after_l) = parse_eml_place(toks, next_c2 + 1, scope)?;
                    link_target = Some(lp);
                    next_c2 = after_l;
                } else {
                    break;
                }
            }
            cur = next_c2;
            reads.push(EmlReadOp {
                entity: current_entity.clone(),
                entity_expr: current_entity_expr.clone(),
                by_assoc,
                execute_function: None,
                fields,
                with_changes: cur_with_changes,
                keys,
                result_target,
                link_target,
            });
            continue;
        }

        cur += 1;
    }

    if stmt_with_changes {
        for r in &mut reads {
            if r.execute_function.is_none() {
                r.with_changes = true;
            }
        }
    }

    Ok(HirEmlRead {
        root_bdef,
        in_local_mode,
        privileged,
        forwarding_privileged,
        with_changes: stmt_with_changes,
        dynamic_ops,
        reads,
        failed_target,
        reported_target,
    })
}

pub fn lower_commit_entities(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<HirEmlCommit, String> {
    let mut commits = lower_commit_entities_multi(toks, scope)?;
    if commits.is_empty() {
        Ok(HirEmlCommit {
            root_bdef: None,
            simulation: false,
            failed_target: None,
            reported_target: None,
        })
    } else {
        Ok(commits.remove(0))
    }
}

pub fn lower_commit_entities_multi(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<Vec<HirEmlCommit>, String> {
    // Supports:
    // - `COMMIT ENTITIES [IN SIMULATION MODE] [RESPONSE OF <root> FAILED <f> REPORTED <r>].`
    // - `COMMIT ENTITIES BEGIN [OF <root>] [IN SIMULATION MODE] RESPONSE OF <r1> FAILED <f1> REPORTED <r1> [RESPONSE OF <r2> ...] END [OF <root>].`
    // - `COMMIT ENTITIES END [OF <root>].` (returns empty Vec: closing delimiter only)
    let mut cur = 2; // skip `COMMIT ENTITIES`
    let mut default_root: Option<String> = None;
    let mut simulation = false;
    let mut has_begin = false;
    let mut has_end = false;
    let mut responses: Vec<(Option<String>, Option<HirPlace>, Option<HirPlace>)> = Vec::new();
    let mut loose_failed: Option<HirPlace> = None;
    let mut loose_reported: Option<HirPlace> = None;

    while cur < toks.len() {
        if kw_at(toks, cur, "BEGIN") {
            has_begin = true;
            cur += 1;
            if kw_at(toks, cur, "OF") {
                let (rname, next_c) = read_qualified_name(toks, cur + 1);
                if !rname.is_empty() {
                    default_root = Some(rname.to_ascii_uppercase());
                }
                cur = next_c;
            }
            continue;
        }
        if kw_at(toks, cur, "END") {
            has_end = true;
            cur += 1;
            if kw_at(toks, cur, "OF") {
                let (_, next_c) = read_qualified_name(toks, cur + 1);
                cur = next_c;
            }
            continue;
        }
        if kw_at(toks, cur, "IN")
            && kw_at(toks, cur + 1, "SIMULATION")
            && kw_at(toks, cur + 2, "MODE")
        {
            simulation = true;
            cur += 3;
            continue;
        }
        if kw_at(toks, cur, "RESPONSE") && kw_at(toks, cur + 1, "OF") {
            let (rname, next_c) = read_qualified_name(toks, cur + 2);
            responses.push((Some(rname.to_ascii_uppercase()), None, None));
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "FAILED") {
            let (p, next_c) = parse_eml_place(toks, cur + 1, scope)?;
            if let Some(last) = responses.last_mut() {
                last.1 = Some(p);
            } else {
                loose_failed = Some(p);
            }
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "REPORTED") {
            let (p, next_c) = parse_eml_place(toks, cur + 1, scope)?;
            if let Some(last) = responses.last_mut() {
                last.2 = Some(p);
            } else {
                loose_reported = Some(p);
            }
            cur = next_c;
            continue;
        }
        cur += 1;
    }

    // Standalone `COMMIT ENTITIES END [OF <root>].` is a closing delimiter, not a second commit.
    if has_end
        && !has_begin
        && responses.is_empty()
        && loose_failed.is_none()
        && loose_reported.is_none()
    {
        return Ok(Vec::new());
    }

    if responses.is_empty() {
        Ok(vec![HirEmlCommit {
            root_bdef: default_root,
            simulation,
            failed_target: loose_failed,
            reported_target: loose_reported,
        }])
    } else {
        Ok(responses
            .into_iter()
            .map(|(r, f, rep)| HirEmlCommit {
                root_bdef: r.or_else(|| default_root.clone()),
                simulation,
                failed_target: f,
                reported_target: rep,
            })
            .collect())
    }
}

pub fn lower_set_locks(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<HirEmlSetLocks, String> {
    // `SET LOCKS [PRIVILEGED | FORWARDING PRIVILEGED] OF <Root> [IN LOCAL MODE] [PRIVILEGED] ENTITY <Alias> FROM <lt_keys> [FAILED <f>] [REPORTED <r>].`
    let mut cur = 2; // skip `SET LOCKS`
    let mut root_bdef = None;
    let mut in_local_mode = false;
    let mut privileged = false;
    let mut forwarding_privileged = false;

    cur = consume_eml_mode_modifiers(
        toks,
        cur,
        &mut in_local_mode,
        &mut privileged,
        &mut forwarding_privileged,
    );

    if kw_at(toks, cur, "OF") {
        cur += 1;
        let (rname, next_c) = read_qualified_name(toks, cur);
        root_bdef = Some(rname.to_ascii_uppercase());
        cur = next_c;
        cur = consume_eml_mode_modifiers(
            toks,
            cur,
            &mut in_local_mode,
            &mut privileged,
            &mut forwarding_privileged,
        );
    }

    let mut current_entity = root_bdef.clone().unwrap_or_default();
    let mut current_entity_expr: Option<HirExpr> = None;
    let mut locks = Vec::new();
    let mut failed_target = None;
    let mut reported_target = None;

    while cur < toks.len() {
        let next_mod = consume_eml_mode_modifiers(
            toks,
            cur,
            &mut in_local_mode,
            &mut privileged,
            &mut forwarding_privileged,
        );
        if next_mod != cur {
            cur = next_mod;
            continue;
        }
        if kw_at(toks, cur, "ENTITY") {
            let (ename, eexpr, next_c) = parse_eml_entity_spec(toks, cur + 1, scope)?;
            current_entity = ename;
            current_entity_expr = eexpr;
            if root_bdef.is_none() && !current_entity.is_empty() {
                root_bdef = Some(current_entity.clone());
            }
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "FROM") || kw_at(toks, cur, "WITH") {
            let (keys, next_c) = parse_eml_operand_expr(toks, cur + 1, scope)?;
            locks.push(EmlSetLockOp {
                entity: current_entity.clone(),
                entity_expr: current_entity_expr.clone(),
                keys,
            });
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "FAILED") {
            let (p, next_c) = parse_eml_place(toks, cur + 1, scope)?;
            failed_target = Some(p);
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "REPORTED") {
            let (p, next_c) = parse_eml_place(toks, cur + 1, scope)?;
            reported_target = Some(p);
            cur = next_c;
            continue;
        }
        cur += 1;
    }

    Ok(HirEmlSetLocks {
        root_bdef,
        in_local_mode,
        privileged,
        forwarding_privileged,
        locks,
        failed_target,
        reported_target,
    })
}

pub fn lower_get_permissions(
    toks: &[SyntaxToken],
    scope: &TypeScope<'_>,
) -> Result<HirEmlGetPermissions, String> {
    // `GET PERMISSIONS [ONLY GLOBAL | ONLY INSTANCE] [FEATURES | AUTHORIZATION] [PRIVILEGED | FORWARDING PRIVILEGED] OF <Root> [IN LOCAL MODE]
    //    ENTITY <Alias> [FROM <lt_keys>] REQUEST <ls_req> RESULT <ls_res> [FAILED <f>] [REPORTED <r>].`
    let mut cur = 2; // skip `GET PERMISSIONS`
    let mut scope_mode = EmlPermissionsScope::All;
    let mut aspect = EmlPermissionsAspect::All;
    let mut root_bdef = None;
    let mut in_local_mode = false;
    let mut privileged = false;
    let mut forwarding_privileged = false;

    loop {
        let next_mod = consume_eml_mode_modifiers(
            toks,
            cur,
            &mut in_local_mode,
            &mut privileged,
            &mut forwarding_privileged,
        );
        if next_mod != cur {
            cur = next_mod;
            continue;
        }
        if kw_at(toks, cur, "ONLY") && kw_at(toks, cur + 1, "GLOBAL") {
            scope_mode = EmlPermissionsScope::OnlyGlobal;
            cur += 2;
        } else if kw_at(toks, cur, "ONLY") && kw_at(toks, cur + 1, "INSTANCE") {
            scope_mode = EmlPermissionsScope::OnlyInstance;
            cur += 2;
        } else if kw_at(toks, cur, "FEATURES") {
            aspect = EmlPermissionsAspect::Features;
            cur += 1;
        } else if kw_at(toks, cur, "AUTHORIZATION") || kw_at(toks, cur, "AUTHORIZATIONS") {
            aspect = EmlPermissionsAspect::Authorization;
            cur += 1;
        } else {
            break;
        }
    }

    if kw_at(toks, cur, "OF") {
        cur += 1;
        let (rname, next_c) = read_qualified_name(toks, cur);
        root_bdef = Some(rname.to_ascii_uppercase());
        cur = next_c;
        cur = consume_eml_mode_modifiers(
            toks,
            cur,
            &mut in_local_mode,
            &mut privileged,
            &mut forwarding_privileged,
        );
    }

    let mut current_entity = root_bdef.clone().unwrap_or_default();
    let mut current_entity_expr: Option<HirExpr> = None;
    let mut operations = Vec::new();
    let mut failed_target = None;
    let mut reported_target = None;

    while cur < toks.len() {
        let next_mod = consume_eml_mode_modifiers(
            toks,
            cur,
            &mut in_local_mode,
            &mut privileged,
            &mut forwarding_privileged,
        );
        if next_mod != cur {
            cur = next_mod;
            continue;
        }
        if kw_at(toks, cur, "ENTITY") {
            let (ename, eexpr, next_c) = parse_eml_entity_spec(toks, cur + 1, scope)?;
            current_entity = ename;
            current_entity_expr = eexpr;
            if root_bdef.is_none() && !current_entity.is_empty() {
                root_bdef = Some(current_entity.clone());
            }
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "FAILED") {
            let (p, next_c) = parse_eml_place(toks, cur + 1, scope)?;
            failed_target = Some(p);
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "REPORTED") {
            let (p, next_c) = parse_eml_place(toks, cur + 1, scope)?;
            reported_target = Some(p);
            cur = next_c;
            continue;
        }
        if kw_at(toks, cur, "FROM") || kw_at(toks, cur, "WITH") || kw_at(toks, cur, "REQUEST") {
            let mut keys = None;
            if kw_at(toks, cur, "FROM") || kw_at(toks, cur, "WITH") {
                let (k, next_c) = parse_eml_operand_expr(toks, cur + 1, scope)?;
                keys = Some(k);
                cur = next_c;
            }
            let request = if kw_at(toks, cur, "REQUEST") {
                let (req, next_c) = parse_eml_operand_expr(toks, cur + 1, scope)?;
                cur = next_c;
                req
            } else {
                HirExpr::Literal(abap_cloud_value::AbapValue::Int4(0))
            };
            let mut result_target = None;
            if kw_at(toks, cur, "RESULT") {
                let (rp, next_c) = parse_eml_place(toks, cur + 1, scope)?;
                result_target = Some(rp);
                cur = next_c;
            }
            operations.push(EmlGetPermissionsOp {
                entity: current_entity.clone(),
                entity_expr: current_entity_expr.clone(),
                keys,
                request,
                result_target,
            });
            continue;
        }
        cur += 1;
    }

    Ok(HirEmlGetPermissions {
        scope: scope_mode,
        aspect,
        root_bdef,
        in_local_mode,
        privileged,
        forwarding_privileged,
        operations,
        failed_target,
        reported_target,
    })
}

fn consume_eml_mode_modifiers(
    toks: &[SyntaxToken],
    mut cur: usize,
    in_local_mode: &mut bool,
    privileged: &mut bool,
    forwarding_privileged: &mut bool,
) -> usize {
    loop {
        if kw_at(toks, cur, "IN") && kw_at(toks, cur + 1, "LOCAL") && kw_at(toks, cur + 2, "MODE") {
            *in_local_mode = true;
            cur += 3;
        } else if kw_at(toks, cur, "FORWARDING") && kw_at(toks, cur + 1, "PRIVILEGED") {
            *forwarding_privileged = true;
            cur += 2;
        } else if kw_at(toks, cur, "PRIVILEGED") {
            *privileged = true;
            cur += 1;
        } else {
            break;
        }
    }
    cur
}

fn parse_eml_entity_spec(
    toks: &[SyntaxToken],
    cur: usize,
    scope: &TypeScope<'_>,
) -> Result<(String, Option<HirExpr>, usize), String> {
    if toks.get(cur).is_some_and(|t| t.kind() == K::LParen) {
        let (expr, mut next_c) = parse_eml_operand_expr(toks, cur + 1, scope)?;
        if toks.get(next_c).is_some_and(|t| t.kind() == K::RParen) {
            next_c += 1;
        }
        Ok((String::new(), Some(expr), next_c))
    } else {
        let (ename, next_c) = read_qualified_name(toks, cur);
        Ok((ename.to_ascii_uppercase(), None, next_c))
    }
}

fn wrap_dynamic_modify_op(entity_expr: &Option<HirExpr>, op: EmlModifyOp) -> EmlModifyOp {
    match entity_expr {
        Some(expr) => EmlModifyOp::DynamicEntity {
            entity_expr: expr.clone(),
            op: Box::new(op),
        },
        None => op,
    }
}

fn parse_optional_fields_list(
    toks: &[SyntaxToken],
    mut cur: usize,
) -> (Option<Vec<String>>, usize) {
    if kw_at(toks, cur, "ALL") && kw_at(toks, cur + 1, "FIELDS") {
        return (None, cur + 2);
    }
    if kw_at(toks, cur, "SET") && kw_at(toks, cur + 1, "FIELDS") {
        return (None, cur + 2);
    }
    if kw_at(toks, cur, "FIELDS") && toks.get(cur + 1).is_some_and(|t| t.kind() == K::LParen) {
        cur += 2;
        let mut fields = Vec::new();
        while cur < toks.len() && toks[cur].kind() != K::RParen {
            if toks[cur].kind() != K::Comma {
                fields.push(toks[cur].text().to_ascii_uppercase());
            }
            cur += 1;
        }
        if cur < toks.len() && toks[cur].kind() == K::RParen {
            cur += 1;
        }
        return (Some(fields), cur);
    }
    (None, cur)
}

fn parse_eml_operand_expr(
    toks: &[SyntaxToken],
    start: usize,
    scope: &TypeScope<'_>,
) -> Result<(HirExpr, usize), String> {
    let mut ep = ExprParser::new(&toks[start..], scope);
    let expr = ep.parse_expr()?;
    Ok((expr, start + ep.pos()))
}

fn parse_eml_place(
    toks: &[SyntaxToken],
    start: usize,
    scope: &TypeScope<'_>,
) -> Result<(HirPlace, usize), String> {
    let mut ep = ExprParser::new(&toks[start..], scope);
    let place = ep.parse_place()?;
    Ok((place, start + ep.pos()))
}
