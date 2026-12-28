//! Pure-Rust RAP Transactional Buffer, Behavior Pool Dispatcher (`FOR MODIFY`,
//! `FOR DETERMINE`, `FOR VALIDATE`), and `READ / MODIFY / COMMIT / ROLLBACK ENTITIES` runtime.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use abap_cloud_hir::{
    AssignOp, EmlModifyOp, HirCallArg, HirEmlCommit, HirEmlModify, HirEmlRead, HirExpr, HirPlace,
    QueryPlan, RapBdef, RapEntityBehavior, RapHandlerKind, SelectItem, SourceLoc, SqlSource,
    SqlSourceKind,
};
use abap_cloud_value::{
    AbapType, AbapValue, ItabData, StructType, StructValue, TableKind, TableType,
};

use crate::vm::{Vm, VmSignal};

#[derive(Debug, Clone)]
pub struct BufferedEntityInstance {
    pub cid: String,
    pub key_pairs: Vec<(String, AbapValue)>,
    /// Row structured according to the CDS View Entity's `row_type`.
    pub cds_row: StructValue,
    /// Uppercase field names modified during this RAP LUW (for `WITH CHANGES` `%control`).
    pub changed_fields: HashSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct EntityTxBuffer {
    pub created: Vec<BufferedEntityInstance>,
    pub updated: Vec<BufferedEntityInstance>,
    pub deleted_keys: Vec<Vec<(String, AbapValue)>>,
    pub next_seq: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct RapTransactionalBuffer {
    /// Keyed by uppercase CDS entity name (`ZI_RAP_TRAVEL`).
    pub entities: HashMap<String, EntityTxBuffer>,
    pub reentrancy_depth: usize,
}

impl RapTransactionalBuffer {
    pub fn clear(&mut self) {
        self.entities.clear();
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entities
            .values()
            .all(|eb| eb.created.is_empty() && eb.updated.is_empty() && eb.deleted_keys.is_empty())
    }
}

impl Vm<'_> {
    pub(crate) fn exec_eml_modify(
        &mut self,
        eml: &HirEmlModify,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let Some(bdef) = self.find_bdef_for(eml.root_bdef.as_deref()) else {
            return Err(self.raise_system_exception(
                "CX_RAP_BDEF_NOT_FOUND",
                format!(
                    "Behavior definition `{}` not found in workspace",
                    eml.root_bdef.as_deref().unwrap_or("?")
                ),
                loc,
            ));
        };

        let mut mapped =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.mapped_response_type)));
        let mut failed =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.failed_response_type)));
        let mut reported =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.reported_response_type)));

        self.rap_buffer.reentrancy_depth += 1;
        let run_res =
            self.exec_eml_modify_inner(&bdef, eml, &mut mapped, &mut failed, &mut reported, loc);
        self.rap_buffer.reentrancy_depth = self.rap_buffer.reentrancy_depth.saturating_sub(1);
        run_res?;

        if let Some(mp) = &eml.mapped_target {
            self.write_place(mp, AssignOp::Assign, mapped, loc)?;
        }
        if let Some(fp) = &eml.failed_target {
            self.write_place(fp, AssignOp::Assign, failed.clone(), loc)?;
        }
        if let Some(rp) = &eml.reported_target {
            self.write_place(rp, AssignOp::Assign, reported, loc)?;
        }

        self.sy.subrc = if response_struct_has_entries(&failed) {
            4
        } else {
            0
        };
        Ok(())
    }

    fn exec_eml_modify_inner(
        &mut self,
        bdef: &RapBdef,
        eml: &HirEmlModify,
        mapped: &mut AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        // Track `(entity_alias, created_keys, updated_keys)` to fire `ON MODIFY` determinations!
        let mut touched_create: HashMap<String, Vec<Vec<(String, AbapValue)>>> = HashMap::new();
        let mut touched_update: HashMap<String, Vec<Vec<(String, AbapValue)>>> = HashMap::new();

        for op in &eml.operations {
            match op {
                EmlModifyOp::Create {
                    entity,
                    auto_fill_cid,
                    fields,
                    rows,
                } => {
                    let Some(eb) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let expected_tab = std_tab_ty(&eb.derived.create_row);
                    let rows_val = self.eval_expr(rows, Some(&expected_tab), loc)?;
                    let incoming = extract_input_rows(&rows_val);
                    let cds_row_ty = self.resolve_cds_struct(&eb);

                    for (idx, in_row) in incoming.into_iter().enumerate() {
                        self.consume_fuel(loc)?;
                        let mut cid = in_row
                            .field("%CID")
                            .map(AbapValue::to_abap_string)
                            .unwrap_or_default();
                        if cid.is_empty() && *auto_fill_cid {
                            cid = format!("__AUTO_CID_{}", idx + 1);
                        }

                        let mut new_cds = initial_struct_value(&cds_row_ty);
                        copy_matching_entity_fields(&mut new_cds, &in_row, fields.as_deref());

                        let mut changed_fields: HashSet<String> = match fields {
                            Some(explicit) => {
                                explicit.iter().map(|s| s.to_ascii_uppercase()).collect()
                            }
                            None => eb.all_fields.iter().map(|(n, _)| n.clone()).collect(),
                        };

                        // Managed early/auto numbering (`field ( numbering : managed ) TravelId;`)!
                        for mfield in &eb.managed_numbering_fields {
                            if new_cds.get(mfield).is_none_or(AbapValue::is_initial) {
                                let next_val = self.allocate_managed_key(&eb, mfield, loc)?;
                                if let Some(slot) = new_cds.get_mut(mfield) {
                                    *slot = next_val;
                                }
                            }
                            changed_fields.insert(mfield.clone());
                        }

                        let key_pairs = extract_keys_from_struct(&new_cds, &eb);

                        let ent_buf = self
                            .rap_buffer
                            .entities
                            .entry(eb.entity_name.clone())
                            .or_default();
                        ent_buf.created.push(BufferedEntityInstance {
                            cid: cid.clone(),
                            key_pairs: key_pairs.clone(),
                            cds_row: new_cds,
                            changed_fields,
                        });

                        // Record in `mapped-<alias>`
                        append_mapped_entry(mapped, &eb, &cid, &key_pairs);
                        touched_create
                            .entry(eb.alias.clone())
                            .or_default()
                            .push(key_pairs);
                    }
                }
                EmlModifyOp::Update {
                    entity,
                    fields,
                    rows,
                } => {
                    let Some(eb) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let expected_tab = std_tab_ty(&eb.derived.update_row);
                    let rows_val = self.eval_expr(rows, Some(&expected_tab), loc)?;
                    let incoming = extract_input_rows(&rows_val);

                    for in_row in incoming {
                        self.consume_fuel(loc)?;
                        let key_pairs = extract_keys_from_input(&in_row, &eb);
                        let current_tx_rows = self.read_transactional_entity_rows(&eb, loc)?;

                        let Some(mut target_cds) = current_tx_rows
                            .into_iter()
                            .find(|r| row_matches_keys(r, &key_pairs))
                        else {
                            append_failed_entry(failed, &eb, "", &key_pairs, "NOT_FOUND");
                            continue;
                        };

                        // Only overwrite fields in `FIELDS (...)` (and never overwrite key fields!)
                        let non_key_filter: Vec<String> = match fields {
                            Some(explicit) => explicit.clone(),
                            None => eb
                                .all_fields
                                .iter()
                                .map(|(n, _)| n.clone())
                                .filter(|n| !eb.key_fields.contains(n))
                                .collect(),
                        };
                        copy_matching_entity_fields(
                            &mut target_cds,
                            &in_row,
                            Some(&non_key_filter),
                        );

                        let ent_buf = self
                            .rap_buffer
                            .entities
                            .entry(eb.entity_name.clone())
                            .or_default();
                        // If created in this same LUW, update `created` in-place; else upsert `updated`!
                        if let Some(created_slot) = ent_buf
                            .created
                            .iter_mut()
                            .find(|c| keys_eq(&c.key_pairs, &key_pairs))
                        {
                            created_slot.cds_row = target_cds;
                            created_slot
                                .changed_fields
                                .extend(non_key_filter.iter().cloned());
                        } else if let Some(upd_slot) = ent_buf
                            .updated
                            .iter_mut()
                            .find(|u| keys_eq(&u.key_pairs, &key_pairs))
                        {
                            upd_slot.cds_row = target_cds;
                            upd_slot
                                .changed_fields
                                .extend(non_key_filter.iter().cloned());
                        } else {
                            ent_buf.updated.push(BufferedEntityInstance {
                                cid: String::new(),
                                key_pairs: key_pairs.clone(),
                                cds_row: target_cds,
                                changed_fields: non_key_filter.into_iter().collect(),
                            });
                        }

                        touched_update
                            .entry(eb.alias.clone())
                            .or_default()
                            .push(key_pairs);
                    }
                }
                EmlModifyOp::Delete { entity, keys } => {
                    let Some(eb) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let expected_tab = std_tab_ty(&eb.derived.key_row);
                    let keys_val = self.eval_expr(keys, Some(&expected_tab), loc)?;
                    for krow in extract_input_rows(&keys_val) {
                        let key_pairs = extract_keys_from_input(&krow, &eb);
                        let ent_buf = self
                            .rap_buffer
                            .entities
                            .entry(eb.entity_name.clone())
                            .or_default();
                        ent_buf
                            .created
                            .retain(|c| !keys_eq(&c.key_pairs, &key_pairs));
                        ent_buf
                            .updated
                            .retain(|u| !keys_eq(&u.key_pairs, &key_pairs));
                        if !ent_buf
                            .deleted_keys
                            .iter()
                            .any(|dk| keys_eq(dk, &key_pairs))
                        {
                            ent_buf.deleted_keys.push(key_pairs);
                        }
                    }
                }
                EmlModifyOp::ExecuteAction {
                    entity,
                    action,
                    keys,
                    result_target,
                } => {
                    let Some(eb) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let expected_tab = std_tab_ty(&eb.derived.key_row);
                    let keys_val = self.eval_expr(keys, Some(&expected_tab), loc)?;
                    let normalized_keys = normalize_keys_table(&keys_val, &eb);

                    let act_result = self.invoke_rap_action_handler(
                        bdef,
                        &eb,
                        action,
                        normalized_keys,
                        mapped,
                        failed,
                        reported,
                        loc,
                    )?;
                    if let Some(rt) = result_target {
                        self.write_place(rt, AssignOp::Assign, act_result, loc)?;
                    }
                }
            }
        }

        // Fire `ON MODIFY` determinations at outer EML level (`reentrancy_depth == 1`)!
        if self.rap_buffer.reentrancy_depth == 1 {
            for eb in &bdef.entities {
                for det in &eb.determinations {
                    if det.on_save {
                        continue;
                    }
                    let mut det_keys = Vec::new();
                    if det.on_create
                        && let Some(cks) = touched_create.get(&eb.alias)
                    {
                        det_keys.extend(cks.iter().cloned());
                    }
                    if det.on_update
                        && let Some(uks) = touched_update.get(&eb.alias)
                    {
                        for k in uks {
                            if !det_keys.iter().any(|ex| keys_eq(ex, k)) {
                                det_keys.push(k.clone());
                            }
                        }
                    }
                    if !det_keys.is_empty() {
                        let ktab = build_keys_table_from_pairs(eb, &det_keys);
                        self.invoke_rap_det_or_val_handler(
                            &eb.alias,
                            &eb.entity_name,
                            &det.name,
                            false,
                            ktab,
                            mapped,
                            failed,
                            reported,
                            loc,
                        )?;
                    }
                }
            }
        }

        Ok(())
    }

    pub(crate) fn exec_eml_read(
        &mut self,
        eml: &HirEmlRead,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let Some(bdef) = self.find_bdef_for(eml.root_bdef.as_deref()) else {
            return Err(self.raise_system_exception(
                "CX_RAP_BDEF_NOT_FOUND",
                format!(
                    "Behavior definition `{}` not found",
                    eml.root_bdef.as_deref().unwrap_or("?")
                ),
                loc,
            ));
        };

        let mut failed =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.failed_response_type)));
        let reported =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.reported_response_type)));

        for rd in &eml.reads {
            let Some(eb) = bdef.find_entity(&rd.entity).cloned() else {
                continue;
            };
            let expected_keys_ty = std_tab_ty(&eb.derived.key_row);
            let keys_val = self.eval_expr(&rd.keys, Some(&expected_keys_ty), loc)?;
            let req_rows = extract_input_rows(&keys_val);
            let tx_rows = self.read_transactional_entity_rows(&eb, loc)?;
            let with_changes = rd.with_changes || eml.with_changes;

            let row_struct_ty = if with_changes {
                Rc::clone(&eb.derived.read_changes_row)
            } else {
                Rc::clone(&eb.derived.read_result_row)
            };
            let res_tt = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(row_struct_ty),
                key_fields: Vec::new(),
                unique: false,
            });
            let mut out_itab = ItabData::new(res_tt);

            for k_in in req_rows {
                let key_pairs = extract_keys_from_input(&k_in, &eb);
                if with_changes {
                    let ent_buf = self.rap_buffer.entities.get(&eb.entity_name);
                    // 1. Deleted instances in RAP transaction appear in RESULT with `%tky` and `%chg = 'D'`!
                    if ent_buf
                        .is_some_and(|b| b.deleted_keys.iter().any(|dk| keys_eq(dk, &key_pairs)))
                    {
                        let chg_row = build_read_changes_struct(
                            &eb,
                            None,
                            &key_pairs,
                            "D",
                            &HashSet::new(),
                            rd.fields.as_deref(),
                        );
                        out_itab.rows.push(AbapValue::Struct(Box::new(chg_row)));
                        continue;
                    }
                    // 2. Created in RAP transaction -> `%chg = 'C'` + `%control`
                    if let Some(cr) = ent_buf
                        .and_then(|b| b.created.iter().find(|c| keys_eq(&c.key_pairs, &key_pairs)))
                    {
                        let chg_row = build_read_changes_struct(
                            &eb,
                            Some(&cr.cds_row),
                            &key_pairs,
                            "C",
                            &cr.changed_fields,
                            rd.fields.as_deref(),
                        );
                        out_itab.rows.push(AbapValue::Struct(Box::new(chg_row)));
                        continue;
                    }
                    // 3. Updated in RAP transaction -> `%chg = 'U'` + `%control`
                    if let Some(up) = ent_buf
                        .and_then(|b| b.updated.iter().find(|u| keys_eq(&u.key_pairs, &key_pairs)))
                    {
                        let chg_row = build_read_changes_struct(
                            &eb,
                            Some(&up.cds_row),
                            &key_pairs,
                            "U",
                            &up.changed_fields,
                            rd.fields.as_deref(),
                        );
                        out_itab.rows.push(AbapValue::Struct(Box::new(chg_row)));
                        continue;
                    }
                    // 4. Unmodified persisted instance -> `%chg = ''`, `%control` initial
                    if let Some(found) = tx_rows.iter().find(|r| row_matches_keys(r, &key_pairs)) {
                        let chg_row = build_read_changes_struct(
                            &eb,
                            Some(found),
                            &key_pairs,
                            "",
                            &HashSet::new(),
                            rd.fields.as_deref(),
                        );
                        out_itab.rows.push(AbapValue::Struct(Box::new(chg_row)));
                    } else {
                        append_failed_entry(&mut failed, &eb, "", &key_pairs, "NOT_FOUND");
                    }
                } else if let Some(found) = tx_rows.iter().find(|r| row_matches_keys(r, &key_pairs))
                {
                    let res_row = build_read_result_struct(&eb, found, rd.fields.as_deref());
                    out_itab.rows.push(AbapValue::Struct(Box::new(res_row)));
                } else {
                    append_failed_entry(&mut failed, &eb, "", &key_pairs, "NOT_FOUND");
                }
            }

            if let Some(rt) = &rd.result_target {
                self.write_place(
                    rt,
                    AssignOp::Assign,
                    AbapValue::Table(Rc::new(out_itab)),
                    loc,
                )?;
            }
        }

        if let Some(fp) = &eml.failed_target {
            self.write_place(fp, AssignOp::Assign, failed.clone(), loc)?;
        }
        if let Some(rp) = &eml.reported_target {
            self.write_place(rp, AssignOp::Assign, reported, loc)?;
        }
        self.sy.subrc = if response_struct_has_entries(&failed) {
            4
        } else {
            0
        };
        Ok(())
    }

    pub(crate) fn exec_eml_commit(
        &mut self,
        eml: &HirEmlCommit,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let bdefs: Vec<RapBdef> = if let Some(rname) = &eml.root_bdef {
            self.find_bdef_for(Some(rname)).into_iter().collect()
        } else {
            self.program.bdefs.values().cloned().collect()
        };

        let primary_bdef = bdefs.first().cloned();
        let mut mapped = primary_bdef.as_ref().map_or(AbapValue::Int4(0), |b| {
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&b.mapped_response_type)))
        });
        let mut failed = primary_bdef.as_ref().map_or(AbapValue::Int4(0), |b| {
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&b.failed_response_type)))
        });
        let mut reported = primary_bdef.as_ref().map_or(AbapValue::Int4(0), |b| {
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&b.reported_response_type)))
        });

        // 1. Save Sequence Phase 1: Run `ON SAVE` determinations & `ON SAVE` validations!
        for bdef in &bdefs {
            for eb in &bdef.entities {
                let touched_keys = self.collect_buffer_touched_keys(&eb.entity_name);
                if touched_keys.is_empty() {
                    continue;
                }
                for det in &eb.determinations {
                    if det.on_save {
                        let ktab = build_keys_table_from_pairs(eb, &touched_keys);
                        self.invoke_rap_det_or_val_handler(
                            &eb.alias,
                            &eb.entity_name,
                            &det.name,
                            false,
                            ktab,
                            &mut mapped,
                            &mut failed,
                            &mut reported,
                            loc,
                        )?;
                    }
                }
                for val in &eb.validations {
                    let ktab = build_keys_table_from_pairs(eb, &touched_keys);
                    self.invoke_rap_det_or_val_handler(
                        &eb.alias,
                        &eb.entity_name,
                        &val.name,
                        true,
                        ktab,
                        &mut mapped,
                        &mut failed,
                        &mut reported,
                        loc,
                    )?;
                }
            }
        }

        let has_failures = response_struct_has_entries(&failed);

        if let Some(fp) = &eml.failed_target {
            self.write_place(fp, AssignOp::Assign, failed, loc)?;
        }
        if let Some(rp) = &eml.reported_target {
            self.write_place(rp, AssignOp::Assign, reported, loc)?;
        }

        if has_failures {
            // Save aborted by validation failure (`sy-subrc = 4`); persistent table untouched!
            self.sy.subrc = 4;
            return Ok(());
        }

        // 2. Save Sequence Phase 2: Flush buffered creates/updates/deletes into `self.db`!
        if !eml.simulation {
            for bdef in &bdefs {
                for eb in &bdef.entities {
                    self.flush_entity_buffer_to_db(eb);
                }
            }
            self.rap_buffer.clear();
        }

        self.sy.subrc = 0;
        Ok(())
    }

    pub(crate) fn exec_eml_rollback(&mut self) {
        self.rap_buffer.clear();
        self.sy.subrc = 0;
    }

    // ─── Transactional View, Handler Dispatch & Persistence Mapping ───────────

    fn find_bdef_for(&self, name_or_alias: Option<&str>) -> Option<RapBdef> {
        let Some(target) = name_or_alias else {
            return self.program.bdefs.values().next().cloned();
        };
        let up = target.to_ascii_uppercase();
        if let Some(b) = self.program.bdefs.get(&up) {
            return Some(b.clone());
        }
        self.program
            .bdefs
            .values()
            .find(|b| b.find_entity(&up).is_some())
            .cloned()
    }

    fn resolve_cds_struct(&self, eb: &RapEntityBehavior) -> Rc<StructType> {
        if let Some(cv) = self.program.cds_views.get(&eb.entity_name) {
            return Rc::clone(&cv.row_type);
        }
        Rc::new(StructType {
            name: Some(eb.entity_name.clone()),
            fields: eb
                .all_fields
                .iter()
                .map(|(n, ty)| abap_cloud_value::StructField {
                    name: n.clone(),
                    ty: ty.clone(),
                })
                .collect(),
        })
    }

    fn read_transactional_entity_rows(
        &mut self,
        eb: &RapEntityBehavior,
        loc: &SourceLoc,
    ) -> Result<Vec<StructValue>, VmSignal> {
        // 1. Evaluate base CDS View Entity (or underlying persistent table)
        let plan = QueryPlan {
            ctes: Vec::new(),
            distinct: false,
            from: SqlSource {
                kind: SqlSourceKind::NamedEntity {
                    name: eb.entity_name.clone(),
                    args: Vec::new(),
                },
                alias: eb.alias.clone(),
            },
            joins: Vec::new(),
            associations: Vec::new(),
            for_all_entries: None,
            projections: vec![SelectItem::AllColumns],
            where_clause: None,
            group_by: Vec::new(),
            having: None,
            order_by: Vec::new(),
            up_to_rows: None,
            unions: Vec::new(),
        };
        let mut rows = self.eval_query_plan(&plan, &HashMap::new(), loc, 0)?.rows;

        // 2. Overlay uncommitted `RapTransactionalBuffer` changes!
        if let Some(ent_buf) = self.rap_buffer.entities.get(&eb.entity_name) {
            rows.retain(|r| {
                !ent_buf
                    .deleted_keys
                    .iter()
                    .any(|dk| row_matches_keys(r, dk))
            });
            for upd in &ent_buf.updated {
                if let Some(slot) = rows
                    .iter_mut()
                    .find(|r| row_matches_keys(r, &upd.key_pairs))
                {
                    *slot = upd.cds_row.clone();
                }
            }
            for cr in &ent_buf.created {
                rows.push(cr.cds_row.clone());
            }
        }

        Ok(rows)
    }

    fn allocate_managed_key(
        &mut self,
        eb: &RapEntityBehavior,
        field_name: &str,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let existing = self.read_transactional_entity_rows(eb, loc)?;
        let cur_seq = {
            let ent_buf = self
                .rap_buffer
                .entities
                .entry(eb.entity_name.clone())
                .or_default();
            if let Some(seq) = ent_buf.next_seq {
                let next = seq + 1;
                ent_buf.next_seq = Some(next);
                next
            } else {
                let max_existing = existing
                    .iter()
                    .filter_map(|r| r.get(field_name))
                    .filter_map(|v| v.to_i64().ok())
                    .max()
                    .unwrap_or(0)
                    .max(0) as u64;
                let first = max_existing + 1;
                ent_buf.next_seq = Some(first);
                first
            }
        };

        let field_ty = eb
            .all_fields
            .iter()
            .find(|(n, _)| n == field_name)
            .map_or(AbapType::Numc(8), |(_, ty)| ty.clone());

        AbapValue::Int8(cur_seq as i64)
            .convert_to(&field_ty)
            .map_err(|e| self.raise_value_error(e, loc))
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_rap_action_handler(
        &mut self,
        _bdef: &RapBdef,
        eb: &RapEntityBehavior,
        action_name: &str,
        keys_table: AbapValue,
        mapped: &mut AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let act_up = action_name.to_ascii_uppercase();
        let res_ty = std_tab_ty(&eb.derived.action_result_row);
        let mut result_val = AbapValue::initial_for(&res_ty);

        let Some((handler_cls, handler_method, res_param_name)) =
            self.find_action_handler(&eb.alias, &eb.entity_name, &act_up)
        else {
            return Ok(result_val);
        };

        let inst_id = self.instantiate_object(&handler_cls, &[], loc)?;

        // Bind temporary caller slots in current frame so `CHANGING` writebacks update `result`, `mapped`, `failed`, `reported`!
        let mut call_args = vec![HirCallArg {
            name: Some(self.first_importing_name(&handler_cls, &handler_method)),
            expr: HirExpr::Literal(keys_table),
            target_place: None,
        }];

        let tmp_prefix = format!("__RAP_ACT_{}", self.frames.len());
        let res_slot = format!("{tmp_prefix}_RES");
        let map_slot = format!("{tmp_prefix}_MAP");
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");

        {
            let frame = self.frames.last_mut().unwrap();
            frame.locals.insert(res_slot.clone(), result_val.clone());
            frame.locals.insert(map_slot.clone(), mapped.clone());
            frame.locals.insert(fail_slot.clone(), failed.clone());
            frame.locals.insert(rep_slot.clone(), reported.clone());
        }

        if let Some(rp) = res_param_name {
            call_args.push(changing_arg(&rp, &res_slot));
        }
        call_args.push(changing_arg("MAPPED", &map_slot));
        call_args.push(changing_arg("FAILED", &fail_slot));
        call_args.push(changing_arg("REPORTED", &rep_slot));

        let _ = self.invoke_method(
            Some(inst_id),
            &handler_cls,
            &handler_cls,
            &handler_method,
            &call_args,
            loc,
        )?;

        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(v) = frame.locals.remove(&res_slot) {
                result_val = v;
            }
            if let Some(v) = frame.locals.remove(&map_slot) {
                *mapped = v;
            }
            if let Some(v) = frame.locals.remove(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.locals.remove(&rep_slot) {
                *reported = v;
            }
        }

        Ok(result_val)
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_rap_det_or_val_handler(
        &mut self,
        alias: &str,
        entity_name: &str,
        item_name: &str,
        is_validation: bool,
        keys_table: AbapValue,
        mapped: &mut AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let Some((handler_cls, handler_method)) =
            self.find_det_or_val_handler(alias, entity_name, item_name, is_validation)
        else {
            return Ok(());
        };

        let inst_id = self.instantiate_object(&handler_cls, &[], loc)?;
        let imp_name = self.first_importing_name(&handler_cls, &handler_method);

        let tmp_prefix = format!("__RAP_DV_{}", self.frames.len());
        let map_slot = format!("{tmp_prefix}_MAP");
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");

        {
            let frame = self.frames.last_mut().unwrap();
            frame.locals.insert(map_slot.clone(), mapped.clone());
            frame.locals.insert(fail_slot.clone(), failed.clone());
            frame.locals.insert(rep_slot.clone(), reported.clone());
        }

        let call_args = vec![
            HirCallArg {
                name: Some(imp_name),
                expr: HirExpr::Literal(keys_table),
                target_place: None,
            },
            changing_arg("MAPPED", &map_slot),
            changing_arg("FAILED", &fail_slot),
            changing_arg("REPORTED", &rep_slot),
        ];

        self.rap_buffer.reentrancy_depth += 1;
        let invoke_res = self.invoke_method(
            Some(inst_id),
            &handler_cls,
            &handler_cls,
            &handler_method,
            &call_args,
            loc,
        );
        self.rap_buffer.reentrancy_depth = self.rap_buffer.reentrancy_depth.saturating_sub(1);
        invoke_res?;

        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(v) = frame.locals.remove(&map_slot) {
                *mapped = v;
            }
            if let Some(v) = frame.locals.remove(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.locals.remove(&rep_slot) {
                *reported = v;
            }
        }

        Ok(())
    }

    fn find_action_handler(
        &self,
        alias: &str,
        entity_name: &str,
        action_up: &str,
    ) -> Option<(String, String, Option<String>)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::Action { entity, action }) = &m.sig.rap_handler
                    && (entity == alias || entity == entity_name)
                    && action == action_up
                {
                    let res_param = m
                        .sig
                        .params
                        .iter()
                        .find(|p| {
                            p.kind == abap_cloud_hir::ParamKind::Changing
                                && !matches!(p.name.as_str(), "MAPPED" | "FAILED" | "REPORTED")
                        })
                        .map(|p| p.name.clone());
                    return Some((cname.clone(), mname.clone(), res_param));
                }
            }
        }
        None
    }

    fn find_det_or_val_handler(
        &self,
        alias: &str,
        entity_name: &str,
        item_up: &str,
        is_validation: bool,
    ) -> Option<(String, String)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                match (&m.sig.rap_handler, is_validation) {
                    (Some(RapHandlerKind::Validation { entity, name }), true)
                        if (entity == alias || entity == entity_name) && name == item_up =>
                    {
                        return Some((cname.clone(), mname.clone()));
                    }
                    (Some(RapHandlerKind::Determination { entity, name, .. }), false)
                        if (entity == alias || entity == entity_name) && name == item_up =>
                    {
                        return Some((cname.clone(), mname.clone()));
                    }
                    _ => {}
                }
            }
        }
        None
    }

    fn first_importing_name(&self, cls: &str, mname: &str) -> String {
        self.program
            .classes
            .get(cls)
            .and_then(|c| c.methods.get(mname))
            .and_then(|m| {
                m.sig
                    .params
                    .iter()
                    .find(|p| p.kind == abap_cloud_hir::ParamKind::Importing)
            })
            .map_or_else(|| "KEYS".into(), |p| p.name.clone())
    }

    fn collect_buffer_touched_keys(&self, entity_name: &str) -> Vec<Vec<(String, AbapValue)>> {
        let Some(ebuf) = self.rap_buffer.entities.get(entity_name) else {
            return Vec::new();
        };
        let mut keys = Vec::new();
        for c in &ebuf.created {
            keys.push(c.key_pairs.clone());
        }
        for u in &ebuf.updated {
            if !keys.iter().any(|ex| keys_eq(ex, &u.key_pairs)) {
                keys.push(u.key_pairs.clone());
            }
        }
        keys
    }

    fn flush_entity_buffer_to_db(&mut self, eb: &RapEntityBehavior) {
        let Some(db_table_name) = &eb.persistent_table else {
            return;
        };
        let Some(ent_buf) = self.rap_buffer.entities.remove(&eb.entity_name) else {
            return;
        };
        let Some(store) = self.db.get_table_mut(db_table_name) else {
            return;
        };

        let db_schema = Rc::clone(&store.schema.row_type);
        let db_keys = store.schema.key_fields.clone();

        let map_cds_to_db = |cds_row: &StructValue| -> StructValue {
            let mut db_row = initial_struct_value(&db_schema);
            for (idx, dbf) in db_schema.fields.iter().enumerate() {
                // Find mapped CDS field via `mapping for ... { CdsField = db_field; }`, else same name!
                let cds_fname = eb
                    .field_mapping
                    .iter()
                    .find(|(_, db_col)| db_col == &dbf.name)
                    .map_or(dbf.name.as_str(), |(cds_col, _)| cds_col.as_str());
                if let Some(cval) = cds_row.get(cds_fname)
                    && let Ok(coerced) = cval.convert_to(&dbf.ty)
                {
                    db_row.fields[idx] = coerced;
                }
            }
            db_row
        };

        let map_keys_to_db = |cds_keys: &[(String, AbapValue)]| -> Vec<(String, AbapValue)> {
            cds_keys
                .iter()
                .map(|(ck, cv)| {
                    let db_col = eb
                        .field_mapping
                        .iter()
                        .find(|(cds_c, _)| cds_c == ck)
                        .map_or_else(|| ck.clone(), |(_, db_c)| db_c.clone());
                    (db_col, cv.clone())
                })
                .collect()
        };

        // 1. Deletes
        for del_ck in &ent_buf.deleted_keys {
            let del_db_keys = map_keys_to_db(del_ck);
            store.rows.retain(|ex| !row_matches_keys(ex, &del_db_keys));
        }

        // 2. Updates
        for upd in &ent_buf.updated {
            let db_row = map_cds_to_db(&upd.cds_row);
            if let Some(slot) = store.rows.iter_mut().find(|ex| {
                db_keys.iter().all(|k| match (ex.get(k), db_row.get(k)) {
                    (Some(a), Some(b)) => a.abap_eq(b),
                    _ => false,
                })
            }) {
                // Only update columns that exist in `eb.field_mapping` or `eb.all_fields` so unprojected DB cols stay intact!
                for (cds_col, _) in &eb.all_fields {
                    let db_col = eb
                        .field_mapping
                        .iter()
                        .find(|(c, _)| c == cds_col)
                        .map_or(cds_col.as_str(), |(_, d)| d.as_str());
                    if let (Some(src_v), Some(dst_slot)) =
                        (upd.cds_row.get(cds_col), slot.get_mut(db_col))
                        && let Ok(coerced) = src_v.convert_to(&dst_slot.abap_type())
                    {
                        *dst_slot = coerced;
                    }
                }
            }
        }

        // 3. Creates
        for cr in &ent_buf.created {
            let db_row = map_cds_to_db(&cr.cds_row);
            store.rows.push(db_row);
        }
    }
}

// ─── Pure Helper Functions ────────────────────────────────────────────────────

fn std_tab_ty(row: &Rc<StructType>) -> AbapType {
    AbapType::Table(Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Struct(Rc::clone(row)),
        key_fields: Vec::new(),
        unique: false,
    }))
}

fn initial_struct_value(st: &Rc<StructType>) -> StructValue {
    match AbapValue::initial_for(&AbapType::Struct(Rc::clone(st))) {
        AbapValue::Struct(s) => *s,
        _ => unreachable!(),
    }
}

fn extract_input_rows(val: &AbapValue) -> Vec<AbapValue> {
    match val {
        AbapValue::Table(t) => t.rows.clone(),
        single => vec![single.clone()],
    }
}

fn copy_matching_entity_fields(
    dst: &mut StructValue,
    src: &AbapValue,
    allowed_fields: Option<&[String]>,
) {
    let AbapValue::Struct(src_s) = src else {
        return;
    };
    let dst_meta = dst.ty.fields.clone();
    for (idx, df) in dst_meta.iter().enumerate() {
        if let Some(mask) = allowed_fields
            && !mask.iter().any(|m| m.eq_ignore_ascii_case(&df.name))
        {
            continue;
        }
        if let Some(sv) = src_s.get(&df.name)
            && let Ok(coerced) = sv.convert_to(&df.ty)
        {
            dst.fields[idx] = coerced;
        }
    }
}

fn extract_keys_from_struct(row: &StructValue, eb: &RapEntityBehavior) -> Vec<(String, AbapValue)> {
    eb.key_fields
        .iter()
        .map(|k| {
            let v = row.get(k).cloned().unwrap_or(AbapValue::Int4(0));
            (k.clone(), v)
        })
        .collect()
}

fn extract_keys_from_input(in_row: &AbapValue, eb: &RapEntityBehavior) -> Vec<(String, AbapValue)> {
    let tky_sub = in_row.field("%TKY");
    eb.key_fields
        .iter()
        .map(|k| {
            let direct = in_row.field(k).filter(|v| !v.is_initial());
            let from_tky = tky_sub.and_then(|t| t.field(k)).filter(|v| !v.is_initial());
            let val = direct
                .or(from_tky)
                .or_else(|| in_row.field(k))
                .cloned()
                .unwrap_or(AbapValue::Int4(0));
            (k.clone(), val)
        })
        .collect()
}

fn keys_eq(a: &[(String, AbapValue)], b: &[(String, AbapValue)]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|((ka, va), (kb, vb))| ka == kb && va.abap_eq(vb))
}

fn row_matches_keys(row: &StructValue, keys: &[(String, AbapValue)]) -> bool {
    !keys.is_empty()
        && keys
            .iter()
            .all(|(k, expected)| row.get(k).is_some_and(|actual| actual.abap_eq(expected)))
}

fn populate_tky_and_keys(
    dst: &mut StructValue,
    eb: &RapEntityBehavior,
    keys: &[(String, AbapValue)],
) {
    let mut tky_val = initial_struct_value(&eb.derived.tky_struct);
    for (k, v) in keys {
        if let Some(tslot) = tky_val.get_mut(k)
            && let Ok(c) = v.convert_to(&tslot.abap_type())
        {
            *tslot = c;
        }
        if let Some(dslot) = dst.get_mut(k)
            && let Ok(c) = v.convert_to(&dslot.abap_type())
        {
            *dslot = c;
        }
    }
    if let Some(tky_field) = dst.get_mut("%TKY") {
        *tky_field = AbapValue::Struct(Box::new(tky_val));
    }
}

fn normalize_keys_table(raw_keys: &AbapValue, eb: &RapEntityBehavior) -> AbapValue {
    let rows = extract_input_rows(raw_keys);
    let pairs: Vec<Vec<(String, AbapValue)>> = rows
        .iter()
        .map(|r| extract_keys_from_input(r, eb))
        .collect();
    build_keys_table_from_pairs(eb, &pairs)
}

fn build_keys_table_from_pairs(
    eb: &RapEntityBehavior,
    key_list: &[Vec<(String, AbapValue)>],
) -> AbapValue {
    let tt = Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Struct(Rc::clone(&eb.derived.key_row)),
        key_fields: Vec::new(),
        unique: false,
    });
    let mut itab = ItabData::new(tt);
    for kpairs in key_list {
        let mut krow = initial_struct_value(&eb.derived.key_row);
        populate_tky_and_keys(&mut krow, eb, kpairs);
        itab.rows.push(AbapValue::Struct(Box::new(krow)));
    }
    AbapValue::Table(Rc::new(itab))
}

fn build_read_result_struct(
    eb: &RapEntityBehavior,
    cds_row: &StructValue,
    requested_fields: Option<&[String]>,
) -> StructValue {
    let mut out = initial_struct_value(&eb.derived.read_result_row);
    let keys = extract_keys_from_struct(cds_row, eb);
    populate_tky_and_keys(&mut out, eb, &keys);

    for (fname, fty) in &eb.all_fields {
        if let Some(req) = requested_fields
            && !eb.key_fields.contains(fname)
            && !req.iter().any(|r| r.eq_ignore_ascii_case(fname))
        {
            continue;
        }
        if let Some(v) = cds_row.get(fname)
            && let Some(slot) = out.get_mut(fname)
            && let Ok(c) = v.convert_to(fty)
        {
            *slot = c;
        }
    }
    out
}

fn build_read_changes_struct(
    eb: &RapEntityBehavior,
    cds_row: Option<&StructValue>,
    keys: &[(String, AbapValue)],
    chg_code: &str,
    changed_fields: &HashSet<String>,
    requested_fields: Option<&[String]>,
) -> StructValue {
    let mut out = initial_struct_value(&eb.derived.read_changes_row);
    populate_tky_and_keys(&mut out, eb, keys);

    if let Some(chg_slot) = out.get_mut("%CHG") {
        *chg_slot = AbapValue::Char {
            value: chg_code.to_string(),
            len: 1,
        };
    }

    if let Some(row) = cds_row {
        for (fname, fty) in &eb.all_fields {
            if let Some(req) = requested_fields
                && !eb.key_fields.contains(fname)
                && !req.iter().any(|r| r.eq_ignore_ascii_case(fname))
            {
                continue;
            }
            if let Some(v) = row.get(fname)
                && let Some(slot) = out.get_mut(fname)
                && let Ok(c) = v.convert_to(fty)
            {
                *slot = c;
            }
        }
    }

    if matches!(chg_code, "C" | "U" | "R")
        && let Some(AbapValue::Struct(ctrl)) = out.get_mut("%CONTROL")
    {
        for (fname, _) in &eb.all_fields {
            if changed_fields.contains(fname)
                && let Some(cslot) = ctrl.get_mut(fname)
            {
                *cslot = AbapValue::Numc {
                    digits: "01".into(),
                    len: 2,
                };
            }
        }
    }

    out
}

fn append_mapped_entry(
    mapped: &mut AbapValue,
    eb: &RapEntityBehavior,
    cid: &str,
    keys: &[(String, AbapValue)],
) {
    let Some(AbapValue::Table(rc_t)) = mapped.field_mut(&eb.alias) else {
        return;
    };
    let mut mrow = initial_struct_value(&eb.derived.mapped_row);
    if let Some(cslot) = mrow.get_mut("%CID") {
        *cslot = AbapValue::Str(Rc::from(cid));
    }
    populate_tky_and_keys(&mut mrow, eb, keys);
    Rc::make_mut(rc_t)
        .rows
        .push(AbapValue::Struct(Box::new(mrow)));
}

fn append_failed_entry(
    failed: &mut AbapValue,
    eb: &RapEntityBehavior,
    cid: &str,
    keys: &[(String, AbapValue)],
    cause: &str,
) {
    let Some(AbapValue::Table(rc_t)) = failed.field_mut(&eb.alias) else {
        return;
    };
    let mut frow = initial_struct_value(&eb.derived.failed_row);
    if let Some(cslot) = frow.get_mut("%CID") {
        *cslot = AbapValue::Str(Rc::from(cid));
    }
    if let Some(fslot) = frow.get_mut("%FAIL") {
        *fslot = AbapValue::Str(Rc::from(cause));
    }
    populate_tky_and_keys(&mut frow, eb, keys);
    Rc::make_mut(rc_t)
        .rows
        .push(AbapValue::Struct(Box::new(frow)));
}

fn response_struct_has_entries(resp: &AbapValue) -> bool {
    let AbapValue::Struct(s) = resp else {
        return false;
    };
    s.fields.iter().any(|f| !f.is_initial())
}

fn changing_arg(param_name: &str, local_var_name: &str) -> HirCallArg {
    HirCallArg {
        name: Some(param_name.to_string()),
        expr: HirExpr::Literal(AbapValue::Int4(0)),
        target_place: Some(HirPlace::Ident {
            name: local_var_name.to_string(),
            inline_decl: false,
            is_final: false,
        }),
    }
}
