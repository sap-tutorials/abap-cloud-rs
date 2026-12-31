//! Pure-Rust RAP Transactional Buffer, Behavior Pool Dispatcher (`FOR MODIFY`,
//! `FOR DETERMINE`, `FOR VALIDATE`), Parent–Child Composition (`CREATE BY \_Assoc`,
//! `READ BY \_Assoc ... LINK`), Managed Draft (`with draft`, `Edit`, `Prepare`,
//! `Activate`, `Discard`, `Resume`), and `READ / MODIFY / COMMIT / ROLLBACK ENTITIES` runtime.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use abap_cloud_hir::{
    AssignOp, EmlModifyOp, HirCallArg, HirEmlCommit, HirEmlModify, HirEmlRead, HirExpr, HirPlace,
    QueryPlan, RapAssocDef, RapBdef, RapEntityBehavior, RapHandlerKind, SelectItem, SourceLoc,
    SqlSource, SqlSourceKind,
};
use abap_cloud_value::{
    AbapType, AbapValue, ItabData, StructType, StructValue, TableKind, TableType,
};

use crate::vm::{Vm, VmSignal};

/// Dynamic per-instance feature control enablement flags evaluated via `FOR INSTANCE FEATURES`.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceFeatureFlags {
    pub update_enabled: bool,
    pub delete_enabled: bool,
    pub actions: HashMap<String, bool>,
}

type KeyPairs = Vec<(String, AbapValue)>;
type TouchedInstance = (KeyPairs, bool);

#[derive(Debug, Clone)]
pub struct BufferedEntityInstance {
    pub cid: String,
    pub key_pairs: KeyPairs,
    /// Row structured according to the CDS View Entity's `row_type`.
    pub cds_row: StructValue,
    /// Uppercase field names modified during this RAP LUW (for `WITH CHANGES` `%control`).
    pub changed_fields: HashSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct EntityTxBuffer {
    pub created: Vec<BufferedEntityInstance>,
    pub updated: Vec<BufferedEntityInstance>,
    pub deleted_keys: Vec<KeyPairs>,
    /// Managed RAP Draft instances (`%IS_DRAFT = '01'`).
    pub drafts: Vec<BufferedEntityInstance>,
    /// Draft keys explicitly discarded via `EXECUTE Discard` (reported in `FAILED`, even with `WITH CHANGES`).
    pub discarded_draft_keys: Vec<KeyPairs>,
    /// Whether `drafts` has already been hydrated from `self.db`'s `draft_table` in this VM session.
    pub drafts_hydrated: bool,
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
        self.entities.values().all(|eb| {
            eb.created.is_empty()
                && eb.updated.is_empty()
                && eb.deleted_keys.is_empty()
                && eb.drafts.is_empty()
        })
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

        if bdef.with_draft {
            for eb in &bdef.entities {
                self.hydrate_drafts_from_db(eb);
            }
        }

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

        ensure_failed_default_cause(&mut failed);
        normalize_reported_state_messages(&mut reported);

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

    fn resolve_handler_eb(&self, eb: &RapEntityBehavior) -> RapEntityBehavior {
        if let Some(base_name) = &eb.base_entity_name {
            for b in self.program.bdefs.values() {
                if !b.is_projection
                    && let Some(base_eb) = b.find_entity(base_name)
                {
                    return base_eb.clone();
                }
            }
        }
        eb.clone()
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
        // Track `(entity_alias, Vec<(keys, is_draft)>)` to fire `ON MODIFY` determinations!
        let mut touched_create: HashMap<String, Vec<TouchedInstance>> = HashMap::new();
        let mut touched_update: HashMap<String, Vec<TouchedInstance>> = HashMap::new();

        for op in &eml.operations {
            match op {
                EmlModifyOp::Create {
                    entity,
                    auto_fill_cid,
                    fields,
                    rows,
                } => {
                    let Some(proj_eb) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let eb = self.resolve_handler_eb(&proj_eb);
                    let buf_key = eb.entity_name.clone();
                    let expected_tab = std_tab_ty(&eb.derived.create_row);
                    let rows_val = self.eval_expr(rows, Some(&expected_tab), loc)?;
                    let incoming = extract_input_rows(&rows_val);
                    let cds_row_ty = self.resolve_cds_struct(&eb);

                    // Unmanaged Early Numbering (`early numbering` + `FOR NUMBERING` handler)!
                    let mut early_numbered_keys: HashMap<String, KeyPairs> = HashMap::new();
                    if (eb.early_numbering
                        || self.find_numbering_handler(&eb.alias, &buf_key).is_some())
                        && !incoming.is_empty()
                    {
                        let mut num_tab = ItabData::new(Rc::new(TableType {
                            kind: TableKind::Standard,
                            row_type: AbapType::Struct(Rc::clone(&eb.derived.create_row)),
                            key_fields: Vec::new(),
                            unique: false,
                            secondary_keys: Vec::new(),
                        }));
                        for (idx, in_row) in incoming.iter().enumerate() {
                            let mut crow = initial_struct_value(&eb.derived.create_row);
                            let is_d = bdef.with_draft && extract_is_draft(in_row);
                            let mut cid = in_row
                                .field("%CID")
                                .map(AbapValue::to_abap_string)
                                .unwrap_or_default();
                            if cid.is_empty() {
                                cid = format!("__AUTO_CID_{}", idx + 1);
                            }
                            copy_matching_entity_fields(&mut crow, in_row, None);
                            let kps = extract_keys_from_input(in_row, &eb);
                            populate_tky_and_keys(&mut crow, &eb, &kps, is_d);
                            if let Some(cs) = crow.get_mut("%CID") {
                                *cs = AbapValue::Str(Rc::from(cid.as_str()));
                            }
                            num_tab.rows.push(AbapValue::Struct(Box::new(crow)));
                        }
                        let mut num_mapped = AbapValue::initial_for(&AbapType::Struct(Rc::clone(
                            &bdef.mapped_response_type,
                        )));
                        self.invoke_rap_numbering_handler(
                            &eb.alias,
                            &buf_key,
                            AbapValue::Table(Rc::new(num_tab)),
                            &mut num_mapped,
                            failed,
                            reported,
                            loc,
                        )?;
                        if let Some(AbapValue::Table(mt)) = num_mapped.field(&eb.alias) {
                            for mrow in &mt.rows {
                                let mcid = mrow
                                    .field("%CID")
                                    .map(AbapValue::to_abap_string)
                                    .unwrap_or_default();
                                let mk = extract_keys_from_input(mrow, &eb);
                                if !mcid.is_empty() {
                                    early_numbered_keys.insert(mcid, mk);
                                }
                            }
                        }
                    }

                    for (idx, in_row) in incoming.into_iter().enumerate() {
                        self.consume_fuel(loc)?;
                        let is_draft = bdef.with_draft && extract_is_draft(&in_row);
                        let mut cid = in_row
                            .field("%CID")
                            .map(AbapValue::to_abap_string)
                            .unwrap_or_default();
                        let lookup_cid = if cid.is_empty() {
                            format!("__AUTO_CID_{}", idx + 1)
                        } else {
                            cid.clone()
                        };
                        if cid.is_empty() && *auto_fill_cid {
                            cid = lookup_cid.clone();
                        }

                        let mut new_cds = initial_struct_value(&cds_row_ty);
                        copy_matching_entity_fields(&mut new_cds, &in_row, fields.as_deref());

                        let mut changed_fields: HashSet<String> = match fields {
                            Some(explicit) => {
                                explicit.iter().map(|s| s.to_ascii_uppercase()).collect()
                            }
                            None => eb.all_fields.iter().map(|(n, _)| n.clone()).collect(),
                        };

                        // Apply early-numbered keys returned by `FOR NUMBERING` handler
                        if let Some(ek) = early_numbered_keys.get(&lookup_cid) {
                            for (kf, kv) in ek {
                                if !kv.is_initial()
                                    && let Some(slot) = new_cds.get_mut(kf)
                                    && let Ok(c) = kv.convert_to(&slot.abap_type())
                                {
                                    *slot = c;
                                    changed_fields.insert(kf.clone());
                                }
                            }
                        }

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

                        let ent_buf = self.rap_buffer.entities.entry(buf_key.clone()).or_default();
                        let inst = BufferedEntityInstance {
                            cid: cid.clone(),
                            key_pairs: key_pairs.clone(),
                            cds_row: new_cds,
                            changed_fields,
                        };
                        if is_draft {
                            ent_buf
                                .discarded_draft_keys
                                .retain(|dk| !keys_eq(dk, &key_pairs));
                            ent_buf.drafts.push(inst);
                            self.sync_draft_table_in_db(&eb, &buf_key);
                        } else {
                            ent_buf.created.push(inst);
                        }

                        append_mapped_entry(mapped, &eb, &cid, &key_pairs, is_draft);
                        touched_create
                            .entry(eb.alias.clone())
                            .or_default()
                            .push((key_pairs, is_draft));
                    }
                }
                EmlModifyOp::CreateByAssoc {
                    entity,
                    assoc,
                    auto_fill_cid,
                    fields,
                    rows,
                } => {
                    let Some(parent_eb) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let Some(assoc_def) = parent_eb.find_assoc(assoc).cloned() else {
                        continue;
                    };
                    let Some(child_eb) = bdef.find_entity(&assoc_def.target_entity).cloned() else {
                        continue;
                    };

                    let expected_tab = std_tab_ty(&assoc_def.create_by_assoc_row);
                    let rows_val = self.eval_expr(rows, Some(&expected_tab), loc)?;
                    let parent_wrappers = extract_input_rows(&rows_val);
                    let child_cds_ty = self.resolve_cds_struct(&child_eb);

                    for (p_idx, wrapper) in parent_wrappers.into_iter().enumerate() {
                        self.consume_fuel(loc)?;
                        let cid_ref = wrapper
                            .field("%CID_REF")
                            .map(AbapValue::to_abap_string)
                            .unwrap_or_default();

                        // Resolve parent keys & draft status either via `%CID_REF` (same-LUW create) or `%TKY` / direct keys!
                        let (parent_keys, is_draft) = if !cid_ref.is_empty()
                            && let Some((pk, pd)) =
                                self.lookup_keys_by_cid(&parent_eb.entity_name, &cid_ref)
                        {
                            (pk, pd)
                        } else {
                            let pk = extract_keys_from_input(&wrapper, &parent_eb);
                            let pd = bdef.with_draft && extract_is_draft(&wrapper);
                            (pk, pd)
                        };

                        if !self.entity_instance_exists(&parent_eb, &parent_keys, is_draft, loc)? {
                            append_failed_entry(
                                failed,
                                &parent_eb,
                                &cid_ref,
                                &parent_keys,
                                is_draft,
                                "NOT_FOUND",
                            );
                            continue;
                        }

                        let Some(target_tab) = wrapper.field("%TARGET") else {
                            continue;
                        };
                        let child_inputs = extract_input_rows(target_tab);

                        for (c_idx, c_in) in child_inputs.into_iter().enumerate() {
                            self.consume_fuel(loc)?;
                            let mut child_cid = c_in
                                .field("%CID")
                                .map(AbapValue::to_abap_string)
                                .unwrap_or_default();
                            if child_cid.is_empty() && *auto_fill_cid {
                                child_cid = format!("__AUTO_CBA_{}_{}", p_idx + 1, c_idx + 1);
                            }

                            let mut new_child = initial_struct_value(&child_cds_ty);
                            copy_matching_entity_fields(&mut new_child, &c_in, fields.as_deref());

                            let mut changed_fields: HashSet<String> = match fields {
                                Some(explicit) => {
                                    explicit.iter().map(|s| s.to_ascii_uppercase()).collect()
                                }
                                None => {
                                    child_eb.all_fields.iter().map(|(n, _)| n.clone()).collect()
                                }
                            };

                            // Copy parent foreign-key values (`TravelId -> TravelId`) onto child!
                            for (p_col, c_col) in &assoc_def.join_keys {
                                if let Some((_, pval)) =
                                    parent_keys.iter().find(|(k, _)| k == p_col)
                                    && let Some(slot) = new_child.get_mut(c_col)
                                    && let Ok(coerced) = pval.convert_to(&slot.abap_type())
                                {
                                    *slot = coerced;
                                    changed_fields.insert(c_col.clone());
                                }
                            }

                            // Auto-number child key fields (`BookingId`) if declared `numbering : managed` or initial key!
                            for ckey in &child_eb.key_fields {
                                let is_parent_fk =
                                    assoc_def.join_keys.iter().any(|(_, ck)| ck == ckey);
                                if !is_parent_fk
                                    && (child_eb.managed_numbering_fields.contains(ckey)
                                        || new_child.get(ckey).is_none_or(AbapValue::is_initial))
                                    && new_child.get(ckey).is_none_or(AbapValue::is_initial)
                                {
                                    let next_val =
                                        self.allocate_managed_key(&child_eb, ckey, loc)?;
                                    if let Some(slot) = new_child.get_mut(ckey) {
                                        *slot = next_val;
                                    }
                                    changed_fields.insert(ckey.clone());
                                }
                            }

                            let child_keys = extract_keys_from_struct(&new_child, &child_eb);
                            let child_buf = self
                                .rap_buffer
                                .entities
                                .entry(child_eb.entity_name.clone())
                                .or_default();
                            let inst = BufferedEntityInstance {
                                cid: child_cid.clone(),
                                key_pairs: child_keys.clone(),
                                cds_row: new_child,
                                changed_fields,
                            };
                            if is_draft {
                                child_buf
                                    .discarded_draft_keys
                                    .retain(|dk| !keys_eq(dk, &child_keys));
                                child_buf.drafts.push(inst);
                            } else {
                                child_buf.created.push(inst);
                            }

                            append_mapped_entry(
                                mapped,
                                &child_eb,
                                &child_cid,
                                &child_keys,
                                is_draft,
                            );
                            touched_create
                                .entry(child_eb.alias.clone())
                                .or_default()
                                .push((child_keys, is_draft));
                        }
                    }
                }
                EmlModifyOp::Update {
                    entity,
                    fields,
                    set_fields,
                    rows,
                } => {
                    let Some(proj_eb) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let eb = self.resolve_handler_eb(&proj_eb);
                    let buf_key = eb.entity_name.clone();
                    let expected_tab = std_tab_ty(&eb.derived.update_row);
                    let rows_val = self.eval_expr(rows, Some(&expected_tab), loc)?;
                    let incoming = extract_input_rows(&rows_val);

                    for in_row in incoming {
                        self.consume_fuel(loc)?;
                        let is_draft = bdef.with_draft && extract_is_draft(&in_row);
                        let key_pairs = extract_keys_from_input(&in_row, &eb);

                        let non_key_filter: Vec<String> = match fields {
                            Some(explicit) => explicit.clone(),
                            None if *set_fields => eb
                                .all_fields
                                .iter()
                                .map(|(n, _)| n.clone())
                                .filter(|n| {
                                    !eb.key_fields.contains(n)
                                        && in_row.field(n).is_some_and(|v| !v.is_initial())
                                })
                                .collect(),
                            None => eb
                                .all_fields
                                .iter()
                                .map(|(n, _)| n.clone())
                                .filter(|n| !eb.key_fields.contains(n))
                                .collect(),
                        };

                        if is_draft {
                            let ent_buf =
                                self.rap_buffer.entities.entry(buf_key.clone()).or_default();
                            if let Some(d_slot) = ent_buf
                                .drafts
                                .iter_mut()
                                .find(|d| keys_eq(&d.key_pairs, &key_pairs))
                            {
                                copy_matching_entity_fields(
                                    &mut d_slot.cds_row,
                                    &in_row,
                                    Some(&non_key_filter),
                                );
                                d_slot.changed_fields.extend(non_key_filter.iter().cloned());
                                self.sync_draft_table_in_db(&eb, &buf_key);
                                touched_update
                                    .entry(eb.alias.clone())
                                    .or_default()
                                    .push((key_pairs, true));
                            } else {
                                append_failed_entry(failed, &eb, "", &key_pairs, true, "NOT_FOUND");
                            }
                            continue;
                        }

                        let current_tx_rows = self.read_transactional_entity_rows(&eb, loc)?;
                        let Some(mut target_cds) = current_tx_rows
                            .into_iter()
                            .find(|r| row_matches_keys(r, &key_pairs))
                        else {
                            append_failed_entry(failed, &eb, "", &key_pairs, false, "NOT_FOUND");
                            continue;
                        };

                        copy_matching_entity_fields(
                            &mut target_cds,
                            &in_row,
                            Some(&non_key_filter),
                        );

                        let ent_buf = self.rap_buffer.entities.entry(buf_key.clone()).or_default();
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
                            .push((key_pairs, false));
                    }
                }
                EmlModifyOp::Delete { entity, keys } => {
                    let Some(eb) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let buf_key = eb
                        .base_entity_name
                        .clone()
                        .unwrap_or_else(|| eb.entity_name.clone());
                    let expected_tab = std_tab_ty(&eb.derived.key_row);
                    let keys_val = self.eval_expr(keys, Some(&expected_tab), loc)?;
                    for krow in extract_input_rows(&keys_val) {
                        let is_draft = bdef.with_draft && extract_is_draft(&krow);
                        let key_pairs = extract_keys_from_input(&krow, &eb);
                        let ent_buf = self.rap_buffer.entities.entry(buf_key.clone()).or_default();
                        if is_draft {
                            ent_buf
                                .drafts
                                .retain(|d| !keys_eq(&d.key_pairs, &key_pairs));
                            if !ent_buf
                                .discarded_draft_keys
                                .iter()
                                .any(|dk| keys_eq(dk, &key_pairs))
                            {
                                ent_buf.discarded_draft_keys.push(key_pairs);
                            }
                            self.sync_draft_table_in_db(&eb, &buf_key);
                        } else {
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
                }
                EmlModifyOp::ExecuteAction {
                    entity,
                    action,
                    keys,
                    result_target,
                } => {
                    let Some(proj_eb) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let eb = self.resolve_handler_eb(&proj_eb);
                    let act_up = action.to_ascii_uppercase();
                    let buf_key = eb.entity_name.clone();
                    let expected_tab = self
                        .program
                        .global_types
                        .get(&format!(
                            "RAP::TABLE_FOR_ACTION_IMPORT::{}~{act_up}",
                            eb.entity_name
                        ))
                        .or_else(|| {
                            self.program.global_types.get(&format!(
                                "RAP::TABLE_FOR_ACTION_IMPORT::{}~{act_up}",
                                eb.alias
                            ))
                        })
                        .cloned()
                        .unwrap_or_else(|| std_tab_ty(&eb.derived.key_row));
                    let keys_val = self.eval_expr(keys, Some(&expected_tab), loc)?;

                    let act_result = if bdef.with_draft
                        && matches!(
                            act_up.as_str(),
                            "EDIT" | "PREPARE" | "ACTIVATE" | "DISCARD" | "RESUME"
                        ) {
                        self.exec_builtin_draft_action(
                            bdef, &eb, &act_up, &keys_val, mapped, failed, reported, loc,
                        )?
                    } else {
                        let normalized_keys = self.normalize_action_keys_table(
                            &keys_val,
                            &eb,
                            &buf_key,
                            &expected_tab,
                            bdef.with_draft,
                        );
                        self.invoke_rap_action_handler(
                            bdef,
                            &eb,
                            action,
                            normalized_keys,
                            mapped,
                            failed,
                            reported,
                            loc,
                        )?
                    };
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
                    let mut det_keys: Vec<TouchedInstance> = Vec::new();
                    if det.on_create
                        && let Some(cks) = touched_create.get(&eb.alias)
                    {
                        det_keys.extend(cks.iter().cloned());
                    }
                    if det.on_update
                        && let Some(uks) = touched_update.get(&eb.alias)
                    {
                        for (k, d) in uks {
                            if !det_keys
                                .iter()
                                .any(|(ex_k, ex_d)| ex_d == d && keys_eq(ex_k, k))
                            {
                                det_keys.push((k.clone(), *d));
                            }
                        }
                    }
                    if !det_keys.is_empty() {
                        let ktab = build_keys_table_from_instances(eb, &det_keys);
                        let target_ent = eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name);
                        self.invoke_rap_det_or_val_handler(
                            &eb.alias, target_ent, &det.name, false, ktab, mapped, failed,
                            reported, loc,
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

        if bdef.with_draft {
            for eb in &bdef.entities {
                self.hydrate_drafts_from_db(eb);
            }
        }

        let mut failed =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.failed_response_type)));
        let reported =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.reported_response_type)));

        for rd in &eml.reads {
            let Some(eb) = bdef.find_entity(&rd.entity).cloned() else {
                continue;
            };

            if let Some(assoc_raw) = &rd.by_assoc {
                self.exec_eml_read_by_assoc(&bdef, &eb, assoc_raw, rd, &mut failed, loc)?;
                continue;
            }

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
                secondary_keys: Vec::new(),
            });
            let mut out_itab = ItabData::new(res_tt);

            for k_in in req_rows {
                let is_draft = bdef.with_draft && extract_is_draft(&k_in);
                let key_pairs = extract_keys_from_input(&k_in, &eb);

                if is_draft {
                    let buf_key = eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name);
                    let ent_buf = self.rap_buffer.entities.get(buf_key);
                    // Per ABAP 2611 `WITH CHANGES` spec: discarded drafts return in `FAILED` (not `RESULT`)!
                    if ent_buf.is_some_and(|b| {
                        b.discarded_draft_keys
                            .iter()
                            .any(|dk| keys_eq(dk, &key_pairs))
                    }) {
                        append_failed_entry(&mut failed, &eb, "", &key_pairs, true, "NOT_FOUND");
                        continue;
                    }
                    if let Some(d_inst) = ent_buf
                        .and_then(|b| b.drafts.iter().find(|d| keys_eq(&d.key_pairs, &key_pairs)))
                    {
                        if with_changes {
                            let chg_code =
                                if tx_rows.iter().any(|r| row_matches_keys(r, &key_pairs)) {
                                    "U"
                                } else {
                                    "C"
                                };
                            let chg_row = build_read_changes_struct(
                                &eb,
                                Some(&d_inst.cds_row),
                                &key_pairs,
                                true,
                                chg_code,
                                &d_inst.changed_fields,
                                rd.fields.as_deref(),
                            );
                            out_itab.rows.push(AbapValue::Struct(Box::new(chg_row)));
                        } else {
                            let res_row = build_read_result_struct(
                                &eb,
                                &d_inst.cds_row,
                                true,
                                rd.fields.as_deref(),
                            );
                            out_itab.rows.push(AbapValue::Struct(Box::new(res_row)));
                        }
                    } else {
                        append_failed_entry(&mut failed, &eb, "", &key_pairs, true, "NOT_FOUND");
                    }
                    continue;
                }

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
                            false,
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
                            false,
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
                            false,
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
                            false,
                            "",
                            &HashSet::new(),
                            rd.fields.as_deref(),
                        );
                        out_itab.rows.push(AbapValue::Struct(Box::new(chg_row)));
                    } else {
                        append_failed_entry(&mut failed, &eb, "", &key_pairs, false, "NOT_FOUND");
                    }
                } else if let Some(found) = tx_rows.iter().find(|r| row_matches_keys(r, &key_pairs))
                {
                    let res_row = build_read_result_struct(&eb, found, false, rd.fields.as_deref());
                    out_itab.rows.push(AbapValue::Struct(Box::new(res_row)));
                } else {
                    append_failed_entry(&mut failed, &eb, "", &key_pairs, false, "NOT_FOUND");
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

    fn exec_eml_read_by_assoc(
        &mut self,
        bdef: &RapBdef,
        parent_eb: &RapEntityBehavior,
        assoc_raw: &str,
        rd: &abap_cloud_hir::EmlReadOp,
        failed: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let Some(assoc_def) = parent_eb.find_assoc(assoc_raw).cloned() else {
            return Ok(());
        };
        let Some(target_eb) = bdef.find_entity(&assoc_def.target_entity).cloned() else {
            return Ok(());
        };

        let expected_keys_ty = std_tab_ty(&parent_eb.derived.key_row);
        let keys_val = self.eval_expr(&rd.keys, Some(&expected_keys_ty), loc)?;
        let req_rows = extract_input_rows(&keys_val);

        let active_targets = self.read_transactional_entity_rows(&target_eb, loc)?;
        let draft_targets: Vec<StructValue> = self
            .rap_buffer
            .entities
            .get(&target_eb.entity_name)
            .map(|b| b.drafts.iter().map(|d| d.cds_row.clone()).collect())
            .unwrap_or_default();

        let res_tt = Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: AbapType::Struct(Rc::clone(&target_eb.derived.read_result_row)),
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        });
        let link_tt = Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: AbapType::Struct(Rc::clone(&assoc_def.read_link_row)),
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        });
        let mut out_itab = ItabData::new(res_tt);
        let mut link_itab = ItabData::new(link_tt);

        for k_in in req_rows {
            let is_draft = bdef.with_draft && extract_is_draft(&k_in);
            let parent_keys = extract_keys_from_input(&k_in, parent_eb);

            if !self.entity_instance_exists(parent_eb, &parent_keys, is_draft, loc)? {
                append_failed_entry(failed, parent_eb, "", &parent_keys, is_draft, "NOT_FOUND");
                continue;
            }

            let pool = if is_draft {
                &draft_targets
            } else {
                &active_targets
            };

            for t_row in pool {
                if assoc_row_matches(&parent_keys, t_row, &assoc_def) {
                    let target_keys = extract_keys_from_struct(t_row, &target_eb);
                    let res_row =
                        build_read_result_struct(&target_eb, t_row, is_draft, rd.fields.as_deref());
                    out_itab.rows.push(AbapValue::Struct(Box::new(res_row)));

                    let mut lrow = initial_struct_value(&assoc_def.read_link_row);
                    let mut src_k = initial_struct_value(&parent_eb.derived.key_row);
                    populate_tky_and_keys(&mut src_k, parent_eb, &parent_keys, is_draft);
                    let mut tgt_k = initial_struct_value(&target_eb.derived.key_row);
                    populate_tky_and_keys(&mut tgt_k, &target_eb, &target_keys, is_draft);
                    if let Some(s_slot) = lrow.get_mut("SOURCE") {
                        *s_slot = AbapValue::Struct(Box::new(src_k));
                    }
                    if let Some(t_slot) = lrow.get_mut("TARGET") {
                        *t_slot = AbapValue::Struct(Box::new(tgt_k));
                    }
                    link_itab.rows.push(AbapValue::Struct(Box::new(lrow)));
                }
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
        if let Some(lt) = &rd.link_target {
            self.write_place(
                lt,
                AssignOp::Assign,
                AbapValue::Table(Rc::new(link_itab)),
                loc,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_builtin_draft_action(
        &mut self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
        act_up: &str,
        keys_val: &AbapValue,
        mapped: &mut AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let res_tt = Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: AbapType::Struct(Rc::clone(&eb.derived.action_result_row)),
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        });
        let mut out_res = ItabData::new(res_tt);
        let req_rows = extract_input_rows(keys_val);

        match act_up {
            "EDIT" => {
                let active_rows = self.read_transactional_entity_rows(eb, loc)?;
                for k_in in req_rows {
                    let cid_ref = k_in
                        .field("%CID_REF")
                        .map(AbapValue::to_abap_string)
                        .unwrap_or_default();
                    let key_pairs = extract_keys_from_input(&k_in, eb);
                    let Some(active_cds) = active_rows
                        .iter()
                        .find(|r| row_matches_keys(r, &key_pairs))
                        .cloned()
                    else {
                        append_failed_entry(failed, eb, &cid_ref, &key_pairs, false, "NOT_FOUND");
                        continue;
                    };

                    // Copy root active row into draft buffer (`%IS_DRAFT = '01'`)
                    {
                        let ent_buf = self
                            .rap_buffer
                            .entities
                            .entry(eb.entity_name.clone())
                            .or_default();
                        ent_buf
                            .discarded_draft_keys
                            .retain(|dk| !keys_eq(dk, &key_pairs));
                        ent_buf
                            .drafts
                            .retain(|d| !keys_eq(&d.key_pairs, &key_pairs));
                        ent_buf.drafts.push(BufferedEntityInstance {
                            cid: cid_ref.clone(),
                            key_pairs: key_pairs.clone(),
                            cds_row: active_cds.clone(),
                            changed_fields: HashSet::new(),
                        });
                    }
                    append_mapped_entry(mapped, eb, &cid_ref, &key_pairs, true);
                    out_res.rows.push(build_action_result_entry(
                        eb,
                        &cid_ref,
                        &key_pairs,
                        true,
                        &active_cds,
                    ));

                    // Cascade-copy composed child active rows into child draft buffers!
                    for assoc in &eb.associations {
                        if !assoc.has_create {
                            continue;
                        }
                        let Some(child_eb) = bdef.find_entity(&assoc.target_entity).cloned() else {
                            continue;
                        };
                        let child_active = self.read_transactional_entity_rows(&child_eb, loc)?;
                        let matching_children: Vec<StructValue> = child_active
                            .into_iter()
                            .filter(|cr| assoc_row_matches(&key_pairs, cr, assoc))
                            .collect();
                        let child_buf = self
                            .rap_buffer
                            .entities
                            .entry(child_eb.entity_name.clone())
                            .or_default();
                        for cr in matching_children {
                            let ckeys = extract_keys_from_struct(&cr, &child_eb);
                            child_buf
                                .discarded_draft_keys
                                .retain(|dk| !keys_eq(dk, &ckeys));
                            child_buf.drafts.retain(|d| !keys_eq(&d.key_pairs, &ckeys));
                            child_buf.drafts.push(BufferedEntityInstance {
                                cid: String::new(),
                                key_pairs: ckeys.clone(),
                                cds_row: cr,
                                changed_fields: HashSet::new(),
                            });
                            append_mapped_entry(mapped, &child_eb, "", &ckeys, true);
                        }
                    }
                }
            }
            "PREPARE" => {
                let mut draft_instances = Vec::new();
                for k_in in req_rows {
                    let key_pairs = extract_keys_from_input(&k_in, eb);
                    let exists = self
                        .rap_buffer
                        .entities
                        .get(&eb.entity_name)
                        .is_some_and(|b| {
                            b.drafts.iter().any(|d| keys_eq(&d.key_pairs, &key_pairs))
                        });
                    if exists {
                        draft_instances.push((key_pairs, true));
                    } else {
                        append_failed_entry(failed, eb, "", &key_pairs, true, "NOT_FOUND");
                    }
                }
                if !draft_instances.is_empty() {
                    let ktab = build_keys_table_from_instances(eb, &draft_instances);
                    for det in &eb.determinations {
                        if (eb.prepare_determinations.is_empty()
                            || eb.prepare_determinations.contains(&det.name))
                            && (det.on_save || eb.prepare_determinations.contains(&det.name))
                        {
                            self.invoke_rap_det_or_val_handler(
                                &eb.alias,
                                &eb.entity_name,
                                &det.name,
                                false,
                                ktab.clone(),
                                mapped,
                                failed,
                                reported,
                                loc,
                            )?;
                        }
                    }
                    for val in &eb.validations {
                        if eb.prepare_validations.is_empty()
                            || eb.prepare_validations.contains(&val.name)
                        {
                            self.invoke_rap_det_or_val_handler(
                                &eb.alias,
                                &eb.entity_name,
                                &val.name,
                                true,
                                ktab.clone(),
                                mapped,
                                failed,
                                reported,
                                loc,
                            )?;
                        }
                    }
                }
            }
            "ACTIVATE" => {
                let active_rows = self.read_transactional_entity_rows(eb, loc)?;
                for k_in in req_rows {
                    let key_pairs = extract_keys_from_input(&k_in, eb);
                    let Some(draft_inst) = self
                        .rap_buffer
                        .entities
                        .get(&eb.entity_name)
                        .and_then(|b| b.drafts.iter().find(|d| keys_eq(&d.key_pairs, &key_pairs)))
                        .cloned()
                    else {
                        append_failed_entry(failed, eb, "", &key_pairs, true, "NOT_FOUND");
                        continue;
                    };

                    // Run `ON SAVE` determinations & validations on the draft instance before promotion!
                    let ktab = build_keys_table_from_instances(eb, &[(key_pairs.clone(), true)]);
                    for det in &eb.determinations {
                        if det.on_save {
                            self.invoke_rap_det_or_val_handler(
                                &eb.alias,
                                &eb.entity_name,
                                &det.name,
                                false,
                                ktab.clone(),
                                mapped,
                                failed,
                                reported,
                                loc,
                            )?;
                        }
                    }
                    for val in &eb.validations {
                        self.invoke_rap_det_or_val_handler(
                            &eb.alias,
                            &eb.entity_name,
                            &val.name,
                            true,
                            ktab.clone(),
                            mapped,
                            failed,
                            reported,
                            loc,
                        )?;
                    }

                    if response_entity_has_key(failed, &eb.alias, &key_pairs) {
                        // Validation rejected activation — keep draft intact!
                        continue;
                    }

                    // Re-read draft in case an `ON SAVE` determination mutated a field on it
                    let final_draft = self
                        .rap_buffer
                        .entities
                        .get(&eb.entity_name)
                        .and_then(|b| b.drafts.iter().find(|d| keys_eq(&d.key_pairs, &key_pairs)))
                        .cloned()
                        .unwrap_or(draft_inst);

                    let existed_active =
                        active_rows.iter().any(|r| row_matches_keys(r, &key_pairs));
                    {
                        let ent_buf = self
                            .rap_buffer
                            .entities
                            .entry(eb.entity_name.clone())
                            .or_default();
                        ent_buf
                            .drafts
                            .retain(|d| !keys_eq(&d.key_pairs, &key_pairs));
                        if existed_active {
                            ent_buf
                                .updated
                                .retain(|u| !keys_eq(&u.key_pairs, &key_pairs));
                            ent_buf.updated.push(final_draft.clone());
                        } else {
                            ent_buf
                                .created
                                .retain(|c| !keys_eq(&c.key_pairs, &key_pairs));
                            ent_buf.created.push(final_draft.clone());
                        }
                    }
                    append_mapped_entry(mapped, eb, &final_draft.cid, &key_pairs, false);
                    out_res.rows.push(build_action_result_entry(
                        eb,
                        &final_draft.cid,
                        &key_pairs,
                        false,
                        &final_draft.cds_row,
                    ));

                    // Promote any composed child drafts belonging to this root instance!
                    for assoc in &eb.associations {
                        if !assoc.has_create {
                            continue;
                        }
                        let Some(child_eb) = bdef.find_entity(&assoc.target_entity).cloned() else {
                            continue;
                        };
                        let child_active = self.read_transactional_entity_rows(&child_eb, loc)?;
                        let child_drafts: Vec<BufferedEntityInstance> = self
                            .rap_buffer
                            .entities
                            .get(&child_eb.entity_name)
                            .map(|cb| {
                                cb.drafts
                                    .iter()
                                    .filter(|cd| assoc_row_matches(&key_pairs, &cd.cds_row, assoc))
                                    .cloned()
                                    .collect()
                            })
                            .unwrap_or_default();

                        let child_buf = self
                            .rap_buffer
                            .entities
                            .entry(child_eb.entity_name.clone())
                            .or_default();
                        for cd in child_drafts {
                            child_buf
                                .drafts
                                .retain(|d| !keys_eq(&d.key_pairs, &cd.key_pairs));
                            let child_existed = child_active
                                .iter()
                                .any(|r| row_matches_keys(r, &cd.key_pairs));
                            if child_existed {
                                child_buf
                                    .updated
                                    .retain(|u| !keys_eq(&u.key_pairs, &cd.key_pairs));
                                child_buf.updated.push(cd.clone());
                            } else {
                                child_buf
                                    .created
                                    .retain(|c| !keys_eq(&c.key_pairs, &cd.key_pairs));
                                child_buf.created.push(cd.clone());
                            }
                            append_mapped_entry(mapped, &child_eb, &cd.cid, &cd.key_pairs, false);
                        }
                    }
                }
            }
            "DISCARD" => {
                for k_in in req_rows {
                    let key_pairs = extract_keys_from_input(&k_in, eb);
                    let removed = {
                        let ent_buf = self
                            .rap_buffer
                            .entities
                            .entry(eb.entity_name.clone())
                            .or_default();
                        let before = ent_buf.drafts.len();
                        ent_buf
                            .drafts
                            .retain(|d| !keys_eq(&d.key_pairs, &key_pairs));
                        let did_remove = ent_buf.drafts.len() < before;
                        if did_remove
                            && !ent_buf
                                .discarded_draft_keys
                                .iter()
                                .any(|dk| keys_eq(dk, &key_pairs))
                        {
                            ent_buf.discarded_draft_keys.push(key_pairs.clone());
                        }
                        did_remove
                    };
                    if !removed {
                        append_failed_entry(failed, eb, "", &key_pairs, true, "NOT_FOUND");
                        continue;
                    }
                    // Cascade-discard composed child drafts
                    for assoc in &eb.associations {
                        if !assoc.has_create {
                            continue;
                        }
                        if let Some(child_buf) =
                            self.rap_buffer.entities.get_mut(&assoc.target_entity)
                        {
                            let discarded_ckeys: Vec<KeyPairs> = child_buf
                                .drafts
                                .iter()
                                .filter(|cd| assoc_row_matches(&key_pairs, &cd.cds_row, assoc))
                                .map(|cd| cd.key_pairs.clone())
                                .collect();
                            child_buf
                                .drafts
                                .retain(|cd| !assoc_row_matches(&key_pairs, &cd.cds_row, assoc));
                            for ck in discarded_ckeys {
                                if !child_buf
                                    .discarded_draft_keys
                                    .iter()
                                    .any(|dk| keys_eq(dk, &ck))
                                {
                                    child_buf.discarded_draft_keys.push(ck);
                                }
                            }
                        }
                    }
                }
            }
            "RESUME" => {
                for k_in in req_rows {
                    let key_pairs = extract_keys_from_input(&k_in, eb);
                    let exists = self
                        .rap_buffer
                        .entities
                        .get(&eb.entity_name)
                        .is_some_and(|b| {
                            b.drafts.iter().any(|d| keys_eq(&d.key_pairs, &key_pairs))
                        });
                    if !exists {
                        append_failed_entry(failed, eb, "", &key_pairs, true, "NOT_FOUND");
                    }
                }
            }
            _ => {}
        }

        // Keep `draft_table` in `self.db` synced with `rap_buffer.drafts` for stateless OData requests!
        let sync_eb = self.resolve_handler_eb(eb);
        let sync_buf = sync_eb.entity_name.clone();
        self.sync_draft_table_in_db(&sync_eb, &sync_buf);

        Ok(AbapValue::Table(Rc::new(out_res)))
    }

    pub(crate) fn exec_eml_commit(
        &mut self,
        eml: &HirEmlCommit,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let bdefs: Vec<RapBdef> = if let Some(rname) = &eml.root_bdef {
            self.find_bdef_for(Some(rname)).into_iter().collect()
        } else {
            let bases: Vec<RapBdef> = self
                .program
                .bdefs
                .values()
                .filter(|b| !b.is_projection)
                .cloned()
                .collect();
            if bases.is_empty() {
                self.program.bdefs.values().cloned().collect()
            } else {
                bases
            }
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

        // 1. Save Sequence Phase 1: Run `ON SAVE` determinations & `ON SAVE` validations on active changes!
        for bdef in &bdefs {
            for eb in &bdef.entities {
                let target_ent = eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name);
                let touched_keys = self.collect_buffer_touched_keys(target_ent);
                if touched_keys.is_empty() {
                    continue;
                }
                let instances: Vec<TouchedInstance> =
                    touched_keys.into_iter().map(|k| (k, false)).collect();
                for det in &eb.determinations {
                    if det.on_save {
                        let ktab = build_keys_table_from_instances(eb, &instances);
                        self.invoke_rap_det_or_val_handler(
                            &eb.alias,
                            target_ent,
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
                    let ktab = build_keys_table_from_instances(eb, &instances);
                    self.invoke_rap_det_or_val_handler(
                        &eb.alias,
                        target_ent,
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

        ensure_failed_default_cause(&mut failed);
        normalize_reported_state_messages(&mut reported);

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

        // 2. Save Sequence Phase 2: Flush buffered active creates/updates/deletes into `self.db`
        // while keeping unactivated `drafts` persisted in the draft buffer!
        if !eml.simulation {
            for bdef in &bdefs {
                for eb in &bdef.entities {
                    self.flush_entity_buffer_to_db(eb);
                }
            }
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

    fn lookup_keys_by_cid(&self, entity_name: &str, cid_ref: &str) -> Option<(KeyPairs, bool)> {
        let eb = self.rap_buffer.entities.get(entity_name)?;
        if let Some(d) = eb.drafts.iter().find(|d| d.cid == cid_ref) {
            return Some((d.key_pairs.clone(), true));
        }
        if let Some(c) = eb.created.iter().find(|c| c.cid == cid_ref) {
            return Some((c.key_pairs.clone(), false));
        }
        None
    }

    fn entity_instance_exists(
        &mut self,
        eb: &RapEntityBehavior,
        keys: &[(String, AbapValue)],
        is_draft: bool,
        loc: &SourceLoc,
    ) -> Result<bool, VmSignal> {
        if is_draft {
            Ok(self
                .rap_buffer
                .entities
                .get(&eb.entity_name)
                .is_some_and(|b| b.drafts.iter().any(|d| keys_eq(&d.key_pairs, keys))))
        } else {
            let tx_rows = self.read_transactional_entity_rows(eb, loc)?;
            Ok(tx_rows.iter().any(|r| row_matches_keys(r, keys)))
        }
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
            grouping_sets: Vec::new(),
            having: None,
            order_by: Vec::new(),
            up_to_rows: None,
            offset: None,
            unions: Vec::new(),
        };
        let mut rows = self.eval_query_plan(&plan, &HashMap::new(), loc, 0)?.rows;

        // 2. Overlay uncommitted active `RapTransactionalBuffer` changes!
        let buf_key = eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name);
        if let Some(ent_buf) = self.rap_buffer.entities.get(buf_key) {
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
                let max_active = existing
                    .iter()
                    .filter_map(|r| r.get(field_name))
                    .filter_map(|v| v.to_i64().ok())
                    .max()
                    .unwrap_or(0)
                    .max(0) as u64;
                let max_draft = ent_buf
                    .drafts
                    .iter()
                    .filter_map(|d| d.cds_row.get(field_name))
                    .filter_map(|v| v.to_i64().ok())
                    .max()
                    .unwrap_or(0)
                    .max(0) as u64;
                let first = max_active.max(max_draft) + 1;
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

        let Some((handler_cls, handler_method, res_param_name)) = self.find_action_handler(
            &eb.alias,
            eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name),
            &act_up,
        ) else {
            return Ok(result_val);
        };

        let inst_id = self.instantiate_object(&handler_cls, &[], loc)?;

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
            frame.set_local(&res_slot, result_val.clone());
            frame.set_local(&map_slot, mapped.clone());
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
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
            if let Some(v) = frame.remove_local(&res_slot) {
                result_val = v;
            }
            if let Some(v) = frame.remove_local(&map_slot) {
                *mapped = v;
            }
            if let Some(v) = frame.remove_local(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.remove_local(&rep_slot) {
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
            frame.set_local(&map_slot, mapped.clone());
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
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
            if let Some(v) = frame.remove_local(&map_slot) {
                *mapped = v;
            }
            if let Some(v) = frame.remove_local(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.remove_local(&rep_slot) {
                *reported = v;
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_rap_numbering_handler(
        &mut self,
        alias: &str,
        entity_name: &str,
        entities_table: AbapValue,
        mapped: &mut AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let Some((handler_cls, handler_method)) = self.find_numbering_handler(alias, entity_name)
        else {
            return Ok(());
        };
        let inst_id = self.instantiate_object(&handler_cls, &[], loc)?;
        let imp_name = self.first_importing_name(&handler_cls, &handler_method);

        let tmp_prefix = format!("__RAP_NUM_{}", self.frames.len());
        let map_slot = format!("{tmp_prefix}_MAP");
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");
        {
            let frame = self.frames.last_mut().unwrap();
            frame.set_local(&map_slot, mapped.clone());
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
        }
        let call_args = vec![
            HirCallArg {
                name: Some(imp_name),
                expr: HirExpr::Literal(entities_table),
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
            if let Some(v) = frame.remove_local(&map_slot) {
                *mapped = v;
            }
            if let Some(v) = frame.remove_local(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.remove_local(&rep_slot) {
                *reported = v;
            }
        }
        Ok(())
    }

    /// Public helper for OData / Fiori UI callers to evaluate dynamic instance feature control
    /// (`FOR INSTANCE FEATURES`) for a batch of `(key_pairs, is_draft)` instances.
    pub fn evaluate_entity_instance_features(
        &mut self,
        entity_upper: &str,
        instances: &[(Vec<(String, AbapValue)>, bool)],
    ) -> Result<Vec<InstanceFeatureFlags>, Box<crate::vm::RuntimeError>> {
        let Some((bdef, eb)) = self.program.find_bdef_entity(entity_upper) else {
            return Ok(Vec::new());
        };
        let bdef_cloned = bdef.clone();
        let eb_cloned = eb.clone();
        let loc = SourceLoc::synthetic(entity_upper);
        self.eval_instance_features(&bdef_cloned, &eb_cloned, instances, &loc)
            .map_err(|sig| Box::new(self.signal_to_runtime_error(sig)))
    }

    /// Evaluate dynamic instance feature control (`FOR INSTANCE FEATURES`) for a batch of entity keys.
    pub(crate) fn eval_instance_features(
        &mut self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
        instances: &[TouchedInstance],
        loc: &SourceLoc,
    ) -> Result<Vec<InstanceFeatureFlags>, VmSignal> {
        let eb_resolved = self.resolve_handler_eb(eb);
        let eb = &eb_resolved;
        let mut defaults: Vec<InstanceFeatureFlags> = instances
            .iter()
            .map(|_| InstanceFeatureFlags {
                update_enabled: eb.has_update,
                delete_enabled: eb.has_delete,
                actions: eb.actions.iter().map(|a| (a.name.clone(), true)).collect(),
            })
            .collect();
        let target_ent = eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name);
        let Some((handler_cls, handler_method, req_param, res_param)) =
            self.find_instance_features_handler(&eb.alias, target_ent)
        else {
            return Ok(defaults);
        };

        let keys_table = build_keys_table_from_instances(eb, instances);
        let inst_id = self.instantiate_object(&handler_cls, &[], loc)?;
        let imp_name = self.first_importing_name(&handler_cls, &handler_method);

        let tmp_prefix = format!("__RAP_FC_{}", self.frames.len());
        let res_slot = format!("{tmp_prefix}_RES");
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");
        let res_ty = std_tab_ty(&eb.derived.instance_features_row);

        let need_host_frame = self.frames.is_empty();
        if need_host_frame {
            self.push_host_frame("__RAP_FC", HashMap::new(), loc.clone());
        }
        {
            let frame = self.frames.last_mut().unwrap();
            frame.set_local(&res_slot, AbapValue::initial_for(&res_ty));
            frame.set_local(
                &fail_slot,
                AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.failed_response_type))),
            );
            frame.set_local(
                &rep_slot,
                AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.reported_response_type))),
            );
        }

        let mut call_args = vec![HirCallArg {
            name: Some(imp_name),
            expr: HirExpr::Literal(keys_table),
            target_place: None,
        }];
        if let Some(rp) = req_param {
            call_args.push(HirCallArg {
                name: Some(rp),
                expr: HirExpr::Literal(AbapValue::initial_for(&AbapType::Struct(Rc::clone(
                    &eb.derived.requested_features_struct,
                )))),
                target_place: None,
            });
        }
        if let Some(rsp) = res_param {
            call_args.push(changing_arg(&rsp, &res_slot));
        }
        call_args.push(changing_arg("FAILED", &fail_slot));
        call_args.push(changing_arg("REPORTED", &rep_slot));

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
        let result_val = self
            .frames
            .last_mut()
            .and_then(|f| f.remove_local(&res_slot));
        if let Some(f) = self.frames.last_mut() {
            f.remove_local(&fail_slot);
            f.remove_local(&rep_slot);
        }
        if need_host_frame {
            self.frames.pop();
        }
        invoke_res?;

        if let Some(AbapValue::Table(res_tab)) = result_val {
            let is_disabled = |v: &AbapValue| matches!(v.to_abap_string().trim(), "01" | "1");
            for rrow in &res_tab.rows {
                let rkeys = extract_keys_from_input(rrow, eb);
                let rdraft = bdef.with_draft && extract_is_draft(rrow);
                let Some(idx) = instances
                    .iter()
                    .position(|(ik, id)| *id == rdraft && keys_eq(ik, &rkeys))
                else {
                    continue;
                };
                let flags = &mut defaults[idx];
                let feat = rrow.field("%FEATURES");
                if let Some(u) = feat
                    .and_then(|f| f.field("%UPDATE"))
                    .filter(|v| !v.is_initial())
                    .or_else(|| rrow.field("%UPDATE").filter(|v| !v.is_initial()))
                {
                    flags.update_enabled = !is_disabled(u);
                }
                if let Some(d) = feat
                    .and_then(|f| f.field("%DELETE"))
                    .filter(|v| !v.is_initial())
                    .or_else(|| rrow.field("%DELETE").filter(|v| !v.is_initial()))
                {
                    flags.delete_enabled = !is_disabled(d);
                }
                for act in &eb.actions {
                    let av = feat
                        .and_then(|f| f.field("%ACTION"))
                        .and_then(|a| a.field(&act.name))
                        .filter(|v| !v.is_initial())
                        .or_else(|| {
                            rrow.field("%ACTION")
                                .and_then(|a| a.field(&act.name))
                                .filter(|v| !v.is_initial())
                        });
                    if let Some(val) = av {
                        flags.actions.insert(act.name.clone(), !is_disabled(val));
                    }
                }
            }
        }

        Ok(defaults)
    }

    fn find_numbering_handler(&self, alias: &str, entity_name: &str) -> Option<(String, String)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::Numbering { entity }) = &m.sig.rap_handler
                    && (entity == alias || entity == entity_name)
                {
                    return Some((cname.clone(), mname.clone()));
                }
            }
        }
        None
    }

    fn find_instance_features_handler(
        &self,
        alias: &str,
        entity_name: &str,
    ) -> Option<(String, String, Option<String>, Option<String>)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::InstanceFeatures { entity }) = &m.sig.rap_handler
                    && (entity == alias || entity == entity_name)
                {
                    let req_p = m
                        .sig
                        .params
                        .iter()
                        .filter(|p| p.kind == abap_cloud_hir::ParamKind::Importing)
                        .nth(1)
                        .map(|p| p.name.clone());
                    let res_p = m
                        .sig
                        .params
                        .iter()
                        .find(|p| {
                            p.kind == abap_cloud_hir::ParamKind::Changing
                                && !matches!(p.name.as_str(), "MAPPED" | "FAILED" | "REPORTED")
                        })
                        .map(|p| p.name.clone());
                    return Some((cname.clone(), mname.clone(), req_p, res_p));
                }
            }
        }
        None
    }

    fn normalize_action_keys_table(
        &self,
        raw_keys: &AbapValue,
        eb: &RapEntityBehavior,
        buf_key: &str,
        expected_tab_ty: &AbapType,
        with_draft: bool,
    ) -> AbapValue {
        let row_struct_ty = match expected_tab_ty {
            AbapType::Table(tt) => match &tt.row_type {
                AbapType::Struct(st) => Rc::clone(st),
                _ => Rc::clone(&eb.derived.key_row),
            },
            _ => Rc::clone(&eb.derived.key_row),
        };
        let tt = Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: AbapType::Struct(Rc::clone(&row_struct_ty)),
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        });
        let mut itab = ItabData::new(tt);
        for r in extract_input_rows(raw_keys) {
            let cid = r
                .field("%CID")
                .map(AbapValue::to_abap_string)
                .unwrap_or_default();
            let cid_ref = r
                .field("%CID_REF")
                .map(AbapValue::to_abap_string)
                .unwrap_or_default();
            let (kpairs, is_draft) = if !cid_ref.is_empty()
                && let Some((resolved_k, resolved_d)) = self.lookup_keys_by_cid(buf_key, &cid_ref)
            {
                (resolved_k, resolved_d)
            } else {
                (
                    extract_keys_from_input(&r, eb),
                    with_draft && extract_is_draft(&r),
                )
            };
            let mut krow = initial_struct_value(&row_struct_ty);
            if let Some(cs) = krow.get_mut("%CID") {
                *cs = AbapValue::Str(Rc::from(cid));
            }
            if let Some(crs) = krow.get_mut("%CID_REF") {
                *crs = AbapValue::Str(Rc::from(cid_ref));
            }
            populate_tky_and_keys(&mut krow, eb, &kpairs, is_draft);
            if let (Some(src_p), Some(dst_p)) = (r.field("%PARAM"), krow.get_mut("%PARAM")) {
                let _ = dst_p.move_corresponding_from(src_p, &[]);
            }
            itab.rows.push(AbapValue::Struct(Box::new(krow)));
        }
        AbapValue::Table(Rc::new(itab))
    }

    pub(crate) fn hydrate_drafts_from_db(&mut self, eb: &RapEntityBehavior) {
        let resolved = self.resolve_handler_eb(eb);
        let Some(dtab_name) = &resolved.draft_table else {
            return;
        };
        let buf_key = resolved.entity_name.clone();
        let already_loaded = self
            .rap_buffer
            .entities
            .get(&buf_key)
            .is_some_and(|b| b.drafts_hydrated || !b.drafts.is_empty());
        if already_loaded {
            return;
        }
        let ent_buf = self.rap_buffer.entities.entry(buf_key.clone()).or_default();
        ent_buf.drafts_hydrated = true;
        let Some(store) = self.db.get_table(dtab_name).cloned() else {
            return;
        };
        if store.rows.is_empty() {
            return;
        }
        let cds_ty = self.resolve_cds_struct(&resolved);
        let ent_buf = self.rap_buffer.entities.entry(buf_key).or_default();
        for db_row in &store.rows {
            let mut cds_row = initial_struct_value(&cds_ty);
            for (sf, slot) in cds_ty.fields.iter().zip(&mut cds_row.fields) {
                if let Some(sv) = db_row.get(&sf.name)
                    && let Ok(c) = sv.convert_to(&sf.ty)
                {
                    *slot = c;
                }
            }
            let key_pairs = extract_keys_from_struct(&cds_row, &resolved);
            ent_buf.drafts.push(BufferedEntityInstance {
                cid: String::new(),
                key_pairs,
                cds_row,
                changed_fields: HashSet::new(),
            });
        }
    }

    pub(crate) fn sync_draft_table_in_db(&mut self, eb: &RapEntityBehavior, buf_key: &str) {
        let resolved = self.resolve_handler_eb(eb);
        let Some(dtab_name) = &resolved.draft_table else {
            return;
        };
        let drafts: Vec<StructValue> = self
            .rap_buffer
            .entities
            .get(buf_key)
            .map(|b| b.drafts.iter().map(|d| d.cds_row.clone()).collect())
            .unwrap_or_default();
        let Some(store) = self.db.get_table_mut(dtab_name) else {
            return;
        };
        let dst_st = Rc::clone(&store.schema.row_type);
        store.rows.clear();
        for dr in drafts {
            let mut row = initial_struct_value(&dst_st);
            for (sf, slot) in dst_st.fields.iter().zip(&mut row.fields) {
                if let Some(sv) = dr.get(&sf.name)
                    && let Ok(c) = sv.convert_to(&sf.ty)
                {
                    *slot = c;
                }
            }
            store.rows.push(row);
        }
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

    fn collect_buffer_touched_keys(&self, entity_name: &str) -> Vec<KeyPairs> {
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
        let buf_key = eb
            .base_entity_name
            .clone()
            .unwrap_or_else(|| eb.entity_name.clone());
        let Some(ent_buf) = self.rap_buffer.entities.get_mut(&buf_key) else {
            return;
        };
        let deleted_keys = std::mem::take(&mut ent_buf.deleted_keys);
        let updated = std::mem::take(&mut ent_buf.updated);
        let created = std::mem::take(&mut ent_buf.created);
        if ent_buf.drafts.is_empty() && ent_buf.discarded_draft_keys.is_empty() {
            self.rap_buffer.entities.remove(&buf_key);
        }

        let Some(db_table_name) = &eb.persistent_table else {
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
        for del_ck in &deleted_keys {
            let del_db_keys = map_keys_to_db(del_ck);
            store.rows.retain(|ex| !row_matches_keys(ex, &del_db_keys));
        }

        // 2. Updates
        for upd in &updated {
            let db_row = map_cds_to_db(&upd.cds_row);
            if let Some(slot) = store.rows.iter_mut().find(|ex| {
                db_keys.iter().all(|k| match (ex.get(k), db_row.get(k)) {
                    (Some(a), Some(b)) => a.abap_eq(b),
                    _ => false,
                })
            }) {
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

        // 3. Creates (capped at educational playground table row ceiling)
        for cr in &created {
            if store.rows.len() >= crate::vm::MAX_DB_TABLE_ROWS {
                break;
            }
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
        secondary_keys: Vec::new(),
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
    let data_sub = match src_s.get("%DATA") {
        Some(AbapValue::Struct(ds)) => Some(ds),
        _ => None,
    };
    let dst_meta = dst.ty.fields.clone();
    for (idx, df) in dst_meta.iter().enumerate() {
        if df.name.starts_with('%') {
            continue;
        }
        if let Some(mask) = allowed_fields
            && !mask.iter().any(|m| m.eq_ignore_ascii_case(&df.name))
        {
            continue;
        }
        let val = src_s
            .get(&df.name)
            .filter(|v| !v.is_initial())
            .or_else(|| {
                data_sub
                    .and_then(|ds| ds.get(&df.name))
                    .filter(|v| !v.is_initial())
            })
            .or_else(|| src_s.get(&df.name));
        if let Some(sv) = val
            && let Ok(coerced) = sv.convert_to(&df.ty)
        {
            dst.fields[idx] = coerced;
        }
    }
}

fn extract_is_draft(in_row: &AbapValue) -> bool {
    let direct = in_row.field("%IS_DRAFT").filter(|v| !v.is_initial());
    let from_tky = in_row
        .field("%TKY")
        .and_then(|t| t.field("%IS_DRAFT"))
        .filter(|v| !v.is_initial());
    let Some(val) = direct.or(from_tky) else {
        return false;
    };
    let s = val.to_abap_string();
    matches!(s.trim(), "01" | "1" | "X" | "x")
}

fn extract_keys_from_struct(row: &StructValue, eb: &RapEntityBehavior) -> KeyPairs {
    eb.key_fields
        .iter()
        .map(|k| {
            let v = row.get(k).cloned().unwrap_or(AbapValue::Int4(0));
            (k.clone(), v)
        })
        .collect()
}

fn extract_keys_from_input(in_row: &AbapValue, eb: &RapEntityBehavior) -> KeyPairs {
    let tky_sub = in_row.field("%TKY");
    let key_sub = in_row.field("%KEY");
    eb.key_fields
        .iter()
        .map(|k| {
            let direct = in_row.field(k).filter(|v| !v.is_initial());
            let from_tky = tky_sub.and_then(|t| t.field(k)).filter(|v| !v.is_initial());
            let from_key = key_sub.and_then(|t| t.field(k)).filter(|v| !v.is_initial());
            let val = direct
                .or(from_tky)
                .or(from_key)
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

fn assoc_row_matches(
    parent_keys: &[(String, AbapValue)],
    target_row: &StructValue,
    assoc_def: &RapAssocDef,
) -> bool {
    !assoc_def.join_keys.is_empty()
        && assoc_def.join_keys.iter().all(|(p_col, t_col)| {
            let Some((_, pval)) = parent_keys.iter().find(|(k, _)| k == p_col) else {
                return false;
            };
            target_row.get(t_col).is_some_and(|tval| tval.abap_eq(pval))
        })
}

fn populate_tky_and_keys(
    dst: &mut StructValue,
    eb: &RapEntityBehavior,
    keys: &[(String, AbapValue)],
    is_draft: bool,
) {
    let mut tky_val = initial_struct_value(&eb.derived.tky_struct);
    let mut key_val = initial_struct_value(&eb.derived.key_struct);
    let draft_flag = AbapValue::Numc {
        digits: if is_draft { "01" } else { "00" }.into(),
        len: 2,
    };
    if let Some(tslot) = tky_val.get_mut("%IS_DRAFT") {
        *tslot = draft_flag.clone();
    }
    if let Some(dslot) = dst.get_mut("%IS_DRAFT") {
        *dslot = draft_flag;
    }
    for (k, v) in keys {
        if let Some(tslot) = tky_val.get_mut(k)
            && let Ok(c) = v.convert_to(&tslot.abap_type())
        {
            *tslot = c;
        }
        if let Some(kslot) = key_val.get_mut(k)
            && let Ok(c) = v.convert_to(&kslot.abap_type())
        {
            *kslot = c;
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
    if let Some(key_field) = dst.get_mut("%KEY") {
        *key_field = AbapValue::Struct(Box::new(key_val));
    }
}

fn build_keys_table_from_instances(
    eb: &RapEntityBehavior,
    instances: &[TouchedInstance],
) -> AbapValue {
    let tt = Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Struct(Rc::clone(&eb.derived.key_row)),
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    });
    let mut itab = ItabData::new(tt);
    for (kpairs, is_draft) in instances {
        let mut krow = initial_struct_value(&eb.derived.key_row);
        populate_tky_and_keys(&mut krow, eb, kpairs, *is_draft);
        itab.rows.push(AbapValue::Struct(Box::new(krow)));
    }
    AbapValue::Table(Rc::new(itab))
}

fn build_action_result_entry(
    eb: &RapEntityBehavior,
    cid_ref: &str,
    keys: &[(String, AbapValue)],
    is_draft: bool,
    cds_row: &StructValue,
) -> AbapValue {
    let mut row = initial_struct_value(&eb.derived.action_result_row);
    if let Some(cslot) = row.get_mut("%CID_REF") {
        *cslot = AbapValue::Str(Rc::from(cid_ref));
    }
    populate_tky_and_keys(&mut row, eb, keys, is_draft);
    let param_val = build_read_result_struct(eb, cds_row, is_draft, None);
    if let Some(pslot) = row.get_mut("%PARAM") {
        *pslot = AbapValue::Struct(Box::new(param_val));
    }
    AbapValue::Struct(Box::new(row))
}

fn build_read_result_struct(
    eb: &RapEntityBehavior,
    cds_row: &StructValue,
    is_draft: bool,
    requested_fields: Option<&[String]>,
) -> StructValue {
    let mut out = initial_struct_value(&eb.derived.read_result_row);
    let mut data_val = initial_struct_value(&eb.derived.data_struct);
    let keys = extract_keys_from_struct(cds_row, eb);
    populate_tky_and_keys(&mut out, eb, &keys, is_draft);

    for (fname, fty) in &eb.all_fields {
        if let Some(req) = requested_fields
            && !eb.key_fields.contains(fname)
            && !req.iter().any(|r| r.eq_ignore_ascii_case(fname))
        {
            continue;
        }
        if let Some(v) = cds_row.get(fname)
            && let Ok(c) = v.convert_to(fty)
        {
            if let Some(slot) = out.get_mut(fname) {
                *slot = c.clone();
            }
            if let Some(dslot) = data_val.get_mut(fname) {
                *dslot = c;
            }
        }
    }
    if let Some(dfield) = out.get_mut("%DATA") {
        *dfield = AbapValue::Struct(Box::new(data_val));
    }
    out
}

fn build_read_changes_struct(
    eb: &RapEntityBehavior,
    cds_row: Option<&StructValue>,
    keys: &[(String, AbapValue)],
    is_draft: bool,
    chg_code: &str,
    changed_fields: &HashSet<String>,
    requested_fields: Option<&[String]>,
) -> StructValue {
    let mut out = initial_struct_value(&eb.derived.read_changes_row);
    populate_tky_and_keys(&mut out, eb, keys, is_draft);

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
    is_draft: bool,
) {
    let Some(AbapValue::Table(rc_t)) = mapped.field_mut(&eb.alias) else {
        return;
    };
    let mut mrow = initial_struct_value(&eb.derived.mapped_row);
    if let Some(cslot) = mrow.get_mut("%CID") {
        *cslot = AbapValue::Str(Rc::from(cid));
    }
    populate_tky_and_keys(&mut mrow, eb, keys, is_draft);
    Rc::make_mut(rc_t)
        .rows
        .push(AbapValue::Struct(Box::new(mrow)));
}

fn append_failed_entry(
    failed: &mut AbapValue,
    eb: &RapEntityBehavior,
    cid: &str,
    keys: &[(String, AbapValue)],
    is_draft: bool,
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
        match fslot {
            AbapValue::Struct(fs) => {
                if let Some(cslot) = fs.get_mut("CAUSE") {
                    *cslot = AbapValue::Str(Rc::from(cause));
                }
            }
            other => *other = AbapValue::Str(Rc::from(cause)),
        }
    }
    populate_tky_and_keys(&mut frow, eb, keys, is_draft);
    Rc::make_mut(rc_t)
        .rows
        .push(AbapValue::Struct(Box::new(frow)));
}

fn response_entity_has_key(resp: &AbapValue, alias: &str, keys: &[(String, AbapValue)]) -> bool {
    let Some(AbapValue::Table(t)) = resp.field(alias) else {
        return false;
    };
    t.rows.iter().any(|r| {
        let AbapValue::Struct(s) = r else {
            return false;
        };
        row_matches_keys(s, keys)
    })
}

fn response_struct_has_entries(resp: &AbapValue) -> bool {
    let AbapValue::Struct(s) = resp else {
        return false;
    };
    s.fields.iter().any(|f| !f.is_initial())
}

/// Process RAP state-message invalidation entries in `reported`:
/// When a validation appends `VALUE #( %tky = ... %state_area = 'VALIDATE_...' )` with an initial
/// `%msg`, SAP RAP clears previously stored state messages for that `(%tky, %state_area)` and does
/// not surface the bare invalidation marker in `REPORTED` (preserving `assert_initial( commit_reported )`
/// when all validations pass).
fn normalize_reported_state_messages(reported: &mut AbapValue) {
    let AbapValue::Struct(sv) = reported else {
        return;
    };
    for field in &mut sv.fields {
        let AbapValue::Table(rc_t) = field else {
            continue;
        };
        let mut out_rows: Vec<AbapValue> = Vec::with_capacity(rc_t.rows.len());
        for row in &rc_t.rows {
            if let AbapValue::Struct(rsv) = row {
                let state_area = rsv
                    .get("%STATE_AREA")
                    .map(|v| v.to_abap_string().trim().to_string())
                    .unwrap_or_default();
                let msg_is_empty = rsv
                    .get("%MSG")
                    .is_none_or(|m| m.is_initial() || m.to_abap_string().trim().is_empty());
                if !state_area.is_empty() && msg_is_empty {
                    let tky_sig = rsv.get("%TKY").map(AbapValue::to_abap_string);
                    out_rows.retain(|prev| {
                        let AbapValue::Struct(psv) = prev else {
                            return true;
                        };
                        let prev_area = psv
                            .get("%STATE_AREA")
                            .map(|v| v.to_abap_string().trim().to_string())
                            .unwrap_or_default();
                        let prev_tky = psv.get("%TKY").map(AbapValue::to_abap_string);
                        !(prev_area == state_area && prev_tky == tky_sig)
                    });
                    continue;
                }
            }
            out_rows.push(row.clone());
        }
        Rc::make_mut(rc_t).rows = out_rows;
    }
}

/// Populate default `%FAIL-CAUSE = 'UNSPECIFIC'` (`if_abap_behv=>cause-unspecific`) on `FAILED`
/// rows appended by validations/actions without an explicit `%fail-cause`.
fn ensure_failed_default_cause(failed: &mut AbapValue) {
    let AbapValue::Struct(sv) = failed else {
        return;
    };
    for field in &mut sv.fields {
        let AbapValue::Table(rc_t) = field else {
            continue;
        };
        let itab = Rc::make_mut(rc_t);
        for row in &mut itab.rows {
            if let AbapValue::Struct(rsv) = row
                && let Some(fslot) = rsv.get_mut("%FAIL")
            {
                match fslot {
                    AbapValue::Struct(fs) => {
                        if let Some(cslot) = fs.get_mut("CAUSE")
                            && cslot.is_initial()
                        {
                            *cslot = AbapValue::Str(Rc::from("UNSPECIFIC"));
                        }
                    }
                    other if other.is_initial() => {
                        *other = AbapValue::Str(Rc::from("UNSPECIFIC"));
                    }
                    _ => {}
                }
            }
        }
    }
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
