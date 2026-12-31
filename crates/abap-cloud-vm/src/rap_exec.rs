//! Pure-Rust RAP Transactional Buffer, Behavior Pool Dispatcher (`FOR MODIFY`,
//! `FOR DETERMINE`, `FOR VALIDATE`), Parent–Child Composition (`CREATE BY \_Assoc`,
//! `READ BY \_Assoc ... LINK`), Managed Draft (`with draft`, `Edit`, `Prepare`,
//! `Activate`, `Discard`, `Resume`), and `READ / MODIFY / COMMIT / ROLLBACK ENTITIES` runtime.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use abap_cloud_hir::{
    AssignOp, EmlModifyOp, EmlPermissionsAspect, EmlPermissionsScope, HirCallArg, HirEmlCommit,
    HirEmlGetPermissions, HirEmlModify, HirEmlRead, HirEmlSetLocks, HirExpr, HirPlace, QueryPlan,
    RapAssocDef, RapAugmentOp, RapBdef, RapEntityBehavior, RapHandlerKind, RapPrecheckOp,
    SelectItem, SourceLoc, SqlSource, SqlSourceKind,
};
use abap_cloud_value::{
    AbapType, AbapValue, HeapId, ItabData, StructField, StructType, StructValue, TableKind,
    TableType,
};

use crate::stdlib_classes::abap_to_json_value;
use crate::vm::{Vm, VmSignal};

/// A RAP Business Event raised via `RAISE ENTITY EVENT <Entity>~<Event> FROM <lt_events>`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RapRaisedEvent {
    pub entity: String,
    pub event: String,
    pub payloads: Vec<serde_json::Value>,
    pub committed: bool,
}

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
    /// Preliminary ID (`%PID`) allocated for `late numbering` entities before `adjust_numbers`.
    pub pid: String,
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

#[derive(Debug, Clone)]
pub struct ActiveAugmentState {
    pub op: RapAugmentOp,
    pub entity_alias: String,
    pub entity_name: String,
    pub base_entity_name: String,
    pub eb: RapEntityBehavior,
    pub rows: Vec<AbapValue>,
    pub extra_fields: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RapTransactionalBuffer {
    /// Keyed by uppercase CDS entity name (`ZI_RAP_TRAVEL`).
    pub entities: HashMap<String, EntityTxBuffer>,
    /// Entity instances locked in the current LUW via `SET LOCKS OF`.
    pub locked_keys: HashMap<String, Vec<KeyPairs>>,
    /// External lock conflicts registered by another session/caller (causes `LOCKED` on `SET LOCKS` / `MODIFY`).
    pub external_locked_keys: HashMap<String, Vec<KeyPairs>>,
    /// Pre-LUW snapshots of `draft_table` rows in `self.db` for transactional `ROLLBACK ENTITIES`.
    pub draft_db_snapshots: HashMap<String, Vec<StructValue>>,
    /// Committed RAP business events observed by the buffer across commits.
    pub committed_events: Vec<RapRaisedEvent>,
    /// Per-LUW cached behavior handler instances (so unmanaged handlers using instance attrs work too).
    pub handler_instances: HashMap<String, HeapId>,
    /// Active projection augmentation context while executing a `use create/update ( augment )` handler.
    pub active_augment: Option<ActiveAugmentState>,
    pub next_pid: u64,
    pub etag_counter: u64,
    pub reentrancy_depth: usize,
    pub privileged_depth: usize,
}

impl RapTransactionalBuffer {
    pub fn clear(&mut self) {
        self.entities.clear();
        self.locked_keys.clear();
        self.draft_db_snapshots.clear();
        self.handler_instances.clear();
        self.active_augment = None;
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
        // Check `PRIVILEGED` / `FORWARDING PRIVILEGED` modifier op
        let mut explicit_privileged = false;
        let mut forwarding_privileged = false;
        for op in &eml.operations {
            if let EmlModifyOp::SetPrivileged { forwarding } = op {
                if *forwarding {
                    forwarding_privileged = true;
                } else {
                    explicit_privileged = true;
                }
            }
        }
        let effective_privileged = explicit_privileged
            || self.rap_buffer.privileged_depth > 0
            || (forwarding_privileged && self.rap_buffer.privileged_depth > 0);
        if explicit_privileged {
            self.rap_buffer.privileged_depth += 1;
        }

        // Handle dynamic `MODIFY ENTITIES OPERATIONS <lt_ops>` when `root_bdef` is omitted!
        let has_dynamic_ops = eml
            .operations
            .iter()
            .any(|op| matches!(op, EmlModifyOp::DynamicOperations { .. }));
        if has_dynamic_ops && eml.root_bdef.is_none() {
            let run_res = self.exec_eml_modify_dynamic_ops(eml, effective_privileged, loc);
            if explicit_privileged {
                self.rap_buffer.privileged_depth =
                    self.rap_buffer.privileged_depth.saturating_sub(1);
            }
            return run_res;
        }

        let Some(bdef) = self.find_bdef_for(eml.root_bdef.as_deref()) else {
            if explicit_privileged {
                self.rap_buffer.privileged_depth =
                    self.rap_buffer.privileged_depth.saturating_sub(1);
            }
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
        let run_res = self.exec_eml_modify_inner(
            &bdef,
            eml,
            effective_privileged,
            &mut mapped,
            &mut failed,
            &mut reported,
            loc,
        );
        self.rap_buffer.reentrancy_depth = self.rap_buffer.reentrancy_depth.saturating_sub(1);
        if explicit_privileged {
            self.rap_buffer.privileged_depth = self.rap_buffer.privileged_depth.saturating_sub(1);
        }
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

    fn exec_eml_modify_dynamic_ops(
        &mut self,
        eml: &HirEmlModify,
        is_privileged: bool,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let mut any_failed = false;
        let mut last_mapped: Option<AbapValue> = None;
        let mut last_failed: Option<AbapValue> = None;
        let mut last_reported: Option<AbapValue> = None;

        for op in &eml.operations {
            let EmlModifyOp::DynamicOperations { ops_table } = op else {
                continue;
            };
            let ops_val = self.eval_expr(ops_table, None, loc)?;
            let op_rows = extract_input_rows(&ops_val);

            for row in op_rows {
                let op_code = row
                    .field("OP")
                    .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
                    .unwrap_or_default();
                let entity_name = row
                    .field("ENTITY_NAME")
                    .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
                    .unwrap_or_default();
                let sub_name = row
                    .field("SUB_NAME")
                    .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
                    .unwrap_or_default();
                let instances_val = match row.field("INSTANCES") {
                    Some(AbapValue::DataRef {
                        target: Some(id), ..
                    }) => self.read_data_ref(*id),
                    Some(other) => other.clone(),
                    None => AbapValue::Int4(0),
                };
                let results_ref_id = match row.field("RESULTS") {
                    Some(AbapValue::DataRef {
                        target: Some(id), ..
                    }) => Some(*id),
                    _ => None,
                };

                let Some(bdef) = self.find_bdef_for(Some(&entity_name)) else {
                    continue;
                };
                if bdef.with_draft {
                    for eb in &bdef.entities {
                        self.hydrate_drafts_from_db(eb);
                    }
                }

                let mut mapped = AbapValue::initial_for(&AbapType::Struct(Rc::clone(
                    &bdef.mapped_response_type,
                )));
                let mut failed = AbapValue::initial_for(&AbapType::Struct(Rc::clone(
                    &bdef.failed_response_type,
                )));
                let mut reported = AbapValue::initial_for(&AbapType::Struct(Rc::clone(
                    &bdef.reported_response_type,
                )));

                let tmp_res_slot = format!("__RAP_DYN_MOD_RES_{}", self.frames.len());
                let synth_op = match op_code.as_str() {
                    "C" | "CREATE" => Some(EmlModifyOp::Create {
                        entity: entity_name.clone(),
                        auto_fill_cid: true,
                        fields: None,
                        rows: HirExpr::Literal(instances_val),
                    }),
                    "CBA" | "CREATE_BA" => Some(EmlModifyOp::CreateByAssoc {
                        entity: entity_name.clone(),
                        assoc: sub_name.clone(),
                        auto_fill_cid: true,
                        fields: None,
                        rows: HirExpr::Literal(instances_val),
                    }),
                    "U" | "UPDATE" => Some(EmlModifyOp::Update {
                        entity: entity_name.clone(),
                        fields: None,
                        set_fields: true,
                        rows: HirExpr::Literal(instances_val),
                    }),
                    "D" | "DELETE" => Some(EmlModifyOp::Delete {
                        entity: entity_name.clone(),
                        keys: HirExpr::Literal(instances_val),
                    }),
                    "A" | "ACTION" | "EXECUTE" => Some(EmlModifyOp::ExecuteAction {
                        entity: entity_name.clone(),
                        action: sub_name.clone(),
                        keys: HirExpr::Literal(instances_val),
                        result_target: results_ref_id.map(|_| HirPlace::Ident {
                            name: tmp_res_slot.clone(),
                            inline_decl: true,
                            is_final: false,
                        }),
                    }),
                    _ => None,
                };

                let Some(inner_op) = synth_op else {
                    continue;
                };
                let synth_eml = HirEmlModify {
                    root_bdef: Some(bdef.root_entity.clone()),
                    in_local_mode: eml.in_local_mode,
                    is_augmenting: eml.is_augmenting,
                    operations: vec![inner_op],
                    mapped_target: None,
                    failed_target: None,
                    reported_target: None,
                };
                self.rap_buffer.reentrancy_depth += 1;
                let res = self.exec_eml_modify_inner(
                    &bdef,
                    &synth_eml,
                    is_privileged,
                    &mut mapped,
                    &mut failed,
                    &mut reported,
                    loc,
                );
                self.rap_buffer.reentrancy_depth =
                    self.rap_buffer.reentrancy_depth.saturating_sub(1);
                res?;

                if let Some(ref_id) = results_ref_id
                    && let Some(act_res) = self
                        .frames
                        .last_mut()
                        .and_then(|f| f.remove_local(&tmp_res_slot))
                {
                    self.write_data_ref(ref_id, act_res, loc)?;
                }

                ensure_failed_default_cause(&mut failed);
                normalize_reported_state_messages(&mut reported);
                if response_struct_has_entries(&failed) {
                    any_failed = true;
                }
                last_mapped = Some(mapped);
                last_failed = Some(failed);
                last_reported = Some(reported);
            }
        }

        if let (Some(mp), Some(mval)) = (&eml.mapped_target, last_mapped) {
            self.write_place(mp, AssignOp::Assign, mval, loc)?;
        }
        if let (Some(fp), Some(fval)) = (&eml.failed_target, last_failed) {
            self.write_place(fp, AssignOp::Assign, fval, loc)?;
        }
        if let (Some(rp), Some(rval)) = (&eml.reported_target, last_reported) {
            self.write_place(rp, AssignOp::Assign, rval, loc)?;
        }
        self.sy.subrc = if any_failed { 4 } else { 0 };
        Ok(())
    }

    fn resolve_handler_eb(&self, eb: &RapEntityBehavior) -> RapEntityBehavior {
        if let Some(base_name) = &eb.base_entity_name {
            for b in self.program.bdefs.values() {
                if !b.is_projection
                    && !b.is_interface
                    && let Some(base_eb) = b.find_entity(base_name)
                {
                    return base_eb.clone();
                }
            }
        }
        eb.clone()
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_eml_modify_inner(
        &mut self,
        bdef: &RapBdef,
        eml: &HirEmlModify,
        is_privileged: bool,
        mapped: &mut AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let bypass_auth =
            eml.in_local_mode || is_privileged || self.rap_buffer.privileged_depth > 0;
        // Track `(entity_alias, ...)` to fire `ON MODIFY` determinations!
        let mut touched_create: HashMap<String, Vec<TouchedInstance>> = HashMap::new();
        let mut touched_update: HashMap<String, Vec<(KeyPairs, bool, HashSet<String>)>> =
            HashMap::new();
        let mut touched_delete: HashMap<String, Vec<TouchedInstance>> = HashMap::new();

        // Pre-resolve any `DynamicEntity` wrappers into concrete ops
        let mut resolved_ops: Vec<EmlModifyOp> = Vec::with_capacity(eml.operations.len());
        for op in &eml.operations {
            match op {
                EmlModifyOp::SetPrivileged { .. } => {}
                EmlModifyOp::DynamicEntity { entity_expr, op } => {
                    let ev = self.eval_expr(entity_expr, None, loc)?;
                    let dyn_ent = ev.to_abap_string().trim().to_ascii_uppercase();
                    resolved_ops.push(clone_modify_op_with_entity(op, dyn_ent));
                }
                other => resolved_ops.push(other.clone()),
            }
        }

        for op in &resolved_ops {
            // Inside `MODIFY AUGMENTING ENTITIES` during an active projection augmentation handler,
            // merge augmented CREATE/UPDATE payloads directly into `active_augment.rows` instead of
            // executing a duplicate base BO operation!
            if eml.is_augmenting && self.rap_buffer.active_augment.is_some() {
                let absorbed = match op {
                    EmlModifyOp::Create {
                        entity,
                        fields,
                        rows,
                        ..
                    } => self.try_absorb_augment_op(entity, fields.as_deref(), false, rows, loc)?,
                    EmlModifyOp::Update {
                        entity,
                        fields,
                        set_fields,
                        rows,
                    } => self.try_absorb_augment_op(
                        entity,
                        fields.as_deref(),
                        *set_fields,
                        rows,
                        loc,
                    )?,
                    _ => false,
                };
                if absorbed {
                    continue;
                }
            }

            match op {
                EmlModifyOp::SetPrivileged { .. } | EmlModifyOp::DynamicEntity { .. } => {}
                EmlModifyOp::DynamicOperations { .. } => {
                    self.exec_eml_modify_dynamic_ops(eml, is_privileged, loc)?;
                }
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
                    let mut incoming = extract_input_rows(&rows_val);
                    let mut effective_fields = fields.clone();

                    // 0a. Interface BDEF contract enforcement (`use create;` required!)
                    if bdef.is_interface && !eml.in_local_mode && !proj_eb.has_create {
                        for in_row in &incoming {
                            let cid = in_row
                                .field("%CID")
                                .map(AbapValue::to_abap_string)
                                .unwrap_or_default();
                            let kps = extract_keys_from_input(in_row, &eb);
                            let is_d = bdef.with_draft && extract_is_draft(in_row);
                            append_failed_entry(failed, &proj_eb, &cid, &kps, is_d, "DISABLED");
                        }
                        continue;
                    }

                    // 0. RAP Projection `use create ( augment )` / `FOR AUGMENT` handler (before base BO!)
                    if !eml.in_local_mode
                        && !eml.is_augmenting
                        && self.rap_buffer.active_augment.is_none()
                        && (bdef.is_projection || proj_eb.create_augment)
                        && !incoming.is_empty()
                    {
                        let (aug_rows, aug_fields) = self.run_projection_augment(
                            bdef,
                            &proj_eb,
                            &eb,
                            RapAugmentOp::Create,
                            incoming,
                            effective_fields,
                            false,
                            *auto_fill_cid,
                            failed,
                            reported,
                            loc,
                        )?;
                        incoming = aug_rows;
                        effective_fields = aug_fields;
                    }

                    // 1. Global authorization check (external non-privileged EML only)
                    if !bypass_auth
                        && !self.check_global_authorization(
                            bdef, &eb, "%CREATE", None, failed, reported, loc,
                        )?
                    {
                        for in_row in &incoming {
                            let cid = in_row
                                .field("%CID")
                                .map(AbapValue::to_abap_string)
                                .unwrap_or_default();
                            let kps = extract_keys_from_input(in_row, &eb);
                            let is_d = bdef.with_draft && extract_is_draft(in_row);
                            append_failed_entry(failed, &eb, &cid, &kps, is_d, "UNAUTHORIZED");
                        }
                        continue;
                    }

                    // 2. Precheck for CREATE (external EML only)
                    if !eml.in_local_mode && !incoming.is_empty() {
                        incoming = self.run_precheck_filter(
                            bdef,
                            &eb,
                            RapPrecheckOp::Create,
                            incoming,
                            effective_fields.as_deref(),
                            false,
                            *auto_fill_cid,
                            failed,
                            reported,
                            loc,
                        )?;
                        if incoming.is_empty() {
                            continue;
                        }
                    }

                    // 3. Unmanaged RAP CREATE dispatch directly to `FOR MODIFY ... FOR CREATE`
                    if eb.is_unmanaged || bdef.is_unmanaged {
                        let norm_tab = normalize_modify_rows_table(
                            &incoming,
                            &eb,
                            &eb.derived.create_row,
                            effective_fields.as_deref(),
                            false,
                            *auto_fill_cid,
                            bdef.with_draft,
                        );
                        self.invoke_unmanaged_modify_handler(
                            &eb.alias,
                            &buf_key,
                            UnmanagedModifyKind::Create,
                            norm_tab,
                            mapped,
                            failed,
                            reported,
                            loc,
                        )?;
                        continue;
                    }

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

                    // Strip `suppress` fields on external CREATE
                    let create_allowed_fields: Option<Vec<String>> =
                        if !eml.in_local_mode && !eb.suppressed_fields.is_empty() {
                            let base_list: Vec<String> = match &effective_fields {
                                Some(explicit) => {
                                    explicit.iter().map(|s| s.to_ascii_uppercase()).collect()
                                }
                                None => eb.all_fields.iter().map(|(n, _)| n.clone()).collect(),
                            };
                            Some(
                                base_list
                                    .into_iter()
                                    .filter(|f| !eb.suppressed_fields.contains(f))
                                    .collect(),
                            )
                        } else {
                            effective_fields.clone()
                        };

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
                        copy_matching_entity_fields(
                            &mut new_cds,
                            &in_row,
                            create_allowed_fields.as_deref(),
                        );

                        let mut changed_fields: HashSet<String> = match &create_allowed_fields {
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
                        if !eb.late_numbering {
                            for mfield in &eb.numbering_managed_fields {
                                if new_cds.get(mfield).is_none_or(AbapValue::is_initial) {
                                    let next_val = self.allocate_managed_key(&eb, mfield, loc)?;
                                    if let Some(slot) = new_cds.get_mut(mfield) {
                                        *slot = next_val;
                                    }
                                }
                                changed_fields.insert(mfield.clone());
                            }
                        }

                        // Enforce `field ( mandatory : create )` on external CREATE!
                        if !eml.in_local_mode && !eb.mandatory_create_fields.is_empty() {
                            let missing_mand = eb
                                .mandatory_create_fields
                                .iter()
                                .find(|mf| new_cds.get(mf).is_none_or(AbapValue::is_initial));
                            if let Some(_mf) = missing_mand {
                                let kps = extract_keys_from_struct(&new_cds, &eb);
                                append_failed_entry(
                                    failed,
                                    &eb,
                                    &cid,
                                    &kps,
                                    is_draft,
                                    "UNSPECIFIC",
                                );
                                continue;
                            }
                        }

                        // Enforce CDS DCL row authorization on external non-privileged CREATE!
                        if !self.is_rap_entity_row_dcl_authorized(
                            &proj_eb,
                            &new_cds,
                            eml.in_local_mode,
                            is_privileged,
                        ) {
                            let kps = extract_keys_from_struct(&new_cds, &eb);
                            append_failed_entry(failed, &eb, &cid, &kps, is_draft, "UNAUTHORIZED");
                            continue;
                        }

                        // Auto-stamp `etag master` field on CREATE if initial
                        if let Some(ef) = &eb.etag_master
                            && new_cds.get(ef).is_none_or(AbapValue::is_initial)
                        {
                            self.stamp_etag_field(&eb, &mut new_cds, &mut changed_fields);
                        }

                        // Allocate preliminary ID (`%PID`) for `late numbering` entities
                        let pid = if eb.late_numbering {
                            self.rap_buffer.next_pid += 1;
                            if !cid.is_empty() {
                                cid.clone()
                            } else {
                                format!("PID_{}", self.rap_buffer.next_pid)
                            }
                        } else {
                            String::new()
                        };

                        let key_pairs = extract_keys_from_struct(&new_cds, &eb);

                        let ent_buf = self.rap_buffer.entities.entry(buf_key.clone()).or_default();
                        let inst = BufferedEntityInstance {
                            cid: cid.clone(),
                            pid: pid.clone(),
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

                        append_mapped_entry_with_pid(mapped, &eb, &cid, &pid, &key_pairs, is_draft);
                        if eb.etag_master.is_none() && eb.etag_dependent_by.is_some() {
                            self.stamp_dependent_master_etag(bdef, &eb, &key_pairs, is_draft, loc)?;
                        }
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
                    let Some(child_eb_raw) = bdef.find_entity(&assoc_def.target_entity).cloned()
                    else {
                        continue;
                    };
                    let child_eb = self.resolve_handler_eb(&child_eb_raw);

                    let expected_tab = std_tab_ty(&assoc_def.create_by_assoc_row);
                    let rows_val = self.eval_expr(rows, Some(&expected_tab), loc)?;

                    if bdef.is_interface && !eml.in_local_mode && !assoc_def.has_create {
                        for wrapper in extract_input_rows(&rows_val) {
                            let pkeys = extract_keys_from_input(&wrapper, &parent_eb);
                            let is_d = bdef.with_draft && extract_is_draft(&wrapper);
                            append_failed_entry(failed, &parent_eb, "", &pkeys, is_d, "DISABLED");
                        }
                        continue;
                    }

                    // Unmanaged `CREATE BY \_Assoc` dispatch directly to `FOR MODIFY ... FOR CREATE <Parent>\<Assoc>`
                    if parent_eb.is_unmanaged || child_eb.is_unmanaged || bdef.is_unmanaged {
                        self.invoke_unmanaged_modify_handler(
                            &parent_eb.alias,
                            &parent_eb.entity_name,
                            UnmanagedModifyKind::CreateByAssoc(assoc_def.name.clone()),
                            rows_val,
                            mapped,
                            failed,
                            reported,
                            loc,
                        )?;
                        continue;
                    }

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
                                    && (child_eb.numbering_managed_fields.contains(ckey)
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

                            if let Some(ef) = &child_eb.etag_master
                                && new_child.get(ef).is_none_or(AbapValue::is_initial)
                            {
                                self.stamp_etag_field(
                                    &child_eb,
                                    &mut new_child,
                                    &mut changed_fields,
                                );
                            }

                            let child_keys = extract_keys_from_struct(&new_child, &child_eb);
                            if child_eb.etag_master.is_none()
                                && child_eb.etag_dependent_by.is_some()
                            {
                                self.stamp_dependent_master_etag(
                                    bdef,
                                    &child_eb,
                                    &child_keys,
                                    is_draft,
                                    loc,
                                )?;
                            }
                            let child_buf = self
                                .rap_buffer
                                .entities
                                .entry(child_eb.entity_name.clone())
                                .or_default();
                            let inst = BufferedEntityInstance {
                                cid: child_cid.clone(),
                                pid: String::new(),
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
                    let mut update_row_st = Rc::clone(&eb.derived.update_row);
                    if eb.etag_master.is_none()
                        && let Some((master_eb, _)) = self.resolve_etag_master_entity(bdef, &eb)
                        && let Some(m_ef) = &master_eb.etag_master
                        && !update_row_st.fields.iter().any(|f| f.name == *m_ef)
                    {
                        let m_ty = master_eb
                            .all_fields
                            .iter()
                            .find(|(n, _)| n == m_ef)
                            .map_or(AbapType::String, |(_, t)| t.clone());
                        let mut fields = update_row_st.fields.clone();
                        fields.push(StructField {
                            name: m_ef.clone(),
                            ty: m_ty,
                        });
                        update_row_st = Rc::new(StructType {
                            name: update_row_st.name.clone(),
                            fields,
                        });
                    }
                    let expected_tab = std_tab_ty(&update_row_st);
                    let rows_val = self.eval_expr(rows, Some(&expected_tab), loc)?;
                    let mut incoming = extract_input_rows(&rows_val);
                    let mut effective_fields = fields.clone();

                    // 0a. Interface BDEF contract enforcement (`use update;` required!)
                    if bdef.is_interface && !eml.in_local_mode && !proj_eb.has_update {
                        for in_row in &incoming {
                            let kps = extract_keys_from_input(in_row, &eb);
                            let is_d = bdef.with_draft && extract_is_draft(in_row);
                            append_failed_entry(failed, &proj_eb, "", &kps, is_d, "DISABLED");
                        }
                        continue;
                    }

                    // 0. RAP Projection `use update ( augment )` / `FOR AUGMENT` handler (before base BO!)
                    if !eml.in_local_mode
                        && !eml.is_augmenting
                        && self.rap_buffer.active_augment.is_none()
                        && (bdef.is_projection || proj_eb.update_augment)
                        && !incoming.is_empty()
                    {
                        let (aug_rows, aug_fields) = self.run_projection_augment(
                            bdef,
                            &proj_eb,
                            &eb,
                            RapAugmentOp::Update,
                            incoming,
                            effective_fields,
                            *set_fields,
                            false,
                            failed,
                            reported,
                            loc,
                        )?;
                        incoming = aug_rows;
                        effective_fields = aug_fields;
                    }

                    // 1. Global authorization check (external non-privileged EML only)
                    if !bypass_auth
                        && !self.check_global_authorization(
                            bdef, &eb, "%UPDATE", None, failed, reported, loc,
                        )?
                    {
                        for in_row in &incoming {
                            let kps = extract_keys_from_input(in_row, &eb);
                            let is_d = bdef.with_draft && extract_is_draft(in_row);
                            append_failed_entry(failed, &eb, "", &kps, is_d, "UNAUTHORIZED");
                        }
                        continue;
                    }

                    // 2. Instance authorization check (external non-privileged EML only)
                    if !bypass_auth && !incoming.is_empty() {
                        incoming = self.filter_by_instance_authorization(
                            bdef, &eb, incoming, "%UPDATE", None, failed, reported, loc,
                        )?;
                        if incoming.is_empty() {
                            continue;
                        }
                    }

                    // 3. Precheck for UPDATE (external EML only)
                    if !eml.in_local_mode && !incoming.is_empty() {
                        incoming = self.run_precheck_filter(
                            bdef,
                            &eb,
                            RapPrecheckOp::Update,
                            incoming,
                            effective_fields.as_deref(),
                            *set_fields,
                            false,
                            failed,
                            reported,
                            loc,
                        )?;
                        if incoming.is_empty() {
                            continue;
                        }
                    }

                    // 4. Unmanaged RAP UPDATE dispatch
                    if eb.is_unmanaged || bdef.is_unmanaged {
                        let norm_tab = normalize_modify_rows_table(
                            &incoming,
                            &eb,
                            &eb.derived.update_row,
                            effective_fields.as_deref(),
                            *set_fields,
                            false,
                            bdef.with_draft,
                        );
                        self.invoke_unmanaged_modify_handler(
                            &eb.alias,
                            &buf_key,
                            UnmanagedModifyKind::Update,
                            norm_tab,
                            mapped,
                            failed,
                            reported,
                            loc,
                        )?;
                        continue;
                    }

                    for in_row in incoming {
                        self.consume_fuel(loc)?;
                        let is_draft = bdef.with_draft && extract_is_draft(&in_row);
                        let key_pairs = extract_keys_from_input(&in_row, &eb);

                        // Lock conflict check (including `lock dependent by` delegation to root!)
                        if self.has_external_lock_conflict(bdef, &eb, &key_pairs) {
                            append_failed_entry(failed, &eb, "", &key_pairs, is_draft, "LOCKED");
                            continue;
                        }

                        let mut non_key_filter: Vec<String> = match &effective_fields {
                            Some(explicit) => {
                                explicit.iter().map(|s| s.to_ascii_uppercase()).collect()
                            }
                            None if *set_fields => eb
                                .all_fields
                                .iter()
                                .map(|(n, _)| n.clone())
                                .filter(|n| {
                                    !eb.key_fields.contains(n)
                                        && in_row.field(n).is_some_and(|v| !v.is_initial())
                                })
                                .collect(),
                            None => {
                                let ctrl_fields = extract_active_control_fields(&in_row, &eb);
                                if let Some(cf) = ctrl_fields {
                                    cf
                                } else {
                                    eb.all_fields
                                        .iter()
                                        .map(|(n, _)| n.clone())
                                        .filter(|n| !eb.key_fields.contains(n))
                                        .collect()
                                }
                            }
                        };

                        // Enforce `readonly : update` & `suppress` on external UPDATE!
                        if !eml.in_local_mode {
                            non_key_filter.retain(|f| {
                                !eb.readonly_update_fields.contains(f)
                                    && !eb.suppressed_fields.contains(f)
                            });
                        }
                        // Never overwrite `etag_master` directly from an external caller's check token
                        if !eml.in_local_mode
                            && let Some(ef) = &eb.etag_master
                        {
                            non_key_filter.retain(|f| f != ef);
                        }

                        if is_draft {
                            // Check DCL & ETag against current draft row
                            let draft_existing =
                                self.rap_buffer.entities.get(&buf_key).and_then(|b| {
                                    b.drafts
                                        .iter()
                                        .find(|d| keys_eq(&d.key_pairs, &key_pairs))
                                        .map(|d| d.cds_row.clone())
                                });
                            let Some(cur_draft) = draft_existing else {
                                append_failed_entry(failed, &eb, "", &key_pairs, true, "NOT_FOUND");
                                continue;
                            };
                            if !self.is_rap_entity_row_dcl_authorized(
                                &proj_eb,
                                &cur_draft,
                                eml.in_local_mode,
                                is_privileged,
                            ) {
                                append_failed_entry(
                                    failed,
                                    &eb,
                                    "",
                                    &key_pairs,
                                    true,
                                    "UNAUTHORIZED",
                                );
                                continue;
                            }
                            if !eml.in_local_mode
                                && (is_etag_conflict(&eb, &in_row, &cur_draft)
                                    || self.is_dependent_etag_conflict(
                                        bdef, &eb, &key_pairs, &in_row, true, loc,
                                    )?)
                            {
                                append_failed_entry(failed, &eb, "", &key_pairs, true, "CONFLICT");
                                continue;
                            }
                            let mut updated_draft = cur_draft;
                            copy_matching_entity_fields(
                                &mut updated_draft,
                                &in_row,
                                Some(&non_key_filter),
                            );
                            let mut chg_set: HashSet<String> =
                                non_key_filter.iter().cloned().collect();
                            if eb.etag_master.is_some()
                                && (!eml.in_local_mode
                                    || eb
                                        .etag_master
                                        .as_ref()
                                        .is_some_and(|ef| !chg_set.contains(ef)))
                            {
                                self.stamp_etag_field(&eb, &mut updated_draft, &mut chg_set);
                            } else if eb.etag_master.is_none() && eb.etag_dependent_by.is_some() {
                                self.stamp_dependent_master_etag(bdef, &eb, &key_pairs, true, loc)?;
                            }
                            let ent_buf =
                                self.rap_buffer.entities.entry(buf_key.clone()).or_default();
                            if let Some(d_slot) = ent_buf
                                .drafts
                                .iter_mut()
                                .find(|d| keys_eq(&d.key_pairs, &key_pairs))
                            {
                                d_slot.cds_row = updated_draft;
                                d_slot.changed_fields.extend(chg_set.iter().cloned());
                                self.sync_draft_table_in_db(&eb, &buf_key);
                                touched_update
                                    .entry(eb.alias.clone())
                                    .or_default()
                                    .push((key_pairs, true, chg_set));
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

                        // Enforce CDS DCL authorization on external non-privileged UPDATE!
                        if !self.is_rap_entity_row_dcl_authorized(
                            &proj_eb,
                            &target_cds,
                            eml.in_local_mode,
                            is_privileged,
                        ) {
                            append_failed_entry(failed, &eb, "", &key_pairs, false, "UNAUTHORIZED");
                            continue;
                        }

                        // Enforce ETag optimistic concurrency on external UPDATE!
                        if !eml.in_local_mode
                            && (is_etag_conflict(&eb, &in_row, &target_cds)
                                || self.is_dependent_etag_conflict(
                                    bdef, &eb, &key_pairs, &in_row, false, loc,
                                )?)
                        {
                            append_failed_entry(failed, &eb, "", &key_pairs, false, "CONFLICT");
                            continue;
                        }

                        copy_matching_entity_fields(
                            &mut target_cds,
                            &in_row,
                            Some(&non_key_filter),
                        );

                        let mut chg_set: HashSet<String> = non_key_filter.iter().cloned().collect();
                        if eb.etag_master.is_some()
                            && (!eml.in_local_mode
                                || eb
                                    .etag_master
                                    .as_ref()
                                    .is_some_and(|ef| !chg_set.contains(ef)))
                        {
                            self.stamp_etag_field(&eb, &mut target_cds, &mut chg_set);
                        } else if eb.etag_master.is_none() && eb.etag_dependent_by.is_some() {
                            self.stamp_dependent_master_etag(bdef, &eb, &key_pairs, false, loc)?;
                        }

                        let ent_buf = self.rap_buffer.entities.entry(buf_key.clone()).or_default();
                        if let Some(created_slot) = ent_buf
                            .created
                            .iter_mut()
                            .find(|c| keys_eq(&c.key_pairs, &key_pairs))
                        {
                            created_slot.cds_row = target_cds;
                            created_slot.changed_fields.extend(chg_set.iter().cloned());
                        } else if let Some(upd_slot) = ent_buf
                            .updated
                            .iter_mut()
                            .find(|u| keys_eq(&u.key_pairs, &key_pairs))
                        {
                            upd_slot.cds_row = target_cds;
                            upd_slot.changed_fields.extend(chg_set.iter().cloned());
                        } else {
                            ent_buf.updated.push(BufferedEntityInstance {
                                cid: String::new(),
                                pid: String::new(),
                                key_pairs: key_pairs.clone(),
                                cds_row: target_cds,
                                changed_fields: chg_set.clone(),
                            });
                        }

                        touched_update
                            .entry(eb.alias.clone())
                            .or_default()
                            .push((key_pairs, false, chg_set));
                    }
                }
                EmlModifyOp::UpdateByAssoc {
                    entity,
                    assoc,
                    fields,
                    set_fields,
                    rows,
                } => {
                    let Some(proj_parent) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let parent_eb = self.resolve_handler_eb(&proj_parent);
                    let Some(assoc_def) = proj_parent
                        .find_assoc(assoc)
                        .or_else(|| parent_eb.find_assoc(assoc))
                        .cloned()
                    else {
                        continue;
                    };
                    let Some(child_eb) = self.resolve_assoc_target_eb(bdef, &assoc_def) else {
                        continue;
                    };
                    let buf_key = child_eb.entity_name.clone();
                    let expected_tab = std_tab_ty(&child_eb.derived.update_row);
                    let rows_val = self.eval_expr(rows, Some(&expected_tab), loc)?;
                    let raw_rows = extract_input_rows(&rows_val);

                    // Flatten either direct child update rows OR parent wrappers containing `%TARGET`!
                    let mut child_rows: Vec<AbapValue> = Vec::new();
                    for r in raw_rows {
                        if let Some(AbapValue::Table(t_rc)) = r.field("%TARGET")
                            && !t_rc.rows.is_empty()
                        {
                            let p_keys = extract_keys_from_input(&r, &parent_eb);
                            for trow in &t_rc.rows {
                                let mut cval = trow.clone();
                                if let AbapValue::Struct(sv) = &mut cval {
                                    for (pk, tk) in &assoc_def.join_keys {
                                        if sv.get(tk).is_none_or(AbapValue::is_initial)
                                            && let Some((_, pv)) =
                                                p_keys.iter().find(|(k, _)| k == pk)
                                            && let Some(slot) = sv.get_mut(tk)
                                            && let Ok(conv) = pv.convert_to(&slot.abap_type())
                                        {
                                            *slot = conv;
                                        }
                                    }
                                }
                                child_rows.push(cval);
                            }
                        } else {
                            child_rows.push(r);
                        }
                    }

                    for in_row in child_rows {
                        self.consume_fuel(loc)?;
                        let is_draft = bdef.with_draft && extract_is_draft(&in_row);
                        let key_pairs = extract_keys_from_input(&in_row, &child_eb);

                        if self.has_external_lock_conflict(bdef, &child_eb, &key_pairs) {
                            append_failed_entry(
                                failed, &child_eb, "", &key_pairs, is_draft, "LOCKED",
                            );
                            continue;
                        }

                        let mut non_key_filter: Vec<String> = match fields {
                            Some(explicit) => {
                                explicit.iter().map(|s| s.to_ascii_uppercase()).collect()
                            }
                            None if *set_fields => child_eb
                                .all_fields
                                .iter()
                                .map(|(n, _)| n.clone())
                                .filter(|n| {
                                    !child_eb.key_fields.contains(n)
                                        && in_row.field(n).is_some_and(|v| !v.is_initial())
                                })
                                .collect(),
                            None => {
                                if let Some(cf) = extract_active_control_fields(&in_row, &child_eb)
                                {
                                    cf
                                } else {
                                    child_eb
                                        .all_fields
                                        .iter()
                                        .map(|(n, _)| n.clone())
                                        .filter(|n| !child_eb.key_fields.contains(n))
                                        .collect()
                                }
                            }
                        };
                        if !eml.in_local_mode {
                            non_key_filter.retain(|f| {
                                !child_eb.readonly_update_fields.contains(f)
                                    && !child_eb.suppressed_fields.contains(f)
                            });
                            if let Some(ef) = &child_eb.etag_master {
                                non_key_filter.retain(|f| f != ef);
                            }
                        }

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
                                let chg_set: HashSet<String> =
                                    non_key_filter.iter().cloned().collect();
                                d_slot.changed_fields.extend(chg_set.iter().cloned());
                                self.sync_draft_table_in_db(&child_eb, &buf_key);
                                touched_update
                                    .entry(child_eb.alias.clone())
                                    .or_default()
                                    .push((key_pairs, true, chg_set));
                            } else {
                                append_failed_entry(
                                    failed,
                                    &child_eb,
                                    "",
                                    &key_pairs,
                                    true,
                                    "NOT_FOUND",
                                );
                            }
                            continue;
                        }

                        let current_tx_rows =
                            self.read_transactional_entity_rows(&child_eb, loc)?;
                        let Some(mut target_cds) = current_tx_rows
                            .into_iter()
                            .find(|r| row_matches_keys(r, &key_pairs))
                        else {
                            append_failed_entry(
                                failed,
                                &child_eb,
                                "",
                                &key_pairs,
                                false,
                                "NOT_FOUND",
                            );
                            continue;
                        };

                        if !eml.in_local_mode && is_etag_conflict(&child_eb, &in_row, &target_cds) {
                            append_failed_entry(
                                failed, &child_eb, "", &key_pairs, false, "CONFLICT",
                            );
                            continue;
                        }

                        copy_matching_entity_fields(
                            &mut target_cds,
                            &in_row,
                            Some(&non_key_filter),
                        );
                        let mut chg_set: HashSet<String> = non_key_filter.iter().cloned().collect();
                        if child_eb.etag_master.is_some() {
                            self.stamp_etag_field(&child_eb, &mut target_cds, &mut chg_set);
                        }

                        let ent_buf = self.rap_buffer.entities.entry(buf_key.clone()).or_default();
                        if let Some(created_slot) = ent_buf
                            .created
                            .iter_mut()
                            .find(|c| keys_eq(&c.key_pairs, &key_pairs))
                        {
                            created_slot.cds_row = target_cds;
                            created_slot.changed_fields.extend(chg_set.iter().cloned());
                        } else if let Some(upd_slot) = ent_buf
                            .updated
                            .iter_mut()
                            .find(|u| keys_eq(&u.key_pairs, &key_pairs))
                        {
                            upd_slot.cds_row = target_cds;
                            upd_slot.changed_fields.extend(chg_set.iter().cloned());
                        } else {
                            ent_buf.updated.push(BufferedEntityInstance {
                                cid: String::new(),
                                pid: String::new(),
                                key_pairs: key_pairs.clone(),
                                cds_row: target_cds,
                                changed_fields: chg_set.clone(),
                            });
                        }

                        touched_update
                            .entry(child_eb.alias.clone())
                            .or_default()
                            .push((key_pairs, false, chg_set));
                    }
                }
                EmlModifyOp::DeleteByAssoc {
                    entity,
                    assoc,
                    keys,
                } => {
                    let Some(proj_parent) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let parent_eb = self.resolve_handler_eb(&proj_parent);
                    let Some(assoc_def) = proj_parent
                        .find_assoc(assoc)
                        .or_else(|| parent_eb.find_assoc(assoc))
                        .cloned()
                    else {
                        continue;
                    };
                    let Some(child_eb) = self.resolve_assoc_target_eb(bdef, &assoc_def) else {
                        continue;
                    };
                    let buf_key = child_eb.entity_name.clone();
                    let expected_tab = std_tab_ty(&child_eb.derived.key_row);
                    let keys_val = self.eval_expr(keys, Some(&expected_tab), loc)?;
                    let raw_rows = extract_input_rows(&keys_val);

                    let mut keys_to_delete: Vec<(KeyPairs, bool)> = Vec::new();
                    for r in raw_rows {
                        let is_draft = bdef.with_draft && extract_is_draft(&r);
                        if let Some(AbapValue::Table(t_rc)) = r.field("%TARGET")
                            && !t_rc.rows.is_empty()
                        {
                            let p_keys = extract_keys_from_input(&r, &parent_eb);
                            for trow in &t_rc.rows {
                                let mut ckp = extract_keys_from_input(trow, &child_eb);
                                for (pk, tk) in &assoc_def.join_keys {
                                    if let Some((_, cv)) = ckp.iter_mut().find(|(k, _)| k == tk)
                                        && cv.is_initial()
                                        && let Some((_, pv)) = p_keys.iter().find(|(k, _)| k == pk)
                                    {
                                        *cv = pv.clone();
                                    }
                                }
                                keys_to_delete.push((ckp, is_draft));
                            }
                            continue;
                        }

                        let ckp = extract_keys_from_input(&r, &child_eb);
                        let all_child_keys_set =
                            !ckp.is_empty() && ckp.iter().all(|(_, v)| !v.is_initial());
                        if all_child_keys_set {
                            keys_to_delete.push((ckp, is_draft));
                        } else {
                            // Parent-key-only delete via `\_Assoc`: delete all child rows matching parent join keys!
                            let p_keys = extract_keys_from_input(&r, &parent_eb);
                            let child_tx_rows = if is_draft {
                                self.rap_buffer
                                    .entities
                                    .get(&buf_key)
                                    .map(|b| b.drafts.iter().map(|d| d.cds_row.clone()).collect())
                                    .unwrap_or_default()
                            } else {
                                self.read_transactional_entity_rows(&child_eb, loc)?
                            };
                            for crow in child_tx_rows {
                                let matches_parent = !assoc_def.join_keys.is_empty()
                                    && assoc_def.join_keys.iter().all(|(pk, tk)| {
                                        let pv = p_keys.iter().find(|(k, _)| k == pk);
                                        let cv = crow.get(tk);
                                        match (pv, cv) {
                                            (Some((_, a)), Some(b)) => a.abap_eq(b),
                                            _ => false,
                                        }
                                    });
                                if matches_parent {
                                    let resolved_kp = extract_keys_from_struct(&crow, &child_eb);
                                    keys_to_delete.push((resolved_kp, is_draft));
                                }
                            }
                        }
                    }

                    for (key_pairs, is_draft) in keys_to_delete {
                        if self.has_external_lock_conflict(bdef, &child_eb, &key_pairs) {
                            append_failed_entry(
                                failed, &child_eb, "", &key_pairs, is_draft, "LOCKED",
                            );
                            continue;
                        }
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
                                ent_buf.discarded_draft_keys.push(key_pairs.clone());
                            }
                            self.sync_draft_table_in_db(&child_eb, &buf_key);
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
                                ent_buf.deleted_keys.push(key_pairs.clone());
                            }
                        }
                        touched_delete
                            .entry(child_eb.alias.clone())
                            .or_default()
                            .push((key_pairs, is_draft));
                    }
                }
                EmlModifyOp::Delete { entity, keys } => {
                    let Some(proj_eb) = bdef.find_entity(entity).cloned() else {
                        continue;
                    };
                    let eb = self.resolve_handler_eb(&proj_eb);
                    let buf_key = eb.entity_name.clone();
                    let expected_tab = std_tab_ty(&eb.derived.key_row);
                    let keys_val = self.eval_expr(keys, Some(&expected_tab), loc)?;
                    let mut incoming = extract_input_rows(&keys_val);

                    // 0a. Interface BDEF contract enforcement (`use delete;` required!)
                    if bdef.is_interface && !eml.in_local_mode && !proj_eb.has_delete {
                        for krow in &incoming {
                            let kps = extract_keys_from_input(krow, &eb);
                            let is_d = bdef.with_draft && extract_is_draft(krow);
                            append_failed_entry(failed, &proj_eb, "", &kps, is_d, "DISABLED");
                        }
                        continue;
                    }

                    // 1. Global authorization check (external non-privileged EML only)
                    if !bypass_auth
                        && !self.check_global_authorization(
                            bdef, &eb, "%DELETE", None, failed, reported, loc,
                        )?
                    {
                        for krow in &incoming {
                            let kps = extract_keys_from_input(krow, &eb);
                            let is_d = bdef.with_draft && extract_is_draft(krow);
                            append_failed_entry(failed, &eb, "", &kps, is_d, "UNAUTHORIZED");
                        }
                        continue;
                    }

                    // 2. Instance authorization check (external non-privileged EML only)
                    if !bypass_auth && !incoming.is_empty() {
                        incoming = self.filter_by_instance_authorization(
                            bdef, &eb, incoming, "%DELETE", None, failed, reported, loc,
                        )?;
                        if incoming.is_empty() {
                            continue;
                        }
                    }

                    // 3. Precheck for DELETE (external EML only)
                    if !eml.in_local_mode && !incoming.is_empty() {
                        incoming = self.run_precheck_filter(
                            bdef,
                            &eb,
                            RapPrecheckOp::Delete,
                            incoming,
                            None,
                            false,
                            false,
                            failed,
                            reported,
                            loc,
                        )?;
                        if incoming.is_empty() {
                            continue;
                        }
                    }

                    // 4. Unmanaged RAP DELETE dispatch
                    if eb.is_unmanaged || bdef.is_unmanaged {
                        let norm_tab = build_normalized_keys_table(&incoming, &eb, bdef.with_draft);
                        self.invoke_unmanaged_modify_handler(
                            &eb.alias,
                            &buf_key,
                            UnmanagedModifyKind::Delete,
                            norm_tab,
                            mapped,
                            failed,
                            reported,
                            loc,
                        )?;
                        continue;
                    }

                    let active_for_dcl = if !bypass_auth && self.has_dcl_for_entity(&proj_eb) {
                        Some(self.read_transactional_entity_rows(&eb, loc)?)
                    } else {
                        None
                    };

                    for krow in incoming {
                        let is_draft = bdef.with_draft && extract_is_draft(&krow);
                        let key_pairs = extract_keys_from_input(&krow, &eb);
                        if self.has_external_lock_conflict(bdef, &eb, &key_pairs) {
                            append_failed_entry(failed, &eb, "", &key_pairs, is_draft, "LOCKED");
                            continue;
                        }
                        if !eml.in_local_mode
                            && self.is_dependent_etag_conflict(
                                bdef, &eb, &key_pairs, &krow, is_draft, loc,
                            )?
                        {
                            append_failed_entry(failed, &eb, "", &key_pairs, is_draft, "CONFLICT");
                            continue;
                        }
                        if let Some(ref rows_dcl) = active_for_dcl {
                            let existing_row: Option<StructValue> = if is_draft {
                                self.rap_buffer.entities.get(&buf_key).and_then(|b| {
                                    b.drafts
                                        .iter()
                                        .find(|d| keys_eq(&d.key_pairs, &key_pairs))
                                        .map(|d| d.cds_row.clone())
                                })
                            } else {
                                rows_dcl
                                    .iter()
                                    .find(|r| row_matches_keys(r, &key_pairs))
                                    .cloned()
                            };
                            if let Some(erow) = existing_row
                                && !self.is_rap_entity_row_dcl_authorized(
                                    &proj_eb,
                                    &erow,
                                    eml.in_local_mode,
                                    is_privileged,
                                )
                            {
                                append_failed_entry(
                                    failed,
                                    &eb,
                                    "",
                                    &key_pairs,
                                    is_draft,
                                    "UNAUTHORIZED",
                                );
                                continue;
                            }
                        }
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
                                ent_buf.discarded_draft_keys.push(key_pairs.clone());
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
                                ent_buf.deleted_keys.push(key_pairs.clone());
                            }
                        }
                        if eb.etag_master.is_none() && eb.etag_dependent_by.is_some() {
                            self.stamp_dependent_master_etag(bdef, &eb, &key_pairs, is_draft, loc)?;
                        }
                        touched_delete
                            .entry(eb.alias.clone())
                            .or_default()
                            .push((key_pairs, is_draft));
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
                    let act_meta = eb.find_action(&act_up).cloned();
                    let is_static_act = act_meta.as_ref().is_some_and(|a| a.is_static);
                    let auth_none = act_meta
                        .as_ref()
                        .and_then(|a| a.authorization.as_deref())
                        .is_some_and(|a| a == "NONE");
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

                    let is_draft_std_action = bdef.with_draft
                        && matches!(
                            act_up.as_str(),
                            "EDIT" | "PREPARE" | "ACTIVATE" | "DISCARD" | "RESUME"
                        );
                    if bdef.is_interface
                        && !eml.in_local_mode
                        && !is_draft_std_action
                        && proj_eb.find_action(&act_up).is_none()
                    {
                        for krow in extract_input_rows(&keys_val) {
                            let kps = extract_keys_from_input(&krow, &eb);
                            let is_d = bdef.with_draft && extract_is_draft(&krow);
                            append_failed_entry(failed, &proj_eb, "", &kps, is_d, "DISABLED");
                        }
                        continue;
                    }

                    let act_result = if is_draft_std_action {
                        self.exec_builtin_draft_action(
                            bdef, &eb, &act_up, &keys_val, mapped, failed, reported, loc,
                        )?
                    } else {
                        let mut incoming = extract_input_rows(&keys_val);
                        if !bypass_auth
                            && !auth_none
                            && !self.check_global_authorization(
                                bdef,
                                &eb,
                                "%ACTION",
                                Some(&act_up),
                                failed,
                                reported,
                                loc,
                            )?
                        {
                            for krow in &incoming {
                                let kps = extract_keys_from_input(krow, &eb);
                                let is_d = bdef.with_draft && extract_is_draft(krow);
                                append_failed_entry(failed, &eb, "", &kps, is_d, "UNAUTHORIZED");
                            }
                            incoming.clear();
                        }
                        if !bypass_auth && !auth_none && !is_static_act && !incoming.is_empty() {
                            incoming = self.filter_by_instance_authorization(
                                bdef,
                                &eb,
                                incoming,
                                "%ACTION",
                                Some(&act_up),
                                failed,
                                reported,
                                loc,
                            )?;
                        }
                        if !eml.in_local_mode && !incoming.is_empty() {
                            incoming = self.run_precheck_filter(
                                bdef,
                                &eb,
                                RapPrecheckOp::Action(act_up.clone()),
                                incoming,
                                None,
                                false,
                                false,
                                failed,
                                reported,
                                loc,
                            )?;
                        }
                        if incoming.is_empty() {
                            AbapValue::initial_for(&std_tab_ty(&eb.derived.action_result_row))
                        } else {
                            let tab_ty = match &expected_tab {
                                AbapType::Table(tt) => Rc::clone(tt),
                                _ => Rc::new(TableType {
                                    kind: TableKind::Standard,
                                    row_type: AbapType::Struct(Rc::clone(&eb.derived.key_row)),
                                    key_fields: Vec::new(),
                                    unique: false,
                                    secondary_keys: Vec::new(),
                                }),
                            };
                            let filtered_tab =
                                AbapValue::Table(Rc::new(ItabData::from_rows(tab_ty, incoming)));
                            let mut normalized_keys = self.normalize_action_keys_table(
                                &filtered_tab,
                                &eb,
                                &buf_key,
                                &expected_tab,
                                bdef.with_draft,
                            );
                            if let Some(df_name) = act_meta
                                .as_ref()
                                .and_then(|a| a.default_function.as_deref())
                            {
                                normalized_keys = self.apply_action_default_function(
                                    bdef,
                                    &eb,
                                    df_name,
                                    normalized_keys,
                                    failed,
                                    reported,
                                    loc,
                                )?;
                            }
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
                        }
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
                    if let Some(uks) = touched_update.get(&eb.alias) {
                        for (k, d, chg) in uks {
                            if should_trigger_on_update(det.on_update, &det.trigger_fields, chg)
                                && !det_keys
                                    .iter()
                                    .any(|(ex_k, ex_d)| ex_d == d && keys_eq(ex_k, k))
                            {
                                det_keys.push((k.clone(), *d));
                            }
                        }
                    }
                    if det.on_delete
                        && let Some(dks) = touched_delete.get(&eb.alias)
                    {
                        for (k, d) in dks {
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
        let explicit_privileged = eml.privileged;
        let effective_privileged = explicit_privileged
            || self.rap_buffer.privileged_depth > 0
            || (eml.forwarding_privileged && self.rap_buffer.privileged_depth > 0);
        if explicit_privileged {
            self.rap_buffer.privileged_depth += 1;
        }

        if let Some(ops_expr) = &eml.dynamic_ops {
            let res = self.exec_eml_read_dynamic_ops(eml, ops_expr, effective_privileged, loc);
            if explicit_privileged {
                self.rap_buffer.privileged_depth =
                    self.rap_buffer.privileged_depth.saturating_sub(1);
            }
            return res;
        }

        let Some(bdef) = self.find_bdef_for(eml.root_bdef.as_deref()) else {
            if explicit_privileged {
                self.rap_buffer.privileged_depth =
                    self.rap_buffer.privileged_depth.saturating_sub(1);
            }
            return Err(self.raise_system_exception(
                "CX_RAP_BDEF_NOT_FOUND",
                format!(
                    "Behavior definition `{}` not found",
                    eml.root_bdef.as_deref().unwrap_or("?")
                ),
                loc,
            ));
        };

        let res = self.exec_eml_read_inner(&bdef, eml, effective_privileged, loc);
        if explicit_privileged {
            self.rap_buffer.privileged_depth = self.rap_buffer.privileged_depth.saturating_sub(1);
        }
        res
    }

    fn exec_eml_read_dynamic_ops(
        &mut self,
        eml: &HirEmlRead,
        ops_expr: &HirExpr,
        is_privileged: bool,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let ops_val = self.eval_expr(ops_expr, None, loc)?;
        let op_rows = extract_input_rows(&ops_val);
        let mut any_failed = false;
        let mut last_failed: Option<AbapValue> = None;
        let mut last_reported: Option<AbapValue> = None;

        for row in op_rows {
            let op_code = row
                .field("OP")
                .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
                .unwrap_or_default();
            let entity_name = row
                .field("ENTITY_NAME")
                .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
                .unwrap_or_default();
            let sub_name = row
                .field("SUB_NAME")
                .map(|v| v.to_abap_string().trim().to_ascii_uppercase())
                .unwrap_or_default();
            let instances_val = match row.field("INSTANCES") {
                Some(AbapValue::DataRef {
                    target: Some(id), ..
                }) => self.read_data_ref(*id),
                Some(other) => other.clone(),
                None => AbapValue::Int4(0),
            };
            let results_ref_id = match row.field("RESULTS") {
                Some(AbapValue::DataRef {
                    target: Some(id), ..
                }) => Some(*id),
                _ => None,
            };
            let links_ref_id = match row.field("LINKS") {
                Some(AbapValue::DataRef {
                    target: Some(id), ..
                }) => Some(*id),
                _ => None,
            };

            let Some(bdef) = self.find_bdef_for(Some(&entity_name)) else {
                continue;
            };

            let tmp_prefix = format!("__RAP_DYN_RD_{}", self.frames.len());
            let res_slot = format!("{tmp_prefix}_RES");
            let link_slot = format!("{tmp_prefix}_LNK");
            let fail_slot = format!("{tmp_prefix}_FAIL");
            let rep_slot = format!("{tmp_prefix}_REP");

            let (by_assoc, execute_function) = match op_code.as_str() {
                "RBA" | "READ_BA" => (Some(sub_name.clone()), None),
                "EVALUATE" | "FUNCTION" | "FUNC" => (None, Some(sub_name.clone())),
                _ => (None, None),
            };

            let synth_eml = HirEmlRead {
                root_bdef: Some(bdef.root_entity.clone()),
                in_local_mode: eml.in_local_mode,
                privileged: is_privileged,
                forwarding_privileged: false,
                with_changes: eml.with_changes,
                dynamic_ops: None,
                reads: vec![abap_cloud_hir::EmlReadOp {
                    entity: entity_name.clone(),
                    entity_expr: None,
                    by_assoc,
                    execute_function,
                    fields: None,
                    with_changes: eml.with_changes,
                    keys: HirExpr::Literal(instances_val),
                    result_target: results_ref_id.map(|_| HirPlace::Ident {
                        name: res_slot.clone(),
                        inline_decl: true,
                        is_final: false,
                    }),
                    link_target: links_ref_id.map(|_| HirPlace::Ident {
                        name: link_slot.clone(),
                        inline_decl: true,
                        is_final: false,
                    }),
                }],
                failed_target: Some(HirPlace::Ident {
                    name: fail_slot.clone(),
                    inline_decl: true,
                    is_final: false,
                }),
                reported_target: Some(HirPlace::Ident {
                    name: rep_slot.clone(),
                    inline_decl: true,
                    is_final: false,
                }),
            };

            self.exec_eml_read_inner(&bdef, &synth_eml, is_privileged, loc)?;

            if let Some(ref_id) = results_ref_id
                && let Some(rval) = self
                    .frames
                    .last_mut()
                    .and_then(|f| f.remove_local(&res_slot))
            {
                self.write_data_ref(ref_id, rval, loc)?;
            }
            if let Some(ref_id) = links_ref_id
                && let Some(lval) = self
                    .frames
                    .last_mut()
                    .and_then(|f| f.remove_local(&link_slot))
            {
                self.write_data_ref(ref_id, lval, loc)?;
            }
            if let Some(fv) = self
                .frames
                .last_mut()
                .and_then(|f| f.remove_local(&fail_slot))
            {
                if response_struct_has_entries(&fv) {
                    any_failed = true;
                }
                last_failed = Some(fv);
            }
            if let Some(rv) = self
                .frames
                .last_mut()
                .and_then(|f| f.remove_local(&rep_slot))
            {
                last_reported = Some(rv);
            }
        }

        if let (Some(fp), Some(fv)) = (&eml.failed_target, last_failed) {
            self.write_place(fp, AssignOp::Assign, fv, loc)?;
        }
        if let (Some(rp), Some(rv)) = (&eml.reported_target, last_reported) {
            self.write_place(rp, AssignOp::Assign, rv, loc)?;
        }
        self.sy.subrc = if any_failed { 4 } else { 0 };
        Ok(())
    }

    fn exec_eml_read_inner(
        &mut self,
        bdef: &RapBdef,
        eml: &HirEmlRead,
        is_privileged: bool,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        if bdef.with_draft {
            for eb in &bdef.entities {
                self.hydrate_drafts_from_db(eb);
            }
        }

        let mut failed =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.failed_response_type)));
        let mut reported =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.reported_response_type)));

        for rd in &eml.reads {
            let resolved_ent = if let Some(eexpr) = &rd.entity_expr {
                self.eval_expr(eexpr, None, loc)?
                    .to_abap_string()
                    .trim()
                    .to_ascii_uppercase()
            } else {
                rd.entity.clone()
            };
            let Some(proj_eb) = bdef.find_entity(&resolved_ent).cloned() else {
                continue;
            };
            let eb = self.resolve_handler_eb(&proj_eb);

            // RAP Function execution (`READ ENTITIES ... ENTITY <ent> EXECUTE <func> FROM <itab> RESULT <res>`)
            if let Some(func_name) = &rd.execute_function {
                let func_up = func_name.to_ascii_uppercase();
                let buf_key = eb.entity_name.clone();
                let expected_tab = self
                    .program
                    .global_types
                    .get(&format!(
                        "RAP::TABLE_FOR_FUNCTION_IMPORT::{}~{func_up}",
                        eb.entity_name
                    ))
                    .or_else(|| {
                        self.program.global_types.get(&format!(
                            "RAP::TABLE_FOR_FUNCTION_IMPORT::{}~{func_up}",
                            eb.alias
                        ))
                    })
                    .cloned()
                    .unwrap_or_else(|| std_tab_ty(&eb.derived.key_row));
                let keys_val = self.eval_expr(&rd.keys, Some(&expected_tab), loc)?;
                if bdef.is_interface
                    && !eml.in_local_mode
                    && proj_eb.find_function(&func_up).is_none()
                {
                    for krow in extract_input_rows(&keys_val) {
                        let kps = extract_keys_from_input(&krow, &eb);
                        let is_d = bdef.with_draft && extract_is_draft(&krow);
                        append_failed_entry(&mut failed, &proj_eb, "", &kps, is_d, "DISABLED");
                    }
                    continue;
                }
                let norm_keys = self.normalize_action_keys_table(
                    &keys_val,
                    &eb,
                    &buf_key,
                    &expected_tab,
                    bdef.with_draft,
                );
                let func_res = self.invoke_rap_function_handler(
                    bdef,
                    &eb,
                    &func_up,
                    norm_keys,
                    &mut failed,
                    &mut reported,
                    loc,
                )?;
                if let Some(rt) = &rd.result_target {
                    self.write_place(rt, AssignOp::Assign, func_res, loc)?;
                }
                continue;
            }

            if let Some(assoc_raw) = &rd.by_assoc {
                if eb.is_unmanaged || bdef.is_unmanaged {
                    self.exec_unmanaged_read_by_assoc(
                        bdef,
                        &eb,
                        assoc_raw,
                        rd,
                        &mut failed,
                        &mut reported,
                        loc,
                    )?;
                } else {
                    self.exec_eml_read_by_assoc(
                        bdef,
                        &proj_eb,
                        &eb,
                        assoc_raw,
                        rd,
                        eml.in_local_mode,
                        is_privileged,
                        &mut failed,
                        loc,
                    )?;
                }
                continue;
            }

            let expected_keys_ty = std_tab_ty(&eb.derived.key_row);
            let keys_val = self.eval_expr(&rd.keys, Some(&expected_keys_ty), loc)?;
            let req_rows = extract_input_rows(&keys_val);

            // Unmanaged RAP READ dispatch directly to `FOR READ` handler
            if eb.is_unmanaged || bdef.is_unmanaged {
                let norm_keys = build_normalized_keys_table(&req_rows, &eb, bdef.with_draft);
                let out_res = self.invoke_unmanaged_read_handler(
                    &eb,
                    norm_keys,
                    &mut failed,
                    &mut reported,
                    loc,
                )?;
                if let Some(rt) = &rd.result_target {
                    self.write_place(rt, AssignOp::Assign, out_res, loc)?;
                }
                continue;
            }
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
            let hide_suppressed = !eml.in_local_mode && !eb.suppressed_fields.is_empty();

            for k_in in req_rows {
                let is_draft = bdef.with_draft && extract_is_draft(&k_in);
                let key_pairs = extract_keys_from_input(&k_in, &eb);

                if is_draft {
                    let buf_key = eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name);
                    let is_discarded = self.rap_buffer.entities.get(buf_key).is_some_and(|b| {
                        b.discarded_draft_keys
                            .iter()
                            .any(|dk| keys_eq(dk, &key_pairs))
                    });
                    // Per ABAP 2611 `WITH CHANGES` spec: discarded drafts return in `FAILED` (not `RESULT`)!
                    if is_discarded {
                        append_failed_entry(&mut failed, &eb, "", &key_pairs, true, "NOT_FOUND");
                        continue;
                    }
                    let d_found = self.rap_buffer.entities.get(buf_key).and_then(|b| {
                        b.drafts
                            .iter()
                            .find(|d| keys_eq(&d.key_pairs, &key_pairs))
                            .map(|d| (d.cds_row.clone(), d.changed_fields.clone()))
                    });
                    if let Some((d_cds_row, d_changed_fields)) = d_found {
                        if !self.is_rap_entity_row_dcl_authorized(
                            &proj_eb,
                            &d_cds_row,
                            eml.in_local_mode,
                            is_privileged,
                        ) {
                            append_failed_entry(
                                &mut failed,
                                &eb,
                                "",
                                &key_pairs,
                                true,
                                "UNAUTHORIZED",
                            );
                            continue;
                        }
                        if with_changes {
                            let chg_code =
                                if tx_rows.iter().any(|r| row_matches_keys(r, &key_pairs)) {
                                    "U"
                                } else {
                                    "C"
                                };
                            let chg_row = build_read_changes_struct(
                                &eb,
                                Some(&d_cds_row),
                                &key_pairs,
                                true,
                                chg_code,
                                &d_changed_fields,
                                rd.fields.as_deref(),
                            );
                            out_itab.rows.push(AbapValue::Struct(Box::new(chg_row)));
                        } else {
                            let mut res_row = build_read_result_struct(
                                &eb,
                                &d_cds_row,
                                true,
                                rd.fields.as_deref(),
                            );
                            if hide_suppressed {
                                clear_suppressed_fields(&mut res_row, &eb.suppressed_fields);
                            }
                            out_itab.rows.push(AbapValue::Struct(Box::new(res_row)));
                        }
                    } else {
                        append_failed_entry(&mut failed, &eb, "", &key_pairs, true, "NOT_FOUND");
                    }
                    continue;
                }

                if with_changes {
                    let is_deleted = self
                        .rap_buffer
                        .entities
                        .get(&eb.entity_name)
                        .is_some_and(|b| b.deleted_keys.iter().any(|dk| keys_eq(dk, &key_pairs)));
                    // 1. Deleted instances in RAP transaction appear in RESULT with `%tky` and `%chg = 'D'`!
                    if is_deleted {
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
                    let cr_found = self.rap_buffer.entities.get(&eb.entity_name).and_then(|b| {
                        b.created
                            .iter()
                            .find(|c| keys_eq(&c.key_pairs, &key_pairs))
                            .map(|c| (c.cds_row.clone(), c.changed_fields.clone()))
                    });
                    if let Some((cr_row, cr_changed)) = cr_found {
                        if !self.is_rap_entity_row_dcl_authorized(
                            &proj_eb,
                            &cr_row,
                            eml.in_local_mode,
                            is_privileged,
                        ) {
                            append_failed_entry(
                                &mut failed,
                                &eb,
                                "",
                                &key_pairs,
                                false,
                                "UNAUTHORIZED",
                            );
                            continue;
                        }
                        let chg_row = build_read_changes_struct(
                            &eb,
                            Some(&cr_row),
                            &key_pairs,
                            false,
                            "C",
                            &cr_changed,
                            rd.fields.as_deref(),
                        );
                        out_itab.rows.push(AbapValue::Struct(Box::new(chg_row)));
                        continue;
                    }
                    // 3. Updated in RAP transaction -> `%chg = 'U'` + `%control`
                    let up_found = self.rap_buffer.entities.get(&eb.entity_name).and_then(|b| {
                        b.updated
                            .iter()
                            .find(|u| keys_eq(&u.key_pairs, &key_pairs))
                            .map(|u| (u.cds_row.clone(), u.changed_fields.clone()))
                    });
                    if let Some((up_row, up_changed)) = up_found {
                        if !self.is_rap_entity_row_dcl_authorized(
                            &proj_eb,
                            &up_row,
                            eml.in_local_mode,
                            is_privileged,
                        ) {
                            append_failed_entry(
                                &mut failed,
                                &eb,
                                "",
                                &key_pairs,
                                false,
                                "UNAUTHORIZED",
                            );
                            continue;
                        }
                        let chg_row = build_read_changes_struct(
                            &eb,
                            Some(&up_row),
                            &key_pairs,
                            false,
                            "U",
                            &up_changed,
                            rd.fields.as_deref(),
                        );
                        out_itab.rows.push(AbapValue::Struct(Box::new(chg_row)));
                        continue;
                    }
                    // 4. Unmodified persisted instance -> `%chg = ''`, `%control` initial
                    if let Some(found) = tx_rows.iter().find(|r| row_matches_keys(r, &key_pairs)) {
                        if !self.is_rap_entity_row_dcl_authorized(
                            &proj_eb,
                            found,
                            eml.in_local_mode,
                            is_privileged,
                        ) {
                            append_failed_entry(
                                &mut failed,
                                &eb,
                                "",
                                &key_pairs,
                                false,
                                "UNAUTHORIZED",
                            );
                            continue;
                        }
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
                    if !self.is_rap_entity_row_dcl_authorized(
                        &proj_eb,
                        found,
                        eml.in_local_mode,
                        is_privileged,
                    ) {
                        append_failed_entry(
                            &mut failed,
                            &eb,
                            "",
                            &key_pairs,
                            false,
                            "UNAUTHORIZED",
                        );
                        continue;
                    }
                    let mut res_row =
                        build_read_result_struct(&eb, found, false, rd.fields.as_deref());
                    if hide_suppressed {
                        clear_suppressed_fields(&mut res_row, &eb.suppressed_fields);
                    }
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

    #[allow(clippy::too_many_arguments)]
    fn exec_eml_read_by_assoc(
        &mut self,
        bdef: &RapBdef,
        _proj_parent: &RapEntityBehavior,
        parent_eb: &RapEntityBehavior,
        assoc_raw: &str,
        rd: &abap_cloud_hir::EmlReadOp,
        in_local_mode: bool,
        is_privileged: bool,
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
        let hide_suppressed = !in_local_mode && !target_eb.suppressed_fields.is_empty();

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
                    if !self.is_rap_entity_row_dcl_authorized(
                        &target_eb,
                        t_row,
                        in_local_mode,
                        is_privileged,
                    ) {
                        continue;
                    }
                    let target_keys = extract_keys_from_struct(t_row, &target_eb);
                    let mut res_row =
                        build_read_result_struct(&target_eb, t_row, is_draft, rd.fields.as_deref());
                    if hide_suppressed {
                        clear_suppressed_fields(&mut res_row, &target_eb.suppressed_fields);
                    }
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
                            pid: String::new(),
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
                                pid: String::new(),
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
                .filter(|b| !b.is_projection && !b.is_interface)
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

        // Pre-instantiate one saver object per BDEF (if a `CL_ABAP_BEHAVIOR_SAVER` subclass exists)
        let mut saver_objs: Vec<Option<(String, HeapId)>> = Vec::with_capacity(bdefs.len());
        for bdef in &bdefs {
            if let Some(scls) = self.find_saver_class_for_bdef(bdef) {
                let sid = self.instantiate_object(&scls, &[], loc)?;
                saver_objs.push(Some((scls, sid)));
            } else {
                saver_objs.push(None);
            }
        }

        // 1. Save Sequence Phase 1: `finalize`, `ON SAVE` determinations & validations, `check_before_save`!
        for (b_idx, bdef) in bdefs.iter().enumerate() {
            if let Some((scls, sid)) = &saver_objs[b_idx]
                && self.saver_has_method(scls, "FINALIZE")
            {
                self.invoke_saver_method(
                    *sid,
                    scls,
                    "FINALIZE",
                    Vec::new(),
                    None,
                    &mut failed,
                    &mut reported,
                    loc,
                )?;
            }
            for eb in &bdef.entities {
                let target_ent = eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name);
                let (created_keys, updated_with_fields, deleted_keys) =
                    self.collect_buffer_touched_breakdown(target_ent);
                if created_keys.is_empty()
                    && updated_with_fields.is_empty()
                    && deleted_keys.is_empty()
                {
                    continue;
                }
                for det in &eb.determinations {
                    if !det.on_save {
                        continue;
                    }
                    let instances = filter_triggered_instances(
                        det.on_create,
                        det.on_update,
                        det.on_delete,
                        &det.trigger_fields,
                        &created_keys,
                        &updated_with_fields,
                        &deleted_keys,
                    );
                    if !instances.is_empty() {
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
                    let instances = filter_triggered_instances(
                        val.on_create,
                        val.on_update,
                        val.on_delete,
                        &val.trigger_fields,
                        &created_keys,
                        &updated_with_fields,
                        &deleted_keys,
                    );
                    if !instances.is_empty() {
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
            if let Some((scls, sid)) = &saver_objs[b_idx]
                && self.saver_has_method(scls, "CHECK_BEFORE_SAVE")
            {
                self.invoke_saver_method(
                    *sid,
                    scls,
                    "CHECK_BEFORE_SAVE",
                    Vec::new(),
                    None,
                    &mut failed,
                    &mut reported,
                    loc,
                )?;
            }
        }

        ensure_failed_default_cause(&mut failed);
        normalize_reported_state_messages(&mut reported);

        let has_failures = response_struct_has_entries(&failed);

        if has_failures {
            // Save Phase 1 failed (`FINALIZE`, on-save validations, or `CHECK_BEFORE_SAVE`) ->
            // invoke `CLEANUP_FINALIZE` on each saver class that defines it!
            for saver_opt in &saver_objs {
                if let Some((scls, sid)) = saver_opt
                    && self.saver_has_method(scls, "CLEANUP_FINALIZE")
                {
                    self.invoke_saver_method(
                        *sid,
                        scls,
                        "CLEANUP_FINALIZE",
                        Vec::new(),
                        None,
                        &mut failed,
                        &mut reported,
                        loc,
                    )?;
                }
            }
            if let Some(fp) = &eml.failed_target {
                self.write_place(fp, AssignOp::Assign, failed, loc)?;
            }
            if let Some(rp) = &eml.reported_target {
                self.write_place(rp, AssignOp::Assign, reported, loc)?;
            }
            // Save aborted by validation failure (`sy-subrc = 4`); persistent table & events untouched!
            self.sy.subrc = 4;
            return Ok(());
        }

        if eml.simulation {
            for saver_opt in &saver_objs {
                if let Some((scls, sid)) = saver_opt
                    && self.saver_has_method(scls, "CLEANUP_FINALIZE")
                {
                    self.invoke_saver_method(
                        *sid,
                        scls,
                        "CLEANUP_FINALIZE",
                        Vec::new(),
                        None,
                        &mut failed,
                        &mut reported,
                        loc,
                    )?;
                }
            }
            if let Some(fp) = &eml.failed_target {
                self.write_place(fp, AssignOp::Assign, failed, loc)?;
            }
            if let Some(rp) = &eml.reported_target {
                self.write_place(rp, AssignOp::Assign, reported, loc)?;
            }
            self.sy.subrc = 0;
            return Ok(());
        }

        // 2. Save Sequence Phase 2: Late Numbering (`adjust_numbers`) BEFORE persisting to DB!
        for (b_idx, bdef) in bdefs.iter().enumerate() {
            let has_late_num = bdef.entities.iter().any(|e| e.late_numbering);
            if let Some((scls, sid)) = &saver_objs[b_idx]
                && (has_late_num || self.saver_has_method(scls, "ADJUST_NUMBERS"))
                && self.saver_has_method(scls, "ADJUST_NUMBERS")
            {
                let mut adj_mapped = self.build_late_numbering_mapped(bdef);
                self.invoke_saver_method(
                    *sid,
                    scls,
                    "ADJUST_NUMBERS",
                    Vec::new(),
                    Some(&mut adj_mapped),
                    &mut failed,
                    &mut reported,
                    loc,
                )?;
                self.apply_late_numbering_mapped(bdef, &adj_mapped);
            }
        }

        // 3. Save Sequence Phase 3: Persistence, Additional/Unmanaged Save (`save_modified`),
        //    Unmanaged RAP (`save`), and `cleanup`!
        for (b_idx, bdef) in bdefs.iter().enumerate() {
            let has_save_mod = saver_objs[b_idx]
                .as_ref()
                .is_some_and(|(scls, _)| self.saver_has_method(scls, "SAVE_MODIFIED"));
            let want_save_mod =
                (bdef.with_additional_save || bdef.with_unmanaged_save || has_save_mod)
                    && has_save_mod;

            let deltas = if want_save_mod {
                Some(self.build_save_modified_deltas(bdef))
            } else {
                None
            };

            for eb in &bdef.entities {
                if !eb.is_unmanaged && !eb.with_unmanaged_save {
                    self.flush_entity_buffer_to_db(eb);
                } else if eb.with_unmanaged_save {
                    self.drain_entity_active_buffer(eb);
                }
            }

            if let Some((scls, sid)) = &saver_objs[b_idx] {
                if let Some((create_d, update_d, delete_d)) = deltas {
                    let extra = vec![
                        HirCallArg {
                            name: Some("CREATE".into()),
                            expr: HirExpr::Literal(create_d),
                            target_place: None,
                        },
                        HirCallArg {
                            name: Some("UPDATE".into()),
                            expr: HirExpr::Literal(update_d),
                            target_place: None,
                        },
                        HirCallArg {
                            name: Some("DELETE".into()),
                            expr: HirExpr::Literal(delete_d),
                            target_place: None,
                        },
                    ];
                    self.invoke_saver_method(
                        *sid,
                        scls,
                        "SAVE_MODIFIED",
                        extra,
                        None,
                        &mut failed,
                        &mut reported,
                        loc,
                    )?;
                }
                if (bdef.is_unmanaged || self.saver_has_method(scls, "SAVE"))
                    && self.saver_has_method(scls, "SAVE")
                {
                    self.invoke_saver_method(
                        *sid,
                        scls,
                        "SAVE",
                        Vec::new(),
                        None,
                        &mut failed,
                        &mut reported,
                        loc,
                    )?;
                }
                if self.saver_has_method(scls, "CLEANUP") {
                    self.invoke_saver_method(
                        *sid,
                        scls,
                        "CLEANUP",
                        Vec::new(),
                        None,
                        &mut failed,
                        &mut reported,
                        loc,
                    )?;
                }
            }
        }

        // 4. Flush pending RAP business events into committed `self.rap_events`, notify listeners,
        //    and dispatch workspace `CL_ABAP_BEHV_EVENT_HANDLER` (`FOR ENTITY EVENT`) handlers!
        let mut newly_committed: Vec<RapRaisedEvent> = Vec::new();
        for mut ev in self.rap_pending_events.drain(..) {
            ev.committed = true;
            for listener in &mut self.rap_event_listeners {
                listener(&ev);
            }
            self.rap_buffer.committed_events.push(ev.clone());
            self.rap_events.push(ev.clone());
            newly_committed.push(ev);
        }
        if !newly_committed.is_empty() {
            self.dispatch_rap_entity_event_handlers(&newly_committed, loc)?;
        }
        self.rap_buffer.locked_keys.clear();
        self.rap_buffer.draft_db_snapshots.clear();
        self.rap_buffer.handler_instances.clear();

        ensure_failed_default_cause(&mut failed);
        normalize_reported_state_messages(&mut reported);
        let post_save_failed = response_struct_has_entries(&failed);

        if let Some(fp) = &eml.failed_target {
            self.write_place(fp, AssignOp::Assign, failed, loc)?;
        }
        if let Some(rp) = &eml.reported_target {
            self.write_place(rp, AssignOp::Assign, reported, loc)?;
        }

        self.sy.subrc = if post_save_failed { 4 } else { 0 };
        Ok(())
    }

    pub(crate) fn exec_eml_rollback(&mut self) {
        // Restore pre-LUW snapshots of any `draft_table` rows mutated in `self.db` during this LUW!
        let snapshots = std::mem::take(&mut self.rap_buffer.draft_db_snapshots);
        for (dtab_name, orig_rows) in snapshots {
            if let Some(store) = self.db.get_table_mut(&dtab_name) {
                store.rows = orig_rows;
            }
        }
        self.rap_buffer.clear();
        self.rap_pending_events.clear();
        self.sy.subrc = 0;
    }

    pub(crate) fn exec_raise_entity_event(
        &mut self,
        entity: &str,
        event: &str,
        from_expr: &HirExpr,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let ent_up = entity.to_ascii_uppercase();
        let ev_up = event.to_ascii_uppercase();
        let expected_ty = self
            .program
            .global_types
            .get(&format!("RAP::TABLE_FOR_EVENT::{ent_up}~{ev_up}"))
            .cloned();
        let val = self.eval_expr(from_expr, expected_ty.as_ref(), loc)?;
        let payloads: Vec<serde_json::Value> = extract_input_rows(&val)
            .iter()
            .map(|r| abap_to_json_value(r, "N", false))
            .collect();
        self.rap_pending_events.push(RapRaisedEvent {
            entity: ent_up,
            event: ev_up,
            payloads,
            committed: false,
        });
        Ok(())
    }

    pub(crate) fn exec_eml_set_locks(
        &mut self,
        eml: &HirEmlSetLocks,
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
        let mut reported =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.reported_response_type)));

        for lk in &eml.locks {
            let resolved_ent = if let Some(eexpr) = &lk.entity_expr {
                self.eval_expr(eexpr, None, loc)?
                    .to_abap_string()
                    .trim()
                    .to_ascii_uppercase()
            } else {
                lk.entity.clone()
            };
            let Some(proj_eb) = bdef.find_entity(&resolved_ent).cloned() else {
                continue;
            };
            let eb = self.resolve_handler_eb(&proj_eb);
            let expected_ty = std_tab_ty(&eb.derived.key_row);
            let keys_val = self.eval_expr(&lk.keys, Some(&expected_ty), loc)?;
            let incoming = extract_input_rows(&keys_val);

            if self.find_lock_handler(&eb.alias, &eb.entity_name).is_some() {
                let norm_keys = build_normalized_keys_table(&incoming, &eb, bdef.with_draft);
                self.invoke_lock_handler(
                    &eb.alias,
                    &eb.entity_name,
                    norm_keys,
                    &mut failed,
                    &mut reported,
                    loc,
                )?;
            } else {
                for k_in in incoming {
                    let is_draft = bdef.with_draft && extract_is_draft(&k_in);
                    let key_pairs = extract_keys_from_input(&k_in, &eb);
                    if !self.entity_instance_exists(&eb, &key_pairs, is_draft, loc)? {
                        append_failed_entry(
                            &mut failed,
                            &eb,
                            "",
                            &key_pairs,
                            is_draft,
                            "NOT_FOUND",
                        );
                    } else if self.has_external_lock_conflict(&bdef, &eb, &key_pairs) {
                        append_failed_entry(&mut failed, &eb, "", &key_pairs, is_draft, "LOCKED");
                    } else {
                        let (lock_ent, lock_keys) =
                            self.resolve_lock_target(&bdef, &eb, &key_pairs);
                        let locks = self.rap_buffer.locked_keys.entry(lock_ent).or_default();
                        if !locks.iter().any(|ex| keys_eq(ex, &lock_keys)) {
                            locks.push(lock_keys);
                        }
                    }
                }
            }
        }

        ensure_failed_default_cause(&mut failed);
        normalize_reported_state_messages(&mut reported);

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

    pub(crate) fn exec_eml_get_permissions(
        &mut self,
        eml: &HirEmlGetPermissions,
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
        let mut reported =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.reported_response_type)));

        let bypass_auth = eml.in_local_mode
            || eml.privileged
            || self.rap_buffer.privileged_depth > 0
            || (eml.forwarding_privileged && self.rap_buffer.privileged_depth > 0);

        for op in &eml.operations {
            let resolved_ent = if let Some(eexpr) = &op.entity_expr {
                self.eval_expr(eexpr, None, loc)?
                    .to_abap_string()
                    .trim()
                    .to_ascii_uppercase()
            } else {
                op.entity.clone()
            };
            let Some(proj_eb) = bdef.find_entity(&resolved_ent).cloned() else {
                continue;
            };
            let eb = self.resolve_handler_eb(&proj_eb);
            let req_ty = AbapType::Struct(Rc::clone(&eb.derived.requested_features_struct));
            let req_val = self.eval_expr(&op.request, Some(&req_ty), loc)?;

            let mut res_struct = initial_struct_value(&eb.derived.permissions_result_struct);

            // 1. Global Permissions (static BDEF capabilities + `get_global_features` + `get_global_authorizations`)
            let static_perm_eb = if bdef.is_interface { &proj_eb } else { &eb };
            let mut global_struct = build_static_permissions_global(static_perm_eb);
            if eml.scope != EmlPermissionsScope::OnlyInstance
                && eml.aspect != EmlPermissionsAspect::Authorization
                && let Some(g_feat) = self.invoke_global_features_handler(
                    &bdef,
                    &eb,
                    req_val.clone(),
                    &mut failed,
                    &mut reported,
                    loc,
                )?
            {
                merge_permissions_flags_struct(&mut global_struct, &g_feat);
            }
            if eml.scope != EmlPermissionsScope::OnlyInstance
                && eml.aspect != EmlPermissionsAspect::Features
                && !bypass_auth
                && let Some(g_auth) = self.invoke_global_auth_handler(
                    &bdef,
                    &eb,
                    req_val.clone(),
                    &mut failed,
                    &mut reported,
                    loc,
                )?
            {
                merge_permissions_flags_struct(&mut global_struct, &g_auth);
            }

            // Mirror `GLOBAL` & `%GLOBAL` onto top-level `%CREATE`/`%UPDATE`/`%DELETE`/`%ACTION`/`%FIELD`/`%ASSOC`
            if let Some(gslot) = res_struct.get_mut("GLOBAL") {
                *gslot = AbapValue::Struct(Box::new(global_struct.clone()));
            }
            if let Some(gslot) = res_struct.get_mut("%GLOBAL") {
                *gslot = AbapValue::Struct(Box::new(global_struct.clone()));
            }
            for fname in [
                "%CREATE", "%UPDATE", "%DELETE", "%ACTION", "%FIELD", "%ASSOC",
            ] {
                if let (Some(v), Some(slot)) = (global_struct.get(fname), res_struct.get_mut(fname))
                {
                    *slot = v.clone();
                }
            }

            // 2. Instance Permissions (static BDEF defaults + `get_instance_features` + `get_instance_authorizations`)
            if eml.scope != EmlPermissionsScope::OnlyGlobal
                && let Some(keys_expr) = &op.keys
            {
                let expected_keys_ty = std_tab_ty(&eb.derived.key_row);
                let keys_val = self.eval_expr(keys_expr, Some(&expected_keys_ty), loc)?;
                let req_rows = extract_input_rows(&keys_val);
                let instances: Vec<TouchedInstance> = req_rows
                    .iter()
                    .map(|r| {
                        (
                            extract_keys_from_input(r, &eb),
                            bdef.with_draft && extract_is_draft(r),
                        )
                    })
                    .collect();

                let mut inst_rows: Vec<StructValue> = instances
                    .iter()
                    .map(|(kps, is_d)| {
                        let mut irow = initial_struct_value(&eb.derived.instance_features_row);
                        populate_tky_and_keys(&mut irow, &eb, kps, *is_d);
                        merge_permissions_flags_into_instance_row(&mut irow, &global_struct);
                        irow
                    })
                    .collect();

                if eml.aspect != EmlPermissionsAspect::Authorization
                    && let Some(feat_res) = self.invoke_instance_features_raw(
                        &bdef,
                        &eb,
                        &instances,
                        req_val.clone(),
                        &mut failed,
                        &mut reported,
                        loc,
                    )?
                {
                    apply_instance_result_table(
                        &mut inst_rows,
                        &instances,
                        &feat_res,
                        &eb,
                        bdef.with_draft,
                    );
                }

                if eml.aspect != EmlPermissionsAspect::Features
                    && !bypass_auth
                    && let Some(auth_res) = self.invoke_instance_auth_raw(
                        &bdef,
                        &eb,
                        &instances,
                        req_val.clone(),
                        &mut failed,
                        &mut reported,
                        loc,
                    )?
                {
                    apply_instance_result_table(
                        &mut inst_rows,
                        &instances,
                        &auth_res,
                        &eb,
                        bdef.with_draft,
                    );
                }

                let inst_tt = Rc::new(TableType {
                    kind: TableKind::Standard,
                    row_type: AbapType::Struct(Rc::clone(&eb.derived.instance_features_row)),
                    key_fields: Vec::new(),
                    unique: false,
                    secondary_keys: Vec::new(),
                });
                let mut inst_itab = ItabData::new(inst_tt);
                for ir in inst_rows {
                    inst_itab.rows.push(AbapValue::Struct(Box::new(ir)));
                }
                if let Some(islot) = res_struct.get_mut("INSTANCES") {
                    *islot = AbapValue::Table(Rc::new(inst_itab));
                }

                // 3. Invoke `default function` for any requested action declaring `{ default function <Name>; }`!
                for act in &eb.actions {
                    if let Some(df_name) = &act.default_function
                        && is_action_requested_in_permissions(&req_val, &act.name)
                    {
                        let def_keys = build_keys_table_from_instances(&eb, &instances);
                        let _ = self.invoke_rap_function_handler(
                            &bdef,
                            &eb,
                            df_name,
                            def_keys,
                            &mut failed,
                            &mut reported,
                            loc,
                        )?;
                    }
                }
            } else {
                // Global-only `GET PERMISSIONS`: invoke `default function` for requested static/global actions
                for act in &eb.actions {
                    if let Some(df_name) = &act.default_function
                        && is_action_requested_in_permissions(&req_val, &act.name)
                    {
                        let empty_keys = AbapValue::initial_for(&std_tab_ty(&eb.derived.key_row));
                        let _ = self.invoke_rap_function_handler(
                            &bdef,
                            &eb,
                            df_name,
                            empty_keys,
                            &mut failed,
                            &mut reported,
                            loc,
                        )?;
                    }
                }
            }

            if let Some(rt) = &op.result_target {
                self.write_place(
                    rt,
                    AssignOp::Assign,
                    AbapValue::Struct(Box::new(res_struct)),
                    loc,
                )?;
            }
        }

        ensure_failed_default_cause(&mut failed);
        normalize_reported_state_messages(&mut reported);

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
            privileged_access: true,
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
        let res_ty = self
            .program
            .global_types
            .get(&format!(
                "RAP::TABLE_FOR_ACTION_RESULT::{}~{act_up}",
                eb.entity_name
            ))
            .or_else(|| {
                self.program.global_types.get(&format!(
                    "RAP::TABLE_FOR_ACTION_RESULT::{}~{act_up}",
                    eb.alias
                ))
            })
            .cloned()
            .unwrap_or_else(|| std_tab_ty(&eb.derived.action_result_row));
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

    fn find_function_handler(
        &self,
        alias: &str,
        entity_name: &str,
        func_up: &str,
    ) -> Option<(String, String, Option<String>)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::Function { entity, function }) = &m.sig.rap_handler
                    && (entity == alias || entity == entity_name)
                    && function == func_up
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

    #[allow(clippy::too_many_arguments)]
    fn invoke_rap_function_handler(
        &mut self,
        _bdef: &RapBdef,
        eb: &RapEntityBehavior,
        func_up: &str,
        keys_table: AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let res_ty = self
            .program
            .global_types
            .get(&format!(
                "RAP::TABLE_FOR_FUNCTION_RESULT::{}~{func_up}",
                eb.entity_name
            ))
            .or_else(|| {
                self.program.global_types.get(&format!(
                    "RAP::TABLE_FOR_FUNCTION_RESULT::{}~{func_up}",
                    eb.alias
                ))
            })
            .cloned()
            .unwrap_or_else(|| std_tab_ty(&eb.derived.action_result_row));
        let mut result_val = AbapValue::initial_for(&res_ty);

        let Some((handler_cls, handler_method, res_param_name)) = self.find_function_handler(
            &eb.alias,
            eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name),
            func_up,
        ) else {
            return Ok(result_val);
        };

        let inst_id = self.get_or_create_handler_instance(&handler_cls, loc)?;
        let imp_name = self.first_importing_name(&handler_cls, &handler_method);

        let tmp_prefix = format!("__RAP_FN_{}", self.frames.len());
        let res_slot = format!("{tmp_prefix}_RES");
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");
        {
            let frame = self.frames.last_mut().unwrap();
            frame.set_local(&res_slot, result_val.clone());
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
        }

        let mut call_args = vec![HirCallArg {
            name: Some(imp_name),
            expr: HirExpr::Literal(keys_table),
            target_place: None,
        }];
        if let Some(rp) = res_param_name {
            call_args.push(changing_arg(&rp, &res_slot));
        }
        call_args.push(changing_arg("FAILED", &fail_slot));
        call_args.push(changing_arg("REPORTED", &rep_slot));

        self.rap_buffer.reentrancy_depth += 1;
        let res = self.invoke_method(
            Some(inst_id),
            &handler_cls,
            &handler_cls,
            &handler_method,
            &call_args,
            loc,
        );
        self.rap_buffer.reentrancy_depth = self.rap_buffer.reentrancy_depth.saturating_sub(1);
        res?;

        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(v) = frame.remove_local(&res_slot) {
                result_val = v;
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

    fn find_global_features_handler(
        &self,
        alias: &str,
        entity_name: &str,
    ) -> Option<(String, String, Option<String>, Option<String>)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::GlobalFeatures { entity }) = &m.sig.rap_handler
                    && (entity == alias || entity == entity_name)
                {
                    let req_p = m
                        .sig
                        .params
                        .iter()
                        .find(|p| p.kind == abap_cloud_hir::ParamKind::Importing)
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

    fn invoke_global_features_handler(
        &mut self,
        _bdef: &RapBdef,
        eb: &RapEntityBehavior,
        req_val: AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<Option<AbapValue>, VmSignal> {
        let Some((handler_cls, handler_method, req_param, res_param)) =
            self.find_global_features_handler(&eb.alias, &eb.entity_name)
        else {
            return Ok(None);
        };
        let inst_id = self.get_or_create_handler_instance(&handler_cls, loc)?;
        let res_ty = AbapType::Struct(Rc::clone(&eb.derived.requested_features_struct));
        let mut res_val = AbapValue::initial_for(&res_ty);

        let tmp_prefix = format!("__RAP_GFEAT_{}", self.frames.len());
        let res_slot = format!("{tmp_prefix}_RES");
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");
        {
            let frame = self.frames.last_mut().unwrap();
            frame.set_local(&res_slot, res_val.clone());
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
        }
        let mut call_args = Vec::new();
        if let Some(rp) = req_param {
            call_args.push(HirCallArg {
                name: Some(rp),
                expr: HirExpr::Literal(req_val),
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
        invoke_res?;

        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(v) = frame.remove_local(&res_slot) {
                res_val = v;
            }
            if let Some(v) = frame.remove_local(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.remove_local(&rep_slot) {
                *reported = v;
            }
        }
        Ok(Some(res_val))
    }

    fn resolve_lock_target(
        &self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
        key_pairs: &[(String, AbapValue)],
    ) -> (String, KeyPairs) {
        let mut cur_eb = eb;
        let mut cur_keys: KeyPairs = key_pairs.to_vec();
        let mut visited: HashSet<String> = HashSet::new();
        while let Some(assoc_name) = &cur_eb.lock_dependent_by {
            if !visited.insert(cur_eb.entity_name.clone()) {
                break;
            }
            let Some(assoc_def) = cur_eb.find_assoc(assoc_name) else {
                break;
            };
            let Some(parent_eb) = bdef.find_entity(&assoc_def.target_entity) else {
                break;
            };
            let mut parent_keys: KeyPairs = Vec::new();
            for pk in &parent_eb.key_fields {
                let mapped_val = assoc_def
                    .join_keys
                    .iter()
                    .find(|(_, t)| t == pk)
                    .and_then(|(s, _)| cur_keys.iter().find(|(ck, _)| ck == s))
                    .or_else(|| cur_keys.iter().find(|(ck, _)| ck == pk))
                    .map(|(_, v)| v.clone());
                if let Some(v) = mapped_val {
                    parent_keys.push((pk.clone(), v));
                }
            }
            if parent_keys.is_empty() {
                break;
            }
            cur_eb = parent_eb;
            cur_keys = parent_keys;
        }
        (cur_eb.entity_name.clone(), cur_keys)
    }

    fn has_external_lock_conflict(
        &self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
        key_pairs: &[(String, AbapValue)],
    ) -> bool {
        if self.rap_buffer.external_locked_keys.is_empty() {
            return false;
        }
        let check = |ent_name: &str, kps: &[(String, AbapValue)]| -> bool {
            self.rap_buffer
                .external_locked_keys
                .get(ent_name)
                .is_some_and(|list| list.iter().any(|ex| keys_eq(ex, kps)))
        };
        if check(&eb.entity_name, key_pairs) || check(&eb.alias, key_pairs) {
            return true;
        }
        let (lock_ent, lock_keys) = self.resolve_lock_target(bdef, eb, key_pairs);
        lock_ent != eb.entity_name && check(&lock_ent, &lock_keys)
    }

    fn has_dcl_for_entity(&self, eb: &RapEntityBehavior) -> bool {
        self.resolve_dcl_entity_for_rap(eb).is_some()
    }

    fn is_rap_entity_privileged_only(&self, eb: &RapEntityBehavior) -> bool {
        let check_one = |name: &str| {
            self.program.cds_views.get(name).is_some_and(|cv| {
                cv.access_control_check == abap_cloud_hir::AccessControlCheck::PrivilegedOnly
            })
        };
        check_one(&eb.entity_name) || eb.base_entity_name.as_deref().is_some_and(check_one)
    }

    fn resolve_dcl_entity_for_rap(&self, eb: &RapEntityBehavior) -> Option<String> {
        let check_one = |name: &str| -> Option<String> {
            if self
                .program
                .cds_views
                .get(name)
                .is_some_and(|cv| cv.is_auth_not_required())
            {
                return None;
            }
            if self
                .program
                .dcl_roles
                .iter()
                .any(|r| r.target_entity == name)
            {
                Some(name.to_string())
            } else {
                None
            }
        };
        if let Some(d) = check_one(&eb.entity_name) {
            return Some(d);
        }
        if let Some(base) = &eb.base_entity_name {
            return check_one(base);
        }
        None
    }

    fn is_rap_entity_row_dcl_authorized(
        &mut self,
        eb: &RapEntityBehavior,
        row: &StructValue,
        in_local_mode: bool,
        is_privileged: bool,
    ) -> bool {
        if in_local_mode || is_privileged || self.rap_buffer.privileged_depth > 0 {
            return true;
        }
        if self.is_rap_entity_privileged_only(eb) {
            return false;
        }
        let Some(dcl_ent) = self.resolve_dcl_entity_for_rap(eb) else {
            return true;
        };
        self.is_row_authorized_by_dcl(&dcl_ent, row)
    }

    fn stamp_etag_field(
        &mut self,
        eb: &RapEntityBehavior,
        row: &mut StructValue,
        changed_fields: &mut HashSet<String>,
    ) {
        let Some(etag_field) = &eb.etag_master else {
            return;
        };
        self.rap_buffer.etag_counter += 1;
        let counter = self.rap_buffer.etag_counter;
        if let Some(slot) = row.get_mut(etag_field) {
            let target_ty = slot.abap_type();
            let stamped = make_etag_value(&target_ty, counter);
            *slot = stamped;
            changed_fields.insert(etag_field.clone());
        }
    }

    fn resolve_etag_master_entity(
        &self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
    ) -> Option<(RapEntityBehavior, Vec<RapAssocDef>)> {
        let mut cur = eb.clone();
        let mut chain = Vec::new();
        for _ in 0..4 {
            let assoc_name = cur.etag_dependent_by.as_deref()?;
            let assoc = cur.find_assoc(assoc_name)?.clone();
            let target = self.resolve_assoc_target_eb(bdef, &assoc)?;
            chain.push(assoc);
            if target.etag_master.is_some() {
                return Some((target, chain));
            }
            cur = target;
        }
        None
    }

    fn resolve_auth_master_entity(
        &self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
    ) -> Option<(RapEntityBehavior, Vec<RapAssocDef>)> {
        let mut cur = eb.clone();
        let mut chain = Vec::new();
        for _ in 0..4 {
            let assoc_name = cur.auth_dependent_by.as_deref()?;
            let assoc = cur.find_assoc(assoc_name)?.clone();
            let target = self.resolve_assoc_target_eb(bdef, &assoc)?;
            chain.push(assoc);
            if target.global_authorization
                || target.instance_authorization
                || target.auth_dependent_by.is_none()
            {
                return Some((target, chain));
            }
            cur = target;
        }
        None
    }

    fn map_keys_to_master(
        child_keys: &KeyPairs,
        master_eb: &RapEntityBehavior,
        assoc_chain: &[RapAssocDef],
    ) -> KeyPairs {
        let mut cur_keys = child_keys.clone();
        for assoc in assoc_chain {
            let mut next_keys = Vec::new();
            for (src_col, tgt_col) in &assoc.join_keys {
                if let Some((_, val)) = cur_keys.iter().find(|(k, _)| k == src_col) {
                    next_keys.push((tgt_col.clone(), val.clone()));
                }
            }
            if !next_keys.is_empty() {
                cur_keys = next_keys;
            }
        }
        let mut out = Vec::new();
        for mk in &master_eb.key_fields {
            if let Some((_, val)) = cur_keys
                .iter()
                .find(|(k, _)| k == mk)
                .or_else(|| child_keys.iter().find(|(k, _)| k == mk))
            {
                out.push((mk.clone(), val.clone()));
            }
        }
        out
    }

    fn is_dependent_etag_conflict(
        &mut self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
        child_keys: &KeyPairs,
        in_row: &AbapValue,
        is_draft: bool,
        loc: &SourceLoc,
    ) -> Result<bool, VmSignal> {
        if eb.etag_master.is_some() {
            return Ok(false);
        }
        let Some((master_eb, chain)) = self.resolve_etag_master_entity(bdef, eb) else {
            return Ok(false);
        };
        let master_keys = Self::map_keys_to_master(child_keys, &master_eb, &chain);
        if master_keys.is_empty() {
            return Ok(false);
        }
        let master_row = if is_draft {
            self.rap_buffer
                .entities
                .get(&master_eb.entity_name)
                .and_then(|b| {
                    b.drafts
                        .iter()
                        .find(|d| keys_eq(&d.key_pairs, &master_keys))
                        .map(|d| d.cds_row.clone())
                })
        } else {
            self.read_transactional_entity_rows(&master_eb, loc)?
                .into_iter()
                .find(|r| row_matches_keys(r, &master_keys))
        };
        let Some(mrow) = master_row else {
            return Ok(false);
        };
        Ok(is_etag_conflict(&master_eb, in_row, &mrow))
    }

    fn stamp_dependent_master_etag(
        &mut self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
        child_keys: &KeyPairs,
        is_draft: bool,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let Some((master_eb, chain)) = self.resolve_etag_master_entity(bdef, eb) else {
            return Ok(());
        };
        let master_keys = Self::map_keys_to_master(child_keys, &master_eb, &chain);
        if master_keys.is_empty() {
            return Ok(());
        }
        let master_buf_key = master_eb.entity_name.clone();
        if is_draft {
            let cur_draft = self.rap_buffer.entities.get(&master_buf_key).and_then(|b| {
                b.drafts
                    .iter()
                    .find(|d| keys_eq(&d.key_pairs, &master_keys))
                    .map(|d| d.cds_row.clone())
            });
            if let Some(mut mrow) = cur_draft {
                let mut chg = HashSet::new();
                self.stamp_etag_field(&master_eb, &mut mrow, &mut chg);
                let ent_buf = self
                    .rap_buffer
                    .entities
                    .entry(master_buf_key.clone())
                    .or_default();
                if let Some(slot) = ent_buf
                    .drafts
                    .iter_mut()
                    .find(|d| keys_eq(&d.key_pairs, &master_keys))
                {
                    slot.cds_row = mrow;
                    slot.changed_fields.extend(chg);
                }
                self.sync_draft_table_in_db(&master_eb, &master_buf_key);
            }
            return Ok(());
        }

        let current_rows = self.read_transactional_entity_rows(&master_eb, loc)?;
        let Some(mut mrow) = current_rows
            .into_iter()
            .find(|r| row_matches_keys(r, &master_keys))
        else {
            return Ok(());
        };
        let mut chg = HashSet::new();
        self.stamp_etag_field(&master_eb, &mut mrow, &mut chg);
        let ent_buf = self.rap_buffer.entities.entry(master_buf_key).or_default();
        if let Some(slot) = ent_buf
            .created
            .iter_mut()
            .find(|c| keys_eq(&c.key_pairs, &master_keys))
        {
            slot.cds_row = mrow;
            slot.changed_fields.extend(chg);
        } else if let Some(slot) = ent_buf
            .updated
            .iter_mut()
            .find(|u| keys_eq(&u.key_pairs, &master_keys))
        {
            slot.cds_row = mrow;
            slot.changed_fields.extend(chg);
        } else {
            ent_buf.updated.push(BufferedEntityInstance {
                cid: String::new(),
                pid: String::new(),
                key_pairs: master_keys,
                cds_row: mrow,
                changed_fields: chg,
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_action_default_function(
        &mut self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
        default_func_name: &str,
        keys_tab: AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let AbapValue::Table(rc_tab) = &keys_tab else {
            return Ok(keys_tab);
        };
        let needs_defaults = rc_tab
            .rows
            .iter()
            .any(|r| r.field("%PARAM").is_some_and(AbapValue::is_initial));
        if !needs_defaults {
            return Ok(keys_tab);
        }
        let def_res = self.invoke_rap_function_handler(
            bdef,
            eb,
            default_func_name,
            keys_tab.clone(),
            failed,
            reported,
            loc,
        )?;
        let AbapValue::Table(def_tab) = def_res else {
            return Ok(keys_tab);
        };
        if def_tab.rows.is_empty() {
            return Ok(keys_tab);
        }
        let mut updated_rows = rc_tab.rows.clone();
        for (idx, row) in updated_rows.iter_mut().enumerate() {
            if let AbapValue::Struct(sv) = row
                && let Some(pslot) = sv.get_mut("%PARAM")
                && pslot.is_initial()
                && let Some(drow) = def_tab.rows.get(idx).or_else(|| def_tab.rows.first())
            {
                let src = drow.field("%PARAM").unwrap_or(drow);
                let _ = pslot.move_corresponding_from(src, &[]);
            }
        }
        Ok(AbapValue::Table(Rc::new(ItabData::from_rows(
            Rc::clone(&rc_tab.ty),
            updated_rows,
        ))))
    }

    fn dispatch_rap_entity_event_handlers(
        &mut self,
        events: &[RapRaisedEvent],
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let mut handlers: Vec<(String, String, String, String, bool, Option<String>)> = Vec::new();
        for cname in &self.program.class_order {
            let Some(cls) = self.program.classes.get(cname) else {
                continue;
            };
            let is_event_handler_cls = self.is_subtype_of(cname, "CL_ABAP_BEHV_EVENT_HANDLER");
            for mname in &cls.method_order {
                let Some(m) = cls.methods.get(mname) else {
                    continue;
                };
                if let Some((entity, event)) = &m.sig.rap_event_handler
                    && (is_event_handler_cls || cls.superclass.is_none())
                {
                    let imp_param = m
                        .sig
                        .params
                        .iter()
                        .find(|p| p.kind == abap_cloud_hir::ParamKind::Importing)
                        .map(|p| p.name.clone());
                    handlers.push((
                        cname.clone(),
                        mname.clone(),
                        entity.clone(),
                        event.clone(),
                        m.sig.is_static,
                        imp_param,
                    ));
                }
            }
        }
        if handlers.is_empty() {
            return Ok(());
        }

        for ev in events {
            let ev_ent_up = ev.entity.to_ascii_uppercase();
            let ev_name_up = ev.event.to_ascii_uppercase();
            let mut matching_names = vec![ev_ent_up.clone()];
            if let Some(bdef) = self.find_bdef_for(Some(&ev_ent_up))
                && let Some(eb) = bdef.find_entity(&ev_ent_up)
            {
                if !matching_names.contains(&eb.entity_name) {
                    matching_names.push(eb.entity_name.clone());
                }
                if !matching_names.contains(&eb.alias) {
                    matching_names.push(eb.alias.clone());
                }
            }

            let payload_tab = build_rap_event_payload_table(&ev.payloads);
            for (hcls, hmeth, hent, hevt, is_static, imp_param) in &handlers {
                if !matching_names.iter().any(|n| n.eq_ignore_ascii_case(hent))
                    || !hevt.eq_ignore_ascii_case(&ev_name_up)
                {
                    continue;
                }
                self.ensure_class_initialized(hcls, loc)?;
                let me_id = if *is_static {
                    None
                } else {
                    Some(self.instantiate_object(hcls, &[], loc)?)
                };
                let mut call_args = Vec::new();
                if let Some(pname) = imp_param {
                    call_args.push(HirCallArg {
                        name: Some(pname.clone()),
                        expr: HirExpr::Literal(payload_tab.clone()),
                        target_place: None,
                    });
                }
                let _ = self.invoke_method(me_id, hcls, hcls, hmeth, &call_args, loc)?;
            }
        }
        Ok(())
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
                let db_col =
                    resolve_db_col_for_cds_field(&resolved, &sf.name, &store.schema.row_type);
                if let Some(sv) = db_row.get(&db_col).or_else(|| db_row.get(&sf.name))
                    && let Ok(c) = sv.convert_to(&sf.ty)
                {
                    *slot = c;
                }
            }
            let key_pairs = extract_keys_from_struct(&cds_row, &resolved);
            ent_buf.drafts.push(BufferedEntityInstance {
                cid: String::new(),
                pid: String::new(),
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
        // Snapshot original pre-LUW draft DB rows on first mutation so `ROLLBACK ENTITIES` can restore them!
        if !self.rap_buffer.draft_db_snapshots.contains_key(dtab_name)
            && let Some(orig_store) = self.db.get_table(dtab_name)
        {
            self.rap_buffer
                .draft_db_snapshots
                .insert(dtab_name.clone(), orig_store.rows.clone());
        }
        let Some(store) = self.db.get_table_mut(dtab_name) else {
            return;
        };
        let dst_st = Rc::clone(&store.schema.row_type);
        store.rows.clear();
        for dr in drafts {
            let mut row = initial_struct_value(&dst_st);
            for (sf, slot) in dst_st.fields.iter().zip(&mut row.fields) {
                let cds_col = resolve_cds_field_for_db_col(&resolved, &sf.name, &dr.ty);
                if let Some(sv) = dr.get(&cds_col).or_else(|| dr.get(&sf.name))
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

    #[allow(clippy::type_complexity)]
    fn collect_buffer_touched_breakdown(
        &self,
        entity_name: &str,
    ) -> (
        Vec<KeyPairs>,
        Vec<(KeyPairs, HashSet<String>)>,
        Vec<KeyPairs>,
    ) {
        let Some(ebuf) = self.rap_buffer.entities.get(entity_name) else {
            return (Vec::new(), Vec::new(), Vec::new());
        };
        let created: Vec<KeyPairs> = ebuf.created.iter().map(|c| c.key_pairs.clone()).collect();
        let updated: Vec<(KeyPairs, HashSet<String>)> = ebuf
            .updated
            .iter()
            .map(|u| (u.key_pairs.clone(), u.changed_fields.clone()))
            .collect();
        let deleted: Vec<KeyPairs> = ebuf.deleted_keys.clone();
        (created, updated, deleted)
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
                let cds_fname = resolve_cds_field_for_db_col(eb, &dbf.name, &cds_row.ty);
                if let Some(cval) = cds_row.get(&cds_fname)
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
                    let db_col = resolve_db_col_for_cds_field(eb, ck, &db_schema);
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
                    let db_col = resolve_db_col_for_cds_field(eb, cds_col, &db_schema);
                    if let (Some(src_v), Some(dst_slot)) =
                        (upd.cds_row.get(cds_col), slot.get_mut(&db_col))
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

    fn drain_entity_active_buffer(&mut self, eb: &RapEntityBehavior) {
        let buf_key = eb
            .base_entity_name
            .clone()
            .unwrap_or_else(|| eb.entity_name.clone());
        let Some(ent_buf) = self.rap_buffer.entities.get_mut(&buf_key) else {
            return;
        };
        ent_buf.deleted_keys.clear();
        ent_buf.updated.clear();
        ent_buf.created.clear();
        if ent_buf.drafts.is_empty() && ent_buf.discarded_draft_keys.is_empty() {
            self.rap_buffer.entities.remove(&buf_key);
        }
    }

    // ─── Unmanaged Handlers, Saver, Auth, Precheck & Permissions Dispatch ────

    fn get_or_create_handler_instance(
        &mut self,
        handler_cls: &str,
        loc: &SourceLoc,
    ) -> Result<HeapId, VmSignal> {
        if let Some(&id) = self.rap_buffer.handler_instances.get(handler_cls) {
            return Ok(id);
        }
        let id = self.instantiate_object(handler_cls, &[], loc)?;
        self.rap_buffer
            .handler_instances
            .insert(handler_cls.to_string(), id);
        Ok(id)
    }

    fn find_unmanaged_modify_handler(
        &self,
        alias: &str,
        entity_name: &str,
        kind: &UnmanagedModifyKind,
    ) -> Option<(String, String)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                let matched = match (&m.sig.rap_handler, kind) {
                    (Some(RapHandlerKind::Create { entity }), UnmanagedModifyKind::Create) => {
                        entity == alias || entity == entity_name
                    }
                    (Some(RapHandlerKind::Update { entity }), UnmanagedModifyKind::Update) => {
                        entity == alias || entity == entity_name
                    }
                    (Some(RapHandlerKind::Delete { entity }), UnmanagedModifyKind::Delete) => {
                        entity == alias || entity == entity_name
                    }
                    (
                        Some(RapHandlerKind::CreateByAssoc { entity, assoc }),
                        UnmanagedModifyKind::CreateByAssoc(want_assoc),
                    ) => {
                        (entity == alias || entity == entity_name)
                            && (assoc == want_assoc
                                || assoc.trim_start_matches('_')
                                    == want_assoc.trim_start_matches('_'))
                    }
                    _ => false,
                };
                if matched {
                    return Some((cname.clone(), mname.clone()));
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_unmanaged_modify_handler(
        &mut self,
        alias: &str,
        entity_name: &str,
        kind: UnmanagedModifyKind,
        input_table: AbapValue,
        mapped: &mut AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let Some((handler_cls, handler_method)) =
            self.find_unmanaged_modify_handler(alias, entity_name, &kind)
        else {
            return Ok(());
        };
        let inst_id = self.get_or_create_handler_instance(&handler_cls, loc)?;
        let imp_name = self.first_importing_name(&handler_cls, &handler_method);

        let tmp_prefix = format!("__RAP_UMOD_{}", self.frames.len());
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
                expr: HirExpr::Literal(input_table),
                target_place: None,
            },
            changing_arg("MAPPED", &map_slot),
            changing_arg("FAILED", &fail_slot),
            changing_arg("REPORTED", &rep_slot),
        ];
        self.rap_buffer.reentrancy_depth += 1;
        let res = self.invoke_method(
            Some(inst_id),
            &handler_cls,
            &handler_cls,
            &handler_method,
            &call_args,
            loc,
        );
        self.rap_buffer.reentrancy_depth = self.rap_buffer.reentrancy_depth.saturating_sub(1);
        res?;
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

    fn find_unmanaged_read_handler(
        &self,
        alias: &str,
        entity_name: &str,
    ) -> Option<(String, String, Option<String>)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::Read { entity }) = &m.sig.rap_handler
                    && (entity == alias || entity == entity_name)
                {
                    let res_p = m
                        .sig
                        .params
                        .iter()
                        .find(|p| {
                            p.kind == abap_cloud_hir::ParamKind::Changing
                                && !matches!(p.name.as_str(), "MAPPED" | "FAILED" | "REPORTED")
                        })
                        .map(|p| p.name.clone());
                    return Some((cname.clone(), mname.clone(), res_p));
                }
            }
        }
        None
    }

    fn invoke_unmanaged_read_handler(
        &mut self,
        eb: &RapEntityBehavior,
        keys_table: AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let res_ty = std_tab_ty(&eb.derived.read_result_row);
        let mut result_val = AbapValue::initial_for(&res_ty);
        let Some((handler_cls, handler_method, res_param)) =
            self.find_unmanaged_read_handler(&eb.alias, &eb.entity_name)
        else {
            return Ok(result_val);
        };
        let inst_id = self.get_or_create_handler_instance(&handler_cls, loc)?;
        let imp_name = self.first_importing_name(&handler_cls, &handler_method);

        let tmp_prefix = format!("__RAP_URD_{}", self.frames.len());
        let res_slot = format!("{tmp_prefix}_RES");
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");
        {
            let frame = self.frames.last_mut().unwrap();
            frame.set_local(&res_slot, result_val.clone());
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
        }
        let mut call_args = vec![HirCallArg {
            name: Some(imp_name),
            expr: HirExpr::Literal(keys_table),
            target_place: None,
        }];
        if let Some(rp) = res_param {
            call_args.push(changing_arg(&rp, &res_slot));
        }
        call_args.push(changing_arg("FAILED", &fail_slot));
        call_args.push(changing_arg("REPORTED", &rep_slot));

        self.rap_buffer.reentrancy_depth += 1;
        let res = self.invoke_method(
            Some(inst_id),
            &handler_cls,
            &handler_cls,
            &handler_method,
            &call_args,
            loc,
        );
        self.rap_buffer.reentrancy_depth = self.rap_buffer.reentrancy_depth.saturating_sub(1);
        res?;
        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(v) = frame.remove_local(&res_slot) {
                result_val = v;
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
    fn exec_unmanaged_read_by_assoc(
        &mut self,
        bdef: &RapBdef,
        parent_eb: &RapEntityBehavior,
        assoc_raw: &str,
        rd: &abap_cloud_hir::EmlReadOp,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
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
        let norm_keys = build_normalized_keys_table(&req_rows, parent_eb, bdef.with_draft);

        let mut res_val = AbapValue::initial_for(&std_tab_ty(&target_eb.derived.read_result_row));
        let mut link_val = AbapValue::initial_for(&std_tab_ty(&assoc_def.read_link_row));

        let found = self.program.class_order.iter().find_map(|cname| {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::ReadByAssoc { entity, assoc }) = &m.sig.rap_handler
                    && (entity == &parent_eb.alias || entity == &parent_eb.entity_name)
                    && (assoc == &assoc_def.name
                        || assoc.trim_start_matches('_') == assoc_def.name.trim_start_matches('_'))
                {
                    let full_p = m
                        .sig
                        .params
                        .iter()
                        .filter(|p| p.kind == abap_cloud_hir::ParamKind::Importing)
                        .nth(1)
                        .map(|p| p.name.clone());
                    let changing_non_std: Vec<String> = m
                        .sig
                        .params
                        .iter()
                        .filter(|p| {
                            p.kind == abap_cloud_hir::ParamKind::Changing
                                && !matches!(p.name.as_str(), "MAPPED" | "FAILED" | "REPORTED")
                        })
                        .map(|p| p.name.clone())
                        .collect();
                    let res_p = changing_non_std.first().cloned();
                    let link_p = changing_non_std.get(1).cloned();
                    return Some((cname.clone(), mname.clone(), full_p, res_p, link_p));
                }
            }
            None
        });

        if let Some((handler_cls, handler_method, full_p, res_p, link_p)) = found {
            let inst_id = self.get_or_create_handler_instance(&handler_cls, loc)?;
            let imp_name = self.first_importing_name(&handler_cls, &handler_method);

            let tmp_prefix = format!("__RAP_URBA_{}", self.frames.len());
            let res_slot = format!("{tmp_prefix}_RES");
            let link_slot = format!("{tmp_prefix}_LINK");
            let fail_slot = format!("{tmp_prefix}_FAIL");
            let rep_slot = format!("{tmp_prefix}_REP");
            {
                let frame = self.frames.last_mut().unwrap();
                frame.set_local(&res_slot, res_val.clone());
                frame.set_local(&link_slot, link_val.clone());
                frame.set_local(&fail_slot, failed.clone());
                frame.set_local(&rep_slot, reported.clone());
            }
            let mut call_args = vec![HirCallArg {
                name: Some(imp_name),
                expr: HirExpr::Literal(norm_keys),
                target_place: None,
            }];
            if let Some(fp) = full_p {
                call_args.push(HirCallArg {
                    name: Some(fp),
                    expr: HirExpr::Literal(AbapValue::Char {
                        value: if rd.result_target.is_some() {
                            "X".into()
                        } else {
                            String::new()
                        },
                        len: 1,
                    }),
                    target_place: None,
                });
            }
            if let Some(rp) = res_p {
                call_args.push(changing_arg(&rp, &res_slot));
            }
            if let Some(lp) = link_p {
                call_args.push(changing_arg(&lp, &link_slot));
            }
            call_args.push(changing_arg("FAILED", &fail_slot));
            call_args.push(changing_arg("REPORTED", &rep_slot));

            self.rap_buffer.reentrancy_depth += 1;
            let r = self.invoke_method(
                Some(inst_id),
                &handler_cls,
                &handler_cls,
                &handler_method,
                &call_args,
                loc,
            );
            self.rap_buffer.reentrancy_depth = self.rap_buffer.reentrancy_depth.saturating_sub(1);
            r?;
            {
                let frame = self.frames.last_mut().unwrap();
                if let Some(v) = frame.remove_local(&res_slot) {
                    res_val = v;
                }
                if let Some(v) = frame.remove_local(&link_slot) {
                    link_val = v;
                }
                if let Some(v) = frame.remove_local(&fail_slot) {
                    *failed = v;
                }
                if let Some(v) = frame.remove_local(&rep_slot) {
                    *reported = v;
                }
            }
        }

        if let Some(rt) = &rd.result_target {
            self.write_place(rt, AssignOp::Assign, res_val, loc)?;
        }
        if let Some(lt) = &rd.link_target {
            self.write_place(lt, AssignOp::Assign, link_val, loc)?;
        }
        Ok(())
    }

    fn find_lock_handler(&self, alias: &str, entity_name: &str) -> Option<(String, String)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::Lock { entity }) = &m.sig.rap_handler
                    && (entity == alias || entity == entity_name)
                {
                    return Some((cname.clone(), mname.clone()));
                }
            }
        }
        None
    }

    fn invoke_lock_handler(
        &mut self,
        alias: &str,
        entity_name: &str,
        keys_table: AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let Some((handler_cls, handler_method)) = self.find_lock_handler(alias, entity_name) else {
            return Ok(());
        };
        let inst_id = self.get_or_create_handler_instance(&handler_cls, loc)?;
        let imp_name = self.first_importing_name(&handler_cls, &handler_method);

        let tmp_prefix = format!("__RAP_LCK_{}", self.frames.len());
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");
        {
            let frame = self.frames.last_mut().unwrap();
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
        }
        let call_args = vec![
            HirCallArg {
                name: Some(imp_name),
                expr: HirExpr::Literal(keys_table),
                target_place: None,
            },
            changing_arg("FAILED", &fail_slot),
            changing_arg("REPORTED", &rep_slot),
        ];
        self.rap_buffer.reentrancy_depth += 1;
        let res = self.invoke_method(
            Some(inst_id),
            &handler_cls,
            &handler_cls,
            &handler_method,
            &call_args,
            loc,
        );
        self.rap_buffer.reentrancy_depth = self.rap_buffer.reentrancy_depth.saturating_sub(1);
        res?;
        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(v) = frame.remove_local(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.remove_local(&rep_slot) {
                *reported = v;
            }
        }
        Ok(())
    }

    fn find_global_auth_handler(
        &self,
        alias: &str,
        entity_name: &str,
    ) -> Option<(String, String, Option<String>, Option<String>)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::GlobalAuthorization { entity }) = &m.sig.rap_handler
                    && (entity == alias || entity == entity_name)
                {
                    let req_p = m
                        .sig
                        .params
                        .iter()
                        .find(|p| p.kind == abap_cloud_hir::ParamKind::Importing)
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

    fn invoke_global_auth_handler(
        &mut self,
        _bdef: &RapBdef,
        eb: &RapEntityBehavior,
        req_val: AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<Option<AbapValue>, VmSignal> {
        let Some((handler_cls, handler_method, req_param, res_param)) =
            self.find_global_auth_handler(&eb.alias, &eb.entity_name)
        else {
            return Ok(None);
        };
        let inst_id = self.get_or_create_handler_instance(&handler_cls, loc)?;
        let res_ty = AbapType::Struct(Rc::clone(&eb.derived.requested_features_struct));
        let mut res_val = AbapValue::initial_for(&res_ty);

        let tmp_prefix = format!("__RAP_GAUTH_{}", self.frames.len());
        let res_slot = format!("{tmp_prefix}_RES");
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");
        {
            let frame = self.frames.last_mut().unwrap();
            frame.set_local(&res_slot, res_val.clone());
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
        }
        let mut call_args = Vec::new();
        if let Some(rp) = req_param {
            call_args.push(HirCallArg {
                name: Some(rp),
                expr: HirExpr::Literal(req_val),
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
        invoke_res?;

        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(v) = frame.remove_local(&res_slot) {
                res_val = v;
            }
            if let Some(v) = frame.remove_local(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.remove_local(&rep_slot) {
                *reported = v;
            }
        }
        Ok(Some(res_val))
    }

    #[allow(clippy::too_many_arguments)]
    fn check_global_authorization(
        &mut self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
        op_field: &str,
        action_name: Option<&str>,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<bool, VmSignal> {
        let mut req_s = initial_struct_value(&eb.derived.requested_features_struct);
        set_requested_op_flag(&mut req_s, op_field, action_name);
        let before_fail_len = count_failed_rows(failed, &eb.alias);
        let Some(res_val) = self.invoke_global_auth_handler(
            bdef,
            eb,
            AbapValue::Struct(Box::new(req_s)),
            failed,
            reported,
            loc,
        )?
        else {
            if let Some((master_eb, _)) = self.resolve_auth_master_entity(bdef, eb) {
                let master_op = if op_field == "%ACTION" {
                    "%ACTION"
                } else {
                    "%UPDATE"
                };
                let mut m_req = initial_struct_value(&master_eb.derived.requested_features_struct);
                set_requested_op_flag(&mut m_req, op_field, action_name);
                set_requested_op_flag(&mut m_req, master_op, action_name);
                let m_before = count_failed_rows(failed, &master_eb.alias);
                if let Some(m_res) = self.invoke_global_auth_handler(
                    bdef,
                    &master_eb,
                    AbapValue::Struct(Box::new(m_req)),
                    failed,
                    reported,
                    loc,
                )? {
                    if count_failed_rows(failed, &master_eb.alias) > m_before {
                        return Ok(false);
                    }
                    let denied = extract_flag_disabled(&m_res, op_field, action_name)
                        || extract_flag_disabled(&m_res, master_op, action_name);
                    return Ok(!denied);
                }
            }
            return Ok(true);
        };
        if count_failed_rows(failed, &eb.alias) > before_fail_len {
            return Ok(false);
        }
        let denied = extract_flag_disabled(&res_val, op_field, action_name);
        Ok(!denied)
    }

    fn find_instance_auth_handler(
        &self,
        alias: &str,
        entity_name: &str,
    ) -> Option<(String, String, Option<String>, Option<String>)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::InstanceAuthorization { entity }) = &m.sig.rap_handler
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

    #[allow(clippy::too_many_arguments)]
    fn invoke_instance_auth_raw(
        &mut self,
        _bdef: &RapBdef,
        eb: &RapEntityBehavior,
        instances: &[TouchedInstance],
        req_val: AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<Option<AbapValue>, VmSignal> {
        let Some((handler_cls, handler_method, req_param, res_param)) =
            self.find_instance_auth_handler(&eb.alias, &eb.entity_name)
        else {
            return Ok(None);
        };
        let keys_table = build_keys_table_from_instances(eb, instances);
        let inst_id = self.get_or_create_handler_instance(&handler_cls, loc)?;
        let imp_name = self.first_importing_name(&handler_cls, &handler_method);
        let res_ty = std_tab_ty(&eb.derived.instance_features_row);
        let mut res_val = AbapValue::initial_for(&res_ty);

        let tmp_prefix = format!("__RAP_IAUTH_{}", self.frames.len());
        let res_slot = format!("{tmp_prefix}_RES");
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");
        {
            let frame = self.frames.last_mut().unwrap();
            frame.set_local(&res_slot, res_val.clone());
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
        }
        let mut call_args = vec![HirCallArg {
            name: Some(imp_name),
            expr: HirExpr::Literal(keys_table),
            target_place: None,
        }];
        if let Some(rp) = req_param {
            call_args.push(HirCallArg {
                name: Some(rp),
                expr: HirExpr::Literal(req_val),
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
        invoke_res?;

        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(v) = frame.remove_local(&res_slot) {
                res_val = v;
            }
            if let Some(v) = frame.remove_local(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.remove_local(&rep_slot) {
                *reported = v;
            }
        }
        Ok(Some(res_val))
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_instance_features_raw(
        &mut self,
        _bdef: &RapBdef,
        eb: &RapEntityBehavior,
        instances: &[TouchedInstance],
        req_val: AbapValue,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<Option<AbapValue>, VmSignal> {
        let target_ent = eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name);
        let Some((handler_cls, handler_method, req_param, res_param)) =
            self.find_instance_features_handler(&eb.alias, target_ent)
        else {
            return Ok(None);
        };
        let keys_table = build_keys_table_from_instances(eb, instances);
        let inst_id = self.get_or_create_handler_instance(&handler_cls, loc)?;
        let imp_name = self.first_importing_name(&handler_cls, &handler_method);
        let res_ty = std_tab_ty(&eb.derived.instance_features_row);
        let mut res_val = AbapValue::initial_for(&res_ty);

        let tmp_prefix = format!("__RAP_IFEAT_{}", self.frames.len());
        let res_slot = format!("{tmp_prefix}_RES");
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");
        {
            let frame = self.frames.last_mut().unwrap();
            frame.set_local(&res_slot, res_val.clone());
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
        }
        let mut call_args = vec![HirCallArg {
            name: Some(imp_name),
            expr: HirExpr::Literal(keys_table),
            target_place: None,
        }];
        if let Some(rp) = req_param {
            call_args.push(HirCallArg {
                name: Some(rp),
                expr: HirExpr::Literal(req_val),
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
        invoke_res?;

        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(v) = frame.remove_local(&res_slot) {
                res_val = v;
            }
            if let Some(v) = frame.remove_local(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.remove_local(&rep_slot) {
                *reported = v;
            }
        }
        Ok(Some(res_val))
    }

    #[allow(clippy::too_many_arguments)]
    fn filter_by_instance_authorization(
        &mut self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
        incoming: Vec<AbapValue>,
        op_field: &str,
        action_name: Option<&str>,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<Vec<AbapValue>, VmSignal> {
        let instances: Vec<TouchedInstance> = incoming
            .iter()
            .map(|r| {
                (
                    extract_keys_from_input(r, eb),
                    bdef.with_draft && extract_is_draft(r),
                )
            })
            .collect();
        let mut req_s = initial_struct_value(&eb.derived.requested_features_struct);
        set_requested_op_flag(&mut req_s, op_field, action_name);

        let Some(res_val) = self.invoke_instance_auth_raw(
            bdef,
            eb,
            &instances,
            AbapValue::Struct(Box::new(req_s)),
            failed,
            reported,
            loc,
        )?
        else {
            if let Some((master_eb, chain)) = self.resolve_auth_master_entity(bdef, eb) {
                let master_instances: Vec<TouchedInstance> = instances
                    .iter()
                    .map(|(kps, is_d)| (Self::map_keys_to_master(kps, &master_eb, &chain), *is_d))
                    .collect();
                let master_op = if op_field == "%ACTION" {
                    "%ACTION"
                } else {
                    "%UPDATE"
                };
                let mut m_req = initial_struct_value(&master_eb.derived.requested_features_struct);
                set_requested_op_flag(&mut m_req, op_field, action_name);
                set_requested_op_flag(&mut m_req, master_op, action_name);
                if let Some(m_res) = self.invoke_instance_auth_raw(
                    bdef,
                    &master_eb,
                    &master_instances,
                    AbapValue::Struct(Box::new(m_req)),
                    failed,
                    reported,
                    loc,
                )? {
                    let mut allowed = vec![true; incoming.len()];
                    if let AbapValue::Table(res_tab) = m_res {
                        for rrow in &res_tab.rows {
                            let rkeys = extract_keys_from_input(rrow, &master_eb);
                            let rdraft = bdef.with_draft && extract_is_draft(rrow);
                            let denied = extract_flag_disabled(rrow, op_field, action_name)
                                || extract_flag_disabled(rrow, master_op, action_name);
                            if denied {
                                for (idx, (mk, id)) in master_instances.iter().enumerate() {
                                    if *id == rdraft && keys_eq(mk, &rkeys) {
                                        allowed[idx] = false;
                                    }
                                }
                            }
                        }
                    }
                    let mut kept = Vec::with_capacity(incoming.len());
                    for (idx, row) in incoming.into_iter().enumerate() {
                        let (kps, is_d) = &instances[idx];
                        let (mkps, _) = &master_instances[idx];
                        if !allowed[idx] || response_entity_has_key(failed, &master_eb.alias, mkps)
                        {
                            if !response_entity_has_key(failed, &eb.alias, kps) {
                                append_failed_entry(failed, eb, "", kps, *is_d, "UNAUTHORIZED");
                            }
                        } else if !response_entity_has_key(failed, &eb.alias, kps) {
                            kept.push(row);
                        }
                    }
                    return Ok(kept);
                }
            }
            return Ok(incoming);
        };

        let mut allowed = vec![true; incoming.len()];
        if let AbapValue::Table(res_tab) = res_val {
            for rrow in &res_tab.rows {
                let rkeys = extract_keys_from_input(rrow, eb);
                let rdraft = bdef.with_draft && extract_is_draft(rrow);
                let denied = extract_flag_disabled(rrow, op_field, action_name);
                if denied {
                    for (idx, (ik, id)) in instances.iter().enumerate() {
                        if *id == rdraft && keys_eq(ik, &rkeys) {
                            allowed[idx] = false;
                        }
                    }
                }
            }
        }

        let mut kept = Vec::with_capacity(incoming.len());
        for (idx, row) in incoming.into_iter().enumerate() {
            let (kps, is_d) = &instances[idx];
            if !allowed[idx] {
                if !response_entity_has_key(failed, &eb.alias, kps) {
                    append_failed_entry(failed, eb, "", kps, *is_d, "UNAUTHORIZED");
                }
            } else if !response_entity_has_key(failed, &eb.alias, kps) {
                kept.push(row);
            }
        }
        Ok(kept)
    }

    fn resolve_assoc_target_eb(
        &self,
        bdef: &RapBdef,
        assoc_def: &RapAssocDef,
    ) -> Option<RapEntityBehavior> {
        if let Some(child) = bdef.find_entity(&assoc_def.target_entity) {
            return Some(self.resolve_handler_eb(child));
        }
        for b in self.program.bdefs.values() {
            if !b.is_projection
                && let Some(child) = b.find_entity(&assoc_def.target_entity)
            {
                return Some(child.clone());
            }
        }
        None
    }

    fn find_augment_handler(
        &self,
        bdef: &RapBdef,
        proj_eb: &RapEntityBehavior,
        base_eb: &RapEntityBehavior,
        op: &RapAugmentOp,
    ) -> Option<(String, String)> {
        // 1. Explicit `METHODS ... FOR AUGMENT IMPORTING entities FOR CREATE|UPDATE <Entity>`
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::Augment {
                    entity,
                    op: handler_op,
                }) = &m.sig.rap_handler
                    && (entity == &proj_eb.alias
                        || entity == &proj_eb.entity_name
                        || entity == &base_eb.alias
                        || entity == &base_eb.entity_name)
                    && handler_op == op
                {
                    return Some((cname.clone(), mname.clone()));
                }
            }
        }

        // 2. Standard RAP Projection Behavior Pool handler:
        //    `METHODS augment_create FOR MODIFY IMPORTING entities FOR CREATE <Entity>`
        //    inside the projection's own behavior pool class (when `use create/update ( augment )` is declared).
        let has_flag = match op {
            RapAugmentOp::Create => proj_eb.create_augment,
            RapAugmentOp::Update => proj_eb.update_augment,
        };
        if !has_flag && !bdef.is_projection {
            return None;
        }
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            let belongs_to_proj = cls.behavior_pool_for.as_deref().is_some_and(|bp| {
                bp == bdef.root_entity
                    || bp == proj_eb.entity_name
                    || proj_eb.impl_class.as_deref() == Some(bp)
                    || bdef.default_impl_class.as_deref() == Some(bp)
            }) || proj_eb.impl_class.as_deref() == Some(cname.as_str())
                || bdef.default_impl_class.as_deref() == Some(cname.as_str())
                || (has_flag && !base_eb.is_unmanaged);
            if !belongs_to_proj {
                continue;
            }
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                let matched = match (&m.sig.rap_handler, op) {
                    (Some(RapHandlerKind::Create { entity }), RapAugmentOp::Create)
                    | (Some(RapHandlerKind::Update { entity }), RapAugmentOp::Update) => {
                        entity == &proj_eb.alias || entity == &proj_eb.entity_name
                    }
                    _ => false,
                };
                if matched {
                    return Some((cname.clone(), mname.clone()));
                }
            }
        }
        None
    }

    fn try_absorb_augment_op(
        &mut self,
        entity: &str,
        fields: Option<&[String]>,
        set_fields: bool,
        rows_expr: &HirExpr,
        loc: &SourceLoc,
    ) -> Result<bool, VmSignal> {
        let Some(active_meta) = self.rap_buffer.active_augment.as_ref().map(|a| {
            (
                a.entity_alias.clone(),
                a.entity_name.clone(),
                a.base_entity_name.clone(),
                a.eb.clone(),
                a.op.clone(),
            )
        }) else {
            return Ok(false);
        };
        let ent_up = entity.to_ascii_uppercase();
        if ent_up != active_meta.0 && ent_up != active_meta.1 && ent_up != active_meta.2 {
            return Ok(false);
        }

        let target_row_ty = match active_meta.4 {
            RapAugmentOp::Create => Rc::clone(&active_meta.3.derived.create_row),
            RapAugmentOp::Update => Rc::clone(&active_meta.3.derived.update_row),
        };
        let expected_tab = std_tab_ty(&target_row_ty);
        let rows_val = self.eval_expr(rows_expr, Some(&expected_tab), loc)?;
        let aug_rows = extract_input_rows(&rows_val);

        if let Some(state) = self.rap_buffer.active_augment.as_mut() {
            let eb = &state.eb;
            let aug_count = aug_rows.len();
            let base_count = state.rows.len();
            for (idx, aug_row) in aug_rows.into_iter().enumerate() {
                let supplied_fields: Vec<String> = match fields {
                    Some(explicit) => explicit.iter().map(|s| s.to_ascii_uppercase()).collect(),
                    None => eb
                        .all_fields
                        .iter()
                        .map(|(n, _)| n.clone())
                        .filter(|n| {
                            if set_fields
                                || matches!(state.op, RapAugmentOp::Create | RapAugmentOp::Update)
                            {
                                aug_row.field(n).is_some_and(|v| !v.is_initial())
                            } else {
                                !eb.key_fields.contains(n)
                            }
                        })
                        .collect(),
                };
                for sf in &supplied_fields {
                    if !state.extra_fields.contains(sf) {
                        state.extra_fields.push(sf.clone());
                    }
                }

                let aug_cid = aug_row
                    .field("%CID")
                    .or_else(|| aug_row.field("%CID_REF"))
                    .map(AbapValue::to_abap_string)
                    .unwrap_or_default();
                let aug_keys = extract_keys_from_input(&aug_row, eb);
                let has_aug_keys =
                    !aug_keys.is_empty() && aug_keys.iter().any(|(_, v)| !v.is_initial());

                let match_idx = if !aug_cid.is_empty() {
                    state.rows.iter().position(|r| {
                        r.field("%CID")
                            .map(AbapValue::to_abap_string)
                            .is_some_and(|c| c == aug_cid)
                    })
                } else {
                    None
                }
                .or_else(|| {
                    if has_aug_keys {
                        state.rows.iter().position(|r| {
                            let rk = extract_keys_from_input(r, eb);
                            keys_eq(&rk, &aug_keys)
                        })
                    } else {
                        None
                    }
                })
                .or_else(|| (aug_count == base_count && idx < base_count).then_some(idx));

                if let Some(tidx) = match_idx {
                    if let AbapValue::Struct(dst_sv) = &mut state.rows[tidx] {
                        copy_matching_entity_fields(dst_sv, &aug_row, Some(&supplied_fields));
                    }
                } else {
                    state.rows.push(aug_row);
                }
            }
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_projection_augment(
        &mut self,
        bdef: &RapBdef,
        proj_eb: &RapEntityBehavior,
        base_eb: &RapEntityBehavior,
        op: RapAugmentOp,
        incoming: Vec<AbapValue>,
        fields: Option<Vec<String>>,
        set_fields: bool,
        auto_fill_cid: bool,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<(Vec<AbapValue>, Option<Vec<String>>), VmSignal> {
        let Some((handler_cls, handler_method)) =
            self.find_augment_handler(bdef, proj_eb, base_eb, &op)
        else {
            return Ok((incoming, fields));
        };

        let row_schema = match op {
            RapAugmentOp::Create => &proj_eb.derived.create_row,
            RapAugmentOp::Update => &proj_eb.derived.update_row,
        };
        let input_tab = normalize_modify_rows_table(
            &incoming,
            proj_eb,
            row_schema,
            fields.as_deref(),
            set_fields,
            auto_fill_cid,
            bdef.with_draft,
        );
        let normalized_rows = extract_input_rows(&input_tab);

        self.rap_buffer.active_augment = Some(ActiveAugmentState {
            op,
            entity_alias: proj_eb.alias.clone(),
            entity_name: proj_eb.entity_name.clone(),
            base_entity_name: base_eb.entity_name.clone(),
            eb: base_eb.clone(),
            rows: normalized_rows,
            extra_fields: Vec::new(),
        });

        let inst_id = self.get_or_create_handler_instance(&handler_cls, loc)?;
        let imp_name = self.first_importing_name(&handler_cls, &handler_method);

        let tmp_prefix = format!("__RAP_AUG_{}", self.frames.len());
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");
        {
            let frame = self.frames.last_mut().unwrap();
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
        }
        let call_args = vec![
            HirCallArg {
                name: Some(imp_name),
                expr: HirExpr::Literal(input_tab),
                target_place: None,
            },
            changing_arg("FAILED", &fail_slot),
            changing_arg("REPORTED", &rep_slot),
        ];

        self.rap_buffer.reentrancy_depth += 1;
        let res = self.invoke_method(
            Some(inst_id),
            &handler_cls,
            &handler_cls,
            &handler_method,
            &call_args,
            loc,
        );
        self.rap_buffer.reentrancy_depth = self.rap_buffer.reentrancy_depth.saturating_sub(1);
        let finished_aug = self.rap_buffer.active_augment.take();
        res?;
        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(v) = frame.remove_local(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.remove_local(&rep_slot) {
                *reported = v;
            }
        }

        if let Some(st) = finished_aug {
            let merged_fields = match fields {
                Some(mut fs) => {
                    for ef in st.extra_fields {
                        if !fs.iter().any(|x| x.eq_ignore_ascii_case(&ef)) {
                            fs.push(ef);
                        }
                    }
                    Some(fs)
                }
                None => None,
            };
            Ok((st.rows, merged_fields))
        } else {
            Ok((incoming, fields))
        }
    }

    fn find_precheck_handler(
        &self,
        alias: &str,
        entity_name: &str,
        op: &RapPrecheckOp,
    ) -> Option<(String, String)> {
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            for mname in &cls.method_order {
                let m = cls.methods.get(mname)?;
                if let Some(RapHandlerKind::Precheck {
                    entity,
                    op: handler_op,
                }) = &m.sig.rap_handler
                    && (entity == alias || entity == entity_name)
                    && handler_op == op
                {
                    return Some((cname.clone(), mname.clone()));
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn run_precheck_filter(
        &mut self,
        bdef: &RapBdef,
        eb: &RapEntityBehavior,
        op: RapPrecheckOp,
        incoming: Vec<AbapValue>,
        fields: Option<&[String]>,
        set_fields: bool,
        auto_fill_cid: bool,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<Vec<AbapValue>, VmSignal> {
        let Some((handler_cls, handler_method)) =
            self.find_precheck_handler(&eb.alias, &eb.entity_name, &op)
        else {
            return Ok(incoming);
        };

        let input_tab = match &op {
            RapPrecheckOp::Create => normalize_modify_rows_table(
                &incoming,
                eb,
                &eb.derived.create_row,
                fields,
                false,
                auto_fill_cid,
                bdef.with_draft,
            ),
            RapPrecheckOp::Update => normalize_modify_rows_table(
                &incoming,
                eb,
                &eb.derived.update_row,
                fields,
                set_fields,
                false,
                bdef.with_draft,
            ),
            RapPrecheckOp::Delete | RapPrecheckOp::Action(_) => {
                build_normalized_keys_table(&incoming, eb, bdef.with_draft)
            }
        };

        let before_fail_len = count_failed_rows(failed, &eb.alias);
        let inst_id = self.get_or_create_handler_instance(&handler_cls, loc)?;
        let imp_name = self.first_importing_name(&handler_cls, &handler_method);

        let tmp_prefix = format!("__RAP_PRE_{}", self.frames.len());
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");
        {
            let frame = self.frames.last_mut().unwrap();
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
        }
        let call_args = vec![
            HirCallArg {
                name: Some(imp_name),
                expr: HirExpr::Literal(input_tab),
                target_place: None,
            },
            changing_arg("FAILED", &fail_slot),
            changing_arg("REPORTED", &rep_slot),
        ];

        self.rap_buffer.reentrancy_depth += 1;
        let res = self.invoke_method(
            Some(inst_id),
            &handler_cls,
            &handler_cls,
            &handler_method,
            &call_args,
            loc,
        );
        self.rap_buffer.reentrancy_depth = self.rap_buffer.reentrancy_depth.saturating_sub(1);
        res?;
        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(v) = frame.remove_local(&fail_slot) {
                *failed = v;
            }
            if let Some(v) = frame.remove_local(&rep_slot) {
                *reported = v;
            }
        }

        let after_fail_len = count_failed_rows(failed, &eb.alias);
        if after_fail_len == before_fail_len {
            return Ok(incoming);
        }

        // Collect newly appended failed rows (`%CID` and key pairs) and filter them out!
        let mut failed_cids: HashSet<String> = HashSet::new();
        let mut failed_keys: Vec<KeyPairs> = Vec::new();
        if let Some(AbapValue::Table(ft)) = failed.field(&eb.alias) {
            for frow in ft.rows.iter().skip(before_fail_len) {
                let fcid = frow
                    .field("%CID")
                    .map(AbapValue::to_abap_string)
                    .unwrap_or_default();
                if !fcid.is_empty() {
                    failed_cids.insert(fcid);
                }
                let fk = extract_keys_from_input(frow, eb);
                if fk.iter().any(|(_, v)| !v.is_initial()) {
                    failed_keys.push(fk);
                }
            }
        }

        let mut kept = Vec::new();
        for (idx, row) in incoming.into_iter().enumerate() {
            let mut cid = row
                .field("%CID")
                .map(AbapValue::to_abap_string)
                .unwrap_or_default();
            if cid.is_empty() && auto_fill_cid {
                cid = format!("__AUTO_CID_{}", idx + 1);
            }
            let kps = extract_keys_from_input(&row, eb);
            let rejected = (!cid.is_empty() && failed_cids.contains(&cid))
                || (kps.iter().any(|(_, v)| !v.is_initial())
                    && failed_keys.iter().any(|fk| keys_eq(fk, &kps)))
                || (failed_cids.is_empty() && failed_keys.is_empty());
            if !rejected {
                kept.push(row);
            }
        }
        Ok(kept)
    }

    fn find_saver_class_for_bdef(&self, bdef: &RapBdef) -> Option<String> {
        let mut fallback = None;
        for cname in &self.program.class_order {
            let cls = self.program.classes.get(cname)?;
            if !matches!(
                cls.superclass.as_deref(),
                Some("CL_ABAP_BEHAVIOR_SAVER" | "CL_ABAP_BEHAVIOR_SAVER_FAILED")
            ) {
                continue;
            }
            let matches_bdef = cls.behavior_pool_for.as_deref().is_some_and(|pool| {
                pool == bdef.root_entity
                    || bdef.default_impl_class.as_deref() == Some(pool)
                    || bdef
                        .entities
                        .iter()
                        .any(|e| e.impl_class.as_deref() == Some(pool) || e.entity_name == pool)
            });
            if matches_bdef {
                return Some(cname.clone());
            }
            if fallback.is_none() {
                fallback = Some(cname.clone());
            }
        }
        fallback
    }

    fn saver_has_method(&self, saver_cls: &str, method_name: &str) -> bool {
        self.program
            .classes
            .get(saver_cls)
            .is_some_and(|c| c.methods.contains_key(method_name))
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_saver_method(
        &mut self,
        saver_inst: HeapId,
        saver_cls: &str,
        method_name: &str,
        mut extra_args: Vec<HirCallArg>,
        mapped_opt: Option<&mut AbapValue>,
        failed: &mut AbapValue,
        reported: &mut AbapValue,
        loc: &SourceLoc,
    ) -> Result<(), VmSignal> {
        let tmp_prefix = format!("__RAP_SAV_{method_name}_{}", self.frames.len());
        let map_slot = format!("{tmp_prefix}_MAP");
        let fail_slot = format!("{tmp_prefix}_FAIL");
        let rep_slot = format!("{tmp_prefix}_REP");

        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(m) = mapped_opt.as_ref() {
                frame.set_local(&map_slot, (*m).clone());
            }
            frame.set_local(&fail_slot, failed.clone());
            frame.set_local(&rep_slot, reported.clone());
        }

        if mapped_opt.is_some() {
            extra_args.push(changing_arg("MAPPED", &map_slot));
        }
        extra_args.push(changing_arg("FAILED", &fail_slot));
        extra_args.push(changing_arg("REPORTED", &rep_slot));

        self.rap_buffer.reentrancy_depth += 1;
        let res = self.invoke_method(
            Some(saver_inst),
            saver_cls,
            saver_cls,
            method_name,
            &extra_args,
            loc,
        );
        self.rap_buffer.reentrancy_depth = self.rap_buffer.reentrancy_depth.saturating_sub(1);
        res?;

        {
            let frame = self.frames.last_mut().unwrap();
            if let Some(m_out) = mapped_opt
                && let Some(v) = frame.remove_local(&map_slot)
            {
                *m_out = v;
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

    fn build_late_numbering_mapped(&self, bdef: &RapBdef) -> AbapValue {
        let mut adj_mapped =
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&bdef.mapped_response_type)));
        for eb in &bdef.entities {
            let buf_key = eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name);
            let Some(ent_buf) = self.rap_buffer.entities.get(buf_key) else {
                continue;
            };
            for cr in &ent_buf.created {
                append_mapped_entry_with_pid(
                    &mut adj_mapped,
                    eb,
                    &cr.cid,
                    &cr.pid,
                    &cr.key_pairs,
                    false,
                );
            }
        }
        adj_mapped
    }

    fn apply_late_numbering_mapped(&mut self, bdef: &RapBdef, adj_mapped: &AbapValue) {
        // Track `(entity_name, old_key_pairs, new_key_pairs)` to cascade parent key updates to child creates!
        let mut reassigned_keys: Vec<(String, KeyPairs, KeyPairs)> = Vec::new();

        for eb in &bdef.entities {
            let Some(AbapValue::Table(mtab)) = adj_mapped.field(&eb.alias) else {
                continue;
            };
            if mtab.rows.is_empty() {
                continue;
            }
            let buf_key = eb
                .base_entity_name
                .clone()
                .unwrap_or_else(|| eb.entity_name.clone());
            let Some(ent_buf) = self.rap_buffer.entities.get_mut(&buf_key) else {
                continue;
            };

            for (m_idx, mrow) in mtab.rows.iter().enumerate() {
                let mpid = mrow
                    .field("%PID")
                    .map(AbapValue::to_abap_string)
                    .unwrap_or_default();
                let mcid = mrow
                    .field("%CID")
                    .map(AbapValue::to_abap_string)
                    .unwrap_or_default();
                let new_keys = extract_keys_from_input(mrow, eb);
                if new_keys.iter().all(|(_, v)| v.is_initial()) {
                    continue;
                }

                let target_idx = if !mpid.is_empty() {
                    ent_buf.created.iter().position(|c| c.pid == mpid)
                } else if !mcid.is_empty() {
                    ent_buf.created.iter().position(|c| c.cid == mcid)
                } else {
                    None
                }
                .or_else(|| (m_idx < ent_buf.created.len()).then_some(m_idx));

                if let Some(inst) = target_idx.and_then(|idx| ent_buf.created.get_mut(idx)) {
                    let old_keys = inst.key_pairs.clone();
                    for (kf, kv) in &new_keys {
                        if !kv.is_initial()
                            && let Some(slot) = inst.cds_row.get_mut(kf)
                            && let Ok(c) = kv.convert_to(&slot.abap_type())
                        {
                            *slot = c;
                        }
                    }
                    inst.key_pairs = extract_keys_from_struct(&inst.cds_row, eb);
                    reassigned_keys.push((buf_key.clone(), old_keys, inst.key_pairs.clone()));
                }
            }
        }

        // Cascade reassigned parent keys to composed child buffered creates!
        for eb in &bdef.entities {
            for assoc in &eb.associations {
                let Some((_, old_pk, new_pk)) = reassigned_keys
                    .iter()
                    .find(|(en, _, _)| en == &eb.entity_name)
                else {
                    continue;
                };
                let Some(child_eb) = bdef.find_entity(&assoc.target_entity) else {
                    continue;
                };
                let Some(child_buf) = self.rap_buffer.entities.get_mut(&child_eb.entity_name)
                else {
                    continue;
                };
                for c_inst in &mut child_buf.created {
                    let matches_old = assoc.join_keys.iter().all(|(p_col, c_col)| {
                        old_pk
                            .iter()
                            .find(|(k, _)| k == p_col)
                            .is_some_and(|(_, ov)| {
                                c_inst.cds_row.get(c_col).is_some_and(|cv| cv.abap_eq(ov))
                            })
                    });
                    if matches_old {
                        for (p_col, c_col) in &assoc.join_keys {
                            if let Some((_, nv)) = new_pk.iter().find(|(k, _)| k == p_col)
                                && let Some(slot) = c_inst.cds_row.get_mut(c_col)
                                && let Ok(c) = nv.convert_to(&slot.abap_type())
                            {
                                *slot = c;
                            }
                        }
                        c_inst.key_pairs = extract_keys_from_struct(&c_inst.cds_row, child_eb);
                    }
                }
            }
        }
    }

    fn build_save_modified_deltas(&self, bdef: &RapBdef) -> (AbapValue, AbapValue, AbapValue) {
        let mut create_fields = Vec::with_capacity(bdef.entities.len());
        let mut update_fields = Vec::with_capacity(bdef.entities.len());
        let mut delete_fields = Vec::with_capacity(bdef.entities.len());
        let mut create_vals = Vec::with_capacity(bdef.entities.len());
        let mut update_vals = Vec::with_capacity(bdef.entities.len());
        let mut delete_vals = Vec::with_capacity(bdef.entities.len());

        for eb in &bdef.entities {
            let buf_key = eb.base_entity_name.as_deref().unwrap_or(&eb.entity_name);
            let ent_buf = self.rap_buffer.entities.get(buf_key);

            let c_tt = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(Rc::clone(&eb.derived.create_row)),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            });
            let mut c_itab = ItabData::new(Rc::clone(&c_tt));
            if let Some(buf) = ent_buf {
                for cr in &buf.created {
                    let mut row = initial_struct_value(&eb.derived.create_row);
                    if let Some(cs) = row.get_mut("%CID") {
                        *cs = AbapValue::Str(Rc::from(cr.cid.as_str()));
                    }
                    populate_tky_and_keys(&mut row, eb, &cr.key_pairs, false);
                    let cds_val = AbapValue::Struct(Box::new(cr.cds_row.clone()));
                    copy_matching_entity_fields(&mut row, &cds_val, None);
                    populate_data_and_control(&mut row, eb, &cr.cds_row, &cr.changed_fields);
                    c_itab.rows.push(AbapValue::Struct(Box::new(row)));
                }
            }
            create_fields.push(StructField {
                name: eb.alias.clone(),
                ty: AbapType::Table(c_tt),
            });
            create_vals.push(AbapValue::Table(Rc::new(c_itab)));

            let u_tt = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(Rc::clone(&eb.derived.update_row)),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            });
            let mut u_itab = ItabData::new(Rc::clone(&u_tt));
            if let Some(buf) = ent_buf {
                for up in &buf.updated {
                    let mut row = initial_struct_value(&eb.derived.update_row);
                    populate_tky_and_keys(&mut row, eb, &up.key_pairs, false);
                    let cds_val = AbapValue::Struct(Box::new(up.cds_row.clone()));
                    copy_matching_entity_fields(&mut row, &cds_val, None);
                    populate_data_and_control(&mut row, eb, &up.cds_row, &up.changed_fields);
                    u_itab.rows.push(AbapValue::Struct(Box::new(row)));
                }
            }
            update_fields.push(StructField {
                name: eb.alias.clone(),
                ty: AbapType::Table(u_tt),
            });
            update_vals.push(AbapValue::Table(Rc::new(u_itab)));

            let d_tt = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(Rc::clone(&eb.derived.key_row)),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            });
            let mut d_itab = ItabData::new(Rc::clone(&d_tt));
            if let Some(buf) = ent_buf {
                for dk in &buf.deleted_keys {
                    let mut row = initial_struct_value(&eb.derived.key_row);
                    populate_tky_and_keys(&mut row, eb, dk, false);
                    d_itab.rows.push(AbapValue::Struct(Box::new(row)));
                }
            }
            delete_fields.push(StructField {
                name: eb.alias.clone(),
                ty: AbapType::Table(d_tt),
            });
            delete_vals.push(AbapValue::Table(Rc::new(d_itab)));
        }

        let create_s = AbapValue::Struct(Box::new(StructValue {
            ty: Rc::new(StructType {
                name: Some(format!("SAVE_MODIFIED_CREATE_{}", bdef.root_entity)),
                fields: create_fields,
            }),
            fields: create_vals,
        }));
        let update_s = AbapValue::Struct(Box::new(StructValue {
            ty: Rc::new(StructType {
                name: Some(format!("SAVE_MODIFIED_UPDATE_{}", bdef.root_entity)),
                fields: update_fields,
            }),
            fields: update_vals,
        }));
        let delete_s = AbapValue::Struct(Box::new(StructValue {
            ty: Rc::new(StructType {
                name: Some(format!("SAVE_MODIFIED_DELETE_{}", bdef.root_entity)),
                fields: delete_fields,
            }),
            fields: delete_vals,
        }));
        (create_s, update_s, delete_s)
    }
}

enum UnmanagedModifyKind {
    Create,
    Update,
    Delete,
    CreateByAssoc(String),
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

fn append_mapped_entry_with_pid(
    mapped: &mut AbapValue,
    eb: &RapEntityBehavior,
    cid: &str,
    pid: &str,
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
    if let Some(pslot) = mrow.get_mut("%PID") {
        *pslot = AbapValue::Str(Rc::from(pid));
    }
    let mut tmp_val = initial_struct_value(&eb.derived.key_struct);
    for (k, v) in keys {
        if let Some(ts) = tmp_val.get_mut(k)
            && let Ok(c) = v.convert_to(&ts.abap_type())
        {
            *ts = c;
        }
    }
    if let Some(tmpslot) = mrow.get_mut("%TMP") {
        *tmpslot = AbapValue::Struct(Box::new(tmp_val));
    }
    populate_tky_and_keys(&mut mrow, eb, keys, is_draft);
    Rc::make_mut(rc_t)
        .rows
        .push(AbapValue::Struct(Box::new(mrow)));
}

fn populate_data_and_control(
    row: &mut StructValue,
    eb: &RapEntityBehavior,
    cds_row: &StructValue,
    changed_fields: &HashSet<String>,
) {
    let mut data_val = initial_struct_value(&eb.derived.data_struct);
    for (fname, fty) in &eb.all_fields {
        if let Some(v) = cds_row.get(fname)
            && let Ok(c) = v.convert_to(fty)
            && let Some(ds) = data_val.get_mut(fname)
        {
            *ds = c;
        }
    }
    if let Some(dslot) = row.get_mut("%DATA") {
        *dslot = AbapValue::Struct(Box::new(data_val));
    }
    if let Some(AbapValue::Struct(ctrl)) = row.get_mut("%CONTROL") {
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
}

fn normalize_modify_rows_table(
    incoming: &[AbapValue],
    eb: &RapEntityBehavior,
    row_ty: &Rc<StructType>,
    fields: Option<&[String]>,
    set_fields: bool,
    auto_fill_cid: bool,
    with_draft: bool,
) -> AbapValue {
    let tt = Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Struct(Rc::clone(row_ty)),
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    });
    let mut itab = ItabData::new(tt);
    for (idx, in_row) in incoming.iter().enumerate() {
        let mut out_row = initial_struct_value(row_ty);
        let is_d = with_draft && extract_is_draft(in_row);
        let mut cid = in_row
            .field("%CID")
            .map(AbapValue::to_abap_string)
            .unwrap_or_default();
        if cid.is_empty() && auto_fill_cid {
            cid = format!("__AUTO_CID_{}", idx + 1);
        }
        let cid_ref = in_row
            .field("%CID_REF")
            .map(AbapValue::to_abap_string)
            .unwrap_or_default();
        let kps = extract_keys_from_input(in_row, eb);
        copy_matching_entity_fields(&mut out_row, in_row, None);
        populate_tky_and_keys(&mut out_row, eb, &kps, is_d);
        if let Some(cs) = out_row.get_mut("%CID") {
            *cs = AbapValue::Str(Rc::from(cid));
        }
        if let Some(crs) = out_row.get_mut("%CID_REF") {
            *crs = AbapValue::Str(Rc::from(cid_ref));
        }
        // Populate `%DATA`
        let mut data_val = initial_struct_value(&eb.derived.data_struct);
        for (fname, fty) in &eb.all_fields {
            if let Some(v) = out_row.get(fname)
                && let Ok(c) = v.convert_to(fty)
                && let Some(ds) = data_val.get_mut(fname)
            {
                *ds = c;
            }
        }
        if let Some(dslot) = out_row.get_mut("%DATA") {
            *dslot = AbapValue::Struct(Box::new(data_val));
        }
        // Copy explicit `%CONTROL` if provided, else mark requested/non-initial fields `'01'`
        if let (Some(src_ctrl), Some(dst_ctrl)) =
            (in_row.field("%CONTROL"), out_row.get_mut("%CONTROL"))
            && !src_ctrl.is_initial()
        {
            let _ = dst_ctrl.move_corresponding_from(src_ctrl, &[]);
        } else if let Some(AbapValue::Struct(ctrl)) = out_row.get_mut("%CONTROL") {
            for (fname, _) in &eb.all_fields {
                let enabled = match fields {
                    Some(explicit) => explicit.iter().any(|e| e.eq_ignore_ascii_case(fname)),
                    None if set_fields => in_row.field(fname).is_some_and(|v| !v.is_initial()),
                    None => in_row.field(fname).is_some_and(|v| !v.is_initial()),
                };
                if enabled && let Some(cslot) = ctrl.get_mut(fname) {
                    *cslot = AbapValue::Numc {
                        digits: "01".into(),
                        len: 2,
                    };
                }
            }
        }
        itab.rows.push(AbapValue::Struct(Box::new(out_row)));
    }
    AbapValue::Table(Rc::new(itab))
}

fn build_normalized_keys_table(
    incoming: &[AbapValue],
    eb: &RapEntityBehavior,
    with_draft: bool,
) -> AbapValue {
    let tt = Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Struct(Rc::clone(&eb.derived.key_row)),
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    });
    let mut itab = ItabData::new(tt);
    for in_row in incoming {
        let mut krow = initial_struct_value(&eb.derived.key_row);
        let is_d = with_draft && extract_is_draft(in_row);
        let kps = extract_keys_from_input(in_row, eb);
        populate_tky_and_keys(&mut krow, eb, &kps, is_d);
        if let Some(cid) = in_row.field("%CID")
            && let Some(cs) = krow.get_mut("%CID")
        {
            *cs = cid.clone();
        }
        if let Some(cid_ref) = in_row.field("%CID_REF")
            && let Some(crs) = krow.get_mut("%CID_REF")
        {
            *crs = cid_ref.clone();
        }
        itab.rows.push(AbapValue::Struct(Box::new(krow)));
    }
    AbapValue::Table(Rc::new(itab))
}

fn count_failed_rows(failed: &AbapValue, alias: &str) -> usize {
    match failed.field(alias) {
        Some(AbapValue::Table(t)) => t.rows.len(),
        _ => 0,
    }
}

fn set_requested_op_flag(req_s: &mut StructValue, op_field: &str, action_name: Option<&str>) {
    let mk_on = AbapValue::Numc {
        digits: "01".into(),
        len: 2,
    };
    if let Some(act) = action_name {
        if let Some(AbapValue::Struct(act_s)) = req_s.get_mut("%ACTION")
            && let Some(aslot) = act_s.get_mut(act)
        {
            *aslot = mk_on;
        }
    } else if let Some(slot) = req_s.get_mut(op_field) {
        *slot = mk_on;
    }
}

fn is_flag_denied(v: &AbapValue) -> bool {
    matches!(v.to_abap_string().trim(), "01" | "1" | "02" | "2")
}

fn extract_flag_disabled(val: &AbapValue, op_field: &str, action_name: Option<&str>) -> bool {
    let feat = val.field("%FEATURES");
    if let Some(act) = action_name {
        let av = feat
            .and_then(|f| f.field("%ACTION"))
            .and_then(|a| a.field(act))
            .filter(|v| !v.is_initial())
            .or_else(|| {
                val.field("%ACTION")
                    .and_then(|a| a.field(act))
                    .filter(|v| !v.is_initial())
            });
        av.is_some_and(is_flag_denied)
    } else {
        let ov = feat
            .and_then(|f| f.field(op_field))
            .filter(|v| !v.is_initial())
            .or_else(|| val.field(op_field).filter(|v| !v.is_initial()));
        ov.is_some_and(is_flag_denied)
    }
}

fn build_static_permissions_global(eb: &RapEntityBehavior) -> StructValue {
    let mut g = initial_struct_value(&eb.derived.requested_features_struct);
    let enabled = AbapValue::Numc {
        digits: "00".into(),
        len: 2,
    };
    let disabled = AbapValue::Numc {
        digits: "01".into(),
        len: 2,
    };
    let mandatory = AbapValue::Numc {
        digits: "02".into(),
        len: 2,
    };
    if let Some(s) = g.get_mut("%CREATE") {
        *s = if eb.has_create {
            enabled.clone()
        } else {
            disabled.clone()
        };
    }
    if let Some(s) = g.get_mut("%UPDATE") {
        *s = if eb.has_update {
            enabled.clone()
        } else {
            disabled.clone()
        };
    }
    if let Some(s) = g.get_mut("%DELETE") {
        *s = if eb.has_delete {
            enabled.clone()
        } else {
            disabled.clone()
        };
    }
    if let Some(AbapValue::Struct(fs)) = g.get_mut("%FIELD") {
        for ro in &eb.readonly_fields {
            if let Some(slot) = fs.get_mut(ro) {
                *slot = disabled.clone();
            }
        }
        for ro_u in &eb.readonly_update_fields {
            if let Some(slot) = fs.get_mut(ro_u)
                && slot.is_initial()
            {
                *slot = disabled.clone();
            }
        }
        for mand in &eb.mandatory_fields {
            if let Some(slot) = fs.get_mut(mand)
                && slot.is_initial()
            {
                *slot = mandatory.clone();
            }
        }
        for mand_c in &eb.mandatory_create_fields {
            if let Some(slot) = fs.get_mut(mand_c)
                && slot.is_initial()
            {
                *slot = mandatory.clone();
            }
        }
    }
    g
}

fn merge_permissions_flags_struct(dst: &mut StructValue, src: &AbapValue) {
    for op in ["%CREATE", "%UPDATE", "%DELETE"] {
        if let Some(sv) = src.field(op).filter(|v| !v.is_initial())
            && let Some(dslot) = dst.get_mut(op)
        {
            *dslot = sv.clone();
        }
    }
    if let (Some(AbapValue::Struct(s_act)), Some(AbapValue::Struct(d_act))) =
        (src.field("%ACTION"), dst.get_mut("%ACTION"))
    {
        for (sf, sv) in s_act.ty.fields.iter().zip(&s_act.fields) {
            if !sv.is_initial()
                && let Some(dslot) = d_act.get_mut(&sf.name)
            {
                *dslot = sv.clone();
            }
        }
    }
    if let (Some(AbapValue::Struct(s_fld)), Some(AbapValue::Struct(d_fld))) =
        (src.field("%FIELD"), dst.get_mut("%FIELD"))
    {
        for (sf, sv) in s_fld.ty.fields.iter().zip(&s_fld.fields) {
            if !sv.is_initial()
                && let Some(dslot) = d_fld.get_mut(&sf.name)
            {
                *dslot = sv.clone();
            }
        }
    }
    if let (Some(AbapValue::Struct(s_asc)), Some(AbapValue::Struct(d_asc))) =
        (src.field("%ASSOC"), dst.get_mut("%ASSOC"))
    {
        for (sf, sv) in s_asc.ty.fields.iter().zip(&s_asc.fields) {
            if !sv.is_initial()
                && let Some(dslot) = d_asc.get_mut(&sf.name)
            {
                *dslot = sv.clone();
            }
        }
    }
}

fn merge_permissions_flags_into_instance_row(irow: &mut StructValue, src: &StructValue) {
    let src_val = AbapValue::Struct(Box::new(src.clone()));
    merge_permissions_flags_struct(irow, &src_val);
    if let Some(AbapValue::Struct(feat)) = irow.get_mut("%FEATURES") {
        merge_permissions_flags_struct(feat, &src_val);
    }
}

fn apply_instance_result_table(
    inst_rows: &mut [StructValue],
    instances: &[TouchedInstance],
    res_val: &AbapValue,
    eb: &RapEntityBehavior,
    with_draft: bool,
) {
    let AbapValue::Table(rtab) = res_val else {
        return;
    };
    for rrow in &rtab.rows {
        let rkeys = extract_keys_from_input(rrow, eb);
        let rdraft = with_draft && extract_is_draft(rrow);
        for (idx, (ik, id)) in instances.iter().enumerate() {
            if *id == rdraft && keys_eq(ik, &rkeys) {
                let dst = &mut inst_rows[idx];
                if let Some(feat_sub) = rrow.field("%FEATURES") {
                    merge_permissions_flags_struct(dst, feat_sub);
                }
                merge_permissions_flags_struct(dst, rrow);
                // Keep `dst-%FEATURES` synchronized with top-level flags
                let sync_snapshot = dst.clone();
                if let Some(AbapValue::Struct(feat_dst)) = dst.get_mut("%FEATURES") {
                    merge_permissions_flags_struct(
                        feat_dst,
                        &AbapValue::Struct(Box::new(sync_snapshot)),
                    );
                }
            }
        }
    }
}

fn clone_modify_op_with_entity(op: &EmlModifyOp, entity: String) -> EmlModifyOp {
    match op {
        EmlModifyOp::Create {
            auto_fill_cid,
            fields,
            rows,
            ..
        } => EmlModifyOp::Create {
            entity,
            auto_fill_cid: *auto_fill_cid,
            fields: fields.clone(),
            rows: rows.clone(),
        },
        EmlModifyOp::CreateByAssoc {
            assoc,
            auto_fill_cid,
            fields,
            rows,
            ..
        } => EmlModifyOp::CreateByAssoc {
            entity,
            assoc: assoc.clone(),
            auto_fill_cid: *auto_fill_cid,
            fields: fields.clone(),
            rows: rows.clone(),
        },
        EmlModifyOp::Update {
            fields,
            set_fields,
            rows,
            ..
        } => EmlModifyOp::Update {
            entity,
            fields: fields.clone(),
            set_fields: *set_fields,
            rows: rows.clone(),
        },
        EmlModifyOp::UpdateByAssoc {
            assoc,
            fields,
            set_fields,
            rows,
            ..
        } => EmlModifyOp::UpdateByAssoc {
            entity,
            assoc: assoc.clone(),
            fields: fields.clone(),
            set_fields: *set_fields,
            rows: rows.clone(),
        },
        EmlModifyOp::Delete { keys, .. } => EmlModifyOp::Delete {
            entity,
            keys: keys.clone(),
        },
        EmlModifyOp::DeleteByAssoc { assoc, keys, .. } => EmlModifyOp::DeleteByAssoc {
            entity,
            assoc: assoc.clone(),
            keys: keys.clone(),
        },
        EmlModifyOp::ExecuteAction {
            action,
            keys,
            result_target,
            ..
        } => EmlModifyOp::ExecuteAction {
            entity,
            action: action.clone(),
            keys: keys.clone(),
            result_target: result_target.clone(),
        },
        other => other.clone(),
    }
}

fn extract_active_control_fields(
    in_row: &AbapValue,
    eb: &RapEntityBehavior,
) -> Option<Vec<String>> {
    let AbapValue::Struct(ctrl) = in_row.field("%CONTROL")? else {
        return None;
    };
    let mut active = Vec::new();
    for (fname, _) in &eb.all_fields {
        if eb.key_fields.contains(fname) {
            continue;
        }
        if let Some(v) = ctrl.get(fname)
            && matches!(v.to_abap_string().trim(), "01" | "1" | "X" | "x")
        {
            active.push(fname.clone());
        }
    }
    (!active.is_empty()).then_some(active)
}

fn should_trigger_on_update(
    on_update: bool,
    trigger_fields: &[String],
    changed_fields: &HashSet<String>,
) -> bool {
    if !trigger_fields.is_empty() {
        trigger_fields.iter().any(|tf| changed_fields.contains(tf))
    } else {
        on_update
    }
}

fn filter_triggered_instances(
    on_create: bool,
    on_update: bool,
    on_delete: bool,
    trigger_fields: &[String],
    created_keys: &[KeyPairs],
    updated_with_fields: &[(KeyPairs, HashSet<String>)],
    deleted_keys: &[KeyPairs],
) -> Vec<TouchedInstance> {
    let mut out: Vec<TouchedInstance> = Vec::new();
    let empty_triggers = !on_create && !on_update && !on_delete && trigger_fields.is_empty();

    if on_create || empty_triggers {
        for ck in created_keys {
            if !out.iter().any(|(ex, _)| keys_eq(ex, ck)) {
                out.push((ck.clone(), false));
            }
        }
    }
    for (uk, chg) in updated_with_fields {
        if (empty_triggers || should_trigger_on_update(on_update, trigger_fields, chg))
            && !out.iter().any(|(ex, _)| keys_eq(ex, uk))
        {
            out.push((uk.clone(), false));
        }
    }
    if on_delete {
        for dk in deleted_keys {
            if !out.iter().any(|(ex, _)| keys_eq(ex, dk)) {
                out.push((dk.clone(), false));
            }
        }
    }
    out
}

fn clear_suppressed_fields(row: &mut StructValue, suppressed: &[String]) {
    for sf in suppressed {
        if let Some(slot) = row.get_mut(sf) {
            *slot = AbapValue::initial_for(&slot.abap_type());
        }
        if let Some(AbapValue::Struct(data_s)) = row.get_mut("%DATA")
            && let Some(dslot) = data_s.get_mut(sf)
        {
            *dslot = AbapValue::initial_for(&dslot.abap_type());
        }
    }
}

fn is_action_requested_in_permissions(req_val: &AbapValue, action_name: &str) -> bool {
    let act_up = action_name.to_ascii_uppercase();
    if let Some(act_struct) = req_val.field("%ACTION")
        && let Some(flag) = act_struct.field(&act_up)
    {
        return !flag.is_initial() && flag.to_abap_string().trim() != "00";
    }
    false
}

fn build_rap_event_payload_table(payloads: &[serde_json::Value]) -> AbapValue {
    let mut col_names: Vec<String> = Vec::new();
    for p in payloads {
        if let Some(obj) = p.as_object() {
            for k in obj.keys() {
                let up = k.to_ascii_uppercase();
                if !col_names.contains(&up) {
                    col_names.push(up);
                }
            }
        }
    }
    if col_names.is_empty() {
        col_names.push("PAYLOAD".into());
    }
    let fields: Vec<StructField> = col_names
        .iter()
        .map(|n| StructField {
            name: n.clone(),
            ty: AbapType::Any,
        })
        .collect();
    let st = Rc::new(StructType {
        name: Some("RAP_EVENT_PAYLOAD".into()),
        fields,
    });
    let tt = Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Struct(Rc::clone(&st)),
        key_fields: Vec::new(),
        unique: false,
        secondary_keys: Vec::new(),
    });
    let mut rows = Vec::with_capacity(payloads.len());
    for p in payloads {
        let mut fvals = Vec::with_capacity(col_names.len());
        for col in &col_names {
            let v = p
                .as_object()
                .and_then(|o| {
                    o.get(col).or_else(|| {
                        o.iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(col))
                            .map(|(_, v)| v)
                    })
                })
                .map(|jv| crate::stdlib_classes::json_to_abap_value(jv, &AbapType::Any))
                .unwrap_or_else(|| {
                    if col == "PAYLOAD" && !p.is_object() {
                        crate::stdlib_classes::json_to_abap_value(p, &AbapType::Any)
                    } else {
                        AbapValue::Str(Rc::from(""))
                    }
                });
            fvals.push(v);
        }
        rows.push(AbapValue::Struct(Box::new(StructValue {
            ty: Rc::clone(&st),
            fields: fvals,
        })));
    }
    AbapValue::Table(Rc::new(ItabData::from_rows(tt, rows)))
}

fn is_etag_conflict(eb: &RapEntityBehavior, in_row: &AbapValue, current_row: &StructValue) -> bool {
    let Some(ef) = &eb.etag_master else {
        return false;
    };
    let Some(cur_val) = current_row.get(ef).filter(|v| !v.is_initial()) else {
        return false;
    };
    let provided = in_row.field(ef).filter(|v| !v.is_initial()).or_else(|| {
        in_row
            .field("%DATA")
            .and_then(|d| d.field(ef))
            .filter(|v| !v.is_initial())
    });
    let Some(prov_val) = provided else {
        return false;
    };
    !prov_val.abap_eq(cur_val)
}

fn make_etag_value(ty: &AbapType, counter: u64) -> AbapValue {
    match ty {
        AbapType::Int4 => AbapValue::Int4(counter as i32),
        AbapType::Int8 => AbapValue::Int8(counter as i64),
        AbapType::Date => AbapValue::Str(Rc::from(format!("202612{:02}", (counter % 28) + 1)))
            .convert_to(ty)
            .unwrap_or_else(|_| AbapValue::initial_for(ty)),
        AbapType::Time => AbapValue::Str(Rc::from(format!("{:06}", counter % 86400)))
            .convert_to(ty)
            .unwrap_or_else(|_| AbapValue::initial_for(ty)),
        AbapType::Numc(len) => {
            let s = format!("{counter:0>width$}", width = *len);
            let digits: String = s
                .chars()
                .rev()
                .take(*len)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            AbapValue::Numc { digits, len: *len }
        }
        AbapType::Char(len) => {
            let s = format!("ETAG-{counter}");
            AbapValue::Char {
                value: s.chars().take(*len).collect(),
                len: *len,
            }
        }
        AbapType::String => AbapValue::Str(Rc::from(format!("ETAG-{counter}"))),
        other => AbapValue::Int8(20_261_231_000_000 + counter as i64)
            .convert_to(other)
            .or_else(|_| AbapValue::Int8(counter as i64).convert_to(other))
            .unwrap_or_else(|_| AbapValue::initial_for(other)),
    }
}

fn resolve_cds_field_for_db_col(
    eb: &RapEntityBehavior,
    db_col: &str,
    cds_schema: &StructType,
) -> String {
    if let Some((cds_col, _)) = eb.field_mapping.iter().find(|(_, d)| d == db_col) {
        return cds_col.clone();
    }
    if cds_schema.fields.iter().any(|f| f.name == db_col) {
        return db_col.to_string();
    }
    if eb.mapping_corresponding {
        let norm_db = db_col.replace('_', "");
        if let Some(f) = cds_schema
            .fields
            .iter()
            .find(|f| f.name.replace('_', "") == norm_db)
        {
            return f.name.clone();
        }
    }
    db_col.to_string()
}

fn resolve_db_col_for_cds_field(
    eb: &RapEntityBehavior,
    cds_col: &str,
    db_schema: &StructType,
) -> String {
    if let Some((_, db_col)) = eb.field_mapping.iter().find(|(c, _)| c == cds_col) {
        return db_col.clone();
    }
    if db_schema.fields.iter().any(|f| f.name == cds_col) {
        return cds_col.to_string();
    }
    if eb.mapping_corresponding {
        let norm_cds = cds_col.replace('_', "");
        if let Some(f) = db_schema
            .fields
            .iter()
            .find(|f| f.name.replace('_', "") == norm_cds)
        {
            return f.name.clone();
        }
    }
    cds_col.to_string()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::rc::Rc;

    use abap_cloud_hir::{SourceFileInput, lower_workspace};
    use abap_cloud_value::AbapValue;

    use crate::{
        JsonKeyMode, RapRaisedEvent, RuntimeContext, Vm, VmConfig, compile_workspace, run_sources,
    };

    fn run_ok_output(files: &[SourceFileInput]) -> String {
        let (ws, res_opt) = run_sources(files, VmConfig::default(), false);
        assert!(!ws.has_errors(), "HIR errors: {:?}", ws.diagnostics);
        let res = res_opt.expect("execution result missing");
        assert!(res.runtime_error.is_none(), "{:?}", res.runtime_error);
        res.console.plain_text()
    }

    fn call_str(vm: &mut Vm<'_>, cls: &str, meth: &str) -> String {
        let r = vm.invoke_script_method(cls, meth, &HashMap::new(), JsonKeyMode::CamelCase);
        assert!(r.ok, "script error in {cls}=>{meth}: {:?}", r.runtime_error);
        r.returning
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default()
    }

    #[test]
    fn gap_rap_03_functions_and_static_action_execution() {
        let files = vec![
            SourceFileInput {
                name: "za_fn_param.ddls.asddls".into(),
                content: "define abstract entity ZA_FN_PARAM { Pct : abap.int4; }\n".into(),
            },
            SourceFileInput {
                name: "za_fn_res.ddls.asddls".into(),
                content: "define abstract entity ZA_FN_RES { Amount : abap.int4; Note : abap.string; }\n"
                    .into(),
            },
            SourceFileInput {
                name: "zi_fn_travel.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_FN_TRAVEL as select from /dmo/travel {
  key travel_id as TravelId,
      total_price as TotalPrice,
      description as Description
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_fn_travel.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_fn_travel unique;
strict ( 2 );

define behavior for ZI_FN_TRAVEL alias Travel
persistent table /dmo/travel
lock master
authorization master ( global )
{
  create;
  update;
  delete;

  function calcDiscount parameter ZA_FN_PARAM result [1] ZA_FN_RES;
  static function getSummary result [1] ZA_FN_RES;
  static action ( authorization : none ) markBatch parameter ZA_FN_PARAM result [1] ZA_FN_RES;

  mapping for /dmo/travel corresponding { TravelId = travel_id; }
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zbp_fn_travel.clas.abap".into(),
                content: r#"
CLASS zbp_fn_travel DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_fn_travel.
ENDCLASS.
CLASS zbp_fn_travel IMPLEMENTATION.
ENDCLASS.

CLASS lhc_fn DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS calcDiscount FOR READ
      IMPORTING keys FOR FUNCTION Travel~calcDiscount RESULT result.
    METHODS getSummary FOR FUNCTION
      IMPORTING keys FOR Travel~getSummary RESULT result.
    METHODS markBatch FOR MODIFY
      IMPORTING keys FOR ACTION Travel~markBatch RESULT result.
ENDCLASS.

CLASS lhc_fn IMPLEMENTATION.
  METHOD calcDiscount.
    READ ENTITIES OF zi_fn_travel IN LOCAL MODE
      ENTITY Travel FIELDS ( TotalPrice ) WITH CORRESPONDING #( keys )
      RESULT DATA(lt_trv).
    LOOP AT keys INTO FINAL(k).
      READ TABLE lt_trv INTO FINAL(t) WITH KEY TravelId = k-TravelId.
      FINAL(lv_disc) = CONV i( t-TotalPrice * k-%param-Pct / 100 ).
      APPEND VALUE #( %tky = k-%tky
                      %param = VALUE #( Amount = lv_disc Note = 'DISCOUNTED' ) ) TO result.
    ENDLOOP.
  ENDMETHOD.

  METHOD getSummary.
    APPEND VALUE #( %param = VALUE #( Amount = 42 Note = 'STATIC_SUMMARY' ) ) TO result.
  ENDMETHOD.

  METHOD markBatch.
    LOOP AT keys INTO FINAL(k).
      APPEND VALUE #( %cid = k-%cid
                      %param = VALUE #( Amount = k-%param-Pct Note = 'BATCH_OK' ) ) TO result.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_fn_runner.clas.abap".into(),
                content: r#"
CLASS zcl_fn_runner DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_fn_runner IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT SINGLE travel_id FROM /dmo/travel INTO @DATA(lv_id) WHERE total_price > 0.
    READ ENTITIES OF zi_fn_travel
      ENTITY Travel
        EXECUTE calcDiscount
        FROM VALUE #( ( TravelId = lv_id %param = VALUE #( Pct = 10 ) ) )
        RESULT DATA(lt_fn_res)
      FAILED DATA(lt_fail).
    out->write( |FN={ lt_fn_res[ 1 ]-%param-Note } AMT_GT0={ xsdbool( lt_fn_res[ 1 ]-%param-Amount > 0 ) }| ).

    READ ENTITIES OF zi_fn_travel
      ENTITY Travel
        EXECUTE getSummary
        FROM VALUE #( ( %cid = 'S1' ) )
        RESULT DATA(lt_sum).
    out->write( |STATIC_FN={ lt_sum[ 1 ]-%param-Note }:{ lt_sum[ 1 ]-%param-Amount }| ).

    MODIFY ENTITIES OF zi_fn_travel
      ENTITY Travel
        EXECUTE markBatch
        FROM VALUE #( ( %cid = 'B1' %param = VALUE #( Pct = 25 ) ) )
        RESULT DATA(lt_act).
    out->write( |STATIC_ACT={ lt_act[ 1 ]-%param-Note }:{ lt_act[ 1 ]-%param-Amount }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ];

        let out = run_ok_output(&files);
        assert!(out.contains("FN=DISCOUNTED AMT_GT0=X"), "{out}");
        assert!(out.contains("STATIC_FN=STATIC_SUMMARY:42"), "{out}");
        assert!(out.contains("STATIC_ACT=BATCH_OK:25"), "{out}");
    }

    #[test]
    fn gap_rap_04_field_characteristics_and_mapping_corresponding() {
        let files = vec![
            SourceFileInput {
                name: "zi_fc_travel.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_FC_TRAVEL as select from /dmo/travel {
  key travel_id as TravelId,
      agency_id as AgencyId,
      customer_id as CustomerId,
      total_price as TotalPrice,
      currency_code as CurrencyCode,
      description as Description,
      overall_status as OverallStatus
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_fc_travel.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_fc_travel unique;
strict ( 2 );

define behavior for ZI_FC_TRAVEL alias Travel
persistent table /dmo/travel
lock master
authorization master ( global )
{
  create;
  update;
  delete;

  field ( readonly, numbering : managed ) TravelId;
  field ( readonly : update ) AgencyId;
  field ( mandatory : create ) CustomerId;
  field ( suppress ) OverallStatus;

  mapping for /dmo/travel corresponding
  {
    TravelId = travel_id;
  }
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_fc_runner.clas.abap".into(),
                content: r#"
CLASS zcl_fc_runner DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_fc_runner IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. External CREATE missing mandatory : create field CustomerId -> must fail!
    MODIFY ENTITIES OF zi_fc_travel
      ENTITY Travel
        CREATE FIELDS ( AgencyId Description )
        WITH VALUE #( ( %cid = 'BAD' AgencyId = '070001' Description = 'No customer' ) )
      MAPPED DATA(m_bad) FAILED DATA(f_bad).
    out->write( |MAND_CREATE_FAIL={ lines( f_bad-travel ) }| ).

    " 2. External CREATE with CustomerId + AgencyId + suppressed OverallStatus
    MODIFY ENTITIES OF zi_fc_travel
      ENTITY Travel
        CREATE FIELDS ( AgencyId CustomerId TotalPrice CurrencyCode Description OverallStatus )
        WITH VALUE #( ( %cid = 'C1'
                        AgencyId = '070001'
                        CustomerId = '000001'
                        TotalPrice = 321
                        CurrencyCode = 'EUR'
                        Description = 'Initial'
                        OverallStatus = 'X' ) )
      MAPPED DATA(m_ok) FAILED DATA(f_ok).
    FINAL(lv_id) = m_ok-travel[ 1 ]-TravelId.

    " 3. External UPDATE tries to overwrite readonly : update AgencyId -> AgencyId preserved, Description updated!
    MODIFY ENTITIES OF zi_fc_travel
      ENTITY Travel
        UPDATE FIELDS ( AgencyId Description )
        WITH VALUE #( ( TravelId = lv_id AgencyId = '070099' Description = 'Updated' ) )
      FAILED DATA(f_upd).

    READ ENTITIES OF zi_fc_travel IN LOCAL MODE
      ENTITY Travel ALL FIELDS WITH VALUE #( ( TravelId = lv_id ) )
      RESULT DATA(lt_local_before).
    out->write( |RO_UPD_KEPT={ lt_local_before[ 1 ]-AgencyId } DESC={ lt_local_before[ 1 ]-Description } SUPP_CREATE_INIT={ xsdbool( lt_local_before[ 1 ]-OverallStatus IS INITIAL ) }| ).

    " 4. Local mode can set suppressed OverallStatus; external READ still hides it!
    MODIFY ENTITIES OF zi_fc_travel IN LOCAL MODE
      ENTITY Travel UPDATE FIELDS ( OverallStatus )
      WITH VALUE #( ( TravelId = lv_id OverallStatus = 'A' ) ).

    READ ENTITIES OF zi_fc_travel
      ENTITY Travel ALL FIELDS WITH VALUE #( ( TravelId = lv_id ) )
      RESULT DATA(lt_ext).
    READ ENTITIES OF zi_fc_travel IN LOCAL MODE
      ENTITY Travel ALL FIELDS WITH VALUE #( ( TravelId = lv_id ) )
      RESULT DATA(lt_loc).
    out->write( |EXT_SUPP_INIT={ xsdbool( lt_ext[ 1 ]-OverallStatus IS INITIAL ) } LOC_SUPP={ lt_loc[ 1 ]-OverallStatus }| ).

    " 5. Commit persists via `mapping for /dmo/travel corresponding`!
    COMMIT ENTITIES.
    SELECT SINGLE agency_id, customer_id, currency_code, description
      FROM /dmo/travel
      WHERE travel_id = @lv_id
      INTO @DATA(ls_db).
    out->write( |DB={ ls_db-agency_id }/{ ls_db-customer_id }/{ ls_db-currency_code }/{ ls_db-description }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ];

        let out = run_ok_output(&files);
        assert!(out.contains("MAND_CREATE_FAIL=1"), "{out}");
        assert!(
            out.contains("RO_UPD_KEPT=070001 DESC=Updated SUPP_CREATE_INIT=X"),
            "{out}"
        );
        assert!(out.contains("EXT_SUPP_INIT=X LOC_SUPP=A"), "{out}");
        assert!(out.contains("DB=070001/000001/EUR/Updated"), "{out}");
    }

    #[test]
    fn gap_rap_05_determination_and_validation_field_and_delete_triggers() {
        let files = vec![
            SourceFileInput {
                name: "zi_trg_travel.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_TRG_TRAVEL as select from /dmo/travel {
  key travel_id as TravelId,
      begin_date as BeginDate,
      end_date as EndDate,
      total_price as TotalPrice,
      description as Description
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_trg_travel.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_trg_travel unique;
strict ( 2 );

define behavior for ZI_TRG_TRAVEL alias Travel
persistent table /dmo/travel
lock master
authorization master ( global )
{
  create;
  update;
  delete;

  field ( readonly, numbering : managed ) TravelId;

  determination onPriceChange on modify { field TotalPrice; }
  determination onDeleteLog on modify { delete; }
  validation checkDates on save { create; field BeginDate, EndDate; }
  validation guardDelete on save { delete; }

  mapping for /dmo/travel corresponding { TravelId = travel_id; }
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zbp_trg_travel.clas.abap".into(),
                content: r#"
CLASS zbp_trg_travel DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_trg_travel.
ENDCLASS.
CLASS zbp_trg_travel IMPLEMENTATION.
ENDCLASS.

CLASS lcl_trg_log DEFINITION PUBLIC CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-DATA gv_price_det_hits TYPE i VALUE 0.
    CLASS-DATA gv_del_det_hits   TYPE i VALUE 0.
    CLASS-DATA gv_dates_val_hits TYPE i VALUE 0.
    CLASS-DATA gv_del_val_hits   TYPE i VALUE 0.
ENDCLASS.
CLASS lcl_trg_log IMPLEMENTATION.
ENDCLASS.

CLASS lhc_trg DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS onPriceChange FOR DETERMINE ON MODIFY
      IMPORTING keys FOR Travel~onPriceChange.
    METHODS onDeleteLog FOR DETERMINE ON MODIFY
      IMPORTING keys FOR Travel~onDeleteLog.
    METHODS checkDates FOR VALIDATE ON SAVE
      IMPORTING keys FOR Travel~checkDates.
    METHODS guardDelete FOR VALIDATE ON SAVE
      IMPORTING keys FOR Travel~guardDelete.
ENDCLASS.

CLASS lhc_trg IMPLEMENTATION.
  METHOD onPriceChange.
    lcl_trg_log=>gv_price_det_hits += lines( keys ).
  ENDMETHOD.

  METHOD onDeleteLog.
    lcl_trg_log=>gv_del_det_hits += lines( keys ).
  ENDMETHOD.

  METHOD checkDates.
    lcl_trg_log=>gv_dates_val_hits += lines( keys ).
    READ ENTITIES OF zi_trg_travel IN LOCAL MODE
      ENTITY Travel FIELDS ( BeginDate EndDate ) WITH CORRESPONDING #( keys )
      RESULT DATA(lt_t).
    LOOP AT lt_t INTO FINAL(t).
      IF t-EndDate < t-BeginDate.
        APPEND VALUE #( %tky = t-%tky ) TO failed-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.

  METHOD guardDelete.
    lcl_trg_log=>gv_del_val_hits += lines( keys ).
    LOOP AT keys INTO FINAL(k).
      SELECT SINGLE description FROM /dmo/travel WHERE travel_id = @k-TravelId INTO @DATA(lv_desc).
      IF lv_desc = 'PROTECTED'.
        APPEND VALUE #( %tky = k-%tky ) TO failed-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_trg_runner.clas.abap".into(),
                content: r#"
CLASS zcl_trg_runner DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_trg_runner IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. Create a valid protected row + commit (checkDates fires once on create)
    MODIFY ENTITIES OF zi_trg_travel
      ENTITY Travel
        CREATE FIELDS ( BeginDate EndDate TotalPrice Description )
        WITH VALUE #( ( %cid = 'C1' BeginDate = '20260601' EndDate = '20260610' TotalPrice = 100 Description = 'PROTECTED' ) )
      MAPPED DATA(m1).
    FINAL(lv_id) = m1-travel[ 1 ]-TravelId.
    COMMIT ENTITIES.
    out->write( |AFTER_CREATE price={ lcl_trg_log=>gv_price_det_hits } dates={ lcl_trg_log=>gv_dates_val_hits }| ).

    " 2. Update ONLY Description -> neither onPriceChange nor checkDates should fire!
    MODIFY ENTITIES OF zi_trg_travel
      ENTITY Travel
        UPDATE FIELDS ( Description )
        WITH VALUE #( ( TravelId = lv_id Description = 'PROTECTED' ) ).
    COMMIT ENTITIES.
    out->write( |AFTER_DESC_UPD price={ lcl_trg_log=>gv_price_det_hits } dates={ lcl_trg_log=>gv_dates_val_hits }| ).

    " 3. Update TotalPrice via %CONTROL -> onPriceChange fires!
    MODIFY ENTITIES OF zi_trg_travel
      ENTITY Travel
        UPDATE FROM VALUE #( ( TravelId = lv_id TotalPrice = 250 %control = VALUE #( TotalPrice = if_abap_behv=>mk-on ) ) ).
    COMMIT ENTITIES.
    out->write( |AFTER_PRICE_UPD price={ lcl_trg_log=>gv_price_det_hits } dates={ lcl_trg_log=>gv_dates_val_hits }| ).

    " 4. Delete PROTECTED row -> onDeleteLog fires on modify, guardDelete blocks commit!
    MODIFY ENTITIES OF zi_trg_travel
      ENTITY Travel
        DELETE FROM VALUE #( ( TravelId = lv_id ) ).
    COMMIT ENTITIES FAILED DATA(f_del).
    out->write( |AFTER_DEL del_det={ lcl_trg_log=>gv_del_det_hits } del_val={ lcl_trg_log=>gv_del_val_hits } fail={ lines( f_del-travel ) } subrc={ sy-subrc }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ];

        let out = run_ok_output(&files);
        assert!(out.contains("AFTER_CREATE price=0 dates=1"), "{out}");
        assert!(out.contains("AFTER_DESC_UPD price=0 dates=1"), "{out}");
        assert!(out.contains("AFTER_PRICE_UPD price=1 dates=1"), "{out}");
        assert!(
            out.contains("AFTER_DEL del_det=1 del_val=1 fail=1 subrc=4"),
            "{out}"
        );
    }

    #[test]
    fn gap_rap_06_for_global_features_and_derived_path_assoc_global() {
        let files = vec![
            SourceFileInput {
                name: "zi_gf_travel.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_GF_TRAVEL as select from /dmo/travel
  composition [0..*] of ZI_GF_BOOKING as _Booking
{
  key travel_id as TravelId,
      description as Description,
      _Booking
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_gf_booking.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_GF_BOOKING as select from /dmo/booking
  association to parent ZI_GF_TRAVEL as _Travel on $projection.TravelId = _Travel.TravelId
{
  key travel_id as TravelId,
  key booking_id as BookingId,
      _Travel
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_gf_travel.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_gf_travel unique;
strict ( 2 );

define behavior for ZI_GF_TRAVEL alias Travel
persistent table /dmo/travel
lock master
authorization master ( global )
{
  create ( features : global );
  update;
  delete;
  action ( features : global ) acceptTravel result [1] $self;
  association _Booking { create; }
}

define behavior for ZI_GF_BOOKING alias Booking
persistent table /dmo/booking
lock dependent by _Travel
authorization dependent by _Travel
{
  update;
  delete;
  association _Travel;
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zbp_gf_travel.clas.abap".into(),
                content: r#"
CLASS zbp_gf_travel DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_gf_travel.
ENDCLASS.
CLASS zbp_gf_travel IMPLEMENTATION.
ENDCLASS.

CLASS lhc_gf DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS get_global_features FOR GLOBAL FEATURES
      IMPORTING REQUEST requested_features FOR Travel RESULT result.
ENDCLASS.

CLASS lhc_gf IMPLEMENTATION.
  METHOD get_global_features.
    result-%create = if_abap_behv=>fc-o-disabled.
    result-%action-acceptTravel = if_abap_behv=>fc-o-disabled.
    result-%assoc-_Booking = if_abap_behv=>fc-o-disabled.
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_gf_runner.clas.abap".into(),
                content: r#"
CLASS zcl_gf_runner DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_gf_runner IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    GET PERMISSIONS ONLY GLOBAL FEATURES OF zi_gf_travel
      ENTITY Travel
      REQUEST VALUE #( %create = if_abap_behv=>mk-on
                       %action-acceptTravel = if_abap_behv=>mk-on
                       %assoc-_Booking = if_abap_behv=>mk-on )
      RESULT DATA(ls_perm).
    out->write( |G_CREATE={ ls_perm-%global-%create } G_ACT={ ls_perm-%global-%action-accepttravel } G_ASSOC={ ls_perm-%global-%assoc-_booking }| ).

    " Verify %PATH on RESPONSE FOR REPORTED
    DATA ls_rep TYPE RESPONSE FOR REPORTED zi_gf_travel.
    APPEND VALUE #( TravelId = '00000001' BookingId = '0001'
                    %path = VALUE #( travel = VALUE #( TravelId = '00000001' ) ) )
      TO ls_rep-booking.
    out->write( |PATH_TRV={ ls_rep-booking[ 1 ]-%path-travel-travelid }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ];

        let out = run_ok_output(&files);
        assert!(out.contains("G_CREATE=01 G_ACT=01 G_ASSOC=01"), "{out}");
        assert!(out.contains("PATH_TRV=00000001"), "{out}");
    }

    #[test]
    fn gap_rap_07_privileged_dynamic_eml_and_commit_begin_end() {
        let files = vec![
            SourceFileInput {
                name: "zi_dyn_travel.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #CHECK
define root view entity ZI_DYN_TRAVEL as select from /dmo/travel {
  key travel_id as TravelId,
      agency_id as AgencyId,
      description as Description
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_dyn_travel.dcls.asdcls".into(),
                content: r#"
@MappingRole: true
define role ZI_DYN_TRAVEL {
  grant select on ZI_DYN_TRAVEL where AgencyId = '070001';
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_dyn_travel.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_dyn_travel unique;
strict ( 2 );
with privileged mode;

define behavior for ZI_DYN_TRAVEL alias Travel
persistent table /dmo/travel
lock master
authorization master ( global )
{
  create;
  update;
  delete;
  field ( readonly, numbering : managed ) TravelId;
  mapping for /dmo/travel corresponding { TravelId = travel_id; }
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_dyn_runner.clas.abap".into(),
                content: r#"
CLASS zcl_dyn_runner DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_dyn_runner IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. DCL blocks external CREATE for unauthorized AgencyId = '070002'
    MODIFY ENTITIES OF zi_dyn_travel
      ENTITY Travel CREATE FIELDS ( AgencyId Description )
      WITH VALUE #( ( %cid = 'U1' AgencyId = '070002' Description = 'Blocked' ) )
      FAILED DATA(f_dcl).
    out->write( |DCL_CREATE_FAIL={ f_dcl-travel[ 1 ]-%fail-cause }| ).

    " 2. PRIVILEGED bypasses DCL on CREATE & READ!
    MODIFY ENTITIES OF zi_dyn_travel PRIVILEGED
      ENTITY Travel CREATE FIELDS ( AgencyId Description )
      WITH VALUE #( ( %cid = 'P1' AgencyId = '070002' Description = 'PrivCreated' ) )
      MAPPED DATA(m_priv) FAILED DATA(f_priv).
    FINAL(lv_priv_id) = m_priv-travel[ 1 ]-TravelId.

    " External non-privileged READ of '070002' fails with UNAUTHORIZED
    READ ENTITIES OF zi_dyn_travel
      ENTITY Travel ALL FIELDS WITH VALUE #( ( TravelId = lv_priv_id ) )
      RESULT DATA(r_blocked) FAILED DATA(f_rd_blk).
    out->write( |DCL_READ_FAIL={ f_rd_blk-travel[ 1 ]-%fail-cause } ROWS={ lines( r_blocked ) }| ).

    " PRIVILEGED READ succeeds!
    READ ENTITIES OF zi_dyn_travel PRIVILEGED
      ENTITY Travel ALL FIELDS WITH VALUE #( ( TravelId = lv_priv_id ) )
      RESULT DATA(r_priv).
    out->write( |PRIV_READ={ r_priv[ 1 ]-Description }| ).

    " 3. Single-statement COMMIT ENTITIES BEGIN OF ... RESPONSE OF ... END OF ...
    COMMIT ENTITIES BEGIN OF zi_dyn_travel
      RESPONSE OF zi_dyn_travel
      FAILED DATA(fc1)
      REPORTED DATA(rc1)
      END OF zi_dyn_travel.
    out->write( |COMMIT1_SUBRC={ sy-subrc }| ).

    " 4. Dynamic entity name ENTITY (lv_ent) in MODIFY + READ!
    DATA(lv_ent) = `TRAVEL`.
    MODIFY ENTITIES OF zi_dyn_travel PRIVILEGED
      ENTITY (lv_ent) UPDATE FIELDS ( Description )
      WITH VALUE #( ( TravelId = lv_priv_id Description = 'DynEntityUpdated' ) ).
    READ ENTITIES OF zi_dyn_travel PRIVILEGED
      ENTITY (lv_ent) ALL FIELDS WITH VALUE #( ( TravelId = lv_priv_id ) )
      RESULT DATA(r_dyn_ent).
    out->write( |DYN_ENT={ r_dyn_ent[ 1 ]-Description }| ).

    " 5. Dynamic EML: MODIFY ENTITIES OPERATIONS & READ ENTITIES OPERATIONS!
    DATA lt_upd TYPE TABLE FOR UPDATE zi_dyn_travel.
    lt_upd = VALUE #( ( TravelId = lv_priv_id Description = 'DynOpsUpdated' ) ).
    DATA lt_changes TYPE abp_behv_changes_tab.
    APPEND VALUE #( op = if_abap_behv=>op-m-update
                    entity_name = 'ZI_DYN_TRAVEL'
                    instances = REF #( lt_upd ) ) TO lt_changes.
    MODIFY ENTITIES PRIVILEGED OPERATIONS lt_changes FAILED DATA(f_dyn_m).

    DATA lt_keys TYPE TABLE FOR READ IMPORT zi_dyn_travel.
    lt_keys = VALUE #( ( TravelId = lv_priv_id ) ).
    DATA lt_res TYPE TABLE FOR READ RESULT zi_dyn_travel.
    DATA lt_retrievals TYPE abp_behv_retrievals_tab.
    APPEND VALUE #( op = if_abap_behv=>op-r-read
                    entity_name = 'ZI_DYN_TRAVEL'
                    instances = REF #( lt_keys )
                    results = REF #( lt_res ) ) TO lt_retrievals.
    READ ENTITIES PRIVILEGED OPERATIONS lt_retrievals FAILED DATA(f_dyn_r).
    out->write( |DYN_OPS={ lt_res[ 1 ]-Description }| ).

    " 6. Multi-statement COMMIT ENTITIES BEGIN ... . ... COMMIT ENTITIES END.
    DATA lv_after_begin TYPE i VALUE 0.
    COMMIT ENTITIES BEGIN OF zi_dyn_travel
      RESPONSE OF zi_dyn_travel
      FAILED DATA(fc2)
      REPORTED DATA(rc2).
      lv_after_begin = 99.
    COMMIT ENTITIES END OF zi_dyn_travel.
    out->write( |COMMIT2_SUBRC={ sy-subrc } BODY={ lv_after_begin }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ];

        let out = run_ok_output(&files);
        assert!(out.contains("DCL_CREATE_FAIL=UNAUTHORIZED"), "{out}");
        assert!(out.contains("DCL_READ_FAIL=UNAUTHORIZED ROWS=0"), "{out}");
        assert!(out.contains("PRIV_READ=PrivCreated"), "{out}");
        assert!(out.contains("COMMIT1_SUBRC=0"), "{out}");
        assert!(out.contains("DYN_ENT=DynEntityUpdated"), "{out}");
        assert!(out.contains("DYN_OPS=DynOpsUpdated"), "{out}");
        assert!(out.contains("COMMIT2_SUBRC=0 BODY=99"), "{out}");
    }

    #[test]
    fn gap_rap_08_locks_etag_draft_rollback_cleanup_finalize_and_event_listener() {
        let files = vec![
            SourceFileInput {
                name: "z_d_luw_trv.tabl.abap".into(),
                content: r#"
define table z_d_luw_trv {
  key travel_id   : /dmo/travel_id not null;
      description : /dmo/description;
      etag_ver    : abap.int4;
}
"#
                .into(),
            },
            SourceFileInput {
                name: "z_luw_trv.tabl.abap".into(),
                content: r#"
define table z_luw_trv {
  key travel_id   : /dmo/travel_id not null;
      description : /dmo/description;
      etag_ver    : abap.int4;
}
"#
                .into(),
            },
            SourceFileInput {
                name: "z_luw_bkg.tabl.abap".into(),
                content: r#"
define table z_luw_bkg {
  key travel_id  : /dmo/travel_id not null;
  key booking_id : /dmo/booking_id not null;
      carrier_id : /dmo/carrier_id;
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_luw_trv.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_LUW_TRV as select from z_luw_trv
  composition [0..*] of ZI_LUW_BKG as _Booking
{
  key travel_id   as TravelId,
      description as Description,
      etag_ver    as EtagVer,
      _Booking
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_luw_bkg.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_LUW_BKG as select from z_luw_bkg
  association to parent ZI_LUW_TRV as _Travel on $projection.TravelId = _Travel.TravelId
{
  key travel_id  as TravelId,
  key booking_id as BookingId,
      carrier_id as CarrierId,
      _Travel
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_luw_trv.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_luw_trv unique;
strict ( 2 );
with draft;

define behavior for ZI_LUW_TRV alias Travel
persistent table z_luw_trv
draft table z_d_luw_trv
with additional save
lock master total etag EtagVer
etag master EtagVer
authorization master ( global )
{
  create;
  update;
  delete;
  field ( readonly, numbering : managed ) TravelId;
  event TravelSaved;
  association _Booking { create; with draft; }

  draft action Edit;
  draft action Activate optimized;
  draft action Discard;
  draft action Resume;
  draft determine action Prepare { }

  mapping for z_luw_trv corresponding
  {
    TravelId = travel_id;
    EtagVer  = etag_ver;
  }
}

define behavior for ZI_LUW_BKG alias Booking
persistent table z_luw_bkg
lock dependent by _Travel
authorization dependent by _Travel
{
  update;
  delete;
  association _Travel;
  mapping for z_luw_bkg corresponding
  {
    TravelId = travel_id;
    BookingId = booking_id;
    CarrierId = carrier_id;
  }
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zbp_luw_trv.clas.abap".into(),
                content: r#"
CLASS zbp_luw_trv DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_luw_trv.
ENDCLASS.
CLASS zbp_luw_trv IMPLEMENTATION.
ENDCLASS.

CLASS lcl_luw_state DEFINITION PUBLIC CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-DATA gv_fail_check TYPE abap_bool VALUE abap_false.
    CLASS-DATA gv_cleanup_finalize_count TYPE i VALUE 0.
ENDCLASS.
CLASS lcl_luw_state IMPLEMENTATION.
ENDCLASS.

CLASS lsc_luw DEFINITION INHERITING FROM cl_abap_behavior_saver.
  PROTECTED SECTION.
    METHODS check_before_save REDEFINITION.
    METHODS cleanup_finalize REDEFINITION.
    METHODS save_modified REDEFINITION.
ENDCLASS.

CLASS lsc_luw IMPLEMENTATION.
  METHOD check_before_save.
    IF lcl_luw_state=>gv_fail_check = abap_true.
      APPEND VALUE #( TravelId = '00000001' ) TO failed-travel.
    ENDIF.
  ENDMETHOD.

  METHOD cleanup_finalize.
    lcl_luw_state=>gv_cleanup_finalize_count += 1.
  ENDMETHOD.

  METHOD save_modified.
    IF create-travel IS NOT INITIAL.
      RAISE ENTITY EVENT zi_luw_trv~TravelSaved
        FROM VALUE #( FOR c IN create-travel ( TravelId = c-TravelId ) ).
    ENDIF.
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_luw_runner.clas.abap".into(),
                content: r#"
CLASS zcl_luw_runner DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS test_etag_and_events RETURNING VALUE(rv_out) TYPE string.
    CLASS-METHODS test_draft_rollback RETURNING VALUE(rv_out) TYPE string.
    CLASS-METHODS test_cleanup_finalize RETURNING VALUE(rv_out) TYPE string.
    CLASS-METHODS test_lock_delegation RETURNING VALUE(rv_out) TYPE string.
    CLASS-METHODS test_lock_conflict RETURNING VALUE(rv_out) TYPE string.
ENDCLASS.

CLASS zcl_luw_runner IMPLEMENTATION.
  METHOD test_etag_and_events.
    " 1. Create active Travel + child Booking -> auto-stamps ETag v1 and raises event on commit
    MODIFY ENTITIES OF zi_luw_trv
      ENTITY Travel
        CREATE FIELDS ( Description )
        WITH VALUE #( ( %cid = 'T1' Description = 'V1' ) )
        CREATE BY \_Booking FIELDS ( CarrierId )
        WITH VALUE #( ( %cid_ref = 'T1' %target = VALUE #( ( %cid = 'B1' CarrierId = 'LH' ) ) ) )
      MAPPED DATA(m).
    FINAL(lv_id) = m-travel[ 1 ]-TravelId.
    COMMIT ENTITIES.

    READ ENTITIES OF zi_luw_trv
      ENTITY Travel ALL FIELDS WITH VALUE #( ( TravelId = lv_id ) )
      RESULT DATA(r1).
    FINAL(lv_etag1) = r1[ 1 ]-EtagVer.

    " 2. First update advances ETag to v2
    MODIFY ENTITIES OF zi_luw_trv
      ENTITY Travel UPDATE FIELDS ( Description )
      WITH VALUE #( ( TravelId = lv_id Description = 'V2' EtagVer = lv_etag1 ) )
      FAILED DATA(f_u1).
    READ ENTITIES OF zi_luw_trv
      ENTITY Travel ALL FIELDS WITH VALUE #( ( TravelId = lv_id ) )
      RESULT DATA(r2).
    FINAL(lv_etag2) = r2[ 1 ]-EtagVer.

    " 3. Stale update with ETag v1 -> fails with CONFLICT!
    MODIFY ENTITIES OF zi_luw_trv
      ENTITY Travel UPDATE FIELDS ( Description )
      WITH VALUE #( ( TravelId = lv_id Description = 'STALE' EtagVer = lv_etag1 ) )
      FAILED DATA(f_stale).
    READ ENTITIES OF zi_luw_trv
      ENTITY Travel ALL FIELDS WITH VALUE #( ( TravelId = lv_id ) )
      RESULT DATA(r3).
    COMMIT ENTITIES.

    rv_out = |E1={ lv_etag1 } E2={ lv_etag2 } STALE={ f_stale-travel[ 1 ]-%fail-cause } DESC={ r3[ 1 ]-Description }|.
  ENDMETHOD.

  METHOD test_draft_rollback.
    " Create a draft row (syncs into z_d_luw_trv), then ROLLBACK ENTITIES must restore z_d_luw_trv!
    MODIFY ENTITIES OF zi_luw_trv
      ENTITY Travel
        CREATE FIELDS ( Description )
        WITH VALUE #( ( %cid = 'D1' %is_draft = if_abap_behv=>mk-on Description = 'TempDraft' ) ).
    SELECT COUNT( * ) FROM z_d_luw_trv INTO @DATA(lv_before_rb).
    ROLLBACK ENTITIES.
    SELECT COUNT( * ) FROM z_d_luw_trv INTO @DATA(lv_after_rb).
    rv_out = |BEFORE_RB={ lv_before_rb } AFTER_RB={ lv_after_rb }|.
  ENDMETHOD.

  METHOD test_cleanup_finalize.
    lcl_luw_state=>gv_fail_check = abap_true.
    MODIFY ENTITIES OF zi_luw_trv
      ENTITY Travel CREATE FIELDS ( Description )
      WITH VALUE #( ( %cid = 'F1' Description = 'WillFailCheck' ) ).
    COMMIT ENTITIES FAILED DATA(f_cf).
    FINAL(lv_subrc) = sy-subrc.
    lcl_luw_state=>gv_fail_check = abap_false.
    ROLLBACK ENTITIES.
    rv_out = |CF_SUBRC={ lv_subrc } CF_COUNT={ lcl_luw_state=>gv_cleanup_finalize_count }|.
  ENDMETHOD.

  METHOD test_lock_delegation.
    SELECT SINGLE travel_id, booking_id FROM z_luw_bkg INTO @DATA(ls_b).
    SET LOCKS OF zi_luw_trv
      ENTITY Booking FROM VALUE #( ( TravelId = ls_b-travel_id BookingId = ls_b-booking_id ) )
      FAILED DATA(f_lk).
    rv_out = |LK_FAIL={ lines( f_lk-booking ) } ID={ ls_b-travel_id }|.
  ENDMETHOD.

  METHOD test_lock_conflict.
    SELECT SINGLE travel_id, booking_id FROM z_luw_bkg INTO @DATA(ls_b).
    SET LOCKS OF zi_luw_trv
      ENTITY Booking FROM VALUE #( ( TravelId = ls_b-travel_id BookingId = ls_b-booking_id ) )
      FAILED DATA(f_lk).
    MODIFY ENTITIES OF zi_luw_trv
      ENTITY Travel UPDATE FIELDS ( Description )
      WITH VALUE #( ( TravelId = ls_b-travel_id Description = 'BlockedByLock' ) )
      FAILED DATA(f_upd).
    rv_out = |LK_CAUSE={ f_lk-booking[ 1 ]-%fail-cause } UPD_CAUSE={ f_upd-travel[ 1 ]-%fail-cause }|.
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ];

        let ws = lower_workspace(&files);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &RuntimeContext::default());

        // Subscribe deterministic business event listener!
        let observed: Rc<RefCell<Vec<RapRaisedEvent>>> = Rc::new(RefCell::new(Vec::new()));
        let obs_clone = Rc::clone(&observed);
        vm.add_rap_event_listener(move |ev| {
            obs_clone.borrow_mut().push(ev.clone());
        });

        // 1. ETag optimistic concurrency + event listener callback
        let r1 = call_str(&mut vm, "ZCL_LUW_RUNNER", "TEST_ETAG_AND_EVENTS");
        assert_eq!(r1, "E1=1 E2=2 STALE=CONFLICT DESC=V2");
        assert_eq!(observed.borrow().len(), 1);
        assert_eq!(observed.borrow()[0].event, "TRAVELSAVED");
        assert!(observed.borrow()[0].committed);
        assert_eq!(vm.committed_rap_events().len(), 1);

        // 2. Draft ROLLBACK ENTITIES restores `z_d_luw_trv` in `self.db`!
        let r2 = call_str(&mut vm, "ZCL_LUW_RUNNER", "TEST_DRAFT_ROLLBACK");
        assert_eq!(r2, "BEFORE_RB=1 AFTER_RB=0");

        // 3. CLEANUP_FINALIZE invoked when CHECK_BEFORE_SAVE fails!
        let r3 = call_str(&mut vm, "ZCL_LUW_RUNNER", "TEST_CLEANUP_FINALIZE");
        assert_eq!(r3, "CF_SUBRC=4 CF_COUNT=1");

        // 4. `SET LOCKS` on child `Booking` delegates lock to root `ZI_LUW_TRV`!
        let r4 = call_str(&mut vm, "ZCL_LUW_RUNNER", "TEST_LOCK_DELEGATION");
        assert!(r4.starts_with("LK_FAIL=0 ID="), "{r4}");
        let tid = r4.strip_prefix("LK_FAIL=0 ID=").unwrap().to_string();
        let tid_key = vec![(
            "TRAVELID".to_string(),
            AbapValue::Numc {
                digits: tid.clone(),
                len: 8,
            },
        )];
        assert!(
            vm.is_rap_key_locked("ZI_LUW_TRV", &tid_key),
            "lock on child Booking must delegate to root ZI_LUW_TRV"
        );

        // 5. External lock conflict on root `ZI_LUW_TRV` rejects both child `SET LOCKS` and root `UPDATE` with `LOCKED`!
        vm.register_rap_lock_conflict("ZI_LUW_TRV", tid_key.clone());
        let r5 = call_str(&mut vm, "ZCL_LUW_RUNNER", "TEST_LOCK_CONFLICT");
        assert_eq!(r5, "LK_CAUSE=LOCKED UPD_CAUSE=LOCKED");
        vm.clear_rap_lock_conflicts();
    }

    #[test]
    fn rap_bdef_enforcement_interface_etag_auth_dep_default_fn_events_and_debug_trace() {
        let files = vec![
            SourceFileInput {
                name: "z_enf_trv.tabl.abap".into(),
                content: r#"
define table z_enf_trv {
  key travel_id   : /dmo/travel_id not null;
      description : /dmo/description;
      status      : abap.char(1);
      etag_ver    : abap.int4;
}
"#
                .into(),
            },
            SourceFileInput {
                name: "z_enf_bkg.tabl.abap".into(),
                content: r#"
define table z_enf_bkg {
  key travel_id  : /dmo/travel_id not null;
  key booking_id : /dmo/booking_id not null;
      carrier_id : /dmo/carrier_id;
}
"#
                .into(),
            },
            SourceFileInput {
                name: "za_note_param.ddls.asddls".into(),
                content: r#"
@EndUserText.label: 'Note Param'
define abstract entity ZA_NOTE_PARAM {
  note : abap.char(40);
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_enf_trv.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_ENF_TRV
  as select from z_enf_trv
  composition [0..*] of ZI_ENF_BKG as _Booking
{
  key travel_id   as TravelId,
      description as Description,
      status      as Status,
      etag_ver    as EtagVer,
      _Booking
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_enf_bkg.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_ENF_BKG
  as select from z_enf_bkg
  association to parent ZI_ENF_TRV as _Travel on $projection.TravelId = _Travel.TravelId
{
  key travel_id  as TravelId,
  key booking_id as BookingId,
      carrier_id as CarrierId,
      _Travel
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_enf_trv.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_enf_trv unique;
strict ( 2 );

define behavior for ZI_ENF_TRV alias Travel
persistent table z_enf_trv
lock master
authorization master ( global, instance )
etag master EtagVer
{
  create;
  update;
  delete;
  field ( numbering : managed, readonly ) TravelId;
  action approve parameter ZA_NOTE_PARAM { default function getApproveDefaults; } result [1] $self;
  action secretAction result [1] $self;
  function getApproveDefaults result [1] ZA_NOTE_PARAM;
  function secretFunc result [1] $self;
  event TravelApproved parameter ZA_NOTE_PARAM;
  association _Booking { create; }
  mapping for z_enf_trv
  {
    TravelId    = travel_id;
    Description = description;
    Status      = status;
    EtagVer     = etag_ver;
  }
}

define behavior for ZI_ENF_BKG alias Booking
persistent table z_enf_bkg
lock dependent by _Travel
authorization dependent by _Travel
etag dependent by _Travel
{
  update;
  delete;
  field ( readonly ) TravelId;
  field ( numbering : managed, readonly ) BookingId;
  association _Travel;
  mapping for z_enf_bkg
  {
    TravelId  = travel_id;
    BookingId = booking_id;
    CarrierId = carrier_id;
  }
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_enf_trv_i.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_ENF_TRV_I
  provider contract transactional_interface
  as projection on ZI_ENF_TRV
{
  key TravelId,
      Description,
      Status,
      EtagVer
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_enf_trv_i.bdef.asbdef".into(),
                content: r#"
interface;
strict ( 2 );

define behavior for ZI_ENF_TRV_I alias Travel
{
  use create;
  use action approve;
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zbp_enf_trv.clas.abap".into(),
                content: r#"
CLASS zbp_enf_trv DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_enf_trv.
  PUBLIC SECTION.
    CLASS-DATA gv_block_auth TYPE abap_bool VALUE abap_false.
    CLASS-DATA gv_default_fn_calls TYPE i VALUE 0.
    CLASS-DATA gv_event_log TYPE string VALUE ''.
ENDCLASS.
CLASS zbp_enf_trv IMPLEMENTATION.
ENDCLASS.

CLASS lhc_enf_trv DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS get_global_authorizations FOR GLOBAL AUTHORIZATION
      IMPORTING REQUEST requested_authorizations FOR Travel RESULT result.
    METHODS get_instance_authorizations FOR INSTANCE AUTHORIZATION
      IMPORTING keys REQUEST requested_authorizations FOR Travel RESULT result.
    METHODS approve FOR MODIFY
      IMPORTING keys FOR ACTION Travel~approve RESULT result.
    METHODS getApproveDefaults FOR READ
      IMPORTING keys FOR FUNCTION Travel~getApproveDefaults RESULT result.
ENDCLASS.

CLASS lhc_enf_trv IMPLEMENTATION.
  METHOD get_global_authorizations.
    IF zbp_enf_trv=>gv_block_auth = abap_true.
      result-%update = if_abap_behv=>auth-unauthorized.
    ENDIF.
  ENDMETHOD.
  METHOD get_instance_authorizations.
    LOOP AT keys INTO DATA(ls_k).
      READ ENTITIES OF zi_enf_trv IN LOCAL MODE
        ENTITY Travel ALL FIELDS WITH VALUE #( ( TravelId = ls_k-TravelId ) )
        RESULT DATA(lt_t).
      IF lt_t IS NOT INITIAL AND lt_t[ 1 ]-Status = 'L'.
        APPEND VALUE #(
          TravelId = ls_k-TravelId
          %update = if_abap_behv=>auth-unauthorized
        ) TO result.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.
  METHOD getApproveDefaults.
    zbp_enf_trv=>gv_default_fn_calls += 1.
    LOOP AT keys INTO DATA(ls_k).
      APPEND VALUE #( TravelId = ls_k-TravelId %param-note = 'AUTO_DEFAULT_NOTE' ) TO result.
    ENDLOOP.
  ENDMETHOD.
  METHOD approve.
    LOOP AT keys INTO DATA(ls_k).
      MODIFY ENTITIES OF zi_enf_trv IN LOCAL MODE
        ENTITY Travel UPDATE FIELDS ( Status Description )
        WITH VALUE #( ( TravelId = ls_k-TravelId Status = 'A' Description = ls_k-%param-note ) ).
      RAISE ENTITY EVENT zi_enf_trv~TravelApproved
        FROM VALUE #( ( note = ls_k-%param-note ) ).
    ENDLOOP.
    READ ENTITIES OF zi_enf_trv IN LOCAL MODE
      ENTITY Travel ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT DATA(lt_travels).
    result = VALUE #( FOR ls_t IN lt_travels ( %tky = ls_t-%tky %param = ls_t ) ).
  ENDMETHOD.
ENDCLASS.

CLASS zcl_enf_ev_handler DEFINITION PUBLIC FINAL INHERITING FROM cl_abap_behv_event_handler.
  PRIVATE SECTION.
    METHODS on_approved FOR ENTITY EVENT approved FOR Travel~TravelApproved.
ENDCLASS.
CLASS zcl_enf_ev_handler IMPLEMENTATION.
  METHOD on_approved.
    LOOP AT approved INTO DATA(ls_ev).
      zbp_enf_trv=>gv_event_log = |EVT:{ ls_ev-note }|.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_enf_runner DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    CLASS-METHODS run_checks RETURNING VALUE(rv_out) TYPE string.
ENDCLASS.
CLASS zcl_enf_runner IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    out->write( run_checks( ) ).
  ENDMETHOD.
  METHOD run_checks.
    " 1. Interface BDEF allows `create` and `approve`, rejects `update`, `delete`, `secretAction`, `secretFunc`
    MODIFY ENTITIES OF zi_enf_trv_i
      ENTITY Travel CREATE FIELDS ( Description Status )
      WITH VALUE #( ( %cid = 'C1' Description = 'Init' Status = 'O' ) )
      MAPPED DATA(m_i) FAILED DATA(f_i_create).
    FINAL(lv_id) = m_i-travel[ 1 ]-TravelId.
    COMMIT ENTITIES.

    MODIFY ENTITIES OF zi_enf_trv_i
      ENTITY Travel UPDATE FIELDS ( Description )
      WITH VALUE #( ( TravelId = lv_id Description = 'Blocked' ) )
      FAILED DATA(f_i_upd).
    MODIFY ENTITIES OF zi_enf_trv_i
      ENTITY Travel DELETE FROM VALUE #( ( TravelId = lv_id ) )
      FAILED DATA(f_i_del).
    MODIFY ENTITIES OF zi_enf_trv_i
      ENTITY Travel EXECUTE secretAction FROM VALUE #( ( TravelId = lv_id ) )
      FAILED DATA(f_i_act).
    READ ENTITIES OF zi_enf_trv_i
      ENTITY Travel EXECUTE secretFunc FROM VALUE #( ( TravelId = lv_id ) )
      RESULT DATA(r_i_fn) FAILED DATA(f_i_fn).

    " 2. Create child Booking, check ETag dependent by _Travel (stamping + stale conflict!)
    MODIFY ENTITIES OF zi_enf_trv
      ENTITY Travel CREATE BY \_Booking FIELDS ( CarrierId )
      WITH VALUE #( ( TravelId = lv_id %target = VALUE #( ( %cid = 'B1' CarrierId = 'LH' ) ) ) )
      MAPPED DATA(m_b).
    FINAL(lv_bid) = m_b-booking[ 1 ]-BookingId.
    COMMIT ENTITIES.

    READ ENTITIES OF zi_enf_trv ENTITY Travel ALL FIELDS WITH VALUE #( ( TravelId = lv_id ) ) RESULT DATA(r_t1).
    FINAL(lv_et1) = r_t1[ 1 ]-EtagVer.

    " Child update advances parent Travel's ETag!
    MODIFY ENTITIES OF zi_enf_trv
      ENTITY Booking UPDATE FIELDS ( CarrierId )
      WITH VALUE #( ( TravelId = lv_id BookingId = lv_bid CarrierId = 'AA' ) )
      FAILED DATA(f_b_ok).
    READ ENTITIES OF zi_enf_trv ENTITY Travel ALL FIELDS WITH VALUE #( ( TravelId = lv_id ) ) RESULT DATA(r_t2).
    FINAL(lv_et2) = r_t2[ 1 ]-EtagVer.

    " Stale parent ETag on child update fails with CONFLICT!
    MODIFY ENTITIES OF zi_enf_trv
      ENTITY Booking UPDATE FIELDS ( CarrierId )
      WITH VALUE #( ( TravelId = lv_id BookingId = lv_bid CarrierId = 'UA' EtagVer = lv_et1 ) )
      FAILED DATA(f_b_stale).
    COMMIT ENTITIES.

    " 3. Auth dependent by _Travel: global auth block on Travel denies Booking update!
    zbp_enf_trv=>gv_block_auth = abap_true.
    MODIFY ENTITIES OF zi_enf_trv
      ENTITY Booking UPDATE FIELDS ( CarrierId )
      WITH VALUE #( ( TravelId = lv_id BookingId = lv_bid CarrierId = 'BA' ) )
      FAILED DATA(f_b_gauth).
    zbp_enf_trv=>gv_block_auth = abap_false.

    " Instance auth: lock Travel (Status='L') -> child Booking update is denied with UNAUTHORIZED!
    MODIFY ENTITIES OF zi_enf_trv IN LOCAL MODE
      ENTITY Travel UPDATE FIELDS ( Status )
      WITH VALUE #( ( TravelId = lv_id Status = 'L' ) ).
    MODIFY ENTITIES OF zi_enf_trv
      ENTITY Booking UPDATE FIELDS ( CarrierId )
      WITH VALUE #( ( TravelId = lv_id BookingId = lv_bid CarrierId = 'BA' ) )
      FAILED DATA(f_b_iauth).

    " 4. GET PERMISSIONS invokes default_function, and EXECUTE approve fills default %param & raises event!
    GET PERMISSIONS OF zi_enf_trv
      ENTITY Travel FROM VALUE #( ( TravelId = lv_id ) )
      REQUEST VALUE #( %action-approve = if_abap_behv=>mk-on )
      RESULT DATA(perm_res).

    SET LOCKS OF zi_enf_trv ENTITY Travel FROM VALUE #( ( TravelId = lv_id ) ).
    MODIFY ENTITIES OF zi_enf_trv_i
      ENTITY Travel EXECUTE approve FROM VALUE #( ( TravelId = lv_id ) )
      RESULT DATA(act_res) FAILED DATA(f_i_app).
    COMMIT ENTITIES.

    rv_out = |IC={ lines( f_i_create-travel ) } IU={ f_i_upd-travel[ 1 ]-%fail-cause } ID={ f_i_del-travel[ 1 ]-%fail-cause } IA={ f_i_act-travel[ 1 ]-%fail-cause } IF={ f_i_fn-travel[ 1 ]-%fail-cause } ETADV={ COND i( WHEN lv_et2 > lv_et1 THEN 1 ELSE 0 ) } BCON={ f_b_stale-booking[ 1 ]-%fail-cause } GAUTH={ f_b_gauth-booking[ 1 ]-%fail-cause } IAUTH={ f_b_iauth-booking[ 1 ]-%fail-cause } DFN={ zbp_enf_trv=>gv_default_fn_calls } APP={ act_res[ 1 ]-%param-Description } { zbp_enf_trv=>gv_event_log }|.
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ];

        let ws = lower_workspace(&files);
        assert!(
            !ws.has_errors(),
            "unexpected diagnostics: {:?}",
            ws.diagnostics
        );
        let prog = compile_workspace(&ws);

        // A. Script invocation exposes committed `rap_events`!
        let mut vm = Vm::new(&prog, VmConfig::default());
        let sc = vm.invoke_script_method(
            "ZCL_ENF_RUNNER",
            "RUN_CHECKS",
            &HashMap::new(),
            JsonKeyMode::CamelCase,
        );
        assert!(sc.ok, "script err: {:?}", sc.runtime_error);
        let out = sc.returning.unwrap().as_str().unwrap().to_string();
        assert!(
            out.contains("IC=0 IU=DISABLED ID=DISABLED IA=DISABLED IF=DISABLED"),
            "interface BDEF enforcement failed: {out}"
        );
        assert!(
            out.contains("ETADV=1 BCON=CONFLICT"),
            "etag_dependent_by failed: {out}"
        );
        assert!(
            out.contains("GAUTH=UNAUTHORIZED IAUTH=UNAUTHORIZED"),
            "auth_dependent_by failed: {out}"
        );
        assert!(
            out.contains("DFN=2 APP=AUTO_DEFAULT_NOTE EVT:AUTO_DEFAULT_NOTE"),
            "default_function / FOR ENTITY EVENT failed: {out}"
        );
        assert_eq!(
            sc.rap_events.len(),
            1,
            "ScriptInvokeResult must expose committed rap_events"
        );
        assert_eq!(sc.rap_events[0].event, "TRAVELAPPROVED");

        // B. Time-Travel Debugger trace exposes `locked_keys` and `rap_events` inside `RapBufferEntitySnapshot`!
        let mut vm_dbg = Vm::new(&prog, VmConfig::default());
        let trace = vm_dbg.execute_with_trace(false, 4000);
        assert!(trace.execution.runtime_error.is_none());
        assert!(
            trace
                .steps
                .iter()
                .any(|s| s.rap_buffer.iter().any(|b| !b.locked_keys.is_empty())),
            "expected debugger RapBufferEntitySnapshot to capture live locked_keys"
        );
        assert!(
            trace
                .steps
                .iter()
                .any(|s| s.rap_buffer.iter().any(|b| !b.rap_events.is_empty())),
            "expected debugger RapBufferEntitySnapshot to capture entity rap_events"
        );
    }
}
