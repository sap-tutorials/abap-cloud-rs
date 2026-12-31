//! High-Level IR for RAP Behavior Definitions (`BDEF`) and Entity Manipulation Language (`EML`).

use std::rc::Rc;

use abap_cloud_value::StructType;

use crate::diagnostics::SourceLoc;
use crate::model::{HirExpr, HirPlace};

#[derive(Debug, Clone)]
pub struct RapActionDef {
    /// Uppercase action name (`ACCEPTTRAVEL`).
    pub name: String,
    pub returns_self: bool,
    pub is_factory: bool,
    pub has_instance_features: bool,
    pub has_precheck: bool,
    /// Optional uppercase abstract entity name from `parameter <AbstractEntity>`.
    pub param_entity: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RapEventDef {
    /// Uppercase event name (`TRAVELCREATED`).
    pub name: String,
    /// Optional uppercase abstract entity name from `parameter <AbstractEntity>`.
    pub param_entity: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RapSideEffectSource {
    Field(String),
    Action(String),
    DetermineAction(String),
    Event(String),
    Entity(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RapSideEffectTarget {
    Field(String),
    Entity(String),
    SelfEntity,
    Permissions(Option<String>),
    Messages,
}

#[derive(Debug, Clone)]
pub struct RapSideEffectDef {
    pub sources: Vec<RapSideEffectSource>,
    pub targets: Vec<RapSideEffectTarget>,
}

#[derive(Debug, Clone)]
pub struct RapDeterminationDef {
    /// Uppercase determination name (`SETINITIALSTATUS`).
    pub name: String,
    /// `false` = `on modify`, `true` = `on save`.
    pub on_save: bool,
    pub on_create: bool,
    pub on_update: bool,
    pub trigger_fields: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RapValidationDef {
    /// Uppercase validation name (`VALIDATEDATES`).
    pub name: String,
    pub on_create: bool,
    pub on_update: bool,
    pub trigger_fields: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RapAssocDef {
    /// Uppercase association name with leading underscore (`_BOOKING` or `_TRAVEL`).
    pub name: String,
    /// Target CDS entity name (`ZI_RAP_BOOKING`), uppercase.
    pub target_entity: String,
    pub has_create: bool,
    /// `(SOURCE_KEY_FIELD, TARGET_KEY_FIELD)` pairs, e.g. `[("TRAVELID", "TRAVELID")]`.
    pub join_keys: Vec<(String, String)>,
    pub create_by_assoc_row: Rc<StructType>,
    pub read_link_row: Rc<StructType>,
}

#[derive(Debug, Clone)]
pub struct RapDerivedTypes {
    pub tky_struct: Rc<StructType>,
    pub key_struct: Rc<StructType>,
    pub data_struct: Rc<StructType>,
    pub control_struct: Rc<StructType>,
    pub key_row: Rc<StructType>,
    pub create_row: Rc<StructType>,
    pub update_row: Rc<StructType>,
    pub read_result_row: Rc<StructType>,
    pub read_changes_row: Rc<StructType>,
    pub action_result_row: Rc<StructType>,
    pub instance_features_row: Rc<StructType>,
    pub requested_features_struct: Rc<StructType>,
    pub permissions_result_struct: Rc<StructType>,
    pub hierarchy_struct: Rc<StructType>,
    pub mapped_row: Rc<StructType>,
    pub failed_row: Rc<StructType>,
    pub reported_row: Rc<StructType>,
}

#[derive(Debug, Clone)]
pub struct RapEntityBehavior {
    /// Canonical CDS entity name (`ZI_RAP_TRAVEL`), uppercase.
    pub entity_name: String,
    /// Behavior alias (`TRAVEL`), or defaults to `entity_name` if omitted.
    pub alias: String,
    /// For projection BDEFs, the underlying base root/entity CDS view name (`ZRAP100_R_TRAVELTP_SOL`).
    pub base_entity_name: Option<String>,
    pub persistent_table: Option<String>,
    pub draft_table: Option<String>,
    pub impl_class: Option<String>,
    pub is_unmanaged: bool,
    pub with_additional_save: bool,
    pub with_unmanaged_save: bool,
    pub early_numbering: bool,
    pub late_numbering: bool,
    pub global_authorization: bool,
    pub instance_authorization: bool,
    pub has_create: bool,
    pub has_update: bool,
    pub has_delete: bool,
    pub create_precheck: bool,
    pub update_precheck: bool,
    pub delete_precheck: bool,
    pub create_augment: bool,
    pub update_augment: bool,
    pub update_instance_features: bool,
    pub delete_instance_features: bool,
    pub draft_edit_instance_features: bool,
    pub readonly_fields: Vec<String>,
    pub mandatory_fields: Vec<String>,
    pub managed_numbering_fields: Vec<String>,
    pub actions: Vec<RapActionDef>,
    pub events: Vec<RapEventDef>,
    pub side_effects: Vec<RapSideEffectDef>,
    pub determinations: Vec<RapDeterminationDef>,
    pub validations: Vec<RapValidationDef>,
    pub prepare_validations: Vec<String>,
    pub prepare_determinations: Vec<String>,
    pub associations: Vec<RapAssocDef>,
    /// `(CDS_FIELD_UPPER, DB_COL_UPPER)` pairs from `mapping for <dbtab> { ... }`.
    pub field_mapping: Vec<(String, String)>,
    pub key_fields: Vec<String>,
    pub all_fields: Vec<(String, abap_cloud_value::AbapType)>,
    pub derived: RapDerivedTypes,
}

impl RapEntityBehavior {
    #[must_use]
    pub fn find_assoc(&self, raw_assoc: &str) -> Option<&RapAssocDef> {
        let norm = raw_assoc.trim_start_matches('\\').to_ascii_uppercase();
        let with_us = if norm.starts_with('_') {
            norm.clone()
        } else {
            format!("_{norm}")
        };
        self.associations
            .iter()
            .find(|a| a.name == norm || a.name == with_us)
    }
}

#[derive(Debug, Clone)]
pub struct RapBdef {
    /// Root CDS View Entity name (`ZI_RAP_TRAVEL`), uppercase.
    pub root_entity: String,
    pub managed: bool,
    pub is_unmanaged: bool,
    pub is_projection: bool,
    pub is_abstract: bool,
    pub is_extension: bool,
    pub with_additional_save: bool,
    pub with_unmanaged_save: bool,
    /// When `is_projection == true`, the underlying base root BDEF entity name.
    pub base_bdef_root: Option<String>,
    pub default_impl_class: Option<String>,
    pub with_draft: bool,
    pub entities: Vec<RapEntityBehavior>,
    pub mapped_response_type: Rc<StructType>,
    pub failed_response_type: Rc<StructType>,
    pub reported_response_type: Rc<StructType>,
    pub loc: SourceLoc,
}

impl RapBdef {
    #[must_use]
    pub fn find_entity(&self, name_or_alias: &str) -> Option<&RapEntityBehavior> {
        let up = name_or_alias.to_ascii_uppercase();
        self.entities
            .iter()
            .find(|e| e.alias == up || e.entity_name == up)
    }
}

// ─── EML Statement IR (`MODIFY / READ / COMMIT / ROLLBACK ENTITIES`) ─────────

#[derive(Debug, Clone)]
pub enum EmlModifyOp {
    Create {
        entity: String,
        auto_fill_cid: bool,
        fields: Option<Vec<String>>,
        rows: HirExpr,
    },
    CreateByAssoc {
        entity: String,
        assoc: String,
        auto_fill_cid: bool,
        fields: Option<Vec<String>>,
        rows: HirExpr,
    },
    Update {
        entity: String,
        fields: Option<Vec<String>>,
        set_fields: bool,
        rows: HirExpr,
    },
    UpdateByAssoc {
        entity: String,
        assoc: String,
        fields: Option<Vec<String>>,
        set_fields: bool,
        rows: HirExpr,
    },
    Delete {
        entity: String,
        keys: HirExpr,
    },
    DeleteByAssoc {
        entity: String,
        assoc: String,
        keys: HirExpr,
    },
    ExecuteAction {
        entity: String,
        action: String,
        keys: HirExpr,
        result_target: Option<HirPlace>,
    },
}

#[derive(Debug, Clone)]
pub struct HirEmlModify {
    pub root_bdef: Option<String>,
    pub in_local_mode: bool,
    pub is_augmenting: bool,
    pub operations: Vec<EmlModifyOp>,
    pub mapped_target: Option<HirPlace>,
    pub failed_target: Option<HirPlace>,
    pub reported_target: Option<HirPlace>,
}

#[derive(Debug, Clone)]
pub struct EmlReadOp {
    pub entity: String,
    pub by_assoc: Option<String>,
    /// `None` means `ALL FIELDS`.
    pub fields: Option<Vec<String>>,
    pub with_changes: bool,
    pub keys: HirExpr,
    pub result_target: Option<HirPlace>,
    pub link_target: Option<HirPlace>,
}

#[derive(Debug, Clone)]
pub struct HirEmlRead {
    pub root_bdef: Option<String>,
    pub in_local_mode: bool,
    pub with_changes: bool,
    pub reads: Vec<EmlReadOp>,
    pub failed_target: Option<HirPlace>,
    pub reported_target: Option<HirPlace>,
}

#[derive(Debug, Clone)]
pub struct HirEmlCommit {
    pub root_bdef: Option<String>,
    pub simulation: bool,
    pub failed_target: Option<HirPlace>,
    pub reported_target: Option<HirPlace>,
}

#[derive(Debug, Clone)]
pub struct EmlSetLockOp {
    pub entity: String,
    pub keys: HirExpr,
}

#[derive(Debug, Clone)]
pub struct HirEmlSetLocks {
    pub root_bdef: Option<String>,
    pub in_local_mode: bool,
    pub locks: Vec<EmlSetLockOp>,
    pub failed_target: Option<HirPlace>,
    pub reported_target: Option<HirPlace>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmlPermissionsScope {
    All,
    OnlyGlobal,
    OnlyInstance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmlPermissionsAspect {
    All,
    Features,
    Authorization,
}

#[derive(Debug, Clone)]
pub struct EmlGetPermissionsOp {
    pub entity: String,
    pub keys: Option<HirExpr>,
    pub request: HirExpr,
    pub result_target: Option<HirPlace>,
}

#[derive(Debug, Clone)]
pub struct HirEmlGetPermissions {
    pub scope: EmlPermissionsScope,
    pub aspect: EmlPermissionsAspect,
    pub root_bdef: Option<String>,
    pub in_local_mode: bool,
    pub operations: Vec<EmlGetPermissionsOp>,
    pub failed_target: Option<HirPlace>,
    pub reported_target: Option<HirPlace>,
}
