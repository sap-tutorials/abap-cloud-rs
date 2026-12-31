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
    pub is_static: bool,
    pub is_internal: bool,
    pub is_selective: bool,
    pub has_instance_features: bool,
    pub has_precheck: bool,
    /// Optional uppercase abstract entity name from `parameter <AbstractEntity>`.
    pub param_entity: Option<String>,
    /// Optional uppercase result entity name from `result [...] <Entity>` when not `$self`.
    pub result_entity: Option<String>,
    /// Optional result cardinality string (e.g. `"[1]"`, `"[0..1]"`, `"[0..*]"`, `"[1..*]"`).
    pub result_cardinality: Option<String>,
    /// Optional authorization modifier (e.g. `"NONE"`, `"UPDATE"`, `"GLOBAL"`, `"INSTANCE"`).
    pub authorization: Option<String>,
    /// Optional default function name from `{ default function <Name>; }`.
    pub default_function: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RapFunctionDef {
    /// Uppercase function name (`CALCULATETOTAL`).
    pub name: String,
    pub is_static: bool,
    pub is_internal: bool,
    pub is_instance_features: bool,
    pub parameter_entity: Option<String>,
    pub result_entity: Option<String>,
    pub result_self: bool,
    pub result_cardinality: Option<String>,
    pub authorization: Option<String>,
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
    pub on_delete: bool,
    pub trigger_fields: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RapValidationDef {
    /// Uppercase validation name (`VALIDATEDATES`).
    pub name: String,
    pub on_create: bool,
    pub on_update: bool,
    pub on_delete: bool,
    pub trigger_fields: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RapAssocDef {
    /// Uppercase association name with leading underscore (`_BOOKING` or `_TRAVEL`).
    pub name: String,
    /// Target CDS entity name (`ZI_RAP_BOOKING`), uppercase.
    pub target_entity: String,
    pub has_create: bool,
    pub with_draft: bool,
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
    pub lock_master: bool,
    pub lock_dependent_by: Option<String>,
    pub etag_master: Option<String>,
    pub etag_dependent_by: Option<String>,
    pub total_etag: Option<String>,
    pub global_authorization: bool,
    pub instance_authorization: bool,
    pub auth_dependent_by: Option<String>,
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
    pub readonly_update_fields: Vec<String>,
    pub mandatory_fields: Vec<String>,
    pub mandatory_create_fields: Vec<String>,
    pub suppressed_fields: Vec<String>,
    pub features_instance_fields: Vec<String>,
    pub numbering_managed_fields: Vec<String>,
    pub actions: Vec<RapActionDef>,
    pub functions: Vec<RapFunctionDef>,
    pub events: Vec<RapEventDef>,
    pub side_effects: Vec<RapSideEffectDef>,
    pub determinations: Vec<RapDeterminationDef>,
    pub validations: Vec<RapValidationDef>,
    pub prepare_validations: Vec<String>,
    pub prepare_determinations: Vec<String>,
    pub associations: Vec<RapAssocDef>,
    pub mapping_corresponding: bool,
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

    #[must_use]
    pub fn find_action(&self, name: &str) -> Option<&RapActionDef> {
        let up = name.to_ascii_uppercase();
        self.actions.iter().find(|a| a.name == up)
    }

    #[must_use]
    pub fn find_function(&self, name: &str) -> Option<&RapFunctionDef> {
        let up = name.to_ascii_uppercase();
        self.functions.iter().find(|f| f.name == up)
    }
}

#[derive(Debug, Clone)]
pub struct RapBdef {
    /// Root CDS View Entity name (`ZI_RAP_TRAVEL`), uppercase.
    pub root_entity: String,
    pub managed: bool,
    pub is_unmanaged: bool,
    pub is_interface: bool,
    pub is_projection: bool,
    pub is_abstract: bool,
    pub is_extension: bool,
    pub strict_mode: Option<u8>,
    pub is_unique: bool,
    pub is_extensible: bool,
    pub with_privileged_mode: bool,
    pub with_cross_associations: bool,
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
    /// Modifier op carrying `PRIVILEGED` / `FORWARDING PRIVILEGED` on `MODIFY ENTITIES`.
    SetPrivileged {
        forwarding: bool,
    },
    /// Dynamic EML `MODIFY ENTITIES OPERATIONS <lt_ops>`.
    DynamicOperations {
        ops_table: HirExpr,
    },
    /// Dynamic entity name `ENTITY (lv_entity)` wrapping an inner modify operation.
    DynamicEntity {
        entity_expr: HirExpr,
        op: Box<EmlModifyOp>,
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
    pub entity_expr: Option<HirExpr>,
    pub by_assoc: Option<String>,
    /// Optional RAP function name for `READ ENTITIES ... ENTITY <ent> EXECUTE <func> FROM <itab> RESULT <res>`.
    pub execute_function: Option<String>,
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
    pub privileged: bool,
    pub forwarding_privileged: bool,
    pub with_changes: bool,
    pub dynamic_ops: Option<HirExpr>,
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
    pub entity_expr: Option<HirExpr>,
    pub keys: HirExpr,
}

#[derive(Debug, Clone)]
pub struct HirEmlSetLocks {
    pub root_bdef: Option<String>,
    pub in_local_mode: bool,
    pub privileged: bool,
    pub forwarding_privileged: bool,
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
    pub entity_expr: Option<HirExpr>,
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
    pub privileged: bool,
    pub forwarding_privileged: bool,
    pub operations: Vec<EmlGetPermissionsOp>,
    pub failed_target: Option<HirPlace>,
    pub reported_target: Option<HirPlace>,
}
