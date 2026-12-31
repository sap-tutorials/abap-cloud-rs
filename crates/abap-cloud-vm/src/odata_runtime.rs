//! Pure-Rust CDS Access Control (`DCL`) Evaluator & OData V4 Protocol Router (`SRVD` + `DDLS` + `BDEF`).
//!
//! Exposes any CDS `DEFINE SERVICE` at `/odata/v4/<ServiceName>/...`:
//! - `GET /` — OData V4 Service Document
//! - `GET /$metadata` — CSDL 4.0 XML metadata (entity types, keys, actions)
//! - `GET /<EntitySet>` — Collection read with DCL authorization, `$filter`, `$select`, `$orderby`, `$top`, `$skip`, `$count`
//! - `GET /<EntitySet>('<key>')` / `(<k1>='v1',...)` — Single entity read with DCL check
//! - `POST /<EntitySet>` — Create via Managed RAP (determinations, validations, early numbering, commit) or direct table insert
//! - `PATCH /<EntitySet>('<key>')` — Update via Managed RAP (or direct table update) with DCL check
//! - `DELETE /<EntitySet>('<key>')` — Delete via Managed RAP (or direct table delete) with DCL check
//! - `POST /<EntitySet>('<key>')/<ActionName>` — Execute Managed RAP bound action + commit

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::rc::Rc;

use abap_cloud_hir::{
    AccessControlCheck, BinOp, CdsAssociation, DclCompareOp, DclReplacingRule, DclRule, DclValue,
    EmlModifyOp, EmlReadOp, EntityUiMetadata, HirEmlCommit, HirEmlModify, HirEmlRead, HirExpr,
    HirPlace, QueryPlan, RapBdef, RapEntityBehavior, SelectItem, ServiceDefinition, SourceLoc,
    SqlCond, SqlExpr, SqlSource, SqlSourceKind,
};
use abap_cloud_value::{
    AbapType, AbapValue, ItabData, StructType, StructValue, TableKind, TableType,
};
use serde::{Deserialize, Serialize};

use crate::bytecode::CompiledProgram;
use crate::http_runtime::{HttpInvokeResult, HttpRequestData, HttpResponseData};
use crate::script::JsonKeyMode;
use crate::stdlib_classes::{abap_to_json_value, format_json_key, json_to_abap_value};
use crate::vm::{Vm, VmSignal};

/// Metadata about a single property of an OData V4 entity or action parameter.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceFieldInfo {
    /// Uppercase canonical ABAP field name (`TRAVELID`).
    pub name: String,
    /// Original CDS display name (`TravelID`) or formatted name.
    pub display_name: String,
    /// OData JSON property name in camelCase (`travelID`).
    pub json_name: String,
    /// EDM type (`Edm.String`, `Edm.Decimal`, `Edm.Date`, `Edm.Int32`, `Edm.Binary`, ...).
    pub edm_type: String,
    pub is_key: bool,
    pub is_readonly: bool,
    pub is_mandatory: bool,
}

/// Metadata about a bound or factory RAP action exposed on an OData V4 entity set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceActionInfo {
    pub name: String,
    pub is_factory: bool,
    pub has_instance_features: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<ServiceFieldInfo>,
}

/// Metadata about an entity set exposed by a CDS Service Definition (`SRVD`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceEntityInfo {
    pub alias: String,
    pub entity_name: String,
    pub keys: Vec<String>,
    pub actions: Vec<String>,
    pub has_bdef: bool,
    pub has_dcl: bool,
    #[serde(default)]
    pub with_draft: bool,
    #[serde(default)]
    pub has_create: bool,
    #[serde(default)]
    pub has_update: bool,
    #[serde(default)]
    pub has_delete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub readonly_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mandatory_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<ServiceFieldInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub action_defs: Vec<ServiceActionInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui_metadata: Option<EntityUiMetadata>,
}

/// Metadata about a CDS Service Definition (`SRVD`) exposed as OData V4.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ODataServiceInfo {
    pub name: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub base_path: String,
    pub entities: Vec<ServiceEntityInfo>,
}

impl CompiledProgram {
    /// Summarize all lowered CDS Service Definitions (`SRVD`) ready for OData V4 routing.
    #[must_use]
    pub fn odata_services(&self) -> Vec<ODataServiceInfo> {
        self.service_order
            .iter()
            .filter_map(|sn| self.services.get(sn))
            .map(|srv| {
                let entities = srv
                    .exposures
                    .iter()
                    .map(|ex| {
                        let keys = self.resolve_entity_keys(&ex.entity_name);
                        let disp = self.resolve_field_display_names(&ex.entity_name);
                        let bdef_ent = self.find_bdef_entity(&ex.entity_name);
                        let with_draft = bdef_ent.is_some_and(|(b, _)| b.with_draft);
                        let has_create = bdef_ent.is_some_and(|(_, eb)| eb.has_create);
                        let has_update = bdef_ent.is_some_and(|(_, eb)| eb.has_update);
                        let has_delete = bdef_ent.is_some_and(|(_, eb)| eb.has_delete);
                        let readonly_fields = bdef_ent
                            .map(|(_, eb)| eb.readonly_fields.clone())
                            .unwrap_or_default();
                        let mandatory_fields = bdef_ent
                            .map(|(_, eb)| eb.mandatory_fields.clone())
                            .unwrap_or_default();
                        let actions = bdef_ent
                            .map(|(_, eb)| {
                                eb.actions
                                    .iter()
                                    .filter(|a| {
                                        !matches!(
                                            a.name.as_str(),
                                            "EDIT" | "ACTIVATE" | "DISCARD" | "RESUME" | "PREPARE"
                                        )
                                    })
                                    .map(|a| a.name.clone())
                                    .collect()
                            })
                            .unwrap_or_default();
                        let action_defs = bdef_ent
                            .map(|(_, eb)| {
                                eb.actions
                                    .iter()
                                    .filter(|a| {
                                        !matches!(
                                            a.name.as_str(),
                                            "EDIT" | "ACTIVATE" | "DISCARD" | "RESUME" | "PREPARE"
                                        )
                                    })
                                    .map(|a| {
                                        let params = a
                                            .param_entity
                                            .as_deref()
                                            .and_then(|pe| self.global_types.get(pe))
                                            .and_then(|t| match t {
                                                AbapType::Struct(st) => Some(
                                                    st.fields
                                                        .iter()
                                                        .map(|f| ServiceFieldInfo {
                                                            name: f.name.clone(),
                                                            display_name: f.name.clone(),
                                                            json_name: format_json_key(
                                                                &f.name, "L",
                                                            ),
                                                            edm_type: abap_type_to_edm(&f.ty)
                                                                .to_string(),
                                                            is_key: false,
                                                            is_readonly: false,
                                                            is_mandatory: true,
                                                        })
                                                        .collect(),
                                                ),
                                                _ => None,
                                            })
                                            .unwrap_or_default();
                                        ServiceActionInfo {
                                            name: a.name.clone(),
                                            is_factory: a.is_factory,
                                            has_instance_features: a.has_instance_features,
                                            params,
                                        }
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        let fields = self
                            .resolve_entity_struct(&ex.entity_name)
                            .map(|st| {
                                st.fields
                                    .iter()
                                    .map(|f| {
                                        let orig = disp
                                            .get(&f.name)
                                            .cloned()
                                            .unwrap_or_else(|| f.name.clone());
                                        let json_name = format_odata_prop_name(&f.name, &disp, "X");
                                        ServiceFieldInfo {
                                            name: f.name.clone(),
                                            display_name: orig,
                                            json_name,
                                            edm_type: abap_type_to_edm(&f.ty).to_string(),
                                            is_key: keys.iter().any(|k| k == &f.name),
                                            is_readonly: readonly_fields
                                                .iter()
                                                .any(|r| r == &f.name),
                                            is_mandatory: mandatory_fields
                                                .iter()
                                                .any(|m| m == &f.name),
                                        }
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        let has_dcl = self
                            .dcl_roles
                            .iter()
                            .any(|r| r.target_entity == ex.entity_name);
                        let ui_metadata = self.ui_metadata.get(&ex.entity_name).cloned();
                        ServiceEntityInfo {
                            alias: ex.alias.clone(),
                            entity_name: ex.entity_name.clone(),
                            keys,
                            actions,
                            has_bdef: bdef_ent.is_some(),
                            has_dcl,
                            with_draft,
                            has_create,
                            has_update,
                            has_delete,
                            readonly_fields,
                            mandatory_fields,
                            fields,
                            action_defs,
                            ui_metadata,
                        }
                    })
                    .collect();
                ODataServiceInfo {
                    name: srv.name.clone(),
                    display_name: srv.display_name.clone(),
                    label: srv.label.clone(),
                    base_path: format!("/odata/v4/{}", srv.display_name),
                    entities,
                }
            })
            .collect()
    }

    pub(crate) fn find_bdef_entity(
        &self,
        entity_upper: &str,
    ) -> Option<(&RapBdef, &RapEntityBehavior)> {
        for bdef in self.bdefs.values() {
            if let Some(eb) = bdef.find_entity(entity_upper) {
                return Some((bdef, eb));
            }
        }
        None
    }

    pub(crate) fn resolve_entity_keys(&self, entity_upper: &str) -> Vec<String> {
        if let Some((_, eb)) = self.find_bdef_entity(entity_upper)
            && !eb.key_fields.is_empty()
        {
            return eb.key_fields.clone();
        }
        if let Some(view) = self.cds_views.get(entity_upper) {
            let mut keys = Vec::new();
            for item in &view.query.projections {
                if let SelectItem::Expr {
                    alias,
                    expr,
                    is_key: true,
                } = item
                {
                    if let Some(al) = alias {
                        keys.push(al.clone());
                    } else if let Some(inferred) =
                        abap_cloud_hir::cds_lower::infer_default_col_name(expr)
                    {
                        keys.push(inferred);
                    }
                }
            }
            if !keys.is_empty() {
                return keys;
            }
        }
        if let Some(tbl) = self.extra_tables.iter().find(|t| t.name == entity_upper) {
            return tbl.key_fields.clone();
        }
        for dmo in abap_cloud_hir::builtin_dmo_schemas() {
            if dmo.name == entity_upper {
                return dmo.key_fields;
            }
        }
        Vec::new()
    }

    pub(crate) fn resolve_field_display_names(
        &self,
        entity_upper: &str,
    ) -> HashMap<String, String> {
        if let Some(view) = self.cds_views.get(entity_upper) {
            return view.field_display_names.clone();
        }
        if let Some(tbl) = self.extra_tables.iter().find(|t| t.name == entity_upper) {
            return tbl.external_field_names.clone();
        }
        HashMap::new()
    }

    pub(crate) fn resolve_entity_struct(&self, entity_upper: &str) -> Option<Rc<StructType>> {
        if let Some(view) = self.cds_views.get(entity_upper) {
            return Some(Rc::clone(&view.row_type));
        }
        if let Some(AbapType::Struct(st)) = self.global_types.get(entity_upper) {
            return Some(Rc::clone(st));
        }
        None
    }
}

// ─── 1. CDS DCL Row-Level Authorization Evaluator ────────────────────────────

impl Vm<'_> {
    fn preferred_etag_fields(&self, entity_upper: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some((_, eb)) = self.program.find_bdef_entity(entity_upper) {
            if let Some(em) = &eb.etag_master {
                out.push(em.clone());
            }
            if let Some(te) = &eb.total_etag
                && !out.iter().any(|f| f.eq_ignore_ascii_case(te))
            {
                out.push(te.clone());
            }
        }
        out
    }

    fn odata_entity_etag(&self, entity_upper: &str, row: &StructValue) -> String {
        let pref = self.preferred_etag_fields(entity_upper);
        compute_entity_etag_with_preferred(row, &pref)
    }

    fn check_odata_if_match(
        &self,
        entity_upper: &str,
        headers: &HashMap<String, String>,
        row: &StructValue,
    ) -> Option<HttpResponseData> {
        let if_match = get_header_ci(headers, "If-Match")?;
        let current = self.odata_entity_etag(entity_upper, row);
        if etag_matches(if_match, &current) {
            None
        } else {
            Some(odata_error_response(
                412,
                "ODATA_PRECONDITION_FAILED",
                "ETag mismatch: entity has been modified concurrently",
            ))
        }
    }

    /// Evaluate all CDS DCL roles (`DEFINE ROLE`) targeting `entity_upper` against `row`.
    /// - If NO DCL role targets `entity_upper`, returns `true` (unrestricted / `#NOT_REQUIRED`).
    /// - If one or more DCL roles target `entity_upper`, returns `true` iff AT LEAST ONE role grants access.
    #[must_use]
    pub fn is_row_authorized_by_dcl(&mut self, entity_upper: &str, row: &StructValue) -> bool {
        let mut visited = HashSet::new();
        self.eval_dcl_entity(entity_upper, row, &mut visited)
    }

    fn eval_dcl_entity(
        &mut self,
        entity_upper: &str,
        row: &StructValue,
        visited: &mut HashSet<String>,
    ) -> bool {
        let ent_up = entity_upper.to_ascii_uppercase();
        if let Some(cv) = self.program.cds_views.get(&ent_up) {
            match cv.access_control_check {
                AccessControlCheck::NotRequired | AccessControlCheck::NotAllowed => return true,
                AccessControlCheck::PrivilegedOnly => return false,
                AccessControlCheck::Check => {}
            }
        }
        let matching: Vec<DclRule> = self
            .program
            .dcl_roles
            .iter()
            .filter(|r| r.target_entity.eq_ignore_ascii_case(&ent_up))
            .map(|r| r.rule.clone())
            .collect();
        if matching.is_empty() {
            return true;
        }
        if !visited.insert(ent_up.clone()) {
            return true;
        }
        let granted = matching
            .iter()
            .any(|rule| self.eval_dcl_rule(&ent_up, rule, row, visited));
        visited.remove(&ent_up);
        granted
    }

    /// Execute a CDS view query (with `privileged_access = true`) or read a DB table directly
    /// for internal DCL / `$filter` association & aspect evaluation.
    fn load_entity_rows_privileged(&mut self, entity_upper: &str) -> Vec<StructValue> {
        let ent_up = entity_upper.to_ascii_uppercase();
        if self.program.cds_views.contains_key(&ent_up) {
            let loc = SourceLoc::synthetic(&ent_up);
            let plan = QueryPlan {
                ctes: Vec::new(),
                distinct: false,
                from: SqlSource {
                    kind: SqlSourceKind::NamedEntity {
                        name: ent_up.clone(),
                        args: Vec::new(),
                    },
                    alias: ent_up,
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
            self.push_host_frame("__DCL_QUERY", HashMap::new(), loc.clone());
            let rel_res = self.eval_query_plan(&plan, &HashMap::new(), &loc, 1);
            self.frames.pop();
            return rel_res.map(|r| r.rows).unwrap_or_default();
        }
        if let Some(store) = self.db.get_table(&ent_up) {
            return store.rows.clone();
        }
        Vec::new()
    }

    /// Find an association definition `(target_entity, join_pairs)` on a CDS view (or its
    /// underlying base view / BDEF entity).
    fn find_entity_association(
        &self,
        entity_upper: &str,
        assoc_seg: &str,
    ) -> Option<(String, Vec<(String, String)>)> {
        let clean_seg = assoc_seg.trim_start_matches('\\');
        let seg_norm = normalize_ident(clean_seg);
        let mut cur_ent = entity_upper.to_ascii_uppercase();
        let mut seen = HashSet::new();

        while seen.insert(cur_ent.clone()) {
            if let Some(view) = self.program.cds_views.get(&cur_ent) {
                if let Some(assoc) = view.query.associations.iter().find(|a| {
                    a.name.eq_ignore_ascii_case(clean_seg) || normalize_ident(&a.name) == seg_norm
                }) {
                    let join_pairs = extract_assoc_join_pairs(assoc);
                    if !join_pairs.is_empty() {
                        return Some((assoc.target.clone(), join_pairs));
                    }
                }
                if let SqlSourceKind::NamedEntity { name, .. } = &view.query.from.kind {
                    let next = name.to_ascii_uppercase();
                    if self.program.cds_views.contains_key(&next) {
                        cur_ent = next;
                        continue;
                    }
                }
            }
            break;
        }

        if let Some((_, eb)) = self.program.find_bdef_entity(entity_upper)
            && let Some(assoc_def) = eb.find_assoc(clean_seg)
            && !assoc_def.join_keys.is_empty()
        {
            return Some((assoc_def.target_entity.clone(), assoc_def.join_keys.clone()));
        }
        None
    }

    /// Traverse a single association step from `(entity_upper, row)` using a per-evaluation cache.
    fn resolve_assoc_rows(
        &mut self,
        entity_upper: &str,
        row: &StructValue,
        assoc_seg: &str,
        cache: &mut HashMap<String, Vec<StructValue>>,
    ) -> Option<(String, Vec<StructValue>)> {
        let (target_entity, join_pairs) = self.find_entity_association(entity_upper, assoc_seg)?;
        let target_up = target_entity.to_ascii_uppercase();
        if !cache.contains_key(&target_up) {
            let rows = self.load_entity_rows_privileged(&target_up);
            cache.insert(target_up.clone(), rows);
        }
        let matched = cache
            .get(&target_up)?
            .iter()
            .filter(|trow| {
                join_pairs.iter().all(|(p_col, t_col)| {
                    match (
                        lookup_row_field_fuzzy(row, p_col),
                        lookup_row_field_fuzzy(trow, t_col),
                    ) {
                        (Some(pv), Some(tv)) => pv.abap_eq(tv),
                        _ => false,
                    }
                })
            })
            .cloned()
            .collect();
        Some((target_up, matched))
    }

    /// Resolve a DCL field reference (either flat `CountryCode` or dotted association path
    /// `_Customer.CountryCode` / `_Booking._Flight.CarrierId`) to zero or more values.
    fn resolve_dcl_field_values(
        &mut self,
        current_entity: &str,
        row: &StructValue,
        field: &str,
    ) -> Vec<AbapValue> {
        if !field.contains('.') {
            return lookup_row_field_fuzzy(row, field)
                .cloned()
                .into_iter()
                .collect();
        }
        let parts: Vec<&str> = field
            .split('.')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() < 2 {
            return lookup_row_field_fuzzy(row, field)
                .cloned()
                .into_iter()
                .collect();
        }
        let assoc_segs = &parts[..parts.len() - 1];
        let leaf = parts[parts.len() - 1];
        let mut cache: HashMap<String, Vec<StructValue>> = HashMap::new();
        let mut frontier: Vec<(String, StructValue)> =
            vec![(current_entity.to_ascii_uppercase(), row.clone())];
        let mut any_assoc_resolved = false;

        for seg in assoc_segs {
            let mut next_frontier = Vec::new();
            for (ent_name, cur_row) in &frontier {
                if let Some((target_ent, matched)) =
                    self.resolve_assoc_rows(ent_name, cur_row, seg, &mut cache)
                {
                    any_assoc_resolved = true;
                    for mrow in matched {
                        next_frontier.push((target_ent.clone(), mrow));
                    }
                }
            }
            frontier = next_frontier;
            if frontier.is_empty() {
                break;
            }
        }

        if !any_assoc_resolved && parts.len() == 2 {
            // Fallback for table/alias-qualified flat column (`alias.field`)
            return lookup_row_field_fuzzy(row, leaf)
                .cloned()
                .into_iter()
                .collect();
        }

        frontier
            .iter()
            .filter_map(|(_, r)| lookup_row_field_fuzzy(r, leaf).cloned())
            .collect()
    }

    fn eval_dcl_rule(
        &mut self,
        current_entity: &str,
        rule: &DclRule,
        row: &StructValue,
        visited: &mut HashSet<String>,
    ) -> bool {
        match rule {
            DclRule::AllowAll => true,
            DclRule::DenyAll => false,
            DclRule::Compare {
                field, op, value, ..
            } => {
                let vals = self.resolve_dcl_field_values(current_entity, row, field);
                if vals.is_empty() {
                    return false;
                }
                let rhs = match value {
                    DclValue::String(s) => AbapValue::Str(Rc::from(s.as_str())),
                    DclValue::Int(n) => AbapValue::Int8(*n),
                    DclValue::Bool(b) => AbapValue::Bool(*b),
                    DclValue::SessionUser => AbapValue::Str(Rc::from(self.sy.uname.as_str())),
                    DclValue::SessionClient => AbapValue::Str(Rc::from(self.sy.mandt.as_str())),
                };
                vals.iter().any(|rv| compare_dcl_values(rv, *op, &rhs))
            }
            DclRule::IsNull { field, negated, .. } => {
                let vals = self.resolve_dcl_field_values(current_entity, row, field);
                if vals.is_empty() {
                    return !*negated;
                }
                vals.iter().any(|v| {
                    if *negated {
                        !v.is_initial()
                    } else {
                        v.is_initial()
                    }
                })
            }
            DclRule::PfcgAuth {
                fields,
                auth_object,
                auth_fields,
                filters,
            } => self.eval_pfcg_auth(
                current_entity,
                row,
                fields,
                auth_object,
                auth_fields,
                filters,
            ),
            DclRule::CustomAspect {
                fields,
                aspect_name,
            } => self.eval_custom_aspect(current_entity, row, fields, aspect_name, visited),
            DclRule::InheritFromEntity {
                entity_name,
                replacing,
                default_grant,
            } => {
                let target_up = entity_name.to_ascii_uppercase();
                let inherited: Vec<DclRule> = self
                    .program
                    .dcl_roles
                    .iter()
                    .filter(|r| r.target_entity.eq_ignore_ascii_case(&target_up))
                    .map(|r| r.rule.clone())
                    .collect();
                if inherited.is_empty() {
                    return default_grant.unwrap_or(true);
                }
                if !visited.insert(target_up.clone()) {
                    return true;
                }
                let granted = if replacing.is_empty() {
                    inherited
                        .iter()
                        .any(|r| self.eval_dcl_rule(current_entity, r, row, visited))
                } else {
                    inherited.iter().any(|r| {
                        let rewritten = rewrite_dcl_rule_with_replacing(r, replacing);
                        self.eval_dcl_rule(current_entity, &rewritten, row, visited)
                    })
                };
                visited.remove(&target_up);
                granted
            }
            DclRule::And { lhs, rhs } => {
                self.eval_dcl_rule(current_entity, lhs, row, visited)
                    && self.eval_dcl_rule(current_entity, rhs, row, visited)
            }
            DclRule::Or { lhs, rhs } => {
                self.eval_dcl_rule(current_entity, lhs, row, visited)
                    || self.eval_dcl_rule(current_entity, rhs, row, visited)
            }
            DclRule::Not { inner } => !self.eval_dcl_rule(current_entity, inner, row, visited),
        }
    }

    /// Evaluate `( Field1, ... ) = aspect <custom_aspect_name>` against a workspace `DEFINE ASPECT`.
    fn eval_custom_aspect(
        &mut self,
        current_entity: &str,
        row: &StructValue,
        fields: &[String],
        aspect_name: &str,
        visited: &mut HashSet<String>,
    ) -> bool {
        let Some(aspect) = self
            .program
            .dcl_aspects
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(aspect_name))
            .cloned()
        else {
            return false;
        };
        if fields.is_empty() || aspect.fields.is_empty() {
            return false;
        }

        // Resolve aspect source rows: run full CDS view query (`eval_query_plan`) when the aspect
        // source is a workspace CDS view (preserving joins, WHERE filters, and projections),
        // or read the DB table directly otherwise.
        let source_rows: Vec<StructValue> =
            if self.program.cds_views.contains_key(&aspect.source_entity) {
                self.load_entity_rows_privileged(&aspect.source_entity)
            } else if let Some(store) = self.db.get_table(&aspect.source_entity) {
                store.rows.clone()
            } else {
                return false;
            };

        // Pre-resolve role field values on the target row (supporting dotted association paths too!)
        let resolved_role_vals: Vec<Vec<AbapValue>> = fields
            .iter()
            .map(|rf| self.resolve_dcl_field_values(current_entity, row, rf))
            .collect();
        if resolved_role_vals.iter().any(Vec::is_empty) {
            return false;
        }

        let cur_user = AbapValue::Str(Rc::from(self.sy.uname.as_str()));
        for arow in &source_rows {
            if let Some(ue) = &aspect.user_element {
                let uvals = self.resolve_dcl_field_values(&aspect.source_entity, arow, ue);
                if !uvals
                    .iter()
                    .any(|uv| compare_dcl_values(uv, DclCompareOp::Eq, &cur_user))
                {
                    continue;
                }
            }
            if let Some(wr) = &aspect.where_rule
                && !self.eval_dcl_rule(&aspect.source_entity, wr, arow, visited)
            {
                continue;
            }
            let all_match = resolved_role_vals.iter().zip(aspect.fields.iter()).all(
                |(rvals, (src_f, alias_f))| {
                    let Some(av) = lookup_row_field_fuzzy(arow, alias_f)
                        .or_else(|| lookup_row_field_fuzzy(arow, src_f))
                    else {
                        return false;
                    };
                    rvals
                        .iter()
                        .any(|rv| compare_dcl_values(rv, DclCompareOp::Eq, av))
                },
            );
            if all_match {
                return true;
            }
        }
        false
    }

    /// Evaluate `( Field1, ... ) = aspect pfcg_auth( OBJECT, AUTH_FIELD, ACTVT = '03' )`
    /// against `self.caller_roles` (populated from JWT `scope`/`roles`, CAP `req.user`, or `X-Roles`).
    ///
    /// Accepted caller role grants:
    /// - `"*"` or `"ADMIN"` -> wildcard superuser grant
    /// - `"<OBJECT>"` or `"<OBJECT>:*"` -> full access to auth object
    /// - `"<OBJECT>:<ACTVT>"` (e.g. `"ZAGENCY:03"`) -> activity-scoped access
    /// - `"<OBJECT>:<AUTH_FIELD>=<VAL>"` (e.g. `"ZAGENCY:AGENCY=070001"` or `"ZAGENCY:AGENCY=070001,ACTVT=03"`)
    ///   -> instance-level row restriction matching the entity's `fields`!
    fn eval_pfcg_auth(
        &mut self,
        current_entity: &str,
        row: &StructValue,
        fields: &[String],
        auth_object: &str,
        auth_fields: &[String],
        filters: &[(String, String)],
    ) -> bool {
        let obj_up = auth_object.to_ascii_uppercase();
        let caller_roles = self.caller_roles.clone();
        for raw_role in &caller_roles {
            let role = raw_role.trim();
            if role.is_empty() {
                continue;
            }
            let role_up = role.to_ascii_uppercase();
            if role_up == "*" || role_up == "ADMIN" || role_up == obj_up {
                return true;
            }
            let Some(rest) = role_up.strip_prefix(&format!("{obj_up}:")) else {
                continue;
            };
            if rest == "*" {
                return true;
            }
            // Parse comma-separated `KEY=VAL` constraints or bare activity token (`03`)
            let mut kv_pairs: HashMap<String, String> = HashMap::new();
            let mut bare_tokens: Vec<&str> = Vec::new();
            for part in rest.split(',') {
                let p = part.trim();
                if let Some((k, v)) = p.split_once('=') {
                    kv_pairs.insert(k.trim().to_string(), v.trim().to_string());
                } else if !p.is_empty() {
                    bare_tokens.push(p);
                }
            }

            // Check static filter attributes (e.g., `ACTVT = '03'`)
            let filters_ok = filters.iter().all(|(fk, fv)| {
                let fv_up = fv.to_ascii_uppercase();
                if let Some(granted_v) = kv_pairs.get(fk) {
                    granted_v == "*" || granted_v == &fv_up
                } else {
                    bare_tokens.contains(&fv_up.as_str())
                        || kv_pairs.is_empty() && bare_tokens.is_empty()
                }
            });
            if !filters_ok {
                continue;
            }

            // Check instance-level field bindings (`( AgencyId )` <-> `AGENCY=070001`)
            let mut fields_ok = true;
            for (idx, ent_field) in fields.iter().enumerate() {
                let auth_f = auth_fields
                    .get(idx)
                    .map(String::as_str)
                    .unwrap_or(ent_field.as_str());
                let Some(granted_val) = kv_pairs.get(auth_f).or_else(|| kv_pairs.get(ent_field))
                else {
                    // Role didn't restrict this specific field -> wildcard for this field
                    continue;
                };
                if granted_val == "*" {
                    continue;
                }
                let rvals = self.resolve_dcl_field_values(current_entity, row, ent_field);
                if !rvals
                    .iter()
                    .any(|rv| rv.to_abap_string().trim().eq_ignore_ascii_case(granted_val))
                {
                    fields_ok = false;
                    break;
                }
            }
            if fields_ok {
                return true;
            }
        }
        false
    }
}

fn normalize_ident(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '_')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn lookup_row_field_fuzzy<'a>(row: &'a StructValue, field: &str) -> Option<&'a AbapValue> {
    if let Some(v) = row.get(field) {
        return Some(v);
    }
    let norm = normalize_ident(field);
    row.ty
        .fields
        .iter()
        .zip(&row.fields)
        .find(|(sf, _)| normalize_ident(&sf.name) == norm)
        .map(|(_, v)| v)
}

fn compare_dcl_values(lhs: &AbapValue, op: DclCompareOp, rhs: &AbapValue) -> bool {
    if op == DclCompareOp::Like {
        let pat = rhs.to_abap_string().to_ascii_uppercase();
        let val = lhs.to_abap_string().to_ascii_uppercase();
        return sql_like_match(&val, &pat);
    }
    let ord = lhs.abap_cmp(rhs);
    match op {
        DclCompareOp::Eq => ord == Ordering::Equal,
        DclCompareOp::Ne => ord != Ordering::Equal,
        DclCompareOp::Lt => ord == Ordering::Less,
        DclCompareOp::Le => matches!(ord, Ordering::Less | Ordering::Equal),
        DclCompareOp::Gt => ord == Ordering::Greater,
        DclCompareOp::Ge => matches!(ord, Ordering::Greater | Ordering::Equal),
        DclCompareOp::Like => unreachable!(),
    }
}

fn sql_like_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let mut dp = vec![vec![false; p.len() + 1]; t.len() + 1];
    dp[0][0] = true;
    for j in 1..=p.len() {
        if p[j - 1] == '%' {
            dp[0][j] = dp[0][j - 1];
        }
    }
    for i in 1..=t.len() {
        for j in 1..=p.len() {
            if p[j - 1] == '%' {
                dp[i][j] = dp[i][j - 1] || dp[i - 1][j];
            } else if p[j - 1] == '_' || p[j - 1] == t[i - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[t.len()][p.len()]
}

// ─── 2. OData V4 Protocol Router ─────────────────────────────────────────────

#[derive(Debug)]
struct ParsedODataPath {
    entity_set: String,
    keys: Vec<(Option<String>, String)>,
    action: Option<String>,
}

impl Vm<'_> {
    /// Handle an OData V4 HTTP request against a workspace CDS Service Definition (`SRVD`).
    ///
    /// Accepts paths like:
    /// - `/odata/v4/ZUI_Travel_O4/` or `/`
    /// - `/odata/v4/ZUI_Travel_O4/$metadata` or `/$metadata`
    /// - `/odata/v4/ZUI_Travel_O4/Travel`
    /// - `/odata/v4/ZUI_Travel_O4/Travel('00000001')`
    /// - `/odata/v4/ZUI_Travel_O4/Travel('00000001')/acceptTravel`
    pub fn handle_odata_request(
        &mut self,
        service_name: Option<&str>,
        req: &HttpRequestData,
        key_mode: JsonKeyMode,
    ) -> HttpInvokeResult {
        let track_only_extra = !self.program.extra_tables.is_empty();
        let before_snap = self.snapshot_tables(track_only_extra);

        let (resolved_srv, rel_path) = match self.resolve_odata_service(service_name, &req.path) {
            Ok(pair) => pair,
            Err((status, msg)) => {
                return self.finish_odata_response(
                    odata_error_response(status, "ODATA_SERVICE_NOT_FOUND", &msg),
                    &before_snap,
                    key_mode,
                    false,
                );
            }
        };

        let method = req.method.trim().to_ascii_uppercase();
        let trimmed = rel_path.trim_matches('/');

        let response = if trimmed.is_empty() {
            if method != "GET" {
                odata_error_response(
                    405,
                    "METHOD_NOT_ALLOWED",
                    "Service document only supports GET",
                )
            } else {
                self.odata_service_document(&resolved_srv)
            }
        } else if trimmed.eq_ignore_ascii_case("$metadata") {
            self.odata_metadata_xml(&resolved_srv)
        } else if trimmed.eq_ignore_ascii_case("$batch") {
            if method != "POST" {
                odata_error_response(405, "METHOD_NOT_ALLOWED", "$batch only supports POST")
            } else {
                self.odata_handle_batch(&resolved_srv, req, key_mode)
            }
        } else {
            self.dispatch_odata_entity_request(&resolved_srv, &method, trimmed, req, key_mode)
        };

        let ok = response.status < 400;
        self.finish_odata_response(response, &before_snap, key_mode, ok)
    }

    fn dispatch_odata_entity_request(
        &mut self,
        resolved_srv: &ServiceDefinition,
        method: &str,
        trimmed: &str,
        req: &HttpRequestData,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        match parse_odata_entity_path(trimmed) {
            None => odata_error_response(
                400,
                "ODATA_BAD_PATH",
                &format!("Invalid OData V4 path `{trimmed}`"),
            ),
            Some(parsed) => {
                let exposure_opt = resolved_srv.exposures.iter().find(|e| {
                    e.alias.eq_ignore_ascii_case(&parsed.entity_set)
                        || e.entity_name.eq_ignore_ascii_case(&parsed.entity_set)
                });

                let Some(exposure) = exposure_opt else {
                    // Check for Unbound Action (`POST /ActionName` or `POST /Namespace.ActionName`)
                    if method == "POST"
                        && parsed.action.is_none()
                        && parsed.keys.is_empty()
                        && let Some(resp) = self.odata_try_unbound_action(
                            resolved_srv,
                            &parsed.entity_set,
                            &req.body,
                            key_mode,
                        )
                    {
                        return resp;
                    }
                    // Check for Unbound Function (`GET /FuncName(p=v)` or `GET /Namespace.FuncName`)
                    if method == "GET"
                        && parsed.action.is_none()
                        && let Some(resp) = self.odata_try_unbound_function(
                            resolved_srv,
                            &parsed.entity_set,
                            &parsed.keys,
                            &req.query,
                            key_mode,
                        )
                    {
                        return resp;
                    }
                    return odata_error_response(
                        404,
                        "ODATA_ENTITY_NOT_FOUND",
                        &format!(
                            "EntitySet `{}` is not exposed by service `{}`",
                            parsed.entity_set, resolved_srv.display_name
                        ),
                    );
                };

                let entity_upper = exposure.entity_name.clone();
                let alias = exposure.alias.clone();

                let mut resp = match (method, parsed.keys.is_empty(), parsed.action.as_deref()) {
                    ("GET", true, None) => {
                        self.odata_get_collection(&entity_upper, &alias, &req.query, key_mode)
                    }
                    ("GET", false, None) => self.odata_get_single(
                        &entity_upper,
                        &alias,
                        &parsed.keys,
                        &req.query,
                        &req.headers,
                        key_mode,
                    ),
                    ("POST", true, None) => self.odata_create_entity(
                        &entity_upper,
                        &alias,
                        &req.query,
                        &req.body,
                        key_mode,
                    ),
                    ("PATCH" | "PUT", false, None) => self.odata_update_entity(
                        &entity_upper,
                        &alias,
                        &parsed.keys,
                        &req.headers,
                        &req.body,
                        key_mode,
                    ),
                    ("DELETE", false, None) => {
                        self.odata_delete_entity(&entity_upper, &parsed.keys, &req.headers)
                    }
                    ("POST", false, Some(act)) => self.odata_execute_action(
                        &entity_upper,
                        &alias,
                        &parsed.keys,
                        act,
                        &req.headers,
                        &req.body,
                        key_mode,
                    ),
                    ("POST", true, Some(act)) => self.odata_execute_collection_action(
                        &entity_upper,
                        &alias,
                        act,
                        &req.body,
                        key_mode,
                    ),
                    ("GET", false, Some(func_seg)) => self.odata_execute_bound_function(
                        &entity_upper,
                        &alias,
                        Some(&parsed.keys),
                        func_seg,
                        &req.query,
                        key_mode,
                    ),
                    ("GET", true, Some(func_seg)) => self.odata_execute_bound_function(
                        &entity_upper,
                        &alias,
                        None,
                        func_seg,
                        &req.query,
                        key_mode,
                    ),
                    _ => odata_error_response(
                        405,
                        "METHOD_NOT_ALLOWED",
                        &format!("Unsupported OData V4 operation `{method} /{trimmed}`"),
                    ),
                };

                if matches!(method, "POST" | "PATCH" | "PUT")
                    && (200..300).contains(&resp.status)
                    && has_prefer_token(&req.headers, "return=minimal")
                {
                    resp.status = 204;
                    resp.reason = "No Content".into();
                    resp.body.clear();
                    resp.headers.remove("Content-Type");
                    resp.headers
                        .insert("Preference-Applied".into(), "return=minimal".into());
                }

                resp
            }
        }
    }

    fn finish_odata_response(
        &self,
        response: HttpResponseData,
        before_snap: &crate::script::TableSnapshot,
        key_mode: JsonKeyMode,
        ok: bool,
    ) -> HttpInvokeResult {
        let table_deltas = if ok {
            self.compute_table_deltas(before_snap, key_mode)
        } else {
            Vec::new()
        };
        let plain_console = self.console.plain_text();
        HttpInvokeResult {
            ok,
            response,
            table_deltas,
            console: self.console.clone(),
            plain_console,
            sy: self.sy.clone(),
            fuel_used: self.config.max_fuel.saturating_sub(self.fuel_left),
            rap_events: self.rap_events.clone(),
            pending_http_request: self.pending_http_request.clone(),
            runtime_error: None,
        }
    }

    fn resolve_odata_service(
        &self,
        explicit_name: Option<&str>,
        raw_path: &str,
    ) -> Result<(ServiceDefinition, String), (u16, String)> {
        // Strip `/odata/v4/<svc>` prefix if present in the URL path
        if let Some(after_prefix) = raw_path
            .strip_prefix("/odata/v4/")
            .or_else(|| raw_path.strip_prefix("/odata/"))
        {
            let mut parts = after_prefix.splitn(2, '/');
            let url_srv = parts.next().unwrap_or("");
            let rest = parts.next().unwrap_or("");
            if !url_srv.is_empty() {
                let up = url_srv.to_ascii_uppercase();
                if let Some(srv) = self.program.services.get(&up) {
                    return Ok((srv.clone(), rest.to_string()));
                }
                if explicit_name.is_none() {
                    return Err((404, format!("OData V4 service `{url_srv}` not found")));
                }
            }
        }

        if let Some(name) = explicit_name {
            let up = name.trim().to_ascii_uppercase();
            if let Some(srv) = self.program.services.get(&up) {
                return Ok((srv.clone(), raw_path.to_string()));
            }
            return Err((404, format!("OData V4 service `{name}` not found")));
        }

        if let Some(first) = self
            .program
            .service_order
            .first()
            .and_then(|n| self.program.services.get(n))
        {
            return Ok((first.clone(), raw_path.to_string()));
        }

        Err((
            404,
            "No CDS Service Definition (`DEFINE SERVICE`) found in workspace".into(),
        ))
    }

    fn odata_service_document(&self, srv: &ServiceDefinition) -> HttpResponseData {
        let value: Vec<serde_json::Value> = srv
            .exposures
            .iter()
            .map(|e| {
                serde_json::json!({
                    "name": e.alias,
                    "kind": "EntitySet",
                    "url": e.alias,
                })
            })
            .collect();
        odata_json_response(
            200,
            serde_json::json!({
                "@odata.context": "$metadata",
                "value": value,
            }),
        )
    }

    fn odata_metadata_xml(&self, srv: &ServiceDefinition) -> HttpResponseData {
        let ns = format!("com.sap.gateway.srvd.{}", srv.display_name);
        let mut xml = String::new();
        let _ = writeln!(xml, r#"<?xml version="1.0" encoding="utf-8"?>"#);
        let _ = writeln!(
            xml,
            r#"<edmx:Edmx Version="4.0" xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx">"#
        );
        let _ = writeln!(xml, r#"  <edmx:DataServices>"#);
        let _ = writeln!(
            xml,
            r#"    <Schema Namespace="{ns}" xmlns="http://docs.oasis-open.org/odata/ns/edm">"#
        );

        let mut actions_xml = String::new();
        let mut annotations_xml = String::new();

        for ex in &srv.exposures {
            let type_name = format!("{}Type", ex.alias);
            let keys = self.program.resolve_entity_keys(&ex.entity_name);
            let disp = self.program.resolve_field_display_names(&ex.entity_name);
            let bdef_ent = self.program.find_bdef_entity(&ex.entity_name);
            let with_draft = bdef_ent.is_some_and(|(b, _)| b.with_draft);
            let _ = writeln!(xml, r#"      <EntityType Name="{type_name}">"#);
            if !keys.is_empty() {
                let _ = writeln!(xml, r#"        <Key>"#);
                for k in &keys {
                    let prop = format_odata_prop_name(k, &disp, "X");
                    let _ = writeln!(xml, r#"          <PropertyRef Name="{prop}"/>"#);
                }
                if with_draft {
                    let _ = writeln!(xml, r#"          <PropertyRef Name="IsActiveEntity"/>"#);
                }
                let _ = writeln!(xml, r#"        </Key>"#);
            }
            if let Some(st) = self.program.resolve_entity_struct(&ex.entity_name) {
                for f in &st.fields {
                    let prop = format_odata_prop_name(&f.name, &disp, "X");
                    let edm = abap_type_to_edm(&f.ty);
                    let _ = writeln!(xml, r#"        <Property Name="{prop}" Type="{edm}"/>"#);
                }
            }
            if with_draft {
                let _ = writeln!(
                    xml,
                    r#"        <Property Name="IsActiveEntity" Type="Edm.Boolean" Nullable="false"/>"#
                );
                let _ = writeln!(
                    xml,
                    r#"        <Property Name="HasActiveEntity" Type="Edm.Boolean" Nullable="false"/>"#
                );
                let _ = writeln!(
                    xml,
                    r#"        <Property Name="HasDraftEntity" Type="Edm.Boolean" Nullable="false"/>"#
                );
            }
            if let Some(view) = self.program.cds_views.get(&ex.entity_name) {
                for assoc in &view.query.associations {
                    let target_alias = srv
                        .exposures
                        .iter()
                        .find(|e| e.entity_name == assoc.target)
                        .map(|e| e.alias.as_str())
                        .unwrap_or(assoc.target.as_str());
                    let nav_ty = if assoc.is_to_one {
                        format!("{ns}.{target_alias}Type")
                    } else {
                        format!("Collection({ns}.{target_alias}Type)")
                    };
                    let _ = writeln!(
                        xml,
                        r#"        <NavigationProperty Name="{}" Type="{nav_ty}"/>"#,
                        assoc.name
                    );
                }
            }
            let _ = writeln!(xml, r#"      </EntityType>"#);

            if let Some((_, eb)) = bdef_ent {
                for act in &eb.actions {
                    if act.is_internal
                        || matches!(
                            act.name.as_str(),
                            "EDIT" | "ACTIVATE" | "DISCARD" | "RESUME" | "PREPARE"
                        )
                    {
                        continue;
                    }
                    let _ = writeln!(
                        actions_xml,
                        r#"      <Action Name="{}" IsBound="true">"#,
                        act.name
                    );
                    let binding_ty = if act.is_static {
                        format!("Collection({ns}.{type_name})")
                    } else {
                        format!("{ns}.{type_name}")
                    };
                    let _ = writeln!(
                        actions_xml,
                        r#"        <Parameter Name="_it" Type="{binding_ty}"/>"#
                    );
                    if let Some(pe) = &act.param_entity
                        && let Some(AbapType::Struct(pst)) = self.program.global_types.get(pe)
                    {
                        for pf in &pst.fields {
                            let _ = writeln!(
                                actions_xml,
                                r#"        <Parameter Name="{}" Type="{}"/>"#,
                                pf.name.to_ascii_lowercase(),
                                abap_type_to_edm(&pf.ty)
                            );
                        }
                    }
                    let _ = writeln!(
                        actions_xml,
                        r#"        <ReturnType Type="{ns}.{type_name}"/>"#
                    );
                    let _ = writeln!(actions_xml, r#"      </Action>"#);
                }
                for func in &eb.functions {
                    if func.is_internal {
                        continue;
                    }
                    let _ = writeln!(
                        actions_xml,
                        r#"      <Function Name="{}" IsBound="true">"#,
                        func.name
                    );
                    let binding_ty = if func.is_static {
                        format!("Collection({ns}.{type_name})")
                    } else {
                        format!("{ns}.{type_name}")
                    };
                    let _ = writeln!(
                        actions_xml,
                        r#"        <Parameter Name="_it" Type="{binding_ty}"/>"#
                    );
                    if let Some(pe) = &func.parameter_entity
                        && let Some(AbapType::Struct(pst)) = self.program.global_types.get(pe)
                    {
                        for pf in &pst.fields {
                            let _ = writeln!(
                                actions_xml,
                                r#"        <Parameter Name="{}" Type="{}"/>"#,
                                pf.name.to_ascii_lowercase(),
                                abap_type_to_edm(&pf.ty)
                            );
                        }
                    }
                    let ret_inner = if func.result_self {
                        format!("{ns}.{type_name}")
                    } else if let Some(re) = &func.result_entity {
                        format!("{ns}.{re}Type")
                    } else {
                        format!("{ns}.{type_name}")
                    };
                    let is_many = func
                        .result_cardinality
                        .as_deref()
                        .is_some_and(|c| c.contains('*'));
                    let ret_ty = if is_many {
                        format!("Collection({ret_inner})")
                    } else {
                        ret_inner
                    };
                    let _ = writeln!(actions_xml, r#"        <ReturnType Type="{ret_ty}"/>"#);
                    let _ = writeln!(actions_xml, r#"      </Function>"#);
                }
                if with_draft {
                    for d_act in [
                        "draftEdit",
                        "draftPrepare",
                        "draftActivate",
                        "draftDiscard",
                        "draftResume",
                    ] {
                        let _ = writeln!(
                            actions_xml,
                            r#"      <Action Name="{d_act}" IsBound="true">"#
                        );
                        let _ = writeln!(
                            actions_xml,
                            r#"        <Parameter Name="_it" Type="{ns}.{type_name}"/>"#
                        );
                        if d_act != "draftDiscard" {
                            let _ = writeln!(
                                actions_xml,
                                r#"        <ReturnType Type="{ns}.{type_name}"/>"#
                            );
                        }
                        let _ = writeln!(actions_xml, r#"      </Action>"#);
                    }
                }
            }

            // Emit CSDL 4.0 `<Annotations>` from merged DDLS + DDLX `ui_metadata`, DraftRoot & RAP Side Effects!
            let ui_meta = self.program.ui_metadata.get(&ex.entity_name);
            let side_effects: &[abap_cloud_hir::RapSideEffectDef] = bdef_ent
                .map(|(_, eb)| eb.side_effects.as_slice())
                .unwrap_or(&[]);
            if with_draft || ui_meta.is_some() || !side_effects.is_empty() {
                append_csdl_annotations(
                    &mut annotations_xml,
                    &ns,
                    &ex.alias,
                    &type_name,
                    with_draft,
                    ui_meta,
                    side_effects,
                    &disp,
                );
            }
        }

        xml.push_str(&actions_xml);
        let _ = writeln!(xml, r#"      <EntityContainer Name="Container">"#);
        for ex in &srv.exposures {
            let _ = writeln!(
                xml,
                r#"        <EntitySet Name="{}" EntityType="{ns}.{}Type"/>"#,
                ex.alias, ex.alias
            );
        }
        let _ = writeln!(xml, r#"      </EntityContainer>"#);
        xml.push_str(&annotations_xml);
        let _ = writeln!(xml, r#"    </Schema>"#);
        let _ = writeln!(xml, r#"  </edmx:DataServices>"#);
        let _ = writeln!(xml, r#"</edmx:Edmx>"#);

        HttpResponseData {
            status: 200,
            reason: "OK".into(),
            headers: HashMap::from([
                (
                    "Content-Type".into(),
                    "application/xml; charset=utf-8".into(),
                ),
                ("OData-Version".into(), "4.0".into()),
            ]),
            body: xml,
        }
    }

    fn load_authorized_entity_rows(
        &mut self,
        entity_upper: &str,
    ) -> Result<(Rc<StructType>, Vec<StructValue>), HttpResponseData> {
        let loc = SourceLoc::synthetic(entity_upper);
        let plan = QueryPlan {
            ctes: Vec::new(),
            distinct: false,
            from: SqlSource {
                kind: SqlSourceKind::NamedEntity {
                    name: entity_upper.to_string(),
                    args: Vec::new(),
                },
                alias: entity_upper.to_string(),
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
            privileged_access: false,
        };
        self.push_host_frame("__ODATA", HashMap::new(), loc.clone());
        let rel_res = self.eval_query_plan(&plan, &HashMap::new(), &loc, 0);
        self.frames.pop();

        let rel = match rel_res {
            Ok(r) => r,
            Err(sig) => {
                let err = self.signal_to_runtime_error(sig);
                return Err(odata_error_response(
                    500,
                    &err.exception_class,
                    &err.message,
                ));
            }
        };

        // Enforce CDS DCL row-level authorization!
        let mut authorized = Vec::with_capacity(rel.rows.len());
        for row in rel.rows {
            if self.is_row_authorized_by_dcl(entity_upper, &row) {
                authorized.push(row);
            }
        }

        Ok((rel.row_type, authorized))
    }

    /// Load active rows + (for `with draft` entities) persisted draft rows from `draft_table`,
    /// returning `(row, is_active, has_active, has_draft)` entries.
    fn load_odata_rows_with_drafts(
        &mut self,
        entity_upper: &str,
    ) -> Result<Vec<(StructValue, bool, bool, bool)>, HttpResponseData> {
        let (_row_ty, active_rows) = self.load_authorized_entity_rows(entity_upper)?;
        let Some((bdef, eb)) = self
            .program
            .find_bdef_entity(entity_upper)
            .map(|(b, e)| (b.clone(), e.clone()))
        else {
            return Ok(active_rows
                .into_iter()
                .map(|r| (r, true, false, false))
                .collect());
        };
        if !bdef.with_draft {
            return Ok(active_rows
                .into_iter()
                .map(|r| (r, true, false, false))
                .collect());
        }

        self.hydrate_drafts_from_db(&eb);
        let buf_key = eb
            .base_entity_name
            .clone()
            .unwrap_or_else(|| eb.entity_name.clone());
        let key_fields = self.program.resolve_entity_keys(entity_upper);
        let draft_cds_rows: Vec<StructValue> = self
            .rap_buffer
            .entities
            .get(&buf_key)
            .map(|b| b.drafts.iter().map(|d| d.cds_row.clone()).collect())
            .unwrap_or_default();

        let extract_key_strings = |r: &StructValue| -> Vec<(String, String)> {
            key_fields
                .iter()
                .filter_map(|k| {
                    lookup_row_field_fuzzy(r, k).map(|v| (k.clone(), v.to_abap_string()))
                })
                .collect()
        };

        let mut out: Vec<(StructValue, bool, bool, bool)> = Vec::new();
        // Draft rows first (so Fiori List Report shows user's own drafts prominently at top!)
        for dr in &draft_cds_rows {
            let dk = extract_key_strings(dr);
            let has_active = active_rows.iter().any(|ar| row_matches_keys(ar, &dk));
            let enriched = self.enrich_draft_row_for_entity(entity_upper, dr);
            if self.is_row_authorized_by_dcl(entity_upper, &enriched) {
                out.push((enriched, false, has_active, false));
            }
        }
        // Active rows (marking `has_draft` when a draft sibling exists)
        for ar in active_rows {
            let ak = extract_key_strings(&ar);
            let has_draft = draft_cds_rows.iter().any(|dr| row_matches_keys(dr, &ak));
            out.push((ar, true, false, has_draft));
        }
        Ok(out)
    }

    /// Project a base-BO draft row into the exposed projection CDS entity schema (populating
    /// joined display fields like `AgencyName`, `CustomerName`, `OverallStatusText` when available).
    fn enrich_draft_row_for_entity(
        &self,
        entity_upper: &str,
        draft_row: &StructValue,
    ) -> StructValue {
        let Some(target_st) = self.program.resolve_entity_struct(entity_upper) else {
            return draft_row.clone();
        };
        let mut out = match AbapValue::initial_for(&AbapType::Struct(Rc::clone(&target_st))) {
            AbapValue::Struct(s) => *s,
            _ => unreachable!(),
        };
        for (sf, slot) in target_st.fields.iter().zip(&mut out.fields) {
            if let Some(sv) = lookup_row_field_fuzzy(draft_row, &sf.name)
                && let Ok(c) = sv.convert_to(&sf.ty)
            {
                *slot = c;
            }
        }
        // Resolve well-known VH display texts on draft rows (`AgencyName`, `CustomerName`, `OverallStatusText`)
        if let Some(aid) = lookup_row_field_fuzzy(&out, "AGENCYID")
            .map(|v| v.to_abap_string().trim().to_string())
            .filter(|s| !s.is_empty())
            && let Some(slot) = out.get_mut("AGENCYNAME")
            && let Some(ag_store) = self.db.get_table("/DMO/AGENCY")
            && let Some(ag) = ag_store.rows.iter().find(|r| {
                r.get("AGENCY_ID")
                    .is_some_and(|v| v.to_abap_string().trim().eq_ignore_ascii_case(&aid))
            })
            && let Some(name_v) = ag.get("NAME")
        {
            *slot = name_v.clone();
        }
        if let Some(cid) = lookup_row_field_fuzzy(&out, "CUSTOMERID")
            .map(|v| v.to_abap_string().trim().to_string())
            .filter(|s| !s.is_empty())
            && let Some(slot) = out.get_mut("CUSTOMERNAME")
            && let Some(cu_store) = self.db.get_table("/DMO/CUSTOMER")
            && let Some(cu) = cu_store.rows.iter().find(|r| {
                r.get("CUSTOMER_ID")
                    .is_some_and(|v| v.to_abap_string().trim().eq_ignore_ascii_case(&cid))
            })
            && let Some(name_v) = cu.get("LAST_NAME")
        {
            *slot = name_v.clone();
        }
        if let Some(st_code) = lookup_row_field_fuzzy(&out, "OVERALLSTATUS")
            .map(|v| v.to_abap_string().trim().to_string())
            .filter(|s| !s.is_empty())
            && let Some(slot) = out.get_mut("OVERALLSTATUSTEXT")
            && let Some(vh_store) = self.db.get_table("/DMO/I_OVERALL_STATUS_VH")
            && let Some(vh) = vh_store.rows.iter().find(|r| {
                r.get("OVERALLSTATUS")
                    .is_some_and(|v| v.to_abap_string().trim().eq_ignore_ascii_case(&st_code))
            })
            && let Some(txt_v) = vh.get("TEXT")
        {
            *slot = txt_v.clone();
        }
        out
    }

    fn compute_odata_row_features(
        &mut self,
        entity_upper: &str,
        entries: &[(StructValue, bool, bool, bool)],
    ) -> Vec<Option<crate::rap_exec::InstanceFeatureFlags>> {
        let Some((bdef, eb)) = self
            .program
            .find_bdef_entity(entity_upper)
            .map(|(b, e)| (b.clone(), e.clone()))
        else {
            return vec![None; entries.len()];
        };
        if entries.is_empty() {
            return Vec::new();
        }
        let instances: Vec<(Vec<(String, AbapValue)>, bool)> = entries
            .iter()
            .map(|(row, is_active, _, _)| {
                let kps = eb
                    .key_fields
                    .iter()
                    .map(|k| {
                        let v = lookup_row_field_fuzzy(row, k)
                            .cloned()
                            .unwrap_or(AbapValue::Int4(0));
                        (k.clone(), v)
                    })
                    .collect();
                (kps, !*is_active)
            })
            .collect();
        let loc = SourceLoc::synthetic(entity_upper);
        match self.eval_instance_features(&bdef, &eb, &instances, &loc) {
            Ok(flags) => flags.into_iter().map(Some).collect(),
            Err(_) => vec![None; entries.len()],
        }
    }

    fn odata_get_collection(
        &mut self,
        entity_upper: &str,
        alias: &str,
        query: &HashMap<String, String>,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let with_draft = self
            .program
            .find_bdef_entity(entity_upper)
            .is_some_and(|(b, _)| b.with_draft);
        let prev_search = self.active_rap_search.take();
        if let Some(s) = get_query_ci(query, "$search")
            && !s.trim().is_empty()
        {
            self.active_rap_search = Some(s.trim().to_string());
        }
        let rows_res = self.load_odata_rows_with_drafts(entity_upper);
        self.active_rap_search = prev_search;
        let mut entries = match rows_res {
            Ok(r) => r,
            Err(resp) => return resp,
        };

        // 0. `$apply` pipeline (`filter(...)`, `compute(...)`, `groupby((...),aggregate(...))`, `aggregate(...)`)
        if let Some(apply_str) = get_query_ci(query, "$apply")
            && !apply_str.trim().is_empty()
        {
            match self.exec_odata_apply(
                entity_upper,
                alias,
                apply_str,
                &mut entries,
                query,
                key_mode,
            ) {
                Ok(Some(resp)) => return resp,
                Ok(None) => {}
                Err(msg) => return odata_error_response(400, "ODATA_INVALID_APPLY", &msg),
            }
        }

        // 1. `$filter` (supports rich expressions, `in`, string/date functions, arithmetic,
        //    collection lambdas `any`/`all`, navigation paths, and `IsActiveEntity eq true|false`)
        if let Some(filter_str) = get_query_ci(query, "$filter")
            && !filter_str.trim().is_empty()
        {
            let filter_expr = match parse_odata_filter(filter_str) {
                Ok(e) => e,
                Err(msg) => return odata_error_response(400, "ODATA_INVALID_FILTER", &msg),
            };
            let mut assoc_cache: HashMap<String, Vec<StructValue>> = HashMap::new();
            let mut filtered = Vec::with_capacity(entries.len());
            for entry in entries {
                if self.eval_odata_filter(
                    &filter_expr,
                    entity_upper,
                    &entry.0,
                    entry.1,
                    &HashMap::new(),
                    &mut assoc_cache,
                ) {
                    filtered.push(entry);
                }
            }
            entries = filtered;
        }

        // 1b. `$search` (free-text terms, quoted phrases, AND/OR/NOT, parentheses)
        if let Some(search_str) = get_query_ci(query, "$search")
            && !search_str.trim().is_empty()
        {
            let search_expr = match parse_odata_search(search_str) {
                Ok(e) => e,
                Err(msg) => return odata_error_response(400, "ODATA_INVALID_SEARCH", &msg),
            };
            let search_fields = self.resolve_default_search_fields(entity_upper);
            entries.retain(|(r, _, _, _)| eval_odata_search(&search_expr, r, &search_fields));
        }

        // 2. `$orderby`
        if let Some(ob_str) = get_query_ci(query, "$orderby") {
            let specs: Vec<(String, bool)> = ob_str
                .split(',')
                .filter_map(|part| {
                    let mut it = part.split_whitespace();
                    let field = it.next()?.to_string();
                    let desc = it.next().is_some_and(|d| d.eq_ignore_ascii_case("desc"));
                    Some((field, desc))
                })
                .collect();
            if !specs.is_empty() {
                entries.sort_by(|(a, _, _, _), (b, _, _, _)| {
                    for (field, desc) in &specs {
                        let va = lookup_row_field_fuzzy(a, field);
                        let vb = lookup_row_field_fuzzy(b, field);
                        let ord = match (va, vb) {
                            (Some(x), Some(y)) => x.abap_cmp(y),
                            (Some(_), None) => Ordering::Greater,
                            (None, Some(_)) => Ordering::Less,
                            (None, None) => Ordering::Equal,
                        };
                        if ord != Ordering::Equal {
                            return if *desc { ord.reverse() } else { ord };
                        }
                    }
                    Ordering::Equal
                });
            }
        }

        let total_count = entries.len();

        // 3. `$skip` & `$top`
        let skip = get_query_ci(query, "$skip")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let top = get_query_ci(query, "$top").and_then(|s| s.parse::<usize>().ok());
        let paged: Vec<(StructValue, bool, bool, bool)> = entries
            .into_iter()
            .skip(skip)
            .take(top.unwrap_or(usize::MAX))
            .collect();

        // 4. `$select`
        let select_fields: Option<Vec<String>> = get_query_ci(query, "$select").map(|s| {
            s.split(',')
                .map(|f| normalize_ident(f.trim()))
                .filter(|f| !f.is_empty())
                .collect()
        });

        // 4b. `$compute=<expr> as <Alias>[, ...]`
        let compute_specs = match get_query_ci(query, "$compute") {
            Some(cstr) if !cstr.trim().is_empty() => match parse_odata_compute(cstr) {
                Ok(specs) => specs,
                Err(msg) => return odata_error_response(400, "ODATA_INVALID_COMPUTE", &msg),
            },
            _ => Vec::new(),
        };

        let disp = self.program.resolve_field_display_names(entity_upper);
        let ui2 = key_mode.as_ui2_mode();
        let expand_specs = get_query_ci(query, "$expand")
            .map(|s| parse_odata_expand(s))
            .unwrap_or_default();
        let wants_draft_admin_expand = expand_specs
            .iter()
            .any(|es| es.prop_name.eq_ignore_ascii_case("DraftAdministrativeData"));
        let expanded_data = self.preload_expand_targets(entity_upper, &expand_specs);
        let feat_flags = self.compute_odata_row_features(entity_upper, &paged);

        let pref_etag = self.preferred_etag_fields(entity_upper);
        let mut compute_assoc_cache: HashMap<String, Vec<StructValue>> = HashMap::new();
        let mut value: Vec<serde_json::Value> = Vec::with_capacity(paged.len());
        for ((r, is_active, has_active, has_draft), fopt) in paged.iter().zip(feat_flags) {
            let mut jv = serialize_odata_row(r, select_fields.as_deref(), &disp, ui2);
            if let serde_json::Value::Object(map) = &mut jv {
                map.insert(
                    "@odata.etag".into(),
                    serde_json::Value::String(compute_entity_etag_with_preferred(r, &pref_etag)),
                );
                for (cexpr, calias) in &compute_specs {
                    let computed = self
                        .eval_odata_value_expr(
                            cexpr,
                            entity_upper,
                            r,
                            *is_active,
                            &HashMap::new(),
                            &mut compute_assoc_cache,
                        )
                        .map_or(serde_json::Value::Null, |v| {
                            abap_to_json_value(&v, ui2, false)
                        });
                    map.insert(calias.clone(), computed);
                }
            }
            attach_expanded_fields(&mut jv, r, &expanded_data, ui2);
            attach_draft_and_feature_fields(
                &mut jv,
                with_draft,
                *is_active,
                *has_active,
                *has_draft,
                fopt.as_ref(),
            );
            if with_draft && (!*is_active || *has_draft || wants_draft_admin_expand) {
                let admin = if !*is_active || *has_draft {
                    self.build_draft_admin_data_json(r)
                } else {
                    serde_json::Value::Null
                };
                if let serde_json::Value::Object(map) = &mut jv {
                    map.insert("DraftAdministrativeData".into(), admin);
                }
            }
            value.push(jv);
        }

        let mut payload = serde_json::Map::new();
        payload.insert(
            "@odata.context".into(),
            serde_json::Value::String(format!("$metadata#{alias}")),
        );
        if get_query_ci(query, "$count").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
            payload.insert("@odata.count".into(), serde_json::json!(total_count));
        }
        payload.insert("value".into(), serde_json::Value::Array(value));

        odata_json_response(200, serde_json::Value::Object(payload))
    }

    fn odata_get_single(
        &mut self,
        entity_upper: &str,
        alias: &str,
        raw_keys: &[(Option<String>, String)],
        query: &HashMap<String, String>,
        headers: &HashMap<String, String>,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let with_draft = self
            .program
            .find_bdef_entity(entity_upper)
            .is_some_and(|(b, _)| b.with_draft);
        let entries = match self.load_odata_rows_with_drafts(entity_upper) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        let key_fields = self.program.resolve_entity_keys(entity_upper);
        let (key_pairs, req_is_active) = split_odata_keys_and_draft(&key_fields, raw_keys);
        let want_active = req_is_active.unwrap_or(true);

        let Some(found_entry) = entries
            .into_iter()
            .find(|(r, is_act, _, _)| *is_act == want_active && row_matches_keys(r, &key_pairs))
        else {
            return odata_error_response(
                404,
                "ODATA_NOT_FOUND",
                &format!("Entity `{alias}` not found or not authorized"),
            );
        };

        let current_etag = self.odata_entity_etag(entity_upper, &found_entry.0);
        if let Some(inm) = get_header_ci(headers, "If-None-Match")
            && etag_matches(inm, &current_etag)
        {
            return HttpResponseData {
                status: 304,
                reason: "Not Modified".into(),
                headers: HashMap::from([
                    ("OData-Version".into(), "4.0".into()),
                    ("ETag".into(), current_etag),
                ]),
                body: String::new(),
            };
        }

        let select_fields: Option<Vec<String>> = get_query_ci(query, "$select").map(|s| {
            s.split(',')
                .map(|f| normalize_ident(f.trim()))
                .filter(|f| !f.is_empty())
                .collect()
        });
        let compute_specs = match get_query_ci(query, "$compute") {
            Some(cstr) if !cstr.trim().is_empty() => match parse_odata_compute(cstr) {
                Ok(specs) => specs,
                Err(msg) => return odata_error_response(400, "ODATA_INVALID_COMPUTE", &msg),
            },
            _ => Vec::new(),
        };
        let disp = self.program.resolve_field_display_names(entity_upper);
        let ui2 = key_mode.as_ui2_mode();
        let expand_specs = get_query_ci(query, "$expand")
            .map(|s| parse_odata_expand(s))
            .unwrap_or_default();
        let wants_draft_admin_expand = expand_specs
            .iter()
            .any(|es| es.prop_name.eq_ignore_ascii_case("DraftAdministrativeData"));
        let expanded_data = self.preload_expand_targets(entity_upper, &expand_specs);
        let feat_flags =
            self.compute_odata_row_features(entity_upper, std::slice::from_ref(&found_entry));
        let (found, is_active, has_active, has_draft) = found_entry;

        let mut row_json = serialize_odata_row(&found, select_fields.as_deref(), &disp, ui2);
        if !compute_specs.is_empty()
            && let serde_json::Value::Object(map) = &mut row_json
        {
            let mut cache = HashMap::new();
            for (cexpr, calias) in &compute_specs {
                let computed = self
                    .eval_odata_value_expr(
                        cexpr,
                        entity_upper,
                        &found,
                        is_active,
                        &HashMap::new(),
                        &mut cache,
                    )
                    .map_or(serde_json::Value::Null, |v| {
                        abap_to_json_value(&v, ui2, false)
                    });
                map.insert(calias.clone(), computed);
            }
        }
        attach_expanded_fields(&mut row_json, &found, &expanded_data, ui2);
        attach_draft_and_feature_fields(
            &mut row_json,
            with_draft,
            is_active,
            has_active,
            has_draft,
            feat_flags.first().and_then(|f| f.as_ref()),
        );
        if with_draft && (!is_active || has_draft || wants_draft_admin_expand) {
            let admin = if !is_active || has_draft {
                self.build_draft_admin_data_json(&found)
            } else {
                serde_json::Value::Null
            };
            if let serde_json::Value::Object(map) = &mut row_json {
                map.insert("DraftAdministrativeData".into(), admin);
            }
        }
        let mut obj = match row_json {
            serde_json::Value::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        obj.insert(
            "@odata.context".into(),
            serde_json::Value::String(format!("$metadata#{alias}/$entity")),
        );
        obj.insert(
            "@odata.etag".into(),
            serde_json::Value::String(current_etag.clone()),
        );
        let mut resp = odata_json_response(200, serde_json::Value::Object(obj));
        resp.headers.insert("ETag".into(), current_etag);
        resp
    }

    fn odata_create_entity(
        &mut self,
        entity_upper: &str,
        alias: &str,
        query: &HashMap<String, String>,
        body: &str,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let mut parsed_body: serde_json::Map<String, serde_json::Value> = if body.trim().is_empty()
        {
            serde_json::Map::new()
        } else {
            match serde_json::from_str::<serde_json::Value>(body) {
                Ok(serde_json::Value::Object(m)) => m,
                Ok(_) => {
                    return odata_error_response(
                        400,
                        "ODATA_BAD_BODY",
                        "POST entity body must be a JSON object",
                    );
                }
                Err(e) => {
                    return odata_error_response(
                        400,
                        "ODATA_INVALID_JSON",
                        &format!("Invalid JSON body: {e}"),
                    );
                }
            }
        };

        // Route through Managed RAP when a BDEF exists for this entity!
        if let Some((bdef, eb)) = self
            .program
            .find_bdef_entity(entity_upper)
            .map(|(b, e)| (b.clone(), e.clone()))
        {
            let is_draft_create = bdef.with_draft
                && (parsed_body
                    .get("IsActiveEntity")
                    .or_else(|| parsed_body.get("isActiveEntity"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(false)
                    || get_query_ci(query, "draft")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true")));
            if bdef.with_draft {
                self.hydrate_drafts_from_db(&eb);
            }
            if is_draft_create {
                parsed_body.insert("%IS_DRAFT".into(), serde_json::Value::String("01".into()));
            }

            let root = bdef.root_entity.clone();
            let bdef_alias = eb.alias.clone();
            let create_row_ty = Rc::clone(&eb.derived.create_row);
            let mapped_ty = Rc::clone(&bdef.mapped_response_type);
            let failed_ty = Rc::clone(&bdef.failed_response_type);
            let reported_ty = Rc::clone(&bdef.reported_response_type);
            let loc = SourceLoc::synthetic(entity_upper);

            // Detect & strip nested child association/composition payloads for OData V4 Deep Insert
            // (`CREATE` root + recursive `CREATE BY \_Assoc` using `%CID` / `%CID_REF` in one LUW!)
            let root_cid = "__ODATA_DEEP_0".to_string();
            let mut cid_counter = 0usize;
            let mut child_ops: Vec<EmlModifyOp> = Vec::new();
            let mut deep_specs: Vec<DeepInsertChildSpec> = Vec::new();
            build_deep_insert_ops(
                &bdef,
                &eb,
                &root_cid,
                &mut parsed_body,
                is_draft_create,
                &mut cid_counter,
                &mut child_ops,
                &mut deep_specs,
            );
            if !child_ops.is_empty() {
                parsed_body.insert("%CID".into(), serde_json::Value::String(root_cid));
            }

            let row_val = json_to_abap_value(
                &serde_json::Value::Object(parsed_body),
                &AbapType::Struct(Rc::clone(&create_row_ty)),
            );
            let tab_ty = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(create_row_ty),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            });
            let mut itab = ItabData::new(tab_ty);
            let _ = itab.append(row_val);

            let mut operations = Vec::with_capacity(1 + child_ops.len());
            operations.push(EmlModifyOp::Create {
                entity: bdef_alias.clone(),
                auto_fill_cid: true,
                fields: None,
                rows: HirExpr::Literal(AbapValue::Table(Rc::new(itab))),
            });
            operations.extend(child_ops);

            let eml = HirEmlModify {
                root_bdef: Some(root.clone()),
                in_local_mode: false,
                is_augmenting: false,
                operations,
                mapped_target: Some(ident_place("__ODATA_MAPPED")),
                failed_target: Some(ident_place("__ODATA_FAILED")),
                reported_target: Some(ident_place("__ODATA_REPORTED")),
            };

            return self.run_rap_write_and_commit(
                &root,
                entity_upper,
                alias,
                &bdef_alias,
                &eml,
                mapped_ty,
                failed_ty,
                reported_ty,
                201,
                None,
                !is_draft_create,
                is_draft_create,
                &deep_specs,
                false,
                key_mode,
                &loc,
            );
        }

        // Direct DB table fallback when no RAP BDEF is defined
        let Some(store) = self.db.get_table(entity_upper).cloned() else {
            return odata_error_response(
                405,
                "ODATA_NOT_CREATABLE",
                &format!("Entity `{alias}` has no RAP BDEF or writable base table"),
            );
        };
        let row_ty = AbapType::Struct(Rc::clone(&store.schema.row_type));
        let AbapValue::Struct(sv) =
            json_to_abap_value(&serde_json::Value::Object(parsed_body), &row_ty)
        else {
            return odata_error_response(400, "ODATA_BAD_BODY", "Failed to coerce entity row");
        };
        if let Some(store_mut) = self.db.get_table_mut(entity_upper) {
            store_mut.rows.push((*sv).clone());
        }
        let disp = self.program.resolve_field_display_names(entity_upper);
        let etag = self.odata_entity_etag(entity_upper, &sv);
        let mut obj = match serialize_odata_row(&sv, None, &disp, key_mode.as_ui2_mode()) {
            serde_json::Value::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        obj.insert(
            "@odata.context".into(),
            serde_json::Value::String(format!("$metadata#{alias}/$entity")),
        );
        obj.insert(
            "@odata.etag".into(),
            serde_json::Value::String(etag.clone()),
        );
        let location = self.build_odata_entity_key_url(entity_upper, alias, &obj);
        let mut resp = odata_json_response(201, serde_json::Value::Object(obj));
        resp.headers.insert("ETag".into(), etag);
        if let Some(loc_url) = location {
            resp.headers.insert("Location".into(), loc_url.clone());
            resp.headers.insert("OData-EntityId".into(), loc_url);
        }
        resp
    }

    fn odata_update_entity(
        &mut self,
        entity_upper: &str,
        alias: &str,
        raw_keys: &[(Option<String>, String)],
        headers: &HashMap<String, String>,
        body: &str,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let mut parsed_body: serde_json::Map<String, serde_json::Value> =
            match serde_json::from_str::<serde_json::Value>(body) {
                Ok(serde_json::Value::Object(m)) => m,
                Ok(_) => {
                    return odata_error_response(
                        400,
                        "ODATA_BAD_BODY",
                        "PATCH body must be a JSON object",
                    );
                }
                Err(e) => {
                    return odata_error_response(
                        400,
                        "ODATA_INVALID_JSON",
                        &format!("Invalid JSON body: {e}"),
                    );
                }
            };

        let key_fields = self.program.resolve_entity_keys(entity_upper);
        let (key_pairs, req_is_active) = split_odata_keys_and_draft(&key_fields, raw_keys);
        let is_draft_update = req_is_active == Some(false);

        // Enforce DCL authorization & `If-Match` optimistic concurrency on the target instance before mutating!
        let entries = match self.load_odata_rows_with_drafts(entity_upper) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        let Some(existing_entry) = entries.iter().find(|(r, is_act, _, _)| {
            *is_act == !is_draft_update && row_matches_keys(r, &key_pairs)
        }) else {
            return odata_error_response(
                404,
                "ODATA_NOT_FOUND",
                &format!("Entity `{alias}` not found or not authorized"),
            );
        };
        if let Some(resp) = self.check_odata_if_match(entity_upper, headers, &existing_entry.0) {
            return resp;
        }

        // Collect explicitly patched field names BEFORE injecting key fields
        let patch_field_names: Vec<String> = parsed_body
            .keys()
            .filter(|k| !k.eq_ignore_ascii_case("IsActiveEntity"))
            .map(|k| normalize_ident(k))
            .collect();
        for (kf, kv) in &key_pairs {
            parsed_body.insert(kf.clone(), serde_json::Value::String(kv.clone()));
        }
        if is_draft_update {
            parsed_body.insert("%IS_DRAFT".into(), serde_json::Value::String("01".into()));
        }

        if let Some((bdef, eb)) = self
            .program
            .find_bdef_entity(entity_upper)
            .map(|(b, e)| (b.clone(), e.clone()))
        {
            if bdef.with_draft {
                self.hydrate_drafts_from_db(&eb);
            }
            let root = bdef.root_entity.clone();
            let bdef_alias = eb.alias.clone();
            let update_row_ty = Rc::clone(&eb.derived.update_row);
            let mapped_ty = Rc::clone(&bdef.mapped_response_type);
            let failed_ty = Rc::clone(&bdef.failed_response_type);
            let reported_ty = Rc::clone(&bdef.reported_response_type);
            let loc = SourceLoc::synthetic(entity_upper);

            // Map patched JSON keys to canonical ABAP field names for `UPDATE FIELDS ( ... )`
            let mut abap_fields = Vec::new();
            for sf in &update_row_ty.fields {
                if !sf.name.starts_with('%')
                    && patch_field_names.contains(&normalize_ident(&sf.name))
                {
                    abap_fields.push(sf.name.clone());
                }
            }

            let row_val = json_to_abap_value(
                &serde_json::Value::Object(parsed_body),
                &AbapType::Struct(Rc::clone(&update_row_ty)),
            );
            let tab_ty = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(update_row_ty),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            });
            let mut itab = ItabData::new(tab_ty);
            let _ = itab.append(row_val);

            let eml = HirEmlModify {
                root_bdef: Some(root.clone()),
                in_local_mode: false,
                is_augmenting: false,
                operations: vec![EmlModifyOp::Update {
                    entity: bdef_alias.clone(),
                    fields: if abap_fields.is_empty() {
                        None
                    } else {
                        Some(abap_fields)
                    },
                    set_fields: false,
                    rows: HirExpr::Literal(AbapValue::Table(Rc::new(itab))),
                }],
                mapped_target: Some(ident_place("__ODATA_MAPPED")),
                failed_target: Some(ident_place("__ODATA_FAILED")),
                reported_target: Some(ident_place("__ODATA_REPORTED")),
            };

            return self.run_rap_write_and_commit(
                &root,
                entity_upper,
                alias,
                &bdef_alias,
                &eml,
                mapped_ty,
                failed_ty,
                reported_ty,
                200,
                Some(&key_pairs),
                !is_draft_update,
                is_draft_update,
                &[],
                false,
                key_mode,
                &loc,
            );
        }

        // Direct DB table fallback
        if let Some(store) = self.db.get_table_mut(entity_upper)
            && let Some(row_mut) = store
                .rows
                .iter_mut()
                .find(|r| row_matches_keys(r, &key_pairs))
        {
            for (sf, slot) in row_mut.ty.fields.iter().zip(&mut row_mut.fields) {
                let norm = normalize_ident(&sf.name);
                if let Some((_, jv)) = parsed_body.iter().find(|(k, _)| normalize_ident(k) == norm)
                {
                    *slot = json_to_abap_value(jv, &sf.ty);
                }
            }
            let updated = row_mut.clone();
            let disp = self.program.resolve_field_display_names(entity_upper);
            let etag = self.odata_entity_etag(entity_upper, &updated);
            let mut obj = match serialize_odata_row(&updated, None, &disp, key_mode.as_ui2_mode()) {
                serde_json::Value::Object(m) => m,
                _ => serde_json::Map::new(),
            };
            obj.insert(
                "@odata.etag".into(),
                serde_json::Value::String(etag.clone()),
            );
            let mut resp = odata_json_response(200, serde_json::Value::Object(obj));
            resp.headers.insert("ETag".into(), etag);
            return resp;
        }

        odata_error_response(404, "ODATA_NOT_FOUND", "Entity not found")
    }

    fn odata_delete_entity(
        &mut self,
        entity_upper: &str,
        raw_keys: &[(Option<String>, String)],
        headers: &HashMap<String, String>,
    ) -> HttpResponseData {
        let key_fields = self.program.resolve_entity_keys(entity_upper);
        let (key_pairs, req_is_active) = split_odata_keys_and_draft(&key_fields, raw_keys);
        let is_draft_delete = req_is_active == Some(false);

        let entries = match self.load_odata_rows_with_drafts(entity_upper) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        let Some(existing_entry) = entries.iter().find(|(r, is_act, _, _)| {
            *is_act == !is_draft_delete && row_matches_keys(r, &key_pairs)
        }) else {
            return odata_error_response(
                404,
                "ODATA_NOT_FOUND",
                "Entity not found or not authorized",
            );
        };
        if let Some(resp) = self.check_odata_if_match(entity_upper, headers, &existing_entry.0) {
            return resp;
        }

        if let Some((bdef, eb)) = self
            .program
            .find_bdef_entity(entity_upper)
            .map(|(b, e)| (b.clone(), e.clone()))
        {
            if bdef.with_draft {
                self.hydrate_drafts_from_db(&eb);
            }
            let root = bdef.root_entity.clone();
            let bdef_alias = eb.alias.clone();
            let del_row_ty = Rc::clone(&eb.derived.key_row);
            let mapped_ty = Rc::clone(&bdef.mapped_response_type);
            let failed_ty = Rc::clone(&bdef.failed_response_type);
            let reported_ty = Rc::clone(&bdef.reported_response_type);
            let loc = SourceLoc::synthetic(entity_upper);

            let mut key_obj: serde_json::Map<String, serde_json::Value> = key_pairs
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                .collect();
            if is_draft_delete {
                key_obj.insert("%IS_DRAFT".into(), serde_json::Value::String("01".into()));
            }
            let key_val = json_to_abap_value(
                &serde_json::Value::Object(key_obj),
                &AbapType::Struct(Rc::clone(&del_row_ty)),
            );
            let tab_ty = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(del_row_ty),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            });
            let mut itab = ItabData::new(tab_ty);
            let _ = itab.append(key_val);

            let eml = HirEmlModify {
                root_bdef: Some(root.clone()),
                in_local_mode: false,
                is_augmenting: false,
                operations: vec![EmlModifyOp::Delete {
                    entity: bdef_alias.clone(),
                    keys: HirExpr::Literal(AbapValue::Table(Rc::new(itab))),
                }],
                mapped_target: Some(ident_place("__ODATA_MAPPED")),
                failed_target: Some(ident_place("__ODATA_FAILED")),
                reported_target: Some(ident_place("__ODATA_REPORTED")),
            };

            return self.run_rap_write_and_commit(
                &root,
                entity_upper,
                entity_upper,
                &bdef_alias,
                &eml,
                mapped_ty,
                failed_ty,
                reported_ty,
                204,
                None,
                !is_draft_delete,
                is_draft_delete,
                &[],
                false,
                JsonKeyMode::CamelCase,
                &loc,
            );
        }

        if let Some(store) = self.db.get_table_mut(entity_upper) {
            store.rows.retain(|r| !row_matches_keys(r, &key_pairs));
            return HttpResponseData {
                status: 204,
                reason: "No Content".into(),
                headers: HashMap::from([("OData-Version".into(), "4.0".into())]),
                body: String::new(),
            };
        }

        odata_error_response(405, "ODATA_NOT_DELETABLE", "Entity is not deletable")
    }

    #[allow(clippy::too_many_arguments)]
    fn odata_execute_action(
        &mut self,
        entity_upper: &str,
        alias: &str,
        raw_keys: &[(Option<String>, String)],
        raw_action: &str,
        headers: &HashMap<String, String>,
        body: &str,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        // Strip optional OData namespace prefix (`com.sap.gateway.srvd.ZUI_Travel.acceptTravel` -> `acceptTravel`)
        let action_short = raw_action.rsplit('.').next().unwrap_or(raw_action);
        let key_fields = self.program.resolve_entity_keys(entity_upper);
        let (key_pairs, req_is_active) = split_odata_keys_and_draft(&key_fields, raw_keys);

        let Some((bdef, eb)) = self
            .program
            .find_bdef_entity(entity_upper)
            .map(|(b, e)| (b.clone(), e.clone()))
        else {
            return odata_error_response(
                404,
                "ODATA_ACTION_NOT_FOUND",
                &format!("No RAP behavior definition for `{alias}`"),
            );
        };

        // Recognize standard OData V4 Managed Draft actions (`draftEdit`, `draftPrepare`, `draftActivate`, `draftDiscard`, `draftResume`)
        let draft_builtin: Option<&'static str> = if bdef.with_draft {
            match action_short.to_ascii_lowercase().as_str() {
                "draftedit" | "edit" => Some("EDIT"),
                "draftprepare" | "prepare" => Some("PREPARE"),
                "draftactivate" | "activate" => Some("ACTIVATE"),
                "draftdiscard" | "discard" => Some("DISCARD"),
                "draftresume" | "resume" => Some("RESUME"),
                _ => None,
            }
        } else {
            None
        };

        if bdef.with_draft {
            self.hydrate_drafts_from_db(&eb);
        }

        let target_is_draft = match draft_builtin {
            Some("EDIT") => false,
            Some("PREPARE" | "ACTIVATE" | "DISCARD" | "RESUME") => true,
            _ => req_is_active == Some(false),
        };

        // Enforce DCL authorization & `If-Match` concurrency on the target entity first!
        let entries = match self.load_odata_rows_with_drafts(entity_upper) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        let Some(existing_entry) = entries.iter().find(|(r, is_act, _, _)| {
            *is_act == !target_is_draft && row_matches_keys(r, &key_pairs)
        }) else {
            return odata_error_response(
                404,
                "ODATA_NOT_FOUND",
                &format!("Entity `{alias}` not found or not authorized"),
            );
        };
        if let Some(resp) = self.check_odata_if_match(entity_upper, headers, &existing_entry.0) {
            return resp;
        }

        let act_def = if draft_builtin.is_some() {
            None
        } else {
            match eb
                .actions
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case(action_short))
            {
                Some(a) => Some(a.clone()),
                None => {
                    return odata_error_response(
                        404,
                        "ODATA_ACTION_NOT_FOUND",
                        &format!("Bound action `{action_short}` not defined on `{alias}`"),
                    );
                }
            }
        };

        let root = bdef.root_entity.clone();
        let bdef_alias = eb.alias.clone();
        let act_name = draft_builtin
            .map(str::to_string)
            .unwrap_or_else(|| act_def.as_ref().unwrap().name.clone());
        let is_factory = act_def.as_ref().is_some_and(|a| a.is_factory);

        let imp_row_ty = self.resolve_action_import_row_type(&eb, &act_name);
        let mapped_ty = Rc::clone(&bdef.mapped_response_type);
        let failed_ty = Rc::clone(&bdef.failed_response_type);
        let reported_ty = Rc::clone(&bdef.reported_response_type);
        let loc = SourceLoc::synthetic(entity_upper);

        let mut key_obj: serde_json::Map<String, serde_json::Value> = key_pairs
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
            .collect();
        if target_is_draft {
            key_obj.insert("%IS_DRAFT".into(), serde_json::Value::String("01".into()));
        }
        if is_factory {
            key_obj.insert(
                "%CID".into(),
                serde_json::Value::String("__ODATA_FACTORY_1".into()),
            );
        }
        if !body.trim().is_empty()
            && let Ok(param_json) = serde_json::from_str::<serde_json::Value>(body)
        {
            key_obj.insert("%PARAM".into(), param_json);
        }
        let imp_val = json_to_abap_value(
            &serde_json::Value::Object(key_obj),
            &AbapType::Struct(Rc::clone(&imp_row_ty)),
        );
        let tab_ty = Rc::new(TableType {
            kind: TableKind::Standard,
            row_type: AbapType::Struct(imp_row_ty),
            key_fields: Vec::new(),
            unique: false,
            secondary_keys: Vec::new(),
        });
        let mut itab = ItabData::new(tab_ty);
        let _ = itab.append(imp_val);

        let eml = HirEmlModify {
            root_bdef: Some(root.clone()),
            in_local_mode: false,
            is_augmenting: false,
            operations: vec![EmlModifyOp::ExecuteAction {
                entity: bdef_alias.clone(),
                action: act_name,
                keys: HirExpr::Literal(AbapValue::Table(Rc::new(itab))),
                result_target: Some(ident_place("__ODATA_ACT_RESULT")),
            }],
            mapped_target: Some(ident_place("__ODATA_MAPPED")),
            failed_target: Some(ident_place("__ODATA_FAILED")),
            reported_target: Some(ident_place("__ODATA_REPORTED")),
        };

        let (success_status, commit_active, read_back_draft, read_known_keys) = match draft_builtin
        {
            Some("EDIT") => (200, false, true, Some(key_pairs.as_slice())),
            Some("PREPARE" | "RESUME") => (200, false, true, Some(key_pairs.as_slice())),
            Some("ACTIVATE") => (200, true, false, Some(key_pairs.as_slice())),
            Some("DISCARD") => (204, false, false, None),
            _ if is_factory => (201, true, false, None),
            _ => (
                200,
                !target_is_draft,
                target_is_draft,
                Some(key_pairs.as_slice()),
            ),
        };

        self.run_rap_write_and_commit(
            &root,
            entity_upper,
            alias,
            &bdef_alias,
            &eml,
            mapped_ty,
            failed_ty,
            reported_ty,
            success_status,
            read_known_keys,
            commit_active,
            read_back_draft,
            &[],
            true,
            key_mode,
            &loc,
        )
    }

    fn resolve_action_import_row_type(
        &self,
        eb: &RapEntityBehavior,
        act_name: &str,
    ) -> Rc<StructType> {
        self.program
            .global_types
            .get(&format!(
                "RAP::TABLE_FOR_ACTION_IMPORT::{}~{act_name}",
                eb.entity_name
            ))
            .or_else(|| {
                self.program.global_types.get(&format!(
                    "RAP::TABLE_FOR_ACTION_IMPORT::{}~{act_name}",
                    eb.alias
                ))
            })
            .and_then(|t| match t {
                AbapType::Table(tt) => match &tt.row_type {
                    AbapType::Struct(st) => Some(Rc::clone(st)),
                    _ => None,
                },
                _ => None,
            })
            .unwrap_or_else(|| Rc::clone(&eb.derived.key_row))
    }

    /// Route collection-bound / static actions: `POST /EntitySet/Namespace.ActionName` (no entity key).
    fn odata_execute_collection_action(
        &mut self,
        entity_upper: &str,
        alias: &str,
        raw_action: &str,
        body: &str,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let (raw_name, _) = parse_action_or_func_segment(raw_action);
        let action_short = raw_name.rsplit('.').next().unwrap_or(&raw_name);

        if let Some((bdef, eb)) = self
            .program
            .find_bdef_entity(entity_upper)
            .map(|(b, e)| (b.clone(), e.clone()))
        {
            if let Some(act_def) = eb
                .actions
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case(action_short))
                .cloned()
            {
                if bdef.with_draft {
                    self.hydrate_drafts_from_db(&eb);
                }
                let root = bdef.root_entity.clone();
                let bdef_alias = eb.alias.clone();
                let imp_row_ty = self.resolve_action_import_row_type(&eb, &act_def.name);
                let mapped_ty = Rc::clone(&bdef.mapped_response_type);
                let failed_ty = Rc::clone(&bdef.failed_response_type);
                let reported_ty = Rc::clone(&bdef.reported_response_type);
                let loc = SourceLoc::synthetic(entity_upper);

                let mut key_obj = serde_json::Map::new();
                key_obj.insert(
                    "%CID".into(),
                    serde_json::Value::String("__ODATA_STATIC_1".into()),
                );
                if !body.trim().is_empty()
                    && let Ok(param_json) = serde_json::from_str::<serde_json::Value>(body)
                {
                    key_obj.insert("%PARAM".into(), param_json);
                }
                let imp_val = json_to_abap_value(
                    &serde_json::Value::Object(key_obj),
                    &AbapType::Struct(Rc::clone(&imp_row_ty)),
                );
                let tab_ty = Rc::new(TableType {
                    kind: TableKind::Standard,
                    row_type: AbapType::Struct(imp_row_ty),
                    key_fields: Vec::new(),
                    unique: false,
                    secondary_keys: Vec::new(),
                });
                let mut itab = ItabData::new(tab_ty);
                let _ = itab.append(imp_val);

                let eml = HirEmlModify {
                    root_bdef: Some(root.clone()),
                    in_local_mode: false,
                    is_augmenting: false,
                    operations: vec![EmlModifyOp::ExecuteAction {
                        entity: bdef_alias.clone(),
                        action: act_def.name.clone(),
                        keys: HirExpr::Literal(AbapValue::Table(Rc::new(itab))),
                        result_target: Some(ident_place("__ODATA_ACT_RESULT")),
                    }],
                    mapped_target: Some(ident_place("__ODATA_MAPPED")),
                    failed_target: Some(ident_place("__ODATA_FAILED")),
                    reported_target: Some(ident_place("__ODATA_REPORTED")),
                };

                let success_status = if act_def.is_factory { 201 } else { 200 };
                return self.run_rap_write_and_commit(
                    &root,
                    entity_upper,
                    alias,
                    &bdef_alias,
                    &eml,
                    mapped_ty,
                    failed_ty,
                    reported_ty,
                    success_status,
                    None,
                    true,
                    false,
                    &[],
                    true,
                    key_mode,
                    &loc,
                );
            }

            // Fallback: dispatch to static/instance method on BDEF impl class if present
            let preferred_cls = eb
                .impl_class
                .clone()
                .or_else(|| bdef.default_impl_class.clone());
            let params = parse_json_body_params(body);
            if let Some(resp) = self.try_dispatch_abap_method_operation(
                preferred_cls.as_deref(),
                action_short,
                &params,
                &format!("$metadata#{alias}/{action_short}"),
                key_mode,
            ) {
                return resp;
            }
        } else {
            let params = parse_json_body_params(body);
            if let Some(resp) = self.try_dispatch_abap_method_operation(
                None,
                action_short,
                &params,
                &format!("$metadata#{alias}/{action_short}"),
                key_mode,
            ) {
                return resp;
            }
        }

        odata_error_response(
            404,
            "ODATA_ACTION_NOT_FOUND",
            &format!("Collection-bound action `{action_short}` not defined on `{alias}`"),
        )
    }

    /// Route unbound actions: `POST /ActionName` or `POST /Namespace.ActionName`.
    fn odata_try_unbound_action(
        &mut self,
        srv: &ServiceDefinition,
        raw_segment: &str,
        body: &str,
        key_mode: JsonKeyMode,
    ) -> Option<HttpResponseData> {
        let action_short = raw_segment.rsplit('.').next().unwrap_or(raw_segment);

        // 1. Check exposed entities' BDEFs for a matching action
        for ex in &srv.exposures {
            if let Some((_, eb)) = self.program.find_bdef_entity(&ex.entity_name)
                && eb
                    .actions
                    .iter()
                    .any(|a| a.name.eq_ignore_ascii_case(action_short))
            {
                let ent = ex.entity_name.clone();
                let al = ex.alias.clone();
                return Some(self.odata_execute_collection_action(
                    &ent,
                    &al,
                    action_short,
                    body,
                    key_mode,
                ));
            }
        }

        // 2. Check workspace ABAP classes for a matching public static method (`CLASS-METHODS`)
        let params = parse_json_body_params(body);
        self.try_dispatch_abap_method_operation(
            None,
            action_short,
            &params,
            &format!("$metadata#{action_short}"),
            key_mode,
        )
    }

    /// Route instance-bound (`GET /EntitySet(key)/Ns.Func(p=v)`) and collection-bound
    /// (`GET /EntitySet/Ns.Func(p=v)`) OData V4 functions.
    fn odata_execute_bound_function(
        &mut self,
        entity_upper: &str,
        alias: &str,
        raw_keys: Option<&[(Option<String>, String)]>,
        raw_func_seg: &str,
        query: &HashMap<String, String>,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let (raw_name, mut func_params) = parse_action_or_func_segment(raw_func_seg);
        for (k, v) in query {
            if !k.starts_with('$') && !func_params.contains_key(k) {
                func_params.insert(k.clone(), parse_odata_literal_to_json(v));
            }
        }
        let func_short = raw_name.rsplit('.').next().unwrap_or(&raw_name);

        let key_fields = self.program.resolve_entity_keys(entity_upper);
        let (key_pairs, target_is_draft) = if let Some(rk) = raw_keys {
            let (kp, req_is_active) = split_odata_keys_and_draft(&key_fields, rk);
            let is_draft = req_is_active == Some(false);
            let entries = match self.load_odata_rows_with_drafts(entity_upper) {
                Ok(r) => r,
                Err(resp) => return resp,
            };
            if !entries
                .iter()
                .any(|(r, is_act, _, _)| *is_act == !is_draft && row_matches_keys(r, &kp))
            {
                return odata_error_response(
                    404,
                    "ODATA_NOT_FOUND",
                    &format!("Entity `{alias}` not found or not authorized"),
                );
            }
            (kp, is_draft)
        } else {
            (Vec::new(), false)
        };

        // 1. Check RAP BDEF `function` definitions (`READ ENTITIES ... EXECUTE <func>`) first,
        //    then read-only action definitions (`commit_active = false`)
        if let Some((bdef, eb)) = self
            .program
            .find_bdef_entity(entity_upper)
            .map(|(b, e)| (b.clone(), e.clone()))
        {
            if let Some(fn_def) = eb
                .functions
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(func_short))
                .cloned()
            {
                if bdef.with_draft {
                    self.hydrate_drafts_from_db(&eb);
                }
                let root = bdef.root_entity.clone();
                let bdef_alias = eb.alias.clone();
                let imp_row_ty = self.resolve_action_import_row_type(&eb, &fn_def.name);
                let failed_ty = Rc::clone(&bdef.failed_response_type);
                let reported_ty = Rc::clone(&bdef.reported_response_type);
                let loc = SourceLoc::synthetic(entity_upper);

                let mut key_obj: serde_json::Map<String, serde_json::Value> = key_pairs
                    .iter()
                    .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                    .collect();
                if target_is_draft {
                    key_obj.insert("%IS_DRAFT".into(), serde_json::Value::String("01".into()));
                }
                if !func_params.is_empty() {
                    let pmap: serde_json::Map<String, serde_json::Value> =
                        func_params.clone().into_iter().collect();
                    key_obj.insert("%PARAM".into(), serde_json::Value::Object(pmap));
                }
                let imp_val = json_to_abap_value(
                    &serde_json::Value::Object(key_obj),
                    &AbapType::Struct(Rc::clone(&imp_row_ty)),
                );
                let tab_ty = Rc::new(TableType {
                    kind: TableKind::Standard,
                    row_type: AbapType::Struct(imp_row_ty),
                    key_fields: Vec::new(),
                    unique: false,
                    secondary_keys: Vec::new(),
                });
                let mut itab = ItabData::new(tab_ty);
                let _ = itab.append(imp_val);

                let mut locals: HashMap<String, AbapValue> = HashMap::new();
                locals.insert(
                    "__ODATA_FUNC_RESULT".into(),
                    AbapValue::Table(Rc::new(ItabData::new(Rc::new(TableType {
                        kind: TableKind::Standard,
                        row_type: AbapType::Any,
                        key_fields: Vec::new(),
                        unique: false,
                        secondary_keys: Vec::new(),
                    })))),
                );
                locals.insert(
                    "__ODATA_FAILED".into(),
                    AbapValue::initial_for(&AbapType::Struct(failed_ty)),
                );
                locals.insert(
                    "__ODATA_REPORTED".into(),
                    AbapValue::initial_for(&AbapType::Struct(reported_ty)),
                );
                self.push_host_frame("__ODATA_FUNC", locals, loc.clone());

                let eml_read = HirEmlRead {
                    root_bdef: Some(root),
                    in_local_mode: false,
                    privileged: false,
                    forwarding_privileged: false,
                    with_changes: false,
                    dynamic_ops: None,
                    reads: vec![EmlReadOp {
                        entity: bdef_alias,
                        entity_expr: None,
                        by_assoc: None,
                        execute_function: Some(fn_def.name.clone()),
                        fields: None,
                        with_changes: false,
                        keys: HirExpr::Literal(AbapValue::Table(Rc::new(itab))),
                        result_target: Some(ident_place("__ODATA_FUNC_RESULT")),
                        link_target: None,
                    }],
                    failed_target: Some(ident_place("__ODATA_FAILED")),
                    reported_target: Some(ident_place("__ODATA_REPORTED")),
                };
                let read_res = self.exec_eml_read(&eml_read, &loc);
                let frame_out = self.frames.pop();
                if let Err(sig) = read_res {
                    let err = self.signal_to_runtime_error(sig);
                    return odata_error_response(500, &err.exception_class, &err.message);
                }
                let disp = self.program.resolve_field_display_names(entity_upper);
                let ui2 = key_mode.as_ui2_mode();
                if let Some(f) = frame_out {
                    let failed_val = f.get_local("__ODATA_FAILED");
                    let reported_val = f.get_local("__ODATA_REPORTED");
                    if let Some(fv) = failed_val
                        && rap_response_non_empty(fv)
                    {
                        let mut details = Vec::new();
                        if let Some(rv) = reported_val {
                            collect_rap_reported_details(rv, &disp, ui2, &mut details);
                        }
                        let msg = details
                            .first()
                            .and_then(|d| d.get("message").and_then(serde_json::Value::as_str))
                            .map(str::to_string)
                            .unwrap_or_else(|| "RAP function failed".into());
                        return odata_error_response_with_details(
                            400,
                            "RAP_FUNCTION_FAILED",
                            &msg,
                            details,
                        );
                    }
                    let mut sap_msgs = Vec::new();
                    if let Some(rv) = reported_val {
                        collect_sap_messages(rv, &disp, ui2, &mut sap_msgs);
                    }
                    let result_json = match f.get_local("__ODATA_FUNC_RESULT") {
                        Some(AbapValue::Table(t)) => {
                            let is_many = fn_def
                                .result_cardinality
                                .as_deref()
                                .is_some_and(|c| c.contains('*'));
                            let items: Vec<serde_json::Value> = t
                                .rows
                                .iter()
                                .map(|r| {
                                    if let AbapValue::Struct(sv) = r
                                        && let Some(p) = sv.get("%PARAM")
                                    {
                                        return abap_to_json_value(p, ui2, false);
                                    }
                                    abap_to_json_value(r, ui2, false)
                                })
                                .collect();
                            if !is_many && items.len() == 1 {
                                let mut obj = match items.into_iter().next().unwrap() {
                                    serde_json::Value::Object(m) => m,
                                    other => {
                                        let mut m = serde_json::Map::new();
                                        m.insert("value".into(), other);
                                        m
                                    }
                                };
                                obj.insert(
                                    "@odata.context".into(),
                                    serde_json::Value::String(format!(
                                        "$metadata#{alias}/{}",
                                        fn_def.name
                                    )),
                                );
                                serde_json::Value::Object(obj)
                            } else {
                                serde_json::json!({
                                    "@odata.context": format!("$metadata#{alias}/{}", fn_def.name),
                                    "value": items,
                                })
                            }
                        }
                        Some(other) => serde_json::json!({
                            "@odata.context": format!("$metadata#{alias}/{}", fn_def.name),
                            "value": abap_to_json_value(other, ui2, false),
                        }),
                        None => serde_json::json!({
                            "@odata.context": format!("$metadata#{alias}/{}", fn_def.name),
                            "value": [],
                        }),
                    };
                    let mut resp = odata_json_response(200, result_json);
                    attach_sap_messages_header(&mut resp, &sap_msgs);
                    return resp;
                }
            }

            if let Some(act_def) = eb
                .actions
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case(func_short))
                .cloned()
            {
                if bdef.with_draft {
                    self.hydrate_drafts_from_db(&eb);
                }
                let root = bdef.root_entity.clone();
                let bdef_alias = eb.alias.clone();
                let imp_row_ty = self.resolve_action_import_row_type(&eb, &act_def.name);
                let mapped_ty = Rc::clone(&bdef.mapped_response_type);
                let failed_ty = Rc::clone(&bdef.failed_response_type);
                let reported_ty = Rc::clone(&bdef.reported_response_type);
                let loc = SourceLoc::synthetic(entity_upper);

                let mut key_obj: serde_json::Map<String, serde_json::Value> = key_pairs
                    .iter()
                    .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                    .collect();
                if target_is_draft {
                    key_obj.insert("%IS_DRAFT".into(), serde_json::Value::String("01".into()));
                }
                if !func_params.is_empty() {
                    let pmap: serde_json::Map<String, serde_json::Value> =
                        func_params.clone().into_iter().collect();
                    key_obj.insert("%PARAM".into(), serde_json::Value::Object(pmap));
                }
                let imp_val = json_to_abap_value(
                    &serde_json::Value::Object(key_obj),
                    &AbapType::Struct(Rc::clone(&imp_row_ty)),
                );
                let tab_ty = Rc::new(TableType {
                    kind: TableKind::Standard,
                    row_type: AbapType::Struct(imp_row_ty),
                    key_fields: Vec::new(),
                    unique: false,
                    secondary_keys: Vec::new(),
                });
                let mut itab = ItabData::new(tab_ty);
                let _ = itab.append(imp_val);

                let eml = HirEmlModify {
                    root_bdef: Some(root.clone()),
                    in_local_mode: false,
                    is_augmenting: false,
                    operations: vec![EmlModifyOp::ExecuteAction {
                        entity: bdef_alias.clone(),
                        action: act_def.name.clone(),
                        keys: HirExpr::Literal(AbapValue::Table(Rc::new(itab))),
                        result_target: Some(ident_place("__ODATA_ACT_RESULT")),
                    }],
                    mapped_target: Some(ident_place("__ODATA_MAPPED")),
                    failed_target: Some(ident_place("__ODATA_FAILED")),
                    reported_target: Some(ident_place("__ODATA_REPORTED")),
                };

                return self.run_rap_write_and_commit(
                    &root,
                    entity_upper,
                    alias,
                    &bdef_alias,
                    &eml,
                    mapped_ty,
                    failed_ty,
                    reported_ty,
                    200,
                    if key_pairs.is_empty() {
                        None
                    } else {
                        Some(key_pairs.as_slice())
                    },
                    false,
                    target_is_draft,
                    &[],
                    true,
                    key_mode,
                    &loc,
                );
            }

            // 2. Fallback: ABAP method handler on BDEF impl class (passing entity keys + function params)
            let preferred_cls = eb
                .impl_class
                .clone()
                .or_else(|| bdef.default_impl_class.clone());
            for (k, v) in &key_pairs {
                func_params
                    .entry(k.clone())
                    .or_insert_with(|| serde_json::Value::String(v.clone()));
            }
            if let Some(resp) = self.try_dispatch_abap_method_operation(
                preferred_cls.as_deref(),
                func_short,
                &func_params,
                &format!("$metadata#{alias}/{func_short}"),
                key_mode,
            ) {
                return resp;
            }
        } else {
            for (k, v) in &key_pairs {
                func_params
                    .entry(k.clone())
                    .or_insert_with(|| serde_json::Value::String(v.clone()));
            }
            if let Some(resp) = self.try_dispatch_abap_method_operation(
                None,
                func_short,
                &func_params,
                &format!("$metadata#{alias}/{func_short}"),
                key_mode,
            ) {
                return resp;
            }
        }

        odata_error_response(
            404,
            "ODATA_FUNCTION_NOT_FOUND",
            &format!("Function `{func_short}` not defined on `{alias}`"),
        )
    }

    /// Route unbound GET functions: `GET /FuncName(p=v)` or `GET /Namespace.FuncName(p=v)`.
    fn odata_try_unbound_function(
        &mut self,
        srv: &ServiceDefinition,
        raw_segment: &str,
        raw_args: &[(Option<String>, String)],
        query: &HashMap<String, String>,
        key_mode: JsonKeyMode,
    ) -> Option<HttpResponseData> {
        let func_short = raw_segment.rsplit('.').next().unwrap_or(raw_segment);
        let mut params: HashMap<String, serde_json::Value> = HashMap::new();
        for (idx, (opt_k, raw_v)) in raw_args.iter().enumerate() {
            let k = opt_k.clone().unwrap_or_else(|| format!("ARG_{}", idx + 1));
            params.insert(k, parse_odata_literal_to_json(raw_v));
        }
        for (k, v) in query {
            if !k.starts_with('$') && !params.contains_key(k) {
                params.insert(k.clone(), parse_odata_literal_to_json(v));
            }
        }

        // 1. Check exposed entities' BDEFs for a matching action/function
        for ex in &srv.exposures {
            if let Some((_, eb)) = self.program.find_bdef_entity(&ex.entity_name)
                && eb
                    .actions
                    .iter()
                    .any(|a| a.name.eq_ignore_ascii_case(func_short))
            {
                let ent = ex.entity_name.clone();
                let al = ex.alias.clone();
                // Reconstruct segment with args for `odata_execute_bound_function`
                let seg = if raw_args.is_empty() {
                    func_short.to_string()
                } else {
                    let arg_s: Vec<String> = raw_args
                        .iter()
                        .filter_map(|(ok, v)| ok.as_ref().map(|k| format!("{k}='{v}'")))
                        .collect();
                    format!("{func_short}({})", arg_s.join(","))
                };
                return Some(
                    self.odata_execute_bound_function(&ent, &al, None, &seg, query, key_mode),
                );
            }
        }

        // 2. Check workspace ABAP classes for a matching public method
        self.try_dispatch_abap_method_operation(
            None,
            func_short,
            &params,
            &format!("$metadata#{func_short}"),
            key_mode,
        )
    }

    /// Dispatch an OData unbound/static action or function to a workspace ABAP `CLASS-METHODS`
    /// (preferring `preferred_class` when given, then scanning `self.program.class_order`).
    fn try_dispatch_abap_method_operation(
        &mut self,
        preferred_class: Option<&str>,
        op_short: &str,
        raw_params: &HashMap<String, serde_json::Value>,
        context_uri: &str,
        key_mode: JsonKeyMode,
    ) -> Option<HttpResponseData> {
        let target_norm = normalize_ident(op_short);
        let mut candidate_classes: Vec<String> = Vec::new();
        if let Some(pc) = preferred_class {
            candidate_classes.push(pc.to_ascii_uppercase());
        }
        for cn in &self.program.class_order {
            if !candidate_classes.iter().any(|c| c.eq_ignore_ascii_case(cn)) {
                candidate_classes.push(cn.clone());
            }
        }

        let mut matched: Option<(String, String, Vec<String>)> = None;
        for cn in &candidate_classes {
            let Some(cls) = self.program.classes.get(cn) else {
                continue;
            };
            if let Some(m) = cls.methods.values().find(|m| {
                m.sig.name.eq_ignore_ascii_case(op_short)
                    || normalize_ident(&m.sig.name) == target_norm
            }) {
                let imp_names: Vec<String> = m
                    .sig
                    .params
                    .iter()
                    .filter(|p| {
                        matches!(
                            p.kind,
                            abap_cloud_hir::ParamKind::Importing
                                | abap_cloud_hir::ParamKind::Changing
                        )
                    })
                    .map(|p| p.name.clone())
                    .collect();
                matched = Some((cls.name.clone(), m.sig.name.clone(), imp_names));
                break;
            }
        }

        let (cls_name, meth_name, imp_names) = matched?;

        // Map incoming OData parameter names flexibly to ABAP importing params (`tax` -> `IV_TAX` / `TAX`)
        let mut bound_params: HashMap<String, serde_json::Value> = raw_params.clone();
        for abap_p in &imp_names {
            let abap_up = abap_p.to_ascii_uppercase();
            let abap_norm = normalize_ident(abap_p);
            let stripped_prefix = abap_up
                .strip_prefix("IV_")
                .or_else(|| abap_up.strip_prefix("IS_"))
                .or_else(|| abap_up.strip_prefix("IT_"))
                .or_else(|| abap_up.strip_prefix("I_"))
                .map(normalize_ident);
            for (rk, rv) in raw_params {
                let rk_norm = normalize_ident(rk);
                if rk_norm == abap_norm || stripped_prefix.as_deref() == Some(rk_norm.as_str()) {
                    bound_params.insert(abap_p.clone(), rv.clone());
                }
            }
        }

        let inv = self.invoke_script_method(&cls_name, &meth_name, &bound_params, key_mode);
        if !inv.ok {
            let (code, msg) = inv.runtime_error.as_ref().map_or_else(
                || {
                    (
                        "ODATA_METHOD_ERROR".to_string(),
                        "Method invocation failed".to_string(),
                    )
                },
                |e| (e.exception_class.clone(), e.message.clone()),
            );
            return Some(odata_error_response(500, &code, &msg));
        }

        let body = match inv.returning {
            Some(serde_json::Value::Object(mut obj)) => {
                obj.insert(
                    "@odata.context".into(),
                    serde_json::Value::String(context_uri.to_string()),
                );
                serde_json::Value::Object(obj)
            }
            Some(val) => serde_json::json!({
                "@odata.context": context_uri,
                "value": val,
            }),
            None if !inv.exporting.is_empty() => {
                let mut obj = serde_json::Map::new();
                obj.insert(
                    "@odata.context".into(),
                    serde_json::Value::String(context_uri.to_string()),
                );
                for (k, v) in inv.exporting {
                    obj.insert(k, v);
                }
                serde_json::Value::Object(obj)
            }
            None => serde_json::json!({
                "@odata.context": context_uri,
                "ok": true,
            }),
        };
        Some(odata_json_response(200, body))
    }

    #[allow(clippy::too_many_arguments)]
    fn run_rap_write_and_commit(
        &mut self,
        root_bdef: &str,
        entity_upper: &str,
        alias: &str,
        bdef_alias: &str,
        eml: &HirEmlModify,
        mapped_ty: Rc<StructType>,
        failed_ty: Rc<StructType>,
        reported_ty: Rc<StructType>,
        success_status: u16,
        known_keys: Option<&[(String, String)]>,
        commit_active: bool,
        read_back_draft: bool,
        deep_children: &[DeepInsertChildSpec],
        has_action_result: bool,
        key_mode: JsonKeyMode,
        loc: &SourceLoc,
    ) -> HttpResponseData {
        let mut locals = HashMap::new();
        locals.insert(
            "__ODATA_MAPPED".into(),
            AbapValue::initial_for(&AbapType::Struct(mapped_ty)),
        );
        locals.insert(
            "__ODATA_FAILED".into(),
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&failed_ty))),
        );
        locals.insert(
            "__ODATA_REPORTED".into(),
            AbapValue::initial_for(&AbapType::Struct(Rc::clone(&reported_ty))),
        );
        locals.insert(
            "__ODATA_COMMIT_FAILED".into(),
            AbapValue::initial_for(&AbapType::Struct(failed_ty)),
        );
        locals.insert(
            "__ODATA_COMMIT_REPORTED".into(),
            AbapValue::initial_for(&AbapType::Struct(reported_ty)),
        );
        if has_action_result && let Some((_, eb)) = self.program.find_bdef_entity(entity_upper) {
            let handler_eb = eb
                .base_entity_name
                .as_deref()
                .and_then(|base| self.program.find_bdef_entity(base).map(|(_, beb)| beb))
                .unwrap_or(eb);
            let res_tab_ty = AbapType::Table(Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(Rc::clone(&handler_eb.derived.action_result_row)),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            }));
            locals.insert(
                "__ODATA_ACT_RESULT".into(),
                AbapValue::initial_for(&res_tab_ty),
            );
        }

        self.push_host_frame("__ODATA_RAP", locals, loc.clone());
        let mod_res = self.exec_eml_modify(eml, loc);
        let commit_res: Result<(), VmSignal> = if mod_res.is_ok() && commit_active {
            let commit_eml = HirEmlCommit {
                root_bdef: Some(root_bdef.to_string()),
                simulation: false,
                failed_target: Some(ident_place("__ODATA_COMMIT_FAILED")),
                reported_target: Some(ident_place("__ODATA_COMMIT_REPORTED")),
            };
            self.exec_eml_commit(&commit_eml, loc)
        } else {
            Ok(())
        };
        let popped = self.frames.pop();

        if let Err(sig) = mod_res.and(commit_res) {
            self.exec_eml_rollback();
            let err = self.signal_to_runtime_error(sig);
            return odata_error_response(500, &err.exception_class, &err.message);
        }

        let disp = self.program.resolve_field_display_names(entity_upper);
        let ui2 = key_mode.as_ui2_mode();

        // Collect all RAP `REPORTED` entries (used as error details on failure OR `sap-messages` header on 2xx!)
        let mut sap_messages: Vec<serde_json::Value> = Vec::new();
        if let Some(frame) = &popped {
            let mod_failed = frame
                .get_local("__ODATA_FAILED")
                .is_some_and(rap_response_non_empty);
            let cmt_failed = frame
                .get_local("__ODATA_COMMIT_FAILED")
                .is_some_and(rap_response_non_empty);
            if mod_failed || cmt_failed {
                if commit_active {
                    self.exec_eml_rollback();
                }
                let mut details = Vec::new();
                if let Some(r) = frame.get_local("__ODATA_REPORTED") {
                    collect_rap_reported_details(r, &disp, ui2, &mut details);
                }
                if let Some(r) = frame.get_local("__ODATA_COMMIT_REPORTED") {
                    collect_rap_reported_details(r, &disp, ui2, &mut details);
                }
                let primary = details
                    .first()
                    .and_then(|d| d.get("message").and_then(serde_json::Value::as_str))
                    .map(str::to_string)
                    .unwrap_or_else(|| "RAP validation or modification failed".into());
                return odata_error_response_with_details(
                    400,
                    "RAP_VALIDATION_FAILED",
                    &primary,
                    details,
                );
            }

            if let Some(r) = frame.get_local("__ODATA_REPORTED") {
                collect_sap_messages(r, &disp, ui2, &mut sap_messages);
            }
            if let Some(r) = frame.get_local("__ODATA_COMMIT_REPORTED") {
                collect_sap_messages(r, &disp, ui2, &mut sap_messages);
            }
        }

        if success_status == 204 {
            let mut resp = HttpResponseData {
                status: 204,
                reason: "No Content".into(),
                headers: HashMap::from([("OData-Version".into(), "4.0".into())]),
                body: String::new(),
            };
            attach_sap_messages_header(&mut resp, &sap_messages);
            return resp;
        }

        // Read back created/updated instance from `MAPPED` keys (or known keys)
        let target_keys: Vec<(String, String)> = if let Some(kk) = known_keys {
            kk.to_vec()
        } else if let Some(frame) = &popped
            && let Some(mapped_v) = frame.get_local("__ODATA_MAPPED")
        {
            extract_first_mapped_keys(
                mapped_v,
                bdef_alias,
                &self.program.resolve_entity_keys(entity_upper),
            )
        } else {
            Vec::new()
        };

        // For static/collection actions or read-only functions that returned `RESULT` rows
        // without entity keys in `MAPPED` (or read-only GET function with explicit result):
        if has_action_result
            && (target_keys.is_empty() || (!commit_active && !read_back_draft))
            && let Some(frame) = &popped
            && let Some(act_res_v) = frame.get_local("__ODATA_ACT_RESULT")
            && let Some(serialized) = serialize_rap_action_result(act_res_v, alias, &disp, ui2)
        {
            let mut resp = odata_json_response(success_status, serialized);
            attach_sap_messages_header(&mut resp, &sap_messages);
            return resp;
        }

        let with_draft = self
            .program
            .find_bdef_entity(entity_upper)
            .is_some_and(|(b, _)| b.with_draft);

        if !target_keys.is_empty()
            && let Ok(entries) = self.load_odata_rows_with_drafts(entity_upper)
            && let Some(entry) = entries.into_iter().find(|(r, is_act, _, _)| {
                *is_act == !read_back_draft && row_matches_keys(r, &target_keys)
            })
        {
            let feats = self.compute_odata_row_features(entity_upper, std::slice::from_ref(&entry));
            let (row, is_active, has_active, has_draft) = entry;
            let etag = self.odata_entity_etag(entity_upper, &row);
            let mut row_jv = serialize_odata_row(&row, None, &disp, ui2);
            attach_draft_and_feature_fields(
                &mut row_jv,
                with_draft,
                is_active,
                has_active,
                has_draft,
                feats.first().and_then(|f| f.as_ref()),
            );
            if with_draft && (!is_active || has_draft) {
                let admin = self.build_draft_admin_data_json(&row);
                if let serde_json::Value::Object(map) = &mut row_jv {
                    map.insert("DraftAdministrativeData".into(), admin);
                }
            }
            if !deep_children.is_empty() {
                self.attach_deep_insert_children(
                    &mut row_jv,
                    &row,
                    deep_children,
                    read_back_draft,
                    ui2,
                );
            }
            let mut obj = match row_jv {
                serde_json::Value::Object(m) => m,
                _ => serde_json::Map::new(),
            };
            obj.insert(
                "@odata.context".into(),
                serde_json::Value::String(format!("$metadata#{alias}/$entity")),
            );
            obj.insert(
                "@odata.etag".into(),
                serde_json::Value::String(etag.clone()),
            );
            let location = if success_status == 201 {
                self.build_odata_entity_key_url(entity_upper, alias, &obj)
            } else {
                None
            };
            let mut resp = odata_json_response(success_status, serde_json::Value::Object(obj));
            resp.headers.insert("ETag".into(), etag);
            if let Some(loc_url) = location {
                resp.headers.insert("Location".into(), loc_url.clone());
                resp.headers.insert("OData-EntityId".into(), loc_url);
            }
            attach_sap_messages_header(&mut resp, &sap_messages);
            return resp;
        }

        let mut resp = odata_json_response(success_status, serde_json::json!({ "ok": true }));
        attach_sap_messages_header(&mut resp, &sap_messages);
        resp
    }

    /// Recursively embed created child entities for OData V4 Deep Insert responses.
    fn attach_deep_insert_children(
        &mut self,
        parent_json: &mut serde_json::Value,
        parent_row: &StructValue,
        specs: &[DeepInsertChildSpec],
        read_back_draft: bool,
        ui2_mode: &str,
    ) {
        let Some(obj) = parent_json.as_object_mut() else {
            return;
        };
        for spec in specs {
            let Ok(child_entries) = self.load_odata_rows_with_drafts(&spec.child_entity) else {
                continue;
            };
            let child_disp = self.program.resolve_field_display_names(&spec.child_entity);
            let child_with_draft = self
                .program
                .find_bdef_entity(&spec.child_entity)
                .is_some_and(|(b, _)| b.with_draft);

            let matched_rows: Vec<(StructValue, bool, bool, bool)> = child_entries
                .into_iter()
                .filter(|(crow, is_act, _, _)| {
                    *is_act == !read_back_draft
                        && spec.join_keys.iter().all(|(p_col, c_col)| {
                            match (
                                lookup_row_field_fuzzy(parent_row, p_col),
                                lookup_row_field_fuzzy(crow, c_col),
                            ) {
                                (Some(pv), Some(cv)) => pv.abap_eq(cv),
                                _ => false,
                            }
                        })
                })
                .collect();

            let mut children_json = Vec::with_capacity(matched_rows.len());
            for (crow, is_act, has_act, has_dr) in matched_rows {
                let mut cjv = serialize_odata_row(&crow, None, &child_disp, ui2_mode);
                if let serde_json::Value::Object(cmap) = &mut cjv {
                    cmap.insert(
                        "@odata.etag".into(),
                        serde_json::Value::String(compute_entity_etag(&crow)),
                    );
                }
                attach_draft_and_feature_fields(
                    &mut cjv,
                    child_with_draft,
                    is_act,
                    has_act,
                    has_dr,
                    None,
                );
                if !spec.nested.is_empty() {
                    self.attach_deep_insert_children(
                        &mut cjv,
                        &crow,
                        &spec.nested,
                        read_back_draft,
                        ui2_mode,
                    );
                }
                children_json.push(cjv);
            }

            if spec.is_single {
                let single = children_json
                    .into_iter()
                    .next()
                    .unwrap_or(serde_json::Value::Null);
                obj.insert(spec.prop_name.clone(), single);
            } else {
                obj.insert(
                    spec.prop_name.clone(),
                    serde_json::Value::Array(children_json),
                );
            }
        }
    }
}

// ─── 3. OData V4 Helpers (Deep Insert, ETag, SAP-Messages, $search, $filter) ─

#[derive(Debug, Clone)]
struct DeepInsertChildSpec {
    prop_name: String,
    child_entity: String,
    join_keys: Vec<(String, String)>,
    is_single: bool,
    nested: Vec<DeepInsertChildSpec>,
}

#[allow(clippy::too_many_arguments)]
fn build_deep_insert_ops(
    bdef: &RapBdef,
    parent_eb: &RapEntityBehavior,
    parent_cid: &str,
    parent_body: &mut serde_json::Map<String, serde_json::Value>,
    is_draft: bool,
    cid_counter: &mut usize,
    ops: &mut Vec<EmlModifyOp>,
    child_specs: &mut Vec<DeepInsertChildSpec>,
) {
    // Identify keys in `parent_body` that match child associations/compositions of `parent_eb`
    let matched_keys: Vec<(String, abap_cloud_hir::RapAssocDef)> = parent_body
        .iter()
        .filter_map(|(k, v)| {
            if !matches!(
                v,
                serde_json::Value::Array(_) | serde_json::Value::Object(_)
            ) {
                return None;
            }
            let norm_k = normalize_ident(k);
            let assoc = parent_eb.find_assoc(k).or_else(|| {
                parent_eb
                    .associations
                    .iter()
                    .find(|a| normalize_ident(&a.name) == norm_k)
            })?;
            Some((k.clone(), assoc.clone()))
        })
        .collect();

    for (prop_key, assoc_def) in matched_keys {
        let Some(raw_val) = parent_body.remove(&prop_key) else {
            continue;
        };
        let Some(child_eb) = bdef.find_entity(&assoc_def.target_entity) else {
            continue;
        };
        let (is_single, child_objs): (bool, Vec<serde_json::Map<String, serde_json::Value>>) =
            match raw_val {
                serde_json::Value::Object(m) => (true, vec![m]),
                serde_json::Value::Array(arr) => (
                    false,
                    arr.into_iter()
                        .filter_map(|item| match item {
                            serde_json::Value::Object(m) => Some(m),
                            _ => None,
                        })
                        .collect(),
                ),
                _ => continue,
            };

        let mut target_rows_json = Vec::with_capacity(child_objs.len());
        let mut sub_ops = Vec::new();
        let mut nested_specs = Vec::new();

        for mut cobj in child_objs {
            *cid_counter += 1;
            let child_cid = format!("__ODATA_DEEP_{}", *cid_counter);
            cobj.insert("%CID".into(), serde_json::Value::String(child_cid.clone()));
            if is_draft {
                cobj.insert("%IS_DRAFT".into(), serde_json::Value::String("01".into()));
            }
            build_deep_insert_ops(
                bdef,
                child_eb,
                &child_cid,
                &mut cobj,
                is_draft,
                cid_counter,
                &mut sub_ops,
                &mut nested_specs,
            );
            target_rows_json.push(serde_json::Value::Object(cobj));
        }

        if !target_rows_json.is_empty() {
            let mut wrapper = serde_json::Map::new();
            wrapper.insert(
                "%CID_REF".into(),
                serde_json::Value::String(parent_cid.to_string()),
            );
            if is_draft {
                wrapper.insert("%IS_DRAFT".into(), serde_json::Value::String("01".into()));
            }
            wrapper.insert("%TARGET".into(), serde_json::Value::Array(target_rows_json));

            let cba_row_ty = Rc::clone(&assoc_def.create_by_assoc_row);
            let wrapper_val = json_to_abap_value(
                &serde_json::Value::Object(wrapper),
                &AbapType::Struct(Rc::clone(&cba_row_ty)),
            );
            let tab_ty = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(cba_row_ty),
                key_fields: Vec::new(),
                unique: false,
                secondary_keys: Vec::new(),
            });
            let mut itab = ItabData::new(tab_ty);
            let _ = itab.append(wrapper_val);

            ops.push(EmlModifyOp::CreateByAssoc {
                entity: parent_eb.alias.clone(),
                assoc: assoc_def.name.clone(),
                auto_fill_cid: true,
                fields: None,
                rows: HirExpr::Literal(AbapValue::Table(Rc::new(itab))),
            });
        }

        // Preserve strict parent-before-child execution order for multi-level deep inserts!
        ops.extend(sub_ops);

        merge_deep_child_spec(
            child_specs,
            DeepInsertChildSpec {
                prop_name: prop_key,
                child_entity: child_eb.entity_name.clone(),
                join_keys: assoc_def.join_keys.clone(),
                is_single,
                nested: nested_specs,
            },
        );
    }
}

fn merge_deep_child_spec(list: &mut Vec<DeepInsertChildSpec>, incoming: DeepInsertChildSpec) {
    if let Some(existing) = list
        .iter_mut()
        .find(|s| s.prop_name.eq_ignore_ascii_case(&incoming.prop_name))
    {
        for ns in incoming.nested {
            merge_deep_child_spec(&mut existing.nested, ns);
        }
    } else {
        list.push(incoming);
    }
}

/// Rewrite a DCL field/association path according to `REPLACING { ... }` rules.
fn rewrite_dcl_field_with_replacing(field: &str, replacing: &[DclReplacingRule]) -> String {
    let field_up = field.trim().to_ascii_uppercase();
    // 1. Exact or leading-segment element replacement (`ELEMENT AgencyId WITH MyAgencyId`)
    for r in replacing {
        let target_up = r.target.trim().to_ascii_uppercase();
        let repl_up = r.replacement.trim().to_ascii_uppercase();
        if target_up == "ROOT" {
            continue;
        }
        if field_up == target_up {
            return repl_up;
        }
        if let Some(rest) = field_up.strip_prefix(&format!("{target_up}.")) {
            return format!("{repl_up}.{rest}");
        }
    }
    // 2. `ROOT WITH _Assoc` prefixes root-level fields with `_Assoc.`
    for r in replacing {
        if r.target.trim().eq_ignore_ascii_case("ROOT") {
            let repl_up = r.replacement.trim().to_ascii_uppercase();
            if !repl_up.is_empty() {
                return format!("{repl_up}.{field_up}");
            }
        }
    }
    field_up
}

fn rewrite_dcl_rule_with_replacing(rule: &DclRule, replacing: &[DclReplacingRule]) -> DclRule {
    match rule {
        DclRule::AllowAll => DclRule::AllowAll,
        DclRule::DenyAll => DclRule::DenyAll,
        DclRule::Compare {
            field, op, value, ..
        } => {
            let new_field = rewrite_dcl_field_with_replacing(field, replacing);
            let path = new_field.split('.').map(str::to_string).collect();
            DclRule::Compare {
                field: new_field,
                path,
                op: *op,
                value: value.clone(),
            }
        }
        DclRule::IsNull { field, negated, .. } => {
            let new_field = rewrite_dcl_field_with_replacing(field, replacing);
            let path = new_field.split('.').map(str::to_string).collect();
            DclRule::IsNull {
                field: new_field,
                path,
                negated: *negated,
            }
        }
        DclRule::PfcgAuth {
            fields,
            auth_object,
            auth_fields,
            filters,
        } => DclRule::PfcgAuth {
            fields: fields
                .iter()
                .map(|f| rewrite_dcl_field_with_replacing(f, replacing))
                .collect(),
            auth_object: auth_object.clone(),
            auth_fields: auth_fields.clone(),
            filters: filters.clone(),
        },
        DclRule::CustomAspect {
            fields,
            aspect_name,
        } => DclRule::CustomAspect {
            fields: fields
                .iter()
                .map(|f| rewrite_dcl_field_with_replacing(f, replacing))
                .collect(),
            aspect_name: aspect_name.clone(),
        },
        DclRule::InheritFromEntity {
            entity_name,
            replacing: inner_repl,
            default_grant,
        } => {
            let mut combined = inner_repl.clone();
            combined.extend(replacing.iter().cloned());
            DclRule::InheritFromEntity {
                entity_name: entity_name.clone(),
                replacing: combined,
                default_grant: *default_grant,
            }
        }
        DclRule::And { lhs, rhs } => DclRule::And {
            lhs: Box::new(rewrite_dcl_rule_with_replacing(lhs, replacing)),
            rhs: Box::new(rewrite_dcl_rule_with_replacing(rhs, replacing)),
        },
        DclRule::Or { lhs, rhs } => DclRule::Or {
            lhs: Box::new(rewrite_dcl_rule_with_replacing(lhs, replacing)),
            rhs: Box::new(rewrite_dcl_rule_with_replacing(rhs, replacing)),
        },
        DclRule::Not { inner } => DclRule::Not {
            inner: Box::new(rewrite_dcl_rule_with_replacing(inner, replacing)),
        },
    }
}

/// Compute a deterministic weak ETag `W/"<etag_val>"` for an entity row.
/// Prefers declared BDEF `etag_master` / `total_etag` fields, then timestamp/changed-at fields
/// (`LOCAL_LAST_CHANGED_AT`, `LASTCHANGEDAT`, `CHANGEDAT`) combined with a deterministic FNV-1a digest.
fn compute_entity_etag_with_preferred(row: &StructValue, preferred: &[String]) -> String {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;

    let mut hash = FNV_OFFSET;
    let feed = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(FNV_PRIME);
        }
    };

    for (sf, fv) in row.ty.fields.iter().zip(&row.fields) {
        feed(&mut hash, sf.name.as_bytes());
        feed(&mut hash, b"=");
        feed(&mut hash, fv.to_abap_string().as_bytes());
        feed(&mut hash, b";");
    }

    for pf in preferred {
        if let Some(v) = lookup_row_field_fuzzy(row, pf)
            && !v.is_initial()
        {
            let clean = v
                .to_abap_string()
                .trim()
                .replace(['"', '\\', '\r', '\n'], "");
            if !clean.is_empty() {
                return format!(r#"W/"{clean}-{:08x}""#, (hash & 0xffff_ffff) as u32);
            }
        }
    }

    for ts_field in ["LOCALLASTCHANGEDAT", "LASTCHANGEDAT", "CHANGEDAT", "ETAG"] {
        if let Some(v) = lookup_row_field_fuzzy(row, ts_field)
            && !v.is_initial()
        {
            let clean = v
                .to_abap_string()
                .trim()
                .replace(['"', '\\', '\r', '\n'], "");
            if !clean.is_empty() {
                return format!(r#"W/"{clean}-{:08x}""#, (hash & 0xffff_ffff) as u32);
            }
        }
    }

    format!(r#"W/"{hash:016x}""#)
}

fn compute_entity_etag(row: &StructValue) -> String {
    compute_entity_etag_with_preferred(row, &[])
}

fn get_header_ci<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn strip_weak_etag_prefix(tag: &str) -> &str {
    let t = tag.trim();
    t.strip_prefix("W/")
        .or_else(|| t.strip_prefix("w/"))
        .unwrap_or(t)
        .trim()
}

fn etag_matches(header_val: &str, current_etag: &str) -> bool {
    let trimmed = header_val.trim();
    if trimmed == "*" {
        return true;
    }
    let cur_opaque = strip_weak_etag_prefix(current_etag);
    trimmed
        .split(',')
        .map(strip_weak_etag_prefix)
        .any(|cand| !cand.is_empty() && cand == cur_opaque)
}

fn infer_sap_numeric_severity(msg_text: &str, state_area: &str) -> u8 {
    let msg_up = msg_text.trim().to_ascii_uppercase();
    let area_up = state_area.trim().to_ascii_uppercase();
    if msg_up.starts_with("[E]") || msg_up.starts_with("ERROR:") || area_up.contains("ERROR") {
        4
    } else if msg_up.starts_with("[S]")
        || msg_up.starts_with("SUCCESS:")
        || area_up.contains("SUCCESS")
    {
        1
    } else if msg_up.starts_with("[I]")
        || msg_up.starts_with("INFO:")
        || msg_up.starts_with("INFORMATION:")
        || area_up.contains("INFO")
    {
        2
    } else {
        3
    }
}

/// Extract non-fatal RAP `REPORTED` entries for the SAP OData V4 `sap-messages` response header.
fn collect_sap_messages(
    val: &AbapValue,
    disp: &HashMap<String, String>,
    ui2_mode: &str,
    out: &mut Vec<serde_json::Value>,
) {
    let AbapValue::Struct(sv) = val else {
        return;
    };
    for f in &sv.fields {
        let AbapValue::Table(t) = f else {
            continue;
        };
        for row in &t.rows {
            let AbapValue::Struct(rsv) = row else {
                continue;
            };
            let Some(msg) = rsv.get("%MSG") else {
                continue;
            };
            let txt = msg.to_abap_string();
            if txt.trim().is_empty() {
                continue;
            }
            let code = rsv
                .get("%STATE_AREA")
                .map(|v| v.to_abap_string().trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "RAP_MESSAGE".into());
            let numeric_severity = infer_sap_numeric_severity(&txt, &code);
            let mut targets: Vec<String> = Vec::new();
            if let Some(AbapValue::Struct(elem)) = rsv.get("%ELEMENT") {
                for (ef, ev) in elem.ty.fields.iter().zip(&elem.fields) {
                    if matches!(ev.to_abap_string().trim(), "01" | "1" | "X" | "x") {
                        targets.push(format_odata_prop_name(&ef.name, disp, ui2_mode));
                    }
                }
            }
            if targets.is_empty() {
                out.push(serde_json::json!({
                    "code": code,
                    "message": txt,
                    "numericSeverity": numeric_severity,
                    "target": "",
                    "transition": true,
                }));
            } else {
                for tgt in targets {
                    out.push(serde_json::json!({
                        "code": code,
                        "message": txt,
                        "numericSeverity": numeric_severity,
                        "target": tgt,
                        "transition": true,
                    }));
                }
            }
        }
    }
}

fn attach_sap_messages_header(resp: &mut HttpResponseData, messages: &[serde_json::Value]) {
    if !messages.is_empty()
        && let Ok(serialized) = serde_json::to_string(messages)
    {
        resp.headers.insert("sap-messages".into(), serialized);
    }
}

fn split_odata_args_respecting_quotes(inside: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = inside.as_bytes();
    let mut in_quotes = false;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                if in_quotes && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_quotes = !in_quotes;
            }
            b',' if !in_quotes => {
                parts.push(inside[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < inside.len() {
        parts.push(inside[start..].trim());
    }
    parts
}

fn parse_odata_literal_to_json(raw: &str) -> serde_json::Value {
    let t = raw.trim();
    if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        return serde_json::Value::String(unquote_odata_key(t));
    }
    if t.eq_ignore_ascii_case("true") {
        return serde_json::Value::Bool(true);
    }
    if t.eq_ignore_ascii_case("false") {
        return serde_json::Value::Bool(false);
    }
    if t.eq_ignore_ascii_case("null") {
        return serde_json::Value::Null;
    }
    if let Ok(i) = t.parse::<i64>() {
        return serde_json::Value::Number(i.into());
    }
    if let Ok(f) = t.parse::<f64>()
        && let Some(num) = serde_json::Number::from_f64(f)
    {
        return serde_json::Value::Number(num);
    }
    serde_json::Value::String(t.to_string())
}

fn parse_action_or_func_segment(seg: &str) -> (String, HashMap<String, serde_json::Value>) {
    let mut params = HashMap::new();
    if let Some(open) = seg.find('(')
        && let Some(close) = seg.rfind(')')
        && close > open
    {
        let name = seg[..open].trim().to_string();
        let inside = seg[open + 1..close].trim();
        for (idx, part) in split_odata_args_respecting_quotes(inside)
            .into_iter()
            .enumerate()
        {
            if part.is_empty() {
                continue;
            }
            if let Some((k, v)) = part.split_once('=') {
                params.insert(k.trim().to_string(), parse_odata_literal_to_json(v));
            } else {
                params.insert(
                    format!("ARG_{}", idx + 1),
                    parse_odata_literal_to_json(part),
                );
            }
        }
        return (name, params);
    }
    (seg.trim().to_string(), params)
}

fn parse_json_body_params(body: &str) -> HashMap<String, serde_json::Value> {
    if body.trim().is_empty() {
        return HashMap::new();
    }
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(serde_json::Value::Object(map)) => map.into_iter().collect(),
        _ => HashMap::new(),
    }
}

fn serialize_rap_action_result(
    val: &AbapValue,
    alias: &str,
    disp: &HashMap<String, String>,
    ui2_mode: &str,
) -> Option<serde_json::Value> {
    let AbapValue::Table(tab) = val else {
        return None;
    };
    if tab.rows.is_empty() {
        return None;
    }
    let mut items = Vec::with_capacity(tab.rows.len());
    for row in &tab.rows {
        let AbapValue::Struct(rsv) = row else {
            continue;
        };
        if let Some(param_v) = rsv.get("%PARAM") {
            match param_v {
                AbapValue::Struct(psv) => {
                    items.push(serialize_odata_row(psv, None, disp, ui2_mode));
                }
                other => items.push(abap_to_json_value(other, ui2_mode, false)),
            }
        } else {
            items.push(serialize_odata_row(rsv, None, disp, ui2_mode));
        }
    }
    if items.len() == 1 {
        if let serde_json::Value::Object(mut m) = items.remove(0) {
            m.insert(
                "@odata.context".into(),
                serde_json::Value::String(format!("$metadata#{alias}/$entity")),
            );
            return Some(serde_json::Value::Object(m));
        }
        return Some(serde_json::json!({
            "@odata.context": format!("$metadata#{alias}"),
            "value": items.into_iter().next().unwrap_or(serde_json::Value::Null),
        }));
    }
    Some(serde_json::json!({
        "@odata.context": format!("$metadata#{alias}"),
        "value": items,
    }))
}

fn ident_place(name: &str) -> HirPlace {
    HirPlace::Ident {
        name: name.to_string(),
        inline_decl: false,
        is_final: false,
    }
}

fn rap_response_non_empty(val: &AbapValue) -> bool {
    if let AbapValue::Struct(sv) = val {
        return sv
            .fields
            .iter()
            .any(|f| matches!(f, AbapValue::Table(t) if !t.rows.is_empty()));
    }
    false
}

fn collect_rap_reported_details(
    val: &AbapValue,
    disp: &HashMap<String, String>,
    ui2_mode: &str,
    out: &mut Vec<serde_json::Value>,
) {
    if let AbapValue::Struct(sv) = val {
        for f in &sv.fields {
            if let AbapValue::Table(t) = f {
                for row in &t.rows {
                    if let AbapValue::Struct(rsv) = row
                        && let Some(msg) = rsv.get("%MSG")
                    {
                        let txt = msg.to_abap_string();
                        if txt.trim().is_empty() {
                            continue;
                        }
                        let state_area = rsv
                            .get("%STATE_AREA")
                            .map(|v| v.to_abap_string().trim().to_string())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "RAP_VALIDATION".into());
                        let mut targets: Vec<String> = Vec::new();
                        if let Some(AbapValue::Struct(elem)) = rsv.get("%ELEMENT") {
                            for (ef, ev) in elem.ty.fields.iter().zip(&elem.fields) {
                                if matches!(ev.to_abap_string().trim(), "01" | "1" | "X" | "x") {
                                    targets.push(format_odata_prop_name(&ef.name, disp, ui2_mode));
                                }
                            }
                        }
                        if targets.is_empty() {
                            out.push(serde_json::json!({
                                "code": state_area,
                                "message": txt,
                            }));
                        } else {
                            for tgt in targets {
                                out.push(serde_json::json!({
                                    "code": state_area,
                                    "message": txt,
                                    "target": tgt,
                                }));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn attach_draft_and_feature_fields(
    row_jv: &mut serde_json::Value,
    with_draft: bool,
    is_active: bool,
    has_active: bool,
    has_draft: bool,
    features: Option<&crate::rap_exec::InstanceFeatureFlags>,
) {
    let serde_json::Value::Object(map) = row_jv else {
        return;
    };
    if with_draft {
        map.insert("IsActiveEntity".into(), serde_json::Value::Bool(is_active));
        map.insert(
            "HasActiveEntity".into(),
            serde_json::Value::Bool(has_active),
        );
        map.insert("HasDraftEntity".into(), serde_json::Value::Bool(has_draft));
    }
    if let Some(f) = features {
        map.insert(
            "@sap.features".into(),
            serde_json::json!({
                "update": f.update_enabled,
                "delete": f.delete_enabled,
                "actions": f.actions,
            }),
        );
    }
}

fn split_odata_keys_and_draft(
    key_fields: &[String],
    raw_keys: &[(Option<String>, String)],
) -> (Vec<(String, String)>, Option<bool>) {
    let mut is_active: Option<bool> = None;
    let mut filtered: Vec<(Option<String>, String)> = Vec::with_capacity(raw_keys.len());
    for (opt_name, val) in raw_keys {
        if opt_name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case("IsActiveEntity"))
        {
            is_active = Some(!val.eq_ignore_ascii_case("false") && val != "0");
            continue;
        }
        filtered.push((opt_name.clone(), val.clone()));
    }
    let bound: Vec<(String, String)> = filtered
        .iter()
        .enumerate()
        .filter_map(|(idx, (opt_name, val))| {
            let fname = opt_name.clone().or_else(|| key_fields.get(idx).cloned())?;
            Some((fname, val.clone()))
        })
        .collect();
    (bound, is_active)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn write_side_effect_record(
    out: &mut String,
    sources: &[abap_cloud_hir::RapSideEffectSource],
    targets: &[abap_cloud_hir::RapSideEffectTarget],
    disp: &HashMap<String, String>,
) {
    use abap_cloud_hir::{RapSideEffectSource as Src, RapSideEffectTarget as Tgt};
    let _ = writeln!(
        out,
        r#"          <Record Type="com.sap.vocabularies.Common.v1.SideEffectsType">"#
    );

    let src_props: Vec<String> = sources
        .iter()
        .filter_map(|s| match s {
            Src::Field(f) => Some(format_odata_prop_name(f, disp, "X")),
            _ => None,
        })
        .collect();
    if !src_props.is_empty() {
        let _ = writeln!(
            out,
            r#"            <PropertyValue Property="SourceProperties"><Collection>"#
        );
        for p in &src_props {
            let _ = writeln!(
                out,
                r#"              <PropertyPath>{}</PropertyPath>"#,
                xml_escape(p)
            );
        }
        let _ = writeln!(out, r#"            </Collection></PropertyValue>"#);
    }

    let src_entities: Vec<&str> = sources
        .iter()
        .filter_map(|s| match s {
            Src::Entity(e) => Some(e.as_str()),
            _ => None,
        })
        .collect();
    if !src_entities.is_empty() {
        let _ = writeln!(
            out,
            r#"            <PropertyValue Property="SourceEntities"><Collection>"#
        );
        for e in &src_entities {
            let _ = writeln!(
                out,
                r#"              <NavigationPropertyPath>{}</NavigationPropertyPath>"#,
                xml_escape(e)
            );
        }
        let _ = writeln!(out, r#"            </Collection></PropertyValue>"#);
    }

    let mut tgt_props: Vec<String> = Vec::new();
    let mut tgt_entities: Vec<String> = Vec::new();
    let mut has_messages = false;
    for t in targets {
        match t {
            Tgt::Field(f) => tgt_props.push(format_odata_prop_name(f, disp, "X")),
            Tgt::Entity(e) => tgt_entities.push(e.clone()),
            Tgt::SelfEntity => tgt_entities.push(String::new()),
            Tgt::Permissions(detail) => {
                if let Some(d) = detail {
                    tgt_props.push(format!("__OperationControl:{d}"));
                } else {
                    tgt_props.push("__OperationControl".into());
                }
            }
            Tgt::Messages => has_messages = true,
        }
    }

    if !tgt_props.is_empty() {
        let _ = writeln!(
            out,
            r#"            <PropertyValue Property="TargetProperties"><Collection>"#
        );
        for p in &tgt_props {
            let _ = writeln!(out, r#"              <String>{}</String>"#, xml_escape(p));
        }
        let _ = writeln!(out, r#"            </Collection></PropertyValue>"#);
    }

    if !tgt_entities.is_empty() {
        let _ = writeln!(
            out,
            r#"            <PropertyValue Property="TargetEntities"><Collection>"#
        );
        for e in &tgt_entities {
            if e.is_empty() {
                let _ = writeln!(out, r#"              <NavigationPropertyPath/>"#);
            } else {
                let _ = writeln!(
                    out,
                    r#"              <NavigationPropertyPath>{}</NavigationPropertyPath>"#,
                    xml_escape(e)
                );
            }
        }
        let _ = writeln!(out, r#"            </Collection></PropertyValue>"#);
    }

    if has_messages {
        let _ = writeln!(
            out,
            r#"            <PropertyValue Property="EffectTypes" EnumMember="com.sap.vocabularies.Common.v1.EffectType/ValidationMessage"/>"#
        );
    }

    let _ = writeln!(out, r#"          </Record>"#);
}

#[allow(clippy::too_many_arguments)]
fn append_csdl_annotations(
    out: &mut String,
    ns: &str,
    alias: &str,
    type_name: &str,
    with_draft: bool,
    ui_meta: Option<&EntityUiMetadata>,
    side_effects: &[abap_cloud_hir::RapSideEffectDef],
    disp: &HashMap<String, String>,
) {
    if with_draft {
        let _ = writeln!(
            out,
            r#"      <Annotations Target="{ns}.Container/{alias}">"#
        );
        let _ = writeln!(
            out,
            r#"        <Annotation Term="com.sap.vocabularies.Common.v1.DraftRoot">"#
        );
        let _ = writeln!(out, r#"          <Record>"#);
        let _ = writeln!(
            out,
            r#"            <PropertyValue Property="ActivationAction" String="{ns}.draftActivate"/>"#
        );
        let _ = writeln!(
            out,
            r#"            <PropertyValue Property="EditAction" String="{ns}.draftEdit"/>"#
        );
        let _ = writeln!(
            out,
            r#"            <PropertyValue Property="PreparationAction" String="{ns}.draftPrepare"/>"#
        );
        let _ = writeln!(
            out,
            r#"            <PropertyValue Property="ResumeAction" String="{ns}.draftResume"/>"#
        );
        let _ = writeln!(out, r#"          </Record>"#);
        let _ = writeln!(out, r#"        </Annotation>"#);
        let _ = writeln!(out, r#"      </Annotations>"#);
    }

    // Separate entity-level side effects (field/entity/event) from bound action side effects
    let mut entity_se = Vec::new();
    let mut action_se = Vec::new();
    for se in side_effects {
        let has_action_src = se.sources.iter().any(|s| {
            matches!(
                s,
                abap_cloud_hir::RapSideEffectSource::Action(_)
                    | abap_cloud_hir::RapSideEffectSource::DetermineAction(_)
            )
        });
        if has_action_src {
            action_se.push(se);
        } else {
            entity_se.push(se);
        }
    }

    // Emit bound action `com.sap.vocabularies.Common.v1.SideEffects` annotations
    for se in &action_se {
        for src in &se.sources {
            let act_name = match src {
                abap_cloud_hir::RapSideEffectSource::Action(a)
                | abap_cloud_hir::RapSideEffectSource::DetermineAction(a) => a,
                _ => continue,
            };
            let _ = writeln!(
                out,
                r#"      <Annotations Target="{ns}.{act_name}({ns}.{type_name})">"#
            );
            let _ = writeln!(
                out,
                r#"        <Annotation Term="com.sap.vocabularies.Common.v1.SideEffects">"#
            );
            write_side_effect_record(out, &[], &se.targets, disp);
            let _ = writeln!(out, r#"        </Annotation>"#);
            let _ = writeln!(out, r#"      </Annotations>"#);
        }
    }

    if ui_meta.is_none() && entity_se.is_empty() {
        return;
    }
    let _ = writeln!(out, r#"      <Annotations Target="{ns}.{type_name}">"#);

    for (se_idx, se) in entity_se.iter().enumerate() {
        let _ = writeln!(
            out,
            r#"        <Annotation Term="com.sap.vocabularies.Common.v1.SideEffects" Qualifier="SideEffect_{se_idx}">"#
        );
        write_side_effect_record(out, &se.sources, &se.targets, disp);
        let _ = writeln!(out, r#"        </Annotation>"#);
    }

    let Some(ui) = ui_meta else {
        let _ = writeln!(out, r#"      </Annotations>"#);
        return;
    };

    if let Some(hi) = &ui.header_info {
        let _ = writeln!(
            out,
            r#"        <Annotation Term="com.sap.vocabularies.UI.v1.HeaderInfo">"#
        );
        let _ = writeln!(out, r#"          <Record>"#);
        if let Some(tn) = &hi.type_name {
            let _ = writeln!(
                out,
                r#"            <PropertyValue Property="TypeName" String="{}"/>"#,
                xml_escape(tn)
            );
        }
        if let Some(tnp) = &hi.type_name_plural {
            let _ = writeln!(
                out,
                r#"            <PropertyValue Property="TypeNamePlural" String="{}"/>"#,
                xml_escape(tnp)
            );
        }
        if let Some(desc) = &hi.description_value {
            let prop = format_odata_prop_name(desc, disp, "X");
            let _ = writeln!(
                out,
                r#"            <PropertyValue Property="Description"><Record Type="com.sap.vocabularies.UI.v1.DataField"><PropertyValue Property="Value" Path="{prop}"/></Record></PropertyValue>"#
            );
        }
        let _ = writeln!(out, r#"          </Record>"#);
        let _ = writeln!(out, r#"        </Annotation>"#);
    }

    let mut sel_fields: Vec<(i32, String)> = ui
        .fields
        .iter()
        .filter_map(|f| {
            f.selection_field_position
                .map(|p| (p, format_odata_prop_name(&f.field_upper, disp, "X")))
        })
        .collect();
    sel_fields.sort_by_key(|(p, _)| *p);
    if !sel_fields.is_empty() {
        let _ = writeln!(
            out,
            r#"        <Annotation Term="com.sap.vocabularies.UI.v1.SelectionFields"><Collection>"#
        );
        for (_, prop) in sel_fields {
            let _ = writeln!(out, r#"          <PropertyPath>{prop}</PropertyPath>"#);
        }
        let _ = writeln!(out, r#"        </Collection></Annotation>"#);
    }

    let mut line_items: Vec<(i32, String)> = ui
        .fields
        .iter()
        .filter_map(|f| {
            f.line_item_position
                .map(|p| (p, format_odata_prop_name(&f.field_upper, disp, "X")))
        })
        .collect();
    line_items.sort_by_key(|(p, _)| *p);
    if !line_items.is_empty() {
        let _ = writeln!(
            out,
            r#"        <Annotation Term="com.sap.vocabularies.UI.v1.LineItem"><Collection>"#
        );
        for (_, prop) in line_items {
            let _ = writeln!(
                out,
                r#"          <Record Type="com.sap.vocabularies.UI.v1.DataField"><PropertyValue Property="Value" Path="{prop}"/></Record>"#
            );
        }
        for f in &ui.fields {
            for act in &f.line_item_actions {
                let _ = writeln!(
                    out,
                    r#"          <Record Type="com.sap.vocabularies.UI.v1.DataFieldForAction"><PropertyValue Property="Action" String="{ns}.{}"/><PropertyValue Property="Label" String="{}"/></Record>"#,
                    xml_escape(&act.data_action),
                    xml_escape(&act.label)
                );
            }
        }
        let _ = writeln!(out, r#"        </Collection></Annotation>"#);
    }

    let mut ident_items: Vec<(i32, String)> = ui
        .fields
        .iter()
        .filter_map(|f| {
            f.identification_position
                .map(|p| (p, format_odata_prop_name(&f.field_upper, disp, "X")))
        })
        .collect();
    ident_items.sort_by_key(|(p, _)| *p);
    if !ident_items.is_empty() {
        let _ = writeln!(
            out,
            r#"        <Annotation Term="com.sap.vocabularies.UI.v1.Identification"><Collection>"#
        );
        for (_, prop) in ident_items {
            let _ = writeln!(
                out,
                r#"          <Record Type="com.sap.vocabularies.UI.v1.DataField"><PropertyValue Property="Value" Path="{prop}"/></Record>"#
            );
        }
        let _ = writeln!(out, r#"        </Collection></Annotation>"#);
    }

    let _ = writeln!(out, r#"      </Annotations>"#);

    // Emit per-property semantic annotations (`@Semantics.amount.currencyCode`,
    // `@Semantics.quantity.unitOfMeasure`, `@ObjectModel.text.element`).
    for f in &ui.fields {
        if f.currency_code_field.is_none()
            && f.unit_of_measure_field.is_none()
            && f.text_element.is_none()
        {
            continue;
        }
        let prop = format_odata_prop_name(&f.field_upper, disp, "X");
        let _ = writeln!(
            out,
            r#"      <Annotations Target="{ns}.{type_name}/{prop}">"#
        );
        if let Some(cc) = &f.currency_code_field {
            let cc_prop = format_odata_prop_name(cc, disp, "X");
            let _ = writeln!(
                out,
                r#"        <Annotation Term="Org.OData.Measures.V1.ISOCurrency" Path="{cc_prop}"/>"#
            );
        }
        if let Some(uom) = &f.unit_of_measure_field {
            let uom_prop = format_odata_prop_name(uom, disp, "X");
            let _ = writeln!(
                out,
                r#"        <Annotation Term="Org.OData.Measures.V1.Unit" Path="{uom_prop}"/>"#
            );
        }
        if let Some(txt) = &f.text_element {
            let txt_prop = format_odata_prop_name(txt, disp, "X");
            let _ = writeln!(
                out,
                r#"        <Annotation Term="com.sap.vocabularies.Common.v1.Text" Path="{txt_prop}"/>"#
            );
        }
        let _ = writeln!(out, r#"      </Annotations>"#);
    }
}

fn extract_first_mapped_keys(
    mapped: &AbapValue,
    bdef_alias: &str,
    key_fields: &[String],
) -> Vec<(String, String)> {
    let AbapValue::Struct(sv) = mapped else {
        return Vec::new();
    };
    let tab = sv.get(bdef_alias).or_else(|| sv.fields.first());
    let Some(AbapValue::Table(t)) = tab else {
        return Vec::new();
    };
    let Some(AbapValue::Struct(first)) = t.rows.first() else {
        return Vec::new();
    };
    key_fields
        .iter()
        .filter_map(|k| lookup_row_field_fuzzy(first, k).map(|v| (k.clone(), v.to_abap_string())))
        .collect()
}

fn parse_odata_entity_path(trimmed: &str) -> Option<ParsedODataPath> {
    let (head, action) = match trimmed.split_once('/') {
        Some((h, rest)) if !rest.is_empty() => (h, Some(rest.trim_end_matches('/').to_string())),
        _ => (trimmed, None),
    };

    if let Some(open) = head.find('(') {
        let close = head.rfind(')')?;
        if close <= open {
            return None;
        }
        let entity_set = head[..open].trim().to_string();
        let inside = head[open + 1..close].trim();
        let mut keys = Vec::new();
        for part in split_odata_args_respecting_quotes(inside) {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((k, v)) = p.split_once('=') {
                keys.push((Some(k.trim().to_string()), unquote_odata_key(v.trim())));
            } else {
                keys.push((None, unquote_odata_key(p)));
            }
        }
        Some(ParsedODataPath {
            entity_set,
            keys,
            action,
        })
    } else {
        Some(ParsedODataPath {
            entity_set: head.trim().to_string(),
            keys: Vec::new(),
            action,
        })
    }
}

fn unquote_odata_key(raw: &str) -> String {
    if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        raw[1..raw.len() - 1].replace("''", "'")
    } else {
        raw.to_string()
    }
}

fn row_matches_keys(row: &StructValue, keys: &[(String, String)]) -> bool {
    !keys.is_empty()
        && keys.iter().all(|(k, v)| {
            lookup_row_field_fuzzy(row, k)
                .is_some_and(|rv| rv.to_abap_string().trim().eq_ignore_ascii_case(v.trim()))
        })
}

fn get_query_ci<'a>(query: &'a HashMap<String, String>, key: &str) -> Option<&'a String> {
    query
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

fn format_odata_prop_name(
    abap_name: &str,
    display_names: &HashMap<String, String>,
    ui2_mode: &str,
) -> String {
    if let Some(orig) = display_names.get(&abap_name.to_ascii_uppercase()) {
        if ui2_mode == "X" {
            // Convert PascalCase CDS alias (`TravelId`) -> camelCase (`travelId`) while keeping `ID` intact
            if orig.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
                return orig.clone();
            }
            let mut chars = orig.chars();
            if let Some(first) = chars.next() {
                let mut out = String::with_capacity(orig.len());
                out.extend(first.to_lowercase());
                out.push_str(chars.as_str());
                return out;
            }
        }
        return orig.clone();
    }
    format_json_key(abap_name, ui2_mode)
}

fn serialize_odata_row(
    row: &StructValue,
    select_norm: Option<&[String]>,
    display_names: &HashMap<String, String>,
    ui2_mode: &str,
) -> serde_json::Value {
    let mut map = serde_json::Map::with_capacity(row.ty.fields.len());
    for (sf, fv) in row.ty.fields.iter().zip(&row.fields) {
        if let Some(sel) = select_norm {
            let norm = normalize_ident(&sf.name);
            if !sel.contains(&norm) {
                continue;
            }
        }
        let key = format_odata_prop_name(&sf.name, display_names, ui2_mode);
        map.insert(key, abap_to_json_value(fv, ui2_mode, false));
    }
    serde_json::Value::Object(map)
}

fn abap_type_to_edm(ty: &AbapType) -> &'static str {
    match ty {
        AbapType::Int4 => "Edm.Int32",
        AbapType::Int8 => "Edm.Int64",
        AbapType::Float => "Edm.Double",
        AbapType::Packed { .. } => "Edm.Decimal",
        AbapType::Bool => "Edm.Boolean",
        AbapType::Date => "Edm.Date",
        AbapType::Time => "Edm.TimeOfDay",
        AbapType::XString => "Edm.Binary",
        _ => "Edm.String",
    }
}

fn odata_json_response(status: u16, body: serde_json::Value) -> HttpResponseData {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        412 => "Precondition Failed",
        _ => "Internal Server Error",
    };
    HttpResponseData {
        status,
        reason: reason.into(),
        headers: HashMap::from([
            (
                "Content-Type".into(),
                "application/json; charset=utf-8".into(),
            ),
            ("OData-Version".into(), "4.0".into()),
        ]),
        body: body.to_string(),
    }
}

fn odata_error_response(status: u16, code: &str, message: &str) -> HttpResponseData {
    odata_error_response_with_details(status, code, message, Vec::new())
}

fn odata_error_response_with_details(
    status: u16,
    code: &str,
    message: &str,
    details: Vec<serde_json::Value>,
) -> HttpResponseData {
    let mut err = serde_json::Map::new();
    err.insert("code".into(), serde_json::Value::String(code.to_string()));
    err.insert(
        "message".into(),
        serde_json::Value::String(message.to_string()),
    );
    if !details.is_empty() {
        err.insert("details".into(), serde_json::Value::Array(details));
    }
    odata_json_response(
        status,
        serde_json::json!({ "error": serde_json::Value::Object(err) }),
    )
}

// ─── OData V4 `$search` Parser & Evaluator ───────────────────────────────────

#[derive(Debug, Clone)]
enum SearchTok {
    Term(String),
    Phrase(String),
    And,
    Or,
    Not,
    LParen,
    RParen,
}

#[derive(Debug, Clone)]
enum ODataSearch {
    Term(String),
    Phrase(String),
    And(Box<ODataSearch>, Box<ODataSearch>),
    Or(Box<ODataSearch>, Box<ODataSearch>),
    Not(Box<ODataSearch>),
}

fn tokenize_odata_search(input: &str) -> Result<Vec<SearchTok>, String> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '(' {
            out.push(SearchTok::LParen);
            i += 1;
            continue;
        }
        if ch == ')' {
            out.push(SearchTok::RParen);
            i += 1;
            continue;
        }
        if ch == '"' {
            i += 1;
            let mut phrase = String::new();
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    phrase.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if chars[i] == '"' {
                    closed = true;
                    i += 1;
                    break;
                }
                phrase.push(chars[i]);
                i += 1;
            }
            if !closed {
                return Err("Unterminated quoted phrase in $search".into());
            }
            out.push(SearchTok::Phrase(phrase));
            continue;
        }
        let mut word = String::new();
        while i < chars.len() && !chars[i].is_whitespace() && !matches!(chars[i], '(' | ')' | '"') {
            word.push(chars[i]);
            i += 1;
        }
        match word.as_str() {
            "AND" => out.push(SearchTok::And),
            "OR" => out.push(SearchTok::Or),
            "NOT" => out.push(SearchTok::Not),
            _ => out.push(SearchTok::Term(word)),
        }
    }
    Ok(out)
}

fn parse_odata_search(input: &str) -> Result<ODataSearch, String> {
    let toks = tokenize_odata_search(input)?;
    if toks.is_empty() {
        return Err("Empty $search expression".into());
    }
    let mut pos = 0;
    let expr = parse_search_or(&toks, &mut pos)?;
    if pos < toks.len() {
        return Err(format!("Unexpected token in $search near position {pos}"));
    }
    Ok(expr)
}

fn parse_search_or(toks: &[SearchTok], pos: &mut usize) -> Result<ODataSearch, String> {
    let mut lhs = parse_search_and(toks, pos)?;
    while matches!(toks.get(*pos), Some(SearchTok::Or)) {
        *pos += 1;
        let rhs = parse_search_and(toks, pos)?;
        lhs = ODataSearch::Or(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_search_and(toks: &[SearchTok], pos: &mut usize) -> Result<ODataSearch, String> {
    let mut lhs = parse_search_not(toks, pos)?;
    loop {
        if matches!(toks.get(*pos), Some(SearchTok::And)) {
            *pos += 1;
            let rhs = parse_search_not(toks, pos)?;
            lhs = ODataSearch::And(Box::new(lhs), Box::new(rhs));
        } else if matches!(
            toks.get(*pos),
            Some(SearchTok::Not | SearchTok::LParen | SearchTok::Term(_) | SearchTok::Phrase(_))
        ) {
            // OData V4 implicit AND between adjacent search terms/phrases
            let rhs = parse_search_not(toks, pos)?;
            lhs = ODataSearch::And(Box::new(lhs), Box::new(rhs));
        } else {
            break;
        }
    }
    Ok(lhs)
}

fn parse_search_not(toks: &[SearchTok], pos: &mut usize) -> Result<ODataSearch, String> {
    if matches!(toks.get(*pos), Some(SearchTok::Not)) {
        *pos += 1;
        let inner = parse_search_not(toks, pos)?;
        return Ok(ODataSearch::Not(Box::new(inner)));
    }
    parse_search_atom(toks, pos)
}

fn parse_search_atom(toks: &[SearchTok], pos: &mut usize) -> Result<ODataSearch, String> {
    match toks.get(*pos) {
        Some(SearchTok::LParen) => {
            *pos += 1;
            let inner = parse_search_or(toks, pos)?;
            if !matches!(toks.get(*pos), Some(SearchTok::RParen)) {
                return Err("Expected closing `)` in $search".into());
            }
            *pos += 1;
            Ok(inner)
        }
        Some(SearchTok::Term(t)) => {
            let s = t.clone();
            *pos += 1;
            Ok(ODataSearch::Term(s))
        }
        Some(SearchTok::Phrase(p)) => {
            let s = p.clone();
            *pos += 1;
            Ok(ODataSearch::Phrase(s))
        }
        _ => Err("Expected search term or phrase in $search".into()),
    }
}

impl Vm<'_> {
    fn resolve_default_search_fields(&self, entity_upper: &str) -> Vec<String> {
        if let Some(ui) = self.program.ui_metadata.get(entity_upper) {
            let annotated: Vec<String> = ui
                .fields
                .iter()
                .filter(|f| f.default_search_element)
                .map(|f| f.field_upper.clone())
                .collect();
            if !annotated.is_empty() {
                return annotated;
            }
        }
        Vec::new()
    }
}

fn row_matches_search_needle(row: &StructValue, needle: &str, default_fields: &[String]) -> bool {
    let ndl = needle.to_ascii_lowercase();
    if !default_fields.is_empty() {
        return default_fields.iter().any(|fname| {
            lookup_row_field_fuzzy(row, fname)
                .is_some_and(|v| v.to_abap_string().to_ascii_lowercase().contains(&ndl))
        });
    }
    // Fallback: match against all string/char fields when no `@Search.defaultSearchElement` is annotated
    row.ty.fields.iter().zip(&row.fields).any(|(sf, fv)| {
        matches!(sf.ty, AbapType::String | AbapType::Char(_))
            && fv.to_abap_string().to_ascii_lowercase().contains(&ndl)
    })
}

fn eval_odata_search(expr: &ODataSearch, row: &StructValue, default_fields: &[String]) -> bool {
    match expr {
        ODataSearch::Term(t) | ODataSearch::Phrase(t) => {
            row_matches_search_needle(row, t, default_fields)
        }
        ODataSearch::And(a, b) => {
            eval_odata_search(a, row, default_fields) && eval_odata_search(b, row, default_fields)
        }
        ODataSearch::Or(a, b) => {
            eval_odata_search(a, row, default_fields) || eval_odata_search(b, row, default_fields)
        }
        ODataSearch::Not(i) => !eval_odata_search(i, row, default_fields),
    }
}

// ─── Rich OData V4 `$filter` Parser & Evaluator ──────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ODataArithOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Debug, Clone)]
enum ODataValueExpr {
    Field(String),
    Literal(AbapValue),
    FuncCall {
        name: String,
        args: Vec<ODataValueExpr>,
    },
    Arith {
        op: ODataArithOp,
        lhs: Box<ODataValueExpr>,
        rhs: Box<ODataValueExpr>,
    },
}

#[derive(Debug, Clone)]
enum ODataFilter {
    Compare {
        lhs: ODataValueExpr,
        op: DclCompareOp,
        rhs: ODataValueExpr,
    },
    In {
        lhs: ODataValueExpr,
        values: Vec<ODataValueExpr>,
    },
    BoolExpr(ODataValueExpr),
    Lambda {
        assoc_path: String,
        is_all: bool,
        var_name: Option<String>,
        predicate: Option<Box<ODataFilter>>,
    },
    And(Box<ODataFilter>, Box<ODataFilter>),
    Or(Box<ODataFilter>, Box<ODataFilter>),
    Not(Box<ODataFilter>),
}

fn parse_odata_filter(input: &str) -> Result<ODataFilter, String> {
    let tokens = tokenize_odata_filter(input);
    let mut pos = 0;
    let expr = parse_filter_or(&tokens, &mut pos)?;
    if pos < tokens.len() {
        return Err(format!("Unexpected token `{}` in $filter", tokens[pos]));
    }
    Ok(expr)
}

fn parse_filter_or(toks: &[String], pos: &mut usize) -> Result<ODataFilter, String> {
    let mut lhs = parse_filter_and(toks, pos)?;
    while toks.get(*pos).is_some_and(|t| t.eq_ignore_ascii_case("or")) {
        *pos += 1;
        let rhs = parse_filter_and(toks, pos)?;
        lhs = ODataFilter::Or(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_filter_and(toks: &[String], pos: &mut usize) -> Result<ODataFilter, String> {
    let mut lhs = parse_filter_atom(toks, pos)?;
    while toks
        .get(*pos)
        .is_some_and(|t| t.eq_ignore_ascii_case("and"))
    {
        *pos += 1;
        let rhs = parse_filter_atom(toks, pos)?;
        lhs = ODataFilter::And(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn is_value_continuation_op(tok: &str) -> bool {
    matches!(
        tok.to_ascii_lowercase().as_str(),
        "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "in" | "add" | "sub" | "mul" | "div" | "mod"
    )
}

fn parse_filter_atom(toks: &[String], pos: &mut usize) -> Result<ODataFilter, String> {
    let tok = toks
        .get(*pos)
        .ok_or_else(|| "Unexpected end of $filter".to_string())?;
    if tok.eq_ignore_ascii_case("not") {
        *pos += 1;
        let inner = parse_filter_atom(toks, pos)?;
        return Ok(ODataFilter::Not(Box::new(inner)));
    }

    // Disambiguate parenthesized boolean filter `(A eq 1 or B eq 2)` vs parenthesized
    // arithmetic value expression `(Price add 10) gt 50`!
    if tok == "(" {
        let saved = *pos;
        *pos += 1;
        if let Ok(inner) = parse_filter_or(toks, pos)
            && toks.get(*pos).is_some_and(|t| t == ")")
        {
            *pos += 1;
            if !toks
                .get(*pos)
                .is_some_and(|next| is_value_continuation_op(next))
            {
                return Ok(inner);
            }
        }
        *pos = saved;
    }

    // Collection lambda expressions: `_Booking/any(b: b/FlightPrice gt 500)`,
    // `_Booking/all(b: b/CurrencyCode eq 'USD')`, or `_Booking/any()`
    if toks.get(*pos + 1).is_some_and(|t| t == "(")
        && let Some((assoc_path, is_all)) = split_lambda_head(tok)
    {
        *pos += 2; // consume `<assoc>/any` and `(`
        if toks.get(*pos).is_some_and(|t| t == ")") {
            *pos += 1;
            return Ok(ODataFilter::Lambda {
                assoc_path,
                is_all,
                var_name: None,
                predicate: None,
            });
        }
        let var_name = toks
            .get(*pos)
            .ok_or_else(|| "Expected lambda variable in $filter".to_string())?
            .clone();
        *pos += 1;
        if !toks.get(*pos).is_some_and(|t| t == ":") {
            return Err(format!(
                "Expected `:` after lambda variable `{var_name}` in $filter"
            ));
        }
        *pos += 1;
        let pred = parse_filter_or(toks, pos)?;
        if !toks.get(*pos).is_some_and(|t| t == ")") {
            return Err("Expected closing `)` in $filter lambda".into());
        }
        *pos += 1;
        return Ok(ODataFilter::Lambda {
            assoc_path,
            is_all,
            var_name: Some(var_name),
            predicate: Some(Box::new(pred)),
        });
    }

    let lhs = parse_value_expr(toks, pos)?;

    if let Some(op_str) = toks.get(*pos) {
        if op_str.eq_ignore_ascii_case("in") {
            *pos += 1;
            if !toks.get(*pos).is_some_and(|t| t == "(") {
                return Err("Expected `(` after `in` operator in $filter".into());
            }
            *pos += 1;
            let mut values = Vec::new();
            if !toks.get(*pos).is_some_and(|t| t == ")") {
                loop {
                    values.push(parse_value_expr(toks, pos)?);
                    if toks.get(*pos).is_some_and(|t| t == ",") {
                        *pos += 1;
                    } else {
                        break;
                    }
                }
            }
            if !toks.get(*pos).is_some_and(|t| t == ")") {
                return Err("Expected `)` closing `in (...)` list in $filter".into());
            }
            *pos += 1;
            return Ok(ODataFilter::In { lhs, values });
        }

        if let Some(op) = parse_compare_op(op_str) {
            *pos += 1;
            let rhs = parse_value_expr(toks, pos)?;
            return Ok(ODataFilter::Compare { lhs, op, rhs });
        }
    }

    // Standalone boolean function or boolean field (e.g. `contains(Description, 'abc')`)
    if matches!(
        lhs,
        ODataValueExpr::FuncCall { .. }
            | ODataValueExpr::Field(_)
            | ODataValueExpr::Literal(AbapValue::Bool(_))
    ) {
        return Ok(ODataFilter::BoolExpr(lhs));
    }

    Err(format!(
        "Expected comparison operator in $filter near `{tok}`"
    ))
}

fn split_lambda_head(tok: &str) -> Option<(String, bool)> {
    let low = tok.to_ascii_lowercase();
    if low.ends_with("/any") && tok.len() > 4 {
        Some((tok[..tok.len() - 4].to_string(), false))
    } else if low.ends_with("/all") && tok.len() > 4 {
        Some((tok[..tok.len() - 4].to_string(), true))
    } else {
        None
    }
}

fn parse_compare_op(op_str: &str) -> Option<DclCompareOp> {
    match op_str.to_ascii_lowercase().as_str() {
        "eq" => Some(DclCompareOp::Eq),
        "ne" => Some(DclCompareOp::Ne),
        "lt" => Some(DclCompareOp::Lt),
        "le" => Some(DclCompareOp::Le),
        "gt" => Some(DclCompareOp::Gt),
        "ge" => Some(DclCompareOp::Ge),
        _ => None,
    }
}

fn parse_value_expr(toks: &[String], pos: &mut usize) -> Result<ODataValueExpr, String> {
    parse_value_add(toks, pos)
}

fn parse_value_add(toks: &[String], pos: &mut usize) -> Result<ODataValueExpr, String> {
    let mut lhs = parse_value_mul(toks, pos)?;
    while let Some(tok) = toks.get(*pos) {
        let op = match tok.to_ascii_lowercase().as_str() {
            "add" => ODataArithOp::Add,
            "sub" => ODataArithOp::Sub,
            _ => break,
        };
        *pos += 1;
        let rhs = parse_value_mul(toks, pos)?;
        lhs = ODataValueExpr::Arith {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        };
    }
    Ok(lhs)
}

fn parse_value_mul(toks: &[String], pos: &mut usize) -> Result<ODataValueExpr, String> {
    let mut lhs = parse_value_primary(toks, pos)?;
    while let Some(tok) = toks.get(*pos) {
        let op = match tok.to_ascii_lowercase().as_str() {
            "mul" => ODataArithOp::Mul,
            "div" => ODataArithOp::Div,
            "mod" => ODataArithOp::Mod,
            _ => break,
        };
        *pos += 1;
        let rhs = parse_value_primary(toks, pos)?;
        lhs = ODataValueExpr::Arith {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        };
    }
    Ok(lhs)
}

fn parse_value_primary(toks: &[String], pos: &mut usize) -> Result<ODataValueExpr, String> {
    let tok = toks
        .get(*pos)
        .ok_or_else(|| "Unexpected end of $filter value expression".to_string())?;
    if tok == "(" {
        *pos += 1;
        let inner = parse_value_add(toks, pos)?;
        if !toks.get(*pos).is_some_and(|t| t == ")") {
            return Err("Expected closing `)` in $filter expression".into());
        }
        *pos += 1;
        return Ok(inner);
    }

    // Function call: `tolower(x)`, `substring(x, 0, 3)`, `year(BeginDate)`, `contains(a, b)`, ...
    if toks.get(*pos + 1).is_some_and(|t| t == "(") {
        let name = tok.to_ascii_lowercase();
        *pos += 2;
        let mut args = Vec::new();
        if !toks.get(*pos).is_some_and(|t| t == ")") {
            loop {
                args.push(parse_value_add(toks, pos)?);
                if toks.get(*pos).is_some_and(|t| t == ",") {
                    *pos += 1;
                } else {
                    break;
                }
            }
        }
        if !toks.get(*pos).is_some_and(|t| t == ")") {
            return Err(format!(
                "Expected closing `)` for function `{name}` in $filter"
            ));
        }
        *pos += 1;
        return Ok(ODataValueExpr::FuncCall { name, args });
    }

    let raw = tok.clone();
    *pos += 1;
    if let Some(lit) = try_parse_odata_literal(&raw) {
        Ok(ODataValueExpr::Literal(lit))
    } else {
        Ok(ODataValueExpr::Field(raw))
    }
}

fn try_parse_odata_literal(raw: &str) -> Option<AbapValue> {
    if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        return Some(AbapValue::Str(Rc::from(unquote_odata_key(raw))));
    }
    if raw.eq_ignore_ascii_case("true") {
        return Some(AbapValue::Bool(true));
    }
    if raw.eq_ignore_ascii_case("false") {
        return Some(AbapValue::Bool(false));
    }
    if raw.eq_ignore_ascii_case("null") {
        return Some(AbapValue::Str(Rc::from("")));
    }
    if let Ok(i) = raw.parse::<i64>() {
        return Some(AbapValue::Int8(i));
    }
    if let Ok(f) = raw.parse::<f64>() {
        return Some(AbapValue::Float(f));
    }
    // ISO date literal `YYYY-MM-DD`
    if raw.len() == 10
        && raw.as_bytes()[4] == b'-'
        && raw.as_bytes()[7] == b'-'
        && raw[0..4].chars().all(|c| c.is_ascii_digit())
        && raw[5..7].chars().all(|c| c.is_ascii_digit())
        && raw[8..10].chars().all(|c| c.is_ascii_digit())
    {
        return Some(AbapValue::Str(Rc::from(raw.replace('-', ""))));
    }
    None
}

fn extract_date_ymd(val: &AbapValue) -> Option<(i64, i64, i64)> {
    let raw = val.to_abap_string();
    let s = raw.trim();
    if s.len() >= 10
        && s.as_bytes()[4] == b'-'
        && s.as_bytes()[7] == b'-'
        && let (Ok(y), Ok(m), Ok(d)) = (
            s[0..4].parse::<i64>(),
            s[5..7].parse::<i64>(),
            s[8..10].parse::<i64>(),
        )
    {
        return Some((y, m, d));
    }
    if s.len() >= 8
        && s[0..8].chars().all(|c| c.is_ascii_digit())
        && let (Ok(y), Ok(m), Ok(d)) = (
            s[0..4].parse::<i64>(),
            s[4..6].parse::<i64>(),
            s[6..8].parse::<i64>(),
        )
    {
        return Some((y, m, d));
    }
    None
}

fn abap_value_to_f64(val: &AbapValue) -> Option<f64> {
    val.to_f64()
        .ok()
        .or_else(|| val.to_abap_string().trim().parse::<f64>().ok())
}

impl Vm<'_> {
    fn resolve_odata_field_path(
        &mut self,
        entity_upper: &str,
        row: &StructValue,
        is_active: bool,
        field_path: &str,
        lambda_bindings: &HashMap<String, (String, StructValue)>,
        assoc_cache: &mut HashMap<String, Vec<StructValue>>,
    ) -> Option<AbapValue> {
        if field_path.eq_ignore_ascii_case("IsActiveEntity") {
            return Some(AbapValue::Bool(is_active));
        }
        if !field_path.contains('/') {
            return lookup_row_field_fuzzy(row, field_path).cloned();
        }
        let segments: Vec<&str> = field_path.split('/').filter(|s| !s.is_empty()).collect();
        if segments.is_empty() {
            return None;
        }
        // Check if leading segment is a bound lambda variable (`b/FlightPrice`)
        let (mut cur_ent, mut cur_row, rest_start) = if let Some((b_ent, b_row)) = lambda_bindings
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(segments[0]))
            .map(|(_, v)| v.clone())
        {
            (b_ent, b_row, 1usize)
        } else {
            (entity_upper.to_ascii_uppercase(), row.clone(), 0usize)
        };

        if rest_start >= segments.len() {
            return None;
        }
        let leaf = segments[segments.len() - 1];
        for seg in &segments[rest_start..segments.len() - 1] {
            let (next_ent, matched) =
                self.resolve_assoc_rows(&cur_ent, &cur_row, seg, assoc_cache)?;
            let first = matched.into_iter().next()?;
            cur_ent = next_ent;
            cur_row = first;
        }
        lookup_row_field_fuzzy(&cur_row, leaf).cloned()
    }

    fn resolve_lambda_children(
        &mut self,
        entity_upper: &str,
        row: &StructValue,
        assoc_path: &str,
        lambda_bindings: &HashMap<String, (String, StructValue)>,
        assoc_cache: &mut HashMap<String, Vec<StructValue>>,
    ) -> Option<(String, Vec<StructValue>)> {
        let segments: Vec<&str> = assoc_path.split('/').filter(|s| !s.is_empty()).collect();
        if segments.is_empty() {
            return None;
        }
        let (start_ent, start_row, start_idx) = if let Some((b_ent, b_row)) = lambda_bindings
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(segments[0]))
            .map(|(_, v)| v.clone())
        {
            (b_ent, b_row, 1usize)
        } else {
            (entity_upper.to_ascii_uppercase(), row.clone(), 0usize)
        };
        if start_idx >= segments.len() {
            return None;
        }
        let mut cur_ent = start_ent;
        let mut frontier = vec![start_row];
        for seg in &segments[start_idx..] {
            let mut next_ent_opt = None;
            let mut next_frontier = Vec::new();
            for cur_row in &frontier {
                if let Some((tent, matched)) =
                    self.resolve_assoc_rows(&cur_ent, cur_row, seg, assoc_cache)
                {
                    next_ent_opt = Some(tent);
                    next_frontier.extend(matched);
                }
            }
            cur_ent = next_ent_opt?;
            frontier = next_frontier;
        }
        Some((cur_ent, frontier))
    }

    fn eval_odata_value_expr(
        &mut self,
        expr: &ODataValueExpr,
        entity_upper: &str,
        row: &StructValue,
        is_active: bool,
        lambda_bindings: &HashMap<String, (String, StructValue)>,
        assoc_cache: &mut HashMap<String, Vec<StructValue>>,
    ) -> Option<AbapValue> {
        match expr {
            ODataValueExpr::Literal(v) => Some(v.clone()),
            ODataValueExpr::Field(path) => self.resolve_odata_field_path(
                entity_upper,
                row,
                is_active,
                path,
                lambda_bindings,
                assoc_cache,
            ),
            ODataValueExpr::Arith { op, lhs, rhs } => {
                let lv = self.eval_odata_value_expr(
                    lhs,
                    entity_upper,
                    row,
                    is_active,
                    lambda_bindings,
                    assoc_cache,
                )?;
                let rv = self.eval_odata_value_expr(
                    rhs,
                    entity_upper,
                    row,
                    is_active,
                    lambda_bindings,
                    assoc_cache,
                )?;
                let a = abap_value_to_f64(&lv)?;
                let b = abap_value_to_f64(&rv)?;
                let res = match op {
                    ODataArithOp::Add => a + b,
                    ODataArithOp::Sub => a - b,
                    ODataArithOp::Mul => a * b,
                    ODataArithOp::Div => {
                        if b == 0.0 {
                            return None;
                        }
                        a / b
                    }
                    ODataArithOp::Mod => {
                        if b == 0.0 {
                            return None;
                        }
                        a % b
                    }
                };
                if res.fract() == 0.0 && res >= (i64::MIN as f64) && res <= (i64::MAX as f64) {
                    Some(AbapValue::Int8(res as i64))
                } else {
                    Some(AbapValue::Float(res))
                }
            }
            ODataValueExpr::FuncCall { name, args } => {
                let mut evaled = Vec::with_capacity(args.len());
                for a in args {
                    evaled.push(self.eval_odata_value_expr(
                        a,
                        entity_upper,
                        row,
                        is_active,
                        lambda_bindings,
                        assoc_cache,
                    )?);
                }
                match name.as_str() {
                    "contains" if evaled.len() == 2 => {
                        let hay = evaled[0].to_abap_string().to_ascii_lowercase();
                        let ndl = evaled[1].to_abap_string().to_ascii_lowercase();
                        Some(AbapValue::Bool(hay.contains(&ndl)))
                    }
                    "startswith" if evaled.len() == 2 => {
                        let hay = evaled[0].to_abap_string().to_ascii_lowercase();
                        let ndl = evaled[1].to_abap_string().to_ascii_lowercase();
                        Some(AbapValue::Bool(hay.starts_with(&ndl)))
                    }
                    "endswith" if evaled.len() == 2 => {
                        let hay = evaled[0].to_abap_string().to_ascii_lowercase();
                        let ndl = evaled[1].to_abap_string().to_ascii_lowercase();
                        Some(AbapValue::Bool(hay.ends_with(&ndl)))
                    }
                    "tolower" if evaled.len() == 1 => Some(AbapValue::Str(Rc::from(
                        evaled[0].to_abap_string().to_lowercase(),
                    ))),
                    "toupper" if evaled.len() == 1 => Some(AbapValue::Str(Rc::from(
                        evaled[0].to_abap_string().to_uppercase(),
                    ))),
                    "trim" if evaled.len() == 1 => Some(AbapValue::Str(Rc::from(
                        evaled[0].to_abap_string().trim().to_string(),
                    ))),
                    "length" if evaled.len() == 1 => {
                        let s = evaled[0].to_abap_string();
                        let trimmed_len = if matches!(evaled[0], AbapValue::Char { .. }) {
                            s.trim_end_matches(' ').chars().count()
                        } else {
                            s.chars().count()
                        };
                        Some(AbapValue::Int8(trimmed_len as i64))
                    }
                    "substring" if evaled.len() == 2 || evaled.len() == 3 => {
                        let s = evaled[0].to_abap_string();
                        let start = evaled[1].to_i64().unwrap_or(0).max(0) as usize;
                        let sub: String = if evaled.len() == 3 {
                            let len = evaled[2].to_i64().unwrap_or(0).max(0) as usize;
                            s.chars().skip(start).take(len).collect()
                        } else {
                            s.chars().skip(start).collect()
                        };
                        Some(AbapValue::Str(Rc::from(sub)))
                    }
                    "concat" if evaled.len() == 2 => {
                        let a = evaled[0].to_abap_string();
                        let b = evaled[1].to_abap_string();
                        Some(AbapValue::Str(Rc::from(format!("{a}{b}"))))
                    }
                    "indexof" if evaled.len() == 2 => {
                        let hay = evaled[0].to_abap_string();
                        let ndl = evaled[1].to_abap_string();
                        let pos = hay
                            .find(&ndl)
                            .map_or(-1i64, |byte_idx| hay[..byte_idx].chars().count() as i64);
                        Some(AbapValue::Int8(pos))
                    }
                    "year" if evaled.len() == 1 => {
                        extract_date_ymd(&evaled[0]).map(|(y, _, _)| AbapValue::Int8(y))
                    }
                    "month" if evaled.len() == 1 => {
                        extract_date_ymd(&evaled[0]).map(|(_, m, _)| AbapValue::Int8(m))
                    }
                    "day" if evaled.len() == 1 => {
                        extract_date_ymd(&evaled[0]).map(|(_, _, d)| AbapValue::Int8(d))
                    }
                    _ => None,
                }
            }
        }
    }

    fn eval_odata_filter(
        &mut self,
        filter: &ODataFilter,
        entity_upper: &str,
        row: &StructValue,
        is_active: bool,
        lambda_bindings: &HashMap<String, (String, StructValue)>,
        assoc_cache: &mut HashMap<String, Vec<StructValue>>,
    ) -> bool {
        match filter {
            ODataFilter::Compare { lhs, op, rhs } => {
                let Some(lv) = self.eval_odata_value_expr(
                    lhs,
                    entity_upper,
                    row,
                    is_active,
                    lambda_bindings,
                    assoc_cache,
                ) else {
                    return false;
                };
                let Some(rv) = self.eval_odata_value_expr(
                    rhs,
                    entity_upper,
                    row,
                    is_active,
                    lambda_bindings,
                    assoc_cache,
                ) else {
                    return false;
                };
                compare_dcl_values(&lv, *op, &rv)
            }
            ODataFilter::In { lhs, values } => {
                let Some(lv) = self.eval_odata_value_expr(
                    lhs,
                    entity_upper,
                    row,
                    is_active,
                    lambda_bindings,
                    assoc_cache,
                ) else {
                    return false;
                };
                for ve in values {
                    if let Some(rv) = self.eval_odata_value_expr(
                        ve,
                        entity_upper,
                        row,
                        is_active,
                        lambda_bindings,
                        assoc_cache,
                    ) && compare_dcl_values(&lv, DclCompareOp::Eq, &rv)
                    {
                        return true;
                    }
                }
                false
            }
            ODataFilter::BoolExpr(expr) => {
                match self.eval_odata_value_expr(
                    expr,
                    entity_upper,
                    row,
                    is_active,
                    lambda_bindings,
                    assoc_cache,
                ) {
                    Some(AbapValue::Bool(b)) => b,
                    Some(v) => !v.is_initial(),
                    None => false,
                }
            }
            ODataFilter::Lambda {
                assoc_path,
                is_all,
                var_name,
                predicate,
            } => {
                let Some((child_ent, children)) = self.resolve_lambda_children(
                    entity_upper,
                    row,
                    assoc_path,
                    lambda_bindings,
                    assoc_cache,
                ) else {
                    return *is_all;
                };
                let Some(pred) = predicate else {
                    return if *is_all { true } else { !children.is_empty() };
                };
                let vname = var_name.as_deref().unwrap_or("_");
                if *is_all {
                    for child in children {
                        let mut next_bindings = lambda_bindings.clone();
                        next_bindings.insert(vname.to_string(), (child_ent.clone(), child));
                        if !self.eval_odata_filter(
                            pred,
                            entity_upper,
                            row,
                            is_active,
                            &next_bindings,
                            assoc_cache,
                        ) {
                            return false;
                        }
                    }
                    true
                } else {
                    for child in children {
                        let mut next_bindings = lambda_bindings.clone();
                        next_bindings.insert(vname.to_string(), (child_ent.clone(), child));
                        if self.eval_odata_filter(
                            pred,
                            entity_upper,
                            row,
                            is_active,
                            &next_bindings,
                            assoc_cache,
                        ) {
                            return true;
                        }
                    }
                    false
                }
            }
            ODataFilter::And(a, b) => {
                self.eval_odata_filter(
                    a,
                    entity_upper,
                    row,
                    is_active,
                    lambda_bindings,
                    assoc_cache,
                ) && self.eval_odata_filter(
                    b,
                    entity_upper,
                    row,
                    is_active,
                    lambda_bindings,
                    assoc_cache,
                )
            }
            ODataFilter::Or(a, b) => {
                self.eval_odata_filter(
                    a,
                    entity_upper,
                    row,
                    is_active,
                    lambda_bindings,
                    assoc_cache,
                ) || self.eval_odata_filter(
                    b,
                    entity_upper,
                    row,
                    is_active,
                    lambda_bindings,
                    assoc_cache,
                )
            }
            ODataFilter::Not(i) => !self.eval_odata_filter(
                i,
                entity_upper,
                row,
                is_active,
                lambda_bindings,
                assoc_cache,
            ),
        }
    }
}

fn tokenize_odata_filter(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '\'' {
            let mut s = String::from("'");
            i += 1;
            while i < chars.len() {
                s.push(chars[i]);
                if chars[i] == '\'' {
                    if i + 1 < chars.len() && chars[i + 1] == '\'' {
                        s.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(s);
            continue;
        }
        if matches!(ch, '(' | ')' | ',' | ':') {
            out.push(ch.to_string());
            i += 1;
            continue;
        }
        let mut word = String::new();
        while i < chars.len()
            && !chars[i].is_whitespace()
            && !matches!(chars[i], '(' | ')' | ',' | ':' | '\'')
        {
            word.push(chars[i]);
            i += 1;
        }
        if !word.is_empty() {
            out.push(word);
        }
    }
    out
}

// ─── 4. OData V4 `$expand` over CDS Associations ─────────────────────────────

#[derive(Debug, Clone)]
struct ExpandSpec {
    /// Original requested property name (e.g. `_Booking`, `_Customer`).
    prop_name: String,
    select: Option<Vec<String>>,
    top: Option<usize>,
}

struct PreloadedExpand {
    prop_name: String,
    is_to_one: bool,
    /// `(parent_col, target_col)` equality predicates extracted from CDS `ON` clause.
    join_pairs: Vec<(String, String)>,
    target_rows: Vec<StructValue>,
    target_display_names: HashMap<String, String>,
    select: Option<Vec<String>>,
    top: Option<usize>,
}

/// Parse OData V4 `$expand=_Booking,_Customer($select=FirstName,LastName;$top=5)`.
fn parse_odata_expand(raw: &str) -> Vec<ExpandSpec> {
    let mut specs = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let bytes = raw.as_bytes();
    let mut parts = Vec::new();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(raw[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < raw.len() {
        parts.push(raw[start..].trim());
    }

    for part in parts {
        if part.is_empty() {
            continue;
        }
        if let Some(open) = part.find('(')
            && let Some(close) = part.rfind(')')
            && close > open
        {
            let name = part[..open].trim().to_string();
            let inner = &part[open + 1..close];
            let mut select = None;
            let mut top = None;
            for opt in inner.split(';') {
                if let Some((k, v)) = opt.split_once('=') {
                    let k_low = k.trim().to_ascii_lowercase();
                    if k_low == "$select" {
                        select = Some(
                            v.split(',')
                                .map(|f| normalize_ident(f.trim()))
                                .filter(|f| !f.is_empty())
                                .collect(),
                        );
                    } else if k_low == "$top" {
                        top = v.trim().parse::<usize>().ok();
                    }
                }
            }
            specs.push(ExpandSpec {
                prop_name: name,
                select,
                top,
            });
        } else {
            specs.push(ExpandSpec {
                prop_name: part.to_string(),
                select: None,
                top: None,
            });
        }
    }
    specs
}

fn extract_assoc_join_pairs(assoc: &CdsAssociation) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    collect_eq_join_pairs(&assoc.on, &assoc.name, &mut pairs);
    pairs
}

fn collect_eq_join_pairs(cond: &SqlCond, assoc_name: &str, out: &mut Vec<(String, String)>) {
    match cond {
        SqlCond::And(a, b) => {
            collect_eq_join_pairs(a, assoc_name, out);
            collect_eq_join_pairs(b, assoc_name, out);
        }
        SqlCond::Compare {
            op: BinOp::Eq,
            lhs,
            rhs,
        } => {
            let l_info = classify_assoc_expr(lhs, assoc_name);
            let r_info = classify_assoc_expr(rhs, assoc_name);
            match (l_info, r_info) {
                (Some((false, p_col)), Some((true, t_col)))
                | (Some((true, t_col)), Some((false, p_col))) => {
                    out.push((p_col, t_col));
                }
                _ => {}
            }
        }
        _ => {}
    }
}

/// Returns `Some((is_target_side, column_name))`.
fn classify_assoc_expr(expr: &SqlExpr, assoc_name: &str) -> Option<(bool, String)> {
    match expr {
        SqlExpr::ProjectionRef(col) => Some((false, col.clone())),
        SqlExpr::ColumnPath { segments } if !segments.is_empty() => {
            if segments.len() >= 2 {
                let qual = &segments[segments.len() - 2].name;
                let col = &segments[segments.len() - 1].name;
                let is_target = qual.eq_ignore_ascii_case(assoc_name);
                Some((is_target, col.clone()))
            } else {
                Some((false, segments[0].name.clone()))
            }
        }
        _ => None,
    }
}

impl Vm<'_> {
    fn preload_expand_targets(
        &mut self,
        entity_upper: &str,
        specs: &[ExpandSpec],
    ) -> Vec<PreloadedExpand> {
        if specs.is_empty() {
            return Vec::new();
        }
        let assocs: Vec<CdsAssociation> = self
            .program
            .cds_views
            .get(entity_upper)
            .map(|v| v.query.associations.clone())
            .unwrap_or_default();
        if assocs.is_empty() {
            return Vec::new();
        }

        let mut loaded = Vec::new();
        for spec in specs {
            let req_norm = normalize_ident(&spec.prop_name);
            let Some(assoc) = assocs.iter().find(|a| {
                a.name.eq_ignore_ascii_case(&spec.prop_name) || normalize_ident(&a.name) == req_norm
            }) else {
                continue;
            };
            let join_pairs = extract_assoc_join_pairs(assoc);
            if join_pairs.is_empty() {
                continue;
            }
            // Enforce DCL authorization on the expanded target entity too!
            let Ok((_, target_rows)) = self.load_authorized_entity_rows(&assoc.target) else {
                continue;
            };
            let target_display_names = self.program.resolve_field_display_names(&assoc.target);
            loaded.push(PreloadedExpand {
                prop_name: spec.prop_name.clone(),
                is_to_one: assoc.is_to_one,
                join_pairs,
                target_rows,
                target_display_names,
                select: spec.select.clone(),
                top: spec.top,
            });
        }
        loaded
    }
}

fn attach_expanded_fields(
    parent_json: &mut serde_json::Value,
    parent_row: &StructValue,
    expands: &[PreloadedExpand],
    ui2_mode: &str,
) {
    if expands.is_empty() {
        return;
    }
    let Some(obj) = parent_json.as_object_mut() else {
        return;
    };
    for exp in expands {
        let mut matched: Vec<serde_json::Value> = exp
            .target_rows
            .iter()
            .filter(|trow| {
                exp.join_pairs.iter().all(|(p_col, t_col)| {
                    match (
                        lookup_row_field_fuzzy(parent_row, p_col),
                        lookup_row_field_fuzzy(trow, t_col),
                    ) {
                        (Some(pv), Some(tv)) => pv.abap_eq(tv),
                        _ => false,
                    }
                })
            })
            .take(exp.top.unwrap_or(usize::MAX))
            .map(|trow| {
                serialize_odata_row(
                    trow,
                    exp.select.as_deref(),
                    &exp.target_display_names,
                    ui2_mode,
                )
            })
            .collect();

        if exp.is_to_one {
            let val = matched.drain(..).next().unwrap_or(serde_json::Value::Null);
            obj.insert(exp.prop_name.clone(), val);
        } else {
            obj.insert(exp.prop_name.clone(), serde_json::Value::Array(matched));
        }
    }
}

// ─── 5. OData V4 `POST /$batch` (JSON & Fiori Elements `multipart/mixed`) ────

impl Vm<'_> {
    fn odata_handle_batch(
        &mut self,
        srv: &ServiceDefinition,
        req: &HttpRequestData,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let content_type = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let continue_on_error = has_prefer_token(&req.headers, "odata.continue-on-error")
            || has_prefer_token(&req.headers, "continue-on-error");
        let trimmed_body = req.body.trim();

        let mut resp = if content_type
            .to_ascii_lowercase()
            .contains("application/json")
            || trimmed_body.starts_with('{')
        {
            self.odata_handle_json_batch(srv, trimmed_body, continue_on_error, key_mode)
        } else {
            self.odata_handle_multipart_batch(
                srv,
                content_type,
                &req.body,
                continue_on_error,
                key_mode,
            )
        };
        if continue_on_error {
            resp.headers.insert(
                "Preference-Applied".into(),
                "odata.continue-on-error".into(),
            );
        }
        resp
    }

    fn odata_handle_json_batch(
        &mut self,
        srv: &ServiceDefinition,
        body: &str,
        continue_on_error: bool,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let parsed: serde_json::Value = match serde_json::from_str(body) {
            Ok(v) => v,
            Err(e) => {
                return odata_error_response(
                    400,
                    "ODATA_INVALID_BATCH_JSON",
                    &format!("Invalid JSON $batch body: {e}"),
                );
            }
        };
        let Some(reqs) = parsed.get("requests").and_then(serde_json::Value::as_array) else {
            return odata_error_response(
                400,
                "ODATA_INVALID_BATCH_JSON",
                "JSON $batch body must contain a `requests` array",
            );
        };

        let mut responses = Vec::with_capacity(reqs.len());
        let mut content_id_urls: HashMap<String, String> = HashMap::new();
        let mut failed_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

        for (idx, item) in reqs.iter().enumerate() {
            let id = item
                .get("id")
                .and_then(serde_json::Value::as_str)
                .map_or_else(|| (idx + 1).to_string(), str::to_string);
            let depends_on: Vec<String> = item
                .get("dependsOn")
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();

            if depends_on.iter().any(|dep| failed_ids.contains(dep)) {
                failed_ids.insert(id.clone());
                let dep_err = odata_error_response(
                    424,
                    "ODATA_FAILED_DEPENDENCY",
                    "Skipped because a depended-on $batch request failed",
                );
                let body_val = serde_json::from_str::<serde_json::Value>(&dep_err.body)
                    .unwrap_or(serde_json::Value::String(dep_err.body));
                responses.push(serde_json::json!({
                    "id": id,
                    "status": dep_err.status,
                    "headers": dep_err.headers,
                    "body": body_val,
                }));
                continue;
            }

            let method = item
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let raw_url = item
                .get("url")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let resolved_url = rewrite_batch_content_id_url(raw_url, &content_id_urls);
            let sub_headers: HashMap<String, String> = item
                .get("headers")
                .and_then(serde_json::Value::as_object)
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let sub_body = match item.get("body") {
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(v) if !v.is_null() => v.to_string(),
                _ => String::new(),
            };

            let sub_resp = self.exec_odata_batch_subrequest(
                srv,
                &method,
                &resolved_url,
                sub_headers,
                sub_body,
                key_mode,
            );
            if sub_resp.status < 400
                && let Some(created_url) =
                    self.extract_created_entity_url(srv, &method, &resolved_url, &sub_resp)
            {
                content_id_urls.insert(id.clone(), created_url);
            }
            let failed = sub_resp.status >= 400;
            if failed {
                failed_ids.insert(id.clone());
            }
            let body_val = if sub_resp.body.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::from_str::<serde_json::Value>(&sub_resp.body)
                    .unwrap_or(serde_json::Value::String(sub_resp.body))
            };
            responses.push(serde_json::json!({
                "id": id,
                "status": sub_resp.status,
                "headers": sub_resp.headers,
                "body": body_val,
            }));
            if failed && !continue_on_error {
                break;
            }
        }

        odata_json_response(200, serde_json::json!({ "responses": responses }))
    }

    fn odata_handle_multipart_batch(
        &mut self,
        srv: &ServiceDefinition,
        content_type: &str,
        body: &str,
        continue_on_error: bool,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let Some(boundary) = extract_multipart_boundary(content_type, body) else {
            return odata_error_response(
                400,
                "ODATA_INVALID_BATCH_BOUNDARY",
                "Missing multipart/mixed boundary in $batch request",
            );
        };

        let resp_boundary = "batchresponse_abap_cloud";
        let mut out = String::new();
        let parts = split_multipart_parts(body, &boundary);

        for part in parts {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Check for nested changeset (`Content-Type: multipart/mixed; boundary=...`)
            let (part_hdrs, part_body) = split_http_headers_and_body(trimmed);
            let part_ct = part_hdrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            if part_ct.to_ascii_lowercase().contains("multipart/mixed")
                && let Some(cs_boundary) = extract_multipart_boundary(part_ct, part_body)
            {
                let cs_resp_boundary = "changesetresponse_abap_cloud";
                let _ = write!(
                    out,
                    "--{resp_boundary}\r\nContent-Type: multipart/mixed; boundary={cs_resp_boundary}\r\n\r\n"
                );
                let mut cs_id_map: HashMap<String, String> = HashMap::new();
                let mut cs_failed = false;
                for cs_part in split_multipart_parts(part_body, &cs_boundary) {
                    let cs_trim = cs_part.trim();
                    if cs_trim.is_empty() {
                        continue;
                    }
                    let (outer_cs_hdrs, inner_http) = split_http_headers_and_body(cs_trim);
                    if let Some((method, url, hdrs, req_body)) = parse_embedded_http(inner_http) {
                        let cid = outer_cs_hdrs
                            .iter()
                            .chain(hdrs.iter())
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-id"))
                            .map(|(_, v)| v.trim().to_string());
                        let resolved_url = rewrite_batch_content_id_url(&url, &cs_id_map);
                        let sub = self.exec_odata_batch_subrequest(
                            srv,
                            &method,
                            &resolved_url,
                            hdrs,
                            req_body,
                            key_mode,
                        );
                        if sub.status < 400
                            && let Some(ref cid_val) = cid
                            && let Some(created_url) =
                                self.extract_created_entity_url(srv, &method, &resolved_url, &sub)
                        {
                            cs_id_map.insert(cid_val.clone(), created_url);
                        }
                        if sub.status >= 400 {
                            cs_failed = true;
                        }
                        write_multipart_http_part_with_cid(
                            &mut out,
                            cs_resp_boundary,
                            cid.as_deref(),
                            &sub,
                        );
                        if cs_failed && !continue_on_error {
                            break;
                        }
                    }
                }
                let _ = write!(out, "--{cs_resp_boundary}--\r\n");
                if cs_failed && !continue_on_error {
                    break;
                }
                continue;
            }

            if let Some((method, url, hdrs, req_body)) = parse_embedded_http(part_body) {
                let cid = part_hdrs
                    .iter()
                    .chain(hdrs.iter())
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-id"))
                    .map(|(_, v)| v.trim().to_string());
                let sub =
                    self.exec_odata_batch_subrequest(srv, &method, &url, hdrs, req_body, key_mode);
                let failed = sub.status >= 400;
                write_multipart_http_part_with_cid(&mut out, resp_boundary, cid.as_deref(), &sub);
                if failed && !continue_on_error {
                    break;
                }
            }
        }
        let _ = write!(out, "--{resp_boundary}--\r\n");

        HttpResponseData {
            status: 200,
            reason: "OK".into(),
            headers: HashMap::from([
                (
                    "Content-Type".into(),
                    format!("multipart/mixed; boundary={resp_boundary}"),
                ),
                ("OData-Version".into(), "4.0".into()),
            ]),
            body: out,
        }
    }

    fn exec_odata_batch_subrequest(
        &mut self,
        srv: &ServiceDefinition,
        method: &str,
        raw_url: &str,
        headers: HashMap<String, String>,
        body: String,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let (path_part, query_part) = match raw_url.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_url, ""),
        };
        let mut query = HashMap::new();
        for kv in query_part.split('&') {
            if kv.is_empty() {
                continue;
            }
            if let Some((k, v)) = kv.split_once('=') {
                query.insert(batch_url_decode(k), batch_url_decode(v));
            }
        }
        let trimmed = path_part.trim_matches('/');
        let sub_req = HttpRequestData {
            method: method.to_string(),
            path: format!("/{trimmed}"),
            query,
            headers,
            body,
        };
        if trimmed.is_empty() {
            self.odata_service_document(srv)
        } else if trimmed.eq_ignore_ascii_case("$metadata") {
            self.odata_metadata_xml(srv)
        } else {
            self.dispatch_odata_entity_request(srv, method, trimmed, &sub_req, key_mode)
        }
    }

    fn build_draft_admin_data_json(&self, row: &StructValue) -> serde_json::Value {
        let format_iso = |raw: &str| -> String {
            let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
            if digits.len() >= 14 {
                format!(
                    "{}-{}-{}T{}:{}:{}Z",
                    &digits[0..4],
                    &digits[4..6],
                    &digits[6..8],
                    &digits[8..10],
                    &digits[10..12],
                    &digits[12..14]
                )
            } else if digits.len() >= 8 {
                format!(
                    "{}-{}-{}T00:00:00Z",
                    &digits[0..4],
                    &digits[4..6],
                    &digits[6..8]
                )
            } else {
                let d = if self.sy.datum.len() >= 8 {
                    &self.sy.datum[0..8]
                } else {
                    "20261227"
                };
                let t = if self.sy.uzeit.len() >= 6 {
                    &self.sy.uzeit[0..6]
                } else {
                    "000000"
                };
                format!(
                    "{}-{}-{}T{}:{}:{}Z",
                    &d[0..4],
                    &d[4..6],
                    &d[6..8],
                    &t[0..2],
                    &t[2..4],
                    &t[4..6]
                )
            }
        };

        let created_raw = lookup_row_field_fuzzy(row, "CREATEDAT")
            .or_else(|| lookup_row_field_fuzzy(row, "LOCALCREATEDAT"))
            .or_else(|| lookup_row_field_fuzzy(row, "LASTCHANGEDAT"))
            .map(AbapValue::to_abap_string)
            .unwrap_or_default();
        let changed_raw = lookup_row_field_fuzzy(row, "LASTCHANGEDAT")
            .or_else(|| lookup_row_field_fuzzy(row, "LOCALLASTCHANGEDAT"))
            .or_else(|| lookup_row_field_fuzzy(row, "LOCALINSTANCELASTCHANGEDAT"))
            .map(AbapValue::to_abap_string)
            .unwrap_or_else(|| created_raw.clone());
        let created_by = lookup_row_field_fuzzy(row, "CREATEDBY")
            .or_else(|| lookup_row_field_fuzzy(row, "LOCALCREATEDBY"))
            .map(|v| v.to_abap_string().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.sy.uname.clone());
        let changed_by = lookup_row_field_fuzzy(row, "LASTCHANGEDBY")
            .or_else(|| lookup_row_field_fuzzy(row, "LOCALLASTCHANGEDBY"))
            .map(|v| v.to_abap_string().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.sy.uname.clone());
        let in_process_by = self.sy.uname.clone();
        let processed_by_me = in_process_by.eq_ignore_ascii_case(&self.sy.uname);

        serde_json::json!({
            "CreationDateTime": format_iso(&created_raw),
            "LastChangeDateTime": format_iso(&changed_raw),
            "CreatedByUser": created_by,
            "LastChangedByUser": changed_by,
            "InProcessByUser": in_process_by,
            "DraftIsProcessedByMe": processed_by_me,
        })
    }

    fn build_odata_entity_key_url(
        &self,
        entity_upper: &str,
        alias: &str,
        obj: &serde_json::Map<String, serde_json::Value>,
    ) -> Option<String> {
        let keys = self.program.resolve_entity_keys(entity_upper);
        let disp = self.program.resolve_field_display_names(entity_upper);
        let mut parts = Vec::new();
        for k in &keys {
            let disp_name = disp.get(k).cloned().unwrap_or_else(|| k.clone());
            let jv = obj.get(&disp_name).or_else(|| {
                obj.iter()
                    .find(|(ok, _)| normalize_ident(ok) == normalize_ident(k))
                    .map(|(_, v)| v)
            })?;
            let formatted = match jv {
                serde_json::Value::String(s) => format!("'{}'", s.replace('\'', "''")),
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::Bool(b) => b.to_string(),
                _ => format!("'{}'", jv),
            };
            parts.push(format!("{disp_name}={formatted}"));
        }
        if let Some(serde_json::Value::Bool(is_act)) = obj.get("IsActiveEntity") {
            parts.push(format!("IsActiveEntity={is_act}"));
        }
        if parts.is_empty() {
            return None;
        }
        Some(format!("{alias}({})", parts.join(",")))
    }

    fn extract_created_entity_url(
        &self,
        srv: &ServiceDefinition,
        method: &str,
        resolved_url: &str,
        resp: &HttpResponseData,
    ) -> Option<String> {
        if method != "POST" {
            return None;
        }
        if let Some((_, loc)) = resp.headers.iter().find(|(k, _)| {
            k.eq_ignore_ascii_case("location") || k.eq_ignore_ascii_case("odata-entityid")
        }) && !loc.trim().is_empty()
        {
            return Some(loc.trim().trim_start_matches('/').to_string());
        }
        let path_part = resolved_url
            .split('?')
            .next()
            .unwrap_or(resolved_url)
            .trim_matches('/');
        let entity_seg = path_part.rsplit('/').next().unwrap_or(path_part);
        let exposure = srv.exposures.iter().find(|e| {
            e.alias.eq_ignore_ascii_case(entity_seg)
                || e.entity_name.eq_ignore_ascii_case(entity_seg)
        })?;
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).ok()?;
        let obj = parsed.as_object()?;
        self.build_odata_entity_key_url(&exposure.entity_name, &exposure.alias, obj)
    }

    fn exec_odata_apply(
        &mut self,
        entity_upper: &str,
        alias: &str,
        apply_str: &str,
        entries: &mut Vec<(StructValue, bool, bool, bool)>,
        query: &HashMap<String, String>,
        key_mode: JsonKeyMode,
    ) -> Result<Option<HttpResponseData>, String> {
        let stages = split_top_level(apply_str, '/');
        let mut assoc_cache: HashMap<String, Vec<StructValue>> = HashMap::new();
        let mut aggregated_rows: Option<Vec<serde_json::Map<String, serde_json::Value>>> = None;
        let disp = self.program.resolve_field_display_names(entity_upper);
        let ui2 = key_mode.as_ui2_mode();

        for raw_stage in stages {
            let stage = raw_stage.trim();
            if stage.is_empty() {
                continue;
            }
            let open = stage
                .find('(')
                .ok_or_else(|| format!("Invalid $apply transformation `{stage}`"))?;
            if !stage.ends_with(')') {
                return Err(format!("Missing closing `)` in $apply `{stage}`"));
            }
            let kw = stage[..open].trim().to_ascii_lowercase();
            let inner = stage[open + 1..stage.len() - 1].trim();

            match kw.as_str() {
                "filter" => {
                    let fexpr = parse_odata_filter(inner)?;
                    if let Some(agg_rows) = &mut aggregated_rows {
                        agg_rows.retain(|m| eval_json_map_filter(&fexpr, m));
                    } else {
                        let mut kept = Vec::with_capacity(entries.len());
                        for e in std::mem::take(entries) {
                            if self.eval_odata_filter(
                                &fexpr,
                                entity_upper,
                                &e.0,
                                e.1,
                                &HashMap::new(),
                                &mut assoc_cache,
                            ) {
                                kept.push(e);
                            }
                        }
                        *entries = kept;
                    }
                }
                "aggregate" => {
                    let aggs = parse_odata_aggregate_items(inner)?;
                    let mut row_map = serde_json::Map::new();
                    compute_odata_aggregates(entries, &aggs, &mut row_map)?;
                    aggregated_rows = Some(vec![row_map]);
                }
                "groupby" => {
                    let args = split_top_level(inner, ',');
                    if args.is_empty() {
                        return Err("groupby(...) requires grouping properties".into());
                    }
                    let grp_arg = args[0].trim();
                    let grp_inner = grp_arg
                        .strip_prefix('(')
                        .and_then(|s| s.strip_suffix(')'))
                        .unwrap_or(grp_arg);
                    let group_fields: Vec<String> = split_top_level(grp_inner, ',')
                        .into_iter()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let mut aggs: Vec<ODataAggItem> = Vec::new();
                    if args.len() > 1 {
                        let rest = args[1..].join(",");
                        let rt = rest.trim();
                        if let Some(agg_open) = rt.find('(')
                            && rt[..agg_open].trim().eq_ignore_ascii_case("aggregate")
                            && rt.ends_with(')')
                        {
                            aggs = parse_odata_aggregate_items(&rt[agg_open + 1..rt.len() - 1])?;
                        } else {
                            return Err(format!("Unsupported groupby transformation `{rt}`"));
                        }
                    }

                    // Group entries preserving deterministic first-seen key order
                    type ODataRowEntry = (StructValue, bool, bool, bool);
                    let mut group_order: Vec<Vec<String>> = Vec::new();
                    let mut groups: HashMap<Vec<String>, Vec<ODataRowEntry>> = HashMap::new();
                    for entry in entries.iter() {
                        let key_vec: Vec<String> = group_fields
                            .iter()
                            .map(|gf| {
                                lookup_row_field_fuzzy(&entry.0, gf)
                                    .map(|v| v.to_abap_string().trim().to_string())
                                    .unwrap_or_default()
                            })
                            .collect();
                        if !groups.contains_key(&key_vec) {
                            group_order.push(key_vec.clone());
                        }
                        groups.entry(key_vec).or_default().push(entry.clone());
                    }

                    let mut out_rows = Vec::with_capacity(group_order.len());
                    for gkey in group_order {
                        let g_entries = &groups[&gkey];
                        let mut map = serde_json::Map::new();
                        if let Some((sample_row, _, _, _)) = g_entries.first() {
                            for gf in &group_fields {
                                let out_key = disp
                                    .get(&gf.to_ascii_uppercase())
                                    .cloned()
                                    .unwrap_or_else(|| gf.clone());
                                let jv = lookup_row_field_fuzzy(sample_row, gf)
                                    .map_or(serde_json::Value::Null, |v| {
                                        abap_to_json_value(v, ui2, false)
                                    });
                                map.insert(out_key, jv);
                            }
                        }
                        if !aggs.is_empty() {
                            compute_odata_aggregates(g_entries, &aggs, &mut map)?;
                        }
                        out_rows.push(map);
                    }
                    aggregated_rows = Some(out_rows);
                }
                "compute" => {
                    let cspecs = parse_odata_compute(inner)?;
                    if let Some(agg_rows) = &mut aggregated_rows {
                        for m in agg_rows.iter_mut() {
                            for (cexpr, calias) in &cspecs {
                                let val = eval_json_map_value_expr(cexpr, m);
                                m.insert(calias.clone(), val);
                            }
                        }
                    } else {
                        let mut out_rows = Vec::with_capacity(entries.len());
                        for (r, is_act, _, _) in entries.iter() {
                            let jv = serialize_odata_row(r, None, &disp, ui2);
                            if let serde_json::Value::Object(mut map) = jv {
                                for (cexpr, calias) in &cspecs {
                                    let computed = self
                                        .eval_odata_value_expr(
                                            cexpr,
                                            entity_upper,
                                            r,
                                            *is_act,
                                            &HashMap::new(),
                                            &mut assoc_cache,
                                        )
                                        .map_or(serde_json::Value::Null, |v| {
                                            abap_to_json_value(&v, ui2, false)
                                        });
                                    map.insert(calias.clone(), computed);
                                }
                                out_rows.push(map);
                            }
                        }
                        aggregated_rows = Some(out_rows);
                    }
                }
                other => {
                    return Err(format!("Unsupported $apply transformation `{other}`"));
                }
            }
        }

        let Some(mut rows) = aggregated_rows else {
            return Ok(None);
        };

        // Apply optional `$orderby`, `$skip`, `$top`, `$count` on aggregated rows
        if let Some(ob_str) = get_query_ci(query, "$orderby") {
            let specs: Vec<(String, bool)> = ob_str
                .split(',')
                .filter_map(|part| {
                    let mut it = part.split_whitespace();
                    let field = it.next()?.to_string();
                    let desc = it.next().is_some_and(|d| d.eq_ignore_ascii_case("desc"));
                    Some((field, desc))
                })
                .collect();
            if !specs.is_empty() {
                rows.sort_by(|a, b| {
                    for (field, desc) in &specs {
                        let va = json_map_get_ci(a, field);
                        let vb = json_map_get_ci(b, field);
                        let ord = cmp_json_values(va, vb);
                        if ord != Ordering::Equal {
                            return if *desc { ord.reverse() } else { ord };
                        }
                    }
                    Ordering::Equal
                });
            }
        }

        let total_count = rows.len();
        let skip = get_query_ci(query, "$skip")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let top = get_query_ci(query, "$top").and_then(|s| s.parse::<usize>().ok());
        let paged: Vec<serde_json::Value> = rows
            .into_iter()
            .skip(skip)
            .take(top.unwrap_or(usize::MAX))
            .map(serde_json::Value::Object)
            .collect();

        let mut payload = serde_json::Map::new();
        payload.insert(
            "@odata.context".into(),
            serde_json::Value::String(format!("$metadata#{alias}")),
        );
        if get_query_ci(query, "$count").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
            payload.insert("@odata.count".into(), serde_json::json!(total_count));
        }
        payload.insert("value".into(), serde_json::Value::Array(paged));
        Ok(Some(odata_json_response(
            200,
            serde_json::Value::Object(payload),
        )))
    }
}

#[derive(Debug, Clone)]
enum ODataAggMethod {
    Sum,
    Average,
    Min,
    Max,
    CountDistinct,
    CountAll,
}

#[derive(Debug, Clone)]
struct ODataAggItem {
    field: String,
    method: ODataAggMethod,
    alias: String,
}

fn has_prefer_token(headers: &HashMap<String, String>, target: &str) -> bool {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("prefer"))
        .any(|(_, v)| {
            v.split([',', ';'])
                .any(|tok| tok.trim().eq_ignore_ascii_case(target))
        })
}

fn rewrite_batch_content_id_url(url: &str, id_map: &HashMap<String, String>) -> String {
    let trimmed = url.trim();
    let without_slash = trimmed.strip_prefix('/').unwrap_or(trimmed);
    let Some(after_dollar) = without_slash.strip_prefix('$') else {
        return url.to_string();
    };
    let split_idx = after_dollar.find(['/', '?']).unwrap_or(after_dollar.len());
    let cid = &after_dollar[..split_idx];
    let rest = &after_dollar[split_idx..];
    if let Some(target_url) = id_map.get(cid) {
        format!("{target_url}{rest}")
    } else {
        url.to_string()
    }
}

fn split_top_level(input: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_quote = false;
    for ch in input.chars() {
        if ch == '\'' {
            in_quote = !in_quote;
            cur.push(ch);
            continue;
        }
        if !in_quote {
            match ch {
                '(' | '[' => depth += 1,
                ')' | ']' => depth = (depth - 1).max(0),
                c if c == sep && depth == 0 => {
                    out.push(cur.trim().to_string());
                    cur.clear();
                    continue;
                }
                _ => {}
            }
        }
        cur.push(ch);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn parse_odata_compute(input: &str) -> Result<Vec<(ODataValueExpr, String)>, String> {
    let mut specs = Vec::new();
    for item in split_top_level(input, ',') {
        let toks = tokenize_odata_filter(&item);
        let as_pos = toks
            .iter()
            .rposition(|t| t.eq_ignore_ascii_case("as"))
            .ok_or_else(|| format!("Expected `<expr> as <Alias>` in $compute: `{item}`"))?;
        if as_pos == 0 || as_pos + 1 >= toks.len() {
            return Err(format!("Invalid $compute expression `{item}`"));
        }
        let alias = toks[as_pos + 1].clone();
        let mut pos = 0usize;
        let expr = parse_value_expr(&toks[..as_pos], &mut pos)?;
        specs.push((expr, alias));
    }
    Ok(specs)
}

fn parse_odata_aggregate_items(input: &str) -> Result<Vec<ODataAggItem>, String> {
    let mut out = Vec::new();
    for item in split_top_level(input, ',') {
        let words: Vec<&str> = item.split_whitespace().collect();
        if words.len() == 3
            && words[0].eq_ignore_ascii_case("$count")
            && words[1].eq_ignore_ascii_case("as")
        {
            out.push(ODataAggItem {
                field: String::new(),
                method: ODataAggMethod::CountAll,
                alias: words[2].to_string(),
            });
            continue;
        }
        if words.len() == 5
            && words[1].eq_ignore_ascii_case("with")
            && words[3].eq_ignore_ascii_case("as")
        {
            let method = match words[2].to_ascii_lowercase().as_str() {
                "sum" => ODataAggMethod::Sum,
                "average" | "avg" => ODataAggMethod::Average,
                "min" => ODataAggMethod::Min,
                "max" => ODataAggMethod::Max,
                "countdistinct" => ODataAggMethod::CountDistinct,
                other => return Err(format!("Unsupported $apply aggregate method `{other}`")),
            };
            out.push(ODataAggItem {
                field: words[0].to_string(),
                method,
                alias: words[4].to_string(),
            });
            continue;
        }
        return Err(format!("Invalid $apply aggregate item `{item}`"));
    }
    Ok(out)
}

fn compute_odata_aggregates(
    entries: &[(StructValue, bool, bool, bool)],
    aggs: &[ODataAggItem],
    out: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<(), String> {
    for agg in aggs {
        let val = match agg.method {
            ODataAggMethod::CountAll => serde_json::json!(entries.len()),
            ODataAggMethod::CountDistinct => {
                let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
                for (r, _, _, _) in entries {
                    if let Some(fv) = lookup_row_field_fuzzy(r, &agg.field) {
                        seen.insert(fv.to_abap_string().trim().to_string());
                    }
                }
                serde_json::json!(seen.len())
            }
            ODataAggMethod::Sum => {
                let mut acc = 0.0f64;
                for (r, _, _, _) in entries {
                    if let Some(fv) = lookup_row_field_fuzzy(r, &agg.field)
                        && let Ok(n) = fv.to_f64()
                    {
                        acc += n;
                    }
                }
                json_number_clean(acc)
            }
            ODataAggMethod::Average => {
                let mut acc = 0.0f64;
                let mut cnt = 0usize;
                for (r, _, _, _) in entries {
                    if let Some(fv) = lookup_row_field_fuzzy(r, &agg.field)
                        && let Ok(n) = fv.to_f64()
                    {
                        acc += n;
                        cnt += 1;
                    }
                }
                if cnt == 0 {
                    serde_json::Value::Null
                } else {
                    json_number_clean(acc / (cnt as f64))
                }
            }
            ODataAggMethod::Min => {
                let mut best: Option<&AbapValue> = None;
                for (r, _, _, _) in entries {
                    if let Some(fv) = lookup_row_field_fuzzy(r, &agg.field)
                        && best.is_none_or(|b| fv.abap_cmp(b) == Ordering::Less)
                    {
                        best = Some(fv);
                    }
                }
                best.map_or(serde_json::Value::Null, |v| {
                    abap_to_json_value(v, "", false)
                })
            }
            ODataAggMethod::Max => {
                let mut best: Option<&AbapValue> = None;
                for (r, _, _, _) in entries {
                    if let Some(fv) = lookup_row_field_fuzzy(r, &agg.field)
                        && best.is_none_or(|b| fv.abap_cmp(b) == Ordering::Greater)
                    {
                        best = Some(fv);
                    }
                }
                best.map_or(serde_json::Value::Null, |v| {
                    abap_to_json_value(v, "", false)
                })
            }
        };
        out.insert(agg.alias.clone(), val);
    }
    Ok(())
}

fn json_number_clean(n: f64) -> serde_json::Value {
    let rounded = (n * 1_000_000.0).round() / 1_000_000.0;
    if (rounded.fract()).abs() < 1e-9 && rounded.abs() < (i64::MAX as f64) {
        serde_json::json!(rounded as i64)
    } else {
        serde_json::json!(rounded)
    }
}

fn json_map_get_ci<'a>(
    m: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a serde_json::Value> {
    m.get(key).or_else(|| {
        let norm = normalize_ident(key);
        m.iter()
            .find(|(k, _)| normalize_ident(k) == norm)
            .map(|(_, v)| v)
    })
}

fn cmp_json_values(a: Option<&serde_json::Value>, b: Option<&serde_json::Value>) -> Ordering {
    match (a, b) {
        (Some(serde_json::Value::Number(x)), Some(serde_json::Value::Number(y))) => x
            .as_f64()
            .unwrap_or(0.0)
            .partial_cmp(&y.as_f64().unwrap_or(0.0))
            .unwrap_or(Ordering::Equal),
        (Some(serde_json::Value::String(x)), Some(serde_json::Value::String(y))) => x.cmp(y),
        (Some(serde_json::Value::Bool(x)), Some(serde_json::Value::Bool(y))) => x.cmp(y),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        _ => Ordering::Equal,
    }
}

fn eval_json_map_value_expr(
    expr: &ODataValueExpr,
    m: &serde_json::Map<String, serde_json::Value>,
) -> serde_json::Value {
    match expr {
        ODataValueExpr::Literal(v) => abap_to_json_value(v, "", false),
        ODataValueExpr::Field(p) => json_map_get_ci(m, p)
            .cloned()
            .unwrap_or(serde_json::Value::Null),
        ODataValueExpr::Arith { op, lhs, rhs } => {
            let lv = eval_json_map_value_expr(lhs, m).as_f64().unwrap_or(0.0);
            let rv = eval_json_map_value_expr(rhs, m).as_f64().unwrap_or(0.0);
            let res = match op {
                ODataArithOp::Add => lv + rv,
                ODataArithOp::Sub => lv - rv,
                ODataArithOp::Mul => lv * rv,
                ODataArithOp::Div => {
                    if rv == 0.0 {
                        0.0
                    } else {
                        lv / rv
                    }
                }
                ODataArithOp::Mod => {
                    if rv == 0.0 {
                        0.0
                    } else {
                        lv % rv
                    }
                }
            };
            json_number_clean(res)
        }
        _ => serde_json::Value::Null,
    }
}

fn eval_json_map_filter(
    filter: &ODataFilter,
    m: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    match filter {
        ODataFilter::And(a, b) => eval_json_map_filter(a, m) && eval_json_map_filter(b, m),
        ODataFilter::Or(a, b) => eval_json_map_filter(a, m) || eval_json_map_filter(b, m),
        ODataFilter::Not(inner) => !eval_json_map_filter(inner, m),
        ODataFilter::Compare { lhs, op, rhs } => {
            let lv = eval_json_map_value_expr(lhs, m);
            let rv = eval_json_map_value_expr(rhs, m);
            let ord = cmp_json_values(Some(&lv), Some(&rv));
            match op {
                DclCompareOp::Eq => ord == Ordering::Equal,
                DclCompareOp::Ne => ord != Ordering::Equal,
                DclCompareOp::Lt => ord == Ordering::Less,
                DclCompareOp::Le => matches!(ord, Ordering::Less | Ordering::Equal),
                DclCompareOp::Gt => ord == Ordering::Greater,
                DclCompareOp::Ge => matches!(ord, Ordering::Greater | Ordering::Equal),
                DclCompareOp::Like => false,
            }
        }
        _ => true,
    }
}

fn write_multipart_http_part_with_cid(
    out: &mut String,
    boundary: &str,
    content_id: Option<&str>,
    resp: &HttpResponseData,
) {
    let _ = write!(
        out,
        "--{boundary}\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n"
    );
    if let Some(cid) = content_id {
        let _ = write!(out, "Content-ID: {cid}\r\n");
    }
    let _ = write!(out, "\r\nHTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    for (k, v) in &resp.headers {
        let _ = write!(out, "{k}: {v}\r\n");
    }
    let _ = write!(
        out,
        "Content-Length: {}\r\n\r\n{}\r\n",
        resp.body.len(),
        resp.body
    );
}

fn extract_multipart_boundary(content_type: &str, body: &str) -> Option<String> {
    for part in content_type.split(';') {
        let t = part.trim();
        if let Some(rest) = t
            .strip_prefix("boundary=")
            .or_else(|| t.strip_prefix("BOUNDARY="))
        {
            let clean = rest.trim().trim_matches('"');
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    for line in body.lines() {
        let t = line.trim();
        if let Some(b) = t.strip_prefix("--")
            && !b.is_empty()
            && !b.ends_with("--")
        {
            return Some(b.to_string());
        }
    }
    None
}

fn split_multipart_parts<'a>(body: &'a str, boundary: &str) -> Vec<&'a str> {
    let delim = format!("--{boundary}");
    let mut parts = Vec::new();
    for seg in body.split(&delim).skip(1) {
        if seg.trim_start().starts_with("--") {
            break;
        }
        parts.push(seg);
    }
    parts
}

fn split_http_headers_and_body(raw: &str) -> (HashMap<String, String>, &str) {
    let (hdr_block, body) = if let Some((h, b)) = raw.split_once("\r\n\r\n") {
        (h, b)
    } else if let Some((h, b)) = raw.split_once("\n\n") {
        (h, b)
    } else {
        (raw, "")
    };
    let mut headers = HashMap::new();
    for line in hdr_block.lines() {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    (headers, body)
}

fn parse_embedded_http(raw: &str) -> Option<(String, String, HashMap<String, String>, String)> {
    let trimmed = raw.trim_start_matches(['\r', '\n']);
    let mut lines = trimmed.lines();
    let req_line = lines.next()?.trim();
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_ascii_uppercase();
    let url = parts.next()?.to_string();

    let after_first_line = trimmed.find('\n').map_or("", |idx| &trimmed[idx + 1..]);
    let (headers, body) =
        if after_first_line.starts_with('\r') || after_first_line.starts_with('\n') {
            (HashMap::new(), after_first_line.trim())
        } else {
            let (h, b) = split_http_headers_and_body(after_first_line);
            (h, b.trim())
        };
    Some((method, url, headers, body.to_string()))
}

fn batch_url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RuntimeContext, VmConfig, compile_workspace};
    use abap_cloud_hir::{SourceFileInput, lower_workspace};

    fn compile_files(files: Vec<(&str, &str)>) -> CompiledProgram {
        let inputs: Vec<SourceFileInput> = files
            .into_iter()
            .map(|(name, content)| SourceFileInput {
                name: name.into(),
                content: content.into(),
            })
            .collect();
        let ws = lower_workspace(&inputs);
        assert!(
            !ws.has_errors(),
            "unexpected HIR errors: {:?}",
            ws.diagnostics
        );
        compile_workspace(&ws)
    }

    fn odata_req(method: &str, path: &str) -> HttpRequestData {
        HttpRequestData {
            method: method.into(),
            path: path.into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            body: String::new(),
        }
    }

    fn parse_json(body: &str) -> serde_json::Value {
        serde_json::from_str(body).unwrap_or_else(|e| panic!("invalid JSON `{body}`: {e}"))
    }

    #[test]
    fn t1_odata_v4_deep_insert_multi_level_and_single_nested_object() {
        let tbl_ord = r#"
define table zdeep_ord {
  key order_id : abap.char(10) not null;
  customer     : abap.char(40);
}
"#;
        let tbl_itm = r#"
define table zdeep_itm {
  key order_id : abap.char(10) not null;
  key item_id  : abap.char(10) not null;
  product      : abap.char(40);
}
"#;
        let tbl_not = r#"
define table zdeep_not {
  key order_id : abap.char(10) not null;
  key item_id  : abap.char(10) not null;
  key note_id  : abap.char(10) not null;
  note_text    : abap.char(60);
}
"#;
        let cds_ord = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_DEEP_ORD
  as select from zdeep_ord
  composition [0..*] of ZI_DEEP_ITM as _Items
{
  key order_id as OrderId,
      customer as Customer,
      _Items
}
"#;
        let cds_itm = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_DEEP_ITM
  as select from zdeep_itm
  association to parent ZI_DEEP_ORD as _Order on $projection.OrderId = _Order.OrderId
  composition [0..*] of ZI_DEEP_NOT as _Notes
{
  key order_id as OrderId,
  key item_id  as ItemId,
      product  as Product,
      _Order,
      _Notes
}
"#;
        let cds_not = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_DEEP_NOT
  as select from zdeep_not
  association to parent ZI_DEEP_ITM as _Item
    on  $projection.OrderId = _Item.OrderId
    and $projection.ItemId  = _Item.ItemId
{
  key order_id  as OrderId,
  key item_id   as ItemId,
  key note_id   as NoteId,
      note_text as NoteText,
      _Item
}
"#;
        let bdef = r#"
managed implementation in class zbp_deep_ord unique;
strict ( 2 );

define behavior for ZI_DEEP_ORD alias Order
persistent table zdeep_ord
lock master
authorization master ( global )
{
  create;
  update;
  delete;
  field ( numbering : managed, readonly ) OrderId;
  association _Items { create; }
  mapping for zdeep_ord {
    OrderId = order_id;
    Customer = customer;
  }
}

define behavior for ZI_DEEP_ITM alias Item
persistent table zdeep_itm
lock dependent by _Order
authorization dependent by _Order
{
  update;
  delete;
  field ( readonly ) OrderId;
  field ( numbering : managed, readonly ) ItemId;
  association _Order;
  association _Notes { create; }
  mapping for zdeep_itm {
    OrderId = order_id;
    ItemId = item_id;
    Product = product;
  }
}

define behavior for ZI_DEEP_NOT alias Note
persistent table zdeep_not
lock dependent by _Item
authorization dependent by _Item
{
  update;
  delete;
  field ( readonly ) OrderId, ItemId;
  field ( numbering : managed, readonly ) NoteId;
  association _Item;
  mapping for zdeep_not {
    OrderId = order_id;
    ItemId = item_id;
    NoteId = note_id;
    NoteText = note_text;
  }
}
"#;
        let srvd = r#"
define service ZUI_DEEP_O4 {
  expose ZI_DEEP_ORD as Orders;
  expose ZI_DEEP_ITM as Items;
  expose ZI_DEEP_NOT as Notes;
}
"#;

        let prog = compile_files(vec![
            ("zdeep_ord.tabl.acds", tbl_ord),
            ("zdeep_itm.tabl.acds", tbl_itm),
            ("zdeep_not.tabl.acds", tbl_not),
            ("zi_deep_ord.ddls.asddls", cds_ord),
            ("zi_deep_itm.ddls.asddls", cds_itm),
            ("zi_deep_not.ddls.asddls", cds_not),
            ("zi_deep_ord.bdef.asbdef", bdef),
            ("zui_deep_o4.srvd.assrvd", srvd),
        ]);
        let mut vm = Vm::new(&prog, VmConfig::default());

        // 1. Multi-level deep insert (Order -> _Items array -> _Notes array)
        let mut req = odata_req("POST", "/odata/v4/ZUI_DEEP_O4/Orders");
        req.body = serde_json::json!({
            "customer": "Acme Corp",
            "_Items": [
                {
                    "product": "Laptop",
                    "_Notes": [
                        { "noteText": "Handle with care" },
                        { "noteText": "Priority shipping" }
                    ]
                },
                {
                    "product": "Docking Station"
                }
            ]
        })
        .to_string();

        let res = vm.handle_odata_request(None, &req, JsonKeyMode::CamelCase);
        assert_eq!(res.response.status, 201, "body={}", res.response.body);
        assert!(res.response.headers.contains_key("ETag"));
        let jv = parse_json(&res.response.body);
        assert_eq!(jv["customer"], "Acme Corp");
        assert!(jv["@odata.etag"].as_str().unwrap().starts_with("W/\""));
        let items = jv["_Items"].as_array().expect("embedded _Items array");
        assert_eq!(items.len(), 2, "jv={jv}");
        assert_eq!(items[0]["product"], "Laptop");
        let notes = items[0]["_Notes"]
            .as_array()
            .expect("embedded grandchild _Notes array");
        assert_eq!(notes.len(), 2, "items={items:?}");
        assert_eq!(notes[0]["noteText"], "Handle with care");
        assert_eq!(notes[1]["noteText"], "Priority shipping");
        assert_eq!(items[1]["product"], "Docking Station");

        // Verify all 3 levels persisted in DB tables!
        assert_eq!(vm.db.get_table("ZDEEP_ORD").unwrap().rows.len(), 1);
        assert_eq!(vm.db.get_table("ZDEEP_ITM").unwrap().rows.len(), 2);
        assert_eq!(vm.db.get_table("ZDEEP_NOT").unwrap().rows.len(), 2);

        // 2. Single nested object deep insert (`_Items: { ... }`)
        let mut req2 = odata_req("POST", "/odata/v4/ZUI_DEEP_O4/Orders");
        req2.body = serde_json::json!({
            "customer": "Beta LLC",
            "_Items": { "product": "Monitor" }
        })
        .to_string();
        let res2 = vm.handle_odata_request(None, &req2, JsonKeyMode::CamelCase);
        assert_eq!(res2.response.status, 201, "body={}", res2.response.body);
        let jv2 = parse_json(&res2.response.body);
        assert!(jv2["_Items"].is_object(), "single nested object: {jv2}");
        assert_eq!(jv2["_Items"]["product"], "Monitor");
        assert_eq!(vm.db.get_table("ZDEEP_ORD").unwrap().rows.len(), 2);
        assert_eq!(vm.db.get_table("ZDEEP_ITM").unwrap().rows.len(), 3);
    }

    #[test]
    fn t2_odata_v4_search_terms_phrases_boolean_parens_and_default_search_elements() {
        let tbl = r#"
define table zsrch_doc {
  key doc_id  : abap.char(10) not null;
  title       : abap.char(60);
  city        : abap.char(40);
  secret_note : abap.char(60);
}
"#;
        let cds_annot = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
@Search.searchable: true
define view entity ZI_SRCH_ANNOT as select from zsrch_doc {
  key doc_id      as DocId,
      @Search.defaultSearchElement: true
      title       as Title,
      @Search.defaultSearchElement: true
      city        as City,
      secret_note as SecretNote
}
"#;
        let cds_plain = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_SRCH_PLAIN as select from zsrch_doc {
  key doc_id      as DocId,
      title       as Title,
      city        as City,
      secret_note as SecretNote
}
"#;
        let srvd = r#"
define service ZUI_SRCH_O4 {
  expose ZI_SRCH_ANNOT as AnnotDocs;
  expose ZI_SRCH_PLAIN as PlainDocs;
}
"#;
        let prog = compile_files(vec![
            ("zsrch_doc.tabl.acds", tbl),
            ("zi_srch_annot.ddls.asddls", cds_annot),
            ("zi_srch_plain.ddls.asddls", cds_plain),
            ("zui_srch_o4.srvd.assrvd", srvd),
        ]);
        let mut vm = Vm::new(&prog, VmConfig::default());
        vm.load_table_rows(&HashMap::from([(
            "ZSRCH_DOC".into(),
            vec![
                serde_json::json!({ "doc_id": "D1", "title": "Annual Summit", "city": "New York City", "secret_note": "alpha" }),
                serde_json::json!({ "doc_id": "D2", "title": "New Tech Expo", "city": "Yorkshire", "secret_note": "beta" }),
                serde_json::json!({ "doc_id": "D3", "title": "Autumn Conference", "city": "Berlin", "secret_note": "confidential_only" }),
                serde_json::json!({ "doc_id": "D4", "title": "Cancelled Summit", "city": "Paris", "secret_note": "gamma" }),
            ],
        )]));

        let search = |vm: &mut Vm<'_>, path: &str, expr: &str| -> (u16, Vec<String>) {
            let mut req = odata_req("GET", path);
            req.query.insert("$search".into(), expr.into());
            let r = vm.handle_odata_request(None, &req, JsonKeyMode::CamelCase);
            if r.response.status != 200 {
                return (r.response.status, Vec::new());
            }
            let jv = parse_json(&r.response.body);
            let ids = jv["value"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x["docId"].as_str().unwrap().trim().to_string())
                .collect();
            (200, ids)
        };

        // Case-insensitive term
        assert_eq!(
            search(&mut vm, "/odata/v4/ZUI_SRCH_O4/AnnotDocs", "berlin"),
            (200, vec!["D3".into()])
        );
        // Quoted phrase matches D1 ("New York City") and NOT D2 ("New" in title + "York" in city!)
        assert_eq!(
            search(&mut vm, "/odata/v4/ZUI_SRCH_O4/AnnotDocs", r#""new york""#),
            (200, vec!["D1".into()])
        );
        // Parentheses + OR + AND + NOT
        assert_eq!(
            search(
                &mut vm,
                "/odata/v4/ZUI_SRCH_O4/AnnotDocs",
                "(Berlin OR Paris) AND NOT Cancelled"
            ),
            (200, vec!["D3".into()])
        );
        // Implicit AND between adjacent terms
        assert_eq!(
            search(&mut vm, "/odata/v4/ZUI_SRCH_O4/AnnotDocs", "summit paris"),
            (200, vec!["D4".into()])
        );
        // @Search.defaultSearchElement excludes SecretNote on AnnotDocs...
        assert_eq!(
            search(
                &mut vm,
                "/odata/v4/ZUI_SRCH_O4/AnnotDocs",
                "confidential_only"
            ),
            (200, Vec::<String>::new())
        );
        // ...while PlainDocs falls back to all string/char fields and finds SecretNote!
        assert_eq!(
            search(
                &mut vm,
                "/odata/v4/ZUI_SRCH_O4/PlainDocs",
                "confidential_only"
            ),
            (200, vec!["D3".into()])
        );
        // Malformed $search returns 400
        let (st, _) = search(&mut vm, "/odata/v4/ZUI_SRCH_O4/AnnotDocs", r#""unclosed"#);
        assert_eq!(st, 400);
    }

    #[test]
    fn t3_odata_v4_etag_if_match_and_if_none_match_concurrency() {
        let tbl = r#"
define table zetg_item {
  key item_id     : abap.char(10) not null;
  title           : abap.char(40);
  last_changed_at : abap.char(20);
}
"#;
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_ETG_ITEM as select from zetg_item {
  key item_id         as ItemId,
      title           as Title,
      last_changed_at as LastChangedAt
}
"#;
        let bdef = r#"
managed implementation in class zbp_etg_item unique;
strict ( 2 );
define behavior for ZI_ETG_ITEM alias Item
persistent table zetg_item
lock master
authorization master ( global )
{
  create;
  update;
  delete;
  action bump result [1] $self;
  mapping for zetg_item {
    ItemId = item_id;
    Title = title;
    LastChangedAt = last_changed_at;
  }
}
"#;
        let bp = r#"
CLASS zbp_etg_item DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_etg_item.
ENDCLASS.
CLASS zbp_etg_item IMPLEMENTATION.
ENDCLASS.
CLASS lhc_item DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS bump FOR MODIFY IMPORTING keys FOR ACTION item~bump RESULT result.
ENDCLASS.
CLASS lhc_item IMPLEMENTATION.
  METHOD bump.
    MODIFY ENTITIES OF zi_etg_item IN LOCAL MODE
      ENTITY item UPDATE FIELDS ( title )
      WITH VALUE #( FOR k IN keys ( %tky = k-%tky title = 'Bumped' ) ).
  ENDMETHOD.
ENDCLASS.
"#;
        let srvd = r#"
define service ZUI_ETG_O4 {
  expose ZI_ETG_ITEM as Items;
}
"#;
        let prog = compile_files(vec![
            ("zetg_item.tabl.acds", tbl),
            ("zi_etg_item.ddls.asddls", cds),
            ("zi_etg_item.bdef.asbdef", bdef),
            ("zbp_etg_item.clas.abap", bp),
            ("zui_etg_o4.srvd.assrvd", srvd),
        ]);
        let mut vm = Vm::new(&prog, VmConfig::default());

        // 1. POST returns 201 with ETag header + @odata.etag containing timestamp
        let mut post_req = odata_req("POST", "/odata/v4/ZUI_ETG_O4/Items");
        post_req.body = serde_json::json!({
            "itemId": "I1",
            "title": "Initial",
            "lastChangedAt": "20261231100000"
        })
        .to_string();
        let post_res = vm.handle_odata_request(None, &post_req, JsonKeyMode::CamelCase);
        assert_eq!(post_res.response.status, 201, "{}", post_res.response.body);
        let etag1 = post_res.response.headers.get("ETag").unwrap().clone();
        assert!(etag1.starts_with("W/\"20261231100000-"), "etag1={etag1}");
        let post_jv = parse_json(&post_res.response.body);
        assert_eq!(post_jv["@odata.etag"], etag1);

        // 2. Single GET returns matching ETag; If-None-Match returns 304 Not Modified!
        let get_res = vm.handle_odata_request(
            None,
            &odata_req("GET", "/odata/v4/ZUI_ETG_O4/Items('I1')"),
            JsonKeyMode::CamelCase,
        );
        assert_eq!(get_res.response.status, 200);
        assert_eq!(get_res.response.headers.get("ETag"), Some(&etag1));

        let mut inm_req = odata_req("GET", "/odata/v4/ZUI_ETG_O4/Items('I1')");
        inm_req
            .headers
            .insert("If-None-Match".into(), etag1.clone());
        let inm_res = vm.handle_odata_request(None, &inm_req, JsonKeyMode::CamelCase);
        assert_eq!(inm_res.response.status, 304);
        assert!(inm_res.response.body.is_empty());
        assert_eq!(inm_res.response.headers.get("ETag"), Some(&etag1));

        // 3. PATCH with stale If-Match -> 412 Precondition Failed!
        let mut stale_patch = odata_req("PATCH", "/odata/v4/ZUI_ETG_O4/Items('I1')");
        stale_patch
            .headers
            .insert("If-Match".into(), r#"W/"stale""#.into());
        stale_patch.body = r#"{"title":"ShouldFail"}"#.into();
        let stale_res = vm.handle_odata_request(None, &stale_patch, JsonKeyMode::CamelCase);
        assert_eq!(
            stale_res.response.status, 412,
            "{}",
            stale_res.response.body
        );
        let stale_jv = parse_json(&stale_res.response.body);
        assert_eq!(stale_jv["error"]["code"], "ODATA_PRECONDITION_FAILED");

        // 4. PATCH with valid If-Match -> 200 OK + rotated ETag!
        let mut ok_patch = odata_req("PATCH", "/odata/v4/ZUI_ETG_O4/Items('I1')");
        ok_patch.headers.insert("If-Match".into(), etag1.clone());
        ok_patch.body = r#"{"title":"Updated"}"#.into();
        let ok_res = vm.handle_odata_request(None, &ok_patch, JsonKeyMode::CamelCase);
        assert_eq!(ok_res.response.status, 200, "{}", ok_res.response.body);
        let etag2 = ok_res.response.headers.get("ETag").unwrap().clone();
        assert_ne!(etag1, etag2);

        // 5. Bound action with stale etag1 -> 412; with If-Match: * -> 200!
        let mut stale_act = odata_req("POST", "/odata/v4/ZUI_ETG_O4/Items('I1')/bump");
        stale_act.headers.insert("If-Match".into(), etag1.clone());
        let stale_act_res = vm.handle_odata_request(None, &stale_act, JsonKeyMode::CamelCase);
        assert_eq!(stale_act_res.response.status, 412);

        let mut wild_act = odata_req("POST", "/odata/v4/ZUI_ETG_O4/Items('I1')/bump");
        wild_act.headers.insert("If-Match".into(), "*".into());
        let wild_act_res = vm.handle_odata_request(None, &wild_act, JsonKeyMode::CamelCase);
        assert_eq!(
            wild_act_res.response.status, 200,
            "{}",
            wild_act_res.response.body
        );
        let etag3 = wild_act_res.response.headers.get("ETag").unwrap().clone();

        // 6. DELETE with stale ETag -> 412; with matching etag3 -> 204!
        let mut stale_del = odata_req("DELETE", "/odata/v4/ZUI_ETG_O4/Items('I1')");
        stale_del.headers.insert("If-Match".into(), etag1);
        assert_eq!(
            vm.handle_odata_request(None, &stale_del, JsonKeyMode::CamelCase)
                .response
                .status,
            412
        );

        let mut ok_del = odata_req("DELETE", "/odata/v4/ZUI_ETG_O4/Items('I1')");
        ok_del.headers.insert("If-Match".into(), etag3);
        assert_eq!(
            vm.handle_odata_request(None, &ok_del, JsonKeyMode::CamelCase)
                .response
                .status,
            204
        );
    }

    #[test]
    fn t4_odata_v4_sap_messages_header_on_2xx_rap_operations() {
        let tbl = r#"
define table zmsg_ord {
  key ord_id : abap.char(10) not null;
  price      : abap.int4;
}
"#;
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_MSG_ORD as select from zmsg_ord {
  key ord_id as OrdId,
      price  as Price
}
"#;
        let bdef = r#"
managed implementation in class zbp_msg_ord unique;
strict ( 2 );
define behavior for ZI_MSG_ORD alias Ord
persistent table zmsg_ord
lock master
authorization master ( global )
{
  create;
  update;
  delete;
  determination warnHighPrice on modify { create; }
  action notifyInfo result [1] $self;
  mapping for zmsg_ord {
    OrdId = ord_id;
    Price = price;
  }
}
"#;
        let bp = r#"
CLASS zbp_msg_ord DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_msg_ord.
ENDCLASS.
CLASS zbp_msg_ord IMPLEMENTATION.
ENDCLASS.
CLASS lhc_ord DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS warnhighprice FOR DETERMINE ON MODIFY IMPORTING keys FOR ord~warnhighprice.
    METHODS notifyinfo FOR MODIFY IMPORTING keys FOR ACTION ord~notifyinfo RESULT result.
ENDCLASS.
CLASS lhc_ord IMPLEMENTATION.
  METHOD warnhighprice.
    LOOP AT keys INTO DATA(ls_k).
      APPEND VALUE #(
        %tky        = ls_k-%tky
        %state_area = 'PRICE_WARN'
        %msg        = new_message_with_text(
                        severity = if_abap_behv_message=>severity-warning
                        text     = 'Price exceeds normal threshold' )
        %element-price = if_abap_behv=>mk-on
      ) TO reported-ord.
    ENDLOOP.
  ENDMETHOD.
  METHOD notifyinfo.
    LOOP AT keys INTO DATA(ls_k).
      APPEND VALUE #(
        %tky        = ls_k-%tky
        %state_area = 'INFO_NOTICE'
        %msg        = new_message_with_text(
                        severity = if_abap_behv_message=>severity-information
                        text     = 'INFO: Notification sent' )
      ) TO reported-ord.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#;
        let srvd = r#"
define service ZUI_MSG_O4 {
  expose ZI_MSG_ORD as Orders;
}
"#;
        let prog = compile_files(vec![
            ("zmsg_ord.tabl.acds", tbl),
            ("zi_msg_ord.ddls.asddls", cds),
            ("zi_msg_ord.bdef.asbdef", bdef),
            ("zbp_msg_ord.clas.abap", bp),
            ("zui_msg_o4.srvd.assrvd", srvd),
        ]);
        let mut vm = Vm::new(&prog, VmConfig::default());

        // 1. POST triggers determination warning -> 201 + sap-messages header
        let mut post = odata_req("POST", "/odata/v4/ZUI_MSG_O4/Orders");
        post.body = r#"{"ordId":"O1","price":9999}"#.into();
        let post_res = vm.handle_odata_request(None, &post, JsonKeyMode::CamelCase);
        assert_eq!(post_res.response.status, 201, "{}", post_res.response.body);
        let sap_hdr = post_res
            .response
            .headers
            .get("sap-messages")
            .expect("sap-messages header present on 201");
        let msgs = parse_json(sap_hdr);
        let arr = msgs.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["code"], "PRICE_WARN");
        assert_eq!(arr[0]["message"], "Price exceeds normal threshold");
        assert_eq!(arr[0]["numericSeverity"], 3);
        assert_eq!(arr[0]["target"], "price");
        assert_eq!(arr[0]["transition"], true);

        // 2. Bound action reports info -> 200 + sap-messages header with numericSeverity 2
        let act_res = vm.handle_odata_request(
            None,
            &odata_req("POST", "/odata/v4/ZUI_MSG_O4/Orders('O1')/notifyInfo"),
            JsonKeyMode::CamelCase,
        );
        assert_eq!(act_res.response.status, 200, "{}", act_res.response.body);
        let act_msgs = parse_json(
            act_res
                .response
                .headers
                .get("sap-messages")
                .expect("sap-messages header on 200 action"),
        );
        assert_eq!(act_msgs[0]["code"], "INFO_NOTICE");
        assert_eq!(act_msgs[0]["numericSeverity"], 2);
        assert_eq!(act_msgs[0]["transition"], true);
    }

    #[test]
    fn t5_odata_v4_draft_resume_metadata_and_static_unbound_actions_and_functions() {
        let tbl = r#"
define table zops_ord {
  key ord_id : abap.char(10) not null;
  amount     : abap.int4;
  status     : abap.char(1);
}
"#;
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_OPS_ORD as select from zops_ord {
  key ord_id as OrdId,
      amount as Amount,
      status as Status
}
"#;
        let bdef = r#"
managed implementation in class zbp_ops_ord unique;
strict ( 2 );
with draft;

define behavior for ZI_OPS_ORD alias Ord
persistent table zops_ord
draft table zops_dord
lock master total etag OrdId
authorization master ( global )
{
  create;
  update;
  delete;
  draft action Edit;
  draft action Activate optimized;
  draft action Discard;
  draft action Resume;
  draft determine action Prepare;
  static action markAllOpen;
  mapping for zops_ord {
    OrdId = ord_id;
    Amount = amount;
    Status = status;
  }
}
"#;
        let bp = r#"
CLASS zbp_ops_ord DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_ops_ord.
ENDCLASS.
CLASS zbp_ops_ord IMPLEMENTATION.
ENDCLASS.
CLASS lhc_ord DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS markallopen FOR MODIFY IMPORTING keys FOR ACTION ord~markallopen.
ENDCLASS.
CLASS lhc_ord IMPLEMENTATION.
  METHOD markallopen.
    UPDATE zops_ord SET status = 'O'.
  ENDMETHOD.
ENDCLASS.
"#;
        let ops_cls = r#"
CLASS zcl_odata_ops DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS reset_counter
      IMPORTING iv_seed TYPE i
      RETURNING VALUE(rv_val) TYPE i.
    CLASS-METHODS calc_tax
      IMPORTING iv_ord_id TYPE string iv_rate TYPE i
      RETURNING VALUE(rv_tax) TYPE i.
    CLASS-METHODS get_summary
      IMPORTING iv_status TYPE string
      RETURNING VALUE(rv_cnt) TYPE i.
    CLASS-METHODS ping_service
      IMPORTING iv_msg TYPE string
      RETURNING VALUE(rv_out) TYPE string.
ENDCLASS.
CLASS zcl_odata_ops IMPLEMENTATION.
  METHOD reset_counter.
    rv_val = iv_seed * 2.
  ENDMETHOD.
  METHOD calc_tax.
    SELECT SINGLE amount FROM zops_ord WHERE ord_id = @iv_ord_id INTO @DATA(lv_amt).
    rv_tax = lv_amt * iv_rate / 100.
  ENDMETHOD.
  METHOD get_summary.
    SELECT ord_id FROM zops_ord WHERE status = @iv_status INTO TABLE @DATA(lt_rows).
    rv_cnt = lines( lt_rows ).
  ENDMETHOD.
  METHOD ping_service.
    rv_out = |PONG:{ iv_msg }|.
  ENDMETHOD.
ENDCLASS.
"#;
        let srvd = r#"
define service ZUI_OPS_O4 {
  expose ZI_OPS_ORD as Orders;
}
"#;
        let prog = compile_files(vec![
            ("zops_ord.tabl.acds", tbl),
            ("zi_ops_ord.ddls.asddls", cds),
            ("zi_ops_ord.bdef.asbdef", bdef),
            ("zbp_ops_ord.clas.abap", bp),
            ("zcl_odata_ops.clas.abap", ops_cls),
            ("zui_ops_o4.srvd.assrvd", srvd),
        ]);
        let mut vm = Vm::new(&prog, VmConfig::default());
        vm.load_table_rows(&HashMap::from([(
            "ZOPS_ORD".into(),
            vec![
                serde_json::json!({ "ord_id": "O1", "amount": 200, "status": "N" }),
                serde_json::json!({ "ord_id": "O2", "amount": 500, "status": "N" }),
            ],
        )]));

        // 1. $metadata emits draftResume action + ResumeAction in DraftRoot
        let meta = vm.handle_odata_request(
            None,
            &odata_req("GET", "/odata/v4/ZUI_OPS_O4/$metadata"),
            JsonKeyMode::CamelCase,
        );
        assert_eq!(meta.response.status, 200);
        for needle in [
            r#"<Action Name="draftEdit" IsBound="true">"#,
            r#"<Action Name="draftPrepare" IsBound="true">"#,
            r#"<Action Name="draftActivate" IsBound="true">"#,
            r#"<Action Name="draftDiscard" IsBound="true">"#,
            r#"<Action Name="draftResume" IsBound="true">"#,
            r#"Property="ResumeAction" String="com.sap.gateway.srvd.ZUI_OPS_O4.draftResume""#,
        ] {
            assert!(
                meta.response.body.contains(needle),
                "missing `{needle}` in $metadata:\n{}",
                meta.response.body
            );
        }

        // 2. Collection-bound / static RAP action (`POST /Orders/com.sap.gateway.srvd.ZUI_OPS_O4.markAllOpen`)
        let static_act = vm.handle_odata_request(
            None,
            &odata_req(
                "POST",
                "/odata/v4/ZUI_OPS_O4/Orders/com.sap.gateway.srvd.ZUI_OPS_O4.markAllOpen",
            ),
            JsonKeyMode::CamelCase,
        );
        assert_eq!(
            static_act.response.status, 200,
            "{}",
            static_act.response.body
        );
        assert!(
            vm.db.get_table("ZOPS_ORD").unwrap().rows.iter().all(|r| r
                .get("STATUS")
                .unwrap()
                .to_abap_string()
                .trim()
                == "O")
        );

        // 3. Unbound POST action (`POST /reset_counter`)
        let mut unbound_act = odata_req("POST", "/odata/v4/ZUI_OPS_O4/reset_counter");
        unbound_act.body = r#"{"seed":21}"#.into();
        let ub_res = vm.handle_odata_request(None, &unbound_act, JsonKeyMode::CamelCase);
        assert_eq!(ub_res.response.status, 200, "{}", ub_res.response.body);
        assert_eq!(parse_json(&ub_res.response.body)["value"], 42);

        // 4. Instance-bound GET function (`GET /Orders('O1')/Ns.calc_tax(rate=15)`)
        let bound_fn = vm.handle_odata_request(
            None,
            &odata_req(
                "GET",
                "/odata/v4/ZUI_OPS_O4/Orders('O1')/com.sap.gateway.srvd.ZUI_OPS_O4.calc_tax(rate=15)",
            ),
            JsonKeyMode::CamelCase,
        );
        assert_eq!(bound_fn.response.status, 200, "{}", bound_fn.response.body);
        assert_eq!(parse_json(&bound_fn.response.body)["value"], 30);

        // 5. Collection-bound GET function (`GET /Orders/Ns.get_summary(status='O')`)
        let coll_fn = vm.handle_odata_request(
            None,
            &odata_req(
                "GET",
                "/odata/v4/ZUI_OPS_O4/Orders/com.sap.gateway.srvd.ZUI_OPS_O4.get_summary(status='O')",
            ),
            JsonKeyMode::CamelCase,
        );
        assert_eq!(coll_fn.response.status, 200, "{}", coll_fn.response.body);
        assert_eq!(parse_json(&coll_fn.response.body)["value"], 2);

        // 6. Unbound GET function (`GET /ping_service(msg='hi')`)
        let ub_fn = vm.handle_odata_request(
            None,
            &odata_req("GET", "/odata/v4/ZUI_OPS_O4/ping_service(msg='hi')"),
            JsonKeyMode::CamelCase,
        );
        assert_eq!(ub_fn.response.status, 200, "{}", ub_fn.response.body);
        assert_eq!(parse_json(&ub_fn.response.body)["value"], "PONG:hi");
    }

    #[test]
    fn t6_odata_v4_rich_filter_in_string_date_arith_and_collection_lambdas() {
        let tbl_trv = r#"
define table zflt_trv {
  key trv_id  : abap.char(10) not null;
  status      : abap.char(1);
  title       : abap.char(40);
  begin_date  : abap.dats;
  price       : abap.int4;
  discount    : abap.int4;
}
"#;
        let tbl_bk = r#"
define table zflt_bk {
  key trv_id    : abap.char(10) not null;
  key bk_id     : abap.char(10) not null;
  flight_price  : abap.int4;
  currency_code : abap.char(3);
}
"#;
        let cds_trv = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_FLT_TRV
  as select from zflt_trv
  association [0..*] to ZI_FLT_BK as _Booking on $projection.TrvId = _Booking.TrvId
{
  key trv_id     as TrvId,
      status     as Status,
      title      as Title,
      begin_date as BeginDate,
      price      as Price,
      discount   as Discount,
      _Booking
}
"#;
        let cds_bk = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_FLT_BK as select from zflt_bk {
  key trv_id        as TrvId,
  key bk_id         as BkId,
      flight_price  as FlightPrice,
      currency_code as CurrencyCode
}
"#;
        let srvd = r#"
define service ZUI_FLT_O4 {
  expose ZI_FLT_TRV as Travels;
  expose ZI_FLT_BK as Bookings;
}
"#;
        let prog = compile_files(vec![
            ("zflt_trv.tabl.acds", tbl_trv),
            ("zflt_bk.tabl.acds", tbl_bk),
            ("zi_flt_trv.ddls.asddls", cds_trv),
            ("zi_flt_bk.ddls.asddls", cds_bk),
            ("zui_flt_o4.srvd.assrvd", srvd),
        ]);
        let mut vm = Vm::new(&prog, VmConfig::default());
        vm.load_table_rows(&HashMap::from([
            (
                "ZFLT_TRV".into(),
                vec![
                    serde_json::json!({ "trv_id": "T1", "status": "A", "title": "Summer Trip", "begin_date": "20260515", "price": 550, "discount": 100 }),
                    serde_json::json!({ "trv_id": "T2", "status": "O", "title": "  Winter  ", "begin_date": "20261120", "price": 300, "discount": 50 }),
                    serde_json::json!({ "trv_id": "T3", "status": "X", "title": "Spring Gala", "begin_date": "20250401", "price": 200, "discount": 0 }),
                ],
            ),
            (
                "ZFLT_BK".into(),
                vec![
                    serde_json::json!({ "trv_id": "T1", "bk_id": "B1", "flight_price": 600, "currency_code": "USD" }),
                    serde_json::json!({ "trv_id": "T1", "bk_id": "B2", "flight_price": 350, "currency_code": "USD" }),
                    serde_json::json!({ "trv_id": "T2", "bk_id": "B3", "flight_price": 400, "currency_code": "EUR" }),
                ],
            ),
        ]));

        let filter_ids = |vm: &mut Vm<'_>, expr: &str| -> Vec<String> {
            let mut req = odata_req("GET", "/odata/v4/ZUI_FLT_O4/Travels");
            req.query.insert("$filter".into(), expr.into());
            req.query.insert("$orderby".into(), "TrvId asc".into());
            let r = vm.handle_odata_request(None, &req, JsonKeyMode::CamelCase);
            assert_eq!(
                r.response.status, 200,
                "filter `{expr}` failed: {}",
                r.response.body
            );
            parse_json(&r.response.body)["value"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x["trvId"].as_str().unwrap().trim().to_string())
                .collect()
        };

        // `in` operator
        assert_eq!(
            filter_ids(&mut vm, "Status in ('A', 'O')"),
            vec!["T1", "T2"]
        );

        // String functions
        assert_eq!(
            filter_ids(&mut vm, "tolower(Title) eq 'summer trip'"),
            vec!["T1"]
        );
        assert_eq!(filter_ids(&mut vm, "toupper(Status) eq 'X'"), vec!["T3"]);
        assert_eq!(filter_ids(&mut vm, "trim(Title) eq 'Winter'"), vec!["T2"]);
        assert_eq!(filter_ids(&mut vm, "length(Title) eq 11"), vec!["T1", "T3"]);
        assert_eq!(
            filter_ids(&mut vm, "substring(Title, 0, 6) eq 'Summer'"),
            vec!["T1"]
        );
        assert_eq!(
            filter_ids(&mut vm, "substring(Title, 7) eq 'Gala'"),
            vec!["T3"]
        );
        assert_eq!(
            filter_ids(&mut vm, "concat(Status, '-OK') eq 'A-OK'"),
            vec!["T1"]
        );
        assert_eq!(
            filter_ids(&mut vm, "indexof(Title, 'Trip') eq 7"),
            vec!["T1"]
        );

        // Date/time functions
        assert_eq!(
            filter_ids(
                &mut vm,
                "year(BeginDate) eq 2026 and month(BeginDate) eq 5 and day(BeginDate) eq 15"
            ),
            vec!["T1"]
        );
        assert_eq!(filter_ids(&mut vm, "year(BeginDate) eq 2025"), vec!["T3"]);

        // Arithmetic operators (`add`, `sub`, `mul`, `div`, `mod`) + parentheses
        assert_eq!(filter_ids(&mut vm, "Price add 100 gt 600"), vec!["T1"]);
        assert_eq!(filter_ids(&mut vm, "Price sub Discount eq 450"), vec!["T1"]);
        assert_eq!(
            filter_ids(&mut vm, "(Price sub Discount) mul 2 gt 800"),
            vec!["T1"]
        );
        assert_eq!(filter_ids(&mut vm, "Price div 2 eq 150"), vec!["T2"]);
        assert_eq!(filter_ids(&mut vm, "Price mod 100 eq 50"), vec!["T1"]);

        // Collection lambda expressions (`any` / `all` / empty `any()`)
        assert_eq!(
            filter_ids(&mut vm, "_Booking/any(b: b/FlightPrice gt 500)"),
            vec!["T1"]
        );
        assert_eq!(
            filter_ids(
                &mut vm,
                "_Booking/any() and _Booking/all(b: b/CurrencyCode eq 'USD')"
            ),
            vec!["T1"]
        );
        assert_eq!(filter_ids(&mut vm, "_Booking/any()"), vec!["T1", "T2"]);
    }

    #[test]
    fn t7_dcl_association_paths_and_custom_aspect_full_cds_query() {
        let tbl_cust = r#"
define table zdcl_cust {
  key cust_id  : abap.char(10) not null;
  country_code : abap.char(3);
}
"#;
        let tbl_ord = r#"
define table zdcl_ord {
  key ord_id : abap.char(10) not null;
  cust_id    : abap.char(10);
  agency_id  : abap.char(10);
}
"#;
        let tbl_itm = r#"
define table zdcl_itm {
  key ord_id : abap.char(10) not null;
  key itm_id : abap.char(10) not null;
}
"#;
        let tbl_ug = r#"
define table zasp_ug {
  key uname  : syuname not null;
  key grp_id : abap.char(10) not null;
}
"#;
        let tbl_ga = r#"
define table zasp_ga {
  key grp_id    : abap.char(10) not null;
  key agency_id : abap.char(10) not null;
  enabled       : abap_bool;
}
"#;
        let cds_cust = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_DCL_CUST as select from zdcl_cust {
  key cust_id      as CustId,
      country_code as CountryCode
}
"#;
        let cds_ord = r#"
@AccessControl.authorizationCheck: #CHECK
define view entity ZI_DCL_ORD
  as select from zdcl_ord
  association [1..1] to ZI_DCL_CUST as _Customer on $projection.CustId = _Customer.CustId
{
  key ord_id    as OrdId,
      cust_id   as CustId,
      agency_id as AgencyId,
      _Customer
}
"#;
        let cds_itm = r#"
@AccessControl.authorizationCheck: #CHECK
define view entity ZI_DCL_ITM
  as select from zdcl_itm
  association [1..1] to ZI_DCL_ORD as _Order on $projection.OrdId = _Order.OrdId
{
  key ord_id as OrdId,
  key itm_id as ItmId,
      _Order
}
"#;
        // Aspect source CDS view with JOIN + WHERE filter + aliased projections!
        let cds_asp_src = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_ASP_JOINED_AUTH
  as select from zasp_ug as ug
  inner join zasp_ga as ga on ug.grp_id = ga.grp_id
{
  key ug.uname     as AuthUser,
  key ga.agency_id as AllowedAgency
}
where ga.enabled = 'X'
"#;
        let cds_asp_tgt = r#"
@AccessControl.authorizationCheck: #CHECK
define view entity ZI_ASP_ORD as select from zdcl_ord {
  key ord_id    as OrdId,
      agency_id as AgencyId
}
"#;
        let dcl = r#"
@MappingRole: true
define role ZI_DCL_ORD {
  grant select on ZI_DCL_ORD
    where _Customer.CountryCode = 'DE';
}

@MappingRole: true
define role ZI_DCL_ITM {
  grant select on ZI_DCL_ITM
    where _Order._Customer.CountryCode = 'DE';
}

define aspect z_joined_agency_aspect as select from ZI_ASP_JOINED_AUTH
  with user element AuthUser
{
  AllowedAgency
};

@MappingRole: true
define role ZI_ASP_ORD {
  grant select on ZI_ASP_ORD
    where ( AgencyId ) = aspect z_joined_agency_aspect;
}
"#;
        let srvd = r#"
define service ZUI_DCL_O4 {
  expose ZI_DCL_ORD as Orders;
  expose ZI_DCL_ITM as Items;
  expose ZI_ASP_ORD as AspectOrders;
}
"#;
        let prog = compile_files(vec![
            ("zdcl_cust.tabl.acds", tbl_cust),
            ("zdcl_ord.tabl.acds", tbl_ord),
            ("zdcl_itm.tabl.acds", tbl_itm),
            ("zasp_ug.tabl.acds", tbl_ug),
            ("zasp_ga.tabl.acds", tbl_ga),
            ("zi_dcl_cust.ddls.asddls", cds_cust),
            ("zi_dcl_ord.ddls.asddls", cds_ord),
            ("zi_dcl_itm.ddls.asddls", cds_itm),
            ("zi_asp_joined_auth.ddls.asddls", cds_asp_src),
            ("zi_asp_ord.ddls.asddls", cds_asp_tgt),
            ("zi_dcl_all.dcls.asdcls", dcl),
            ("zui_dcl_o4.srvd.assrvd", srvd),
        ]);
        let ctx = RuntimeContext {
            uname: Some("ALICE".into()),
            ..RuntimeContext::default()
        };
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &ctx);
        vm.load_table_rows(&HashMap::from([
            (
                "ZDCL_CUST".into(),
                vec![
                    serde_json::json!({ "cust_id": "C1", "country_code": "DE" }),
                    serde_json::json!({ "cust_id": "C2", "country_code": "US" }),
                ],
            ),
            (
                "ZDCL_ORD".into(),
                vec![
                    serde_json::json!({ "ord_id": "O1", "cust_id": "C1", "agency_id": "AG1" }),
                    serde_json::json!({ "ord_id": "O2", "cust_id": "C2", "agency_id": "AG2" }),
                    serde_json::json!({ "ord_id": "O3", "cust_id": "C2", "agency_id": "AG3" }),
                ],
            ),
            (
                "ZDCL_ITM".into(),
                vec![
                    serde_json::json!({ "ord_id": "O1", "itm_id": "10" }),
                    serde_json::json!({ "ord_id": "O2", "itm_id": "20" }),
                ],
            ),
            (
                "ZASP_UG".into(),
                vec![
                    serde_json::json!({ "uname": "ALICE", "grp_id": "G_EU" }),
                    serde_json::json!({ "uname": "BOB", "grp_id": "G_US" }),
                ],
            ),
            (
                "ZASP_GA".into(),
                vec![
                    serde_json::json!({ "grp_id": "G_EU", "agency_id": "AG1", "enabled": "X" }),
                    serde_json::json!({ "grp_id": "G_EU", "agency_id": "AG2", "enabled": "" }),
                    serde_json::json!({ "grp_id": "G_US", "agency_id": "AG3", "enabled": "X" }),
                ],
            ),
        ]));

        // 1. Single-hop association-path DCL (`_Customer.CountryCode = 'DE'`) -> only O1!
        let ord_res = vm.handle_odata_request(
            None,
            &odata_req("GET", "/odata/v4/ZUI_DCL_O4/Orders"),
            JsonKeyMode::CamelCase,
        );
        assert_eq!(ord_res.response.status, 200);
        let ord_ids: Vec<String> = parse_json(&ord_res.response.body)["value"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["ordId"].as_str().unwrap().trim().to_string())
            .collect();
        assert_eq!(ord_ids, vec!["O1"]);

        // 2. Two-hop association-path DCL (`_Order._Customer.CountryCode = 'DE'`) -> only item 10!
        let itm_res = vm.handle_odata_request(
            None,
            &odata_req("GET", "/odata/v4/ZUI_DCL_O4/Items"),
            JsonKeyMode::CamelCase,
        );
        assert_eq!(itm_res.response.status, 200);
        let itm_ids: Vec<String> = parse_json(&itm_res.response.body)["value"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["itmId"].as_str().unwrap().trim().to_string())
            .collect();
        assert_eq!(itm_ids, vec!["10"]);

        // 3. Custom `DEFINE ASPECT` backed by full joined + filtered CDS view (`ZI_ASP_JOINED_AUTH`):
        //    ALICE -> G_EU -> AG1 (enabled='X'), NOT AG2 (enabled=''), NOT AG3 (BOB's group)!
        let asp_res = vm.handle_odata_request(
            None,
            &odata_req("GET", "/odata/v4/ZUI_DCL_O4/AspectOrders"),
            JsonKeyMode::CamelCase,
        );
        assert_eq!(asp_res.response.status, 200);
        let asp_ids: Vec<String> = parse_json(&asp_res.response.body)["value"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["ordId"].as_str().unwrap().trim().to_string())
            .collect();
        assert_eq!(asp_ids, vec!["O1"]);
    }

    #[test]
    fn t8_odata_v4_batch_content_id_apply_compute_prefer_and_draft_admin_data() {
        let tbl = r#"
define table z_od9_trv {
  key travel_id     : abap.char(10) not null;
      carrier_id    : abap.char(3);
      connection_id : abap.char(4);
      price         : abap.dec(10,2);
      currency_code : abap.cuky(5);
      description   : abap.char(40);
      last_changed  : abap.int4;
}
"#;
        let dtbl = r#"
define table z_od9_dtrv {
  key travel_id     : abap.char(10) not null;
      carrier_id    : abap.char(3);
      connection_id : abap.char(4);
      price         : abap.dec(10,2);
      currency_code : abap.cuky(5);
      description   : abap.char(40);
      last_changed  : abap.int4;
      include sych_bdl_draft_admin_inc;
}
"#;
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_OD9_TRV
  as select from z_od9_trv
{
  key travel_id     as TravelId,
      carrier_id    as CarrierId,
      connection_id as ConnectionId,
      price         as Price,
      currency_code as CurrencyCode,
      description   as Description,
      last_changed  as LastChanged
}
"#;
        let bdef = r#"
managed implementation in class zbp_od9_trv unique;
strict ( 2 );
with draft;

define behavior for ZI_OD9_TRV alias Travel
persistent table z_od9_trv
draft table z_od9_dtrv
lock master total etag LastChanged
etag master LastChanged
{
  create;
  update;
  delete;
  draft action Edit;
  draft action Activate optimized;
  draft action Discard;
  draft action Resume;
  draft determine action Prepare;
  mapping for z_od9_trv
  {
    TravelId     = travel_id;
    CarrierId    = carrier_id;
    ConnectionId = connection_id;
    Price        = price;
    CurrencyCode = currency_code;
    Description  = description;
    LastChanged  = last_changed;
  }
}
"#;
        let srvd = r#"
define service ZUI_OD9_O4 {
  expose ZI_OD9_TRV as Travels;
}
"#;
        let prog = compile_files(vec![
            ("z_od9_trv.tabl.acds", tbl),
            ("z_od9_dtrv.tabl.acds", dtbl),
            ("zi_od9_trv.ddls.asddls", cds),
            ("zi_od9_trv.bdef.asbdef", bdef),
            ("zui_od9_o4.srvd.assrvd", srvd),
        ]);
        let ctx = RuntimeContext {
            uname: Some("ALICE".into()),
            datum: Some("20261231".into()),
            uzeit: Some("143000".into()),
            ..RuntimeContext::default()
        };
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &ctx);

        // Seed 3 active travels via POST (and test `Prefer: return=minimal` on 3rd!)
        for (id, carr, conn, price, curr) in [
            ("T1", "LH", "0400", 100, "EUR"),
            ("T2", "LH", "0401", 300, "EUR"),
        ] {
            let mut req = odata_req("POST", "/odata/v4/ZUI_OD9_O4/Travels");
            req.body = serde_json::json!({
                "TravelId": id,
                "CarrierId": carr,
                "ConnectionId": conn,
                "Price": price,
                "CurrencyCode": curr,
                "Description": "Seed"
            })
            .to_string();
            let r = vm.handle_odata_request(None, &req, JsonKeyMode::CamelCase);
            assert_eq!(r.response.status, 201, "{}", r.response.body);
            assert!(r.response.headers.contains_key("Location"));
        }

        let mut min_req = odata_req("POST", "/odata/v4/ZUI_OD9_O4/Travels");
        min_req
            .headers
            .insert("Prefer".into(), "return=minimal".into());
        min_req.body = serde_json::json!({
            "TravelId": "T3",
            "CarrierId": "AA",
            "ConnectionId": "0017",
            "Price": 500,
            "CurrencyCode": "USD",
            "Description": "Minimal"
        })
        .to_string();
        let min_res = vm.handle_odata_request(None, &min_req, JsonKeyMode::CamelCase);
        assert_eq!(min_res.response.status, 204);
        assert!(min_res.response.body.is_empty());
        assert_eq!(
            min_res
                .response
                .headers
                .get("Preference-Applied")
                .map(String::as_str),
            Some("return=minimal")
        );
        assert!(min_res.response.headers.contains_key("ETag"));

        // 1. `$apply=filter(...)/groupby((...),aggregate(...))`
        let mut app_req = odata_req("GET", "/odata/v4/ZUI_OD9_O4/Travels");
        app_req.query.insert(
            "$apply".into(),
            "filter(CurrencyCode eq 'EUR')/groupby((CarrierId),aggregate(Price with sum as TotalPrice,Price with average as AvgPrice,Price with min as MinPrice,Price with max as MaxPrice,ConnectionId with countdistinct as DistinctConns))".into(),
        );
        let app_res = vm.handle_odata_request(None, &app_req, JsonKeyMode::CamelCase);
        assert_eq!(app_res.response.status, 200, "{}", app_res.response.body);
        let app_json = parse_json(&app_res.response.body);
        let rows = app_json["value"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["CarrierId"], "LH");
        assert_eq!(rows[0]["TotalPrice"], 400);
        assert_eq!(rows[0]["AvgPrice"], 200);
        assert_eq!(rows[0]["MinPrice"].as_f64(), Some(100.0));
        assert_eq!(rows[0]["MaxPrice"].as_f64(), Some(300.0));
        assert_eq!(rows[0]["DistinctConns"], 2);

        // 2. `$compute=Price mul 2 as DoublePrice`
        let mut cmp_req = odata_req("GET", "/odata/v4/ZUI_OD9_O4/Travels");
        cmp_req
            .query
            .insert("$filter".into(), "TravelId eq 'T1'".into());
        cmp_req
            .query
            .insert("$compute".into(), "Price mul 2 as DoublePrice".into());
        let cmp_res = vm.handle_odata_request(None, &cmp_req, JsonKeyMode::CamelCase);
        assert_eq!(cmp_res.response.status, 200, "{}", cmp_res.response.body);
        let cmp_json = parse_json(&cmp_res.response.body);
        assert_eq!(cmp_json["value"][0]["DoublePrice"], 200);

        // 3. JSON `$batch` with Content-ID `$1` + `dependsOn` + `Prefer: odata.continue-on-error`
        let mut jbatch = odata_req("POST", "/odata/v4/ZUI_OD9_O4/$batch");
        jbatch
            .headers
            .insert("Content-Type".into(), "application/json".into());
        jbatch
            .headers
            .insert("Prefer".into(), "odata.continue-on-error".into());
        jbatch.body = serde_json::json!({
            "requests": [
                {
                    "id": "1",
                    "method": "POST",
                    "url": "Travels",
                    "body": { "TravelId": "T4", "CarrierId": "LH", "ConnectionId": "0402", "Price": 150, "CurrencyCode": "EUR", "Description": "CreatedInBatch" }
                },
                {
                    "id": "2",
                    "dependsOn": ["1"],
                    "method": "PATCH",
                    "url": "$1",
                    "body": { "Description": "PatchedVia$1" }
                },
                {
                    "id": "3",
                    "method": "GET",
                    "url": "Travels(TravelId='NO_SUCH_ID',IsActiveEntity=true)"
                },
                {
                    "id": "4",
                    "method": "GET",
                    "url": "$1"
                }
            ]
        })
        .to_string();
        let jb_res = vm.handle_odata_request(None, &jbatch, JsonKeyMode::CamelCase);
        assert_eq!(jb_res.response.status, 200, "{}", jb_res.response.body);
        assert_eq!(
            jb_res
                .response
                .headers
                .get("Preference-Applied")
                .map(String::as_str),
            Some("odata.continue-on-error")
        );
        let jb_json = parse_json(&jb_res.response.body);
        let jresps = jb_json["responses"].as_array().unwrap();
        assert_eq!(jresps.len(), 4);
        assert_eq!(jresps[0]["status"], 201);
        assert_eq!(jresps[1]["status"], 200);
        assert_eq!(jresps[2]["status"], 404);
        assert_eq!(jresps[3]["status"], 200);
        assert_eq!(jresps[3]["body"]["description"], "PatchedVia$1");

        // 4. Multipart `$batch` changeset with `Content-ID: 1` and `$1` reference
        let mut mbatch = odata_req("POST", "/odata/v4/ZUI_OD9_O4/$batch");
        mbatch
            .headers
            .insert("Content-Type".into(), "multipart/mixed; boundary=b1".into());
        mbatch.body = concat!(
            "--b1\r\n",
            "Content-Type: multipart/mixed; boundary=cs1\r\n\r\n",
            "--cs1\r\n",
            "Content-Type: application/http\r\n",
            "Content-ID: 1\r\n\r\n",
            "POST Travels HTTP/1.1\r\n",
            "Content-Type: application/json\r\n\r\n",
            "{\"TravelId\":\"T5\",\"CarrierId\":\"LH\",\"Price\":250,\"CurrencyCode\":\"EUR\",\"Description\":\"MP\"}\r\n",
            "--cs1\r\n",
            "Content-Type: application/http\r\n",
            "Content-ID: 2\r\n\r\n",
            "PATCH $1 HTTP/1.1\r\n",
            "Content-Type: application/json\r\n\r\n",
            "{\"Description\":\"MP_Patched\"}\r\n",
            "--cs1--\r\n",
            "--b1--\r\n"
        )
        .into();
        let mb_res = vm.handle_odata_request(None, &mbatch, JsonKeyMode::CamelCase);
        assert_eq!(mb_res.response.status, 200);
        assert!(
            mb_res.response.body.contains("Content-ID: 1"),
            "{}",
            mb_res.response.body
        );
        assert!(
            mb_res.response.body.contains("MP_Patched"),
            "{}",
            mb_res.response.body
        );

        // 5. `DraftAdministrativeData` on draft rows and `$expand=DraftAdministrativeData`
        let mut dpost = odata_req("POST", "/odata/v4/ZUI_OD9_O4/Travels");
        dpost.body = serde_json::json!({
            "TravelId": "TD1",
            "CarrierId": "LH",
            "Price": 99,
            "CurrencyCode": "EUR",
            "Description": "MyDraft",
            "IsActiveEntity": false
        })
        .to_string();
        let dp_res = vm.handle_odata_request(None, &dpost, JsonKeyMode::CamelCase);
        assert_eq!(dp_res.response.status, 201, "{}", dp_res.response.body);
        let dp_json = parse_json(&dp_res.response.body);
        assert_eq!(
            dp_json["DraftAdministrativeData"]["InProcessByUser"],
            "ALICE"
        );
        assert_eq!(
            dp_json["DraftAdministrativeData"]["DraftIsProcessedByMe"],
            true
        );

        let mut dexp = odata_req("GET", "/odata/v4/ZUI_OD9_O4/Travels");
        dexp.query
            .insert("$filter".into(), "TravelId eq 'TD1'".into());
        dexp.query
            .insert("$expand".into(), "DraftAdministrativeData".into());
        let de_res = vm.handle_odata_request(None, &dexp, JsonKeyMode::CamelCase);
        assert_eq!(de_res.response.status, 200, "{}", de_res.response.body);
        let de_json = parse_json(&de_res.response.body);
        let admin = &de_json["value"][0]["DraftAdministrativeData"];
        assert_eq!(admin["InProcessByUser"], "ALICE");
        assert_eq!(admin["DraftIsProcessedByMe"], true);
        assert!(
            admin["CreationDateTime"]
                .as_str()
                .unwrap()
                .contains("2026-12-31")
        );
        assert!(
            admin["LastChangeDateTime"]
                .as_str()
                .unwrap()
                .contains("2026-12-31")
        );
    }
}
