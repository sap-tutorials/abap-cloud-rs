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
    DclCompareOp, DclRule, DclValue, EmlModifyOp, HirEmlCommit, HirEmlModify, HirExpr, HirPlace,
    QueryPlan, RapBdef, RapEntityBehavior, SelectItem, ServiceDefinition, SourceLoc, SqlSource,
    SqlSourceKind,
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
                        let bdef_ent = self.find_bdef_entity(&ex.entity_name);
                        let actions = bdef_ent
                            .map(|(_, eb)| eb.actions.iter().map(|a| a.name.clone()).collect())
                            .unwrap_or_default();
                        let has_dcl = self
                            .dcl_roles
                            .iter()
                            .any(|r| r.target_entity == ex.entity_name);
                        ServiceEntityInfo {
                            alias: ex.alias.clone(),
                            entity_name: ex.entity_name.clone(),
                            keys,
                            actions,
                            has_bdef: bdef_ent.is_some(),
                            has_dcl,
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
    /// Evaluate all CDS DCL roles (`DEFINE ROLE`) targeting `entity_upper` against `row`.
    /// - If NO DCL role targets `entity_upper`, returns `true` (unrestricted / `#NOT_REQUIRED`).
    /// - If one or more DCL roles target `entity_upper`, returns `true` iff AT LEAST ONE role grants access.
    #[must_use]
    pub fn is_row_authorized_by_dcl(&self, entity_upper: &str, row: &StructValue) -> bool {
        let mut visited = HashSet::new();
        self.eval_dcl_entity(entity_upper, row, &mut visited)
    }

    fn eval_dcl_entity(
        &self,
        entity_upper: &str,
        row: &StructValue,
        visited: &mut HashSet<String>,
    ) -> bool {
        let matching: Vec<&DclRule> = self
            .program
            .dcl_roles
            .iter()
            .filter(|r| r.target_entity.eq_ignore_ascii_case(entity_upper))
            .map(|r| &r.rule)
            .collect();
        if matching.is_empty() {
            return true;
        }
        if !visited.insert(entity_upper.to_ascii_uppercase()) {
            return true;
        }
        let granted = matching
            .iter()
            .any(|rule| self.eval_dcl_rule(rule, row, visited));
        visited.remove(&entity_upper.to_ascii_uppercase());
        granted
    }

    fn eval_dcl_rule(
        &self,
        rule: &DclRule,
        row: &StructValue,
        visited: &mut HashSet<String>,
    ) -> bool {
        match rule {
            DclRule::AllowAll => true,
            DclRule::DenyAll => false,
            DclRule::Compare { field, op, value } => {
                let Some(row_val) = lookup_row_field_fuzzy(row, field) else {
                    return false;
                };
                let rhs = match value {
                    DclValue::String(s) => AbapValue::Str(Rc::from(s.as_str())),
                    DclValue::Int(n) => AbapValue::Int8(*n),
                    DclValue::Bool(b) => AbapValue::Bool(*b),
                    DclValue::SessionUser => AbapValue::Str(Rc::from(self.sy.uname.as_str())),
                    DclValue::SessionClient => AbapValue::Str(Rc::from(self.sy.mandt.as_str())),
                };
                compare_dcl_values(row_val, *op, &rhs)
            }
            DclRule::IsNull { field, negated } => {
                let is_init = lookup_row_field_fuzzy(row, field).is_none_or(AbapValue::is_initial);
                if *negated { !is_init } else { is_init }
            }
            DclRule::PfcgAuth {
                fields,
                auth_object,
                auth_fields,
                filters,
            } => self.eval_pfcg_auth(row, fields, auth_object, auth_fields, filters),
            DclRule::InheritFromEntity { entity_name } => {
                self.eval_dcl_entity(entity_name, row, visited)
            }
            DclRule::And { lhs, rhs } => {
                self.eval_dcl_rule(lhs, row, visited) && self.eval_dcl_rule(rhs, row, visited)
            }
            DclRule::Or { lhs, rhs } => {
                self.eval_dcl_rule(lhs, row, visited) || self.eval_dcl_rule(rhs, row, visited)
            }
            DclRule::Not { inner } => !self.eval_dcl_rule(inner, row, visited),
        }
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
        &self,
        row: &StructValue,
        fields: &[String],
        auth_object: &str,
        auth_fields: &[String],
        filters: &[(String, String)],
    ) -> bool {
        let obj_up = auth_object.to_ascii_uppercase();
        for raw_role in &self.caller_roles {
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
            let fields_ok = fields.iter().enumerate().all(|(idx, ent_field)| {
                let auth_f = auth_fields
                    .get(idx)
                    .map(String::as_str)
                    .unwrap_or(ent_field.as_str());
                let Some(granted_val) = kv_pairs.get(auth_f).or_else(|| kv_pairs.get(ent_field))
                else {
                    // Role didn't restrict this specific field -> wildcard for this field
                    return true;
                };
                if granted_val == "*" {
                    return true;
                }
                lookup_row_field_fuzzy(row, ent_field)
                    .is_some_and(|rv| rv.to_abap_string().trim().eq_ignore_ascii_case(granted_val))
            });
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
        } else {
            match parse_odata_entity_path(trimmed) {
                None => odata_error_response(
                    400,
                    "ODATA_BAD_PATH",
                    &format!("Invalid OData V4 path `{trimmed}`"),
                ),
                Some(parsed) => {
                    let Some(exposure) = resolved_srv.exposures.iter().find(|e| {
                        e.alias.eq_ignore_ascii_case(&parsed.entity_set)
                            || e.entity_name.eq_ignore_ascii_case(&parsed.entity_set)
                    }) else {
                        return self.finish_odata_response(
                            odata_error_response(
                                404,
                                "ODATA_ENTITY_NOT_FOUND",
                                &format!(
                                    "EntitySet `{}` is not exposed by service `{}`",
                                    parsed.entity_set, resolved_srv.display_name
                                ),
                            ),
                            &before_snap,
                            key_mode,
                            false,
                        );
                    };

                    let entity_upper = exposure.entity_name.clone();
                    let alias = exposure.alias.clone();

                    match (
                        method.as_str(),
                        parsed.keys.is_empty(),
                        parsed.action.as_deref(),
                    ) {
                        ("GET", true, None) => {
                            self.odata_get_collection(&entity_upper, &alias, &req.query, key_mode)
                        }
                        ("GET", false, None) => self.odata_get_single(
                            &entity_upper,
                            &alias,
                            &parsed.keys,
                            &req.query,
                            key_mode,
                        ),
                        ("POST", true, None) => {
                            self.odata_create_entity(&entity_upper, &alias, &req.body, key_mode)
                        }
                        ("PATCH" | "PUT", false, None) => self.odata_update_entity(
                            &entity_upper,
                            &alias,
                            &parsed.keys,
                            &req.body,
                            key_mode,
                        ),
                        ("DELETE", false, None) => {
                            self.odata_delete_entity(&entity_upper, &parsed.keys)
                        }
                        ("POST", false, Some(act)) => self.odata_execute_action(
                            &entity_upper,
                            &alias,
                            &parsed.keys,
                            act,
                            &req.body,
                            key_mode,
                        ),
                        _ => odata_error_response(
                            405,
                            "METHOD_NOT_ALLOWED",
                            &format!("Unsupported OData V4 operation `{method} /{trimmed}`"),
                        ),
                    }
                }
            }
        };

        let ok = response.status < 400;
        self.finish_odata_response(response, &before_snap, key_mode, ok)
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

        for ex in &srv.exposures {
            let type_name = format!("{}Type", ex.alias);
            let keys = self.program.resolve_entity_keys(&ex.entity_name);
            let disp = self.program.resolve_field_display_names(&ex.entity_name);
            let _ = writeln!(xml, r#"      <EntityType Name="{type_name}">"#);
            if !keys.is_empty() {
                let _ = writeln!(xml, r#"        <Key>"#);
                for k in &keys {
                    let prop = format_odata_prop_name(k, &disp, "X");
                    let _ = writeln!(xml, r#"          <PropertyRef Name="{prop}"/>"#);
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
            let _ = writeln!(xml, r#"      </EntityType>"#);

            if let Some((_, eb)) = self.program.find_bdef_entity(&ex.entity_name) {
                for act in &eb.actions {
                    let _ = writeln!(
                        actions_xml,
                        r#"      <Action Name="{}" IsBound="true">"#,
                        act.name
                    );
                    let _ = writeln!(
                        actions_xml,
                        r#"        <Parameter Name="_it" Type="{ns}.{type_name}"/>"#
                    );
                    let _ = writeln!(
                        actions_xml,
                        r#"        <ReturnType Type="{ns}.{type_name}"/>"#
                    );
                    let _ = writeln!(actions_xml, r#"      </Action>"#);
                }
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
            having: None,
            order_by: Vec::new(),
            up_to_rows: None,
            unions: Vec::new(),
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
        let authorized: Vec<StructValue> = rel
            .rows
            .into_iter()
            .filter(|row| self.is_row_authorized_by_dcl(entity_upper, row))
            .collect();

        Ok((rel.row_type, authorized))
    }

    fn odata_get_collection(
        &mut self,
        entity_upper: &str,
        alias: &str,
        query: &HashMap<String, String>,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let (_row_ty, mut rows) = match self.load_authorized_entity_rows(entity_upper) {
            Ok(r) => r,
            Err(resp) => return resp,
        };

        // 1. `$filter`
        if let Some(filter_str) = get_query_ci(query, "$filter")
            && !filter_str.trim().is_empty()
        {
            let filter_expr = match parse_odata_filter(filter_str) {
                Ok(e) => e,
                Err(msg) => return odata_error_response(400, "ODATA_INVALID_FILTER", &msg),
            };
            rows.retain(|r| eval_odata_filter(&filter_expr, r));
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
                rows.sort_by(|a, b| {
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

        let total_count = rows.len();

        // 3. `$skip` & `$top`
        let skip = get_query_ci(query, "$skip")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let top = get_query_ci(query, "$top").and_then(|s| s.parse::<usize>().ok());
        let paged: Vec<StructValue> = rows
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

        let disp = self.program.resolve_field_display_names(entity_upper);
        let ui2 = key_mode.as_ui2_mode();
        let value: Vec<serde_json::Value> = paged
            .iter()
            .map(|r| serialize_odata_row(r, select_fields.as_deref(), &disp, ui2))
            .collect();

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
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let (_row_ty, rows) = match self.load_authorized_entity_rows(entity_upper) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        let key_fields = self.program.resolve_entity_keys(entity_upper);
        let key_pairs = bind_odata_keys(&key_fields, raw_keys);

        let Some(found) = rows.iter().find(|r| row_matches_keys(r, &key_pairs)) else {
            return odata_error_response(
                404,
                "ODATA_NOT_FOUND",
                &format!("Entity `{alias}` not found or not authorized"),
            );
        };

        let select_fields: Option<Vec<String>> = get_query_ci(query, "$select").map(|s| {
            s.split(',')
                .map(|f| normalize_ident(f.trim()))
                .filter(|f| !f.is_empty())
                .collect()
        });
        let disp = self.program.resolve_field_display_names(entity_upper);
        let mut obj = match serialize_odata_row(
            found,
            select_fields.as_deref(),
            &disp,
            key_mode.as_ui2_mode(),
        ) {
            serde_json::Value::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        obj.insert(
            "@odata.context".into(),
            serde_json::Value::String(format!("$metadata#{alias}/$entity")),
        );
        odata_json_response(200, serde_json::Value::Object(obj))
    }

    fn odata_create_entity(
        &mut self,
        entity_upper: &str,
        alias: &str,
        body: &str,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        let parsed_body: serde_json::Value = match serde_json::from_str::<serde_json::Value>(body) {
            Ok(v) if v.is_object() => v,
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
        };

        // Route through Managed RAP when a BDEF exists for this entity!
        if let Some((bdef, eb)) = self.program.find_bdef_entity(entity_upper) {
            let root = bdef.root_entity.clone();
            let bdef_alias = eb.alias.clone();
            let create_row_ty = Rc::clone(&eb.derived.create_row);
            let mapped_ty = Rc::clone(&bdef.mapped_response_type);
            let failed_ty = Rc::clone(&bdef.failed_response_type);
            let reported_ty = Rc::clone(&bdef.reported_response_type);
            let loc = SourceLoc::synthetic(entity_upper);

            let row_val =
                json_to_abap_value(&parsed_body, &AbapType::Struct(Rc::clone(&create_row_ty)));
            let tab_ty = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(create_row_ty),
                key_fields: Vec::new(),
                unique: false,
            });
            let mut itab = ItabData::new(tab_ty);
            let _ = itab.append(row_val);

            let eml = HirEmlModify {
                root_bdef: Some(root.clone()),
                in_local_mode: false,
                operations: vec![EmlModifyOp::Create {
                    entity: bdef_alias.clone(),
                    auto_fill_cid: true,
                    fields: None,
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
                201,
                None,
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
        let AbapValue::Struct(sv) = json_to_abap_value(&parsed_body, &row_ty) else {
            return odata_error_response(400, "ODATA_BAD_BODY", "Failed to coerce entity row");
        };
        if let Some(store_mut) = self.db.get_table_mut(entity_upper) {
            store_mut.rows.push((*sv).clone());
        }
        let disp = self.program.resolve_field_display_names(entity_upper);
        let mut obj = match serialize_odata_row(&sv, None, &disp, key_mode.as_ui2_mode()) {
            serde_json::Value::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        obj.insert(
            "@odata.context".into(),
            serde_json::Value::String(format!("$metadata#{alias}/$entity")),
        );
        odata_json_response(201, serde_json::Value::Object(obj))
    }

    fn odata_update_entity(
        &mut self,
        entity_upper: &str,
        alias: &str,
        raw_keys: &[(Option<String>, String)],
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
        let key_pairs = bind_odata_keys(&key_fields, raw_keys);

        // Enforce DCL authorization on the target instance before mutating!
        let (_, rows) = match self.load_authorized_entity_rows(entity_upper) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        if !rows.iter().any(|r| row_matches_keys(r, &key_pairs)) {
            return odata_error_response(
                404,
                "ODATA_NOT_FOUND",
                &format!("Entity `{alias}` not found or not authorized"),
            );
        }

        // Collect explicitly patched field names BEFORE injecting key fields
        let patch_field_names: Vec<String> =
            parsed_body.keys().map(|k| normalize_ident(k)).collect();
        for (kf, kv) in &key_pairs {
            parsed_body.insert(kf.clone(), serde_json::Value::String(kv.clone()));
        }

        if let Some((bdef, eb)) = self.program.find_bdef_entity(entity_upper) {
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
            });
            let mut itab = ItabData::new(tab_ty);
            let _ = itab.append(row_val);

            let eml = HirEmlModify {
                root_bdef: Some(root.clone()),
                in_local_mode: false,
                operations: vec![EmlModifyOp::Update {
                    entity: bdef_alias.clone(),
                    fields: if abap_fields.is_empty() {
                        None
                    } else {
                        Some(abap_fields)
                    },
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
            return odata_json_response(
                200,
                serialize_odata_row(&updated, None, &disp, key_mode.as_ui2_mode()),
            );
        }

        odata_error_response(404, "ODATA_NOT_FOUND", "Entity not found")
    }

    fn odata_delete_entity(
        &mut self,
        entity_upper: &str,
        raw_keys: &[(Option<String>, String)],
    ) -> HttpResponseData {
        let key_fields = self.program.resolve_entity_keys(entity_upper);
        let key_pairs = bind_odata_keys(&key_fields, raw_keys);

        let (_, rows) = match self.load_authorized_entity_rows(entity_upper) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        if !rows.iter().any(|r| row_matches_keys(r, &key_pairs)) {
            return odata_error_response(
                404,
                "ODATA_NOT_FOUND",
                "Entity not found or not authorized",
            );
        }

        if let Some((bdef, eb)) = self.program.find_bdef_entity(entity_upper) {
            let root = bdef.root_entity.clone();
            let bdef_alias = eb.alias.clone();
            let del_row_ty = Rc::clone(&eb.derived.key_row);
            let mapped_ty = Rc::clone(&bdef.mapped_response_type);
            let failed_ty = Rc::clone(&bdef.failed_response_type);
            let reported_ty = Rc::clone(&bdef.reported_response_type);
            let loc = SourceLoc::synthetic(entity_upper);

            let key_obj: serde_json::Map<String, serde_json::Value> = key_pairs
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                .collect();
            let key_val = json_to_abap_value(
                &serde_json::Value::Object(key_obj),
                &AbapType::Struct(Rc::clone(&del_row_ty)),
            );
            let tab_ty = Rc::new(TableType {
                kind: TableKind::Standard,
                row_type: AbapType::Struct(del_row_ty),
                key_fields: Vec::new(),
                unique: false,
            });
            let mut itab = ItabData::new(tab_ty);
            let _ = itab.append(key_val);

            let eml = HirEmlModify {
                root_bdef: Some(root.clone()),
                in_local_mode: false,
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

    fn odata_execute_action(
        &mut self,
        entity_upper: &str,
        alias: &str,
        raw_keys: &[(Option<String>, String)],
        raw_action: &str,
        body: &str,
        key_mode: JsonKeyMode,
    ) -> HttpResponseData {
        // Strip optional OData namespace prefix (`com.sap.gateway.srvd.ZUI_Travel.acceptTravel` -> `acceptTravel`)
        let action_short = raw_action.rsplit('.').next().unwrap_or(raw_action);
        let key_fields = self.program.resolve_entity_keys(entity_upper);
        let key_pairs = bind_odata_keys(&key_fields, raw_keys);

        // Enforce DCL authorization on the target entity first!
        let (_, rows) = match self.load_authorized_entity_rows(entity_upper) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        if !rows.iter().any(|r| row_matches_keys(r, &key_pairs)) {
            return odata_error_response(
                404,
                "ODATA_NOT_FOUND",
                &format!("Entity `{alias}` not found or not authorized"),
            );
        }

        let Some((bdef, eb)) = self.program.find_bdef_entity(entity_upper) else {
            return odata_error_response(
                404,
                "ODATA_ACTION_NOT_FOUND",
                &format!("No RAP behavior definition for `{alias}`"),
            );
        };
        let Some(act_def) = eb
            .actions
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(action_short))
        else {
            return odata_error_response(
                404,
                "ODATA_ACTION_NOT_FOUND",
                &format!("Bound action `{action_short}` not defined on `{alias}`"),
            );
        };

        let root = bdef.root_entity.clone();
        let bdef_alias = eb.alias.clone();
        let act_name = act_def.name.clone();
        let imp_row_ty = Rc::clone(&eb.derived.key_row);
        let mapped_ty = Rc::clone(&bdef.mapped_response_type);
        let failed_ty = Rc::clone(&bdef.failed_response_type);
        let reported_ty = Rc::clone(&bdef.reported_response_type);
        let loc = SourceLoc::synthetic(entity_upper);

        let mut key_obj: serde_json::Map<String, serde_json::Value> = key_pairs
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
            .collect();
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
        });
        let mut itab = ItabData::new(tab_ty);
        let _ = itab.append(imp_val);

        let eml = HirEmlModify {
            root_bdef: Some(root.clone()),
            in_local_mode: false,
            operations: vec![EmlModifyOp::ExecuteAction {
                entity: bdef_alias.clone(),
                action: act_name,
                keys: HirExpr::Literal(AbapValue::Table(Rc::new(itab))),
                result_target: None,
            }],
            mapped_target: Some(ident_place("__ODATA_MAPPED")),
            failed_target: Some(ident_place("__ODATA_FAILED")),
            reported_target: Some(ident_place("__ODATA_REPORTED")),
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
            200,
            Some(&key_pairs),
            key_mode,
            &loc,
        )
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

        self.push_host_frame("__ODATA_RAP", locals, loc.clone());
        let mod_res = self.exec_eml_modify(eml, loc);
        let commit_res: Result<(), VmSignal> = if mod_res.is_ok() {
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

        if let Some(frame) = &popped {
            let mod_failed = frame
                .locals
                .get("__ODATA_FAILED")
                .is_some_and(rap_response_non_empty);
            let cmt_failed = frame
                .locals
                .get("__ODATA_COMMIT_FAILED")
                .is_some_and(rap_response_non_empty);
            if mod_failed || cmt_failed {
                self.exec_eml_rollback();
                let mut msgs = Vec::new();
                if let Some(r) = frame.locals.get("__ODATA_REPORTED") {
                    collect_rap_reported_messages(r, &mut msgs);
                }
                if let Some(r) = frame.locals.get("__ODATA_COMMIT_REPORTED") {
                    collect_rap_reported_messages(r, &mut msgs);
                }
                let primary = msgs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "RAP validation or modification failed".into());
                return odata_error_response(400, "RAP_VALIDATION_FAILED", &primary);
            }
        }

        if success_status == 204 {
            return HttpResponseData {
                status: 204,
                reason: "No Content".into(),
                headers: HashMap::from([("OData-Version".into(), "4.0".into())]),
                body: String::new(),
            };
        }

        // Read back created/updated instance from `MAPPED` keys (or known keys)
        let target_keys: Vec<(String, String)> = if let Some(kk) = known_keys {
            kk.to_vec()
        } else if let Some(frame) = &popped
            && let Some(mapped_v) = frame.locals.get("__ODATA_MAPPED")
        {
            extract_first_mapped_keys(
                mapped_v,
                bdef_alias,
                &self.program.resolve_entity_keys(entity_upper),
            )
        } else {
            Vec::new()
        };

        if !target_keys.is_empty()
            && let Ok((_, rows)) = self.load_authorized_entity_rows(entity_upper)
            && let Some(row) = rows.iter().find(|r| row_matches_keys(r, &target_keys))
        {
            let disp = self.program.resolve_field_display_names(entity_upper);
            let mut obj = match serialize_odata_row(row, None, &disp, key_mode.as_ui2_mode()) {
                serde_json::Value::Object(m) => m,
                _ => serde_json::Map::new(),
            };
            obj.insert(
                "@odata.context".into(),
                serde_json::Value::String(format!("$metadata#{alias}/$entity")),
            );
            return odata_json_response(success_status, serde_json::Value::Object(obj));
        }

        odata_json_response(success_status, serde_json::json!({ "ok": true }))
    }
}

// ─── 3. OData V4 Helpers ($filter parser, path parser, JSON/XML helpers) ─────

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

fn collect_rap_reported_messages(val: &AbapValue, out: &mut Vec<String>) {
    if let AbapValue::Struct(sv) = val {
        for f in &sv.fields {
            if let AbapValue::Table(t) = f {
                for row in &t.rows {
                    if let AbapValue::Struct(rsv) = row
                        && let Some(msg) = rsv.get("%MSG")
                    {
                        let txt = msg.to_abap_string();
                        if !txt.trim().is_empty() {
                            out.push(txt);
                        }
                    }
                }
            }
        }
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
        for part in inside.split(',') {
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

fn bind_odata_keys(
    key_fields: &[String],
    raw_keys: &[(Option<String>, String)],
) -> Vec<(String, String)> {
    raw_keys
        .iter()
        .enumerate()
        .filter_map(|(idx, (opt_name, val))| {
            let fname = opt_name.clone().or_else(|| key_fields.get(idx).cloned())?;
            Some((fname, val.clone()))
        })
        .collect()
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
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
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
    odata_json_response(
        status,
        serde_json::json!({
            "error": {
                "code": code,
                "message": message,
            }
        }),
    )
}

// ─── Minimal OData V4 `$filter` Parser & Evaluator ────────────────────────────

#[derive(Debug)]
enum ODataFilter {
    Compare {
        field: String,
        op: DclCompareOp,
        value: AbapValue,
    },
    StringFn {
        func: String,
        field: String,
        needle: String,
    },
    And(Box<ODataFilter>, Box<ODataFilter>),
    Or(Box<ODataFilter>, Box<ODataFilter>),
    Not(Box<ODataFilter>),
}

fn parse_odata_filter(input: &str) -> Result<ODataFilter, String> {
    let tokens = tokenize_odata_filter(input);
    let mut pos = 0;
    parse_filter_or(&tokens, &mut pos)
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

fn parse_filter_atom(toks: &[String], pos: &mut usize) -> Result<ODataFilter, String> {
    let tok = toks
        .get(*pos)
        .ok_or_else(|| "Unexpected end of $filter".to_string())?;
    if tok.eq_ignore_ascii_case("not") {
        *pos += 1;
        let inner = parse_filter_atom(toks, pos)?;
        return Ok(ODataFilter::Not(Box::new(inner)));
    }
    if tok == "(" {
        *pos += 1;
        let inner = parse_filter_or(toks, pos)?;
        if toks.get(*pos).is_some_and(|t| t == ")") {
            *pos += 1;
        }
        return Ok(inner);
    }

    // String functions: `contains(Field,'abc')`, `startswith(Field,'A')`, `endswith(Field,'Z')`
    if (tok.eq_ignore_ascii_case("contains")
        || tok.eq_ignore_ascii_case("startswith")
        || tok.eq_ignore_ascii_case("endswith"))
        && toks.get(*pos + 1).is_some_and(|t| t == "(")
    {
        let func = tok.to_ascii_lowercase();
        *pos += 2;
        let field = toks
            .get(*pos)
            .ok_or_else(|| "Expected field in $filter function".to_string())?
            .clone();
        *pos += 1;
        if toks.get(*pos).is_some_and(|t| t == ",") {
            *pos += 1;
        }
        let raw_needle = toks
            .get(*pos)
            .ok_or_else(|| "Expected string literal in $filter function".to_string())?
            .clone();
        *pos += 1;
        if toks.get(*pos).is_some_and(|t| t == ")") {
            *pos += 1;
        }
        return Ok(ODataFilter::StringFn {
            func,
            field,
            needle: unquote_odata_key(&raw_needle),
        });
    }

    let field = tok.clone();
    *pos += 1;
    let op_str = toks
        .get(*pos)
        .ok_or_else(|| format!("Expected operator after `{field}` in $filter"))?;
    let op = match op_str.to_ascii_lowercase().as_str() {
        "eq" => DclCompareOp::Eq,
        "ne" => DclCompareOp::Ne,
        "lt" => DclCompareOp::Lt,
        "le" => DclCompareOp::Le,
        "gt" => DclCompareOp::Gt,
        "ge" => DclCompareOp::Ge,
        other => return Err(format!("Unsupported $filter operator `{other}`")),
    };
    *pos += 1;
    let raw_val = toks
        .get(*pos)
        .ok_or_else(|| format!("Expected value after `{op_str}` in $filter"))?;
    *pos += 1;
    let value = parse_odata_literal(raw_val);
    Ok(ODataFilter::Compare { field, op, value })
}

fn parse_odata_literal(raw: &str) -> AbapValue {
    if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        return AbapValue::Str(Rc::from(unquote_odata_key(raw)));
    }
    if raw.eq_ignore_ascii_case("true") {
        return AbapValue::Bool(true);
    }
    if raw.eq_ignore_ascii_case("false") {
        return AbapValue::Bool(false);
    }
    if let Ok(i) = raw.parse::<i64>() {
        return AbapValue::Int8(i);
    }
    if let Ok(f) = raw.parse::<f64>() {
        return AbapValue::Float(f);
    }
    AbapValue::Str(Rc::from(raw))
}

fn eval_odata_filter(filter: &ODataFilter, row: &StructValue) -> bool {
    match filter {
        ODataFilter::Compare { field, op, value } => {
            lookup_row_field_fuzzy(row, field).is_some_and(|rv| compare_dcl_values(rv, *op, value))
        }
        ODataFilter::StringFn {
            func,
            field,
            needle,
        } => {
            let Some(rv) = lookup_row_field_fuzzy(row, field) else {
                return false;
            };
            let hay = rv.to_abap_string().to_ascii_lowercase();
            let ndl = needle.to_ascii_lowercase();
            match func.as_str() {
                "contains" => hay.contains(&ndl),
                "startswith" => hay.starts_with(&ndl),
                "endswith" => hay.ends_with(&ndl),
                _ => false,
            }
        }
        ODataFilter::And(a, b) => eval_odata_filter(a, row) && eval_odata_filter(b, row),
        ODataFilter::Or(a, b) => eval_odata_filter(a, row) || eval_odata_filter(b, row),
        ODataFilter::Not(i) => !eval_odata_filter(i, row),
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
        if matches!(ch, '(' | ')' | ',') {
            out.push(ch.to_string());
            i += 1;
            continue;
        }
        let mut word = String::new();
        while i < chars.len()
            && !chars[i].is_whitespace()
            && !matches!(chars[i], '(' | ')' | ',' | '\'')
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
