//! Host scripting bridge: `RuntimeContext`, custom table snapshot/delta tracking,
//! and typed ABAP Cloud method invocation (`invoke_script_method`).

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_hir::{DdicTableSchema, HirCallArg, HirExpr, HirPlace, ParamKind, SourceLoc};
use abap_cloud_value::{AbapType, AbapValue, StructValue};
use serde::{Deserialize, Serialize};

use crate::console::MemoryConsole;
use crate::http_client::{OutboundHttpRequest, OutboundHttpResponse};
use crate::rap_exec::RapRaisedEvent;
use crate::stdlib::SyState;
use crate::stdlib_classes::{abap_to_json_value, format_json_key, json_to_abap_value};
use crate::vm::{RuntimeError, Vm, VmSignal};

/// Host-supplied runtime environment (user, tenant, UTC wall clock, UUID entropy).
/// When omitted (`RuntimeContext::default()`), preserves deterministic playground defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeContext {
    #[serde(default)]
    pub uname: Option<String>,
    #[serde(default)]
    pub mandt: Option<String>,
    #[serde(default)]
    pub datum: Option<String>,
    #[serde(default)]
    pub uzeit: Option<String>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub langu: Option<String>,
    #[serde(default)]
    pub sysid: Option<String>,
    #[serde(default)]
    pub system_url: Option<String>,
    #[serde(default)]
    pub uuid_seed: Option<u64>,
    #[serde(default = "default_seed_dmo")]
    pub seed_dmo: bool,
    /// Caller authorization roles/scopes (from JWT `scope`/`roles`, CAP `req.user`, or `X-Roles` header)
    /// evaluated by CDS DCL `aspect pfcg_auth(...)` predicates.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Named BTP / CAP HTTP destinations (`NAME -> base URL`) for `cl_http_destination_provider=>create_by_cloud_destination`.
    #[serde(default)]
    pub destinations: HashMap<String, String>,
    /// Cached or stubbed outbound HTTP responses (`"METHOD URL"`, `"URL"`, or `"DEST:<NAME>"`).
    #[serde(default)]
    pub outbound_responses: HashMap<String, OutboundHttpResponse>,
    /// When `true`, uncached outbound HTTP calls halt cleanly with `pending_http_request`
    /// so async hosts (Node.js / CAP `invokeAsync`) can execute native `fetch` and replay.
    #[serde(default)]
    pub allow_async_http_replay: bool,
}

fn default_seed_dmo() -> bool {
    true
}

impl Default for RuntimeContext {
    fn default() -> Self {
        Self {
            uname: None,
            mandt: None,
            datum: None,
            uzeit: None,
            timezone: None,
            langu: None,
            sysid: None,
            system_url: None,
            uuid_seed: None,
            seed_dmo: true,
            roles: Vec::new(),
            destinations: HashMap::new(),
            outbound_responses: HashMap::new(),
            allow_async_http_replay: false,
        }
    }
}

/// JSON property naming convention for ABAP structures serialized back to the host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JsonKeyMode {
    /// `BOOK_ID` -> `bookId` (default for Node.js / CAP / JavaScript).
    #[default]
    CamelCase,
    /// `BOOK_ID` -> `book_id`.
    Lower,
    /// `BOOK_ID` -> `BOOK_ID`.
    Upper,
}

impl JsonKeyMode {
    #[must_use]
    pub fn as_ui2_mode(self) -> &'static str {
        match self {
            Self::CamelCase => "X",
            Self::Lower => "L",
            Self::Upper => "",
        }
    }
}

/// Diff of rows mutated in a registered table during a single VM invocation.
/// Field names preserve `external_field_names` (e.g. CAP element names) when provided.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableDelta {
    /// Uppercase ABAP table name (`BOOKS`).
    pub table: String,
    /// Optional original external/CAP entity name (`BookshopService.Books`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_name: Option<String>,
    pub inserted: Vec<serde_json::Value>,
    pub updated: Vec<serde_json::Value>,
    pub deleted: Vec<serde_json::Value>,
}

/// Result of invoking a typed ABAP Cloud class method from a host runtime (Node.js/CAP/HTTP).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptInvokeResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub returning: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub exporting: HashMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub changing: HashMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table_deltas: Vec<TableDelta>,
    pub console: MemoryConsole,
    pub plain_console: String,
    pub sy: SyState,
    pub fuel_used: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rap_events: Vec<RapRaisedEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_http_request: Option<OutboundHttpRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_error: Option<RuntimeError>,
}

/// Snapshot of table rows captured before VM execution so exact deltas can be computed afterward.
pub type TableSnapshot = HashMap<String, Vec<StructValue>>;

struct MethodCallOutput {
    returning: Option<serde_json::Value>,
    exporting: HashMap<String, serde_json::Value>,
    changing: HashMap<String, serde_json::Value>,
}

fn normalize_param_key(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '_')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Serialize a single table row using the schema's `external_field_names` (if registered)
/// or falling back to `key_mode`.
#[must_use]
pub(crate) fn row_to_external_json(
    schema: &DdicTableSchema,
    row: &StructValue,
    key_mode: JsonKeyMode,
) -> serde_json::Value {
    let mut map = serde_json::Map::with_capacity(row.ty.fields.len());
    let ui2_mode = key_mode.as_ui2_mode();
    for (sf, fv) in row.ty.fields.iter().zip(&row.fields) {
        let key = schema
            .external_field_names
            .get(&sf.name)
            .cloned()
            .unwrap_or_else(|| format_json_key(&sf.name, ui2_mode));
        map.insert(key, abap_to_json_value(fv, ui2_mode, false));
    }
    serde_json::Value::Object(map)
}

fn rows_same_key(schema: &DdicTableSchema, a: &StructValue, b: &StructValue) -> bool {
    if schema.key_fields.is_empty() {
        return rows_all_fields_eq(a, b);
    }
    schema
        .key_fields
        .iter()
        .all(|k| match (a.get(k), b.get(k)) {
            (Some(va), Some(vb)) => va.abap_eq(vb),
            _ => false,
        })
}

fn rows_all_fields_eq(a: &StructValue, b: &StructValue) -> bool {
    a.fields.len() == b.fields.len()
        && a.fields
            .iter()
            .zip(&b.fields)
            .all(|(va, vb)| va.abap_eq(vb))
}

impl Vm<'_> {
    /// Load host-supplied JSON row snapshots into matching registered tables in `self.db`.
    /// Table names are matched case-insensitively (and also against `schema.external_name`).
    pub fn load_table_rows(&mut self, table_rows: &HashMap<String, Vec<serde_json::Value>>) {
        for (raw_name, json_rows) in table_rows {
            let target_key = self.find_registered_table_name(raw_name);
            let Some(table_name) = target_key else {
                continue;
            };
            let Some(store) = self.db.tables.get_mut(&table_name) else {
                continue;
            };
            let struct_ty = AbapType::Struct(Rc::clone(&store.schema.row_type));
            let mut converted = Vec::with_capacity(json_rows.len());
            for jr in json_rows {
                if let AbapValue::Struct(sv) = json_to_abap_value(jr, &struct_ty) {
                    converted.push(*sv);
                }
            }
            store.rows = converted;
        }
    }

    fn find_registered_table_name(&self, raw_name: &str) -> Option<String> {
        let up = raw_name.trim().to_ascii_uppercase();
        if self.db.tables.contains_key(&up) {
            return Some(up);
        }
        // Check `external_name` match (e.g. `BookshopService.Books` -> `BOOKS`)
        for (name, store) in &self.db.tables {
            if store
                .schema
                .external_name
                .as_deref()
                .is_some_and(|ext| ext.eq_ignore_ascii_case(raw_name.trim()))
            {
                return Some(name.clone());
            }
        }
        None
    }

    /// Snapshot all currently registered tables (used before script/HTTP execution to compute deltas).
    #[must_use]
    pub(crate) fn snapshot_tables(&self, track_only_extra: bool) -> TableSnapshot {
        let mut snap = HashMap::new();
        for (name, store) in &self.db.tables {
            if track_only_extra && !self.program.extra_tables.iter().any(|t| t.name == *name) {
                continue;
            }
            snap.insert(name.clone(), store.rows.clone());
        }
        snap
    }

    /// Compute exact per-table `TableDelta`s against a pre-execution snapshot.
    #[must_use]
    pub(crate) fn compute_table_deltas(
        &self,
        before: &TableSnapshot,
        key_mode: JsonKeyMode,
    ) -> Vec<TableDelta> {
        let mut names: Vec<&String> = before.keys().collect();
        names.sort();
        let mut deltas = Vec::new();

        for name in names {
            let Some(before_rows) = before.get(name) else {
                continue;
            };
            let Some(store) = self.db.tables.get(name) else {
                continue;
            };
            let schema = &store.schema;
            let after_rows = &store.rows;

            let mut inserted = Vec::new();
            let mut updated = Vec::new();
            let mut deleted = Vec::new();

            for ar in after_rows {
                match before_rows.iter().find(|br| rows_same_key(schema, br, ar)) {
                    None => inserted.push(row_to_external_json(schema, ar, key_mode)),
                    Some(br) if !rows_all_fields_eq(br, ar) => {
                        updated.push(row_to_external_json(schema, ar, key_mode));
                    }
                    Some(_) => {}
                }
            }

            for br in before_rows {
                if !after_rows.iter().any(|ar| rows_same_key(schema, br, ar)) {
                    deleted.push(row_to_external_json(schema, br, key_mode));
                }
            }

            if !inserted.is_empty() || !updated.is_empty() || !deleted.is_empty() {
                deltas.push(TableDelta {
                    table: schema.name.clone(),
                    external_name: schema.external_name.clone(),
                    inserted,
                    updated,
                    deleted,
                });
            }
        }
        deltas
    }

    /// Snapshot all currently registered tables (used before execution to compute deltas).
    #[must_use]
    pub fn snapshot_all_tables(&self) -> TableSnapshot {
        self.snapshot_tables(false)
    }

    /// Compute exact per-table `TableDelta`s against a pre-execution snapshot.
    #[must_use]
    pub fn compute_all_table_deltas(
        &self,
        before: &TableSnapshot,
        key_mode: JsonKeyMode,
    ) -> Vec<TableDelta> {
        self.compute_table_deltas(before, key_mode)
    }

    /// Export all current rows of a registered table as JSON (using `external_field_names` if set).
    #[must_use]
    pub fn export_table_rows_json(
        &self,
        table_name: &str,
        key_mode: JsonKeyMode,
    ) -> Option<Vec<serde_json::Value>> {
        let key = self.find_registered_table_name(table_name)?;
        let store = self.db.tables.get(&key)?;
        Some(
            store
                .rows
                .iter()
                .map(|r| row_to_external_json(&store.schema, r, key_mode))
                .collect(),
        )
    }

    /// Invoke any public static (`CLASS-METHODS`) or instance (`METHODS`) ABAP Cloud method
    /// with JSON-encoded `IMPORTING` / `CHANGING` parameters and capture typed `RETURNING`,
    /// `EXPORTING`, `CHANGING`, console output, and database `TableDelta`s.
    pub fn invoke_script_method(
        &mut self,
        class_name: &str,
        method_name: &str,
        params: &HashMap<String, serde_json::Value>,
        key_mode: JsonKeyMode,
    ) -> ScriptInvokeResult {
        let cls_up = class_name.trim().to_ascii_uppercase();
        let meth_up = method_name.trim().to_ascii_uppercase();
        let loc = SourceLoc::synthetic(&cls_up);

        let track_only_extra = !self.program.extra_tables.is_empty();
        let before_snap = self.snapshot_tables(track_only_extra);

        match self.invoke_script_method_inner(&cls_up, &meth_up, params, key_mode, &loc) {
            Ok(out) => {
                let table_deltas = self.compute_table_deltas(&before_snap, key_mode);
                let plain_console = self.console.plain_text();
                ScriptInvokeResult {
                    ok: true,
                    returning: out.returning,
                    exporting: out.exporting,
                    changing: out.changing,
                    table_deltas,
                    console: self.console.clone(),
                    plain_console,
                    sy: self.sy.clone(),
                    fuel_used: self.config.max_fuel.saturating_sub(self.fuel_left),
                    rap_events: self.rap_events.clone(),
                    pending_http_request: None,
                    runtime_error: None,
                }
            }
            Err(sig) => {
                let pending = self.pending_http_request.clone();
                let rerr = if pending.is_some() {
                    None
                } else {
                    Some(self.signal_to_runtime_error(sig))
                };
                let plain_console = self.console.plain_text();
                ScriptInvokeResult {
                    ok: false,
                    returning: None,
                    exporting: HashMap::new(),
                    changing: HashMap::new(),
                    table_deltas: Vec::new(),
                    console: self.console.clone(),
                    plain_console,
                    sy: self.sy.clone(),
                    fuel_used: self.config.max_fuel.saturating_sub(self.fuel_left),
                    rap_events: self.rap_events.clone(),
                    pending_http_request: pending,
                    runtime_error: rerr,
                }
            }
        }
    }

    fn invoke_script_method_inner(
        &mut self,
        cls_up: &str,
        meth_up: &str,
        params: &HashMap<String, serde_json::Value>,
        key_mode: JsonKeyMode,
        loc: &SourceLoc,
    ) -> Result<MethodCallOutput, VmSignal> {
        self.ensure_class_initialized(cls_up, loc)?;

        let Some((defining_cls, resolved_mname)) = self.resolve_method(cls_up, cls_up, meth_up)
        else {
            return Err(self.raise_system_exception(
                "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                format!("Method `{meth_up}` not found on class `{cls_up}`"),
                loc,
            ));
        };

        let sig = self
            .program
            .classes
            .get(&defining_cls)
            .and_then(|c| c.methods.get(&resolved_mname))
            .map(|m| m.sig.clone())
            .ok_or_else(|| {
                self.raise_system_exception(
                    "CX_SY_DYN_CALL_ILLEGAL_METHOD",
                    format!("Method `{resolved_mname}` missing on `{defining_cls}`"),
                    loc,
                )
            })?;

        let me_id = if sig.is_static {
            None
        } else {
            Some(self.instantiate_object(cls_up, &[], loc)?)
        };

        // Build synthetic host caller frame so EXPORTING & CHANGING writebacks land in locals.
        let mut host_locals: HashMap<String, AbapValue> = HashMap::new();
        let mut call_args: Vec<HirCallArg> = Vec::new();
        let mut out_params: Vec<(String, ParamKind, String)> = Vec::new();
        let mut has_returning = false;

        // Normalize incoming param keys for ergonomic camelCase / snake_case / IV_* matching.
        let find_input_param = |abap_param: &str| -> Option<&serde_json::Value> {
            let norm = normalize_param_key(abap_param);
            if let Some((_, v)) = params.iter().find(|(k, _)| normalize_param_key(k) == norm) {
                return Some(v);
            }
            // Also allow SAP Hungarian prefix stripping (`IV_BOOK_ID` -> `bookId`, `IS_DATA` -> `data`, `IT_ITEMS` -> `items`).
            for prefix in ["IV_", "IS_", "IT_", "I_", "CV_", "CS_", "CT_", "C_"] {
                if let Some(stripped) = abap_param.strip_prefix(prefix) {
                    let norm_s = normalize_param_key(stripped);
                    if let Some((_, v)) = params
                        .iter()
                        .find(|(k, _)| normalize_param_key(k) == norm_s)
                    {
                        return Some(v);
                    }
                }
            }
            None
        };

        let importing_count = sig
            .params
            .iter()
            .filter(|p| p.kind == ParamKind::Importing && !is_console_param(&p.ty))
            .count();

        for p in &sig.params {
            match p.kind {
                ParamKind::Returning => {
                    has_returning = true;
                }
                ParamKind::Importing => {
                    if is_console_param(&p.ty) {
                        let out_ref = AbapValue::ObjRef {
                            class_name: "IF_OO_ADT_CLASSRUN_OUT".into(),
                            target: Some(self.console_obj_id),
                        };
                        call_args.push(HirCallArg {
                            name: Some(p.name.clone()),
                            expr: HirExpr::Literal(out_ref),
                            target_place: None,
                        });
                        continue;
                    }
                    let matched = find_input_param(&p.name).cloned().or_else(|| {
                        // Convenience: if method takes a single IMPORTING struct param and caller passed
                        // the struct's fields directly at the top level (e.g. CAP `req.data`), map the whole object!
                        if importing_count == 1
                            && matches!(p.ty, AbapType::Struct(_))
                            && !params.is_empty()
                        {
                            let obj: serde_json::Map<String, serde_json::Value> =
                                params.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                            Some(serde_json::Value::Object(obj))
                        } else {
                            None
                        }
                    });
                    if let Some(jv) = matched {
                        let coerced = json_to_abap_value(&jv, &p.ty);
                        call_args.push(HirCallArg {
                            name: Some(p.name.clone()),
                            expr: HirExpr::Literal(coerced),
                            target_place: None,
                        });
                    }
                }
                ParamKind::Exporting | ParamKind::Changing => {
                    let slot_name = format!("__HOST_OUT_{}", p.name);
                    let init_val = if p.kind == ParamKind::Changing {
                        if let Some(jv) = find_input_param(&p.name) {
                            json_to_abap_value(jv, &p.ty)
                        } else {
                            AbapValue::initial_for(&p.ty)
                        }
                    } else {
                        AbapValue::initial_for(&p.ty)
                    };
                    host_locals.insert(slot_name.clone(), init_val);
                    call_args.push(HirCallArg {
                        name: Some(p.name.clone()),
                        expr: HirExpr::Var(slot_name.clone()),
                        target_place: Some(HirPlace::Ident {
                            name: slot_name.clone(),
                            inline_decl: false,
                            is_final: false,
                        }),
                    });
                    out_params.push((p.name.clone(), p.kind, slot_name));
                }
            }
        }

        self.push_host_frame("__HOST_SCRIPT", host_locals, loc.clone());
        let call_res = self.invoke_method(me_id, cls_up, cls_up, meth_up, &call_args, loc);
        let popped_frame = self.frames.pop();
        let ret_val = call_res?;

        let ui2_mode = key_mode.as_ui2_mode();
        let returning = if has_returning {
            Some(abap_to_json_value(&ret_val, ui2_mode, false))
        } else {
            None
        };

        let mut exporting = HashMap::new();
        let mut changing = HashMap::new();
        if let Some(frame) = popped_frame {
            for (pname, kind, slot_name) in out_params {
                if let Some(val) = frame.get_local(&slot_name) {
                    let jv = abap_to_json_value(val, ui2_mode, false);
                    let key = format_json_key(&pname, ui2_mode);
                    match kind {
                        ParamKind::Exporting => {
                            exporting.insert(key, jv);
                        }
                        ParamKind::Changing => {
                            changing.insert(key, jv);
                        }
                        _ => {}
                    }
                }
            }
        }

        Ok(MethodCallOutput {
            returning,
            exporting,
            changing,
        })
    }
}

fn is_console_param(ty: &AbapType) -> bool {
    matches!(ty, AbapType::ObjRef(c) if c.eq_ignore_ascii_case("IF_OO_ADT_CLASSRUN_OUT"))
}
