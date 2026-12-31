//! Stateless UTF-8 JSON facade for the ABAP Cloud Playground WASM worker, SAGE, and MCP tools.
//!
//! Zero OS, filesystem, or network dependencies.

#![deny(unsafe_code)]

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
pub mod wasm;

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};

use abap_cloud_aff::{AffObjectType, DEFAULT_PACKAGE, scaffold_object, validate_object_creation};
use abap_cloud_hir::{
    AppliedQuickFix, CloudDiagnostic, DefinitionLocation, ExecutionMode, ExternalTableDef,
    HighlightSpan, HoverInfo, ReferenceLocation, SignatureHelp, SourceFileInput, apply_quick_fixes,
    complete_at, expand_scratchpad_to_adt_class, find_definition_at, find_references_at,
    format_source, highlight_source, hover_at, lower_workspace, lower_workspace_with_tables,
    signature_help_at,
};
use abap_cloud_vm::{
    CompiledProgram, ConsoleEntry, DataPreviewResult, DebugSessionTrace, ExecutionResult,
    HARD_MAX_PREVIEW_ROWS, HARD_MAX_TRACE_STEPS, HttpInvokeResult, HttpRequestData, JsonKeyMode,
    ODataServiceInfo, RapRaisedEvent, RuntimeContext, ScriptInvokeResult, SqlDialect, TableDelta,
    Vm, VmConfig, analyze_method_table_access, compile_dml_delta_to_sql,
    compile_query_plan_with_string_params, compile_workspace, disassemble_program,
};
use serde::{Deserialize, Serialize};

/// User-friendly runtime context accepted by `runWorkspaceJson`, `debugWorkspaceJson`,
/// and `previewEntityJson`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmRuntimeContext {
    #[serde(default, alias = "uname")]
    pub user: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default, alias = "datum")]
    pub date: Option<String>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default, alias = "langu")]
    pub locale: Option<String>,
    #[serde(default, alias = "mandt")]
    pub tenant: Option<String>,
    #[serde(default)]
    pub uzeit: Option<String>,
    #[serde(default)]
    pub sysid: Option<String>,
    #[serde(default)]
    pub uuid_seed: Option<u64>,
    #[serde(default)]
    pub seed_dmo: Option<bool>,
}

/// Optional ABAP Unit test filter (`{ className?, methodName? }` or `{ testClass?, testMethod? }`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnitTestFilter {
    #[serde(default, alias = "testClass")]
    pub class_name: Option<String>,
    #[serde(default, alias = "testMethod")]
    pub method_name: Option<String>,
}

fn normalize_abap_date(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() == 10 && bytes[4] == b'-' && bytes[7] == b'-' {
        Some(format!(
            "{}{}{}",
            &trimmed[0..4],
            &trimmed[5..7],
            &trimmed[8..10]
        ))
    } else {
        Some(trimmed.to_owned())
    }
}

fn build_vm_with_wasm_context<'p>(
    prog: &'p CompiledProgram,
    cfg: VmConfig,
    wasm_ctx: Option<&WasmRuntimeContext>,
) -> Vm<'p> {
    let Some(ctx) = wasm_ctx else {
        return Vm::new(prog, cfg);
    };
    let norm_date = ctx.date.as_deref().and_then(normalize_abap_date);
    let langu = ctx
        .locale
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.chars().next())
        .map(|c| c.to_ascii_uppercase().to_string());
    let rt_ctx = RuntimeContext {
        uname: ctx
            .user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        mandt: ctx
            .tenant
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        datum: norm_date.clone(),
        uzeit: ctx
            .uzeit
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        langu,
        sysid: ctx
            .sysid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        uuid_seed: ctx.uuid_seed,
        seed_dmo: ctx.seed_dmo.unwrap_or(true),
        roles: ctx.roles.clone(),
        ..RuntimeContext::default()
    };
    let mut vm = Vm::with_context(prog, cfg, &rt_ctx);
    if let Some(d) = norm_date {
        vm.set_user_date(d);
    }
    if let Some(tz) = ctx
        .timezone
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        vm.set_user_timezone(tz);
    }
    vm
}

fn resolve_test_filter<'a>(
    test_class: Option<&'a str>,
    test_method: Option<&'a str>,
    test_filter: Option<&'a UnitTestFilter>,
) -> (Option<&'a str>, Option<&'a str>) {
    let cls = test_class
        .or_else(|| test_filter.and_then(|f| f.class_name.as_deref()))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let meth = test_method
        .or_else(|| test_filter.and_then(|f| f.method_name.as_deref()))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    (cls, meth)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRequest {
    pub files: Vec<SourceFileInput>,
    #[serde(default)]
    pub run_unit_tests: bool,
    #[serde(default)]
    pub test_class: Option<String>,
    #[serde(default)]
    pub test_method: Option<String>,
    #[serde(default)]
    pub test_filter: Option<UnitTestFilter>,
    #[serde(default)]
    pub max_fuel: Option<u64>,
    #[serde(default)]
    pub max_heap_objects: Option<usize>,
    #[serde(default)]
    pub tables: HashMap<String, Vec<serde_json::Value>>,
    #[serde(default)]
    pub entry_class: Option<String>,
    #[serde(default)]
    pub active_file: Option<String>,
    #[serde(default)]
    pub context: Option<WasmRuntimeContext>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckResponse {
    pub ok: bool,
    pub mode: ExecutionMode,
    pub entrypoint_class: Option<String>,
    pub test_classes: Vec<String>,
    pub diagnostics: Vec<CloudDiagnostic>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunResponse {
    pub ok: bool,
    pub diagnostics: Vec<CloudDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plain_console: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table_deltas: Vec<TableDelta>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub updated_tables: HashMap<String, Vec<serde_json::Value>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpandRequest {
    pub snippet: String,
    #[serde(default = "default_demo_class_name")]
    pub class_name: String,
}

fn default_demo_class_name() -> String {
    "zcl_playground_demo".into()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpandResponse {
    pub class_name: String,
    pub source: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DisasmResponse {
    pub ok: bool,
    pub diagnostics: Vec<CloudDiagnostic>,
    pub disassembly: String,
}

fn err_json(msg: impl Into<String>) -> String {
    serde_json::json!({
        "ok": false,
        "error": msg.into()
    })
    .to_string()
}

/// Fast `< 2 ms` syntax + ABAP Cloud Gatekeeper check for live editor markers and Quick Fixes.
#[must_use]
pub fn check_workspace_json(req_json: &str) -> String {
    let req: WorkspaceRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid check request JSON: {e}")),
    };
    let ws = lower_workspace(&req.files);
    let resp = CheckResponse {
        ok: !ws.has_errors(),
        mode: ws.mode,
        entrypoint_class: ws.entrypoint_class,
        test_classes: ws.test_classes,
        diagnostics: ws.diagnostics,
    };
    serde_json::to_string(&resp).unwrap_or_else(|e| err_json(e.to_string()))
}

fn export_mutated_tables(
    vm: &Vm<'_>,
    deltas: &[TableDelta],
) -> HashMap<String, Vec<serde_json::Value>> {
    let mut out = HashMap::new();
    for delta in deltas {
        if let Some(rows) = vm.export_table_rows_json(&delta.table, JsonKeyMode::Upper) {
            out.insert(delta.table.clone(), rows);
        }
    }
    out
}

/// Compile and execute workspace inside the fuel-capped ABAP Cloud VM.
#[must_use]
pub fn run_workspace_json(req_json: &str) -> String {
    let req: WorkspaceRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid run request JSON: {e}")),
    };
    let ws = lower_workspace(&req.files);
    if ws.has_errors() {
        let resp = RunResponse {
            ok: false,
            diagnostics: ws.diagnostics,
            execution: None,
            plain_console: None,
            table_deltas: Vec::new(),
            updated_tables: HashMap::new(),
        };
        return serde_json::to_string(&resp).unwrap_or_else(|e| err_json(e.to_string()));
    }

    let mut cfg = VmConfig::default();
    if let Some(f) = req.max_fuel {
        cfg.max_fuel = f;
    }
    if let Some(h) = req.max_heap_objects {
        cfg.max_heap_objects = h;
    }
    let cfg = cfg.clamped();

    let (filter_class, filter_method) = resolve_test_filter(
        req.test_class.as_deref(),
        req.test_method.as_deref(),
        req.test_filter.as_ref(),
    );

    let mut prog = compile_workspace(&ws);
    if req.run_unit_tests
        && let Some(fc) = filter_class
    {
        prog.test_classes.retain(|tc| tc.eq_ignore_ascii_case(fc));
    }
    let entry_cls = prog.resolve_entrypoint(req.entry_class.as_deref(), req.active_file.as_deref());
    let mut vm = build_vm_with_wasm_context(&prog, cfg, req.context.as_ref());
    if !req.tables.is_empty() {
        vm.load_table_rows(&req.tables);
    }
    let before_snap = (!req.run_unit_tests).then(|| vm.snapshot_all_tables());
    let mut exec = vm.execute_with_entrypoint(entry_cls.as_deref(), req.run_unit_tests);
    if req.run_unit_tests && (filter_class.is_some() || filter_method.is_some()) {
        exec.unit_tests.retain(|u| {
            let class_ok = filter_class.is_none_or(|fc| u.class_name.eq_ignore_ascii_case(fc));
            let method_ok = filter_method.is_none_or(|fm| u.method_name.eq_ignore_ascii_case(fm));
            class_ok && method_ok
        });
    }
    let plain = exec.console.plain_text();
    let ok = exec.runtime_error.is_none() && exec.unit_tests.iter().all(|u| u.passed);
    let (table_deltas, updated_tables) = if ok && let Some(snap) = &before_snap {
        let deltas = vm.compute_all_table_deltas(snap, JsonKeyMode::CamelCase);
        let updated = export_mutated_tables(&vm, &deltas);
        (deltas, updated)
    } else {
        (Vec::new(), HashMap::new())
    };

    let resp = RunResponse {
        ok,
        diagnostics: ws.diagnostics,
        execution: Some(exec),
        plain_console: Some(plain),
        table_deltas,
        updated_tables,
    };
    serde_json::to_string(&resp).unwrap_or_else(|e| err_json(e.to_string()))
}

/// Convert a Scratchpad snippet into a full `CLASS ... INTERFACES if_oo_adt_classrun` source.
#[must_use]
pub fn expand_scratchpad_json(req_json: &str) -> String {
    let req: ExpandRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid expand request JSON: {e}")),
    };
    let source = expand_scratchpad_to_adt_class(&req.snippet, &req.class_name);
    serde_json::to_string(&ExpandResponse {
        class_name: req.class_name,
        source,
    })
    .unwrap_or_else(|e| err_json(e.to_string()))
}

/// Disassemble compiled VM bytecode for inspection in playground or CLI.
#[must_use]
pub fn disassemble_workspace_json(req_json: &str) -> String {
    let req: WorkspaceRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid disassemble request JSON: {e}")),
    };
    let ws = lower_workspace(&req.files);
    let ok = !ws.has_errors();
    let disassembly = if ok {
        let prog = compile_workspace(&ws);
        disassemble_program(&prog)
    } else {
        String::new()
    };
    serde_json::to_string(&DisasmResponse {
        ok,
        diagnostics: ws.diagnostics,
        disassembly,
    })
    .unwrap_or_else(|e| err_json(e.to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HighlightRequest {
    pub file_name: String,
    pub content: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HighlightResponse {
    pub spans: Vec<HighlightSpan>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CursorRequest {
    pub files: Vec<SourceFileInput>,
    pub active_file: String,
    pub utf16_offset: u32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HoverResponse {
    pub hover: Option<HoverInfo>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FormatResponse {
    pub formatted: String,
}

/// `Shift+F1` ABAP Cloud & CDS Pretty Printer (`< 1 ms`).
#[must_use]
pub fn format_source_json(req_json: &str) -> String {
    let req: HighlightRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid format request JSON: {e}")),
    };
    let formatted = format_source(&req.file_name, &req.content);
    serde_json::to_string(&FormatResponse { formatted }).unwrap_or_else(|e| err_json(e.to_string()))
}

/// Context-sensitive semantic token highlighting for ABAP and all 5 CDS dialects (`< 1 ms`).
#[must_use]
pub fn highlight_source_json(req_json: &str) -> String {
    let req: HighlightRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid highlight request JSON: {e}")),
    };
    let spans = highlight_source(&req.file_name, &req.content);
    serde_json::to_string(&HighlightResponse { spans }).unwrap_or_else(|e| err_json(e.to_string()))
}

/// Context-aware ABAP Cloud & CDS code completion (`->`, `=>`, `-`, `[...]`, `VALUE`, keywords).
#[must_use]
pub fn complete_at_json(req_json: &str) -> String {
    let req: CursorRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid completion request JSON: {e}")),
    };
    let resp = complete_at(&req.files, &req.active_file, req.utf16_offset);
    serde_json::to_string(&resp).unwrap_or_else(|e| err_json(e.to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewRequest {
    pub files: Vec<SourceFileInput>,
    #[serde(default)]
    pub entity_name: Option<String>,
    #[serde(default)]
    pub params: std::collections::HashMap<String, String>,
    #[serde(default = "default_preview_limit")]
    pub max_rows: usize,
    #[serde(default)]
    pub tables: HashMap<String, Vec<serde_json::Value>>,
    #[serde(default)]
    pub context: Option<WasmRuntimeContext>,
    #[serde(default)]
    pub privileged_access: Option<bool>,
}

fn default_preview_limit() -> usize {
    100
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewResponse {
    pub ok: bool,
    pub diagnostics: Vec<CloudDiagnostic>,
    pub available_entities: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<DataPreviewResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn build_dcl_preview_helper_abap(
    entity_name: &str,
    params: &HashMap<String, String>,
    max_rows: usize,
) -> Result<String, String> {
    let trimmed = entity_name.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '/'))
    {
        return Err(format!("Invalid entity name for preview: `{entity_name}`"));
    }
    let param_clause = if params.is_empty() {
        String::new()
    } else {
        let mut pairs: Vec<(&String, &String)> = params.iter().collect();
        pairs.sort_by(|a, b| a.0.cmp(b.0));
        let mut rendered = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            let pk = k.trim();
            if pk.is_empty() || !pk.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(format!("Invalid CDS view parameter name: `{k}`"));
            }
            let escaped = v.replace('\'', "''");
            rendered.push(format!("{pk} = '{escaped}'"));
        }
        format!("( {} )", rendered.join(", "))
    };
    Ok(format!(
        "CLASS zcl_wasm_dcl_preview DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\nCLASS zcl_wasm_dcl_preview IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    SELECT FROM {trimmed}{param_clause}\n      FIELDS *\n      INTO TABLE @DATA(lt_preview)\n      UP TO {max_rows} ROWS.\n    out->write( lt_preview ).\n  ENDMETHOD.\nENDCLASS.\n"
    ))
}

/// Execute ADT-style `F8` Data Preview on a workspace CDS View Entity or `/DMO/*` database table.
///
/// Defaults to `privilegedAccess: true` for ADT F8 compatibility; pass `privilegedAccess: false`
/// together with `context` (`user`, `roles`, ...) to enforce CDS DCL row-level authorization.
#[must_use]
pub fn preview_entity_json(req_json: &str) -> String {
    let req: PreviewRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid preview request JSON: {e}")),
    };
    let ws = lower_workspace(&req.files);
    let mut available_entities: Vec<String> = ws.cds_views.iter().map(|v| v.name.clone()).collect();
    for s in abap_cloud_hir::builtin_dmo_schemas() {
        available_entities.push(s.name);
    }

    if ws.has_errors() {
        return serde_json::to_string(&PreviewResponse {
            ok: false,
            diagnostics: ws.diagnostics,
            available_entities,
            preview: None,
            error: Some("Fix workspace syntax/Cloud errors before running Data Preview.".into()),
        })
        .unwrap_or_else(|e| err_json(e.to_string()));
    }

    let target_entity = req
        .entity_name
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ws.cds_views.first().map(|v| v.name.clone()))
        .unwrap_or_else(|| "/DMO/TRAVEL".into());
    let clamped_rows = req.max_rows.clamp(1, HARD_MAX_PREVIEW_ROWS);
    let privileged = req.privileged_access.unwrap_or(true);

    let prog = compile_workspace(&ws);
    if privileged {
        let mut vm = build_vm_with_wasm_context(&prog, VmConfig::default(), req.context.as_ref());
        if !req.tables.is_empty() {
            vm.load_table_rows(&req.tables);
        }
        return match vm.preview_entity(&target_entity, &req.params, clamped_rows) {
            Ok(prev) => serde_json::to_string(&PreviewResponse {
                ok: true,
                diagnostics: ws.diagnostics,
                available_entities,
                preview: Some(prev),
                error: None,
            })
            .unwrap_or_else(|e| err_json(e.to_string())),
            Err(rerr) => serde_json::to_string(&PreviewResponse {
                ok: false,
                diagnostics: ws.diagnostics,
                available_entities,
                preview: None,
                error: Some(format!("{}: {}", rerr.exception_class, rerr.message)),
            })
            .unwrap_or_else(|e| err_json(e.to_string())),
        };
    }

    // Non-privileged preview (`privilegedAccess: false`): fetch column metadata via privileged 1-row
    // schema probe, then run an unprivileged ABAP SQL `SELECT` so CDS DCL rules apply!
    let mut meta_vm = build_vm_with_wasm_context(&prog, VmConfig::default(), req.context.as_ref());
    if !req.tables.is_empty() {
        meta_vm.load_table_rows(&req.tables);
    }
    let meta = match meta_vm.preview_entity(&target_entity, &req.params, 1) {
        Ok(m) => m,
        Err(rerr) => {
            return serde_json::to_string(&PreviewResponse {
                ok: false,
                diagnostics: ws.diagnostics,
                available_entities,
                preview: None,
                error: Some(format!("{}: {}", rerr.exception_class, rerr.message)),
            })
            .unwrap_or_else(|e| err_json(e.to_string()));
        }
    };

    let helper_src = match build_dcl_preview_helper_abap(&target_entity, &req.params, clamped_rows)
    {
        Ok(src) => src,
        Err(msg) => {
            return serde_json::to_string(&PreviewResponse {
                ok: false,
                diagnostics: ws.diagnostics,
                available_entities,
                preview: None,
                error: Some(msg),
            })
            .unwrap_or_else(|e| err_json(e.to_string()));
        }
    };
    let mut preview_files = req.files;
    preview_files.push(SourceFileInput {
        name: "zcl_wasm_dcl_preview.clas.abap".into(),
        content: helper_src,
    });
    let dcl_ws = lower_workspace(&preview_files);
    if dcl_ws.has_errors() {
        return serde_json::to_string(&PreviewResponse {
            ok: false,
            diagnostics: ws.diagnostics,
            available_entities,
            preview: None,
            error: Some(format!(
                "Failed to compile DCL-enforced preview query for `{target_entity}`."
            )),
        })
        .unwrap_or_else(|e| err_json(e.to_string()));
    }
    let dcl_prog = compile_workspace(&dcl_ws);
    let mut dcl_vm =
        build_vm_with_wasm_context(&dcl_prog, VmConfig::default(), req.context.as_ref());
    if !req.tables.is_empty() {
        dcl_vm.load_table_rows(&req.tables);
    }
    let exec = dcl_vm.execute_with_entrypoint(Some("ZCL_WASM_DCL_PREVIEW"), false);
    if let Some(rerr) = exec.runtime_error {
        return serde_json::to_string(&PreviewResponse {
            ok: false,
            diagnostics: ws.diagnostics,
            available_entities,
            preview: None,
            error: Some(format!("{}: {}", rerr.exception_class, rerr.message)),
        })
        .unwrap_or_else(|e| err_json(e.to_string()));
    }
    let rows = exec
        .console
        .entries
        .into_iter()
        .find_map(|entry| match entry {
            ConsoleEntry::Table { rows, .. } => Some(rows),
            _ => None,
        })
        .unwrap_or_default();
    let row_count = rows.len();
    serde_json::to_string(&PreviewResponse {
        ok: true,
        diagnostics: ws.diagnostics,
        available_entities,
        preview: Some(DataPreviewResult {
            entity_name: meta.entity_name,
            label: meta.label,
            columns: meta.columns,
            rows,
            row_count,
            fuel_used: exec.fuel_used,
        }),
        error: None,
    })
    .unwrap_or_else(|e| err_json(e.to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugRequest {
    pub files: Vec<SourceFileInput>,
    #[serde(default)]
    pub run_unit_tests: bool,
    #[serde(default)]
    pub test_class: Option<String>,
    #[serde(default)]
    pub test_method: Option<String>,
    #[serde(default)]
    pub test_filter: Option<UnitTestFilter>,
    #[serde(default)]
    pub max_fuel: Option<u64>,
    #[serde(default = "default_max_trace_steps")]
    pub max_trace_steps: usize,
    #[serde(default)]
    pub tables: HashMap<String, Vec<serde_json::Value>>,
    #[serde(default)]
    pub entry_class: Option<String>,
    #[serde(default)]
    pub active_file: Option<String>,
    #[serde(default)]
    pub context: Option<WasmRuntimeContext>,
}

fn default_max_trace_steps() -> usize {
    1_000
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugResponse {
    pub ok: bool,
    pub diagnostics: Vec<CloudDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace: Option<DebugSessionTrace>,
}

/// Compile and execute workspace while capturing a deterministic Time-Travel Debugger trace.
#[must_use]
pub fn debug_workspace_json(req_json: &str) -> String {
    let req: DebugRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid debug request JSON: {e}")),
    };
    let ws = lower_workspace(&req.files);
    if ws.has_errors() {
        return serde_json::to_string(&DebugResponse {
            ok: false,
            diagnostics: ws.diagnostics,
            trace: None,
        })
        .unwrap_or_else(|e| err_json(e.to_string()));
    }

    let mut cfg = VmConfig::default();
    if let Some(f) = req.max_fuel {
        cfg.max_fuel = f;
    }
    let cfg = cfg.clamped();

    let (filter_class, filter_method) = resolve_test_filter(
        req.test_class.as_deref(),
        req.test_method.as_deref(),
        req.test_filter.as_ref(),
    );

    let mut prog = compile_workspace(&ws);
    if req.run_unit_tests
        && let Some(fc) = filter_class
    {
        prog.test_classes.retain(|tc| tc.eq_ignore_ascii_case(fc));
    }
    let entry_cls = prog.resolve_entrypoint(req.entry_class.as_deref(), req.active_file.as_deref());
    let mut vm = build_vm_with_wasm_context(&prog, cfg, req.context.as_ref());
    if !req.tables.is_empty() {
        vm.load_table_rows(&req.tables);
    }
    let mut trace = vm.execute_with_trace_and_entrypoint(
        entry_cls.as_deref(),
        req.run_unit_tests,
        req.max_trace_steps.clamp(10, HARD_MAX_TRACE_STEPS),
    );
    if req.run_unit_tests && (filter_class.is_some() || filter_method.is_some()) {
        trace.execution.unit_tests.retain(|u| {
            let class_ok = filter_class.is_none_or(|fc| u.class_name.eq_ignore_ascii_case(fc));
            let method_ok = filter_method.is_none_or(|fm| u.method_name.eq_ignore_ascii_case(fm));
            class_ok && method_ok
        });
    }
    let ok = trace.execution.runtime_error.is_none();

    serde_json::to_string(&DebugResponse {
        ok,
        diagnostics: ws.diagnostics,
        trace: Some(trace),
    })
    .unwrap_or_else(|e| err_json(e.to_string()))
}

/// Rich hover type & structure-field lookup at UTF-16 cursor position.
#[must_use]
pub fn hover_at_json(req_json: &str) -> String {
    let req: CursorRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid hover request JSON: {e}")),
    };
    let hover = hover_at(&req.files, &req.active_file, req.utf16_offset);
    serde_json::to_string(&HoverResponse { hover }).unwrap_or_else(|e| err_json(e.to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PositionRequest {
    pub files: Vec<SourceFileInput>,
    #[serde(alias = "fileName", alias = "targetFile")]
    pub active_file: String,
    pub line: u32,
    pub column: u32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefinitionResponse {
    pub definition: Option<DefinitionLocation>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferencesResponse {
    pub references: Vec<ReferenceLocation>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureHelpResponse {
    pub signature_help: Option<SignatureHelp>,
}

/// Workspace-wide `F3` Go-to-Definition lookup at a 1-based `(line, column)` cursor position.
#[must_use]
pub fn find_definition_at_json(req_json: &str) -> String {
    let req: PositionRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid findDefinitionAt request JSON: {e}")),
    };
    let definition = find_definition_at(&req.files, &req.active_file, req.line, req.column);
    serde_json::to_string(&DefinitionResponse { definition })
        .unwrap_or_else(|e| err_json(e.to_string()))
}

/// Workspace-wide `Ctrl+Shift+G` Where-Used / Find All References at a 1-based `(line, column)` cursor position.
#[must_use]
pub fn find_references_at_json(req_json: &str) -> String {
    let req: PositionRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid findReferencesAt request JSON: {e}")),
    };
    let references = find_references_at(&req.files, &req.active_file, req.line, req.column);
    serde_json::to_string(&ReferencesResponse { references })
        .unwrap_or_else(|e| err_json(e.to_string()))
}

/// Context-aware Signature Help for the innermost unclosed call at a 1-based `(line, column)` cursor position.
#[must_use]
pub fn signature_help_at_json(req_json: &str) -> String {
    let req: PositionRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid signatureHelpAt request JSON: {e}")),
    };
    let signature_help = signature_help_at(&req.files, &req.active_file, req.line, req.column);
    serde_json::to_string(&SignatureHelpResponse { signature_help })
        .unwrap_or_else(|e| err_json(e.to_string()))
}

// ─── Quick Fixes & AFF Object Scaffolding Exports ────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyQuickFixesRequest {
    pub files: Vec<SourceFileInput>,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub codes: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchedFile {
    pub name: String,
    pub content: String,
    pub applied: Vec<AppliedQuickFix>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyQuickFixesResponse {
    pub ok: bool,
    pub patched_files: Vec<PatchedFile>,
    pub applied_count: usize,
}

/// Apply deterministic ABAP Cloud Gatekeeper Quick Fixes across workspace files (optionally
/// filtered by `fileName` and/or diagnostic `codes`).
#[must_use]
pub fn apply_quick_fixes_json(req_json: &str) -> String {
    let req: ApplyQuickFixesRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid applyQuickFixes request JSON: {e}")),
    };
    let ws = lower_workspace(&req.files);
    let mut diags_by_file: HashMap<String, Vec<CloudDiagnostic>> = HashMap::new();
    for d in ws.diagnostics {
        diags_by_file.entry(d.loc.file.clone()).or_default().push(d);
    }

    let target_file = req
        .file_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut patched_files = Vec::new();
    let mut applied_count = 0usize;

    for f in &req.files {
        if let Some(tf) = target_file
            && !f.name.eq_ignore_ascii_case(tf)
        {
            continue;
        }
        let Some(file_diags) = diags_by_file.remove(&f.name) else {
            continue;
        };
        let (updated, applied) = apply_quick_fixes(&f.content, &file_diags, &req.codes);
        if !applied.is_empty() {
            applied_count += applied.len();
            patched_files.push(PatchedFile {
                name: f.name.clone(),
                content: updated,
                applied,
            });
        }
    }

    serde_json::to_string(&ApplyQuickFixesResponse {
        ok: true,
        patched_files,
        applied_count,
    })
    .unwrap_or_else(|e| err_json(e.to_string()))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectTypeInfo {
    pub code: &'static str,
    pub description: &'static str,
    pub default_extension: String,
    pub acds_extension: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListObjectTypesResponse {
    pub ok: bool,
    pub object_types: Vec<ObjectTypeInfo>,
}

/// List all creatable ABAP Cloud AFF object types with code, description, and default extension.
#[must_use]
pub fn list_object_types_json() -> String {
    let object_types = AffObjectType::all()
        .iter()
        .map(|ty| ObjectTypeInfo {
            code: ty.code(),
            description: ty.description(),
            default_extension: ty
                .main_file_name("x", false)
                .strip_prefix('x')
                .unwrap_or_default()
                .to_owned(),
            acds_extension: ty
                .main_file_name("x", true)
                .strip_prefix('x')
                .unwrap_or_default()
                .to_owned(),
        })
        .collect();
    serde_json::to_string(&ListObjectTypesResponse {
        ok: true,
        object_types,
    })
    .unwrap_or_else(|e| err_json(e.to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateObjectCreationRequest {
    pub object_type: String,
    pub object_name: String,
    #[serde(default)]
    pub package: Option<String>,
}

/// Validate a candidate ABAP Cloud object name and package against playground namespace rules.
#[must_use]
pub fn validate_object_creation_json(req_json: &str) -> String {
    let req: ValidateObjectCreationRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid validateObjectCreation request JSON: {e}")),
    };
    let Some(obj_type) = AffObjectType::parse(&req.object_type) else {
        return serde_json::json!({
            "ok": false,
            "errors": [{
                "code": "UNSUPPORTED_OBJECT_TYPE",
                "message": format!("Unsupported ABAP Cloud object type `{}`.", req.object_type)
            }]
        })
        .to_string();
    };
    match validate_object_creation(obj_type, &req.object_name, req.package.as_deref()) {
        Ok(valid_name) => serde_json::json!({
            "ok": true,
            "objectType": obj_type.code(),
            "objectName": valid_name,
            "package": req.package.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(DEFAULT_PACKAGE),
            "errors": []
        })
        .to_string(),
        Err(errors) => serde_json::json!({
            "ok": false,
            "objectType": obj_type.code(),
            "objectName": req.object_name,
            "errors": errors
        })
        .to_string(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScaffoldObjectRequest {
    pub object_type: String,
    pub object_name: String,
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub include_test_class: bool,
    #[serde(default)]
    pub use_acds: bool,
}

/// Validate and scaffold clean-core ABAP Cloud AFF skeleton file(s) for a new object.
#[must_use]
pub fn scaffold_object_json(req_json: &str) -> String {
    let req: ScaffoldObjectRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid scaffoldObject request JSON: {e}")),
    };
    let Some(obj_type) = AffObjectType::parse(&req.object_type) else {
        return serde_json::json!({
            "ok": false,
            "errors": [{
                "code": "UNSUPPORTED_OBJECT_TYPE",
                "message": format!("Unsupported ABAP Cloud object type `{}`.", req.object_type)
            }]
        })
        .to_string();
    };
    let valid_name =
        match validate_object_creation(obj_type, &req.object_name, req.package.as_deref()) {
            Ok(n) => n,
            Err(errors) => {
                return serde_json::json!({
                    "ok": false,
                    "objectType": obj_type.code(),
                    "objectName": req.object_name,
                    "errors": errors
                })
                .to_string();
            }
        };
    let files = scaffold_object(
        obj_type,
        &valid_name,
        req.description.as_deref(),
        &req.interfaces,
        req.include_test_class,
        req.use_acds,
    );
    serde_json::json!({
        "ok": true,
        "objectType": obj_type.code(),
        "objectName": valid_name,
        "files": files
    })
    .to_string()
}

// ─── Scripting & Microservice Runtime Cache + Exports ────────────────────────

/// Deterministic upper bound on cached compiled programs per WASM worker / thread.
pub const MAX_CACHED_PROGRAMS: usize = 64;

struct ProgramCache {
    next_id: u64,
    programs: HashMap<u64, CompiledProgram>,
    lru_order: VecDeque<u64>,
}

impl ProgramCache {
    fn new() -> Self {
        Self {
            next_id: 1,
            programs: HashMap::new(),
            lru_order: VecDeque::new(),
        }
    }

    fn insert(&mut self, prog: CompiledProgram) -> u64 {
        while self.programs.len() >= MAX_CACHED_PROGRAMS {
            if let Some(oldest_id) = self.lru_order.pop_front() {
                self.programs.remove(&oldest_id);
            } else {
                break;
            }
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.programs.insert(id, prog);
        self.lru_order.push_back(id);
        id
    }

    fn touch(&mut self, id: u64) {
        if self.programs.contains_key(&id) {
            if let Some(pos) = self.lru_order.iter().position(|&x| x == id) {
                self.lru_order.remove(pos);
            }
            self.lru_order.push_back(id);
        }
    }

    fn remove(&mut self, id: u64) -> bool {
        if let Some(pos) = self.lru_order.iter().position(|&x| x == id) {
            self.lru_order.remove(pos);
        }
        self.programs.remove(&id).is_some()
    }
}

thread_local! {
    static PROGRAM_CACHE: RefCell<ProgramCache> = RefCell::new(ProgramCache::new());
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompileScriptRequest {
    pub files: Vec<SourceFileInput>,
    #[serde(default)]
    pub extra_tables: Vec<ExternalTableDef>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledMethodInfo {
    pub name: String,
    pub is_static: bool,
    pub params: Vec<String>,
    pub reads: Vec<String>,
    pub writes: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledClassInfo {
    pub name: String,
    pub interfaces: Vec<String>,
    pub methods: Vec<CompiledMethodInfo>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompileScriptResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_id: Option<u64>,
    pub diagnostics: Vec<CloudDiagnostic>,
    pub classes: Vec<CompiledClassInfo>,
    pub http_handlers: Vec<String>,
    pub services: Vec<ODataServiceInfo>,
    pub tables: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InvokeScriptRequest {
    #[serde(default)]
    pub program_id: Option<u64>,
    #[serde(default)]
    pub files: Vec<SourceFileInput>,
    #[serde(default)]
    pub extra_tables: Vec<ExternalTableDef>,
    pub class_name: String,
    pub method_name: String,
    #[serde(default)]
    pub params: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub tables: HashMap<String, Vec<serde_json::Value>>,
    #[serde(default)]
    pub context: RuntimeContext,
    #[serde(default)]
    pub key_mode: JsonKeyMode,
    #[serde(default)]
    pub max_fuel: Option<u64>,
    #[serde(default)]
    pub max_heap_objects: Option<usize>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvokeScriptResponse {
    pub ok: bool,
    pub diagnostics: Vec<CloudDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<ScriptInvokeResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub rap_events: Vec<RapRaisedEvent>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandleHttpRequest {
    #[serde(default)]
    pub program_id: Option<u64>,
    #[serde(default)]
    pub files: Vec<SourceFileInput>,
    #[serde(default)]
    pub extra_tables: Vec<ExternalTableDef>,
    #[serde(default)]
    pub class_name: Option<String>,
    pub request: HttpRequestData,
    #[serde(default)]
    pub tables: HashMap<String, Vec<serde_json::Value>>,
    #[serde(default)]
    pub context: RuntimeContext,
    #[serde(default)]
    pub key_mode: JsonKeyMode,
    #[serde(default)]
    pub max_fuel: Option<u64>,
    #[serde(default)]
    pub max_heap_objects: Option<usize>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HandleHttpResponse {
    pub ok: bool,
    pub diagnostics: Vec<CloudDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<HttpInvokeResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub updated_tables: HashMap<String, Vec<serde_json::Value>>,
    #[serde(default)]
    pub rap_events: Vec<RapRaisedEvent>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisposeProgramRequest {
    pub program_id: u64,
}

fn build_vm_config(max_fuel: Option<u64>, max_heap_objects: Option<usize>) -> VmConfig {
    let mut cfg = VmConfig::default();
    if let Some(f) = max_fuel {
        cfg.max_fuel = f;
    }
    if let Some(h) = max_heap_objects {
        cfg.max_heap_objects = h;
    }
    cfg
}

/// Compile ABAP Cloud + optional external (e.g. CAP CSN) tables once and cache the bytecode
/// under a reusable `programId` for fast per-request scripting & microservice invocation.
#[must_use]
pub fn compile_script_workspace_json(req_json: &str) -> String {
    let req: CompileScriptRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid compileScript request JSON: {e}")),
    };
    let ddic: Vec<_> = req
        .extra_tables
        .iter()
        .map(ExternalTableDef::to_ddic_schema)
        .collect();
    let ws = lower_workspace_with_tables(&req.files, &ddic);
    if ws.has_errors() {
        return serde_json::to_string(&CompileScriptResponse {
            ok: false,
            program_id: None,
            diagnostics: ws.diagnostics,
            classes: Vec::new(),
            http_handlers: Vec::new(),
            services: Vec::new(),
            tables: Vec::new(),
        })
        .unwrap_or_else(|e| err_json(e.to_string()));
    }

    let prog = compile_workspace(&ws);
    let classes: Vec<CompiledClassInfo> = prog
        .class_order
        .iter()
        .filter_map(|cn| prog.classes.get(cn))
        .map(|c| CompiledClassInfo {
            name: c.name.clone(),
            interfaces: c.interfaces.clone(),
            methods: c
                .method_order
                .iter()
                .filter_map(|mn| c.methods.get(mn))
                .map(|m| {
                    let access = analyze_method_table_access(&prog, &c.name, &m.sig.name);
                    CompiledMethodInfo {
                        name: m.sig.name.clone(),
                        is_static: m.sig.is_static,
                        params: m.sig.params.iter().map(|p| p.name.clone()).collect(),
                        reads: access.reads,
                        writes: access.writes,
                    }
                })
                .collect(),
        })
        .collect();
    let http_handlers = prog.http_handler_classes();
    let services = prog.odata_services();
    let tables = prog.extra_tables.iter().map(|t| t.name.clone()).collect();

    let program_id = PROGRAM_CACHE.with(|cache| cache.borrow_mut().insert(prog));

    serde_json::to_string(&CompileScriptResponse {
        ok: true,
        program_id: Some(program_id),
        diagnostics: ws.diagnostics,
        classes,
        http_handlers,
        services,
        tables,
    })
    .unwrap_or_else(|e| err_json(e.to_string()))
}

/// Invoke a typed ABAP Cloud method against a cached `programId` (or inline workspace)
/// with JSON parameters, table row snapshots, and host `RuntimeContext`.
#[must_use]
pub fn invoke_script_json(req_json: &str) -> String {
    let req: InvokeScriptRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid invokeScript request JSON: {e}")),
    };
    let cfg = build_vm_config(req.max_fuel, req.max_heap_objects);

    let run_with_prog = |prog: &CompiledProgram, diagnostics: Vec<CloudDiagnostic>| -> String {
        let mut vm = Vm::with_context(prog, cfg.clone(), &req.context);
        if !req.tables.is_empty() {
            vm.load_table_rows(&req.tables);
        }
        let res =
            vm.invoke_script_method(&req.class_name, &req.method_name, &req.params, req.key_mode);
        let rap_events = vm.committed_rap_events().to_vec();
        serde_json::to_string(&InvokeScriptResponse {
            ok: res.ok,
            diagnostics,
            result: Some(res),
            error: None,
            rap_events,
        })
        .unwrap_or_else(|e| err_json(e.to_string()))
    };

    if let Some(pid) = req.program_id {
        return PROGRAM_CACHE.with(|cache| {
            cache.borrow_mut().touch(pid);
            let c = cache.borrow();
            match c.programs.get(&pid) {
                Some(prog) => run_with_prog(prog, Vec::new()),
                None => serde_json::to_string(&InvokeScriptResponse {
                    ok: false,
                    diagnostics: Vec::new(),
                    result: None,
                    error: Some(format!("Unknown or disposed programId `{pid}`")),
                    rap_events: Vec::new(),
                })
                .unwrap_or_else(|e| err_json(e.to_string())),
            }
        });
    }

    let ddic: Vec<_> = req
        .extra_tables
        .iter()
        .map(ExternalTableDef::to_ddic_schema)
        .collect();
    let ws = lower_workspace_with_tables(&req.files, &ddic);
    if ws.has_errors() {
        return serde_json::to_string(&InvokeScriptResponse {
            ok: false,
            diagnostics: ws.diagnostics,
            result: None,
            error: Some("Workspace failed ABAP Cloud compilation.".into()),
            rap_events: Vec::new(),
        })
        .unwrap_or_else(|e| err_json(e.to_string()));
    }
    let prog = compile_workspace(&ws);
    run_with_prog(&prog, ws.diagnostics)
}

/// Dispatch an HTTP request to a cached (or inline) ABAP Cloud `IF_HTTP_SERVICE_EXTENSION` class.
#[must_use]
pub fn handle_http_json(req_json: &str) -> String {
    let req: HandleHttpRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid handleHttp request JSON: {e}")),
    };
    let cfg = build_vm_config(req.max_fuel, req.max_heap_objects);

    let run_with_prog = |prog: &CompiledProgram, diagnostics: Vec<CloudDiagnostic>| -> String {
        let mut vm = Vm::with_context(prog, cfg.clone(), &req.context);
        if !req.tables.is_empty() {
            vm.load_table_rows(&req.tables);
        }
        let res = vm.handle_http_request(req.class_name.as_deref(), &req.request, req.key_mode);
        let updated_tables = if res.ok && !res.table_deltas.is_empty() {
            export_mutated_tables(&vm, &res.table_deltas)
        } else {
            HashMap::new()
        };
        let rap_events = vm.committed_rap_events().to_vec();
        serde_json::to_string(&HandleHttpResponse {
            ok: res.ok,
            diagnostics,
            result: Some(res),
            error: None,
            updated_tables,
            rap_events,
        })
        .unwrap_or_else(|e| err_json(e.to_string()))
    };

    if let Some(pid) = req.program_id {
        return PROGRAM_CACHE.with(|cache| {
            cache.borrow_mut().touch(pid);
            let c = cache.borrow();
            match c.programs.get(&pid) {
                Some(prog) => run_with_prog(prog, Vec::new()),
                None => serde_json::to_string(&HandleHttpResponse {
                    ok: false,
                    diagnostics: Vec::new(),
                    result: None,
                    error: Some(format!("Unknown or disposed programId `{pid}`")),
                    updated_tables: HashMap::new(),
                    rap_events: Vec::new(),
                })
                .unwrap_or_else(|e| err_json(e.to_string())),
            }
        });
    }

    let ddic: Vec<_> = req
        .extra_tables
        .iter()
        .map(ExternalTableDef::to_ddic_schema)
        .collect();
    let ws = lower_workspace_with_tables(&req.files, &ddic);
    if ws.has_errors() {
        return serde_json::to_string(&HandleHttpResponse {
            ok: false,
            diagnostics: ws.diagnostics,
            result: None,
            error: Some("Workspace failed ABAP Cloud compilation.".into()),
            updated_tables: HashMap::new(),
            rap_events: Vec::new(),
        })
        .unwrap_or_else(|e| err_json(e.to_string()));
    }
    let prog = compile_workspace(&ws);
    run_with_prog(&prog, ws.diagnostics)
}

/// Dispose a previously compiled & cached `programId` to release memory.
#[must_use]
pub fn dispose_program_json(req_json: &str) -> String {
    let req: DisposeProgramRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid disposeProgram request JSON: {e}")),
    };
    let disposed = PROGRAM_CACHE.with(|cache| cache.borrow_mut().remove(req.program_id));
    serde_json::json!({
        "ok": true,
        "disposed": disposed,
    })
    .to_string()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompileSqlRequest {
    #[serde(default)]
    pub program_id: Option<u64>,
    #[serde(default)]
    pub files: Vec<SourceFileInput>,
    #[serde(default)]
    pub extra_tables: Vec<ExternalTableDef>,
    pub entity_name: String,
    #[serde(default)]
    pub dialect: SqlDialect,
    #[serde(default)]
    pub params: HashMap<String, String>,
}

/// Compile a workspace CDS View Entity into parameterized SQL for SQLite, PostgreSQL, or SAP HANA.
#[must_use]
pub fn compile_sql_json(req_json: &str) -> String {
    let req: CompileSqlRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid compileSql request JSON: {e}")),
    };
    let target = req.entity_name.trim().to_ascii_uppercase();

    let emit_from_prog = |prog: &CompiledProgram| -> String {
        let Some(view) = prog.cds_views.get(&target) else {
            return err_json(format!("CDS View Entity `{target}` not found in workspace"));
        };
        match compile_query_plan_with_string_params(&view.query, req.dialect, &req.params) {
            Ok(compiled) => serde_json::json!({
                "ok": true,
                "entity": target,
                "compiled": compiled,
            })
            .to_string(),
            Err(e) => err_json(e),
        }
    };

    if let Some(pid) = req.program_id {
        return PROGRAM_CACHE.with(|cache| {
            cache.borrow_mut().touch(pid);
            let c = cache.borrow();
            match c.programs.get(&pid) {
                Some(prog) => emit_from_prog(prog),
                None => err_json(format!("Unknown or disposed programId `{pid}`")),
            }
        });
    }

    let ddic: Vec<_> = req
        .extra_tables
        .iter()
        .map(ExternalTableDef::to_ddic_schema)
        .collect();
    let ws = lower_workspace_with_tables(&req.files, &ddic);
    if ws.has_errors() {
        return serde_json::json!({
            "ok": false,
            "diagnostics": ws.diagnostics,
        })
        .to_string();
    }
    let prog = compile_workspace(&ws);
    emit_from_prog(&prog)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandleODataRequest {
    #[serde(default)]
    pub program_id: Option<u64>,
    #[serde(default)]
    pub files: Vec<SourceFileInput>,
    #[serde(default)]
    pub extra_tables: Vec<ExternalTableDef>,
    #[serde(default)]
    pub service_name: Option<String>,
    pub request: HttpRequestData,
    #[serde(default)]
    pub tables: HashMap<String, Vec<serde_json::Value>>,
    #[serde(default)]
    pub context: RuntimeContext,
    #[serde(default)]
    pub key_mode: JsonKeyMode,
    #[serde(default)]
    pub max_fuel: Option<u64>,
    #[serde(default)]
    pub max_heap_objects: Option<usize>,
}

/// Dispatch an OData V4 request to a cached (or inline) CDS `DEFINE SERVICE` (`SRVD`)
/// with automatic CDS `DCL` row-level authorization and Managed RAP CRUD/Action execution.
#[must_use]
pub fn handle_odata_json(req_json: &str) -> String {
    let req: HandleODataRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid handleOdata request JSON: {e}")),
    };
    let cfg = build_vm_config(req.max_fuel, req.max_heap_objects);

    let run_with_prog = |prog: &CompiledProgram, diagnostics: Vec<CloudDiagnostic>| -> String {
        let mut vm = Vm::with_context(prog, cfg.clone(), &req.context);
        if !req.tables.is_empty() {
            vm.load_table_rows(&req.tables);
        }
        let res = vm.handle_odata_request(req.service_name.as_deref(), &req.request, req.key_mode);
        let updated_tables = if res.ok && !res.table_deltas.is_empty() {
            export_mutated_tables(&vm, &res.table_deltas)
        } else {
            HashMap::new()
        };
        let rap_events = vm.committed_rap_events().to_vec();
        serde_json::to_string(&HandleHttpResponse {
            ok: res.ok,
            diagnostics,
            result: Some(res),
            error: None,
            updated_tables,
            rap_events,
        })
        .unwrap_or_else(|e| err_json(e.to_string()))
    };

    if let Some(pid) = req.program_id {
        return PROGRAM_CACHE.with(|cache| {
            cache.borrow_mut().touch(pid);
            let c = cache.borrow();
            match c.programs.get(&pid) {
                Some(prog) => run_with_prog(prog, Vec::new()),
                None => serde_json::to_string(&HandleHttpResponse {
                    ok: false,
                    diagnostics: Vec::new(),
                    result: None,
                    error: Some(format!("Unknown or disposed programId `{pid}`")),
                    updated_tables: HashMap::new(),
                    rap_events: Vec::new(),
                })
                .unwrap_or_else(|e| err_json(e.to_string())),
            }
        });
    }

    let ddic: Vec<_> = req
        .extra_tables
        .iter()
        .map(ExternalTableDef::to_ddic_schema)
        .collect();
    let ws = lower_workspace_with_tables(&req.files, &ddic);
    if ws.has_errors() {
        return serde_json::to_string(&HandleHttpResponse {
            ok: false,
            diagnostics: ws.diagnostics,
            result: None,
            error: Some("Workspace failed ABAP Cloud compilation.".into()),
            updated_tables: HashMap::new(),
            rap_events: Vec::new(),
        })
        .unwrap_or_else(|e| err_json(e.to_string()));
    }
    let prog = compile_workspace(&ws);
    run_with_prog(&prog, ws.diagnostics)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompileDeltaSqlRequest {
    #[serde(default)]
    pub program_id: Option<u64>,
    #[serde(default)]
    pub extra_tables: Vec<ExternalTableDef>,
    pub deltas: Vec<TableDelta>,
    #[serde(default)]
    pub dialect: SqlDialect,
}

/// Compile `TableDelta` batches into dialect-native parameterized SQL (`sqlite`, `postgres`, `hana`).
#[must_use]
pub fn compile_delta_sql_json(req_json: &str) -> String {
    let req: CompileDeltaSqlRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(format!("invalid compileDeltaSql request JSON: {e}")),
    };

    let schemas: Vec<abap_cloud_hir::DdicTableSchema> = if let Some(pid) = req.program_id {
        let found = PROGRAM_CACHE.with(|cache| {
            cache.borrow_mut().touch(pid);
            cache
                .borrow()
                .programs
                .get(&pid)
                .map(|p| p.extra_tables.clone())
        });
        match found {
            Some(mut s) => {
                s.extend(abap_cloud_hir::builtin_dmo_schemas());
                s
            }
            None => return err_json(format!("Unknown or disposed programId `{pid}`")),
        }
    } else {
        let mut s: Vec<_> = req
            .extra_tables
            .iter()
            .map(ExternalTableDef::to_ddic_schema)
            .collect();
        s.extend(abap_cloud_hir::builtin_dmo_schemas());
        s
    };

    let mut statements = Vec::new();
    for delta in &req.deltas {
        let up = delta.table.to_ascii_uppercase();
        if let Some(schema) = schemas.iter().find(|s| s.name == up) {
            statements.extend(compile_dml_delta_to_sql(schema, delta, req.dialect));
        }
    }
    serde_json::json!({
        "ok": true,
        "dialect": req.dialect,
        "statements": statements,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compile_cache_invoke_http_and_dispose_roundtrip() {
        let compile_req = serde_json::json!({
            "files": [{
                "name": "zcl_srv.clas.abap",
                "content": r#"
CLASS zcl_srv DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_http_service_extension.
    CLASS-METHODS double IMPORTING iv_x TYPE i RETURNING VALUE(rv) TYPE i.
ENDCLASS.
CLASS zcl_srv IMPLEMENTATION.
  METHOD double.
    rv = iv_x * 2.
  ENDMETHOD.
  METHOD if_http_service_extension~handle_request.
    response->set_status( i_code = 200 ).
    response->set_text( |OK:{ request->get_uri_path( ) }| ).
  ENDMETHOD.
ENDCLASS.
"#
            }]
        });

        let c_resp: serde_json::Value =
            serde_json::from_str(&compile_script_workspace_json(&compile_req.to_string())).unwrap();
        assert_eq!(c_resp["ok"], true);
        let pid = c_resp["programId"].as_u64().unwrap();
        assert_eq!(c_resp["httpHandlers"], serde_json::json!(["ZCL_SRV"]));

        let inv_req = serde_json::json!({
            "programId": pid,
            "className": "zcl_srv",
            "methodName": "double",
            "params": { "x": 21 }
        });
        let inv_resp: serde_json::Value =
            serde_json::from_str(&invoke_script_json(&inv_req.to_string())).unwrap();
        assert_eq!(inv_resp["ok"], true);
        assert_eq!(inv_resp["result"]["returning"], 42);

        let http_req = serde_json::json!({
            "programId": pid,
            "request": { "method": "GET", "path": "/books" }
        });
        let http_resp: serde_json::Value =
            serde_json::from_str(&handle_http_json(&http_req.to_string())).unwrap();
        assert_eq!(http_resp["ok"], true);
        assert_eq!(http_resp["result"]["response"]["body"], "OK:/books");

        let disp_resp: serde_json::Value = serde_json::from_str(&dispose_program_json(
            &serde_json::json!({ "programId": pid }).to_string(),
        ))
        .unwrap();
        assert_eq!(disp_resp["disposed"], true);

        let after_dispose: serde_json::Value =
            serde_json::from_str(&invoke_script_json(&inv_req.to_string())).unwrap();
        assert_eq!(after_dispose["ok"], false);
    }

    #[test]
    fn persistent_sandbox_db_roundtrips_across_run_odata_and_preview() {
        let files = serde_json::json!([
            {
                "name": "zi_rap_travel.ddls.asddls",
                "content": r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Travel Entity'
define root view entity ZI_RAP_Travel
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      customer_id    as CustomerId,
      begin_date     as BeginDate,
      end_date       as EndDate,
      total_price    as TotalPrice,
      currency_code  as CurrencyCode,
      description    as Description,
      overall_status as OverallStatus
}
"#
            },
            {
                "name": "zi_rap_travel.bdef.asbdef",
                "content": r#"
managed implementation in class zbp_i_rap_travel unique;
strict ( 2 );
define behavior for ZI_RAP_Travel alias Travel
persistent table /dmo/travel
lock master
{
  create;
  update;
  delete;
  field ( readonly, numbering : managed ) TravelId;
  action acceptTravel result [1] $self;
  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    AgencyId      = agency_id;
    CustomerId    = customer_id;
    BeginDate     = begin_date;
    EndDate       = end_date;
    TotalPrice    = total_price;
    CurrencyCode  = currency_code;
    Description   = description;
    OverallStatus = overall_status;
  }
}
"#
            },
            {
                "name": "zbp_i_rap_travel.clas.abap",
                "content": r#"
CLASS lhc_travel DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS acceptTravel FOR MODIFY
      IMPORTING keys FOR ACTION Travel~acceptTravel RESULT result.
ENDCLASS.
CLASS lhc_travel IMPLEMENTATION.
  METHOD acceptTravel.
    MODIFY ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel UPDATE FIELDS ( OverallStatus )
      WITH VALUE #( FOR k IN keys ( %tky = k-%tky OverallStatus = 'A' ) ).
    READ ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT FINAL(lt_updated).
    result = VALUE #( FOR t IN lt_updated ( %tky = t-%tky %param = t ) ).
  ENDMETHOD.
ENDCLASS.
"#
            },
            {
                "name": "zui_travel_o4.srvd.srvdsrv",
                "content": r#"
@EndUserText.label: 'Travel OData V4 Service'
define service ZUI_Travel_O4 {
  expose ZI_RAP_Travel as Travel;
}
"#
            },
            {
                "name": "zcl_seed.clas.abap",
                "content": r#"
CLASS zcl_seed DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_seed IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    MODIFY ENTITIES OF ZI_RAP_Travel ENTITY Travel
      CREATE FIELDS ( AgencyId CustomerId BeginDate EndDate TotalPrice CurrencyCode Description OverallStatus )
      WITH VALUE #( ( %cid = 'S1' AgencyId = '070001' CustomerId = '000001' BeginDate = '20270801' EndDate = '20270805' TotalPrice = '500.00' CurrencyCode = 'EUR' Description = `Seeded via F9` OverallStatus = 'O' ) ).
    COMMIT ENTITIES.
  ENDMETHOD.
ENDCLASS.
"#
            }
        ]);

        // 1. Run F9 seeder -> captures updatedTables['/DMO/TRAVEL']
        let run_resp: serde_json::Value = serde_json::from_str(&run_workspace_json(
            &serde_json::json!({ "files": files }).to_string(),
        ))
        .unwrap();
        assert_eq!(run_resp["ok"], true, "run_resp: {run_resp}");
        let mut session_tables = run_resp["updatedTables"].as_object().unwrap().clone();
        assert!(session_tables.contains_key("/DMO/TRAVEL"));

        // 2. Compile & publish SRVD
        let comp_resp: serde_json::Value = serde_json::from_str(&compile_script_workspace_json(
            &serde_json::json!({ "files": files }).to_string(),
        ))
        .unwrap();
        assert_eq!(comp_resp["ok"], true, "comp_resp: {comp_resp}");
        let pid = comp_resp["programId"].as_u64().unwrap();
        assert_eq!(comp_resp["services"][0]["displayName"], "ZUI_Travel_O4");

        // 3. OData POST creates another Travel on top of F9 session tables
        let post_resp: serde_json::Value = serde_json::from_str(&handle_odata_json(
            &serde_json::json!({
                "programId": pid,
                "tables": session_tables,
                "request": {
                    "method": "POST",
                    "path": "/odata/v4/ZUI_Travel_O4/Travel",
                    "body": serde_json::json!({
                        "AgencyId": "070001",
                        "CustomerId": "000001",
                        "BeginDate": "2027-09-01",
                        "EndDate": "2027-09-07",
                        "TotalPrice": 999.5,
                        "CurrencyCode": "USD",
                        "Description": "Created via OData POST",
                        "OverallStatus": "O"
                    }).to_string()
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(post_resp["ok"], true, "post_resp: {post_resp}");
        assert_eq!(post_resp["result"]["response"]["status"], 201);
        let created_body: serde_json::Value =
            serde_json::from_str(post_resp["result"]["response"]["body"].as_str().unwrap())
                .unwrap();
        let created_id = created_body["TravelId"]
            .as_str()
            .or_else(|| created_body["travelId"].as_str())
            .unwrap_or_else(|| panic!("expected TravelId in created body: {created_body}"))
            .to_string();
        for (k, v) in post_resp["updatedTables"].as_object().unwrap() {
            session_tables.insert(k.clone(), v.clone());
        }

        // 4. OData Bound Action `acceptTravel` flips OverallStatus to 'A'
        let act_resp: serde_json::Value = serde_json::from_str(&handle_odata_json(
            &serde_json::json!({
                "programId": pid,
                "tables": session_tables,
                "request": {
                    "method": "POST",
                    "path": format!("/odata/v4/ZUI_Travel_O4/Travel('{created_id}')/acceptTravel"),
                    "body": "{}"
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(act_resp["ok"], true, "act_resp: {act_resp}");
        for (k, v) in act_resp["updatedTables"].as_object().unwrap() {
            session_tables.insert(k.clone(), v.clone());
        }

        // 5. F8 Data Preview sees BOTH the F9-seeded row AND the OData-created+accepted row!
        let prev_resp: serde_json::Value = serde_json::from_str(&preview_entity_json(
            &serde_json::json!({
                "files": files,
                "entityName": "ZI_RAP_Travel",
                "tables": session_tables
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(prev_resp["ok"], true, "prev_resp: {prev_resp}");
        let prev_json = prev_resp["preview"].to_string();
        assert!(
            prev_json.contains("Seeded via F9"),
            "missing F9 row: {prev_json}"
        );
        assert!(
            prev_json.contains("Created via OData POST"),
            "missing OData POST row: {prev_json}"
        );
    }

    #[test]
    fn s2_wt5_wasm_find_definition_and_references_json_roundtrip() {
        let files = serde_json::json!([{
            "name": "zcl_wasm_nav.clas.abap",
            "content": "CLASS zcl_wasm_nav DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    CLASS-METHODS double IMPORTING iv_n TYPE i RETURNING VALUE(rv) TYPE i.\nENDCLASS.\nCLASS zcl_wasm_nav IMPLEMENTATION.\n  METHOD double.\n    FINAL(lv_out) = iv_n * 2.\n    rv = lv_out.\n  ENDMETHOD.\nENDCLASS.\n"
        }]);

        let def_resp: serde_json::Value = serde_json::from_str(&find_definition_at_json(
            &serde_json::json!({
                "files": files,
                "activeFile": "zcl_wasm_nav.clas.abap",
                "line": 8,
                "column": 11
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(def_resp["definition"]["symbol"], "LV_OUT");
        assert_eq!(def_resp["definition"]["kind"], "variable");
        assert_eq!(def_resp["definition"]["line"], 7);

        let ref_resp: serde_json::Value = serde_json::from_str(&find_references_at_json(
            &serde_json::json!({
                "files": files,
                "activeFile": "zcl_wasm_nav.clas.abap",
                "line": 8,
                "column": 11
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(ref_resp["references"].as_array().unwrap().len(), 2);
        assert_eq!(ref_resp["references"][0]["isDefinition"], true);
    }

    #[test]
    fn s3_wt3_wasm_signature_help_json_roundtrip() {
        let files = serde_json::json!([{
            "name": "zcl_wasm_sig.clas.abap",
            "content": "CLASS zcl_wasm_sig DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\n    METHODS greet IMPORTING iv_name TYPE string iv_loud TYPE abap_bool OPTIONAL RETURNING VALUE(rv_msg) TYPE string.\nENDCLASS.\nCLASS zcl_wasm_sig IMPLEMENTATION.\n  METHOD greet.\n    rv_msg = |Hi { iv_name }|.\n  ENDMETHOD.\n  METHOD if_oo_adt_classrun~main.\n    out->write( greet( iv_name = 'World' iv_loud = abap_true ) ).\n  ENDMETHOD.\nENDCLASS.\n"
        }]);

        let sig_resp: serde_json::Value = serde_json::from_str(&signature_help_at_json(
            &serde_json::json!({
                "files": files,
                "activeFile": "zcl_wasm_sig.clas.abap",
                "line": 11,
                "column": 54
            })
            .to_string(),
        ))
        .unwrap();
        let sh = &sig_resp["signatureHelp"];
        assert_eq!(sh["callableName"], "greet");
        assert_eq!(sh["activeParameter"], 1);
        assert_eq!(sh["parameters"][0]["name"], "iv_name");
        assert_eq!(sh["parameters"][1]["name"], "iv_loud");
        assert_eq!(sh["parameters"][1]["optional"], true);
        assert_eq!(
            sh["label"],
            "greet( IMPORTING iv_name TYPE string, iv_loud TYPE b OPTIONAL ) -> string"
        );
    }

    #[test]
    fn wasm_apply_quick_fixes_json_filters_by_file_and_code() {
        let files = serde_json::json!([
            {
                "name": "legacy1.abap",
                "content": "DATA lv_x TYPE i VALUE 1.\nMOVE lv_x TO DATA(lv_y).\nWRITE lv_y.\n"
            },
            {
                "name": "legacy2.abap",
                "content": "WRITE 'hello'.\n"
            }
        ]);

        // Filter by fileName + diagnostic code
        let only_write: serde_json::Value = serde_json::from_str(&apply_quick_fixes_json(
            &serde_json::json!({
                "files": files,
                "fileName": "legacy1.abap",
                "codes": ["CLOUD_NO_WRITE"]
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(only_write["ok"], true);
        assert_eq!(only_write["appliedCount"], 1);
        let pf = only_write["patchedFiles"].as_array().unwrap();
        assert_eq!(pf.len(), 1);
        assert_eq!(pf[0]["name"], "legacy1.abap");
        assert!(pf[0]["content"].as_str().unwrap().contains("out->write("));
        assert!(pf[0]["content"].as_str().unwrap().contains("MOVE lv_x"));

        // Apply all fixes across workspace
        let all_fixed: serde_json::Value = serde_json::from_str(&apply_quick_fixes_json(
            &serde_json::json!({ "files": files }).to_string(),
        ))
        .unwrap();
        assert_eq!(all_fixed["ok"], true);
        assert!(all_fixed["appliedCount"].as_u64().unwrap() >= 3);
        assert_eq!(all_fixed["patchedFiles"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn wasm_context_applies_to_run_debug_and_preview_with_dcl() {
        // 1. Run & Debug respect user, date, timezone, locale, tenant (including CDS $session.*)
        let ctx_files = serde_json::json!([
            {
                "name": "zi_ctx_sess.ddls.asddls",
                "content": r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_Ctx_Sess as select from /dmo/carrier {
  key carrier_id             as CarrierId,
      $session.user          as SessUser,
      $session.user_date     as SessDate,
      $session.user_timezone as SessTz
}
"#
            },
            {
                "name": "zcl_ctx.clas.abap",
                "content": r#"
CLASS zcl_ctx DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_ctx IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT SINGLE SessUser, SessDate, SessTz FROM ZI_Ctx_Sess INTO @FINAL(ls_s).
    FINAL(lv_u)   = cl_abap_context_info=>get_user_technical_name( ).
    FINAL(lv_d)   = cl_abap_context_info=>get_system_date( ).
    FINAL(lv_out) = |{ lv_u }:{ lv_d }:{ ls_s-sessdate }:{ ls_s-sesstz }:{ sy-langu }:{ sy-mandt }|.
    out->write( lv_out ).
  ENDMETHOD.
ENDCLASS.
"#
            }
        ]);
        let ctx = serde_json::json!({
            "user": "ALICE",
            "roles": ["Z_ADMIN:03"],
            "date": "2027-05-16",
            "timezone": "EST",
            "locale": "de",
            "tenant": "200"
        });

        let run_resp: serde_json::Value = serde_json::from_str(&run_workspace_json(
            &serde_json::json!({ "files": ctx_files, "context": ctx }).to_string(),
        ))
        .unwrap();
        assert_eq!(run_resp["ok"], true, "run_resp: {run_resp}");
        assert_eq!(
            run_resp["plainConsole"],
            "ALICE:20270516:20270516:EST:D:200"
        );

        let dbg_resp: serde_json::Value = serde_json::from_str(&debug_workspace_json(
            &serde_json::json!({ "files": ctx_files, "context": ctx }).to_string(),
        ))
        .unwrap();
        assert_eq!(dbg_resp["ok"], true, "dbg_resp: {dbg_resp}");
        assert_eq!(
            dbg_resp["trace"]["execution"]["console"]["entries"][0]["text"],
            "ALICE:20270516:20270516:EST:D:200"
        );

        // 2. Preview: privilegedAccess defaults to true (ADT F8 sees all rows),
        //    while privilegedAccess: false enforces DCL row-level authorization using context.user & context.roles!
        let dcl_files = serde_json::json!([
            {
                "name": "zdoc_prev.tabl.abap",
                "content": r#"
@EndUserText.label : 'Preview Docs'
define table zdoc_prev {
  key client     : abap.clnt not null;
  key doc_id     : abap.char(4) not null;
  owner_user     : abap.char(12);
  title          : abap.char(40);
}
"#
            },
            {
                "name": "zi_prev_doc.ddls.asddls",
                "content": r#"
@AccessControl.authorizationCheck: #CHECK
@EndUserText.label: 'Preview Docs View'
define view entity ZI_Prev_Doc as select from zdoc_prev {
  key doc_id     as DocId,
      owner_user as OwnerUser,
      title      as Title
}
"#
            },
            {
                "name": "zi_prev_doc.dcls.asdcls",
                "content": r#"
@MappingRole: true
define role ZR_Prev_Doc {
  grant select on ZI_Prev_Doc
    where OwnerUser = aspect user;
}
"#
            }
        ]);
        let table_rows = serde_json::json!({
            "ZDOC_PREV": [
                { "CLIENT": "100", "DOC_ID": "D1", "OWNER_USER": "ALICE", "TITLE": "Alice Doc" },
                { "CLIENT": "100", "DOC_ID": "D2", "OWNER_USER": "BOB",   "TITLE": "Bob Doc" }
            ]
        });

        // Default privilegedAccess (true) -> sees both rows
        let priv_resp: serde_json::Value = serde_json::from_str(&preview_entity_json(
            &serde_json::json!({
                "files": dcl_files,
                "entityName": "ZI_Prev_Doc",
                "tables": table_rows,
                "context": { "user": "ALICE" }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(priv_resp["ok"], true, "priv_resp: {priv_resp}");
        assert_eq!(priv_resp["preview"]["rowCount"], 2);

        // Explicit privilegedAccess: false -> DCL restricts ALICE to her own row
        let dcl_resp: serde_json::Value = serde_json::from_str(&preview_entity_json(
            &serde_json::json!({
                "files": dcl_files,
                "entityName": "ZI_Prev_Doc",
                "tables": table_rows,
                "context": { "user": "ALICE" },
                "privilegedAccess": false
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(dcl_resp["ok"], true, "dcl_resp: {dcl_resp}");
        assert_eq!(dcl_resp["preview"]["rowCount"], 1);
        assert!(
            dcl_resp["preview"]["rows"]
                .to_string()
                .contains("Alice Doc"),
            "expected Alice Doc in DCL preview: {dcl_resp}"
        );
        assert!(
            !dcl_resp["preview"]["rows"].to_string().contains("Bob Doc"),
            "Bob Doc must be filtered by DCL: {dcl_resp}"
        );
    }

    #[test]
    fn wasm_filtered_abap_unit_execution() {
        let files = serde_json::json!([{
            "name": "zcl_unit_filter.clas.abap",
            "content": r#"
CLASS ltcl_alpha DEFINITION FOR TESTING.
  PRIVATE SECTION.
    METHODS test_ok FOR TESTING.
    METHODS test_fail FOR TESTING.
ENDCLASS.
CLASS ltcl_alpha IMPLEMENTATION.
  METHOD test_ok.
    cl_abap_unit_assert=>assert_equals( act = 2 exp = 2 ).
  ENDMETHOD.
  METHOD test_fail.
    cl_abap_unit_assert=>assert_equals( act = 1 exp = 99 ).
  ENDMETHOD.
ENDCLASS.

CLASS ltcl_beta DEFINITION FOR TESTING.
  PRIVATE SECTION.
    METHODS test_beta_ok FOR TESTING.
ENDCLASS.
CLASS ltcl_beta IMPLEMENTATION.
  METHOD test_beta_ok.
    cl_abap_unit_assert=>assert_true( abap_true ).
  ENDMETHOD.
ENDCLASS.
"#
        }]);

        // Filter to ltcl_beta only -> passes and skips ltcl_alpha's failing test
        let beta_resp: serde_json::Value = serde_json::from_str(&run_workspace_json(
            &serde_json::json!({
                "files": files,
                "runUnitTests": true,
                "testClass": "ltcl_beta"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(beta_resp["ok"], true, "beta_resp: {beta_resp}");
        let beta_tests = beta_resp["execution"]["unitTests"].as_array().unwrap();
        assert_eq!(beta_tests.len(), 1);
        assert_eq!(beta_tests[0]["className"], "LTCL_BETA");

        // Filter to ltcl_alpha + test_ok -> passes and returns only test_ok
        let method_resp: serde_json::Value = serde_json::from_str(&run_workspace_json(
            &serde_json::json!({
                "files": files,
                "runUnitTests": true,
                "testClass": "ltcl_alpha",
                "testMethod": "test_ok"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(method_resp["ok"], true, "method_resp: {method_resp}");
        let meth_tests = method_resp["execution"]["unitTests"].as_array().unwrap();
        assert_eq!(meth_tests.len(), 1);
        assert_eq!(meth_tests[0]["methodName"], "TEST_OK");
    }

    #[test]
    fn wasm_aff_list_validate_and_scaffold_object_json() {
        let list_resp: serde_json::Value = serde_json::from_str(&list_object_types_json()).unwrap();
        assert_eq!(list_resp["ok"], true);
        let types = list_resp["objectTypes"].as_array().unwrap();
        assert_eq!(types.len(), 13);
        let codes: Vec<&str> = types.iter().map(|t| t["code"].as_str().unwrap()).collect();
        for expected in [
            "CLAS", "INTF", "DDLS", "BDEF", "DDLX", "DCLS", "SRVD", "TABL", "DTEL", "DOMA", "STRU",
            "MSAG", "SRVB",
        ] {
            assert!(codes.contains(&expected), "missing object type {expected}");
        }
        let clas_info = types.iter().find(|t| t["code"] == "CLAS").unwrap();
        assert_eq!(clas_info["defaultExtension"], ".clas.abap");

        let ok_val: serde_json::Value = serde_json::from_str(&validate_object_creation_json(
            &serde_json::json!({
                "objectType": "CLAS",
                "objectName": "zcl_demo_new",
                "package": "$TMP"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(ok_val["ok"], true);
        assert_eq!(ok_val["objectName"], "ZCL_DEMO_NEW");

        let bad_val: serde_json::Value = serde_json::from_str(&validate_object_creation_json(
            &serde_json::json!({
                "objectType": "CLAS",
                "objectName": "cl_sap_reserved"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(bad_val["ok"], false);
        assert_eq!(bad_val["errors"][0]["code"], "CLOUD_SAP_NAMESPACE");

        let scaff: serde_json::Value = serde_json::from_str(&scaffold_object_json(
            &serde_json::json!({
                "objectType": "CLAS",
                "objectName": "zcl_scaff_demo",
                "description": "Scaffolded Demo",
                "includeTestClass": true
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(scaff["ok"], true);
        let scaff_files = scaff["files"].as_array().unwrap();
        assert_eq!(scaff_files.len(), 2);
        assert_eq!(scaff_files[0]["name"], "zcl_scaff_demo.clas.abap");
        assert_eq!(
            scaff_files[1]["name"],
            "zcl_scaff_demo.clas.testclasses.abap"
        );
    }

    #[test]
    fn wasm_program_cache_enforces_lru_capacity_cap() {
        let req = serde_json::json!({
            "files": [{
                "name": "zcl_cap_test.clas.abap",
                "content": "CLASS zcl_cap_test DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    CLASS-METHODS ping RETURNING VALUE(rv) TYPE i.\nENDCLASS.\nCLASS zcl_cap_test IMPLEMENTATION.\n  METHOD ping.\n    rv = 7.\n  ENDMETHOD.\nENDCLASS.\n"
            }]
        })
        .to_string();

        let mut ids = Vec::new();
        for _ in 0..MAX_CACHED_PROGRAMS {
            let resp: serde_json::Value =
                serde_json::from_str(&compile_script_workspace_json(&req)).unwrap();
            assert_eq!(resp["ok"], true);
            ids.push(resp["programId"].as_u64().unwrap());
        }

        // Touch ids[0] so ids[1] becomes the least-recently-used entry!
        let touch_resp: serde_json::Value = serde_json::from_str(&invoke_script_json(
            &serde_json::json!({
                "programId": ids[0],
                "className": "zcl_cap_test",
                "methodName": "ping"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(touch_resp["ok"], true);
        assert_eq!(touch_resp["result"]["returning"], 7);

        // Compile one more program -> evicts ids[1], keeps ids[0] and the new id!
        let extra: serde_json::Value =
            serde_json::from_str(&compile_script_workspace_json(&req)).unwrap();
        let extra_id = extra["programId"].as_u64().unwrap();

        let cache_len = PROGRAM_CACHE.with(|c| c.borrow().programs.len());
        assert_eq!(cache_len, MAX_CACHED_PROGRAMS);

        let evicted_resp: serde_json::Value = serde_json::from_str(&invoke_script_json(
            &serde_json::json!({
                "programId": ids[1],
                "className": "zcl_cap_test",
                "methodName": "ping"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(evicted_resp["ok"], false);

        let kept_resp: serde_json::Value = serde_json::from_str(&invoke_script_json(
            &serde_json::json!({
                "programId": ids[0],
                "className": "zcl_cap_test",
                "methodName": "ping"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(kept_resp["ok"], true);

        let _ = dispose_program_json(&serde_json::json!({ "programId": extra_id }).to_string());
    }

    #[test]
    fn wasm_exposes_rap_events_on_invoke_script_and_handle_odata() {
        let files = serde_json::json!([
            {
                "name": "zi_ev_travel.ddls.asddls",
                "content": r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Event Travel'
define root view entity ZI_Ev_Travel as select from /dmo/travel {
  key travel_id   as TravelId,
      description as Description
}
"#
            },
            {
                "name": "zi_ev_travel.bdef.asbdef",
                "content": r#"
managed implementation in class zbp_ev_travel unique;
strict ( 2 );
define behavior for ZI_Ev_Travel alias Travel
persistent table /dmo/travel
lock master
with additional save
{
  create;
  update;
  delete;
  field ( readonly, numbering : managed ) TravelId;
  event TravelCreated;
  mapping for /dmo/travel {
    TravelId    = travel_id;
    Description = description;
  }
}
"#
            },
            {
                "name": "zbp_ev_travel.clas.abap",
                "content": r#"
CLASS zbp_ev_travel DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_ev_travel.
ENDCLASS.
CLASS zbp_ev_travel IMPLEMENTATION.
ENDCLASS.

CLASS lsc_ev_travel DEFINITION INHERITING FROM cl_abap_behavior_saver.
  PROTECTED SECTION.
    METHODS save_modified REDEFINITION.
ENDCLASS.
CLASS lsc_ev_travel IMPLEMENTATION.
  METHOD save_modified.
    IF create-travel IS NOT INITIAL.
      RAISE ENTITY EVENT zi_ev_travel~TravelCreated
        FROM VALUE #( FOR c IN create-travel ( TravelId = c-TravelId ) ).
    ENDIF.
  ENDMETHOD.
ENDCLASS.
"#
            },
            {
                "name": "zui_ev_travel.srvd.assrvd",
                "content": r#"
define service ZUI_Ev_Travel {
  expose ZI_Ev_Travel as Travel;
}
"#
            },
            {
                "name": "zcl_ev_script.clas.abap",
                "content": r#"
CLASS zcl_ev_script DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS create_trip RETURNING VALUE(rv_id) TYPE string.
ENDCLASS.
CLASS zcl_ev_script IMPLEMENTATION.
  METHOD create_trip.
    MODIFY ENTITIES OF zi_ev_travel ENTITY Travel
      CREATE FIELDS ( Description )
      WITH VALUE #( ( %cid = 'E1' Description = `Event Trip` ) )
      MAPPED FINAL(ls_m).
    COMMIT ENTITIES.
    rv_id = ls_m-travel[ 1 ]-TravelId.
  ENDMETHOD.
ENDCLASS.
"#
            }
        ]);

        let comp: serde_json::Value = serde_json::from_str(&compile_script_workspace_json(
            &serde_json::json!({ "files": files }).to_string(),
        ))
        .unwrap();
        assert_eq!(comp["ok"], true, "comp: {comp}");
        let pid = comp["programId"].as_u64().unwrap();

        // 1. invoke_script_json exposes committed rapEvents
        let inv: serde_json::Value = serde_json::from_str(&invoke_script_json(
            &serde_json::json!({
                "programId": pid,
                "className": "zcl_ev_script",
                "methodName": "create_trip"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(inv["ok"], true, "inv: {inv}");
        let inv_events = inv["rapEvents"].as_array().unwrap();
        assert_eq!(inv_events.len(), 1, "inv: {inv}");
        assert_eq!(inv_events[0]["event"], "TRAVELCREATED");
        assert_eq!(inv_events[0]["committed"], true);

        // 2. handle_odata_json exposes committed rapEvents on OData POST
        let odata: serde_json::Value = serde_json::from_str(&handle_odata_json(
            &serde_json::json!({
                "programId": pid,
                "request": {
                    "method": "POST",
                    "path": "/odata/v4/ZUI_Ev_Travel/Travel",
                    "body": serde_json::json!({ "Description": "OData Event Trip" }).to_string()
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(odata["ok"], true, "odata: {odata}");
        let odata_events = odata["rapEvents"].as_array().unwrap();
        assert_eq!(odata_events.len(), 1, "odata: {odata}");
        assert_eq!(odata_events[0]["event"], "TRAVELCREATED");
        assert_eq!(odata_events[0]["committed"], true);

        let _ = dispose_program_json(&serde_json::json!({ "programId": pid }).to_string());
    }
}
