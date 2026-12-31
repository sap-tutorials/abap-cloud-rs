//! Stateless UTF-8 JSON facade for the ABAP Cloud Playground WASM worker, SAGE, and MCP tools.
//!
//! Zero OS, filesystem, or network dependencies.

#![deny(unsafe_code)]

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
pub mod wasm;

use std::cell::RefCell;
use std::collections::HashMap;

use abap_cloud_hir::{
    CloudDiagnostic, DefinitionLocation, ExecutionMode, ExternalTableDef, HighlightSpan, HoverInfo,
    ReferenceLocation, SignatureHelp, SourceFileInput, complete_at, expand_scratchpad_to_adt_class,
    find_definition_at, find_references_at, format_source, highlight_source, hover_at,
    lower_workspace, lower_workspace_with_tables, signature_help_at,
};
use abap_cloud_vm::{
    CompiledProgram, DataPreviewResult, DebugSessionTrace, ExecutionResult, HARD_MAX_PREVIEW_ROWS,
    HARD_MAX_TRACE_STEPS, HttpInvokeResult, HttpRequestData, JsonKeyMode, ODataServiceInfo,
    RuntimeContext, ScriptInvokeResult, SqlDialect, TableDelta, Vm, VmConfig,
    analyze_method_table_access, compile_dml_delta_to_sql, compile_query_plan_with_string_params,
    compile_workspace, disassemble_program,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRequest {
    pub files: Vec<SourceFileInput>,
    #[serde(default)]
    pub run_unit_tests: bool,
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

    let prog = compile_workspace(&ws);
    let entry_cls = prog.resolve_entrypoint(req.entry_class.as_deref(), req.active_file.as_deref());
    let mut vm = Vm::new(&prog, cfg);
    if !req.tables.is_empty() {
        vm.load_table_rows(&req.tables);
    }
    let before_snap = (!req.run_unit_tests).then(|| vm.snapshot_all_tables());
    let exec = vm.execute_with_entrypoint(entry_cls.as_deref(), req.run_unit_tests);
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

/// Execute ADT-style `F8` Data Preview on a workspace CDS View Entity or `/DMO/*` database table.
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

    let prog = compile_workspace(&ws);
    let mut vm = Vm::new(&prog, VmConfig::default());
    if !req.tables.is_empty() {
        vm.load_table_rows(&req.tables);
    }
    match vm.preview_entity(
        &target_entity,
        &req.params,
        req.max_rows.clamp(1, HARD_MAX_PREVIEW_ROWS),
    ) {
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
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugRequest {
    pub files: Vec<SourceFileInput>,
    #[serde(default)]
    pub run_unit_tests: bool,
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

    let prog = compile_workspace(&ws);
    let entry_cls = prog.resolve_entrypoint(req.entry_class.as_deref(), req.active_file.as_deref());
    let mut vm = Vm::new(&prog, cfg);
    if !req.tables.is_empty() {
        vm.load_table_rows(&req.tables);
    }
    let trace = vm.execute_with_trace_and_entrypoint(
        entry_cls.as_deref(),
        req.run_unit_tests,
        req.max_trace_steps.clamp(10, HARD_MAX_TRACE_STEPS),
    );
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

// ─── Scripting & Microservice Runtime Cache + Exports ────────────────────────

#[derive(Default)]
struct ProgramCache {
    next_id: u64,
    programs: HashMap<u64, CompiledProgram>,
}

thread_local! {
    static PROGRAM_CACHE: RefCell<ProgramCache> = RefCell::new(ProgramCache {
        next_id: 1,
        programs: HashMap::new(),
    });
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

    let program_id = PROGRAM_CACHE.with(|cache| {
        let mut c = cache.borrow_mut();
        let id = c.next_id;
        c.next_id = c.next_id.wrapping_add(1).max(1);
        c.programs.insert(id, prog);
        id
    });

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
        serde_json::to_string(&InvokeScriptResponse {
            ok: res.ok,
            diagnostics,
            result: Some(res),
            error: None,
        })
        .unwrap_or_else(|e| err_json(e.to_string()))
    };

    if let Some(pid) = req.program_id {
        return PROGRAM_CACHE.with(|cache| {
            let c = cache.borrow();
            match c.programs.get(&pid) {
                Some(prog) => run_with_prog(prog, Vec::new()),
                None => serde_json::to_string(&InvokeScriptResponse {
                    ok: false,
                    diagnostics: Vec::new(),
                    result: None,
                    error: Some(format!("Unknown or disposed programId `{pid}`")),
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
        serde_json::to_string(&HandleHttpResponse {
            ok: res.ok,
            diagnostics,
            result: Some(res),
            error: None,
            updated_tables,
        })
        .unwrap_or_else(|e| err_json(e.to_string()))
    };

    if let Some(pid) = req.program_id {
        return PROGRAM_CACHE.with(|cache| {
            let c = cache.borrow();
            match c.programs.get(&pid) {
                Some(prog) => run_with_prog(prog, Vec::new()),
                None => serde_json::to_string(&HandleHttpResponse {
                    ok: false,
                    diagnostics: Vec::new(),
                    result: None,
                    error: Some(format!("Unknown or disposed programId `{pid}`")),
                    updated_tables: HashMap::new(),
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
    let disposed = PROGRAM_CACHE.with(|cache| {
        cache
            .borrow_mut()
            .programs
            .remove(&req.program_id)
            .is_some()
    });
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
        serde_json::to_string(&HandleHttpResponse {
            ok: res.ok,
            diagnostics,
            result: Some(res),
            error: None,
            updated_tables,
        })
        .unwrap_or_else(|e| err_json(e.to_string()))
    };

    if let Some(pid) = req.program_id {
        return PROGRAM_CACHE.with(|cache| {
            let c = cache.borrow();
            match c.programs.get(&pid) {
                Some(prog) => run_with_prog(prog, Vec::new()),
                None => serde_json::to_string(&HandleHttpResponse {
                    ok: false,
                    diagnostics: Vec::new(),
                    result: None,
                    error: Some(format!("Unknown or disposed programId `{pid}`")),
                    updated_tables: HashMap::new(),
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
}
