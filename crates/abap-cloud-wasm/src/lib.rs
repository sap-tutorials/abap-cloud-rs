//! Stateless UTF-8 JSON facade for the ABAP Cloud Playground WASM worker, SAGE, and MCP tools.
//!
//! Zero OS, filesystem, or network dependencies.

#![deny(unsafe_code)]

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
pub mod wasm;

use abap_cloud_hir::{
    CloudDiagnostic, ExecutionMode, HighlightSpan, HoverInfo, SourceFileInput, complete_at,
    expand_scratchpad_to_adt_class, format_source, highlight_source, hover_at, lower_workspace,
};
use abap_cloud_vm::{
    DataPreviewResult, DebugSessionTrace, ExecutionResult, HARD_MAX_PREVIEW_ROWS,
    HARD_MAX_TRACE_STEPS, Vm, VmConfig, compile_workspace, disassemble_program,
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
    let mut vm = Vm::new(&prog, cfg);
    let exec = vm.execute(req.run_unit_tests);
    let plain = exec.console.plain_text();
    let ok = exec.runtime_error.is_none() && exec.unit_tests.iter().all(|u| u.passed);

    let resp = RunResponse {
        ok,
        diagnostics: ws.diagnostics,
        execution: Some(exec),
        plain_console: Some(plain),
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
    let mut vm = Vm::new(&prog, cfg);
    let trace = vm.execute_with_trace(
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
