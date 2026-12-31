//! `SAPSE.adt-vscode`-compatible (`abap_*`) and playground convenience (`abap_playground_*`)
//! MCP tool definitions and async `spawn_blocking`-isolated dispatchers.

use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use abap_cloud_hir::{
    CloudDiagnostic, SourceFileInput, apply_quick_fixes, builtin_dmo_schemas, complete_at,
    document_symbols, expand_scratchpad_to_adt_class, find_definition_at, find_references_at,
    format_source, hover_at, lint_file, lower_workspace, signature_help_at,
};
use abap_cloud_value::{AbapType, AbapValue, StructField, StructType, StructValue};
use abap_cloud_vm::{
    CompiledProgram, DataPreviewResult, HARD_MAX_PREVIEW_ROWS, HARD_MAX_TRACE_STEPS,
    HttpRequestData, JsonKeyMode, RuntimeContext, SqlDialect, Vm, VmConfig,
    compile_query_plan_with_string_params, compile_workspace,
};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::protocol::{ToolDefinition, tool_error, tool_result_json};
use crate::workspace::{
    AffObjectType, DEFAULT_DESTINATION, DEFAULT_PACKAGE, WorkspaceStore, builtin_stdlib_catalog,
    format_builtin_dmo_ddl, parse_aff_file_name, scaffold_object, validate_object_creation,
    wildcard_match,
};

const ALL_AFF_TYPES_LIST: &str =
    "CLAS, INTF, DDLS, BDEF, DDLX, DCLS, SRVD, TABL, DTEL, DOMA, STRU, MSAG, SRVB";

const MAX_CACHED_ATC_RUNS: usize = 64;

/// Cached ATC run snapshot (bounded FIFO ring).
#[derive(Debug, Clone)]
pub struct CachedAtcRun {
    pub run_id: String,
    pub findings: Vec<Value>,
    pub checked_files: Vec<String>,
}

/// Shared execution context passed into tool dispatchers.
pub struct ToolRuntime {
    pub workspace: WorkspaceStore,
    pub enable_edit_file: bool,
    pub exec_semaphore: Arc<Semaphore>,
    pub atc_runs: Arc<Mutex<VecDeque<CachedAtcRun>>>,
}

impl ToolRuntime {
    #[must_use]
    pub fn new(workspace: WorkspaceStore, enable_edit_file: bool, max_concurrent: usize) -> Self {
        Self {
            workspace,
            enable_edit_file,
            exec_semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            atc_runs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_CACHED_ATC_RUNS))),
        }
    }

    fn store_atc_run(&self, run: CachedAtcRun) {
        let mut guard = self
            .atc_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_CACHED_ATC_RUNS {
            guard.pop_front();
        }
        guard.push_back(run);
    }

    fn find_atc_run(&self, run_id: &str) -> Option<CachedAtcRun> {
        let guard = self
            .atc_runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.iter().find(|r| r.run_id == run_id).cloned()
    }
}

fn files_schema_prop() -> Value {
    json!({
        "type": "array",
        "description": "Optional inline ABAP/CDS workspace files (required in stateless cloud mode when no local --workspace is mounted).",
        "items": {
            "type": "object",
            "required": ["name", "content"],
            "properties": {
                "name": { "type": "string", "description": "AFF filename (e.g. zcl_demo.clas.abap, zcl_demo.clas.testclasses.abap, zi_travel.ddls.asddls, zi_travel.ddls.acds, zi_travel.bdef.asbdef, zui_travel.srvd.assrvd, zorders.tabl.abap, zde_id.dtel.json)." },
                "content": { "type": "string", "description": "UTF-8 source code." }
            }
        }
    })
}

fn with_runtime_context_props(mut schema: Value) -> Value {
    if let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        props.insert(
            "user".into(),
            json!({ "type": "string", "description": "Optional ABAP user name (sy-uname / $session.user)." }),
        );
        props.insert(
            "roles".into(),
            json!({
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional caller authorization roles/scopes evaluated by CDS DCL pfcg_auth(...) rules."
            }),
        );
        props.insert(
            "date".into(),
            json!({ "type": "string", "description": "Optional system/user date in YYYYMMDD format (sy-datum / cl_abap_context_info=>get_user_date)." }),
        );
        props.insert(
            "timezone".into(),
            json!({ "type": "string", "description": "Optional user timezone (e.g. UTC, CET, EST) for cl_abap_context_info=>get_user_time_zone." }),
        );
    }
    schema
}

/// Return the MCP `tools/list` catalog (respecting `enable_edit_file` & workspace mode).
#[must_use]
pub fn list_tools(include_edit_file: bool) -> Vec<ToolDefinition> {
    let mut tools = vec![
        // ── 1. Destinations ──────────────────────────────────────────────────
        ToolDefinition::new(
            "abap_destination_list",
            "List available ABAP destinations (returns the ABAP_PLAYGROUND Language Version 5 educational sandbox destination, compatible with SAPSE.adt-vscode).",
            json!({
                "type": "object",
                "properties": {}
            }),
        ),
        // ── 2. Repository Search & Creatable Types ───────────────────────────
        ToolDefinition::new(
            "abap_repository_search_object",
            "Search ABAP development objects by name pattern (* and ? wildcards supported) across workspace AFF files, built-in /DMO/* Flight Reference tables/views, and released ABAP Cloud standard library classes.",
            json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Name or wildcard pattern (e.g. Z*, /DMO/*, *TRAVEL*, CL_ABAP*)." },
                    "objectType": { "type": "string", "description": "Optional filter (CLAS, INTF, DDLS, BDEF, DDLX, DCLS, SRVD, TABL, DTEL, DOMA, STRU, MSAG, SRVB)." },
                    "destination": { "type": "string" },
                    "maxResults": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_repository_list_creatable_types",
            "List all 13 ABAP Cloud AFF object types creatable in the playground (CLAS, INTF, DDLS, BDEF, DDLX, DCLS, SRVD, TABL, DTEL, DOMA, STRU, MSAG, SRVB).",
            json!({
                "type": "object",
                "properties": {
                    "destination": { "type": "string" }
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_get_creatable_type_detail",
            "Get required fields, namespace rules, and AFF file patterns for creating an ABAP Cloud object type.",
            json!({
                "type": "object",
                "required": ["objectType"],
                "properties": {
                    "objectType": { "type": "string", "description": "Object type code (CLAS, INTF, DDLS, BDEF, DDLX, DCLS, SRVD, TABL, DTEL, DOMA, STRU, MSAG, SRVB)." },
                    "destination": { "type": "string" }
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_validate_creation",
            "Validate an ABAP object name and package before creation (enforces customer Z*/Y* namespace and blocks SAP-reserved namespaces).",
            json!({
                "type": "object",
                "required": ["objectType", "objectName"],
                "properties": {
                    "objectType": { "type": "string", "description": "Object type code (CLAS, INTF, DDLS, BDEF, DDLX, DCLS, SRVD, TABL, DTEL, DOMA, STRU, MSAG, SRVB)." },
                    "objectName": { "type": "string" },
                    "package": { "type": "string", "description": "Local package ($TMP)." },
                    "destination": { "type": "string" }
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_create",
            "Create a new clean-core ABAP Cloud object skeleton in AFF format (writes to --workspace in local mode, or returns scaffolded file contents in stateless cloud mode).",
            json!({
                "type": "object",
                "required": ["objectType", "objectName"],
                "properties": {
                    "objectType": { "type": "string", "description": "CLAS, INTF, DDLS, BDEF, DDLX, DCLS, SRVD, TABL, DTEL, DOMA, STRU, MSAG, or SRVB." },
                    "objectName": { "type": "string", "description": "Customer/local object name (e.g. ZCL_FLIGHT_DEMO, ZI_TRAVEL)." },
                    "description": { "type": "string" },
                    "package": { "type": "string", "default": "$TMP" },
                    "interfaces": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Interfaces to implement for CLAS (defaults to ['if_oo_adt_classrun'])."
                    },
                    "includeTestClass": {
                        "type": "boolean",
                        "description": "When true for CLAS, also scaffolds <name>.clas.testclasses.abap."
                    },
                    "useAcdsExtension": {
                        "type": "boolean",
                        "description": "When true for CDS/BDEF/TABL/STRU objects, uses SAPSE.adt-vscode .acds extension (e.g. .ddls.acds)."
                    },
                    "destination": { "type": "string" }
                }
            }),
        ),
        // ── 3. AFF File & Outline / IDE Intelligence Tools ───────────────────
        ToolDefinition::new(
            "abap_object_get_file_uri",
            "Resolve the AFF file URI for an ABAP object (optionally selecting a class include such as testclasses, locals_def, or locals_imp).",
            json!({
                "type": "object",
                "required": ["objectName"],
                "properties": {
                    "objectName": { "type": "string" },
                    "objectType": { "type": "string", "description": "Optional object type hint (CLAS, INTF, DDLS, BDEF, DDLX, DCLS, SRVD, TABL, DTEL, DOMA, STRU, MSAG, SRVB)." },
                    "include": { "type": "string", "enum": ["main", "testclasses", "locals_def", "locals_imp"] },
                    "destination": { "type": "string" },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_list_file_uris",
            "List all AFF file URIs belonging to an ABAP object, including its includes (.clas.testclasses.abap, etc.), identifying the main file.",
            json!({
                "type": "object",
                "required": ["objectName"],
                "properties": {
                    "objectName": { "type": "string" },
                    "objectType": { "type": "string", "description": "Optional object type hint (CLAS, INTF, DDLS, BDEF, DDLX, DCLS, SRVD, TABL, DTEL, DOMA, STRU, MSAG, SRVB)." },
                    "destination": { "type": "string" },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_read_file",
            "Read the source code of an ABAP/CDS AFF file (from local --workspace or inline files) or view the DDL schema of a built-in /DMO/* Flight Reference table.",
            json!({
                "type": "object",
                "properties": {
                    "uri": { "type": "string", "description": "File URI returned by abap_object_get_file_uri." },
                    "fileName": { "type": "string", "description": "Relative AFF filename." },
                    "objectName": { "type": "string", "description": "Object or /DMO/* table name." },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_get_aff_specification",
            "Retrieve the ABAP File Format (AFF) specification, filename conventions, and supported includes for all 13 ABAP Cloud object types.",
            json!({
                "type": "object",
                "properties": {
                    "objectType": { "type": "string", "description": "Optional filter (CLAS, INTF, DDLS, BDEF, DDLX, DCLS, SRVD, TABL, DTEL, DOMA, STRU, MSAG, SRVB). Omit to return all." }
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_get_document_symbols",
            "Return a flat list of symbols (classes, interfaces, methods, attributes, constants, types, CDS views, BDEF actions/determinations/validations) declared in one ABAP or CDS file.",
            json!({
                "type": "object",
                "properties": {
                    "uri": { "type": "string" },
                    "fileName": { "type": "string" },
                    "content": { "type": "string", "description": "Inline source code (optional in local --workspace mode)." },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_find_definition",
            "Resolve workspace-wide Go-to-Definition (F3) for an ABAP Cloud or CDS symbol at a 1-based (line, column) position (local variables, parameters, methods, attributes, classes, interfaces, types, CDS views, BDEFs, and DDIC tables).",
            json!({
                "type": "object",
                "required": ["line", "column"],
                "properties": {
                    "uri": { "type": "string", "description": "Optional file URI returned by abap_object_get_file_uri." },
                    "fileName": { "type": "string", "description": "Target AFF filename (defaults to first file if omitted)." },
                    "line": { "type": "integer", "minimum": 1, "description": "1-based line number." },
                    "column": { "type": "integer", "minimum": 1, "description": "1-based UTF-16 column number." },
                    "code": { "type": "string", "description": "Optional single-snippet shorthand." },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_find_references",
            "Find all Where-Used / references (Ctrl+Shift+G) for an ABAP Cloud or CDS symbol at a 1-based (line, column) position across workspace files (method-scoped for local variables/parameters, ignoring comments and string literals).",
            json!({
                "type": "object",
                "required": ["line", "column"],
                "properties": {
                    "uri": { "type": "string", "description": "Optional file URI returned by abap_object_get_file_uri." },
                    "fileName": { "type": "string", "description": "Target AFF filename (defaults to first file if omitted)." },
                    "line": { "type": "integer", "minimum": 1, "description": "1-based line number." },
                    "column": { "type": "integer", "minimum": 1, "description": "1-based UTF-16 column number." },
                    "code": { "type": "string", "description": "Optional single-snippet shorthand." },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_signature_help",
            "Resolve Signature Help (callable signature, parameters, and active parameter index) for the innermost unclosed ABAP Cloud method, constructor, stdlib, or built-in function call at a 1-based (line, column) position.",
            json!({
                "type": "object",
                "required": ["line", "column"],
                "properties": {
                    "uri": { "type": "string", "description": "Optional file URI returned by abap_object_get_file_uri." },
                    "fileName": { "type": "string", "description": "Target AFF filename (defaults to first file if omitted)." },
                    "line": { "type": "integer", "minimum": 1, "description": "1-based line number." },
                    "column": { "type": "integer", "minimum": 1, "description": "1-based UTF-16 column number." },
                    "code": { "type": "string", "description": "Optional single-snippet shorthand." },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_hover",
            "Return rich Hover type & documentation card (signature, category, documentation, and structure/RAP derived-type fields) at a 1-based (line, column) position.",
            json!({
                "type": "object",
                "required": ["line", "column"],
                "properties": {
                    "uri": { "type": "string", "description": "Optional file URI returned by abap_object_get_file_uri." },
                    "fileName": { "type": "string", "description": "Target AFF filename (defaults to first file if omitted)." },
                    "line": { "type": "integer", "minimum": 1, "description": "1-based line number." },
                    "column": { "type": "integer", "minimum": 1, "description": "1-based UTF-16 column number." },
                    "code": { "type": "string", "description": "Optional single-snippet shorthand." },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_complete",
            "Return context-aware ABAP Cloud & CDS code completions (methods, fields, variables, stdlib classes, keywords, and parameter snippets) at a 1-based (line, column) position.",
            json!({
                "type": "object",
                "required": ["line", "column"],
                "properties": {
                    "uri": { "type": "string", "description": "Optional file URI returned by abap_object_get_file_uri." },
                    "fileName": { "type": "string", "description": "Target AFF filename (defaults to first file if omitted)." },
                    "line": { "type": "integer", "minimum": 1, "description": "1-based line number." },
                    "column": { "type": "integer", "minimum": 1, "description": "1-based UTF-16 column number." },
                    "code": { "type": "string", "description": "Optional single-snippet shorthand." },
                    "files": files_schema_prop()
                }
            }),
        ),
        // ── 4. Check, Activate & ABAP Unit ───────────────────────────────────
        ToolDefinition::new(
            "abap_object_check",
            "Check ABAP Cloud & CDS objects for syntax errors and Language Version 5 (abap_for_cloud_development) Gatekeeper violations, returning structured diagnostics and 1-click Quick Fixes.",
            json!({
                "type": "object",
                "properties": {
                    "objectName": { "type": "string", "description": "Optional object name to filter reported diagnostics." },
                    "staticOnly": { "type": "boolean", "default": false, "description": "When true, runs per-file static ABAP Cloud v5 Gatekeeper checks (skipping cross-file HIR lowering)." },
                    "code": { "type": "string", "description": "Optional single-snippet shorthand." },
                    "fileName": { "type": "string", "description": "Filename when using `code` shorthand (default: demo.abap)." },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_activate",
            "Activate (parse, Gatekeeper-check, lower HIR, and compile VM bytecode across all workspace files) ABAP Cloud & CDS/RAP objects.",
            json!({
                "type": "object",
                "properties": {
                    "objectNames": { "type": "array", "items": { "type": "string" } },
                    "code": { "type": "string" },
                    "fileName": { "type": "string" },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_unit_run_tests",
            "Execute FOR TESTING ABAP Unit test classes (cl_abap_unit_assert) inside the deterministic fuel-capped ABAP Cloud VM and return per-method pass/fail + expected/actual diffs.",
            with_runtime_context_props(json!({
                "type": "object",
                "properties": {
                    "objectName": { "type": "string", "description": "Optional test class name filter (case-insensitive substring match)." },
                    "testMethod": { "type": "string", "description": "Optional test method name filter (case-insensitive substring match)." },
                    "code": { "type": "string" },
                    "fileName": { "type": "string" },
                    "files": files_schema_prop(),
                    "maxFuel": { "type": "integer", "minimum": 1000, "maximum": 1000000 }
                }
            })),
        ),
        // ── 5. ATC (ABAP Cloud Gatekeeper) & Deterministic Quick Fixes ───────
        ToolDefinition::new(
            "abap_atc_run_start",
            "Start an ABAP Cloud Gatekeeper (ATC-style) compliance run across workspace objects, returning a runId and findings with Quick Fix availability.",
            json!({
                "type": "object",
                "properties": {
                    "objectNames": { "type": "array", "items": { "type": "string" } },
                    "code": { "type": "string" },
                    "fileName": { "type": "string" },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_atc_run_get_result",
            "Retrieve findings from an ATC run started by abap_atc_run_start (or run statelessly when `files`/`code` are passed).",
            json!({
                "type": "object",
                "properties": {
                    "runId": { "type": "string" },
                    "code": { "type": "string" },
                    "fileName": { "type": "string" },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_atc_quickfixes_apply",
            "Apply deterministic ABAP Cloud Gatekeeper Quick Fixes (e.g. WRITE -> out->write, MOVE -> =) and return patched source code (optionally writing to local --workspace when --enable-edit-file is active).",
            json!({
                "type": "object",
                "properties": {
                    "codes": { "type": "array", "items": { "type": "string" }, "description": "Optional diagnostic codes to fix (omit to apply all available Quick Fixes)." },
                    "writeToDisk": { "type": "boolean", "description": "Local mode only (requires --enable-edit-file): persist patched files back to --workspace." },
                    "code": { "type": "string" },
                    "fileName": { "type": "string" },
                    "files": files_schema_prop()
                }
            }),
        ),
        // ── 6. Object Actions ────────────────────────────────────────────────
        ToolDefinition::new(
            "abap_object_list_actions",
            "List executable actions available for an ABAP/CDS object (run_classrun, run_unit_tests, data_preview, format, debug_trace).",
            json!({
                "type": "object",
                "properties": {
                    "objectName": { "type": "string" },
                    "objectType": { "type": "string", "description": "Optional object type code (CLAS, INTF, DDLS, BDEF, DDLX, DCLS, SRVD, TABL, DTEL, DOMA, STRU, MSAG, SRVB)." },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_object_run_action",
            "Execute an action on an ABAP/CDS object: run_classrun (IF_OO_ADT_CLASSRUN console output), run_unit_tests, data_preview (F8), format (Pretty Printer), or debug_trace.",
            with_runtime_context_props(json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["run_classrun", "run_unit_tests", "data_preview", "format", "debug_trace"]
                    },
                    "objectName": { "type": "string" },
                    "testMethod": { "type": "string" },
                    "fileName": { "type": "string" },
                    "code": { "type": "string" },
                    "files": files_schema_prop(),
                    "params": { "type": "object", "description": "Optional parameters (e.g. CDS view parameters for data_preview)." },
                    "privilegedAccess": { "type": "boolean", "default": true },
                    "maxRows": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "maxFuel": { "type": "integer", "minimum": 1000, "maximum": 1000000 },
                    "maxTraceSteps": { "type": "integer", "minimum": 10, "maximum": 5000 }
                }
            })),
        ),
        // ── 7. Playground Convenience Tools (`abap_playground_*`) ────────────
        ToolDefinition::new(
            "abap_playground_run",
            "One-shot compile & execute ABAP Cloud (Scratchpad or strict IF_OO_ADT_CLASSRUN class), ABAP SQL, CDS View Entities, and Managed RAP EML against the pre-seeded /DMO/* Flight Reference DB.",
            with_runtime_context_props(json!({
                "type": "object",
                "properties": {
                    "code": { "type": "string", "description": "Single-file ABAP Cloud snippet or ADT class shorthand." },
                    "fileName": { "type": "string", "default": "demo.abap" },
                    "files": files_schema_prop(),
                    "runUnitTests": { "type": "boolean", "default": false },
                    "maxFuel": { "type": "integer", "minimum": 1000, "maximum": 1000000 },
                    "maxHeapObjects": { "type": "integer", "minimum": 100, "maximum": 100000 }
                }
            })),
        ),
        ToolDefinition::new(
            "abap_playground_preview_entity",
            "Run ADT-style F8 Data Preview on a workspace CDS View Entity (DEFINE VIEW ENTITY, including parameterized views) or built-in /DMO/* table.",
            with_runtime_context_props(json!({
                "type": "object",
                "properties": {
                    "entityName": { "type": "string", "description": "CDS View Entity or /DMO/* table name (e.g. /DMO/FLIGHT, /DMO/TRAVEL, ZI_MY_VIEW)." },
                    "params": { "type": "object", "additionalProperties": { "type": "string" } },
                    "maxRows": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                    "privilegedAccess": { "type": "boolean", "default": true, "description": "When true (default, matching ADT F8), bypasses CDS DCL row authorization; set to false to enforce DCL rules using user/roles." },
                    "files": files_schema_prop()
                }
            })),
        ),
        ToolDefinition::new(
            "abap_playground_debug_trace",
            "Execute ABAP Cloud / RAP code while capturing a deterministic Time-Travel Debugger trace (statement snapshots, call stack, local variables, sy fields, and live uncommitted RAP buffer).",
            with_runtime_context_props(json!({
                "type": "object",
                "properties": {
                    "code": { "type": "string" },
                    "fileName": { "type": "string", "default": "demo.abap" },
                    "files": files_schema_prop(),
                    "runUnitTests": { "type": "boolean", "default": false },
                    "maxFuel": { "type": "integer", "minimum": 1000, "maximum": 1000000 },
                    "maxTraceSteps": { "type": "integer", "minimum": 10, "maximum": 5000, "default": 500 }
                }
            })),
        ),
        ToolDefinition::new(
            "abap_playground_expand_to_class",
            "Convert a Scratchpad ABAP Cloud snippet into a full ADT-ready `CLASS ... INTERFACES if_oo_adt_classrun` source file.",
            json!({
                "type": "object",
                "required": ["snippet"],
                "properties": {
                    "snippet": { "type": "string" },
                    "className": { "type": "string", "default": "zcl_playground_demo" }
                }
            }),
        ),
        ToolDefinition::new(
            "abap_playground_compile_cds_sql",
            "Compile a workspace ABAP CDS View Entity into parameterized SQL for SAP HANA, PostgreSQL, or SQLite.",
            json!({
                "type": "object",
                "required": ["entityName"],
                "properties": {
                    "entityName": { "type": "string" },
                    "dialect": { "type": "string", "enum": ["hana", "postgres", "sqlite"], "default": "hana" },
                    "params": { "type": "object", "additionalProperties": { "type": "string" } },
                    "files": files_schema_prop()
                }
            }),
        ),
        ToolDefinition::new(
            "abap_playground_odata",
            "Execute an OData V4 request (GET/POST/PATCH/PUT/DELETE) against a workspace CDS Service Definition (SRVD/SRVB), DDLS View Entity, and Managed RAP BDEF, returning HTTP status, headers, body, parsed JSON, table deltas, and committed RAP business events.",
            with_runtime_context_props(json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "method": { "type": "string", "enum": ["GET", "POST", "PATCH", "PUT", "DELETE"], "default": "GET" },
                    "path": { "type": "string", "description": "OData V4 request path (e.g. /odata/v4/ZUI_TRAVEL/$metadata or /odata/v4/ZUI_TRAVEL/Travel?$search=LH)." },
                    "serviceName": { "type": "string", "description": "Optional explicit SRVD service name (auto-detected from path or single workspace SRVD when omitted)." },
                    "query": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional OData query parameters ($filter, $search, $orderby, $top, $skip, $select, $expand, $count); merged with any query string in `path`." },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional HTTP request headers (e.g. If-Match, Content-Type)." },
                    "body": { "description": "Optional request body (UTF-8 string or JSON object/array)." },
                    "keyMode": { "type": "string", "enum": ["camelCase", "lower", "upper"], "default": "camelCase" },
                    "maxFuel": { "type": "integer", "minimum": 1000, "maximum": 1000000 },
                    "files": files_schema_prop()
                }
            })),
        ),
    ];

    if include_edit_file {
        tools.push(ToolDefinition::new(
            "abap_object_edit_file",
            "Edit the source code of an ABAP/CDS AFF file inside the local --workspace (opt-in via --enable-edit-file, mirroring SAPSE.adt-vscode's adt.mcpServer.enableEditFileToolForABAPObjects).",
            json!({
                "type": "object",
                "properties": {
                    "uri": { "type": "string" },
                    "fileName": { "type": "string" },
                    "content": { "type": "string", "description": "Full replacement content for the file." },
                    "oldText": { "type": "string", "description": "Optional exact substring to replace (used with newText)." },
                    "newText": { "type": "string", "description": "Replacement text when using oldText." }
                }
            }),
        ));
    }

    tools
}

/// Dispatch an MCP `tools/call` invocation.
pub async fn dispatch_tool(name: &str, args: &Value, rt: &ToolRuntime) -> Value {
    let outcome = match name {
        "abap_destination_list" => Ok(handle_destination_list(rt)),
        "abap_repository_search_object" => handle_search_object(args, rt),
        "abap_repository_list_creatable_types" => Ok(handle_list_creatable_types()),
        "abap_object_get_creatable_type_detail" => handle_creatable_type_detail(args),
        "abap_object_validate_creation" => handle_validate_creation(args, rt),
        "abap_object_create" => handle_object_create(args, rt),
        "abap_object_get_file_uri" => handle_get_file_uri(args, rt),
        "abap_object_list_file_uris" => handle_list_file_uris(args, rt),
        "abap_object_read_file" => handle_read_file(args, rt),
        "abap_object_edit_file" => handle_edit_file(args, rt),
        "abap_object_get_aff_specification" => handle_aff_specification(args),
        "abap_object_get_document_symbols" => handle_document_symbols(args, rt).await,
        "abap_object_find_definition" => handle_find_definition(args, rt).await,
        "abap_object_find_references" => handle_find_references(args, rt).await,
        "abap_object_signature_help" => handle_signature_help(args, rt).await,
        "abap_object_hover" => handle_hover(args, rt).await,
        "abap_object_complete" => handle_complete(args, rt).await,
        "abap_object_check" => handle_object_check(args, rt).await,
        "abap_object_activate" => handle_object_activate(args, rt).await,
        "abap_unit_run_tests" => handle_unit_run_tests(args, rt).await,
        "abap_atc_run_start" => handle_atc_run_start(args, rt).await,
        "abap_atc_run_get_result" => handle_atc_run_get_result(args, rt).await,
        "abap_atc_quickfixes_apply" => handle_atc_quickfixes_apply(args, rt).await,
        "abap_object_list_actions" => handle_list_actions(args, rt).await,
        "abap_object_run_action" => handle_run_action(args, rt).await,
        "abap_playground_run" => handle_playground_run(args, rt).await,
        "abap_playground_preview_entity" => handle_preview_entity(args, rt).await,
        "abap_playground_debug_trace" => handle_debug_trace(args, rt).await,
        "abap_playground_expand_to_class" => handle_expand_to_class(args).await,
        "abap_playground_compile_cds_sql" => handle_compile_cds_sql(args, rt).await,
        "abap_playground_odata" => handle_odata(args, rt).await,
        other => Err(format!("Unknown ABAP MCP tool: {other}")),
    };

    match outcome {
        Ok(val) => tool_result_json(&val),
        Err(msg) => tool_error(msg),
    }
}

// ─── Argument & Blocking Execution Helpers ───────────────────────────────────

fn str_arg(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn raw_str_arg(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(ToOwned::to_owned)
}

fn bool_arg(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn u64_arg(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(Value::as_u64)
}

fn usize_arg(args: &Value, key: &str) -> Option<usize> {
    args.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
}

fn string_vec_arg(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn string_map_arg(args: &Value, key: &str) -> HashMap<String, String> {
    args.get(key)
        .and_then(Value::as_object)
        .map(|obj| {
            obj.iter()
                .map(|(k, v)| {
                    let s = v
                        .as_str()
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| v.to_string());
                    (k.clone(), s)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_inline_files(args: &Value) -> Result<Option<Vec<SourceFileInput>>, String> {
    if let Some(arr) = args.get("files")
        && !arr.is_null()
    {
        let files: Vec<SourceFileInput> = serde_json::from_value(arr.clone())
            .map_err(|e| format!("Invalid `files` parameter: {e}"))?;
        if !files.is_empty() {
            return Ok(Some(files));
        }
    }
    if let Some(code) = raw_str_arg(args, "code").or_else(|| raw_str_arg(args, "source")) {
        let name = str_arg(args, "fileName").unwrap_or_else(|| "demo.abap".into());
        return Ok(Some(vec![SourceFileInput {
            name,
            content: code,
        }]));
    }
    Ok(None)
}

/// Resolve workspace files from inline args (`files[]` / `code`) or fall back to local `--workspace`.
fn resolve_workspace_files(args: &Value, rt: &ToolRuntime) -> Result<Vec<SourceFileInput>, String> {
    if let Some(inline) = parse_inline_files(args)? {
        return Ok(inline);
    }
    if rt.workspace.is_local() {
        let files = rt.workspace.load_local_files()?;
        if files.is_empty() {
            return Err(
                "Local workspace contains no ABAP/CDS AFF files yet. Use `abap_object_create` or pass inline `files` / `code`.".into(),
            );
        }
        return Ok(files);
    }
    Err(
        "Running in stateless cloud mode: pass `files: [{ name, content }]` or `code` in tool arguments."
            .into(),
    )
}

/// Run a CPU-bound HIR/VM closure on Tokio's blocking pool under the concurrency semaphore.
async fn run_sandboxed<F, T>(rt: &ToolRuntime, work: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    let _permit = Arc::clone(&rt.exec_semaphore)
        .acquire_owned()
        .await
        .map_err(|_| "Sandbox execution semaphore closed.".to_owned())?;
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| format!("Sandbox worker task failed: {e}"))?
}

fn build_vm_config(args: &Value) -> VmConfig {
    let mut cfg = VmConfig::default();
    if let Some(f) = u64_arg(args, "maxFuel") {
        cfg.max_fuel = f;
    }
    if let Some(h) = usize_arg(args, "maxHeapObjects") {
        cfg.max_heap_objects = h;
    }
    cfg.clamped()
}

/// Extracted runtime context parameters shared across execution/preview/OData MCP tools.
#[derive(Debug, Clone, Default)]
struct ParsedRuntimeContext {
    ctx: RuntimeContext,
    date: Option<String>,
    timezone: Option<String>,
}

impl ParsedRuntimeContext {
    fn from_args(args: &Value) -> Self {
        let user = str_arg(args, "user");
        let roles = string_vec_arg(args, "roles");
        let date = str_arg(args, "date");
        let timezone = str_arg(args, "timezone");
        let ctx = RuntimeContext {
            uname: user,
            datum: date.clone(),
            roles,
            ..RuntimeContext::default()
        };
        Self {
            ctx,
            date,
            timezone,
        }
    }

    fn build_vm<'p>(&self, prog: &'p CompiledProgram, cfg: VmConfig) -> Vm<'p> {
        let mut vm = Vm::with_context(prog, cfg, &self.ctx);
        if let Some(ref d) = self.date {
            vm.set_user_date(d.clone());
        }
        if let Some(ref tz) = self.timezone {
            vm.set_user_timezone(tz.clone());
        }
        vm
    }
}

/// Convert a 1-based `(line, column)` (UTF-16 code units within line) into a 0-based UTF-16 offset
/// matching `SourceText::from_normalized` (CRLF/CR normalized to LF).
#[must_use]
pub fn line_col_to_utf16_offset(content: &str, line: u32, column: u32) -> u32 {
    let normalized = content.replace("\r\n", "\n").replace('\r', "\n");
    let target_line = line.saturating_sub(1) as usize;
    let target_col = column.saturating_sub(1);
    let mut u16_offset = 0u32;
    for (cur_line, raw_line) in normalized.split('\n').enumerate() {
        if cur_line == target_line {
            let line_u16_len = raw_line.encode_utf16().count() as u32;
            return u16_offset + target_col.min(line_u16_len);
        }
        u16_offset += raw_line.encode_utf16().count() as u32 + 1;
    }
    u16_offset
}

fn percent_decode_query_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = &raw[i + 1..i + 3];
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Split an OData request path like `/odata/v4/ZUI_TRAVEL/Travel?$search=LH&$top=5`
/// into `(clean_path, query_params)`.
#[must_use]
pub fn split_odata_path_and_query(raw_path: &str) -> (String, HashMap<String, String>) {
    let Some((path_part, query_part)) = raw_path.split_once('?') else {
        return (raw_path.to_owned(), HashMap::new());
    };
    let mut query = HashMap::new();
    for pair in query_part.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_decode_query_component(k);
        let val = percent_decode_query_component(v);
        if !key.is_empty() {
            query.insert(key, val);
        }
    }
    (path_part.to_owned(), query)
}

/// Filter a [`DataPreviewResult`] through CDS DCL row authorization (`is_row_authorized_by_dcl`)
/// and truncate to `max_rows`.
pub fn filter_preview_by_dcl(vm: &mut Vm<'_>, preview: &mut DataPreviewResult, max_rows: usize) {
    let struct_ty = Rc::new(StructType {
        name: Some(preview.entity_name.clone()),
        fields: preview
            .columns
            .iter()
            .map(|(col_name, _)| StructField {
                name: col_name.to_ascii_uppercase(),
                ty: AbapType::String,
            })
            .collect(),
    });
    let entity_up = preview.entity_name.clone();
    let mut kept = Vec::new();
    for row in preview.rows.drain(..) {
        let fields: Vec<AbapValue> = row
            .iter()
            .zip(&preview.columns)
            .map(|(cell, (_, ty_label))| preview_cell_to_abap_value(cell, ty_label))
            .collect();
        let sv = StructValue {
            ty: Rc::clone(&struct_ty),
            fields,
        };
        if vm.is_row_authorized_by_dcl(&entity_up, &sv) {
            kept.push(row);
            if kept.len() >= max_rows {
                break;
            }
        }
    }
    preview.row_count = kept.len();
    preview.rows = kept;
}

fn preview_cell_to_abap_value(cell: &str, ty_label: &str) -> AbapValue {
    let trimmed = cell.trim();
    let low = ty_label.to_ascii_lowercase();
    if low == "i" || low == "int8" || low == "int4" || low == "int2" || low == "int1" {
        if let Ok(n) = trimmed.parse::<i64>() {
            return AbapValue::Int8(n);
        }
    } else if (low.starts_with("p(") || low == "f" || low.starts_with("decfloat"))
        && let Ok(f) = trimmed.parse::<f64>()
    {
        return AbapValue::Float(f);
    } else if low == "b" || low == "bool" {
        return AbapValue::Bool(trimmed.eq_ignore_ascii_case("X") || trimmed == "true");
    }
    AbapValue::Str(Rc::from(cell))
}

// ─── Tool Handlers ───────────────────────────────────────────────────────────

fn handle_destination_list(rt: &ToolRuntime) -> Value {
    json!({
        "destinations": [{
            "name": DEFAULT_DESTINATION,
            "description": "ABAP Cloud Educational Playground (Language Version 5, 2611/2702, pre-seeded /DMO/* Flight Reference DB)",
            "mode": if rt.workspace.is_local() { "local" } else { "stateless" },
            "defaultPackage": DEFAULT_PACKAGE,
            "languageVersion": "5",
            "abapRelease": "2611/2702",
            "workspaceRoot": rt.workspace.root_display(),
            "editFileEnabled": rt.workspace.is_local() && rt.enable_edit_file
        }]
    })
}

fn handle_search_object(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let query = str_arg(args, "query").unwrap_or_else(|| "*".into());
    let type_filter = str_arg(args, "objectType").map(|s| s.to_ascii_uppercase());
    let max_results = usize_arg(args, "maxResults").unwrap_or(50).clamp(1, 100);

    let mut matches: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    // 1. Workspace files (inline or local)
    let ws_files = match parse_inline_files(args)? {
        Some(f) => f,
        None if rt.workspace.is_local() => rt.workspace.load_local_files().unwrap_or_default(),
        None => Vec::new(),
    };
    for f in &ws_files {
        if let Some(info) = parse_aff_file_name(&f.name)
            && info.is_main
            && wildcard_match(&query, &info.object_name)
            && type_filter
                .as_deref()
                .is_none_or(|tf| tf == info.object_type)
            && seen.insert((info.object_type.clone(), info.object_name.clone()))
        {
            matches.push(json!({
                "name": info.object_name,
                "type": info.object_type,
                "package": DEFAULT_PACKAGE,
                "destination": DEFAULT_DESTINATION,
                "uri": rt.workspace.file_uri(&f.name),
                "source": "workspace"
            }));
        }
    }

    // 2. Built-in /DMO/* Flight Reference schemas
    for schema in builtin_dmo_schemas() {
        let obj_type = if schema.name.contains("/I_") {
            "DDLS"
        } else {
            "TABL"
        };
        if wildcard_match(&query, &schema.name)
            && type_filter.as_deref().is_none_or(|tf| tf == obj_type)
            && seen.insert((obj_type.to_owned(), schema.name.clone()))
        {
            matches.push(json!({
                "name": schema.name,
                "type": obj_type,
                "package": "/DMO/FLIGHT_LEGACY",
                "destination": DEFAULT_DESTINATION,
                "description": format!("Built-in /DMO/ Flight Reference entity ({} columns)", schema.row_type.fields.len()),
                "source": "builtin_dmo"
            }));
        }
    }

    // 3. Released stdlib classes & interfaces
    for (name, obj_type, desc) in builtin_stdlib_catalog() {
        if wildcard_match(&query, name)
            && type_filter.as_deref().is_none_or(|tf| tf == obj_type)
            && seen.insert((obj_type.to_owned(), name.to_owned()))
        {
            matches.push(json!({
                "name": name,
                "type": obj_type,
                "package": "SAP_BASIS_CLOUD",
                "destination": DEFAULT_DESTINATION,
                "description": desc,
                "source": "released_stdlib"
            }));
        }
    }

    matches.truncate(max_results);
    Ok(json!({
        "destination": DEFAULT_DESTINATION,
        "query": query,
        "count": matches.len(),
        "objects": matches
    }))
}

fn handle_list_creatable_types() -> Value {
    let types: Vec<Value> = AffObjectType::all()
        .iter()
        .map(|t| {
            json!({
                "type": t.code(),
                "description": t.description(),
                "defaultFilePattern": t.main_file_name("<name>", false),
                "acdsFilePattern": t.main_file_name("<name>", true),
            })
        })
        .collect();
    json!({
        "destination": DEFAULT_DESTINATION,
        "types": types
    })
}

fn handle_creatable_type_detail(args: &Value) -> Result<Value, String> {
    let raw = str_arg(args, "objectType").ok_or_else(|| "objectType is required".to_owned())?;
    let obj_type = AffObjectType::parse(&raw).ok_or_else(|| {
        format!("Unsupported objectType `{raw}` (supported: {ALL_AFF_TYPES_LIST}).")
    })?;

    let includes = if obj_type == AffObjectType::Clas {
        json!([
            "<name>.clas.testclasses.abap",
            "<name>.clas.locals_def.abap",
            "<name>.clas.locals_imp.abap"
        ])
    } else {
        json!([])
    };

    Ok(json!({
        "type": obj_type.code(),
        "description": obj_type.description(),
        "requiredFields": ["objectName"],
        "optionalFields": ["description", "package", "interfaces", "includeTestClass", "useAcdsExtension"],
        "defaultPackage": DEFAULT_PACKAGE,
        "namingRules": {
            "maxLength": 30,
            "allowedNamespaces": ["Z*", "Y*", "LCL_*", "LIF_*", "LTCL_*", "LHC_*"],
            "blockedNamespaces": ["CL_*", "IF_*", "I_*", "C_*", "/SAP*"]
        },
        "mainFilePattern": obj_type.main_file_name("<name>", false),
        "acdsFilePattern": obj_type.main_file_name("<name>", true),
        "includes": includes
    }))
}

fn handle_validate_creation(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let raw_type =
        str_arg(args, "objectType").ok_or_else(|| "objectType is required".to_owned())?;
    let obj_type = AffObjectType::parse(&raw_type)
        .ok_or_else(|| format!("Unsupported objectType `{raw_type}`."))?;
    let name = str_arg(args, "objectName").ok_or_else(|| "objectName is required".to_owned())?;
    let package = str_arg(args, "package");

    match validate_object_creation(obj_type, &name, package.as_deref()) {
        Ok(canonical) => {
            let main_file = obj_type.main_file_name(&canonical, false);
            let exists_locally = rt
                .workspace
                .resolve_local_path(&main_file)
                .map(|p| p.exists())
                .unwrap_or(false);
            if exists_locally {
                return Ok(json!({
                    "valid": false,
                    "objectName": canonical,
                    "objectType": obj_type.code(),
                    "errors": [{
                        "code": "OBJECT_ALREADY_EXISTS",
                        "message": format!("File `{main_file}` already exists in workspace.")
                    }]
                }));
            }
            Ok(json!({
                "valid": true,
                "objectName": canonical,
                "objectType": obj_type.code(),
                "package": package.unwrap_or_else(|| DEFAULT_PACKAGE.into()),
                "mainFile": main_file,
                "errors": []
            }))
        }
        Err(errors) => Ok(json!({
            "valid": false,
            "objectName": name.to_ascii_uppercase(),
            "objectType": obj_type.code(),
            "errors": errors
        })),
    }
}

fn handle_object_create(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let raw_type =
        str_arg(args, "objectType").ok_or_else(|| "objectType is required".to_owned())?;
    let obj_type = AffObjectType::parse(&raw_type)
        .ok_or_else(|| format!("Unsupported objectType `{raw_type}`."))?;
    let name = str_arg(args, "objectName").ok_or_else(|| "objectName is required".to_owned())?;
    let package = str_arg(args, "package");

    let canonical =
        validate_object_creation(obj_type, &name, package.as_deref()).map_err(|errs| {
            errs.iter()
                .filter_map(|e| e.get("message").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("; ")
        })?;

    let description = str_arg(args, "description");
    let interfaces = string_vec_arg(args, "interfaces");
    let include_test_class = bool_arg(args, "includeTestClass", false);
    let use_acds = bool_arg(args, "useAcdsExtension", false);

    let scaffolded = scaffold_object(
        obj_type,
        &canonical,
        description.as_deref(),
        &interfaces,
        include_test_class,
        use_acds,
    );

    let mut created_files = Vec::with_capacity(scaffolded.len());
    for f in scaffolded {
        let uri = if rt.workspace.is_local() {
            rt.workspace.write_local_file(&f.name, &f.content)?
        } else {
            rt.workspace.file_uri(&f.name)
        };
        created_files.push(json!({
            "name": f.name,
            "uri": uri,
            "content": f.content,
            "persistedToDisk": rt.workspace.is_local()
        }));
    }

    Ok(json!({
        "ok": true,
        "destination": DEFAULT_DESTINATION,
        "package": package.unwrap_or_else(|| DEFAULT_PACKAGE.into()),
        "objectName": canonical,
        "objectType": obj_type.code(),
        "files": created_files
    }))
}

fn handle_get_file_uri(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let obj_name = str_arg(args, "objectName")
        .ok_or_else(|| "objectName is required".to_owned())?
        .to_ascii_uppercase();
    let type_hint = str_arg(args, "objectType").and_then(|s| AffObjectType::parse(&s));
    let include = str_arg(args, "include")
        .unwrap_or_else(|| "main".into())
        .to_ascii_lowercase();

    let ws_files = match parse_inline_files(args)? {
        Some(f) => f,
        None if rt.workspace.is_local() => rt.workspace.load_local_files().unwrap_or_default(),
        None => Vec::new(),
    };

    for f in &ws_files {
        if let Some(info) = parse_aff_file_name(&f.name)
            && info.object_name == obj_name
            && info.include_kind == include
            && type_hint.is_none_or(|t| t.code() == info.object_type)
        {
            return Ok(json!({
                "objectName": info.object_name,
                "objectType": info.object_type,
                "include": info.include_kind,
                "isMain": info.is_main,
                "fileName": f.name,
                "uri": rt.workspace.file_uri(&f.name),
                "exists": true
            }));
        }
    }

    let obj_type = type_hint.unwrap_or(AffObjectType::Clas);
    let low = obj_name.to_ascii_lowercase();
    let candidate = if obj_type == AffObjectType::Clas && include != "main" {
        format!("{low}.clas.{include}.abap")
    } else {
        obj_type.main_file_name(&obj_name, false)
    };
    Ok(json!({
        "objectName": obj_name,
        "objectType": obj_type.code(),
        "include": include,
        "isMain": include == "main",
        "fileName": candidate,
        "uri": rt.workspace.file_uri(&candidate),
        "exists": false
    }))
}

fn handle_list_file_uris(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let obj_name = str_arg(args, "objectName")
        .ok_or_else(|| "objectName is required".to_owned())?
        .to_ascii_uppercase();
    let type_hint = str_arg(args, "objectType").and_then(|s| AffObjectType::parse(&s));

    let ws_files = match parse_inline_files(args)? {
        Some(f) => f,
        None if rt.workspace.is_local() => rt.workspace.load_local_files().unwrap_or_default(),
        None => Vec::new(),
    };

    let mut matched: Vec<Value> = ws_files
        .iter()
        .filter_map(|f| {
            let info = parse_aff_file_name(&f.name)?;
            if info.object_name == obj_name
                && type_hint.is_none_or(|t| t.code() == info.object_type)
            {
                Some(json!({
                    "fileName": f.name,
                    "uri": rt.workspace.file_uri(&f.name),
                    "objectType": info.object_type,
                    "include": info.include_kind,
                    "isMain": info.is_main
                }))
            } else {
                None
            }
        })
        .collect();

    if matched.is_empty() {
        let obj_type = type_hint.unwrap_or(AffObjectType::Clas);
        let main = obj_type.main_file_name(&obj_name, false);
        matched.push(json!({
            "fileName": main,
            "uri": rt.workspace.file_uri(&main),
            "objectType": obj_type.code(),
            "include": "main",
            "isMain": true
        }));
    }

    Ok(json!({
        "objectName": obj_name,
        "files": matched
    }))
}

fn handle_read_file(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    // 1. Check built-in /DMO/* DDL schema lookup by objectName
    if let Some(obj) = str_arg(args, "objectName")
        && let Some(ddl) = format_builtin_dmo_ddl(&obj)
    {
        return Ok(json!({
            "objectName": obj.to_ascii_uppercase(),
            "source": "builtin_dmo",
            "content": ddl
        }));
    }

    // 2. Check inline files
    if let Some(inline) = parse_inline_files(args)? {
        let target = str_arg(args, "uri")
            .or_else(|| str_arg(args, "fileName"))
            .or_else(|| str_arg(args, "objectName"));
        let found = if let Some(t) = target {
            let norm = rt.workspace.normalize_file_ref(&t).unwrap_or(t.clone());
            inline.iter().find(|f| {
                f.name.eq_ignore_ascii_case(&norm)
                    || parse_aff_file_name(&f.name)
                        .is_some_and(|i| i.object_name.eq_ignore_ascii_case(&t))
            })
        } else {
            inline.first()
        };
        if let Some(f) = found {
            return Ok(json!({
                "fileName": f.name,
                "uri": rt.workspace.file_uri(&f.name),
                "content": f.content
            }));
        }
    }

    // 3. Local workspace read
    if let Some(ref_str) = str_arg(args, "uri").or_else(|| str_arg(args, "fileName")) {
        let rel = rt.workspace.normalize_file_ref(&ref_str)?;
        let content = rt.workspace.read_local_file(&rel)?;
        return Ok(json!({
            "fileName": rel,
            "uri": rt.workspace.file_uri(&rel),
            "content": content
        }));
    }

    if let Some(obj) = str_arg(args, "objectName")
        && rt.workspace.is_local()
    {
        let files = rt.workspace.load_local_files()?;
        if let Some(f) = files.into_iter().find(|f| {
            parse_aff_file_name(&f.name)
                .is_some_and(|i| i.is_main && i.object_name.eq_ignore_ascii_case(&obj))
        }) {
            return Ok(json!({
                "fileName": f.name,
                "uri": rt.workspace.file_uri(&f.name),
                "content": f.content
            }));
        }
    }

    Err(
        "Specify `uri`, `fileName`, or `objectName` (e.g. a workspace object or `/DMO/TRAVEL`)."
            .into(),
    )
}

fn handle_edit_file(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    if !rt.workspace.is_local() || !rt.enable_edit_file {
        return Err(
            "abap_object_edit_file is disabled. Start abap-cloud-mcp locally with `--workspace <dir> --enable-edit-file` to enable file writes.".into(),
        );
    }
    let ref_str = str_arg(args, "uri")
        .or_else(|| str_arg(args, "fileName"))
        .ok_or_else(|| "uri or fileName is required".to_owned())?;
    let rel = rt.workspace.normalize_file_ref(&ref_str)?;

    let new_content = if let Some(full) = raw_str_arg(args, "content") {
        full
    } else if let (Some(old_text), Some(new_text)) =
        (raw_str_arg(args, "oldText"), raw_str_arg(args, "newText"))
    {
        let existing = rt.workspace.read_local_file(&rel)?;
        let matches = existing.matches(&old_text).count();
        if matches == 0 {
            return Err(format!("`oldText` not found in `{rel}`."));
        }
        if matches > 1 {
            return Err(format!(
                "`oldText` matched {matches} locations in `{rel}`; provide more context to make it unique."
            ));
        }
        existing.replacen(&old_text, &new_text, 1)
    } else {
        return Err("Provide either `content` (full replacement) or `oldText` + `newText`.".into());
    };

    let uri = rt.workspace.write_local_file(&rel, &new_content)?;
    Ok(json!({
        "ok": true,
        "fileName": rel,
        "uri": uri,
        "bytesWritten": new_content.len()
    }))
}

fn handle_aff_specification(args: &Value) -> Result<Value, String> {
    let raw = crate::resources::read_resource(crate::resources::URI_AFF_CONVENTIONS)?;
    let parsed: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    if let Some(filter) = str_arg(args, "objectType") {
        let code = AffObjectType::parse(&filter)
            .map(AffObjectType::code)
            .ok_or_else(|| format!("Unsupported objectType `{filter}`."))?;
        let item = parsed["objectTypes"]
            .as_array()
            .and_then(|arr| arr.iter().find(|t| t["type"] == code))
            .cloned()
            .ok_or_else(|| format!("No AFF specification found for `{code}`."))?;
        return Ok(item);
    }
    Ok(parsed)
}

async fn handle_document_symbols(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let (file_name, content) = if let Some(inline_content) = raw_str_arg(args, "content") {
        let name = str_arg(args, "fileName")
            .or_else(|| str_arg(args, "uri"))
            .unwrap_or_else(|| "demo.abap".into());
        (name, inline_content)
    } else if let Some(inline) = parse_inline_files(args)? {
        let target = str_arg(args, "fileName").or_else(|| str_arg(args, "uri"));
        let chosen = target
            .and_then(|t| inline.iter().find(|f| f.name.eq_ignore_ascii_case(&t)))
            .or_else(|| inline.first())
            .ok_or_else(|| "No source file supplied.".to_owned())?;
        (chosen.name.clone(), chosen.content.clone())
    } else if let Some(ref_str) = str_arg(args, "uri").or_else(|| str_arg(args, "fileName")) {
        let rel = rt.workspace.normalize_file_ref(&ref_str)?;
        let text = rt.workspace.read_local_file(&rel)?;
        (rel, text)
    } else {
        return Err(
            "Provide `content` + `fileName`, `files[]`, or a local workspace `uri`/`fileName`."
                .into(),
        );
    };

    let fname_clone = file_name.clone();
    let syms = run_sandboxed(rt, move || Ok(document_symbols(&fname_clone, &content))).await?;
    Ok(json!({
        "fileName": file_name,
        "count": syms.len(),
        "symbols": syms
    }))
}

fn resolve_target_file_and_position(
    args: &Value,
    files: &[SourceFileInput],
    rt: &ToolRuntime,
) -> Result<(String, u32, u32), String> {
    let line = u64_arg(args, "line")
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v >= 1)
        .ok_or_else(|| "`line` (>= 1) is required.".to_owned())?;
    let column = u64_arg(args, "column")
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v >= 1)
        .ok_or_else(|| "`column` (>= 1) is required.".to_owned())?;

    let target = if let Some(ref_str) = str_arg(args, "fileName").or_else(|| str_arg(args, "uri")) {
        let norm = rt.workspace.normalize_file_ref(&ref_str).unwrap_or(ref_str);
        files
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(&norm))
            .map(|f| f.name.clone())
            .unwrap_or(norm)
    } else {
        files
            .first()
            .map(|f| f.name.clone())
            .ok_or_else(|| "No source files supplied.".to_owned())?
    };

    Ok((target, line, column))
}

async fn handle_find_definition(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let (target_file, line, column) = resolve_target_file_and_position(args, &files, rt)?;
    let def = run_sandboxed(rt, move || {
        Ok(find_definition_at(&files, &target_file, line, column))
    })
    .await?;
    Ok(json!({
        "found": def.is_some(),
        "definition": def
    }))
}

async fn handle_find_references(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let (target_file, line, column) = resolve_target_file_and_position(args, &files, rt)?;
    let references = run_sandboxed(rt, move || {
        Ok(find_references_at(&files, &target_file, line, column))
    })
    .await?;
    Ok(json!({
        "count": references.len(),
        "references": references
    }))
}

async fn handle_signature_help(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let (target_file, line, column) = resolve_target_file_and_position(args, &files, rt)?;
    let sig = run_sandboxed(rt, move || {
        Ok(signature_help_at(&files, &target_file, line, column))
    })
    .await?;
    Ok(json!({
        "found": sig.is_some(),
        "signatureHelp": sig
    }))
}

async fn handle_hover(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let (target_file, line, column) = resolve_target_file_and_position(args, &files, rt)?;
    let hover = run_sandboxed(rt, move || {
        let content = files
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(&target_file))
            .or_else(|| files.first())
            .map(|f| f.content.as_str())
            .unwrap_or("");
        let offset = line_col_to_utf16_offset(content, line, column);
        Ok(hover_at(&files, &target_file, offset))
    })
    .await?;
    Ok(json!({
        "found": hover.is_some(),
        "hover": hover
    }))
}

async fn handle_complete(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let (target_file, line, column) = resolve_target_file_and_position(args, &files, rt)?;
    let resp = run_sandboxed(rt, move || {
        let content = files
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(&target_file))
            .or_else(|| files.first())
            .map(|f| f.content.as_str())
            .unwrap_or("");
        let offset = line_col_to_utf16_offset(content, line, column);
        Ok(complete_at(&files, &target_file, offset))
    })
    .await?;
    Ok(json!({
        "fromUtf16": resp.from_utf16,
        "toUtf16": resp.to_utf16,
        "count": resp.items.len(),
        "items": resp.items
    }))
}

async fn handle_object_check(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let obj_filter = str_arg(args, "objectName").map(|s| s.to_ascii_uppercase());
    let static_only = bool_arg(args, "staticOnly", false);

    run_sandboxed(rt, move || {
        if static_only {
            let mut all_diags = Vec::new();
            for f in &files {
                all_diags.extend(lint_file(&f.name, &f.content));
            }
            let diagnostics: Vec<CloudDiagnostic> = if let Some(ref target) = obj_filter {
                all_diags
                    .into_iter()
                    .filter(|d| {
                        parse_aff_file_name(&d.loc.file)
                            .is_some_and(|i| i.object_name.eq_ignore_ascii_case(target))
                            || d.loc.file.to_ascii_uppercase().contains(target)
                    })
                    .collect()
            } else {
                all_diags
            };
            let has_errors = diagnostics
                .iter()
                .any(|d| d.severity == abap_cloud_hir::Severity::Error);
            return Ok(json!({
                "ok": !has_errors,
                "mode": "Static",
                "staticOnly": true,
                "diagnostics": diagnostics
            }));
        }

        let ws = lower_workspace(&files);
        let diagnostics: Vec<CloudDiagnostic> = if let Some(ref target) = obj_filter {
            ws.diagnostics
                .into_iter()
                .filter(|d| {
                    parse_aff_file_name(&d.loc.file)
                        .is_some_and(|i| i.object_name.eq_ignore_ascii_case(target))
                        || d.loc.file.to_ascii_uppercase().contains(target)
                })
                .collect()
        } else {
            ws.diagnostics
        };
        let has_errors = diagnostics
            .iter()
            .any(|d| d.severity == abap_cloud_hir::Severity::Error);
        Ok(json!({
            "ok": !has_errors,
            "mode": ws.mode,
            "entrypointClass": ws.entrypoint_class,
            "testClasses": ws.test_classes,
            "cdsViews": ws.cds_views.iter().map(|v| &v.name).collect::<Vec<_>>(),
            "bdefs": ws.bdefs.iter().map(|b| &b.root_entity).collect::<Vec<_>>(),
            "diagnostics": diagnostics
        }))
    })
    .await
}

async fn handle_object_activate(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let file_names: Vec<String> = files.iter().map(|f| f.name.clone()).collect();

    run_sandboxed(rt, move || {
        let ws = lower_workspace(&files);
        if ws.has_errors() {
            return Ok(json!({
                "ok": false,
                "activated": [],
                "diagnostics": ws.diagnostics
            }));
        }
        let prog = compile_workspace(&ws);
        Ok(json!({
            "ok": true,
            "activated": file_names,
            "classes": prog.class_order,
            "cdsViews": ws.cds_views.iter().map(|v| &v.name).collect::<Vec<_>>(),
            "bdefs": ws.bdefs.iter().map(|b| &b.root_entity).collect::<Vec<_>>(),
            "testClasses": ws.test_classes,
            "diagnostics": ws.diagnostics
        }))
    })
    .await
}

async fn handle_unit_run_tests(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let cfg = build_vm_config(args);
    let rctx = ParsedRuntimeContext::from_args(args);
    let obj_filter = str_arg(args, "objectName").map(|s| s.to_ascii_uppercase());
    let method_filter = str_arg(args, "testMethod").map(|s| s.to_ascii_uppercase());

    run_sandboxed(rt, move || {
        let ws = lower_workspace(&files);
        if ws.has_errors() {
            return Ok(json!({
                "ok": false,
                "diagnostics": ws.diagnostics,
                "totalTests": 0,
                "passed": 0,
                "failed": 0,
                "unitTests": []
            }));
        }
        let prog = compile_workspace(&ws);
        let mut vm = rctx.build_vm(&prog, cfg);
        let exec = vm.execute(true);
        let tests: Vec<_> = exec
            .unit_tests
            .into_iter()
            .filter(|t| {
                obj_filter
                    .as_deref()
                    .is_none_or(|f| t.class_name.to_ascii_uppercase().contains(f))
                    && method_filter
                        .as_deref()
                        .is_none_or(|f| t.method_name.to_ascii_uppercase().contains(f))
            })
            .collect();
        let passed = tests.iter().filter(|t| t.passed).count();
        let failed = tests.len() - passed;
        let ok = exec.runtime_error.is_none() && failed == 0;
        Ok(json!({
            "ok": ok,
            "totalTests": tests.len(),
            "passed": passed,
            "failed": failed,
            "fuelUsed": exec.fuel_used,
            "runtimeError": exec.runtime_error,
            "unitTests": tests,
            "diagnostics": ws.diagnostics
        }))
    })
    .await
}

fn diagnostics_to_atc_findings(diags: &[CloudDiagnostic]) -> Vec<Value> {
    diags
        .iter()
        .enumerate()
        .map(|(idx, d)| {
            json!({
                "findingId": format!("ATC-{:04}", idx + 1),
                "code": d.code,
                "severity": d.severity,
                "file": d.loc.file,
                "line": d.loc.line,
                "column": d.loc.column,
                "message": d.message,
                "hasQuickFix": d.quick_fix.is_some(),
                "quickFix": d.quick_fix
            })
        })
        .collect()
}

async fn handle_atc_run_start(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let checked_files: Vec<String> = files.iter().map(|f| f.name.clone()).collect();
    let run_id = Uuid::new_v4().to_string();

    let findings = run_sandboxed(rt, move || {
        let ws = lower_workspace(&files);
        Ok(diagnostics_to_atc_findings(&ws.diagnostics))
    })
    .await?;

    rt.store_atc_run(CachedAtcRun {
        run_id: run_id.clone(),
        findings: findings.clone(),
        checked_files: checked_files.clone(),
    });

    let quickfix_count = findings
        .iter()
        .filter(|f| f["hasQuickFix"].as_bool().unwrap_or(false))
        .count();

    Ok(json!({
        "runId": run_id,
        "status": "completed",
        "checkVariant": "ABAP_CLOUD_LANGUAGE_VERSION_5",
        "checkedFiles": checked_files,
        "findingCount": findings.len(),
        "quickFixableCount": quickfix_count,
        "findings": findings
    }))
}

async fn handle_atc_run_get_result(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    if let Some(run_id) = str_arg(args, "runId")
        && let Some(cached) = rt.find_atc_run(&run_id)
    {
        return Ok(json!({
            "runId": cached.run_id,
            "status": "completed",
            "checkedFiles": cached.checked_files,
            "findingCount": cached.findings.len(),
            "findings": cached.findings
        }));
    }

    // Stateless fallback: if caller passed inline `files`/`code`, run directly
    if parse_inline_files(args)?.is_some() || rt.workspace.is_local() {
        return handle_atc_run_start(args, rt).await;
    }

    Err("Unknown or expired `runId` (in stateless mode, pass `files` or `code`, or use findings directly from `abap_atc_run_start`).".into())
}

async fn handle_atc_quickfixes_apply(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let filter_codes: Vec<String> = string_vec_arg(args, "codes")
        .into_iter()
        .map(|s| s.to_ascii_uppercase())
        .collect();
    let write_to_disk = bool_arg(args, "writeToDisk", false);

    if write_to_disk && (!rt.workspace.is_local() || !rt.enable_edit_file) {
        return Err(
            "`writeToDisk: true` requires local `--workspace` mode with `--enable-edit-file`."
                .into(),
        );
    }

    let (patched_files, applied_count) = run_sandboxed(rt, move || {
        let ws = lower_workspace(&files);
        let mut diags_by_file: HashMap<String, Vec<CloudDiagnostic>> = HashMap::new();
        for d in ws.diagnostics {
            diags_by_file.entry(d.loc.file.clone()).or_default().push(d);
        }

        let mut total_applied = 0usize;
        let mut out_files = Vec::new();
        for f in files {
            if let Some(file_diags) = diags_by_file.remove(&f.name) {
                let (updated, applied) = apply_quick_fixes(&f.content, &file_diags, &filter_codes);
                if !applied.is_empty() {
                    total_applied += applied.len();
                    let applied_codes: Vec<String> = applied.into_iter().map(|a| a.code).collect();
                    out_files.push((f.name, updated, applied_codes));
                }
            }
        }
        Ok((out_files, total_applied))
    })
    .await?;

    let mut result_files = Vec::with_capacity(patched_files.len());
    for (name, updated, codes) in patched_files {
        let persisted = if write_to_disk {
            rt.workspace.write_local_file(&name, &updated)?;
            true
        } else {
            false
        };
        result_files.push(json!({
            "name": name,
            "uri": rt.workspace.file_uri(&name),
            "appliedCodes": codes,
            "content": updated,
            "persistedToDisk": persisted
        }));
    }

    Ok(json!({
        "ok": true,
        "appliedCount": applied_count,
        "files": result_files
    }))
}

async fn handle_list_actions(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let obj_name = str_arg(args, "objectName");
    let type_hint = str_arg(args, "objectType").and_then(|s| AffObjectType::parse(&s));

    let mut actions = vec![json!({
        "id": "format",
        "title": "Pretty Print / Format ABAP Cloud & CDS source"
    })];

    let is_dmo = obj_name
        .as_deref()
        .is_some_and(|n| n.to_ascii_uppercase().starts_with("/DMO/"));

    if is_dmo || matches!(type_hint, Some(AffObjectType::Ddls | AffObjectType::Tabl)) {
        actions.push(json!({
            "id": "data_preview",
            "title": "ADT F8 Data Preview"
        }));
    }

    if !is_dmo
        && !matches!(
            type_hint,
            Some(
                AffObjectType::Ddls
                    | AffObjectType::Ddlx
                    | AffObjectType::Dcls
                    | AffObjectType::Srvd
                    | AffObjectType::Tabl
                    | AffObjectType::Dtel
                    | AffObjectType::Doma
                    | AffObjectType::Stru
                    | AffObjectType::Msag
                    | AffObjectType::Srvb
            )
        )
    {
        actions.push(json!({
            "id": "run_classrun",
            "title": "Run ABAP Application (IF_OO_ADT_CLASSRUN Console)"
        }));
        actions.push(json!({
            "id": "run_unit_tests",
            "title": "Run ABAP Unit Tests (FOR TESTING)"
        }));
        actions.push(json!({
            "id": "debug_trace",
            "title": "Capture Deterministic Time-Travel Debugger Trace (/h)"
        }));
    }

    // If workspace files are available, inspect them to see if CDS views exist too.
    if let Ok(files) = resolve_workspace_files(args, rt) {
        let has_cds = run_sandboxed(rt, move || {
            let ws = lower_workspace(&files);
            Ok(!ws.cds_views.is_empty())
        })
        .await
        .unwrap_or(false);
        if has_cds && !actions.iter().any(|a| a["id"] == "data_preview") {
            actions.push(json!({
                "id": "data_preview",
                "title": "ADT F8 Data Preview"
            }));
        }
    }

    Ok(json!({
        "objectName": obj_name,
        "actions": actions
    }))
}

async fn handle_run_action(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let action = str_arg(args, "action").ok_or_else(|| "action is required".to_owned())?;
    match action.as_str() {
        "run_classrun" => handle_playground_run(args, rt).await,
        "run_unit_tests" => handle_unit_run_tests(args, rt).await,
        "data_preview" => {
            let mut forwarded = args.clone();
            if forwarded.get("entityName").is_none()
                && let Some(obj) = str_arg(args, "objectName")
                && let Some(map) = forwarded.as_object_mut()
            {
                map.insert("entityName".into(), Value::String(obj));
            }
            handle_preview_entity(&forwarded, rt).await
        }
        "format" => {
            let files = resolve_workspace_files(args, rt)?;
            let target = str_arg(args, "fileName").or_else(|| str_arg(args, "objectName"));
            run_sandboxed(rt, move || {
                let chosen = target
                    .as_deref()
                    .and_then(|t| {
                        files.iter().find(|f| {
                            f.name.eq_ignore_ascii_case(t)
                                || parse_aff_file_name(&f.name)
                                    .is_some_and(|i| i.object_name.eq_ignore_ascii_case(t))
                        })
                    })
                    .or_else(|| files.first())
                    .ok_or_else(|| "No source file found to format.".to_owned())?;
                let formatted = format_source(&chosen.name, &chosen.content);
                Ok(json!({
                    "ok": true,
                    "fileName": chosen.name,
                    "formatted": formatted
                }))
            })
            .await
        }
        "debug_trace" => handle_debug_trace(args, rt).await,
        other => Err(format!(
            "Unsupported action `{other}` (expected run_classrun, run_unit_tests, data_preview, format, or debug_trace)."
        )),
    }
}

async fn handle_playground_run(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let run_unit_tests = bool_arg(args, "runUnitTests", false);
    let cfg = build_vm_config(args);
    let rctx = ParsedRuntimeContext::from_args(args);

    run_sandboxed(rt, move || {
        let ws = lower_workspace(&files);
        if ws.has_errors() {
            return Ok(json!({
                "ok": false,
                "mode": ws.mode,
                "diagnostics": ws.diagnostics,
                "plainConsole": null,
                "rapEvents": [],
                "execution": null
            }));
        }
        let prog = compile_workspace(&ws);
        let mut vm = rctx.build_vm(&prog, cfg);
        let exec = vm.execute(run_unit_tests);
        let plain = exec.console.plain_text();
        let ok = exec.runtime_error.is_none() && exec.unit_tests.iter().all(|u| u.passed);
        Ok(json!({
            "ok": ok,
            "mode": ws.mode,
            "entrypointClass": ws.entrypoint_class,
            "plainConsole": plain,
            "fuelUsed": exec.fuel_used,
            "runtimeError": exec.runtime_error,
            "unitTests": exec.unit_tests,
            "consoleEntries": exec.console.entries,
            "rapEvents": exec.rap_events,
            "diagnostics": ws.diagnostics
        }))
    })
    .await
}

async fn handle_preview_entity(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = match parse_inline_files(args)? {
        Some(f) => f,
        None if rt.workspace.is_local() => rt.workspace.load_local_files().unwrap_or_default(),
        None => Vec::new(),
    };
    let entity_name = str_arg(args, "entityName");
    let params = string_map_arg(args, "params");
    let max_rows = usize_arg(args, "maxRows")
        .unwrap_or(100)
        .clamp(1, HARD_MAX_PREVIEW_ROWS);
    let privileged_access = bool_arg(args, "privilegedAccess", true);
    let rctx = ParsedRuntimeContext::from_args(args);

    run_sandboxed(rt, move || {
        let ws = lower_workspace(&files);
        let mut available_entities: Vec<String> =
            ws.cds_views.iter().map(|v| v.name.clone()).collect();
        for s in builtin_dmo_schemas() {
            available_entities.push(s.name);
        }
        if ws.has_errors() {
            return Ok(json!({
                "ok": false,
                "diagnostics": ws.diagnostics,
                "availableEntities": available_entities,
                "error": "Fix workspace syntax/Cloud errors before running Data Preview."
            }));
        }
        let target = entity_name
            .filter(|s| !s.trim().is_empty())
            .or_else(|| ws.cds_views.first().map(|v| v.name.clone()))
            .unwrap_or_else(|| "/DMO/TRAVEL".into());

        let prog = compile_workspace(&ws);
        let mut vm = rctx.build_vm(&prog, VmConfig::default());
        let fetch_limit = if privileged_access {
            max_rows
        } else {
            HARD_MAX_PREVIEW_ROWS
        };
        match vm.preview_entity(&target, &params, fetch_limit) {
            Ok(mut preview) => {
                if !privileged_access {
                    filter_preview_by_dcl(&mut vm, &mut preview, max_rows);
                }
                Ok(json!({
                    "ok": true,
                    "entity": target,
                    "privilegedAccess": privileged_access,
                    "availableEntities": available_entities,
                    "preview": preview,
                    "diagnostics": ws.diagnostics
                }))
            }
            Err(rerr) => Ok(json!({
                "ok": false,
                "entity": target,
                "privilegedAccess": privileged_access,
                "availableEntities": available_entities,
                "error": format!("{}: {}", rerr.exception_class, rerr.message),
                "diagnostics": ws.diagnostics
            })),
        }
    })
    .await
}

async fn handle_debug_trace(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let run_unit_tests = bool_arg(args, "runUnitTests", false);
    let cfg = build_vm_config(args);
    let rctx = ParsedRuntimeContext::from_args(args);
    let max_steps = usize_arg(args, "maxTraceSteps")
        .unwrap_or(500)
        .clamp(10, HARD_MAX_TRACE_STEPS);

    run_sandboxed(rt, move || {
        let ws = lower_workspace(&files);
        if ws.has_errors() {
            return Ok(json!({
                "ok": false,
                "diagnostics": ws.diagnostics,
                "trace": null
            }));
        }
        let prog = compile_workspace(&ws);
        let mut vm = rctx.build_vm(&prog, cfg);
        let trace = vm.execute_with_trace(run_unit_tests, max_steps);
        let ok = trace.execution.runtime_error.is_none();
        Ok(json!({
            "ok": ok,
            "diagnostics": ws.diagnostics,
            "trace": trace
        }))
    })
    .await
}

async fn handle_expand_to_class(args: &Value) -> Result<Value, String> {
    let snippet = raw_str_arg(args, "snippet").ok_or_else(|| "snippet is required".to_owned())?;
    let class_name = str_arg(args, "className").unwrap_or_else(|| "zcl_playground_demo".into());
    let source = expand_scratchpad_to_adt_class(&snippet, &class_name);
    Ok(json!({
        "className": class_name.to_ascii_uppercase(),
        "fileName": format!("{}.clas.abap", class_name.to_ascii_lowercase()),
        "source": source
    }))
}

async fn handle_compile_cds_sql(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let entity_name = str_arg(args, "entityName")
        .ok_or_else(|| "entityName is required".to_owned())?
        .to_ascii_uppercase();
    let dialect_str = str_arg(args, "dialect")
        .unwrap_or_else(|| "hana".into())
        .to_ascii_lowercase();
    let dialect = match dialect_str.as_str() {
        "hana" => SqlDialect::Hana,
        "postgres" | "postgresql" => SqlDialect::Postgres,
        "sqlite" => SqlDialect::Sqlite,
        other => {
            return Err(format!(
                "Unsupported SQL dialect `{other}` (expected hana, postgres, or sqlite)."
            ));
        }
    };
    let params = string_map_arg(args, "params");

    run_sandboxed(rt, move || {
        let ws = lower_workspace(&files);
        if ws.has_errors() {
            return Ok(json!({
                "ok": false,
                "diagnostics": ws.diagnostics
            }));
        }
        let prog = compile_workspace(&ws);
        let Some(view) = prog.cds_views.get(&entity_name) else {
            return Err(format!(
                "CDS View Entity `{entity_name}` not found in workspace."
            ));
        };
        let compiled = compile_query_plan_with_string_params(&view.query, dialect, &params)?;
        Ok(json!({
            "ok": true,
            "entity": entity_name,
            "dialect": dialect_str,
            "compiled": compiled
        }))
    })
    .await
}

async fn handle_odata(args: &Value, rt: &ToolRuntime) -> Result<Value, String> {
    let files = resolve_workspace_files(args, rt)?;
    let method = str_arg(args, "method")
        .unwrap_or_else(|| "GET".into())
        .to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "PATCH" | "PUT" | "DELETE") {
        return Err(format!(
            "Unsupported OData HTTP method `{method}` (expected GET, POST, PATCH, PUT, or DELETE)."
        ));
    }
    let raw_path = str_arg(args, "path").ok_or_else(|| "`path` is required.".to_owned())?;
    let service_name = str_arg(args, "serviceName");
    let (clean_path, mut query) = split_odata_path_and_query(&raw_path);
    for (k, v) in string_map_arg(args, "query") {
        query.insert(k, v);
    }
    let headers = string_map_arg(args, "headers");
    let body = match args.get("body") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    };
    let key_mode = match str_arg(args, "keyMode")
        .unwrap_or_else(|| "camelCase".into())
        .to_ascii_lowercase()
        .as_str()
    {
        "camelcase" | "camel" => JsonKeyMode::CamelCase,
        "lower" => JsonKeyMode::Lower,
        "upper" => JsonKeyMode::Upper,
        other => {
            return Err(format!(
                "Unsupported `keyMode` `{other}` (expected camelCase, lower, or upper)."
            ));
        }
    };
    let cfg = build_vm_config(args);
    let rctx = ParsedRuntimeContext::from_args(args);

    run_sandboxed(rt, move || {
        let ws = lower_workspace(&files);
        if ws.has_errors() {
            return Ok(json!({
                "ok": false,
                "status": 400,
                "headers": {},
                "body": "",
                "tableDeltas": [],
                "rapEvents": [],
                "diagnostics": ws.diagnostics
            }));
        }
        let prog = compile_workspace(&ws);
        let mut vm = rctx.build_vm(&prog, cfg);
        let req = HttpRequestData {
            method,
            path: clean_path,
            query,
            headers,
            body,
        };
        let inv = vm.handle_odata_request(service_name.as_deref(), &req, key_mode);
        let rap_events = vm.rap_events().to_vec();
        let parsed_json = serde_json::from_str::<Value>(&inv.response.body).ok();

        let mut out = json!({
            "ok": inv.ok,
            "status": inv.response.status,
            "reason": inv.response.reason,
            "headers": inv.response.headers,
            "body": inv.response.body,
            "tableDeltas": inv.table_deltas,
            "rapEvents": rap_events,
            "fuelUsed": inv.fuel_used,
            "diagnostics": ws.diagnostics
        });
        if let Some(jv) = parsed_json
            && let Some(map) = out.as_object_mut()
        {
            map.insert("json".into(), jv);
        }
        Ok(out)
    })
    .await
}
