//! Read-only MCP Resources (`abap://dmo/schemas`, `abap://sandbox/capabilities`, `abap://aff/conventions`).

use abap_cloud_hir::{MAX_WORKSPACE_FILES, MAX_WORKSPACE_SOURCE_BYTES, builtin_dmo_schemas};
use abap_cloud_vm::{
    HARD_MAX_FUEL, HARD_MAX_HEAP_OBJECTS, HARD_MAX_PREVIEW_ROWS, HARD_MAX_TRACE_STEPS,
    MAX_CONSOLE_ENTRIES, MAX_CONSOLE_TEXT_BYTES, MAX_DB_TABLE_ROWS,
};
use serde_json::{Value, json};

pub const URI_DMO_SCHEMAS: &str = "abap://dmo/schemas";
pub const URI_SANDBOX_CAPABILITIES: &str = "abap://sandbox/capabilities";
pub const URI_AFF_CONVENTIONS: &str = "abap://aff/conventions";

/// `resources/list` payload.
#[must_use]
pub fn list_resources_json() -> Value {
    json!({
        "resources": [
            {
                "uri": URI_DMO_SCHEMAS,
                "name": "/DMO/* Flight Reference Schemas",
                "description": "Column schemas and primary keys for all pre-seeded /DMO/* tables and /DMO/I_* released views.",
                "mimeType": "application/json"
            },
            {
                "uri": URI_SANDBOX_CAPABILITIES,
                "name": "ABAP Cloud Sandbox Capabilities & Limits",
                "description": "Supported ABAP Cloud 2611/2702 syntax, CDS/RAP runtime features, released stdlib APIs, and compile-time ceilings.",
                "mimeType": "application/json"
            },
            {
                "uri": URI_AFF_CONVENTIONS,
                "name": "ABAP File Format (AFF) & SAPSE.adt-vscode Conventions",
                "description": "Supported AFF filenames, testclass includes, and .acds / .as* extensions compatible with SAPSE.adt-vscode.",
                "mimeType": "application/json"
            }
        ]
    })
}

/// `resources/read` dispatcher.
pub fn read_resource(uri: &str) -> Result<String, String> {
    match uri {
        URI_DMO_SCHEMAS => {
            let schemas: Vec<Value> = builtin_dmo_schemas()
                .into_iter()
                .map(|s| {
                    let cols: Vec<Value> = s
                        .row_type
                        .fields
                        .iter()
                        .map(|c| {
                            let is_key =
                                s.key_fields.iter().any(|k| k.eq_ignore_ascii_case(&c.name));
                            json!({
                                "name": c.name,
                                "type": c.ty.label(),
                                "isKey": is_key,
                            })
                        })
                        .collect();
                    json!({
                        "name": s.name,
                        "columns": cols,
                    })
                })
                .collect();
            let payload = json!({
                "dataset": "/DMO/ Flight Reference (in-memory, resets per execution)",
                "tablesAndViews": schemas,
            });
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
        }
        URI_SANDBOX_CAPABILITIES => {
            let payload = json!({
                "languageVersion": "abap_for_cloud_development (Language Version 5)",
                "releases": ["2611", "2702"],
                "adtCompatibility": "SAPSE.adt-vscode",
                "license": "SAP Developer License Agreement v3.2 (non-production educational sandbox)",
                "features": [
                    "Scratchpad mode + Strict ADT Class mode (IF_OO_ADT_CLASSRUN)",
                    "ABAP Cloud Gatekeeper with 1-click Quick Fixes and CLOUD_SAP_NAMESPACE enforcement",
                    "ABAP 2611/2702 syntax: typed literals, TYPE b booleans, polymorphic structures, IS COMPATIBLE WITH, CASE DATA TYPE OF, DELETE DUPLICATES without sorting, recursive TYPE REF TO, RAP READ ENTITY ... WITH CHANGES",
                    "ABAP SQL: SELECT, CTEs (WITH +cte), window functions, EXISTS/IN subqueries, FOR ALL ENTRIES, RANGE OF, UNION/INTERSECT/EXCEPT, CURRENCY_CONVERSION, UNIT_CONVERSION, SELECT FROM @lt_itab, DML",
                    "Executable ABAP CDS View Entities (DEFINE VIEW ENTITY, associations, parameters, view-on-view, F8 Data Preview, SQL compilation to HANA/Postgres/SQLite)",
                    "Managed RAP Runtime (BDEF, behavior pools, EML MODIFY/READ/COMMIT/ROLLBACK, determinations, validations, actions, compositions, Managed Draft)",
                    "ABAP Unit (FOR TESTING + CL_ABAP_UNIT_ASSERT)",
                    "Deterministic Time-Travel Debugger (/h trace with stack, locals, sy, and live RAP buffer)"
                ],
                "releasedStdlib": [
                    "/UI2/CL_JSON",
                    "XCO_CP_JSON",
                    "CL_SYSTEM_UUID",
                    "CL_ABAP_TYPEDESCR",
                    "CL_ABAP_STRUCTDESCR",
                    "CL_ABAP_TABLEDESCR",
                    "CL_ABAP_REGEX",
                    "CL_ABAP_MATCHER",
                    "CL_ABAP_RANDOM_INT",
                    "CL_ABAP_CONV_CODEPAGE",
                    "CL_ABAP_CHAR_UTILITIES",
                    "CL_ABAP_CONTEXT_INFO",
                    "CL_ABAP_TSTMP",
                    "CL_CSV_WRITER",
                    "CL_ABAP_UNIT_ASSERT",
                    "CL_ABAP_BEHAVIOR_HANDLER"
                ],
                "hardLimits": {
                    "maxWorkspaceFiles": MAX_WORKSPACE_FILES,
                    "maxWorkspaceSourceBytes": MAX_WORKSPACE_SOURCE_BYTES,
                    "hardMaxFuel": HARD_MAX_FUEL,
                    "hardMaxHeapObjects": HARD_MAX_HEAP_OBJECTS,
                    "maxDbTableRows": MAX_DB_TABLE_ROWS,
                    "maxConsoleEntries": MAX_CONSOLE_ENTRIES,
                    "maxConsoleTextBytes": MAX_CONSOLE_TEXT_BYTES,
                    "hardMaxTraceSteps": HARD_MAX_TRACE_STEPS,
                    "hardMaxPreviewRows": HARD_MAX_PREVIEW_ROWS
                }
            });
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
        }
        URI_AFF_CONVENTIONS => {
            let payload = json!({
                "package": "$TMP",
                "allowedNamespaces": ["Z*", "Y*", "LCL_*", "LIF_*", "LTC_*", "LTCL_*", "LHC_*", "LSC_*", "LCX_*", "/DMO/*"],
                "objectTypes": [
                    {
                        "type": "CLAS",
                        "description": "ABAP Cloud Class",
                        "mainFile": "<name>.clas.abap",
                        "includes": [
                            "<name>.clas.testclasses.abap",
                            "<name>.clas.locals_def.abap",
                            "<name>.clas.locals_imp.abap"
                        ]
                    },
                    {
                        "type": "INTF",
                        "description": "ABAP Cloud Interface",
                        "mainFile": "<name>.intf.abap",
                        "includes": []
                    },
                    {
                        "type": "DDLS",
                        "description": "ABAP CDS Data Definition (View Entity)",
                        "mainFile": "<name>.ddls.asddls",
                        "alternateExtensions": ["<name>.ddls.acds", "<name>.acds"]
                    },
                    {
                        "type": "BDEF",
                        "description": "RAP Behavior Definition",
                        "mainFile": "<name>.bdef.asbdef",
                        "alternateExtensions": ["<name>.bdef.acds"]
                    },
                    {
                        "type": "DDLX",
                        "description": "ABAP CDS Metadata Extension",
                        "mainFile": "<name>.ddlx.asddlx",
                        "alternateExtensions": ["<name>.ddlx.acds"]
                    },
                    {
                        "type": "DCLS",
                        "description": "ABAP CDS Access Control",
                        "mainFile": "<name>.dcls.asdcls",
                        "alternateExtensions": ["<name>.dcls.acds"]
                    },
                    {
                        "type": "SRVD",
                        "description": "ABAP CDS Service Definition",
                        "mainFile": "<name>.srvd.assrvd",
                        "alternateExtensions": ["<name>.srvd.acds"]
                    }
                ]
            });
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
        }
        other => Err(format!("Unsupported resource URI: {other}")),
    }
}
