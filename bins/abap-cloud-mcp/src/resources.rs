//! Read-only MCP Resources (`abap://dmo/schemas`, `abap://sandbox/capabilities`, `abap://aff/conventions`, `abap://stdlib/catalog`).

use abap_cloud_aff::{AffObjectType, builtin_stdlib_catalog};
use abap_cloud_hir::{MAX_WORKSPACE_FILES, MAX_WORKSPACE_SOURCE_BYTES, builtin_dmo_schemas};
use abap_cloud_vm::{
    HARD_MAX_FUEL, HARD_MAX_HEAP_OBJECTS, HARD_MAX_PREVIEW_ROWS, HARD_MAX_TRACE_STEPS,
    MAX_CONSOLE_ENTRIES, MAX_CONSOLE_TEXT_BYTES, MAX_DB_TABLE_ROWS,
};
use serde_json::{Value, json};

pub const URI_DMO_SCHEMAS: &str = "abap://dmo/schemas";
pub const URI_SANDBOX_CAPABILITIES: &str = "abap://sandbox/capabilities";
pub const URI_AFF_CONVENTIONS: &str = "abap://aff/conventions";
pub const URI_STDLIB_CATALOG: &str = "abap://stdlib/catalog";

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
                "description": "Supported ABAP Cloud 2611/2702 syntax, CDS/RAP/OData runtime features, released stdlib APIs, and compile-time ceilings.",
                "mimeType": "application/json"
            },
            {
                "uri": URI_AFF_CONVENTIONS,
                "name": "ABAP File Format (AFF) & SAPSE.adt-vscode Conventions",
                "description": "All 13 supported AFF object types (CLAS, INTF, DDLS, BDEF, DDLX, DCLS, SRVD, TABL, DTEL, DOMA, STRU, MSAG, SRVB), testclass includes, and .acds / .as* / .json extensions compatible with SAPSE.adt-vscode.",
                "mimeType": "application/json"
            },
            {
                "uri": URI_STDLIB_CATALOG,
                "name": "Released ABAP Cloud Standard Library Catalog",
                "description": "Dynamic catalog of Tier-1 released ABAP Cloud standard library classes and interfaces available inside the playground.",
                "mimeType": "application/json"
            }
        ]
    })
}

fn aff_type_spec(ty: AffObjectType) -> Value {
    let default_file = ty.main_file_name("<name>", false);
    let acds_file = ty.main_file_name("<name>", true);
    let mut entry = json!({
        "type": ty.code(),
        "description": ty.description(),
        "mainFile": default_file,
    });
    let map = entry.as_object_mut().expect("json object");

    match ty {
        AffObjectType::Clas => {
            map.insert(
                "includes".into(),
                json!([
                    "<name>.clas.testclasses.abap",
                    "<name>.clas.locals_def.abap",
                    "<name>.clas.locals_imp.abap"
                ]),
            );
        }
        AffObjectType::Intf => {
            map.insert("includes".into(), json!([]));
        }
        AffObjectType::Ddls => {
            map.insert(
                "alternateExtensions".into(),
                json!([acds_file, "<name>.acds", "<name>.asddls", "<name>.ddls"]),
            );
        }
        AffObjectType::Bdef => {
            map.insert(
                "alternateExtensions".into(),
                json!([acds_file, "<name>.asbdef", "<name>.bdef"]),
            );
        }
        AffObjectType::Ddlx => {
            map.insert(
                "alternateExtensions".into(),
                json!([acds_file, "<name>.asddlx", "<name>.ddlx"]),
            );
        }
        AffObjectType::Dcls => {
            map.insert(
                "alternateExtensions".into(),
                json!([
                    acds_file,
                    "<name>.dcl.acds",
                    "<name>.asdcls",
                    "<name>.dcls",
                    "<name>.dcl"
                ]),
            );
        }
        AffObjectType::Srvd => {
            map.insert(
                "alternateExtensions".into(),
                json!([acds_file, "<name>.assrvd", "<name>.srvd"]),
            );
        }
        AffObjectType::Tabl => {
            map.insert(
                "alternateExtensions".into(),
                json!([
                    acds_file,
                    "<name>.tabl.json",
                    "<name>.astabl",
                    "<name>.tabl"
                ]),
            );
        }
        AffObjectType::Stru => {
            map.insert(
                "alternateExtensions".into(),
                json!([
                    acds_file,
                    "<name>.stru.asstru",
                    "<name>.stru.json",
                    "<name>.asstru",
                    "<name>.stru"
                ]),
            );
        }
        AffObjectType::Dtel => {
            map.insert(
                "alternateExtensions".into(),
                json!(["<name>.dtel.xml", "<name>.dtel"]),
            );
        }
        AffObjectType::Doma => {
            map.insert(
                "alternateExtensions".into(),
                json!(["<name>.doma.xml", "<name>.doma"]),
            );
        }
        AffObjectType::Msag => {
            map.insert(
                "alternateExtensions".into(),
                json!(["<name>.msag.xml", "<name>.msag"]),
            );
        }
        AffObjectType::Srvb => {
            map.insert(
                "alternateExtensions".into(),
                json!(["<name>.srvb.xml", "<name>.srvb"]),
            );
        }
    }
    entry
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
            let stdlib_names: Vec<&str> = builtin_stdlib_catalog()
                .into_iter()
                .map(|(name, _, _)| name)
                .collect();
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
                    "Executable ABAP CDS View Entities (DEFINE VIEW ENTITY, associations, parameters, view-on-view, DCL access control, F8 Data Preview, SQL compilation to HANA/Postgres/SQLite)",
                    "Managed RAP Runtime (BDEF, behavior pools, EML MODIFY/READ/COMMIT/ROLLBACK, determinations, validations, actions, compositions, Managed Draft, RAP Business Events)",
                    "In-Memory OData V4 Runtime (SRVD/SRVB $metadata, CRUD, $filter, $search, $orderby, $top/$skip, $expand, $batch, bound/unbound actions & functions)",
                    "ABAP Unit (FOR TESTING + CL_ABAP_UNIT_ASSERT)",
                    "IDE Language Intelligence (Go-to-Definition, Where-Used references, Hover type cards, Context-aware completions, Signature Help)",
                    "Deterministic Time-Travel Debugger (/h trace with stack, locals, sy, and live RAP buffer)"
                ],
                "releasedStdlib": stdlib_names,
                "affObjectTypes": AffObjectType::all().iter().map(|t| t.code()).collect::<Vec<_>>(),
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
            let object_types: Vec<Value> = AffObjectType::all()
                .iter()
                .copied()
                .map(aff_type_spec)
                .collect();
            let payload = json!({
                "package": "$TMP",
                "allowedNamespaces": ["Z*", "Y*", "LCL_*", "LIF_*", "LTC_*", "LTCL_*", "LHC_*", "LSC_*", "LCX_*", "/DMO/*"],
                "count": object_types.len(),
                "objectTypes": object_types
            });
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
        }
        URI_STDLIB_CATALOG => {
            let items: Vec<Value> = builtin_stdlib_catalog()
                .into_iter()
                .map(|(name, obj_type, description)| {
                    json!({
                        "name": name,
                        "type": obj_type,
                        "package": "SAP_BASIS_CLOUD",
                        "description": description
                    })
                })
                .collect();
            let payload = json!({
                "languageVersion": "abap_for_cloud_development (Language Version 5)",
                "count": items.len(),
                "objects": items
            });
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
        }
        other => Err(format!("Unsupported resource URI: {other}")),
    }
}
