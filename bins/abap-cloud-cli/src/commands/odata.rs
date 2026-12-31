//! `abap-cloud odata` — Invoke OData V4 endpoints against a workspace `SRVD`/`DDLS`/`BDEF`.

use std::collections::HashMap;
use std::path::PathBuf;

use abap_cloud_hir::lower_workspace;
use abap_cloud_mcp::tools::split_odata_path_and_query;
use abap_cloud_vm::{HARD_MAX_FUEL, HttpRequestData, JsonKeyMode, VmConfig, compile_workspace};
use serde_json::{Value, json};

use crate::cli::{EXIT_ERR, EXIT_FAIL, EXIT_OK, RuntimeContextArgs, TextJsonFormat};
use crate::discovery::{load_inputs, to_source_inputs};
use crate::output::text::print_diagnostics;

pub(crate) fn parse_headers(raw_headers: &[String]) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::with_capacity(raw_headers.len());
    for entry in raw_headers {
        let Some((k, v)) = entry.split_once(':') else {
            return Err(format!(
                "invalid --header `{entry}`: expected `KEY:VALUE` format"
            ));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(format!(
                "invalid --header `{entry}`: header name must not be empty"
            ));
        }
        map.insert(key.to_owned(), v.trim().to_owned());
    }
    Ok(map)
}

pub(crate) fn parse_key_mode(raw: &str) -> Result<JsonKeyMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "camelcase" | "camel" => Ok(JsonKeyMode::CamelCase),
        "lower" => Ok(JsonKeyMode::Lower),
        "upper" => Ok(JsonKeyMode::Upper),
        other => Err(format!(
            "unsupported --key-mode `{other}` (expected camelCase, lower, or upper)"
        )),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    workspace: PathBuf,
    odata_path: String,
    method: String,
    body: Option<String>,
    raw_headers: Vec<String>,
    service: Option<String>,
    key_mode: String,
    max_fuel: u64,
    format: TextJsonFormat,
    ctx: RuntimeContextArgs,
    quiet: bool,
) -> u8 {
    let method_up = method.trim().to_ascii_uppercase();
    if !matches!(
        method_up.as_str(),
        "GET" | "POST" | "PATCH" | "PUT" | "DELETE"
    ) {
        eprintln!(
            "error: unsupported --method `{method}` (expected GET, POST, PATCH, PUT, or DELETE)"
        );
        return EXIT_ERR;
    }

    let headers = match parse_headers(&raw_headers) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let parsed_key_mode = match parse_key_mode(&key_mode) {
        Ok(km) => km,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let files = match load_inputs(&[workspace], false) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    if files.is_empty() {
        eprintln!("error: no ABAP/CDS/SRVD files found in workspace");
        return EXIT_ERR;
    }

    let inputs = to_source_inputs(&files);
    let ws = lower_workspace(&inputs);
    if ws.has_errors() {
        if format == TextJsonFormat::Json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": false,
                    "status": 400,
                    "diagnostics": ws.diagnostics
                }))
                .unwrap_or_default()
            );
        } else {
            print_diagnostics(&ws.diagnostics, &files);
        }
        return EXIT_FAIL;
    }

    if max_fuel > HARD_MAX_FUEL && !quiet {
        eprintln!(
            "note: --max-fuel {max_fuel} clamped to educational sandbox ceiling ({HARD_MAX_FUEL})"
        );
    }

    let (clean_path, query) = split_odata_path_and_query(&odata_path);
    let prog = compile_workspace(&ws);
    let mut vm = ctx.build_vm(
        &prog,
        VmConfig {
            max_fuel,
            ..VmConfig::default()
        }
        .clamped(),
    );
    let req = HttpRequestData {
        method: method_up,
        path: clean_path,
        query,
        headers,
        body: body.unwrap_or_default(),
    };
    let inv = vm.handle_odata_request(service.as_deref(), &req, parsed_key_mode);
    let rap_events = vm.rap_events().to_vec();
    let parsed_json = serde_json::from_str::<Value>(&inv.response.body).ok();

    let mut payload = json!({
        "ok": inv.ok,
        "status": inv.response.status,
        "reason": inv.response.reason,
        "headers": inv.response.headers,
        "body": inv.response.body,
        "tableDeltas": inv.table_deltas,
        "rapEvents": rap_events,
        "fuelUsed": inv.fuel_used
    });
    if let Some(jv) = parsed_json
        && let Some(map) = payload.as_object_mut()
    {
        map.insert("json".into(), jv);
    }

    print_odata_response(&payload, format)
}

pub(crate) fn print_odata_response(payload: &Value, format: TextJsonFormat) -> u8 {
    let status = payload.get("status").and_then(Value::as_u64).unwrap_or(500);
    let ok = payload
        .get("ok")
        .and_then(Value::as_bool)
        .unwrap_or(status < 400);

    if format == TextJsonFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(payload).unwrap_or_default()
        );
    } else {
        let reason = payload.get("reason").and_then(Value::as_str).unwrap_or("");
        if reason.is_empty() {
            println!("HTTP {status}");
        } else {
            println!("HTTP {status} {reason}");
        }
        if let Some(jv) = payload.get("json")
            && !jv.is_null()
        {
            println!("{}", serde_json::to_string_pretty(jv).unwrap_or_default());
        } else if let Some(body) = payload.get("body").and_then(Value::as_str)
            && !body.is_empty()
        {
            println!("{body}");
        }
        if let Some(deltas) = payload.get("tableDeltas").and_then(Value::as_array)
            && !deltas.is_empty()
        {
            println!("--- table deltas ({}) ---", deltas.len());
            for d in deltas {
                let tbl = d["table"].as_str().unwrap_or("?");
                let ins = d["inserted"].as_array().map_or(0, Vec::len);
                let upd = d["updated"].as_array().map_or(0, Vec::len);
                let del = d["deleted"].as_array().map_or(0, Vec::len);
                println!("  {tbl}: +{ins} ~{upd} -{del}");
            }
        }
        if let Some(events) = payload.get("rapEvents").and_then(Value::as_array)
            && !events.is_empty()
        {
            println!("--- RAP events ({}) ---", events.len());
            for ev in events {
                println!("  {ev}");
            }
        }
    }

    if ok { EXIT_OK } else { EXIT_FAIL }
}
