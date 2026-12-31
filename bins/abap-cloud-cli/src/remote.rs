//! Optional Streamable HTTP MCP client (`--remote [URL]`) for targeting
//! `https://developers.sap.com/mcp/abap`, a local `abap-cloud-mcp`, or any
//! `SAPSE.adt-vscode`-compatible MCP endpoint.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
#[cfg(feature = "remote")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use abap_cloud_hir::{
    CloudDiagnostic, DefinitionLocation, DocumentSymbol, ReferenceLocation, Severity,
};
use abap_cloud_vm::{DataPreviewResult, DebugSessionTrace, RuntimeError, UnitMethodResult};
use serde_json::{Value, json};

use crate::cli::{
    CheckFormat, Command, EXIT_ERR, EXIT_FAIL, EXIT_OK, PreviewFormat, SqlDialectArg, TestFormat,
};
use crate::commands::{
    debug::print_debug_trace,
    inspect::{print_definition_result, print_references_result, resolve_nav_request},
    preview::print_preview_result,
};
use crate::discovery::{DiscoveredFile, load_inputs, parse_kv_params, read_single_file};
use crate::output::{junit::render_junit, sarif::render_sarif, text::print_diagnostics};

#[cfg(feature = "remote")]
static NEXT_RPC_ID: AtomicU64 = AtomicU64::new(1);

/// Streamable HTTP JSON-RPC 2.0 MCP client.
pub struct RemoteClient {
    url: String,
    token: Option<String>,
    timeout: Duration,
}

impl RemoteClient {
    #[must_use]
    pub fn new(url: String, token: Option<String>, timeout_secs: u64) -> Self {
        Self {
            url,
            token: token.filter(|t| !t.trim().is_empty()),
            timeout: Duration::from_secs(timeout_secs.max(1)),
        }
    }

    /// Invoke an MCP `tools/call` tool and unwrap its structured JSON payload.
    pub fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, String> {
        let result = self.rpc(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments
            }),
        )?;

        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        if is_error {
            let msg = result
                .get("content")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|item| item.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("remote MCP tool returned an error");
            return Err(format!("remote tool `{name}` failed: {msg}"));
        }

        if let Some(structured) = result.get("structuredContent")
            && !structured.is_null()
        {
            return Ok(structured.clone());
        }

        if let Some(text) = result
            .get("content")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("text"))
            .and_then(Value::as_str)
        {
            return serde_json::from_str::<Value>(text)
                .map_err(|e| format!("remote tool `{name}` returned non-JSON text payload: {e}"));
        }

        Ok(result)
    }

    /// Read an MCP resource (`resources/read`) and parse its JSON text payload.
    pub fn read_resource(&self, uri: &str) -> Result<Value, String> {
        let result = self.rpc("resources/read", json!({ "uri": uri }))?;
        let text = result
            .get("contents")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("text"))
            .and_then(Value::as_str)
            .ok_or_else(|| format!("remote resource `{uri}` returned no text contents"))?;
        serde_json::from_str::<Value>(text)
            .map_err(|e| format!("remote resource `{uri}` contained invalid JSON: {e}"))
    }

    #[cfg(feature = "remote")]
    fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let id = NEXT_RPC_ID.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        let body_str = serde_json::to_string(&payload)
            .map_err(|e| format!("failed to serialize JSON-RPC request: {e}"))?;

        // Use `ring` over `aws-lc-rs` to keep static `x86_64-unknown-linux-musl` builds free of CMake/C++ toolchains.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(self.timeout))
                .http_status_as_error(false)
                .build(),
        );

        let mut req = agent
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream");
        if let Some(ref tok) = self.token {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }

        let response = req
            .send(body_str.as_str())
            .map_err(|e| format!("remote MCP request to `{}` failed: {e}", self.url))?;

        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        let resp_body = response
            .into_body()
            .read_to_string()
            .map_err(|e| format!("failed to read remote MCP response body: {e}"))?;

        if status == 401 {
            return Err(format!(
                "401 Unauthorized from `{}` — pass `--token <SECRET>` or set `ABAP_CLOUD_TOKEN`.",
                self.url
            ));
        }
        if status == 429 {
            let retry_hint = retry_after
                .map(|s| format!(" (retry after {s}s)"))
                .unwrap_or_default();
            return Err(format!(
                "429 Too Many Requests from `{}`{retry_hint}.",
                self.url
            ));
        }
        if !(200..300).contains(&status) {
            let snippet = resp_body.trim();
            let detail = if snippet.is_empty() {
                String::new()
            } else {
                format!(": {snippet}")
            };
            return Err(format!(
                "HTTP {status} from remote MCP `{}`{detail}",
                self.url
            ));
        }

        let rpc_env = parse_mcp_http_body(&resp_body, &content_type)?;
        if let Some(err) = rpc_env.get("error")
            && !err.is_null()
        {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(-1);
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown JSON-RPC error");
            return Err(format!("JSON-RPC error ({code}): {msg}"));
        }

        rpc_env
            .get("result")
            .cloned()
            .ok_or_else(|| "remote MCP response missing `result` field".to_owned())
    }

    #[cfg(not(feature = "remote"))]
    fn rpc(&self, _method: &str, _params: Value) -> Result<Value, String> {
        let _ = (&self.url, &self.token, self.timeout);
        Err("this `abap-cloud` binary was built without the `remote` feature".to_owned())
    }
}

#[cfg(feature = "remote")]
fn parse_mcp_http_body(body: &str, content_type: &str) -> Result<Value, String> {
    if content_type.contains("text/event-stream")
        || body.trim_start().starts_with("event:")
        || body.trim_start().starts_with("data:")
    {
        // Parse Streamable HTTP SSE frame(s): take the last non-empty `data:` JSON object.
        let mut last_json: Option<Value> = None;
        for line in body.lines() {
            let trimmed = line.trim();
            if let Some(data) = trimmed.strip_prefix("data:") {
                let d = data.trim();
                if d.is_empty() || d == "[DONE]" {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(d) {
                    last_json = Some(v);
                }
            }
        }
        return last_json.ok_or_else(|| {
            "remote MCP SSE response did not contain a valid JSON-RPC `data:` frame".to_owned()
        });
    }

    serde_json::from_str::<Value>(body)
        .map_err(|e| format!("invalid JSON-RPC response from remote MCP: {e}"))
}

fn files_to_json(files: &[DiscoveredFile]) -> Value {
    Value::Array(
        files
            .iter()
            .map(|f| json!({ "name": f.display_name, "content": f.content }))
            .collect(),
    )
}

fn parse_diagnostics(payload: &Value) -> Vec<CloudDiagnostic> {
    payload
        .get("diagnostics")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default()
}

/// Dispatch a CLI command against a remote Streamable HTTP MCP endpoint.
pub fn dispatch(client: &RemoteClient, command: Command, quiet: bool) -> u8 {
    match command {
        Command::Check {
            paths,
            fix,
            dry_run,
            codes,
            static_only: _,
            format,
            json,
            strict,
        } => {
            let eff_format = if json { CheckFormat::Json } else { format };
            remote_check(
                client, paths, fix, dry_run, codes, eff_format, strict, quiet,
            )
        }
        Command::Fmt {
            paths,
            check,
            write,
        } => remote_fmt(client, paths, check, write, quiet),
        Command::Run {
            paths,
            max_fuel,
            json,
        } => remote_run(client, paths, max_fuel, json),
        Command::Test {
            paths,
            max_fuel,
            format,
            json,
        } => {
            let eff_format = if json { TestFormat::Json } else { format };
            remote_test(client, paths, max_fuel, eff_format)
        }
        Command::Preview {
            entity,
            paths,
            max_rows,
            params,
            format,
        } => remote_preview(client, entity, paths, max_rows, params, format),
        Command::Debug {
            paths,
            max_fuel,
            max_steps,
            breakpoints_only,
            unit_tests,
            json,
        } => remote_debug(
            client,
            paths,
            max_fuel,
            max_steps,
            breakpoints_only,
            unit_tests,
            json,
            quiet,
        ),
        Command::Sql {
            entity,
            paths,
            dialect,
            params,
            json,
        } => remote_sql(client, entity, paths, dialect, params, json),
        Command::Symbols { paths, json } => remote_symbols(client, paths, json),
        Command::Def {
            paths,
            file,
            line,
            column,
            json,
        } => remote_def(client, paths, file, line, column, json),
        Command::Refs {
            paths,
            file,
            line,
            column,
            json,
        } => remote_refs(client, paths, file, line, column, json),
        Command::Search {
            query,
            paths,
            object_type,
            max_results,
            json,
        } => remote_search(client, query, paths, object_type, max_results, json),
        Command::Schemas { entity, json } => remote_schemas(client, entity, json),
        Command::Expand { file, class_name } => remote_expand(client, file, class_name),
        Command::New { .. } => {
            eprintln!(
                "error: `new` is a local scaffolding command and cannot be combined with `--remote`"
            );
            EXIT_ERR
        }
        Command::Disasm { .. } => {
            eprintln!(
                "error: `disasm` is a local VM inspection command and cannot be combined with `--remote`"
            );
            EXIT_ERR
        }
        Command::Mcp(_) => {
            eprintln!("error: `mcp` starts a local server and cannot be combined with `--remote`");
            EXIT_ERR
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn remote_check(
    client: &RemoteClient,
    paths: Vec<PathBuf>,
    fix: bool,
    dry_run: bool,
    codes: Vec<String>,
    format: CheckFormat,
    strict: bool,
    quiet: bool,
) -> u8 {
    let mut files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    if files.is_empty() {
        match format {
            CheckFormat::Json => println!("[]"),
            CheckFormat::Sarif => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&render_sarif(&[])).unwrap_or_default()
                );
            }
            CheckFormat::Text if !quiet => println!("OK (0 ABAP/CDS files found)"),
            CheckFormat::Text => {}
        }
        return EXIT_OK;
    }

    if fix {
        let mut args = json!({
            "files": files_to_json(&files),
            "writeToDisk": false
        });
        if !codes.is_empty() {
            args["codes"] = json!(codes);
        }
        let fix_resp = match client.call_tool("abap_atc_quickfixes_apply", args) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {e}");
                return EXIT_ERR;
            }
        };
        let applied_count = fix_resp
            .get("appliedCount")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let patched_map: HashMap<String, (String, Vec<String>)> = fix_resp
            .get("files")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        let name = item.get("name")?.as_str()?.to_owned();
                        let content = item.get("content")?.as_str()?.to_owned();
                        let applied_codes: Vec<String> = item
                            .get("appliedCodes")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default();
                        Some((name, (content, applied_codes)))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut modified_files = 0usize;
        for f in &mut files {
            let Some((updated, applied_codes)) = patched_map.get(&f.display_name) else {
                continue;
            };
            modified_files += 1;
            if dry_run {
                if !quiet {
                    eprintln!(
                        "would fix {}: [{}]",
                        f.display_name,
                        applied_codes.join(", ")
                    );
                }
            } else if let Some(path) = &f.path {
                if let Err(e) = fs::write(path, updated) {
                    eprintln!("error: failed to write `{}`: {e}", path.display());
                    return EXIT_ERR;
                }
                f.content = updated.clone();
            } else {
                f.content = updated.clone();
                if format == CheckFormat::Text {
                    print!("{}", f.content);
                }
            }
        }
        if !quiet && applied_count > 0 {
            let verb = if dry_run { "Would apply" } else { "Applied" };
            eprintln!(
                "{verb} {applied_count} Quick Fix(es) across {modified_files} file(s) via remote MCP."
            );
        }
    }

    let check_resp = match client.call_tool(
        "abap_object_check",
        json!({ "files": files_to_json(&files) }),
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let mut diagnostics = parse_diagnostics(&check_resp);
    if !fix && !codes.is_empty() {
        diagnostics.retain(|d| codes.iter().any(|c| c.eq_ignore_ascii_case(&d.code)));
    }

    match format {
        CheckFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&diagnostics).unwrap_or_else(|_| "[]".into())
            );
        }
        CheckFormat::Sarif => {
            println!(
                "{}",
                serde_json::to_string_pretty(&render_sarif(&diagnostics)).unwrap_or_default()
            );
        }
        CheckFormat::Text => {
            print_diagnostics(&diagnostics, &files);
            let errors = diagnostics
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .count();
            let warnings = diagnostics
                .iter()
                .filter(|d| d.severity == Severity::Warning)
                .count();
            if errors == 0 && (!strict || warnings == 0) {
                if !quiet {
                    println!(
                        "OK (remote MCP, {} file(s), 0 errors, {warnings} warning(s))",
                        files.len()
                    );
                }
            } else if !quiet {
                eprintln!(
                    "Found {errors} error(s), {warnings} warning(s) across {} file(s).",
                    files.len()
                );
            }
        }
    }

    let has_failure = diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error || (strict && d.severity == Severity::Warning));
    if has_failure { EXIT_FAIL } else { EXIT_OK }
}

fn remote_fmt(
    client: &RemoteClient,
    paths: Vec<PathBuf>,
    check: bool,
    write: bool,
    quiet: bool,
) -> u8 {
    let has_dir_or_default = paths.is_empty() || paths.iter().any(|p| p.is_dir());
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    if files.is_empty() {
        if !quiet {
            println!("No ABAP/CDS files found.");
        }
        return EXIT_OK;
    }

    let write_in_place = write || (has_dir_or_default && !check);
    let mut changed_count = 0usize;

    for f in &files {
        let resp = match client.call_tool(
            "abap_object_run_action",
            json!({
                "action": "format",
                "fileName": f.display_name,
                "files": [{ "name": f.display_name, "content": f.content }]
            }),
        ) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {e}");
                return EXIT_ERR;
            }
        };

        let Some(raw_formatted) = resp.get("formatted").and_then(Value::as_str) else {
            eprintln!("error: remote format response missing `formatted` field");
            return EXIT_ERR;
        };

        let uses_crlf = f.content.contains("\r\n");
        let formatted = if uses_crlf {
            raw_formatted.replace('\n', "\r\n")
        } else {
            raw_formatted.to_owned()
        };
        let changed = formatted != f.content;

        if check {
            if changed {
                changed_count += 1;
                println!("{}", f.display_name);
            }
            continue;
        }

        if write_in_place {
            if let Some(path) = &f.path {
                if changed {
                    if let Err(e) = fs::write(path, &formatted) {
                        eprintln!("error: failed to write `{}`: {e}", path.display());
                        return EXIT_ERR;
                    }
                    changed_count += 1;
                }
            } else {
                print!("{formatted}");
            }
        } else {
            print!("{formatted}");
        }
    }

    if check {
        if changed_count > 0 {
            if !quiet {
                eprintln!("{changed_count} file(s) would be reformatted.");
            }
            return EXIT_FAIL;
        }
        if !quiet {
            println!("OK ({} file(s) already formatted)", files.len());
        }
        return EXIT_OK;
    }

    if write_in_place && !quiet && files.iter().any(|f| f.path.is_some()) {
        eprintln!("Formatted {changed_count} of {} file(s).", files.len());
    }
    EXIT_OK
}

fn remote_run(client: &RemoteClient, paths: Vec<PathBuf>, max_fuel: u64, json_out: bool) -> u8 {
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    if files.is_empty() {
        eprintln!("error: no ABAP/CDS files found to run");
        return EXIT_ERR;
    }

    let resp = match client.call_tool(
        "abap_playground_run",
        json!({
            "files": files_to_json(&files),
            "maxFuel": max_fuel,
            "runUnitTests": false
        }),
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let diagnostics = parse_diagnostics(&resp);
    let ok = resp.get("ok").and_then(Value::as_bool).unwrap_or(false);

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
        return if ok { EXIT_OK } else { EXIT_FAIL };
    }

    if diagnostics.iter().any(|d| d.severity == Severity::Error) {
        print_diagnostics(&diagnostics, &files);
        return EXIT_FAIL;
    }

    if let Some(plain) = resp.get("plainConsole").and_then(Value::as_str)
        && !plain.is_empty()
    {
        println!("{plain}");
    }

    if let Some(err_val) = resp.get("runtimeError")
        && !err_val.is_null()
        && let Ok(err) = serde_json::from_value::<RuntimeError>(err_val.clone())
    {
        eprintln!(
            "Runtime error {} at {}:{}:{}: {}",
            err.exception_class, err.loc.file, err.loc.line, err.loc.column, err.message
        );
        return EXIT_FAIL;
    }

    if ok { EXIT_OK } else { EXIT_FAIL }
}

fn remote_test(
    client: &RemoteClient,
    paths: Vec<PathBuf>,
    max_fuel: u64,
    format: TestFormat,
) -> u8 {
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    if files.is_empty() {
        eprintln!("error: no ABAP/CDS files found to test");
        return EXIT_ERR;
    }

    let resp = match client.call_tool(
        "abap_unit_run_tests",
        json!({
            "files": files_to_json(&files),
            "maxFuel": max_fuel
        }),
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let diagnostics = parse_diagnostics(&resp);
    let has_compile_errors = diagnostics.iter().any(|d| d.severity == Severity::Error);
    if has_compile_errors {
        match format {
            TestFormat::Json => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_default()
                );
            }
            TestFormat::Junit => {
                let err_summary = diagnostics
                    .iter()
                    .map(|d| format!("{}:{}: {} {}", d.loc.file, d.loc.line, d.code, d.message))
                    .collect::<Vec<_>>()
                    .join("\n");
                print!("{}", render_junit(&[], Some(&err_summary)));
            }
            TestFormat::Text => print_diagnostics(&diagnostics, &files),
        }
        return EXIT_FAIL;
    }

    let unit_tests: Vec<UnitMethodResult> = resp
        .get("unitTests")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let runtime_err: Option<RuntimeError> = resp
        .get("runtimeError")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok());
    let runtime_err_str = runtime_err.as_ref().map(|e| {
        format!(
            "{} at {}:{}:{}: {}",
            e.exception_class, e.loc.file, e.loc.line, e.loc.column, e.message
        )
    });
    let failed = unit_tests.iter().filter(|u| !u.passed).count();
    let passed = unit_tests.len().saturating_sub(failed);
    let fuel_used = resp.get("fuelUsed").and_then(Value::as_u64).unwrap_or(0);

    match format {
        TestFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": failed == 0 && runtime_err.is_none(),
                    "passed": passed,
                    "failed": failed,
                    "total": unit_tests.len(),
                    "fuelUsed": fuel_used,
                    "unitTests": unit_tests,
                    "runtimeError": runtime_err,
                }))
                .unwrap_or_default()
            );
        }
        TestFormat::Junit => {
            print!("{}", render_junit(&unit_tests, runtime_err_str.as_deref()));
        }
        TestFormat::Text => {
            for u in &unit_tests {
                if u.passed {
                    println!("  PASS  {}->{}", u.class_name, u.method_name);
                } else {
                    println!(
                        "  FAIL  {}->{}: {}",
                        u.class_name,
                        u.method_name,
                        u.failure_message.as_deref().unwrap_or("assertion failed")
                    );
                }
            }
            if let Some(err) = &runtime_err_str {
                eprintln!("Runtime error: {err}");
            }
            println!("\n{passed} passed, {failed} failed (fuel used: {fuel_used})");
        }
    }

    if failed > 0 || runtime_err.is_some() {
        EXIT_FAIL
    } else {
        EXIT_OK
    }
}

fn remote_preview(
    client: &RemoteClient,
    entity: String,
    paths: Vec<PathBuf>,
    max_rows: usize,
    raw_params: Vec<String>,
    format: PreviewFormat,
) -> u8 {
    let params = match parse_kv_params(&raw_params) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let files = match load_inputs(&paths, false) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let mut args = json!({
        "entityName": entity,
        "maxRows": max_rows,
        "params": params
    });
    if !files.is_empty() {
        args["files"] = files_to_json(&files);
    }

    let resp = match client.call_tool("abap_playground_preview_entity", args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let ok = resp.get("ok").and_then(Value::as_bool).unwrap_or(false);
    if !ok {
        let diags = parse_diagnostics(&resp);
        if !diags.is_empty() {
            print_diagnostics(&diags, &files);
        }
        if let Some(err) = resp.get("error").and_then(Value::as_str) {
            eprintln!("error: {err}");
        }
        return EXIT_FAIL;
    }

    let Some(preview_val) = resp.get("preview") else {
        eprintln!("error: remote preview response missing `preview` payload");
        return EXIT_ERR;
    };
    match serde_json::from_value::<DataPreviewResult>(preview_val.clone()) {
        Ok(prev) => {
            print_preview_result(&prev, format);
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: failed to decode remote preview payload: {e}");
            EXIT_ERR
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn remote_debug(
    client: &RemoteClient,
    paths: Vec<PathBuf>,
    max_fuel: u64,
    max_steps: usize,
    breakpoints_only: bool,
    unit_tests: bool,
    json_out: bool,
    quiet: bool,
) -> u8 {
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    if files.is_empty() {
        eprintln!("error: no ABAP/CDS files found to debug");
        return EXIT_ERR;
    }

    let resp = match client.call_tool(
        "abap_playground_debug_trace",
        json!({
            "files": files_to_json(&files),
            "maxFuel": max_fuel,
            "maxTraceSteps": max_steps,
            "runUnitTests": unit_tests
        }),
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let diags = parse_diagnostics(&resp);
    if diags.iter().any(|d| d.severity == Severity::Error) {
        print_diagnostics(&diags, &files);
        return EXIT_FAIL;
    }

    let Some(trace_val) = resp.get("trace") else {
        eprintln!("error: remote debug response missing `trace` payload");
        return EXIT_ERR;
    };
    match serde_json::from_value::<DebugSessionTrace>(trace_val.clone()) {
        Ok(trace) => print_debug_trace(&trace, breakpoints_only, json_out, quiet),
        Err(e) => {
            eprintln!("error: failed to decode remote debug trace: {e}");
            EXIT_ERR
        }
    }
}

fn remote_sql(
    client: &RemoteClient,
    entity: String,
    paths: Vec<PathBuf>,
    dialect: SqlDialectArg,
    raw_params: Vec<String>,
    json_out: bool,
) -> u8 {
    let params = match parse_kv_params(&raw_params) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    if files.is_empty() {
        eprintln!("error: no ABAP/CDS files found");
        return EXIT_ERR;
    }

    let resp = match client.call_tool(
        "abap_playground_compile_cds_sql",
        json!({
            "entityName": entity,
            "dialect": dialect.as_str(),
            "params": params,
            "files": files_to_json(&files)
        }),
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let ok = resp.get("ok").and_then(Value::as_bool).unwrap_or(false);
    if !ok {
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_default()
            );
        } else {
            print_diagnostics(&parse_diagnostics(&resp), &files);
        }
        return EXIT_FAIL;
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else if let Some(sql) = resp
        .get("compiled")
        .and_then(|c| c.get("sql"))
        .and_then(Value::as_str)
    {
        println!("{sql}");
        if let Some(p_arr) = resp
            .get("compiled")
            .and_then(|c| c.get("params"))
            .and_then(Value::as_array)
            && !p_arr.is_empty()
        {
            eprintln!("-- params ({}):", p_arr.len());
            for (idx, p) in p_arr.iter().enumerate() {
                eprintln!("--   ${}: {p}", idx + 1);
            }
        }
    }
    EXIT_OK
}

fn remote_symbols(client: &RemoteClient, paths: Vec<PathBuf>, json_out: bool) -> u8 {
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let mut per_file: Vec<(String, Vec<DocumentSymbol>)> = Vec::with_capacity(files.len());
    for f in &files {
        let resp = match client.call_tool(
            "abap_object_get_document_symbols",
            json!({
                "fileName": f.display_name,
                "content": f.content
            }),
        ) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {e}");
                return EXIT_ERR;
            }
        };
        let syms: Vec<DocumentSymbol> = resp
            .get("symbols")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        per_file.push((f.display_name.clone(), syms));
    }

    if json_out {
        let payload: Vec<Value> = per_file
            .iter()
            .map(|(name, syms)| json!({ "file": name, "symbols": syms }))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "[]".into())
        );
    } else {
        for (name, syms) in &per_file {
            for s in syms {
                let container = s
                    .container_name
                    .as_deref()
                    .map(|c| format!(" (in {c})"))
                    .unwrap_or_default();
                println!("{name}:{}: [{}] {}{container}", s.line, s.kind, s.name);
            }
        }
    }
    EXIT_OK
}

fn remote_search(
    client: &RemoteClient,
    query: String,
    paths: Vec<PathBuf>,
    object_type: Option<String>,
    max_results: usize,
    json_out: bool,
) -> u8 {
    let files = if paths.is_empty() {
        load_inputs(&paths, true).unwrap_or_default()
    } else {
        match load_inputs(&paths, false) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("error: {e}");
                return EXIT_ERR;
            }
        }
    };

    let mut args = json!({
        "query": query,
        "maxResults": max_results.clamp(1, 100)
    });
    if let Some(ref ty) = object_type {
        args["objectType"] = json!(ty);
    }
    if !files.is_empty() {
        args["files"] = files_to_json(&files);
    }

    let resp = match client.call_tool("abap_repository_search_object", args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let objects = resp
        .get("objects")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&objects).unwrap_or_else(|_| "[]".into())
        );
    } else if objects.is_empty() {
        println!("No matching ABAP objects found for `{query}`.");
    } else {
        for h in &objects {
            let name = h["name"].as_str().unwrap_or("");
            let ty = h["type"].as_str().unwrap_or("");
            let src = h["source"].as_str().unwrap_or("");
            let detail = h
                .get("uri")
                .or_else(|| h.get("description"))
                .and_then(Value::as_str)
                .unwrap_or("");
            println!("{ty:<5} {name:<26} [{src}] {detail}");
        }
    }
    EXIT_OK
}

fn remote_schemas(client: &RemoteClient, entity: Option<String>, json_out: bool) -> u8 {
    let payload = match client.read_resource("abap://dmo/schemas") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let tables = payload
        .get("tablesAndViews")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    if let Some(name) = entity {
        let target = name.trim().to_ascii_uppercase();
        let Some(entry) = tables.iter().find(|t| {
            t.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.eq_ignore_ascii_case(&target))
        }) else {
            eprintln!("error: built-in schema `{target}` not found on remote MCP");
            return EXIT_FAIL;
        };

        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(entry).unwrap_or_default()
            );
            return EXIT_OK;
        }

        let schema_name = entry["name"].as_str().unwrap_or(&target);
        println!(
            "@EndUserText.label : 'Built-in /DMO/ Flight Reference Schema'\ndefine table {} {{",
            schema_name.to_ascii_lowercase()
        );
        if let Some(cols) = entry.get("columns").and_then(Value::as_array) {
            for col in cols {
                let cname = col["name"].as_str().unwrap_or("").to_ascii_lowercase();
                let ctype = col["type"].as_str().unwrap_or("");
                let is_key = col["isKey"].as_bool().unwrap_or(false);
                let prefix = if is_key { "  key " } else { "      " };
                println!("{prefix}{cname:<18} : {ctype};");
            }
        }
        println!("}}");
        return EXIT_OK;
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&tables).unwrap_or_else(|_| "[]".into())
        );
    } else {
        for t in &tables {
            let name = t["name"].as_str().unwrap_or("");
            let cols = t.get("columns").and_then(Value::as_array);
            let col_count = cols.map_or(0, Vec::len);
            let keys: Vec<&str> = cols
                .map(|c| {
                    c.iter()
                        .filter(|col| col["isKey"].as_bool().unwrap_or(false))
                        .filter_map(|col| col["name"].as_str())
                        .collect()
                })
                .unwrap_or_default();
            println!(
                "{name:<22} ({col_count} columns, keys: {})",
                keys.join(", ")
            );
        }
    }
    EXIT_OK
}

fn remote_expand(client: &RemoteClient, file: PathBuf, class_name: String) -> u8 {
    let (_, snippet) = match read_single_file(&file) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    let resp = match client.call_tool(
        "abap_playground_expand_to_class",
        json!({
            "snippet": snippet,
            "className": class_name
        }),
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    if let Some(source) = resp.get("source").and_then(Value::as_str) {
        print!("{source}");
        EXIT_OK
    } else {
        eprintln!("error: remote expand response missing `source` field");
        EXIT_ERR
    }
}

fn remote_def(
    client: &RemoteClient,
    paths: Vec<String>,
    file: Option<String>,
    line: Option<u32>,
    column: Option<u32>,
    json_out: bool,
) -> u8 {
    let req = match resolve_nav_request(paths, file, line, column) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let resp = match client.call_tool(
        "abap_object_find_definition",
        json!({
            "files": files_to_json(&req.files),
            "fileName": req.target_file,
            "line": req.line,
            "column": req.column
        }),
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let def: Option<DefinitionLocation> = resp
        .get("definition")
        .cloned()
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value(v).ok());
    print_definition_result(
        def.as_ref(),
        &req.target_file,
        req.line,
        req.column,
        json_out,
    )
}

fn remote_refs(
    client: &RemoteClient,
    paths: Vec<String>,
    file: Option<String>,
    line: Option<u32>,
    column: Option<u32>,
    json_out: bool,
) -> u8 {
    let req = match resolve_nav_request(paths, file, line, column) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let resp = match client.call_tool(
        "abap_object_find_references",
        json!({
            "files": files_to_json(&req.files),
            "fileName": req.target_file,
            "line": req.line,
            "column": req.column
        }),
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let refs: Vec<ReferenceLocation> = resp
        .get("references")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    print_references_result(&refs, &req.target_file, req.line, req.column, json_out)
}
