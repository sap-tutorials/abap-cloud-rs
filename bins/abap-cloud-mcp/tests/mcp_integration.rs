use std::sync::Arc;

use abap_cloud_mcp::hardening::RateLimiter;
use abap_cloud_mcp::tools::ToolRuntime;
use abap_cloud_mcp::workspace::WorkspaceStore;
use abap_cloud_mcp::{McpState, build_router};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

fn stateless_state(token: Option<String>, rpm: u32) -> McpState {
    McpState {
        runtime: Arc::new(ToolRuntime::new(WorkspaceStore::stateless(), false, 4)),
        bearer_token: token,
        rate_limiter: Arc::new(RateLimiter::new(rpm)),
    }
}

async fn post_rpc(
    app: &axum::Router,
    path: &str,
    body: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, String, Option<String>) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder
        .body(Body::from(body.to_string()))
        .expect("build request");
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned(), ct)
}

async fn call_tool(app: &axum::Router, path: &str, name: &str, arguments: Value) -> Value {
    let (status, raw, _) = post_rpc(
        app,
        path,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "raw: {raw}");
    let rpc: Value = serde_json::from_str(&raw).expect("valid json-rpc");
    assert!(rpc.get("error").is_none(), "unexpected rpc error: {rpc}");
    rpc["result"].clone()
}

#[tokio::test]
async fn health_initialize_sse_and_notifications_work() {
    let app = build_router(stateless_state(None, 0));

    // 1. /health/ready
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. initialize on /mcp/abap
    let (status, raw, _) = post_rpc(
        &app,
        "/mcp/abap",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(
        v["result"]["serverInfo"]["adtCompatibility"],
        "SAPSE.adt-vscode"
    );
    assert_eq!(v["result"]["serverInfo"]["mode"], "stateless-cloud");

    // 3. Streamable HTTP SSE framing when Accept: text/event-stream
    let (status, raw, ct) = post_rpc(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        &[("accept", "text/event-stream")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(ct.unwrap_or_default().contains("text/event-stream"));
    assert!(raw.starts_with("event: message\ndata: "));

    // 4. notifications/initialized -> 202 Accepted
    let (status, _, _) = post_rpc(
        &app,
        "/mcp/abap",
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn bearer_token_and_rate_limiter_enforced() {
    let app = build_router(stateless_state(Some("secret-adt-token".into()), 2));

    // Missing token -> 401
    let (status, _, _) = post_rpc(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Wrong token -> 401
    let (status, _, _) = post_rpc(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
        &[("authorization", "Bearer wrong-token")],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Valid token -> 200 (consumes burst token 1 of 2)
    let (status, _, _) = post_rpc(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
        &[
            ("authorization", "Bearer secret-adt-token"),
            ("x-forwarded-for", "203.0.113.10"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Valid token -> 200 (consumes burst token 2 of 2)
    let (status, _, _) = post_rpc(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        &[
            ("authorization", "Bearer secret-adt-token"),
            ("x-forwarded-for", "203.0.113.10"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Third immediate request from same IP -> 429
    let (status, _, _) = post_rpc(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }),
        &[
            ("authorization", "Bearer secret-adt-token"),
            ("x-forwarded-for", "203.0.113.10"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn stateless_cloud_tools_and_resources_end_to_end() {
    let app = build_router(stateless_state(None, 0));

    // edit_file must NOT be advertised in stateless mode
    let (_, raw, _) = post_rpc(
        &app,
        "/mcp/abap",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        &[],
    )
    .await;
    let listed: Value = serde_json::from_str(&raw).unwrap();
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"abap_destination_list"));
    assert!(names.contains(&"abap_object_check"));
    assert!(names.contains(&"abap_object_find_definition"));
    assert!(names.contains(&"abap_object_find_references"));
    assert!(names.contains(&"abap_object_signature_help"));
    assert!(names.contains(&"abap_unit_run_tests"));
    assert!(names.contains(&"abap_playground_run"));
    assert!(!names.contains(&"abap_object_edit_file"));

    // Resources list & read
    let (_, res_raw, _) = post_rpc(
        &app,
        "/mcp/abap",
        json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": { "uri": "abap://dmo/schemas" } }),
        &[],
    )
    .await;
    let res_val: Value = serde_json::from_str(&res_raw).unwrap();
    let text = res_val["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(text.contains("/DMO/FLIGHT"));
    assert!(text.contains("/DMO/TRAVEL"));

    // Repository search finds /DMO/FLIGHT and CL_ABAP_REGEX
    let search = call_tool(
        &app,
        "/mcp/abap",
        "abap_repository_search_object",
        json!({ "query": "/DMO/F*" }),
    )
    .await;
    assert_eq!(search["isError"], false);
    assert!(
        search["structuredContent"]["objects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["name"] == "/DMO/FLIGHT")
    );

    // Built-in /DMO/TRAVEL DDL read
    let ddl = call_tool(
        &app,
        "/mcp/abap",
        "abap_object_read_file",
        json!({ "objectName": "/DMO/TRAVEL" }),
    )
    .await;
    assert_eq!(ddl["isError"], false);
    assert!(
        ddl["structuredContent"]["content"]
            .as_str()
            .unwrap()
            .contains("travel_id")
    );

    // Playground run against /DMO/FLIGHT
    let run = call_tool(
        &app,
        "/mcp/abap",
        "abap_playground_run",
        json!({
            "code": "SELECT FROM /dmo/carrier FIELDS carrier_id, name WHERE currency_code = 'EUR' ORDER BY carrier_id ASCENDING INTO TABLE @FINAL(lt_c).\nout->write( lt_c[ 1 ]-carrier_id )."
        }),
    )
    .await;
    assert_eq!(run["isError"], false);
    assert_eq!(run["structuredContent"]["ok"], true);
    assert_eq!(run["structuredContent"]["plainConsole"], "LH");

    // CDS View Entity using SAPSE.adt-vscode `.ddls.acds` extension -> preview + SQL compilation
    let cds_files = json!([{
        "name": "zi_eur_flights.ddls.acds",
        "content": "@AccessControl.authorizationCheck: #NOT_REQUIRED\ndefine view entity ZI_Eur_Flights as select from /dmo/flight {\n  key carrier_id as CarrierId,\n  key connection_id as ConnectionId,\n      price as Price\n}\nwhere currency_code = 'EUR'"
    }]);
    let prev = call_tool(
        &app,
        "/mcp/abap",
        "abap_playground_preview_entity",
        json!({ "files": cds_files, "entityName": "ZI_EUR_FLIGHTS", "maxRows": 10 }),
    )
    .await;
    assert_eq!(prev["structuredContent"]["ok"], true);
    assert!(
        prev["structuredContent"]["preview"]["rowCount"]
            .as_u64()
            .unwrap()
            >= 1
    );

    let sql = call_tool(
        &app,
        "/mcp/abap",
        "abap_playground_compile_cds_sql",
        json!({ "files": cds_files, "entityName": "ZI_EUR_FLIGHTS", "dialect": "hana" }),
    )
    .await;
    assert_eq!(sql["structuredContent"]["ok"], true);
    assert!(
        sql["structuredContent"]["compiled"]["sql"]
            .as_str()
            .unwrap()
            .to_ascii_uppercase()
            .contains("SELECT")
    );

    // ATC run + deterministic Quick Fix apply
    let legacy = "DATA lv_a TYPE i.\nMOVE 42 TO lv_a.\nWRITE lv_a.\n";
    let atc = call_tool(
        &app,
        "/mcp/abap",
        "abap_atc_run_start",
        json!({ "code": legacy, "fileName": "legacy.abap" }),
    )
    .await;
    assert_eq!(atc["structuredContent"]["findingCount"], 2);
    assert_eq!(atc["structuredContent"]["quickFixableCount"], 2);
    let run_id = atc["structuredContent"]["runId"].as_str().unwrap();

    let fetched = call_tool(
        &app,
        "/mcp/abap",
        "abap_atc_run_get_result",
        json!({ "runId": run_id }),
    )
    .await;
    assert_eq!(fetched["structuredContent"]["findingCount"], 2);

    let fixed = call_tool(
        &app,
        "/mcp/abap",
        "abap_atc_quickfixes_apply",
        json!({ "code": legacy, "fileName": "legacy.abap" }),
    )
    .await;
    assert_eq!(fixed["structuredContent"]["appliedCount"], 2);
    let patched_code = fixed["structuredContent"]["files"][0]["content"]
        .as_str()
        .unwrap();
    let recheck = call_tool(
        &app,
        "/mcp/abap",
        "abap_object_check",
        json!({ "code": patched_code, "fileName": "legacy.abap" }),
    )
    .await;
    assert_eq!(recheck["structuredContent"]["ok"], true);

    // SAP-reserved namespace validation must fail
    let bad_val = call_tool(
        &app,
        "/mcp/abap",
        "abap_object_validate_creation",
        json!({ "objectType": "CLAS", "objectName": "CL_S4_STANDARD" }),
    )
    .await;
    assert_eq!(bad_val["structuredContent"]["valid"], false);
    assert_eq!(
        bad_val["structuredContent"]["errors"][0]["code"],
        "CLOUD_SAP_NAMESPACE"
    );

    // Go-to-Definition (F3) and Where-Used (Ctrl+Shift+G) MCP tools
    let nav_files = json!([
        {
            "name": "zcl_mcp_nav.clas.abap",
            "content": "CLASS zcl_mcp_nav DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    CLASS-METHODS inc IMPORTING iv_x TYPE i RETURNING VALUE(rv_y) TYPE i.\nENDCLASS.\nCLASS zcl_mcp_nav IMPLEMENTATION.\n  METHOD inc.\n    rv_y = iv_x + 1.\n  ENDMETHOD.\nENDCLASS.\n"
        },
        {
            "name": "zcl_mcp_use.clas.abap",
            "content": "CLASS zcl_mcp_use DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\nCLASS zcl_mcp_use IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    out->write( zcl_mcp_nav=>inc( 41 ) ).\n  ENDMETHOD.\nENDCLASS.\n"
        }
    ]);
    let def_call = call_tool(
        &app,
        "/mcp/abap",
        "abap_object_find_definition",
        json!({
            "files": nav_files,
            "fileName": "zcl_mcp_use.clas.abap",
            "line": 7,
            "column": 30
        }),
    )
    .await;
    assert_eq!(def_call["isError"], false);
    assert_eq!(def_call["structuredContent"]["found"], true);
    assert_eq!(
        def_call["structuredContent"]["definition"]["file"],
        "zcl_mcp_nav.clas.abap"
    );
    assert_eq!(def_call["structuredContent"]["definition"]["symbol"], "INC");
    assert_eq!(def_call["structuredContent"]["definition"]["line"], 6);

    let refs_call = call_tool(
        &app,
        "/mcp/abap",
        "abap_object_find_references",
        json!({
            "files": nav_files,
            "fileName": "zcl_mcp_use.clas.abap",
            "line": 7,
            "column": 30
        }),
    )
    .await;
    assert_eq!(refs_call["isError"], false);
    assert_eq!(refs_call["structuredContent"]["count"], 3);

    // Signature Help MCP tool (`abap_object_signature_help`)
    let sig_call = call_tool(
        &app,
        "/mcp/abap",
        "abap_object_signature_help",
        json!({
            "files": nav_files,
            "fileName": "zcl_mcp_use.clas.abap",
            "line": 7,
            "column": 35
        }),
    )
    .await;
    assert_eq!(sig_call["isError"], false);
    assert_eq!(sig_call["structuredContent"]["found"], true);
    assert_eq!(
        sig_call["structuredContent"]["signatureHelp"]["callableName"],
        "inc"
    );
    assert_eq!(
        sig_call["structuredContent"]["signatureHelp"]["activeParameter"],
        0
    );
    assert_eq!(
        sig_call["structuredContent"]["signatureHelp"]["label"],
        "inc( IMPORTING iv_x TYPE i ) -> i"
    );
}

#[tokio::test]
async fn local_workspace_adt_tdd_loop_and_path_traversal_protection() {
    let tmp_dir =
        std::env::temp_dir().join(format!("abap-cloud-mcp-test-{}", uuid::Uuid::new_v4()));
    let ws = WorkspaceStore::local(tmp_dir.clone()).expect("create temp workspace");
    let state = McpState {
        runtime: Arc::new(ToolRuntime::new(ws, true, 4)),
        bearer_token: None,
        rate_limiter: Arc::new(RateLimiter::new(0)),
    };
    let app = build_router(state);

    // 1. Create ZCL_MATH with testclass include
    let created = call_tool(
        &app,
        "/mcp",
        "abap_object_create",
        json!({
            "objectType": "CLAS",
            "objectName": "ZCL_MATH",
            "description": "Demo math class",
            "includeTestClass": true
        }),
    )
    .await;
    assert_eq!(created["isError"], false);
    assert_eq!(
        created["structuredContent"]["files"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 2. List AFF file URIs -> main + testclasses
    let uris = call_tool(
        &app,
        "/mcp",
        "abap_object_list_file_uris",
        json!({ "objectName": "ZCL_MATH" }),
    )
    .await;
    let file_list = uris["structuredContent"]["files"].as_array().unwrap();
    assert_eq!(file_list.len(), 2);
    assert!(
        file_list
            .iter()
            .any(|f| f["include"] == "main" && f["isMain"] == true)
    );
    assert!(
        file_list
            .iter()
            .any(|f| f["include"] == "testclasses" && f["isMain"] == false)
    );

    // 3. Edit main class to add a static method + classrun output
    let edited = call_tool(
        &app,
        "/mcp",
        "abap_object_edit_file",
        json!({
            "fileName": "zcl_math.clas.abap",
            "content": "CLASS zcl_math DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\n    CLASS-METHODS square IMPORTING iv_n TYPE i RETURNING VALUE(rv_res) TYPE i.\nENDCLASS.\nCLASS zcl_math IMPLEMENTATION.\n  METHOD square.\n    rv_res = iv_n * iv_n.\n  ENDMETHOD.\n  METHOD if_oo_adt_classrun~main.\n    out->write( |7^2={ square( 7 ) }| ).\n  ENDMETHOD.\nENDCLASS.\n"
        }),
    )
    .await;
    assert_eq!(edited["isError"], false);

    // 4. Edit testclasses include to test zcl_math=>square( 7 ) = 49
    let edited_test = call_tool(
        &app,
        "/mcp",
        "abap_object_edit_file",
        json!({
            "fileName": "zcl_math.clas.testclasses.abap",
            "oldText": "cl_abap_unit_assert=>assert_equals( act = 1 + 1 exp = 2 ).",
            "newText": "cl_abap_unit_assert=>assert_equals( act = zcl_math=>square( 7 ) exp = 49 )."
        }),
    )
    .await;
    assert_eq!(edited_test["isError"], false);

    // 5. Document symbols outline
    let syms = call_tool(
        &app,
        "/mcp",
        "abap_object_get_document_symbols",
        json!({ "fileName": "zcl_math.clas.abap" }),
    )
    .await;
    assert!(
        syms["structuredContent"]["symbols"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["kind"] == "method" && s["name"] == "SQUARE")
    );

    // 6. Activate + Run ABAP Unit + Run Classrun action (all reading from local --workspace!)
    let act = call_tool(&app, "/mcp", "abap_object_activate", json!({})).await;
    assert_eq!(act["structuredContent"]["ok"], true);

    let unit = call_tool(&app, "/mcp", "abap_unit_run_tests", json!({})).await;
    assert_eq!(unit["structuredContent"]["ok"], true);
    assert_eq!(unit["structuredContent"]["passed"], 1);
    assert_eq!(unit["structuredContent"]["failed"], 0);

    let run = call_tool(
        &app,
        "/mcp",
        "abap_object_run_action",
        json!({ "action": "run_classrun", "objectName": "ZCL_MATH" }),
    )
    .await;
    assert_eq!(run["structuredContent"]["ok"], true);
    assert_eq!(run["structuredContent"]["plainConsole"], "7^2=49");

    // 7. Path traversal attempt must fail cleanly
    let escape = call_tool(
        &app,
        "/mcp",
        "abap_object_edit_file",
        json!({ "fileName": "../outside.clas.abap", "content": "DATA x TYPE i." }),
    )
    .await;
    assert_eq!(escape["isError"], true);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn stdio_transport_initialize_and_run_roundtrip() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_abap-cloud-mcp");
    let mut child = Command::new(bin)
        .args(["--stdio", "--stateless"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn abap-cloud-mcp --stdio");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let reqs = [
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "abap_playground_run",
                    "arguments": { "code": "out->write( |Stdio OK: { 21 * 2 }| )." }
                }
            }),
        ];
        for r in reqs {
            writeln!(stdin, "{r}").expect("write stdin");
        }
    }

    let output = child.wait_with_output().expect("wait child");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 2, "expected 2 responses, got: {stdout}");

    let init: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");

    let run: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(run["id"], 2);
    assert_eq!(
        run["result"]["structuredContent"]["plainConsole"],
        "Stdio OK: 42"
    );
}
