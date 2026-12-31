//! Integration tests for Phase 2: `abap-cloud --remote` (against an in-process localhost
//! `abap_cloud_mcp::build_router` with Bearer auth) and `abap-cloud mcp --stdio`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use abap_cloud_mcp::hardening::RateLimiter;
use abap_cloud_mcp::tools::ToolRuntime;
use abap_cloud_mcp::workspace::WorkspaceStore;
use abap_cloud_mcp::{McpState, build_router};
use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abap-cloud"))
}

fn temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "abap-cloud-cli-p2-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn run_with_stdin(args: &[&str], stdin_data: &str) -> Output {
    let mut child = bin()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn abap-cloud");
    if let Some(mut sin) = child.stdin.take() {
        sin.write_all(stdin_data.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait abap-cloud")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_mcp_client_end_to_end_with_bearer_auth() {
    let secret = "cli-phase2-test-token";
    let state = McpState {
        runtime: Arc::new(ToolRuntime::new(WorkspaceStore::stateless(), false, 4)),
        bearer_token: Some(secret.to_owned()),
        rate_limiter: Arc::new(RateLimiter::new(0)),
        trust_proxy: false,
    };
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/mcp");

    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = temp_dir("remote-e2e");

    // 1. Missing bearer token -> exit code 2 + clear 401 hint
    let unauth = tokio::task::spawn_blocking({
        let url = url.clone();
        move || bin().args(["--remote", &url, "schemas"]).output().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(unauth.status.code(), Some(2));
    let unauth_err = String::from_utf8_lossy(&unauth.stderr);
    assert!(unauth_err.contains("401 Unauthorized"));
    assert!(unauth_err.contains("--token"));

    // 2. Remote check (SARIF) & check --fix
    let fix_file = dir.join("zremote_fix.abap");
    fs::write(&fix_file, "WRITE 'Remote'.\n").unwrap();

    let sarif_out = tokio::task::spawn_blocking({
        let url = url.clone();
        let f = fix_file.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "check",
                    f.to_str().unwrap(),
                    "--format",
                    "sarif",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif: Value = serde_json::from_slice(&sarif_out.stdout).expect("valid SARIF");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "CLOUD_NO_WRITE");

    let fixed_out = tokio::task::spawn_blocking({
        let url = url.clone();
        let f = fix_file.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "check",
                    f.to_str().unwrap(),
                    "--fix",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(
        fixed_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&fixed_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(&fix_file).unwrap(),
        "out->write( 'Remote' ).\n"
    );

    // 3. Remote fmt --check -> --write -> --check
    let fmt_file = dir.join("zcl_rfmt.clas.abap");
    fs::write(
        &fmt_file,
        "class zcl_rfmt definition public final.\npublic section.\nmethods go.\nendclass.\n",
    )
    .unwrap();

    let fc1 = tokio::task::spawn_blocking({
        let url = url.clone();
        let f = fmt_file.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "fmt",
                    "--check",
                    f.to_str().unwrap(),
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(fc1.status.code(), Some(1));

    let fw = tokio::task::spawn_blocking({
        let url = url.clone();
        let f = fmt_file.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "fmt",
                    "--write",
                    f.to_str().unwrap(),
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(fw.status.code(), Some(0));

    let fc2 = tokio::task::spawn_blocking({
        let url = url.clone();
        let f = fmt_file.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "fmt",
                    "--check",
                    f.to_str().unwrap(),
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(fc2.status.code(), Some(0));

    // 4. Scaffold locally, then run & test --format junit via remote MCP
    let proj_dir = dir.join("proj");
    let mk = bin()
        .args([
            "new",
            "clas",
            "zcl_remote_demo",
            "--dir",
            proj_dir.to_str().unwrap(),
            "--with-tests",
        ])
        .output()
        .unwrap();
    assert_eq!(mk.status.code(), Some(0));

    let run_out = tokio::task::spawn_blocking({
        let url = url.clone();
        let p = proj_dir.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "run",
                    p.to_str().unwrap(),
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(run_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&run_out.stdout).contains("Hello from ABAP Cloud!"));

    let test_out = tokio::task::spawn_blocking({
        let url = url.clone();
        let p = proj_dir.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "test",
                    p.to_str().unwrap(),
                    "--format",
                    "junit",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(test_out.status.code(), Some(0));
    let xml = String::from_utf8_lossy(&test_out.stdout);
    assert!(xml.contains("tests=\"1\" failures=\"0\" errors=\"0\""));

    // 5. Remote preview, sql, debug (stdin), symbols, search, schemas, expand
    let cds_file = dir.join("zi_remote_view.ddls.acds");
    fs::write(
        &cds_file,
        "define view entity ZI_Remote_View as select from /dmo/travel { key travel_id as TravelId, total_price as TotalPrice }\n",
    )
    .unwrap();

    let prev = tokio::task::spawn_blocking({
        let url = url.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "preview",
                    "/DMO/TRAVEL",
                    "--max-rows",
                    "2",
                    "--format",
                    "csv",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(prev.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&prev.stdout).lines().count() >= 2);

    let sql = tokio::task::spawn_blocking({
        let url = url.clone();
        let f = cds_file.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "sql",
                    "ZI_REMOTE_VIEW",
                    f.to_str().unwrap(),
                    "--dialect",
                    "postgres",
                    "--json",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(sql.status.code(), Some(0));
    let sql_json: Value = serde_json::from_slice(&sql.stdout).unwrap();
    assert_eq!(sql_json["ok"], true);
    assert!(
        sql_json["compiled"]["sql"]
            .as_str()
            .unwrap()
            .contains("SELECT")
    );

    let dbg = tokio::task::spawn_blocking({
        let url = url.clone();
        move || {
            run_with_stdin(
                &["--remote", &url, "--token", secret, "debug", "-", "--json"],
                "FINAL(lv_x) = 7 * 6.\nBREAK-POINT.\nout->write( lv_x ).\n",
            )
        }
    })
    .await
    .unwrap();
    assert_eq!(dbg.status.code(), Some(0));
    let dbg_json: Value = serde_json::from_slice(&dbg.stdout).unwrap();
    assert!(
        dbg_json["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["isExplicitBreakpoint"] == true)
    );

    let syms = tokio::task::spawn_blocking({
        let url = url.clone();
        let f = cds_file.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "symbols",
                    f.to_str().unwrap(),
                    "--json",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(syms.status.code(), Some(0));
    let sym_json: Value = serde_json::from_slice(&syms.stdout).unwrap();
    assert_eq!(sym_json[0]["symbols"][0]["name"], "ZI_REMOTE_VIEW");

    let srch = tokio::task::spawn_blocking({
        let url = url.clone();
        move || {
            bin()
                .args([
                    "--remote", &url, "--token", secret, "search", "*TRAVEL*", "--json",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(srch.status.code(), Some(0));
    let srch_json: Value = serde_json::from_slice(&srch.stdout).unwrap();
    assert!(
        srch_json
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["name"] == "/DMO/TRAVEL")
    );

    let sch = tokio::task::spawn_blocking({
        let url = url.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "schemas",
                    "/DMO/TRAVEL",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(sch.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&sch.stdout).contains("define table /dmo/travel"));

    let exp = tokio::task::spawn_blocking({
        let url = url.clone();
        move || {
            run_with_stdin(
                &[
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "expand",
                    "-",
                    "--class-name",
                    "zcl_remote_exp",
                ],
                "out->write( 'ok' ).",
            )
        }
    })
    .await
    .unwrap();
    assert_eq!(exp.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&exp.stdout).contains("CLASS zcl_remote_exp DEFINITION"));

    // 6. Remote check --static on a 22-file directory (exceeding MAX_WORKSPACE_FILES=20)
    let big_dir = dir.join("big-static");
    fs::create_dir_all(&big_dir).unwrap();
    for i in 0..22 {
        fs::write(
            big_dir.join(format!("zcl_st_{i:02}.clas.abap")),
            format!(
                "CLASS zcl_st_{i:02} DEFINITION PUBLIC FINAL CREATE PUBLIC.\nENDCLASS.\nCLASS zcl_st_{i:02} IMPLEMENTATION.\nENDCLASS.\n"
            ),
        )
        .unwrap();
    }
    let static_out = tokio::task::spawn_blocking({
        let url = url.clone();
        let bd = big_dir.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "check",
                    "--static",
                    bd.to_str().unwrap(),
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(
        static_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&static_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&static_out.stdout).contains("static per-file mode"),
        "stdout: {}",
        String::from_utf8_lossy(&static_out.stdout)
    );

    // 7. Remote run with RuntimeContext (--user, --date, --timezone via CDS $session)
    let rem_ctx_dir = dir.join("rem-ctx");
    fs::create_dir_all(&rem_ctx_dir).unwrap();
    fs::write(
        rem_ctx_dir.join("zi_rem_sess.ddls.asddls"),
        "@AccessControl.authorizationCheck: #NOT_REQUIRED\ndefine view entity ZI_Rem_Sess as select from /dmo/carrier {\n  key carrier_id as CarrierId,\n      $session.user_date as SessDate,\n      $session.user_timezone as SessTz\n}\n",
    )
    .unwrap();
    fs::write(
        rem_ctx_dir.join("zcl_rem_sess.abap"),
        "SELECT SINGLE SessDate, SessTz FROM ZI_Rem_Sess INTO @FINAL(ls_s).\nout->write( |{ sy-uname }/{ ls_s-sessdate }/{ ls_s-sesstz }| ).\n",
    )
    .unwrap();
    let ctx_remote = tokio::task::spawn_blocking({
        let url = url.clone();
        let rc_dir = rem_ctx_dir.clone();
        move || {
            bin()
                .args([
                    "--remote",
                    &url,
                    "--token",
                    secret,
                    "run",
                    rc_dir.to_str().unwrap(),
                    "--user",
                    "REM_USR",
                    "--date",
                    "20270910",
                    "--timezone",
                    "CET",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(
        ctx_remote.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ctx_remote.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ctx_remote.stdout).trim(),
        "REM_USR/20270910/CET"
    );

    // 8. Local-only command rejected cleanly with exit code 2
    let bad_local = tokio::task::spawn_blocking({
        let url = url.clone();
        move || {
            bin()
                .args([
                    "--remote", &url, "--token", secret, "new", "clas", "zcl_nope",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(bad_local.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_local.stderr).contains("local"));

    server.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unified_mcp_subcommand_serves_stdio_json_rpc() {
    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"abap_playground_run\",\"arguments\":{\"code\":\"out->write( 6 * 7 ).\"}}}\n"
    );
    let out = run_with_stdin(&["mcp", "--stdio", "--stateless"], input);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "expected 2 JSON-RPC responses, got: {stdout}"
    );

    let init: Value = serde_json::from_str(lines[0]).expect("valid init JSON-RPC");
    assert_eq!(init["result"]["serverInfo"]["name"], "abap-cloud-mcp");

    let run: Value = serde_json::from_str(lines[1]).expect("valid run JSON-RPC");
    assert_eq!(run["result"]["isError"], false);
    assert_eq!(run["result"]["structuredContent"]["plainConsole"], "42");
}
