//! End-to-end integration tests for the `abap-cloud` CLI binary.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_abap-cloud"))
}

fn temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "abap-cloud-cli-test-{label}-{}-{id}",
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

#[test]
fn check_sarif_and_crlf_quick_fix_roundtrip() {
    let dir = temp_dir("check-fix");
    let file = dir.join("zdemo.abap");
    let original =
        "DATA lv_a TYPE i VALUE 1.\r\nDATA lv_b TYPE i.\r\nMOVE lv_a TO lv_b.\r\nWRITE lv_b.\r\n";
    fs::write(&file, original).unwrap();

    // 1. Check in SARIF 2.1.0 format
    let out_sarif = bin()
        .args(["check", file.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(out_sarif.status.code(), Some(1));
    let sarif: Value = serde_json::from_slice(&out_sarif.stdout).expect("valid SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "abap-cloud");
    let results = run["results"].as_array().expect("SARIF results array");
    assert_eq!(results.len(), 2);
    assert!(results.iter().any(|r| r["ruleId"] == "CLOUD_NO_WRITE"));
    assert!(results.iter().any(|r| r["ruleId"] == "CLOUD_OBSOLETE_MOVE"));
    assert!(results[0]["fixes"].is_array());

    // 2. --fix --dry-run leaves file untouched
    let out_dry = bin()
        .args(["check", file.to_str().unwrap(), "--fix", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(out_dry.status.code(), Some(1));
    assert_eq!(fs::read_to_string(&file).unwrap(), original);

    // 3. --fix rewrites in place preserving CRLF and re-checks clean (exit 0)
    let out_fix = bin()
        .args(["check", file.to_str().unwrap(), "--fix"])
        .output()
        .unwrap();
    assert_eq!(
        out_fix.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_fix.stderr)
    );
    let patched = fs::read_to_string(&file).unwrap();
    assert_eq!(
        patched,
        "DATA lv_a TYPE i VALUE 1.\r\nDATA lv_b TYPE i.\r\nlv_b = lv_a.\r\nout->write( lv_b ).\r\n"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn large_repo_auto_uses_static_check_while_run_keeps_sandbox_ceiling() {
    let dir = temp_dir("large-repo");
    let pkg = dir.join("src");
    fs::create_dir_all(&pkg).unwrap();

    for i in 0..24 {
        let content = format!(
            "CLASS zcl_item_{i:02} DEFINITION PUBLIC FINAL CREATE PUBLIC.\nENDCLASS.\nCLASS zcl_item_{i:02} IMPLEMENTATION.\nENDCLASS.\n"
        );
        fs::write(pkg.join(format!("zcl_item_{i:02}.clas.abap")), content).unwrap();
    }
    // 25th file has a classic WRITE violation
    fs::write(
        pkg.join("zcl_bad_24.clas.abap"),
        "CLASS zcl_bad_24 DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    METHODS go.\nENDCLASS.\nCLASS zcl_bad_24 IMPLEMENTATION.\n  METHOD go.\n    WRITE 'nope'.\n  ENDMETHOD.\nENDCLASS.\n",
    )
    .unwrap();

    // `check` scales past MAX_WORKSPACE_FILES=20 via per-file static mode and finds CLOUD_NO_WRITE
    let out_check = bin()
        .args(["check", dir.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out_check.status.code(), Some(1));
    let diags: Value = serde_json::from_slice(&out_check.stdout).expect("valid JSON");
    let arr = diags.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["code"], "CLOUD_NO_WRITE");
    assert!(!arr.iter().any(|d| d["code"] == "SANDBOX_LIMIT_FILES"));

    // `run` still enforces compile-time sandbox ceiling (SANDBOX_LIMIT_FILES)
    let out_run = bin()
        .args(["run", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out_run.status.code(), Some(1));
    let run_diags: Value = serde_json::from_slice(&out_run.stdout).expect("valid JSON");
    assert_eq!(run_diags[0]["code"], "SANDBOX_LIMIT_FILES");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fmt_check_and_write_roundtrip() {
    let dir = temp_dir("fmt");
    let file = dir.join("zcl_ugly.clas.abap");
    fs::write(
        &file,
        "class zcl_ugly definition public final.\npublic section.\nmethods run.\nendclass.\n",
    )
    .unwrap();

    let c1 = bin()
        .args(["fmt", "--check", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(c1.status.code(), Some(1));

    let w = bin()
        .args(["fmt", "--write", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(w.status.code(), Some(0));

    let c2 = bin()
        .args(["fmt", "--check", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(c2.status.code(), Some(0));
    let formatted = fs::read_to_string(&file).unwrap();
    assert!(formatted.contains("CLASS zcl_ugly DEFINITION PUBLIC FINAL."));
    assert!(formatted.contains("  PUBLIC SECTION."));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn new_run_and_test_junit_and_json_roundtrip() {
    let dir = temp_dir("new-test");

    // SAP-reserved namespace is rejected
    let bad = bin()
        .args([
            "new",
            "clas",
            "cl_standard_sap",
            "--dir",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("CLOUD_SAP_NAMESPACE"));

    // Scaffold customer class + unit test class
    let ok_new = bin()
        .args([
            "new",
            "clas",
            "zcl_smoke",
            "--dir",
            dir.to_str().unwrap(),
            "--with-tests",
            "--description",
            "CLI Smoke Class",
        ])
        .output()
        .unwrap();
    assert_eq!(ok_new.status.code(), Some(0));

    // Run classrun
    let out_run = bin().args(["run", dir.to_str().unwrap()]).output().unwrap();
    assert_eq!(out_run.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_run.stdout).contains("Hello from ABAP Cloud!"));

    // Run ABAP Unit with JUnit XML
    let out_junit = bin()
        .args(["test", dir.to_str().unwrap(), "--format", "junit"])
        .output()
        .unwrap();
    assert_eq!(out_junit.status.code(), Some(0));
    let xml = String::from_utf8_lossy(&out_junit.stdout);
    assert!(xml.contains("<?xml version=\"1.0\""));
    assert!(
        xml.contains("<testsuites name=\"abap-cloud\" tests=\"1\" failures=\"0\" errors=\"0\">")
    );
    assert!(xml.contains("classname=\"LTCL_ZCL_SMOKE\""));

    // Run ABAP Unit with JSON
    let out_json = bin()
        .args(["test", dir.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out_json.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["passed"], 1);
    assert_eq!(val["failed"], 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn preview_sql_debug_symbols_search_schemas_and_stdin() {
    let dir = temp_dir("tools");

    // 1. Scaffold CDS View Entity using --acds
    let new_cds = bin()
        .args([
            "new",
            "ddls",
            "zi_cli_travel",
            "--dir",
            dir.to_str().unwrap(),
            "--acds",
        ])
        .output()
        .unwrap();
    assert_eq!(new_cds.status.code(), Some(0));
    let cds_path = dir.join("zi_cli_travel.ddls.acds");
    assert!(cds_path.exists());

    // 2. Preview CSV on custom CDS view
    let prev = bin()
        .args([
            "preview",
            "ZI_CLI_TRAVEL",
            cds_path.to_str().unwrap(),
            "--max-rows",
            "3",
            "--format",
            "csv",
        ])
        .output()
        .unwrap();
    assert_eq!(prev.status.code(), Some(0));
    let csv = String::from_utf8_lossy(&prev.stdout);
    assert!(csv.lines().count() >= 2);
    assert!(
        csv.lines()
            .next()
            .unwrap()
            .to_ascii_uppercase()
            .contains("TRAVELID")
    );

    // 3. Compile CDS SQL (HANA dialect)
    let sql = bin()
        .args([
            "sql",
            "ZI_CLI_TRAVEL",
            cds_path.to_str().unwrap(),
            "--dialect",
            "hana",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(sql.status.code(), Some(0));
    let sql_json: Value = serde_json::from_slice(&sql.stdout).unwrap();
    assert_eq!(sql_json["ok"], true);
    assert_eq!(sql_json["dialect"], "hana");
    assert!(
        sql_json["compiled"]["sql"]
            .as_str()
            .unwrap()
            .contains("SELECT")
    );

    // 4. Symbols
    let syms = bin()
        .args(["symbols", cds_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(syms.status.code(), Some(0));
    let sym_json: Value = serde_json::from_slice(&syms.stdout).unwrap();
    assert_eq!(sym_json[0]["symbols"][0]["name"], "ZI_CLI_TRAVEL");

    // 5. Search workspace + built-in /DMO/ + stdlib
    let srch = bin()
        .args(["search", "*TRAVEL*", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(srch.status.code(), Some(0));
    let hits: Value = serde_json::from_slice(&srch.stdout).unwrap();
    let hit_arr = hits.as_array().unwrap();
    assert!(
        hit_arr
            .iter()
            .any(|h| h["name"] == "ZI_CLI_TRAVEL" && h["source"] == "workspace")
    );
    assert!(
        hit_arr
            .iter()
            .any(|h| h["name"] == "/DMO/TRAVEL" && h["source"] == "builtin-dmo")
    );

    // 6. Schemas DDL
    let sch = bin().args(["schemas", "/DMO/TRAVEL"]).output().unwrap();
    assert_eq!(sch.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&sch.stdout).contains("define table /dmo/travel"));

    // 7. Debug trace over stdin (`-`)
    let dbg = run_with_stdin(
        &["debug", "-", "--json"],
        "FINAL(lv_x) = 21 * 2.\nBREAK-POINT.\nout->write( lv_x ).\n",
    );
    assert_eq!(dbg.status.code(), Some(0));
    let dbg_json: Value = serde_json::from_slice(&dbg.stdout).unwrap();
    let steps = dbg_json["steps"].as_array().unwrap();
    assert!(!steps.is_empty());
    assert!(steps.iter().any(|s| s["isExplicitBreakpoint"] == true));

    // 8. Expand over stdin (`-`)
    let exp = run_with_stdin(
        &["expand", "-", "--class-name", "zcl_from_stdin"],
        "out->write( 42 ).",
    );
    assert_eq!(exp.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&exp.stdout).contains("CLASS zcl_from_stdin DEFINITION"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn s3_wt3_def_and_refs_text_json_and_shorthand() {
    let dir = temp_dir("def-refs");
    let lib_file = dir.join("zcl_cli_lib.clas.abap");
    let app_file = dir.join("zcl_cli_app.clas.abap");

    fs::write(
        &lib_file,
        "CLASS zcl_cli_lib DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    CLASS-METHODS double IMPORTING iv_n TYPE i RETURNING VALUE(rv_y) TYPE i.\nENDCLASS.\nCLASS zcl_cli_lib IMPLEMENTATION.\n  METHOD double.\n    rv_y = iv_n * 2.\n  ENDMETHOD.\nENDCLASS.\n",
    )
    .unwrap();
    fs::write(
        &app_file,
        "CLASS zcl_cli_app DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\nCLASS zcl_cli_app IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    out->write( zcl_cli_lib=>double( 21 ) ).\n  ENDMETHOD.\nENDCLASS.\n",
    )
    .unwrap();

    // 1. `abap-cloud def <DIR> --file <FILE> --line 7 --column 32` (text)
    let def_txt = bin()
        .args([
            "def",
            dir.to_str().unwrap(),
            "--file",
            "zcl_cli_app.clas.abap",
            "--line",
            "7",
            "--column",
            "32",
        ])
        .output()
        .unwrap();
    assert_eq!(
        def_txt.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&def_txt.stderr)
    );
    let def_line = String::from_utf8_lossy(&def_txt.stdout);
    assert!(
        def_line.contains("zcl_cli_lib.clas.abap:6:") && def_line.contains("(method DOUBLE)"),
        "unexpected def text output: {def_line}"
    );

    // 2. `abap-cloud def <DIR> --file ... --json`
    let def_json_out = bin()
        .args([
            "def",
            dir.to_str().unwrap(),
            "--file",
            "zcl_cli_app.clas.abap",
            "--line",
            "7",
            "--column",
            "32",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(def_json_out.status.code(), Some(0));
    let def_val: Value = serde_json::from_slice(&def_json_out.stdout).expect("valid def JSON");
    assert_eq!(def_val["found"], true);
    assert!(
        def_val["definition"]["file"]
            .as_str()
            .unwrap()
            .ends_with("zcl_cli_lib.clas.abap")
    );
    assert_eq!(def_val["definition"]["symbol"], "DOUBLE");
    assert_eq!(def_val["definition"]["kind"], "method");
    assert_eq!(def_val["definition"]["line"], 6);

    // 3. `abap-cloud refs <DIR> --file ...` (text)
    let refs_txt = bin()
        .args([
            "refs",
            dir.to_str().unwrap(),
            "--file",
            "zcl_cli_app.clas.abap",
            "--line",
            "7",
            "--column",
            "32",
        ])
        .output()
        .unwrap();
    assert_eq!(refs_txt.status.code(), Some(0));
    let refs_str = String::from_utf8_lossy(&refs_txt.stdout);
    assert!(
        refs_str.contains("zcl_cli_lib.clas.abap:3:")
            && refs_str.contains("zcl_cli_lib.clas.abap:6:")
            && refs_str.contains("zcl_cli_app.clas.abap:7:"),
        "unexpected refs text output: {refs_str}"
    );

    // 4. `abap-cloud refs <DIR> <FILE>:<LINE>:<COL> --json` (shorthand!)
    let refs_short = bin()
        .args([
            "refs",
            dir.to_str().unwrap(),
            "zcl_cli_app.clas.abap:7:32",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(refs_short.status.code(), Some(0));
    let refs_val: Value = serde_json::from_slice(&refs_short.stdout).expect("valid refs JSON");
    assert_eq!(refs_val["count"], 3);
    assert_eq!(refs_val["references"].as_array().unwrap().len(), 3);

    // 5. Single-file `<FILE>:<LINE>:<COL>` shorthand for `def`
    let single_shorthand = format!("{}:7:13", lib_file.display());
    let def_short = bin().args(["def", &single_shorthand]).output().unwrap();
    assert_eq!(
        def_short.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&def_short.stderr)
    );
    let def_short_str = String::from_utf8_lossy(&def_short.stdout);
    assert!(
        def_short_str.contains(":3:") && def_short_str.contains("(parameter IV_N)"),
        "unexpected single-file shorthand output: {def_short_str}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_odata_hover_sig_completions_runtime_context_and_13_aff_types() {
    let dir = temp_dir("cli-new-cmds");

    // 1. Scaffold extended AFF types (TABL, DTEL, DOMA, STRU, MSAG, SRVB)
    for (ty, name, expected_file) in [
        ("tabl", "zcli_ord", "zcli_ord.tabl.abap"),
        ("dtel", "zde_cli", "zde_cli.dtel.json"),
        ("doma", "zdo_cli", "zdo_cli.doma.json"),
        ("stru", "zst_cli", "zst_cli.stru.abap"),
        ("msag", "zcm_cli", "zcm_cli.msag.json"),
        ("srvb", "zui_cli_o4", "zui_cli_o4.srvb.json"),
    ] {
        let aff_dir = dir.join("aff");
        let mk = bin()
            .args(["new", ty, name, "--dir", aff_dir.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            mk.status.code(),
            Some(0),
            "new {ty} failed: {}",
            String::from_utf8_lossy(&mk.stderr)
        );
        assert!(aff_dir.join(expected_file).exists());
    }

    // 2. OData V4 workspace with DCL role
    let odata_dir = dir.join("odata");
    fs::create_dir_all(&odata_dir).unwrap();
    fs::write(
        odata_dir.join("zi_cli_trv.ddls.asddls"),
        "@AccessControl.authorizationCheck: #CHECK\ndefine root view entity ZI_CLI_Trv as select from /dmo/travel {\n  key travel_id as TravelId,\n      agency_id as AgencyId,\n      description as Description,\n      currency_code as CurrencyCode\n}\n",
    )
    .unwrap();
    fs::write(
        odata_dir.join("zi_cli_trv.dcls.asdcls"),
        "@MappingRole: true\ndefine role ZI_CLI_Trv_Role {\n  grant select on ZI_CLI_Trv\n    where ( AgencyId ) = aspect pfcg_auth( ZAGENCY, AGENCY, ACTVT = '03' );\n}\n",
    )
    .unwrap();
    fs::write(
        odata_dir.join("zui_cli_trv.srvd.assrvd"),
        "define service ZUI_CLI_Trv {\n  expose ZI_CLI_Trv as Travel;\n}\n",
    )
    .unwrap();

    let meta = bin()
        .args([
            "odata",
            odata_dir.to_str().unwrap(),
            "/odata/v4/ZUI_CLI_TRV/$metadata",
        ])
        .output()
        .unwrap();
    assert_eq!(
        meta.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&meta.stderr)
    );
    let meta_out = String::from_utf8_lossy(&meta.stdout);
    assert!(meta_out.contains("HTTP 200"));
    assert!(meta_out.contains("EntitySet Name=\"Travel\""));

    let odata_json = bin()
        .args([
            "odata",
            odata_dir.to_str().unwrap(),
            "/odata/v4/ZUI_CLI_TRV/Travel?$search=TechEd",
            "--roles",
            "ZAGENCY:AGENCY=070001,ACTVT=03",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(odata_json.status.code(), Some(0));
    let oj: Value = serde_json::from_slice(&odata_json.stdout).expect("valid odata JSON");
    assert_eq!(oj["status"], 200);
    assert!(!oj["json"]["value"].as_array().unwrap().is_empty());

    // 3. `preview --privileged false --roles ...`
    let prev_denied = bin()
        .args([
            "preview",
            "ZI_CLI_TRV",
            odata_dir.to_str().unwrap(),
            "--privileged",
            "false",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(prev_denied.status.code(), Some(0));
    let pd_val: Value = serde_json::from_slice(&prev_denied.stdout).unwrap();
    assert_eq!(pd_val["rowCount"], 0);

    let prev_ok = bin()
        .args([
            "preview",
            "ZI_CLI_TRV",
            odata_dir.to_str().unwrap(),
            "--privileged",
            "false",
            "--roles",
            "ZAGENCY:AGENCY=070001,ACTVT=03",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(prev_ok.status.code(), Some(0));
    let po_val: Value = serde_json::from_slice(&prev_ok.stdout).unwrap();
    assert!(po_val["rowCount"].as_u64().unwrap() > 0);

    // 4. `hover` and `sig` commands (text + json)
    let intel_file = dir.join("zcl_intel_cli.clas.abap");
    fs::write(
        &intel_file,
        concat!(
            "CLASS zcl_intel_cli DEFINITION PUBLIC FINAL CREATE PUBLIC.\n",
            "  PUBLIC SECTION.\n",
            "    METHODS add IMPORTING iv_a TYPE i iv_b TYPE i RETURNING VALUE(rv_s) TYPE i.\n",
            "    METHODS go.\n",
            "ENDCLASS.\n",
            "CLASS zcl_intel_cli IMPLEMENTATION.\n",
            "  METHOD add.\n",
            "    rv_s = iv_a + iv_b.\n",
            "  ENDMETHOD.\n",
            "  METHOD go.\n",
            "    TYPES: BEGIN OF ty_pair, x TYPE i, y TYPE i, END OF ty_pair.\n",
            "    FINAL(ls_pair) = VALUE ty_pair( x = 1 y = 2 ).\n",
            "    FINAL(lv_r) = me->add( iv_a = 10, \n",
            "  ENDMETHOD.\n",
            "ENDCLASS.\n",
        ),
    )
    .unwrap();

    let hov_txt = bin()
        .args(["hover", intel_file.to_str().unwrap(), "12", "13"])
        .output()
        .unwrap();
    assert_eq!(hov_txt.status.code(), Some(0));
    let hov_str = String::from_utf8_lossy(&hov_txt.stdout);
    assert!(hov_str.contains("ls_pair"), "hover output: {hov_str}");
    assert!(hov_str.contains("Fields:"), "hover fields: {hov_str}");

    let hov_json = bin()
        .args([
            "hover",
            intel_file.to_str().unwrap(),
            "12",
            "13",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(hov_json.status.code(), Some(0));
    let hj: Value = serde_json::from_slice(&hov_json.stdout).unwrap();
    assert_eq!(hj["found"], true);

    let sig_json = bin()
        .args([
            "sig",
            intel_file.to_str().unwrap(),
            "13",
            "37",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(sig_json.status.code(), Some(0));
    let sj: Value = serde_json::from_slice(&sig_json.stdout).unwrap();
    assert_eq!(sj["found"], true);
    assert_eq!(sj["signatureHelp"]["callableName"], "add");

    let sig_txt = bin()
        .args(["sig", intel_file.to_str().unwrap(), "13", "37"])
        .output()
        .unwrap();
    assert_eq!(sig_txt.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&sig_txt.stdout).contains("Parameters (active:"));

    // 5. `run` (with CDS $session.user_date / $session.user_timezone), `debug`, and `test --method` with RuntimeContext flags
    let ctx_dir = dir.join("ctx-run");
    fs::create_dir_all(&ctx_dir).unwrap();
    fs::write(
        ctx_dir.join("zi_cli_sess.ddls.asddls"),
        "@AccessControl.authorizationCheck: #NOT_REQUIRED\ndefine view entity ZI_Cli_Sess as select from /dmo/carrier {\n  key carrier_id as CarrierId,\n      $session.user as SessUser,\n      $session.user_date as SessDate,\n      $session.user_timezone as SessTz\n}\n",
    )
    .unwrap();
    fs::write(
        ctx_dir.join("zcl_cli_sess.abap"),
        "SELECT SINGLE SessUser, SessDate, SessTz FROM ZI_Cli_Sess INTO @FINAL(ls_s).\nout->write( |{ sy-uname }/{ sy-datum }/{ ls_s-sessuser }/{ ls_s-sessdate }/{ ls_s-sesstz }| ).\n",
    )
    .unwrap();

    let ctx_run = bin()
        .args([
            "run",
            ctx_dir.to_str().unwrap(),
            "--user",
            "CLI_USER",
            "--date",
            "20270809",
            "--timezone",
            "CET",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ctx_run.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ctx_run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ctx_run.stdout).trim(),
        "CLI_USER/20270809/CLI_USER/20270809/CET"
    );

    let ctx_dbg = run_with_stdin(
        &["debug", "-", "--user", "DBG_USR", "--json"],
        "FINAL(lv_u) = sy-uname.",
    );
    assert_eq!(ctx_dbg.status.code(), Some(0));
    let dbg_val: Value = serde_json::from_slice(&ctx_dbg.stdout).unwrap();
    assert_eq!(dbg_val["execution"]["sy"]["uname"], "DBG_USR");

    let unit_file = dir.join("ltcl_cli_m.clas.testclasses.abap");
    fs::write(
        &unit_file,
        concat!(
            "CLASS ltcl_cli_m DEFINITION FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.\n",
            "  PRIVATE SECTION.\n",
            "    METHODS test_one FOR TESTING.\n",
            "    METHODS test_two FOR TESTING.\n",
            "ENDCLASS.\n",
            "CLASS ltcl_cli_m IMPLEMENTATION.\n",
            "  METHOD test_one.\n",
            "    cl_abap_unit_assert=>assert_equals( act = sy-uname exp = 'TUSER' ).\n",
            "  ENDMETHOD.\n",
            "  METHOD test_two.\n",
            "    cl_abap_unit_assert=>assert_equals( act = 1 exp = 2 ).\n",
            "  ENDMETHOD.\n",
            "ENDCLASS.\n",
        ),
    )
    .unwrap();
    let unit_out = bin()
        .args([
            "test",
            unit_file.to_str().unwrap(),
            "--method",
            "one",
            "--user",
            "TUSER",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(unit_out.status.code(), Some(0));
    let uval: Value = serde_json::from_slice(&unit_out.stdout).unwrap();
    assert_eq!(uval["total"], 1);
    assert_eq!(uval["passed"], 1);

    // 6. `completions` for all 4 shells
    for (shell, marker) in [
        ("bash", "_abap_cloud_completions"),
        ("zsh", "#compdef abap-cloud"),
        ("fish", "complete -c abap-cloud"),
        ("powershell", "Register-ArgumentCompleter"),
    ] {
        let comp = bin().args(["completions", shell]).output().unwrap();
        assert_eq!(comp.status.code(), Some(0));
        let script = String::from_utf8_lossy(&comp.stdout);
        assert!(script.contains(marker), "shell {shell} missing {marker}");
        assert!(script.contains("odata"), "shell {shell} missing odata");
        assert!(script.contains("srvb"), "shell {shell} missing srvb");
    }

    let _ = fs::remove_dir_all(&dir);
}
