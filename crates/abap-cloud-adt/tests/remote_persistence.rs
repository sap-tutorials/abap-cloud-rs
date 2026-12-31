//! End-to-end integration tests for per-user persistent ABAP Cloud ADT workspaces via CAP.
//!
//! Spins up an in-process Axum mock CAP server on an ephemeral loopback port and exercises
//! the full ADT HTTP/XML wire protocol (`build_adt_router` + `SessionStore::remote`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abap_cloud_adt::hmac::{
    HEADER_AUTH_SIG, HEADER_AUTH_TS, HEADER_USER_ID, HEADER_USER_SIG, HEADER_USER_TS,
    now_unix_secs, sign_service_request, sign_user_header, verify_service_request,
};
use abap_cloud_adt::{
    AdtState, RemoteCapConfig, RemoteWorkspaceFile, SessionStore, build_adt_router,
};
use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::json;
use tower::ServiceExt;

const TEST_API_KEY: &str = "test-shared-hmac-secret-3664";

#[derive(Debug, Clone)]
struct StoredWorkspace {
    revision: i64,
    files: Vec<RemoteWorkspaceFile>,
    last_client: String,
}

#[derive(Default)]
struct MockCapData {
    workspaces: HashMap<String, StoredWorkspace>,
    get_count: usize,
    put_count: usize,
    force_get_status: Option<u16>,
    force_put_status: Option<u16>,
    /// Number of upcoming PUT calls that will fail with `503` before succeeding.
    fail_next_puts_503: usize,
    debounce_ms_override: Option<u64>,
}

#[derive(Clone)]
struct MockCapState {
    api_key: String,
    data: Arc<Mutex<MockCapData>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CapPutBody {
    files: Vec<RemoteWorkspaceFile>,
    expected_revision: Option<i64>,
    client: String,
}

async fn mock_cap_get(
    State(st): State<MockCapState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/internal/abap-workspace/{user_id}");
    if !verify_service_request(&st.api_key, "GET", &path, &headers, b"") {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_hmac" })),
        )
            .into_response();
    }
    let mut data = st.data.lock().unwrap();
    data.get_count += 1;
    if let Some(forced) = data.force_get_status {
        let code = StatusCode::from_u16(forced).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
        return (code, Json(json!({ "error": "forced_get_error" }))).into_response();
    }
    let limits = data
        .debounce_ms_override
        .map(|ms| json!({ "debounceMs": ms }));
    if let Some(ws) = data.workspaces.get(&user_id) {
        (
            StatusCode::OK,
            Json(json!({
                "enabled": true,
                "exists": true,
                "revision": ws.revision,
                "files": ws.files,
                "limits": limits,
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::OK,
            Json(json!({
                "enabled": true,
                "exists": false,
                "revision": 0,
                "files": [],
                "limits": limits,
            })),
        )
            .into_response()
    }
}

async fn mock_cap_put(
    State(st): State<MockCapState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/internal/abap-workspace/{user_id}");
    if !verify_service_request(&st.api_key, "PUT", &path, &headers, &body) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_hmac" })),
        )
            .into_response();
    }

    let req: CapPutBody = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("bad json: {e}") })),
            )
                .into_response();
        }
    };

    let mut data = st.data.lock().unwrap();
    data.put_count += 1;

    if data.fail_next_puts_503 > 0 {
        data.fail_next_puts_503 -= 1;
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "transient_503" })),
        )
            .into_response();
    }

    if let Some(forced) = data.force_put_status {
        let code = StatusCode::from_u16(forced).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
        return (code, Json(json!({ "error": "forced_error" }))).into_response();
    }

    let current_rev = data.workspaces.get(&user_id).map_or(0, |ws| ws.revision);
    if let Some(exp) = req.expected_revision
        && exp != current_rev
    {
        let last_client = data
            .workspaces
            .get(&user_id)
            .map_or_else(|| "web".to_owned(), |ws| ws.last_client.clone());
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "revision_conflict",
                "currentRevision": current_rev,
                "lastClient": last_client,
            })),
        )
            .into_response();
    }

    let next_rev = current_rev + 1;
    data.workspaces.insert(
        user_id,
        StoredWorkspace {
            revision: next_rev,
            files: req.files,
            last_client: req.client,
        },
    );

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "revision": next_rev,
        })),
    )
        .into_response()
}

async fn spawn_mock_cap() -> (String, Arc<Mutex<MockCapData>>) {
    let data = Arc::new(Mutex::new(MockCapData::default()));
    let st = MockCapState {
        api_key: TEST_API_KEY.to_owned(),
        data: Arc::clone(&data),
    };
    let app = Router::new()
        .route(
            "/internal/abap-workspace/{user_id}",
            get(mock_cap_get).put(mock_cap_put),
        )
        .with_state(st);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), data)
}

async fn read_body(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn extract_cookie(resp: &axum::response::Response) -> String {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            let s = v.to_str().ok()?;
            s.starts_with("SAP_SESSIONID")
                .then(|| s.split(';').next().unwrap().to_owned())
        })
        .expect("expected SAP_SESSIONID Set-Cookie header")
}

fn extract_sid_from_cookie(cookie: &str) -> String {
    cookie.split_once('=').unwrap().1.to_owned()
}

async fn signed_logon(app: &Router, user_id: &str) -> String {
    let ts = now_unix_secs();
    let sig = sign_user_header(TEST_API_KEY, user_id, ts);
    let ticket_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/core/http/reentranceticket")
                .header(HEADER_USER_ID, user_id)
                .header(HEADER_USER_TS, ts.to_string())
                .header(HEADER_USER_SIG, sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ticket_resp.status(), StatusCode::OK);
    let ticket = read_body(ticket_resp).await;
    assert!(ticket.starts_with("PLG_RT_"));

    let sess_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/core/http/sessions")
                .header("mysapsso2", ticket)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sess_resp.status(), StatusCode::OK);
    extract_cookie(&sess_resp)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn day1_create_edit_activate_and_day2_hydrate_restores_active_inactive_and_includes() {
    let (base_url, cap_data) = spawn_mock_cap().await;
    let cfg = RemoteCapConfig {
        base_url,
        api_key: TEST_API_KEY.to_owned(),
        debounce_ms: 80,
        max_sessions_per_user: 2,
    };
    let state = AdtState::new(SessionStore::remote(cfg), 4);
    let app = build_adt_router(state.clone());
    let uid = "550e8400-e29b-41d4-a716-446655440000";

    // --- Day 1: Authenticated logon ---
    let cookie1 = signed_logon(&app, uid).await;
    assert_eq!(cap_data.lock().unwrap().get_count, 1);

    // 1. Create a brand-new class ZCL_PERSIST_TEST
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/oo/classes")
                .header(header::COOKIE, &cookie1)
                .body(Body::from(
                    r#"<class:abapClass adtcore:name="ZCL_PERSIST_TEST" adtcore:description="Persistent Class"/>"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    // 2. Write main source + locals_def + locals_imp + testclasses includes and ACTIVATE
    let active_main_src = "CLASS zcl_persist_test DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\nCLASS zcl_persist_test IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    out->write( `Active V1` ).\n  ENDMETHOD.\nENDCLASS.\n";
    let locals_def_src = "CLASS lcl_helper DEFINITION FINAL.\n  PUBLIC SECTION.\n    CLASS-METHODS val RETURNING VALUE(rv) TYPE i.\nENDCLASS.\n";
    let locals_imp_src =
        "CLASS lcl_helper IMPLEMENTATION.\n  METHOD val.\n    rv = 42.\n  ENDMETHOD.\nENDCLASS.\n";
    let active_test_src = "CLASS ltcl_persist DEFINITION FINAL FOR TESTING DURATION SHORT RISK LEVEL HARMLESS.\n  PRIVATE SECTION.\n    METHODS t1 FOR TESTING.\nENDCLASS.\nCLASS ltcl_persist IMPLEMENTATION.\n  METHOD t1.\n    cl_abap_unit_assert=>assert_equals( act = 1 exp = 1 ).\n  ENDMETHOD.\nENDCLASS.\n";

    for (uri, src) in [
        (
            "/sap/bc/adt/oo/classes/zcl_persist_test/source/main",
            active_main_src,
        ),
        (
            "/sap/bc/adt/oo/classes/zcl_persist_test/includes/definitions",
            locals_def_src,
        ),
        (
            "/sap/bc/adt/oo/classes/zcl_persist_test/includes/implementations",
            locals_imp_src,
        ),
        (
            "/sap/bc/adt/oo/classes/zcl_persist_test/includes/testclasses",
            active_test_src,
        ),
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(uri)
                    .header(header::COOKIE, &cookie1)
                    .body(Body::from(src))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Activate -> immediate flush to CAP!
    let act_body = r#"<adtcore:objectReferences xmlns:adtcore="http://www.sap.com/adt/core"><adtcore:objectReference adtcore:uri="/sap/bc/adt/oo/classes/zcl_persist_test"/></adtcore:objectReferences>"#;
    let act_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/activation")
                .header(header::COOKIE, &cookie1)
                .body(Body::from(act_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(act_resp.status(), StatusCode::OK);
    assert!(cap_data.lock().unwrap().put_count >= 1);
    assert!(cap_data.lock().unwrap().workspaces.contains_key(uid));

    // Re-activating without changes should skip network PUT (SHA-256 deduplication)
    let puts_before_noop = cap_data.lock().unwrap().put_count;
    let act_noop = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/activation")
                .header(header::COOKIE, &cookie1)
                .body(Body::from(act_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(act_noop.status(), StatusCode::OK);
    assert_eq!(cap_data.lock().unwrap().put_count, puts_before_noop);

    // 3. Make an INACTIVE edit to ZCL_PERSIST_TEST main and testclasses, then log off (immediate flush)
    let inactive_main_src = "CLASS zcl_persist_test DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\nCLASS zcl_persist_test IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    out->write( `Draft V2 Inactive` ).\n  ENDMETHOD.\nENDCLASS.\n";
    let inactive_test_src = "CLASS ltcl_persist DEFINITION FINAL FOR TESTING DURATION SHORT RISK LEVEL HARMLESS.\n  PRIVATE SECTION.\n    METHODS t1 FOR TESTING.\nENDCLASS.\nCLASS ltcl_persist IMPLEMENTATION.\n  METHOD t1.\n    cl_abap_unit_assert=>assert_equals( act = 2 exp = 2 ).\n  ENDMETHOD.\nENDCLASS.\n";

    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/sap/bc/adt/oo/classes/zcl_persist_test/source/main")
                .header(header::COOKIE, &cookie1)
                .body(Body::from(inactive_main_src))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    let r2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/sap/bc/adt/oo/classes/zcl_persist_test/includes/testclasses")
                .header(header::COOKIE, &cookie1)
                .body(Body::from(inactive_test_src))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    let logoff_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/public/bc/icf/logoff")
                .header(header::COOKIE, &cookie1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logoff_resp.status(), StatusCode::OK);
    assert_eq!(state.store.session_count_for_user(uid), 0);

    // --- Day 2: Fresh logon hydrates exact objects, includes, and active vs inactive buffers ---
    let cookie2 = signed_logon(&app, uid).await;
    assert_eq!(cap_data.lock().unwrap().get_count, 2);

    // Working (inactive) main source
    let working_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/oo/classes/zcl_persist_test/source/main?version=workingArea")
                .header(header::COOKIE, &cookie2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(working_resp.status(), StatusCode::OK);
    assert_eq!(read_body(working_resp).await, inactive_main_src);

    // Active main source preserved separately!
    let active_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/oo/classes/zcl_persist_test/source/main?version=active")
                .header(header::COOKIE, &cookie2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(active_resp.status(), StatusCode::OK);
    assert_eq!(read_body(active_resp).await, active_main_src);

    // Class includes (locals_def, locals_imp, active & inactive testclasses) all restored!
    let ldef_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/oo/classes/zcl_persist_test/includes/definitions")
                .header(header::COOKIE, &cookie2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_body(ldef_resp).await, locals_def_src);

    let limp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/oo/classes/zcl_persist_test/includes/implementations")
                .header(header::COOKIE, &cookie2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_body(limp_resp).await, locals_imp_src);

    let test_working = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/oo/classes/zcl_persist_test/includes/testclasses?version=workingArea")
                .header(header::COOKIE, &cookie2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_body(test_working).await, inactive_test_src);

    let test_active = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/oo/classes/zcl_persist_test/includes/testclasses?version=active")
                .header(header::COOKIE, &cookie2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_body(test_active).await, active_test_src);

    // Inactive objects endpoint lists ZCL_PERSIST_TEST
    let inact_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/activation/inactiveobjects")
                .header(header::COOKIE, &cookie2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(read_body(inact_resp).await.contains("ZCL_PERSIST_TEST"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_user_session_cap_flushes_oldest_session_before_hydrating_new_one() {
    let (base_url, cap_data) = spawn_mock_cap().await;
    let cfg = RemoteCapConfig {
        base_url,
        api_key: TEST_API_KEY.to_owned(),
        debounce_ms: 10_000, // Long debounce so flush MUST come from cap eviction
        max_sessions_per_user: 2,
    };
    let state = AdtState::new(SessionStore::remote(cfg), 4);
    let app = build_adt_router(state.clone());
    let uid = "11111111-2222-3333-4444-555555555555";

    // Session 1: create ZCL_FROM_S1 (unsaved/dirty, debounce not fired)
    let cookie1 = signed_logon(&app, uid).await;
    let c_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/oo/classes")
                .header(header::COOKIE, &cookie1)
                .body(Body::from(
                    r#"<class:abapClass adtcore:name="ZCL_FROM_S1" adtcore:description="From S1"/>"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(c_resp.status(), StatusCode::CREATED);
    assert_eq!(cap_data.lock().unwrap().put_count, 0);

    tokio::time::sleep(Duration::from_millis(15)).await;

    // Session 2: user now has 2 sessions (at cap)
    let _cookie2 = signed_logon(&app, uid).await;
    assert_eq!(state.store.session_count_for_user(uid), 2);

    tokio::time::sleep(Duration::from_millis(15)).await;

    // Session 3: exceeds cap (2) -> evicts & flushes oldest (Session 1) BEFORE hydrating Session 3!
    let cookie3 = signed_logon(&app, uid).await;
    assert_eq!(state.store.session_count_for_user(uid), 2);
    assert_eq!(cap_data.lock().unwrap().put_count, 1);

    // Session 3 MUST see ZCL_FROM_S1 hydrated from CAP!
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/oo/classes/zcl_from_s1/source/main")
                .header(header::COOKIE, &cookie3)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert!(read_body(get_resp).await.contains("ZCL_FROM_S1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evict_user_drops_dirty_session_without_overwriting_cap_and_rejects_bad_hmac() {
    let (base_url, cap_data) = spawn_mock_cap().await;
    let cfg = RemoteCapConfig {
        base_url,
        api_key: TEST_API_KEY.to_owned(),
        debounce_ms: 150,
        max_sessions_per_user: 2,
    };
    let state = AdtState::new(SessionStore::remote(cfg), 4);
    let app = build_adt_router(state.clone());
    let uid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    // Pre-seed CAP with newer web-playground revision 5
    cap_data.lock().unwrap().workspaces.insert(
        uid.to_owned(),
        StoredWorkspace {
            revision: 5,
            files: vec![RemoteWorkspaceFile {
                name: "zcl_web_edit.clas.abap".to_owned(),
                content: "CLASS zcl_web_edit DEFINITION PUBLIC FINAL CREATE PUBLIC.\nENDCLASS.\nCLASS zcl_web_edit IMPLEMENTATION.\nENDCLASS.\n".to_owned(),
                active_content: None,
                inactive: None,
            }],
            last_client: "web".to_owned(),
        },
    );

    // Log on & make a stale local edit in VS Code
    let cookie = signed_logon(&app, uid).await;
    let put_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/sap/bc/adt/oo/classes/zcl_web_edit/source/main")
                .header(header::COOKIE, &cookie)
                .body(Body::from("CLASS zcl_web_edit DEFINITION PUBLIC FINAL CREATE PUBLIC.\n* stale vscode edit\nENDCLASS.\nCLASS zcl_web_edit IMPLEMENTATION.\nENDCLASS.\n"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);
    assert_eq!(state.store.session_count_for_user(uid), 1);

    let evict_body = format!(r#"{{"userId":"{uid}"}}"#);

    // 1. Invalid HMAC on /internal/adt/evict-user -> 401
    let bad_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/adt/evict-user")
                .header(HEADER_AUTH_TS, now_unix_secs().to_string())
                .header(
                    HEADER_AUTH_SIG,
                    "0000000000000000000000000000000000000000000000000000000000000000",
                )
                .body(Body::from(evict_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(state.store.session_count_for_user(uid), 1);

    // 2. Missing HMAC headers -> 401
    let missing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/adt/evict-user")
                .body(Body::from(evict_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Valid HMAC -> 200 { "evicted": 1 } and NEVER flushes stale VS Code edit back to CAP!
    let ts = now_unix_secs();
    let sig = sign_service_request(
        TEST_API_KEY,
        "POST",
        "/internal/adt/evict-user",
        ts,
        evict_body.as_bytes(),
    );
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/adt/evict-user")
                .header(HEADER_AUTH_TS, ts.to_string())
                .header(HEADER_AUTH_SIG, sig)
                .body(Body::from(evict_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_json: serde_json::Value = serde_json::from_str(&read_body(ok_resp).await).unwrap();
    assert_eq!(ok_json["evicted"], 1);
    assert_eq!(state.store.session_count_for_user(uid), 0);

    // Wait past debounce window to ensure the pending debounced task does NOT flush after eviction!
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(cap_data.lock().unwrap().put_count, 0);
    assert_eq!(cap_data.lock().unwrap().workspaces[uid].revision, 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anonymous_and_invalid_user_sig_stay_ephemeral_and_ephemeral_evict_returns_401() {
    let (base_url, cap_data) = spawn_mock_cap().await;
    let cfg = RemoteCapConfig {
        base_url,
        api_key: TEST_API_KEY.to_owned(),
        debounce_ms: 50,
        max_sessions_per_user: 2,
    };
    let app = build_adt_router(AdtState::new(SessionStore::remote(cfg), 4));

    // 1. Anonymous logon (no X-Abap-User-* headers)
    let t_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/core/http/reentranceticket")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let ticket = read_body(t_resp).await;
    let s_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/core/http/sessions")
                .header("mysapsso2", ticket)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s_resp.status(), StatusCode::OK);
    let cookie = extract_cookie(&s_resp);
    let sid = extract_sid_from_cookie(&cookie);

    // Mutate + delete session -> zero calls to CAP!
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/oo/classes")
                .header(header::COOKIE, &cookie)
                .body(Body::from(
                    r#"<class:abapClass adtcore:name="ZCL_ANON_ONLY" adtcore:description="Anon"/>"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/sap/bc/adt/core/http/sessions/{sid}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(cap_data.lock().unwrap().get_count, 0);
    assert_eq!(cap_data.lock().unwrap().put_count, 0);

    // 2. Forged X-Abap-User-* signature falls back to anonymous ephemeral (zero calls to CAP)
    let forged_t = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/core/http/reentranceticket")
                .header(HEADER_USER_ID, "550e8400-e29b-41d4-a716-446655440099")
                .header(HEADER_USER_TS, now_unix_secs().to_string())
                .header(HEADER_USER_SIG, "deadbeef")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let ticket2 = read_body(forged_t).await;
    let s2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/bc/adt/core/http/sessions")
                .header("mysapsso2", ticket2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s2.status(), StatusCode::OK);
    assert_eq!(cap_data.lock().unwrap().get_count, 0);

    // 3. Unconfigured (ephemeral) router always returns 401 on /internal/adt/evict-user
    let ephem_app = build_adt_router(AdtState::new(SessionStore::ephemeral(), 4));
    let evict_unconf = ephem_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/internal/adt/evict-user")
                .body(Body::from(r#"{"userId":"u1"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(evict_unconf.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn debounced_flush_coalesces_edits_and_upstream_errors_fail_open() {
    let (base_url, cap_data) = spawn_mock_cap().await;
    let cfg = RemoteCapConfig {
        base_url,
        api_key: TEST_API_KEY.to_owned(),
        debounce_ms: 120,
        max_sessions_per_user: 2,
    };
    let state = AdtState::new(SessionStore::remote(cfg), 4);
    let app = build_adt_router(state.clone());
    let uid = "99999999-8888-7777-6666-555555555555";

    let cookie = signed_logon(&app, uid).await;

    // Rapid burst of 3 PUT edits -> debounced flush coalesces into a single PUT!
    for i in 1..=3 {
        let src = format!(
            "CLASS zcl_demo_hello DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\n    CLASS-METHODS greet IMPORTING iv_name TYPE string RETURNING VALUE(rv_result) TYPE string.\nENDCLASS.\nCLASS zcl_demo_hello IMPLEMENTATION.\n  METHOD greet.\n    rv_result = |Hello, {{ iv_name }}!|.\n  ENDMETHOD.\n  METHOD if_oo_adt_classrun~main.\n    out->write( `Burst {i}` ).\n  ENDMETHOD.\nENDCLASS.\n"
        );
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/oo/classes/zcl_demo_hello/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(src))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    tokio::time::sleep(Duration::from_millis(260)).await;
    {
        let data = cap_data.lock().unwrap();
        assert_eq!(data.put_count, 1);
        let saved = &data.workspaces[uid];
        assert!(
            saved
                .files
                .iter()
                .any(|f| f.name == "zcl_demo_hello.clas.abap" && f.content.contains("Burst 3"))
        );
    }

    // Force CAP 503 -> activation still succeeds (fail-open, never crashes ADT request)
    cap_data.lock().unwrap().force_put_status = Some(503);
    let act_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/activation")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(act_resp.status(), StatusCode::OK);

    // Clear forced error and test idle-TTL eviction flushes dirty state
    cap_data.lock().unwrap().force_put_status = None;
    let puts_before_idle = cap_data.lock().unwrap().put_count;
    let evicted = state.store.evict_idle_sessions_now(Duration::ZERO).await;
    assert_eq!(evicted, 1);
    assert_eq!(cap_data.lock().unwrap().put_count, puts_before_idle + 1);

    // Verify typed RemoteFlushError::Conflict(currentRevision) on HTTP 409
    let backend = state.store.remote_backend().unwrap().clone();
    let current_rev = cap_data.lock().unwrap().workspaces[uid].revision;
    let conflict_err = tokio::task::spawn_blocking(move || {
        backend.put_workspace(uid, &[], Some(current_rev + 99))
    })
    .await
    .unwrap()
    .expect_err("expected 409 revision conflict");
    assert_eq!(
        conflict_err,
        abap_cloud_adt::RemoteFlushError::Conflict(current_rev)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_fetch_5xx_never_overwrites_remote_workspace_while_genuine_404_initializes() {
    let (base_url, cap_data) = spawn_mock_cap().await;
    let cfg = RemoteCapConfig {
        base_url,
        api_key: TEST_API_KEY.to_owned(),
        debounce_ms: 40,
        max_sessions_per_user: 2,
    };
    let state = AdtState::new(SessionStore::remote(cfg), 4);
    let app = build_adt_router(state.clone());

    // --- Part A: Pre-existing user workspace survives a transient GET 503 outage ---
    let uid_existing = "22222222-3333-4444-5555-666666666666";
    cap_data.lock().unwrap().workspaces.insert(
        uid_existing.to_owned(),
        StoredWorkspace {
            revision: 7,
            files: vec![RemoteWorkspaceFile {
                name: "zcl_precious.clas.abap".to_owned(),
                content: "CLASS zcl_precious DEFINITION PUBLIC FINAL CREATE PUBLIC.\nENDCLASS.\nCLASS zcl_precious IMPLEMENTATION.\nENDCLASS.\n".to_owned(),
                active_content: None,
                inactive: None,
            }],
            last_client: "web".to_owned(),
        },
    );
    cap_data.lock().unwrap().force_get_status = Some(503);

    // Logon still succeeds (fail-open with starter workspace)
    let cookie_degraded = signed_logon(&app, uid_existing).await;

    // Make an edit, activate, wait past debounce, and log off:
    // MUST NOT send any PUT to CAP (prevents overwriting revision 7 with rev 0 starter files!)
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/oo/classes")
                .header(header::COOKIE, &cookie_degraded)
                .body(Body::from(
                    r#"<class:abapClass adtcore:name="ZCL_DEGRADED_LOCAL" adtcore:description="Local only"/>"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/activation")
                .header(header::COOKIE, &cookie_degraded)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sap/public/bc/icf/logoff")
                .header(header::COOKIE, &cookie_degraded)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    {
        let data = cap_data.lock().unwrap();
        assert_eq!(
            data.put_count, 0,
            "degraded session must never PUT over CAP"
        );
        let saved = &data.workspaces[uid_existing];
        assert_eq!(saved.revision, 7);
        assert_eq!(saved.files[0].name, "zcl_precious.clas.abap");
    }

    // --- Part B: Genuine HTTP 404 initializes empty workspace at rev 0 and allows flushing ---
    let uid_fresh = "77777777-8888-9999-aaaa-bbbbbbbbbbbb";
    cap_data.lock().unwrap().force_get_status = Some(404);
    let cookie_404 = signed_logon(&app, uid_fresh).await;

    let c_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/oo/classes")
                .header(header::COOKIE, &cookie_404)
                .body(Body::from(
                    r#"<class:abapClass adtcore:name="ZCL_AFTER_404" adtcore:description="Fresh"/>"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(c_resp.status(), StatusCode::CREATED);

    let act_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/activation")
                .header(header::COOKIE, &cookie_404)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(act_resp.status(), StatusCode::OK);

    {
        let data = cap_data.lock().unwrap();
        assert_eq!(data.put_count, 1);
        let saved = &data.workspaces[uid_fresh];
        assert_eq!(saved.revision, 1);
        assert!(
            saved
                .files
                .iter()
                .any(|f| f.name == "zcl_after_404.clas.abap")
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_put_5xx_retries_up_to_two_times_and_409_does_not_retry_and_user_flows_to_sy_uname()
 {
    let (base_url, cap_data) = spawn_mock_cap().await;
    let cfg = RemoteCapConfig {
        base_url,
        api_key: TEST_API_KEY.to_owned(),
        debounce_ms: 5_000,
        max_sessions_per_user: 2,
    };
    let state = AdtState::new(SessionStore::remote(cfg), 4);
    let app = build_adt_router(state.clone());
    let uid = "dev_hana_user";

    let cookie = signed_logon(&app, uid).await;

    // Create a class printing `sy-uname` and verify authenticated remote `user_id` flows into F9 ClassRun!
    let c_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/oo/classes")
                .header(header::COOKIE, &cookie)
                .body(Body::from(
                    r#"<class:abapClass adtcore:name="ZCL_WHOAMI" adtcore:description="Whoami"/>"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(c_resp.status(), StatusCode::CREATED);

    let src = "CLASS zcl_whoami DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\nCLASS zcl_whoami IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    out->write( |REMOTE_USER={ sy-uname }| ).\n  ENDMETHOD.\nENDCLASS.\n";
    let put_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/sap/bc/adt/oo/classes/zcl_whoami/source/main")
                .header(header::COOKIE, &cookie)
                .body(Body::from(src))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);

    let run_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/oo/classrun/ZCL_WHOAMI")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(run_resp.status(), StatusCode::OK);
    assert!(
        read_body(run_resp)
            .await
            .contains("REMOTE_USER=dev_hana_user")
    );

    // Fail the first 2 PUT attempts with transient 503 -> 3rd attempt (retry #2) MUST succeed!
    cap_data.lock().unwrap().fail_next_puts_503 = 2;
    let act_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sap/bc/adt/activation")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(act_resp.status(), StatusCode::OK);
    {
        let data = cap_data.lock().unwrap();
        assert_eq!(
            data.put_count, 3,
            "expected 1 initial attempt + 2 retries = 3 PUTs"
        );
        assert!(data.workspaces.contains_key(uid));
        assert_eq!(data.workspaces[uid].revision, 1);
    }

    // 409 Conflict must NEVER retry (put_count increments by exactly 1) and must not panic
    let puts_before_409 = cap_data.lock().unwrap().put_count;
    let backend = state.store.remote_backend().unwrap().clone();
    let conflict = tokio::task::spawn_blocking(move || backend.put_workspace(uid, &[], Some(99)))
        .await
        .unwrap();
    assert_eq!(conflict, Err(abap_cloud_adt::RemoteFlushError::Conflict(1)));
    assert_eq!(
        cap_data.lock().unwrap().put_count,
        puts_before_409 + 1,
        "409 Conflict must not be retried"
    );
}
