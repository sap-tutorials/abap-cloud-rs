//! Pure-Rust SAP ADT HTTP/XML emulator for `SAPSE.adt-vscode`,
//! backed directly by `abap-cloud-hir` and `abap-cloud-vm`.
//!
//! Mounts `/sap/bc/adt/...` and `/sap/public/bc/icf/logoff` onto any Axum `Router`.

pub mod handlers;
pub mod starter;
pub mod store;
pub mod xml;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post};

pub use handlers::AdtState;
pub use store::{AdtObject, AdtObjectType, AdtSession, IncludeKind, SessionStore};

/// Maximum HTTP request body size accepted by ADT endpoints (512 KiB).
pub const MAX_ADT_BODY_BYTES: usize = 512 * 1024;

/// Build an Axum `Router` implementing the SAP ADT HTTP/XML protocol for `SAPSE.adt-vscode`.
///
/// Can be served standalone or merged directly into `abap-cloud-mcp`'s Axum router.
pub fn build_adt_router(state: AdtState) -> Router {
    Router::new()
        // 1. Browser reentrance-ticket logon, sessions, systeminfo, logoff & discovery
        .route(
            "/sap/bc/adt/core/http/reentranceticket",
            get(handlers::reentranceticket_handler),
        )
        .route(
            "/sap/bc/adt/core/http/sessions",
            get(handlers::sessions_get_handler),
        )
        .route(
            "/sap/bc/adt/core/http/sessions/{id}",
            delete(handlers::sessions_delete_handler),
        )
        .route(
            "/sap/bc/adt/core/http/systeminformation",
            get(handlers::systeminformation_handler),
        )
        .route("/sap/public/bc/icf/logoff", get(handlers::logoff_handler))
        .route(
            "/sap/bc/adt/core/discovery",
            get(handlers::discovery_handler),
        )
        .route("/sap/bc/adt/discovery", get(handlers::discovery_handler))
        .route(
            "/sap/bc/adt/compatibility/graph",
            get(handlers::compatibility_graph_handler),
        )
        // 2. Repository tree, packages, quicksearch & local transport checks
        .route(
            "/sap/bc/adt/repository/nodestructure",
            post(handlers::nodestructure_handler),
        )
        .route(
            "/sap/bc/adt/packages/{name}",
            get(handlers::package_get_handler),
        )
        .route(
            "/sap/bc/adt/repository/informationsystem/search",
            get(handlers::quicksearch_handler),
        )
        .route(
            "/sap/bc/adt/cts/transportchecks",
            post(handlers::transportchecks_handler),
        )
        // 3. ABAP Classes (CLAS) + includes + F9 ClassRun
        .route("/sap/bc/adt/oo/classes", post(handlers::clas_create))
        .route(
            "/sap/bc/adt/oo/classes/{name}",
            get(handlers::clas_get)
                .post(handlers::clas_post)
                .delete(handlers::clas_delete),
        )
        .route(
            "/sap/bc/adt/oo/classes/{name}/source/main",
            get(handlers::clas_get_main).put(handlers::clas_put_main),
        )
        .route(
            "/sap/bc/adt/oo/classes/{name}/includes/{inc}",
            get(handlers::clas_get_include).put(handlers::clas_put_include),
        )
        .route(
            "/sap/bc/adt/oo/classrun/{name}",
            post(handlers::classrun_handler),
        )
        // 4. ABAP Interfaces (INTF)
        .route("/sap/bc/adt/oo/interfaces", post(handlers::intf_create))
        .route(
            "/sap/bc/adt/oo/interfaces/{name}",
            get(handlers::intf_get)
                .post(handlers::intf_post)
                .delete(handlers::intf_delete),
        )
        .route(
            "/sap/bc/adt/oo/interfaces/{name}/source/main",
            get(handlers::intf_get_main).put(handlers::intf_put_main),
        )
        // 5. CDS Data Definitions (DDLS)
        .route("/sap/bc/adt/ddic/ddl/sources", post(handlers::ddls_create))
        .route(
            "/sap/bc/adt/ddic/ddl/sources/{name}",
            get(handlers::ddls_get)
                .post(handlers::ddls_post)
                .delete(handlers::ddls_delete),
        )
        .route(
            "/sap/bc/adt/ddic/ddl/sources/{name}/source/main",
            get(handlers::ddls_get_main).put(handlers::ddls_put_main),
        )
        // 6. RAP Behavior Definitions (BDEF)
        .route(
            "/sap/bc/adt/bo/behaviordefinitions",
            post(handlers::bdef_create),
        )
        .route(
            "/sap/bc/adt/bo/behaviordefinitions/{name}",
            get(handlers::bdef_get)
                .post(handlers::bdef_post)
                .delete(handlers::bdef_delete),
        )
        .route(
            "/sap/bc/adt/bo/behaviordefinitions/{name}/source/main",
            get(handlers::bdef_get_main).put(handlers::bdef_put_main),
        )
        // 7. CDS Service Definitions (SRVD)
        .route("/sap/bc/adt/ddic/srvd/sources", post(handlers::srvd_create))
        .route(
            "/sap/bc/adt/ddic/srvd/sources/{name}",
            get(handlers::srvd_get)
                .post(handlers::srvd_post)
                .delete(handlers::srvd_delete),
        )
        .route(
            "/sap/bc/adt/ddic/srvd/sources/{name}/source/main",
            get(handlers::srvd_get_main).put(handlers::srvd_put_main),
        )
        // 8. CDS Metadata Extensions (DDLX)
        .route("/sap/bc/adt/ddic/ddlx/sources", post(handlers::ddlx_create))
        .route(
            "/sap/bc/adt/ddic/ddlx/sources/{name}",
            get(handlers::ddlx_get)
                .post(handlers::ddlx_post)
                .delete(handlers::ddlx_delete),
        )
        .route(
            "/sap/bc/adt/ddic/ddlx/sources/{name}/source/main",
            get(handlers::ddlx_get_main).put(handlers::ddlx_put_main),
        )
        // 9. CDS Access Controls (DCLS)
        .route("/sap/bc/adt/acm/dcl/sources", post(handlers::dcls_create))
        .route(
            "/sap/bc/adt/acm/dcl/sources/{name}",
            get(handlers::dcls_get)
                .post(handlers::dcls_post)
                .delete(handlers::dcls_delete),
        )
        .route(
            "/sap/bc/adt/acm/dcl/sources/{name}/source/main",
            get(handlers::dcls_get_main).put(handlers::dcls_put_main),
        )
        // 10. Read-only /DMO/* DDIC tables
        .route(
            "/sap/bc/adt/ddic/tables/{name}",
            get(handlers::ddic_table_get),
        )
        .route(
            "/sap/bc/adt/ddic/tables/{name}/source/main",
            get(handlers::ddic_table_get_main),
        )
        // 11. Checkruns, Activation, ABAP Unit, Pretty Printer & Data Preview
        .route("/sap/bc/adt/checkruns", post(handlers::checkruns_handler))
        .route("/sap/bc/adt/activation", post(handlers::activation_handler))
        .route(
            "/sap/bc/adt/activation/inactiveobjects",
            get(handlers::inactive_objects_handler),
        )
        .route(
            "/sap/bc/adt/abapunit/testruns",
            post(handlers::abapunit_handler),
        )
        .route(
            "/sap/bc/adt/abapsource/prettyprinter/format",
            post(handlers::prettyprinter_handler),
        )
        .route(
            "/sap/bc/adt/datapreview/freestyle",
            post(handlers::datapreview_freestyle_handler),
        )
        .layer(DefaultBodyLimit::max(MAX_ADT_BODY_BYTES))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode, header};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;

    fn test_app() -> Router {
        build_adt_router(AdtState::new(SessionStore::ephemeral(), 4))
    }

    async fn read_body(resp: axum::response::Response) -> String {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn reentranceticket_allows_loopback_and_blocks_open_redirect() {
        let app = test_app();

        // Evil external redirect must be blocked!
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/core/http/reentranceticket?redirect-url=https%3A%2F%2Fevil.example%2Fphish")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        // Valid adt-ls loopback redirect succeeds with 302 + reentrance-ticket
        let ok = app
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/core/http/reentranceticket?redirect-url=http%3A%2F%2Flocalhost%3A54321%2Fadt%2Fredirect")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::FOUND);
        let loc = ok
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(loc.starts_with("http://localhost:54321/adt/redirect?reentrance-ticket=PLG_RT_"));
    }

    #[tokio::test]
    async fn full_adt_lifecycle_logon_browse_edit_check_activate_classrun_and_aunit() {
        let app = test_app();

        // 1. Exchange reentrance ticket for session cookie
        let sess_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/core/http/sessions")
                    .header("mysapsso2", "PLG_RT_TEST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sess_resp.status(), StatusCode::OK);
        let cookie = sess_resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .find_map(|v| {
                let s = v.to_str().ok()?;
                s.starts_with("SAP_SESSIONID")
                    .then(|| s.split(';').next().unwrap().to_owned())
            })
            .expect("expected SAP_SESSIONID cookie");
        let sess_xml = read_body(sess_resp).await;
        assert!(sess_xml.contains("http://www.sap.com/adt/categories/core/http/sessions/logoff"));

        // 2. Browse packages & objects
        let tree_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/repository/nodestructure?parent_name=ZPLAYGROUND&parent_type=DEVC%2FK")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tree_resp.status(), StatusCode::OK);
        let tree_xml = read_body(tree_resp).await;
        assert!(tree_xml.contains("ZCL_DEMO_HELLO"));
        assert!(tree_xml.contains("ZI_DEMO_FLIGHT"));

        // 3. Run starter class via F9 ClassRun (UPPERCASE path!)
        let run_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/oo/classrun/ZCL_DEMO_HELLO")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        let run_out = read_body(run_resp).await;
        assert!(
            run_out.contains("Hello, ABAP Cloud Developer!"),
            "unexpected classrun output: {run_out}"
        );
        assert!(
            run_out.contains("Found 5 sample flights from /DMO/FLIGHT"),
            "expected /DMO/FLIGHT query rows: {run_out}"
        );

        // 4. Run ABAP Unit tests on ZCL_DEMO_HELLO
        let aunit_body = r#"<aunit:runConfiguration xmlns:aunit="http://www.sap.com/adt/aunit" xmlns:adtcore="http://www.sap.com/adt/core"><adtcore:objectSets><objectSet kind="inclusive"><adtcore:objectReferences><adtcore:objectReference adtcore:uri="/sap/bc/adt/oo/classes/zcl_demo_hello"/></adtcore:objectReferences></objectSet></adtcore:objectSets></aunit:runConfiguration>"#;
        let aunit_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/abapunit/testruns")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(aunit_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(aunit_resp.status(), StatusCode::OK);
        let aunit_xml = read_body(aunit_resp).await;
        assert!(
            aunit_xml.contains("LTCL_DEMO_HELLO"),
            "aunit xml: {aunit_xml}"
        );
        assert!(aunit_xml.contains("TEST_GREET"), "aunit xml: {aunit_xml}");
        assert!(
            !aunit_xml.contains("failedAssertion"),
            "expected passing unit test: {aunit_xml}"
        );

        // 5. LOCK -> PUT invalid classic WRITE -> Checkrun catches CLOUD_NO_WRITE!
        let lock_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/oo/classes/zcl_demo_hello?_action=LOCK&accessMode=MODIFY")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lock_resp.status(), StatusCode::OK);
        let lock_xml = read_body(lock_resp).await;
        let lock_handle = xml::extract_xml_tag_text(&lock_xml, "LOCK_HANDLE").unwrap();

        let bad_src = "CLASS zcl_demo_hello DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\nCLASS zcl_demo_hello IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    WRITE 'classic R/3 forbidden'.\n  ENDMETHOD.\nENDCLASS.\n";
        let put_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!(
                        "/sap/bc/adt/oo/classes/zcl_demo_hello/source/main?lockHandle={lock_handle}"
                    ))
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(bad_src))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_resp.status(), StatusCode::OK);

        let chk_body = r#"<chkrun:checkObjectList xmlns:chkrun="http://www.sap.com/adt/checkrun" xmlns:adtcore="http://www.sap.com/adt/core"><chkrun:checkObject adtcore:uri="/sap/bc/adt/oo/classes/zcl_demo_hello" chkrun:version="inactive"/></chkrun:checkObjectList>"#;
        let chk_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/checkruns")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(chk_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(chk_resp.status(), StatusCode::OK);
        let chk_xml = read_body(chk_resp).await;
        assert!(
            chk_xml.contains("CLOUD_NO_WRITE"),
            "expected gatekeeper diagnostic: {chk_xml}"
        );

        // 6. Namespace safeguard: creating CL_SAP_STANDARD must fail with 400
        let ns_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/oo/classes")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(r#"<class:abapClass adtcore:name="CL_SAP_STANDARD" adtcore:description="Forbidden"/>"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ns_resp.status(), StatusCode::BAD_REQUEST);

        // 7. Data Preview on CDS View Entity ZI_DEMO_FLIGHT
        let dp_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/datapreview/freestyle?rowNumber=5")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from("SELECT * FROM zi_demo_flight"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dp_resp.status(), StatusCode::OK);
        let dp_xml = read_body(dp_resp).await;
        assert!(
            dp_xml.contains("CARRIERNAME"),
            "expected CDS column in datapreview: {dp_xml}"
        );
        assert!(
            dp_xml.contains("<dataPreview:totalRows>5</dataPreview:totalRows>"),
            "dp_xml: {dp_xml}"
        );
    }
}
