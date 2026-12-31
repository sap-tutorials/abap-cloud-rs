//! Pure-Rust SAP ADT HTTP/XML emulator for `SAPSE.adt-vscode`,
//! backed directly by `abap-cloud-hir` and `abap-cloud-vm`.
//!
//! Mounts `/sap/bc/adt/...` and `/sap/public/bc/icf/logoff` onto any Axum `Router`.

pub mod handlers;
pub mod hmac;
pub mod remote;
pub mod starter;
pub mod store;
pub mod xml;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{any, delete, get, post};

pub use handlers::AdtState;
pub use remote::{
    DEFAULT_DEBOUNCE_MS, DEFAULT_MAX_SESSIONS_PER_USER, MAX_FLUSH_5XX_RETRIES, RemoteCapBackend,
    RemoteCapConfig, RemoteFetchError, RemoteFlushError, RemoteWorkspaceFetchResponse,
    RemoteWorkspaceFile, RemoteWorkspaceLimits,
};
pub use store::{
    AdtObject, AdtObjectType, AdtSession, IncludeKind, LockCheckError, SessionStore, load_from_dir,
};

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
            "/sap/public/bc/icf/virtualhost",
            get(handlers::virtualhost_handler),
        )
        .route("/sap/bc/adt/feeds", get(handlers::feeds_handler))
        .route(
            "/sap/bc/adt/core/discovery",
            get(handlers::discovery_handler),
        )
        .route("/sap/bc/adt/discovery", get(handlers::discovery_handler))
        .route(
            "/sap/bc/adt/compatibility/graph",
            get(handlers::compatibility_graph_handler),
        )
        // 2. Repository tree, packages, quicksearch, typestructure & local transport checks
        .route(
            "/sap/bc/adt/repository/nodestructure",
            post(handlers::nodestructure_handler),
        )
        .route(
            "/sap/bc/adt/repository/nodepath",
            post(handlers::nodepath_handler),
        )
        .route(
            "/sap/bc/adt/repository/typestructure",
            post(handlers::typestructure_handler),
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
        .route(
            "/sap/bc/adt/oo/validation/objectname",
            post(handlers::validation_objectname_handler),
        )
        .route(
            "/sap/bc/adt/ddic/ddl/validation",
            post(handlers::validation_objectname_handler),
        )
        .route(
            "/sap/bc/adt/bo/behaviordefinitions/validation",
            post(handlers::validation_objectname_handler),
        )
        .route(
            "/sap/bc/adt/ddic/srvd/validation",
            post(handlers::validation_objectname_handler),
        )
        .route(
            "/sap/bc/adt/ddic/srvd/sourcetypes",
            get(handlers::srvd_sourcetypes_handler),
        )
        .route(
            "/sap/bc/adt/ddic/ddlx/validation",
            post(handlers::validation_objectname_handler),
        )
        .route(
            "/sap/bc/adt/acm/dcl/validation",
            post(handlers::validation_objectname_handler),
        )
        .route(
            "/sap/bc/adt/ddic/tables/validation",
            post(handlers::validation_objectname_handler),
        )
        .route(
            "/sap/bc/adt/ddic/dataelements/validation",
            post(handlers::validation_objectname_handler),
        )
        .route(
            "/sap/bc/adt/ddic/domains/validation",
            post(handlers::validation_objectname_handler),
        )
        .route(
            "/sap/bc/adt/ddic/structures/validation",
            post(handlers::validation_objectname_handler),
        )
        .route(
            "/sap/bc/adt/messageclass/validation",
            post(handlers::validation_objectname_handler),
        )
        .route(
            "/sap/bc/adt/businessservices/bindings/validation",
            post(handlers::validation_objectname_handler),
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
            get(handlers::clas_get_main)
                .put(handlers::clas_put_main)
                .post(handlers::clas_post_main),
        )
        .route(
            "/sap/bc/adt/oo/classes/{name}/includes/{inc}",
            get(handlers::clas_get_include)
                .put(handlers::clas_put_include)
                .post(handlers::clas_post_include),
        )
        .route(
            "/sap/bc/adt/oo/classes/{name}/objectstructure",
            get(handlers::clas_objectstructure_handler),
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
            get(handlers::intf_get_main)
                .put(handlers::intf_put_main)
                .post(handlers::intf_post_main),
        )
        .route(
            "/sap/bc/adt/oo/interfaces/{name}/objectstructure",
            get(handlers::intf_objectstructure_handler),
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
            get(handlers::ddls_get_main)
                .put(handlers::ddls_put_main)
                .post(handlers::ddls_post_main),
        )
        .route(
            "/sap/bc/adt/ddic/ddl/sources/{name}/objectstructure",
            get(handlers::ddls_objectstructure_handler),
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
            get(handlers::bdef_get_main)
                .put(handlers::bdef_put_main)
                .post(handlers::bdef_post_main),
        )
        .route(
            "/sap/bc/adt/bo/behaviordefinitions/{name}/objectstructure",
            get(handlers::bdef_objectstructure_handler),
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
            get(handlers::srvd_get_main)
                .put(handlers::srvd_put_main)
                .post(handlers::srvd_post_main),
        )
        .route(
            "/sap/bc/adt/ddic/srvd/sources/{name}/objectstructure",
            get(handlers::srvd_objectstructure_handler),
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
            get(handlers::ddlx_get_main)
                .put(handlers::ddlx_put_main)
                .post(handlers::ddlx_post_main),
        )
        .route(
            "/sap/bc/adt/ddic/ddlx/sources/{name}/objectstructure",
            get(handlers::ddlx_objectstructure_handler),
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
            get(handlers::dcls_get_main)
                .put(handlers::dcls_put_main)
                .post(handlers::dcls_post_main),
        )
        .route(
            "/sap/bc/adt/acm/dcl/sources/{name}/objectstructure",
            get(handlers::dcls_objectstructure_handler),
        )
        // 10. DDIC Database Tables (TABL — full CRUD for Z*/Y* + read-only /DMO/* fallback)
        .route("/sap/bc/adt/ddic/tables", post(handlers::tabl_create))
        .route(
            "/sap/bc/adt/ddic/tables/{name}",
            get(handlers::ddic_table_get)
                .post(handlers::tabl_post)
                .delete(handlers::tabl_delete),
        )
        .route(
            "/sap/bc/adt/ddic/tables/{name}/source/main",
            get(handlers::ddic_table_get_main)
                .put(handlers::tabl_put_main)
                .post(handlers::ddic_table_post_main),
        )
        .route(
            "/sap/bc/adt/ddic/tables/{name}/objectstructure",
            get(handlers::tabl_objectstructure_handler),
        )
        // 10b. DDIC Data Elements (DTEL)
        .route("/sap/bc/adt/ddic/dataelements", post(handlers::dtel_create))
        .route(
            "/sap/bc/adt/ddic/dataelements/{name}",
            get(handlers::dtel_get)
                .post(handlers::dtel_post)
                .delete(handlers::dtel_delete),
        )
        .route(
            "/sap/bc/adt/ddic/dataelements/{name}/source/main",
            get(handlers::dtel_get_main)
                .put(handlers::dtel_put_main)
                .post(handlers::dtel_post_main),
        )
        .route(
            "/sap/bc/adt/ddic/dataelements/{name}/objectstructure",
            get(handlers::dtel_objectstructure_handler),
        )
        // 10c. DDIC Domains (DOMA)
        .route("/sap/bc/adt/ddic/domains", post(handlers::doma_create))
        .route(
            "/sap/bc/adt/ddic/domains/{name}",
            get(handlers::doma_get)
                .post(handlers::doma_post)
                .delete(handlers::doma_delete),
        )
        .route(
            "/sap/bc/adt/ddic/domains/{name}/source/main",
            get(handlers::doma_get_main)
                .put(handlers::doma_put_main)
                .post(handlers::doma_post_main),
        )
        .route(
            "/sap/bc/adt/ddic/domains/{name}/objectstructure",
            get(handlers::doma_objectstructure_handler),
        )
        // 10d. DDIC Structures (STRU)
        .route("/sap/bc/adt/ddic/structures", post(handlers::stru_create))
        .route(
            "/sap/bc/adt/ddic/structures/{name}",
            get(handlers::stru_get)
                .post(handlers::stru_post)
                .delete(handlers::stru_delete),
        )
        .route(
            "/sap/bc/adt/ddic/structures/{name}/source/main",
            get(handlers::stru_get_main)
                .put(handlers::stru_put_main)
                .post(handlers::stru_post_main),
        )
        .route(
            "/sap/bc/adt/ddic/structures/{name}/objectstructure",
            get(handlers::stru_objectstructure_handler),
        )
        // 10e. Message Classes (MSAG)
        .route("/sap/bc/adt/messageclass", post(handlers::msag_create))
        .route(
            "/sap/bc/adt/messageclass/{name}",
            get(handlers::msag_get)
                .post(handlers::msag_post)
                .delete(handlers::msag_delete),
        )
        .route(
            "/sap/bc/adt/messageclass/{name}/source/main",
            get(handlers::msag_get_main)
                .put(handlers::msag_put_main)
                .post(handlers::msag_post_main),
        )
        .route(
            "/sap/bc/adt/messageclass/{name}/objectstructure",
            get(handlers::msag_objectstructure_handler),
        )
        // 10f. RAP Service Bindings (SRVB)
        .route(
            "/sap/bc/adt/businessservices/bindings",
            post(handlers::srvb_create),
        )
        .route(
            "/sap/bc/adt/businessservices/bindings/{name}",
            get(handlers::srvb_get)
                .post(handlers::srvb_post)
                .delete(handlers::srvb_delete),
        )
        .route(
            "/sap/bc/adt/businessservices/bindings/{name}/source/main",
            get(handlers::srvb_get_main)
                .put(handlers::srvb_put_main)
                .post(handlers::srvb_post_main),
        )
        .route(
            "/sap/bc/adt/businessservices/bindings/{name}/objectstructure",
            get(handlers::srvb_objectstructure_handler),
        )
        // 11. Checkruns, Activation, ABAP Unit, Pretty Printer & Data Preview
        .route("/sap/bc/adt/checkruns", post(handlers::checkruns_handler))
        .route(
            "/sap/bc/adt/checkruns/reporters",
            get(handlers::checkruns_reporters_handler),
        )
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
            "/sap/bc/adt/abapsource/prettyprinter",
            post(handlers::prettyprinter_handler),
        )
        .route(
            "/sap/bc/adt/abapsource/prettyprinter/format",
            post(handlers::prettyprinter_handler),
        )
        .route(
            "/sap/bc/adt/abapsource/prettyprinter/settings",
            get(handlers::prettyprinter_settings_get_handler)
                .put(handlers::prettyprinter_settings_put_handler),
        )
        // 12. Phase 2: Code Completion, Hover ElementInfo, ATC & Quick Fixes
        .route(
            "/sap/bc/adt/abapsource/codecompletion/proposal",
            post(handlers::codecompletion_proposal_handler),
        )
        .route(
            "/sap/bc/adt/abapsource/codecompletion/insertion",
            post(handlers::codecompletion_insertion_handler),
        )
        .route(
            "/sap/bc/adt/abapsource/codecompletion/elementinfo",
            post(handlers::codecompletion_elementinfo_handler),
        )
        .route(
            "/sap/bc/adt/abapsource/signaturehelp",
            post(handlers::signature_help_handler),
        )
        .route(
            "/sap/bc/adt/abapsource/codecompletion/signaturehelp",
            post(handlers::signature_help_handler),
        )
        .route(
            "/sap/bc/adt/navigation/target",
            post(handlers::navigation_target_handler),
        )
        .route(
            "/sap/bc/adt/repository/informationsystem/usageReferences",
            post(handlers::usage_references_handler),
        )
        .route(
            "/sap/bc/adt/atc/customizing",
            get(handlers::atc_customizing_handler),
        )
        .route(
            "/sap/bc/adt/atc/variants",
            get(handlers::atc_variants_handler),
        )
        .route("/sap/bc/adt/atc/runs", post(handlers::atc_runs_handler))
        .route(
            "/sap/bc/adt/atc/runs/{id}",
            get(handlers::atc_run_status_handler),
        )
        .route(
            "/sap/bc/adt/atc/runs/{id}/result",
            get(handlers::atc_run_result_handler),
        )
        .route(
            "/sap/bc/adt/atc/worklists",
            post(handlers::atc_worklist_create_handler),
        )
        .route(
            "/sap/bc/adt/atc/worklists/{id}",
            get(handlers::atc_worklist_get_handler),
        )
        .route(
            "/sap/bc/adt/quickfixes/evaluation",
            post(handlers::quickfixes_evaluation_handler),
        )
        .route(
            "/sap/bc/adt/quickfixes/mutation",
            post(handlers::quickfixes_mutation_handler),
        )
        .route(
            "/sap/bc/adt/datapreview/freestyle",
            post(handlers::datapreview_freestyle_handler),
        )
        .route(
            "/sap/bc/adt/datapreview/cds",
            get(handlers::datapreview_cds_handler).post(handlers::datapreview_cds_handler),
        )
        .route(
            "/sap/bc/adt/datapreview/ddic",
            get(handlers::datapreview_ddic_handler).post(handlers::datapreview_ddic_handler),
        )
        // 12b. Live OData V4 Service Preview backed by Vm::handle_odata_request
        .route(
            "/sap/bc/adt/playground/odata",
            get(handlers::odata_preview_root_handler),
        )
        .route(
            "/sap/bc/adt/playground/odata/{*path}",
            any(handlers::odata_preview_handler),
        )
        // 13. Internal CAP cache-eviction hook (HMAC-SHA256 authenticated)
        .route(
            "/internal/adt/evict-user",
            post(handlers::evict_user_handler),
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

    async fn establish_session(app: &Router) -> String {
        let resp = app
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
        assert_eq!(resp.status(), StatusCode::OK);
        resp.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .next()
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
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

    #[tokio::test]
    async fn phase2_code_intel_outline_atc_and_quickfixes_work_end_to_end() {
        let app = test_app();

        // Create session
        let sess_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/core/http/sessions")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let cookie = sess_resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .find_map(|v| {
                let s = v.to_str().ok()?;
                s.starts_with("SAP_SESSIONID")
                    .then(|| s.split(';').next().unwrap().to_owned())
            })
            .unwrap();

        // 1. Class Outline (objectstructure)
        let outline_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/oo/classes/zcl_demo_hello/objectstructure")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(outline_resp.status(), StatusCode::OK);
        let outline_xml = read_body(outline_resp).await;
        assert!(outline_xml.contains("GREET"), "outline xml: {outline_xml}");
        assert!(
            outline_xml.contains("IF_OO_ADT_CLASSRUN~MAIN"),
            "outline xml: {outline_xml}"
        );

        // 2. Code completion after `out->`
        let src_for_comp = "CLASS zcl_demo_hello DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\nCLASS zcl_demo_hello IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    out->\n  ENDMETHOD.\nENDCLASS.\n";
        let comp_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/abapsource/codecompletion/proposal?uri=%2Fsap%2Fbc%2Fadt%2Foo%2Fclasses%2Fzcl_demo_hello%2Fsource%2Fmain%23start%3D7%2C9&signalCompleteness=true")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(src_for_comp))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(comp_resp.status(), StatusCode::OK);
        let comp_xml = read_body(comp_resp).await;
        assert!(
            comp_xml.to_ascii_lowercase().contains("write"),
            "expected `write` proposal after `out->`: {comp_xml}"
        );

        // 3. Hover ElementInfo on `lt_flights`
        let hover_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/abapsource/codecompletion/elementinfo?uri=%2Fsap%2Fbc%2Fadt%2Foo%2Fclasses%2Fzcl_demo_hello%2Fsource%2Fmain%23start%3D27%2C16")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hover_resp.status(), StatusCode::OK);
        let hover_xml = read_body(hover_resp).await;
        assert!(
            hover_xml.contains("abapsource:elementInfo"),
            "expected elementInfo XML for lt_flights: {hover_xml}"
        );

        // 4. ATC Customizing + Variants + Run + Worklist + QuickFix Evaluation & Mutation
        let cust_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/atc/customizing")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cust_resp.status(), StatusCode::OK);
        assert!(
            read_body(cust_resp)
                .await
                .contains("ABAP_CLOUD_DEVELOPMENT_DEFAULT")
        );

        let var_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/atc/variants?name=ABAP*")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(var_resp.status(), StatusCode::OK);
        assert!(
            read_body(var_resp)
                .await
                .contains("ABAP_CLOUD_DEVELOPMENT_DEFAULT")
        );

        // Introduce classic WRITE statement into ZCL_DEMO_HELLO
        let classic_src = "CLASS zcl_demo_hello DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\nCLASS zcl_demo_hello IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    WRITE 'Hello Classic'.\n  ENDMETHOD.\nENDCLASS.\n";
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/oo/classes/zcl_demo_hello/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(classic_src))
                    .unwrap(),
            )
            .await
            .unwrap();

        let atc_run_body = r#"<atc:run xmlns:atc="http://www.sap.com/adt/atc" xmlns:adtcore="http://www.sap.com/adt/core"><adtcore:objectSets><objectSet kind="inclusive"><adtcore:objectReferences><adtcore:objectReference adtcore:uri="/sap/bc/adt/oo/classes/zcl_demo_hello"/></adtcore:objectReferences></objectSet></adtcore:objectSets></atc:run>"#;
        let run_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/atc/runs?clientVersion=1.2.1")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(atc_run_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        let run_xml = read_body(run_resp).await;
        let wl_id = xml::extract_xml_tag_text(&run_xml, "atcworklist:worklistId").unwrap();

        let wl_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/sap/bc/adt/atc/worklists/{wl_id}"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wl_resp.status(), StatusCode::OK);
        let wl_xml = read_body(wl_resp).await;
        assert!(
            wl_xml.contains("CLOUD_NO_WRITE"),
            "expected Gatekeeper finding in ATC worklist: {wl_xml}"
        );
        assert!(
            wl_xml.contains("quickfixInfo=\"1\""),
            "expected quickfix flag in ATC finding: {wl_xml}"
        );

        // QuickFix Evaluation + Mutation turns `WRITE 'Hello Classic'.` into `out->write( 'Hello Classic' ).`!
        let qf_req = r#"<qf:evaluationRequest xmlns:qf="http://www.sap.com/adt/quickfixes" xmlns:adtcore="http://www.sap.com/adt/core"><adtcore:objectReference adtcore:uri="/sap/bc/adt/oo/classes/zcl_demo_hello/source/main"/></qf:evaluationRequest>"#;
        let qf_eval = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/quickfixes/evaluation")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(qf_req))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(qf_eval.status(), StatusCode::OK);
        let qf_eval_xml = read_body(qf_eval).await;
        assert!(
            qf_eval_xml.contains("out-&gt;write( &apos;Hello Classic&apos; )."),
            "expected QuickFix proposal: {qf_eval_xml}"
        );

        let qf_mut = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/quickfixes/mutation")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(qf_req))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(qf_mut.status(), StatusCode::OK);
        let qf_mut_xml = read_body(qf_mut).await;
        assert!(
            qf_mut_xml.contains("out-&gt;write( &apos;Hello Classic&apos; )."),
            "expected patched source: {qf_mut_xml}"
        );

        // Pretty Printer Settings GET/PUT
        let pp_get = app
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/abapsource/prettyprinter/settings")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pp_get.status(), StatusCode::OK);
        assert!(read_body(pp_get).await.contains("keywordUpper"));
    }

    #[tokio::test]
    async fn checkruns_reporters_and_ddl_source_action_check_work() {
        let app = test_app();
        let cookie = establish_session(&app).await;

        // 1. Discovery advertises /sap/bc/adt/checkruns/reporters
        let disc = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/discovery")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc.status(), StatusCode::OK);
        assert!(
            read_body(disc)
                .await
                .contains("/sap/bc/adt/checkruns/reporters")
        );

        // 2. GET /sap/bc/adt/checkruns/reporters includes DDLS* and all ABAP Cloud types
        let rep = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/checkruns/reporters")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rep.status(), StatusCode::OK);
        assert!(
            rep.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("application/vnd.sap.adt.reporters+xml")
        );
        let rep_xml = read_body(rep).await;
        assert!(rep_xml.contains("<chkrun:supportedType>DDLS*</chkrun:supportedType>"));
        assert!(rep_xml.contains("<chkrun:supportedType>BDEF*</chkrun:supportedType>"));
        assert!(rep_xml.contains("<chkrun:supportedType>SRVD*</chkrun:supportedType>"));

        // 3. Legacy SyntaxCheckService: POST /sap/bc/adt/ddic/ddl/sources/zi_demo_flight/source/main?_action=CHECK&TRANSPORT_URIS=X
        let clean_check = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/ddic/ddl/sources/zi_demo_flight/source/main?_action=CHECK&TRANSPORT_URIS=X")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(clean_check.status(), StatusCode::OK);
        assert!(
            clean_check
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("dataname=com.sap.adt.SyntaxCheckResult")
        );
        let clean_xml = read_body(clean_check).await;
        assert!(
            clean_xml.contains("<ERRORS_WITH_URI/>"),
            "unexpected errors: {clean_xml}"
        );

        // 4. Legacy SyntaxCheckService with dirty SourceList containing an ABAP Cloud Gatekeeper violation on ZCL_DEMO_HELLO
        let dirty_source_list = r#"<?xml version="1.0" encoding="utf-8"?>
<asx:abap xmlns:asx="http://www.sap.com/abapxml" version="1.0">
  <asx:values>
    <DATA>
      <item>
        <IDENTIFIER>/sap/bc/adt/oo/classes/zcl_demo_hello/source/main</IDENTIFIER>
        <SOURCE>
          <item>CLASS zcl_demo_hello DEFINITION PUBLIC FINAL CREATE PUBLIC.</item>
          <item>  PUBLIC SECTION.</item>
          <item>    INTERFACES if_oo_adt_classrun.</item>
          <item>ENDCLASS.</item>
          <item>CLASS zcl_demo_hello IMPLEMENTATION.</item>
          <item>  METHOD if_oo_adt_classrun~main.</item>
          <item>    WRITE &apos;nope&apos;.</item>
          <item>  ENDMETHOD.</item>
          <item>ENDCLASS.</item>
        </SOURCE>
      </item>
    </DATA>
  </asx:values>
</asx:abap>"#;
        let dirty_check = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/oo/classes/zcl_demo_hello/source/main?_action=CHECK&TRANSPORT_URIS=X")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(dirty_source_list))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dirty_check.status(), StatusCode::OK);
        let dirty_xml = read_body(dirty_check).await;
        assert!(
            dirty_xml.contains("CLOUD_NO_WRITE"),
            "expected dirty SourceList Gatekeeper error: {dirty_xml}"
        );

        // 5. Modern POST /sap/bc/adt/checkruns for DDLS with Base64 dirty artifact
        let checkrun_ddls = r#"<?xml version="1.0" encoding="utf-8"?>
<chkrun:checkObjectList xmlns:chkrun="http://www.sap.com/adt/checkrun" xmlns:adtcore="http://www.sap.com/adt/core">
  <chkrun:checkObject adtcore:uri="/sap/bc/adt/ddic/ddl/sources/zi_demo_flight" chkrun:version="active">
    <chkrun:artifacts>
      <chkrun:artifact chkrun:contentType="text/plain; charset=utf-8" chkrun:uri="/sap/bc/adt/ddic/ddl/sources/zi_demo_flight/source/main">
        <chkrun:content>ZGVmaW5lIHZpZXcgZW50aXR5IFpJX0RFTU9fRkxJR0hUIGFzIHNlbGVjdCBmcm9tIC9kbW8vZmxpZ2h0IHsga2V5IGNhcnJpZXJfaWQgYXMgQ2FycmllcklkIH0=</chkrun:content>
      </chkrun:artifact>
    </chkrun:artifacts>
  </chkrun:checkObject>
</chkrun:checkObjectList>"#;
        let ddls_run = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/checkruns")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(checkrun_ddls))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ddls_run.status(), StatusCode::OK);
        let ddls_run_xml = read_body(ddls_run).await;
        assert!(
            ddls_run_xml.contains("chkrun:status=\"processed\""),
            "expected processed DDLS checkrun: {ddls_run_xml}"
        );

        // 6. Read-only /DMO/FLIGHT table source check also returns 200 (never 405)
        let tabl_check = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/ddic/tables/%2fdmo%2fflight/source/main?_action=CHECK&TRANSPORT_URIS=X")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tabl_check.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn object_creation_typestructure_validation_sourcetypes_and_nodepath_work() {
        let app = test_app();
        let cookie = establish_session(&app).await;

        // 1. POST /sap/bc/adt/repository/typestructure lists all 7 ABAP Cloud types with CREATE auth
        let ts = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/repository/typestructure")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ts.status(), StatusCode::OK);
        assert!(
            ts.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("dataname=com.sap.adt.RepositoryTypeList")
        );
        let ts_xml = read_body(ts).await;
        for wb_type in [
            "CLAS/OC", "INTF/OI", "DDLS/DF", "BDEF/BDO", "SRVD/SRV", "DDLX/EX", "DCLS/DL",
        ] {
            assert!(
                ts_xml.contains(&format!("<OBJECT_TYPE>{wb_type}</OBJECT_TYPE>")),
                "missing {wb_type} in typestructure"
            );
        }

        // 2. GET /sap/bc/adt/ddic/srvd/sourcetypes returns namedItemList with Definition ('S')
        let st = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/ddic/srvd/sourcetypes")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(st.status(), StatusCode::OK);
        assert!(
            read_body(st)
                .await
                .contains("<nameditem:name>S</nameditem:name>")
        );

        // 3. Object name validation (StatusMessage for DDLS, clifname.check for CLAS, 400 on duplicate)
        let val_ddls = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/ddic/ddl/validation?objname=ZI_NEW_ENTITY&packagename=ZPLAYGROUND")
                    .header(header::COOKIE, &cookie)
                    .header(header::ACCEPT, "application/vnd.sap.as+xml;dataname=com.sap.adt.StatusMessage")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(val_ddls.status(), StatusCode::OK);
        assert!(
            val_ddls
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("dataname=com.sap.adt.StatusMessage")
        );

        let val_dup = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/oo/validation/objectname?objname=ZCL_DEMO_HELLO&objtype=CLAS%2FOC")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(val_dup.status(), StatusCode::BAD_REQUEST);

        // 4. POST /sap/bc/adt/repository/nodepath resolves ZCL_DEMO_HELLO to ZPLAYGROUND package path
        let np = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/repository/nodepath?uri=%2Fsap%2Fbc%2Fadt%2Foo%2Fclasses%2Fzcl_demo_hello%2Fsource%2Fmain")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(np.status(), StatusCode::OK);
        let np_xml = read_body(np).await;
        assert!(np_xml.contains("adtcore:name=\"ZPLAYGROUND\""));
        assert!(np_xml.contains("adtcore:name=\"ZCL_DEMO_HELLO\""));
    }

    #[tokio::test]
    async fn eclipse_adt_compatibility_endpoints_work() {
        let app = test_app();
        let cookie = establish_session(&app).await;

        // 1. GET /sap/public/bc/icf/virtualhost returns clean JSON
        let vh = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/public/bc/icf/virtualhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(vh.status(), StatusCode::OK);
        assert!(
            vh.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("application/json")
        );
        assert_eq!(read_body(vh).await, "{}");

        // 2. GET /sap/bc/adt/feeds returns empty Atom feed (no 404 on Eclipse logon)
        let feeds = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/feeds")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(feeds.status(), StatusCode::OK);
        assert!(
            feeds
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("application/atom+xml")
        );
        assert!(read_body(feeds).await.contains("<atom:feed"));

        // 3. Favorite package ZLOCAL (Eclipse Cloud default) lists playground objects
        let zlocal = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/repository/nodestructure?parent_name=ZLOCAL&parent_type=DEVC%2FK")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(zlocal.status(), StatusCode::OK);
        let zlocal_xml = read_body(zlocal).await;
        assert!(zlocal_xml.contains("ZCL_DEMO_HELLO"));
        assert!(zlocal_xml.contains("ZI_DEMO_FLIGHT"));

        // 4. Class metadata advertises objectstructure link so Eclipse Outline loads cleanly
        let cls = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/oo/classes/zcl_demo_hello")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cls.status(), StatusCode::OK);
        let cls_xml = read_body(cls).await;
        assert!(
            cls_xml.contains("rel=\"http://www.sap.com/adt/relations/objectstructure\""),
            "expected objectstructure atom:link on class metadata: {cls_xml}"
        );

        let os = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/oo/classes/zcl_demo_hello/objectstructure")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(os.status(), StatusCode::OK);
        let os_xml = read_body(os).await;
        assert!(
            os_xml.contains("xml:base=\"/sap/bc/adt/oo/classes/zcl_demo_hello/source/main\""),
            "expected source/main xml:base to prevent source/source/main double resolution: {os_xml}"
        );
        assert!(
            os_xml.contains("href=\"#start="),
            "expected fragment-relative href on objectstructure links: {os_xml}"
        );
        assert!(
            !os_xml.contains("href=\"source/main#start="),
            "relative source/main href breaks Eclipse RND outline merge: {os_xml}"
        );

        // 5. Pretty printer settings uses Eclipse ADT's canonical ppsettings media type + StatusMessage on PUT
        let pp_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/abapsource/prettyprinter/settings")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pp_get.status(), StatusCode::OK);
        assert!(
            pp_get
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("application/vnd.sap.adt.ppsettings+xml")
        );
        let pp_put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/abapsource/prettyprinter/settings")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(
                        r#"<prettyprintersettings:PrettyPrinterSettings xmlns:prettyprintersettings="http://www.sap.com/adt/prettyprintersettings" prettyprintersettings:indentation="true" prettyprintersettings:style="keywordLower"/>"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pp_put.status(), StatusCode::OK);
        assert!(read_body(pp_put).await.contains("<SEVERITY>OK</SEVERITY>"));

        // 6. Eclipse F8 Data Preview on CDS View Entity (/datapreview/cds) & DDIC Table (/datapreview/ddic)
        let cds_dp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/datapreview/cds?object_name=ZI_DEMO_FLIGHT&rowNumber=5")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cds_dp.status(), StatusCode::OK);
        let cds_xml = read_body(cds_dp).await;
        assert!(cds_xml.contains("<dataPreview:name>ZI_DEMO_FLIGHT</dataPreview:name>"));
        assert!(
            cds_xml
                .contains("<dataPreview:cdsEntityName>ZI_DEMO_FLIGHT</dataPreview:cdsEntityName>")
        );
        assert!(cds_xml.contains("<dataPreview:data>LH</dataPreview:data>"));

        let ddic_dp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/datapreview/ddic?ddicEntityName=%2FDMO%2FFLIGHT&rowNumber=5")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ddic_dp.status(), StatusCode::OK);
        let ddic_xml = read_body(ddic_dp).await;
        assert!(ddic_xml.contains("<dataPreview:name>/DMO/FLIGHT</dataPreview:name>"));
        assert!(ddic_xml.contains("<dataPreview:data>LH</dataPreview:data>"));
    }

    #[tokio::test]
    async fn s2_wt5_adt_navigation_target_and_usage_references_work() {
        let app = test_app();
        let cookie = establish_session(&app).await;

        // 1. Discovery advertises both navigation/target and usageReferences
        let disc = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/core/discovery")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc.status(), StatusCode::OK);
        let disc_xml = read_body(disc).await;
        assert!(
            disc_xml.contains("/sap/bc/adt/navigation/target"),
            "missing navigation/target in discovery: {disc_xml}"
        );
        assert!(
            disc_xml.contains("/sap/bc/adt/repository/informationsystem/usageReferences"),
            "missing usageReferences in discovery: {disc_xml}"
        );

        // 2. F3 Go-to-Definition from testclasses include: `zcl_demo_hello=>greet(` (line 12, 0-based col 28)
        //    resolves to `METHOD greet.` in `/sap/bc/adt/oo/classes/zcl_demo_hello/source/main#start=14,9`
        let nav_greet = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/navigation/target?uri=%2Fsap%2Fbc%2Fadt%2Foo%2Fclasses%2Fzcl_demo_hello%2Fincludes%2Ftestclasses%23start%3D12%2C28")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nav_greet.status(), StatusCode::OK);
        assert!(
            nav_greet
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("application/vnd.sap.adt.navigation.target.v1+xml")
        );
        let nav_greet_xml = read_body(nav_greet).await;
        assert!(
            nav_greet_xml.contains("adtcore:objectReference"),
            "expected objectReference XML: {nav_greet_xml}"
        );
        assert!(
            nav_greet_xml.contains("/sap/bc/adt/oo/classes/zcl_demo_hello/source/main#start=14,9"),
            "expected METHOD greet location: {nav_greet_xml}"
        );
        assert!(nav_greet_xml.contains("adtcore:name=\"GREET\""));

        // 3. F3 Go-to-Definition with unsaved editor buffer in POST body referencing CDS view `zi_demo_flight`
        let unsaved_src = "CLASS zcl_demo_hello DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\nCLASS zcl_demo_hello IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    SELECT FROM zi_demo_flight FIELDS CarrierId INTO TABLE @FINAL(lt_x).\n  ENDMETHOD.\nENDCLASS.\n";
        let nav_cds = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/navigation/target?uri=%2Fsap%2Fbc%2Fadt%2Foo%2Fclasses%2Fzcl_demo_hello%2Fsource%2Fmain%23start%3D7%2C18")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(unsaved_src))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nav_cds.status(), StatusCode::OK);
        let nav_cds_xml = read_body(nav_cds).await;
        assert!(
            nav_cds_xml
                .contains("/sap/bc/adt/ddic/ddl/sources/zi_demo_flight/source/main#start=3,"),
            "expected CDS view navigation target: {nav_cds_xml}"
        );

        // 4. F3 Go-to-Definition on built-in `/dmo/flight` table in starter class (line 22, 0-based col 12)
        let nav_tbl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/navigation/target?uri=%2Fsap%2Fbc%2Fadt%2Foo%2Fclasses%2Fzcl_demo_hello%2Fsource%2Fmain%23start%3D22%2C12")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nav_tbl.status(), StatusCode::OK);
        let nav_tbl_xml = read_body(nav_tbl).await;
        assert!(
            nav_tbl_xml.contains("/sap/bc/adt/ddic/tables/%2fdmo%2fflight/source/main#start=1,0"),
            "expected /DMO/FLIGHT table target: {nav_tbl_xml}"
        );

        // 5. Ctrl+Shift+G Where-Used List on `greet` -> finds references in BOTH main AND testclasses includes!
        let refs_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/repository/informationsystem/usageReferences?uri=%2Fsap%2Fbc%2Fadt%2Foo%2Fclasses%2Fzcl_demo_hello%2Fsource%2Fmain%23start%3D14%2C10")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(refs_resp.status(), StatusCode::OK);
        assert!(
            refs_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("application/vnd.sap.adt.repository.usagereferences.result.v1+xml")
        );
        let refs_xml = read_body(refs_resp).await;
        assert!(
            refs_xml.contains("<usageReferences:usageReferenceResult"),
            "refs_xml: {refs_xml}"
        );
        assert!(
            refs_xml.contains("<usageReferences:referencedObject"),
            "refs_xml: {refs_xml}"
        );
        assert!(
            refs_xml.contains("/sap/bc/adt/oo/classes/zcl_demo_hello/source/main#start=14,9"),
            "expected definition in main: {refs_xml}"
        );
        assert!(
            refs_xml.contains("/sap/bc/adt/oo/classes/zcl_demo_hello/source/main#start=19,16"),
            "expected call in main: {refs_xml}"
        );
        assert!(
            refs_xml
                .contains("/sap/bc/adt/oo/classes/zcl_demo_hello/includes/testclasses#start=12,28"),
            "expected call in testclasses: {refs_xml}"
        );
        assert!(
            refs_xml.contains("usageInformation=\"definition\""),
            "expected definition marker: {refs_xml}"
        );
    }

    #[tokio::test]
    async fn six_new_aff_object_types_full_adt_lifecycle_and_readonly_dmo_tables() {
        let app = test_app();
        let cookie = establish_session(&app).await;

        // 1. Discovery, typestructure, and checkruns/reporters advertise all 13 AFF types
        let disc = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/discovery")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disc.status(), StatusCode::OK);
        let disc_xml = read_body(disc).await;
        for href in [
            "/sap/bc/adt/ddic/tables",
            "/sap/bc/adt/ddic/dataelements",
            "/sap/bc/adt/ddic/domains",
            "/sap/bc/adt/ddic/structures",
            "/sap/bc/adt/messageclass",
            "/sap/bc/adt/businessservices/bindings",
            "/sap/bc/adt/abapsource/signaturehelp",
            "/sap/bc/adt/playground/odata",
        ] {
            assert!(
                disc_xml.contains(href),
                "missing `{href}` in discovery XML: {disc_xml}"
            );
        }

        let ts = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/repository/typestructure")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ts.status(), StatusCode::OK);
        let ts_xml = read_body(ts).await;
        for wb_type in [
            "CLAS/OC", "INTF/OI", "DDLS/DF", "BDEF/BDO", "SRVD/SRV", "DDLX/EX", "DCLS/DL",
            "TABL/DT", "DTEL/DE", "DOMA/DO", "TABL/DS", "MSAG/N", "SRVB/SVB",
        ] {
            assert!(
                ts_xml.contains(&format!("<OBJECT_TYPE>{wb_type}</OBJECT_TYPE>")),
                "missing {wb_type} in typestructure"
            );
        }

        let rep = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/checkruns/reporters")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let rep_xml = read_body(rep).await;
        for pat in ["TABL*", "DTEL*", "DOMA*", "STRU*", "MSAG*", "SRVB*"] {
            assert!(
                rep_xml.contains(&format!(
                    "<chkrun:supportedType>{pat}</chkrun:supportedType>"
                )),
                "missing {pat} in checkruns/reporters"
            );
        }

        // 2. Full lifecycle (validate -> create -> read -> tree -> search -> nodepath -> lock -> put -> check -> activate -> unlock -> delete)
        //    across all 6 new AFF object types!
        let cases: &[(&str, &str, &str, &str, &str)] = &[
            (
                "/sap/bc/adt/ddic/tables",
                "ZORDERS",
                "TABL/DT",
                "define table zorders",
                "@EndUserText.label : 'Orders Updated'\n@AbapCatalog.tableCategory : #TRANSPARENT\ndefine table zorders {\n  key client : abap.clnt not null;\n  key id     : abap.numc(8) not null;\n  total      : abap.curr(16,2);\n}\n",
            ),
            (
                "/sap/bc/adt/ddic/dataelements",
                "ZDE_STATUS",
                "DTEL/DE",
                "\"predefinedAbapType\"",
                "{\n  \"formatVersion\": \"1\",\n  \"header\": { \"description\": \"Status Updated\", \"originalLanguage\": \"en\", \"abapLanguageVersion\": \"cloudDevelopment\" },\n  \"dataType\": { \"typeKind\": \"predefinedAbapType\", \"dataType\": \"CHAR\", \"length\": 20 }\n}\n",
            ),
            (
                "/sap/bc/adt/ddic/domains",
                "ZDO_STATUS",
                "DOMA/DO",
                "\"format\"",
                "{\n  \"formatVersion\": \"1\",\n  \"header\": { \"description\": \"Domain Updated\", \"originalLanguage\": \"en\", \"abapLanguageVersion\": \"cloudDevelopment\" },\n  \"format\": { \"dataType\": \"CHAR\", \"length\": 12 }\n}\n",
            ),
            (
                "/sap/bc/adt/ddic/structures",
                "ZST_ADDR",
                "TABL/DS",
                "define structure zst_addr",
                "@EndUserText.label : 'Address Updated'\ndefine structure zst_addr {\n  street : abap.char(60);\n  city   : abap.char(40);\n}\n",
            ),
            (
                "/sap/bc/adt/messageclass",
                "ZCM_TRAVEL",
                "MSAG/N",
                "\"messages\"",
                "{\n  \"formatVersion\": \"1\",\n  \"header\": { \"description\": \"Travel Messages\", \"originalLanguage\": \"en\", \"abapLanguageVersion\": \"cloudDevelopment\" },\n  \"messages\": [ { \"number\": \"001\", \"text\": \"Travel &1 booked\", \"selfexplanatory\": true } ]\n}\n",
            ),
            (
                "/sap/bc/adt/businessservices/bindings",
                "ZUI_TRAVEL_O4",
                "SRVB/SVB",
                "\"odataV4Ui\"",
                "{\n  \"formatVersion\": \"1\",\n  \"header\": { \"description\": \"Travel O4 Binding\", \"originalLanguage\": \"en\", \"abapLanguageVersion\": \"cloudDevelopment\" },\n  \"bindingType\": \"odataV4Ui\",\n  \"services\": [ { \"serviceDefinition\": \"ZUI_TRAVEL_O4\", \"version\": \"0001\" } ]\n}\n",
            ),
        ];

        for &(base, name, wb_type, expected_scaffold, updated_src) in cases {
            let low = name.to_ascii_lowercase();
            let obj_uri = format!("{base}/{low}");

            // Validate customer name -> 200 OK
            let val_ok = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!(
                            "{base}/validation?objname={name}&objtype={wb_type}"
                        ))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                val_ok.status(),
                StatusCode::OK,
                "validation failed for {name}"
            );

            // Validate SAP-reserved name -> 400 Bad Request
            let val_bad = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!(
                            "{base}/validation?objname=SFLIGHT&objtype={wb_type}"
                        ))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(val_bad.status(), StatusCode::BAD_REQUEST);

            // Create -> 201 Created
            let create = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(base)
                        .header(header::COOKIE, &cookie)
                        .body(Body::from(format!(
                            r#"<adtcore:object xmlns:adtcore="http://www.sap.com/adt/core" adtcore:name="{name}" adtcore:description="Test {name}"/>"#
                        )))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                create.status(),
                StatusCode::CREATED,
                "create failed for {name}"
            );
            assert_eq!(
                create
                    .headers()
                    .get(header::LOCATION)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                obj_uri
            );
            let meta_xml = read_body(create).await;
            assert!(
                meta_xml.contains(&format!("adtcore:type=\"{wb_type}\"")),
                "{meta_xml}"
            );

            // Read scaffolded source/main
            let src_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("{obj_uri}/source/main"))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(src_resp.status(), StatusCode::OK);
            let scaffolded = read_body(src_resp).await;
            assert!(
                scaffolded.contains(expected_scaffold),
                "unexpected scaffold for {name}: {scaffolded}"
            );

            // Object structure endpoint works
            let os_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("{obj_uri}/objectstructure"))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                os_resp.status(),
                StatusCode::OK,
                "objectstructure failed for {name}"
            );

            // Visible in nodestructure, quicksearch, and nodepath
            let tree = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/sap/bc/adt/repository/nodestructure?parent_name=ZPLAYGROUND")
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(read_body(tree).await.contains(name));

            let search = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!(
                            "/sap/bc/adt/repository/informationsystem/search?query={name}"
                        ))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(read_body(search).await.contains(name));

            let np = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/sap/bc/adt/repository/nodepath?uri={obj_uri}"))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(np.status(), StatusCode::OK);
            assert!(read_body(np).await.contains(name));

            // LOCK -> PUT -> CHECK (both legacy ?_action=CHECK and /checkruns) -> ACTIVATE -> UNLOCK
            let lock = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("{obj_uri}?_action=LOCK&accessMode=MODIFY"))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(lock.status(), StatusCode::OK);
            let handle = xml::extract_xml_tag_text(&read_body(lock).await, "LOCK_HANDLE").unwrap();

            let put = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::PUT)
                        .uri(format!("{obj_uri}/source/main?lockHandle={handle}"))
                        .header(header::COOKIE, &cookie)
                        .body(Body::from(updated_src))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(put.status(), StatusCode::OK, "PUT failed for {name}");

            let legacy_chk = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("{obj_uri}/source/main?_action=CHECK"))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(legacy_chk.status(), StatusCode::OK);
            assert!(
                read_body(legacy_chk).await.contains("<ERRORS_WITH_URI/>"),
                "expected clean legacy syntax check for {name}"
            );

            let chk_req = format!(
                r#"<chkrun:checkObjectList xmlns:chkrun="http://www.sap.com/adt/checkrun" xmlns:adtcore="http://www.sap.com/adt/core"><chkrun:checkObject adtcore:uri="{obj_uri}" chkrun:version="inactive"/></chkrun:checkObjectList>"#
            );
            let chk = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/sap/bc/adt/checkruns")
                        .header(header::COOKIE, &cookie)
                        .body(Body::from(chk_req))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(chk.status(), StatusCode::OK);
            assert!(
                read_body(chk).await.contains("Object contains no errors"),
                "expected clean checkrun for {name}"
            );

            let act_req = format!(
                r#"<adtcore:objectReferences xmlns:adtcore="http://www.sap.com/adt/core"><adtcore:objectReference adtcore:uri="{obj_uri}"/></adtcore:objectReferences>"#
            );
            let act = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/sap/bc/adt/activation")
                        .header(header::COOKIE, &cookie)
                        .body(Body::from(act_req))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(act.status(), StatusCode::OK);
            let act_xml = read_body(act).await;
            assert!(
                !act_xml.contains("type=\"E\""),
                "activation error for {name}: {act_xml}"
            );

            // Active source now reflects updated content
            let active_src = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("{obj_uri}/source/main?version=active"))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(read_body(active_src).await, updated_src);

            // DELETE with matching lockHandle -> 200 OK, then GET -> 404
            let del = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::DELETE)
                        .uri(format!("{obj_uri}?lockHandle={handle}"))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(del.status(), StatusCode::OK, "DELETE failed for {name}");

            let gone = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(&obj_uri)
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(gone.status(), StatusCode::NOT_FOUND);
        }

        // 3. Built-in /DMO/FLIGHT remains readable & checkable, while mutations are rejected with 403 ExceptionResource XML
        let dmo_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/ddic/tables/%2fdmo%2fflight")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dmo_get.status(), StatusCode::OK);
        assert!(read_body(dmo_get).await.contains("/DMO/FLIGHT"));

        let dmo_src = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/ddic/tables/%2fdmo%2fflight/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dmo_src.status(), StatusCode::OK);
        assert!(
            read_body(dmo_src)
                .await
                .contains("define table /dmo/flight")
        );

        let dmo_put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/ddic/tables/%2fdmo%2fflight/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(
                        "define table /dmo/flight { key x : abap.int4; }",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dmo_put.status(), StatusCode::FORBIDDEN);
        assert!(
            read_body(dmo_put)
                .await
                .contains("ExceptionResourceReadOnly")
        );

        let dmo_del = app
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/sap/bc/adt/ddic/tables/%2fdmo%2fflight")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dmo_del.status(), StatusCode::FORBIDDEN);
        assert!(read_body(dmo_del).await.contains("exc:exception"));
    }

    #[tokio::test]
    async fn adt_lock_handles_are_enforced_on_put_delete_and_unlock() {
        let app = test_app();
        let cookie = establish_session(&app).await;

        // Create a class to exercise lock lifecycle
        let create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/oo/classes")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(
                        r#"<class:abapClass adtcore:name="ZCL_LOCK_TEST" adtcore:description="Lock Test"/>"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create.status(), StatusCode::CREATED);

        // Unlocked PUT succeeds without lockHandle (compatibility with lock-free clients)
        let src_v1 = "CLASS zcl_lock_test DEFINITION PUBLIC FINAL CREATE PUBLIC.\nENDCLASS.\nCLASS zcl_lock_test IMPLEMENTATION.\nENDCLASS.\n";
        let unlocked_put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/oo/classes/zcl_lock_test/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(src_v1))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlocked_put.status(), StatusCode::OK);

        // Acquire LOCK
        let lock = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/oo/classes/zcl_lock_test?_action=LOCK&accessMode=MODIFY")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lock.status(), StatusCode::OK);
        let handle = xml::extract_xml_tag_text(&read_body(lock).await, "LOCK_HANDLE").unwrap();

        // 1. PUT without lockHandle while locked -> 423 Locked + ExceptionResource XML
        let missing_put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/oo/classes/zcl_lock_test/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(src_v1))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_put.status(), StatusCode::LOCKED);
        let missing_xml = read_body(missing_put).await;
        assert!(missing_xml.contains("<exc:exception"), "{missing_xml}");
        assert!(
            missing_xml.contains("ExceptionResourceLockError"),
            "{missing_xml}"
        );

        // 2. PUT with wrong lockHandle -> 403 Forbidden + ExceptionResource XML
        let bad_put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/oo/classes/zcl_lock_test/source/main?lockHandle=WRONG_HANDLE")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(src_v1))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_put.status(), StatusCode::FORBIDDEN);
        let bad_xml = read_body(bad_put).await;
        assert!(bad_xml.contains("<exc:exception"), "{bad_xml}");
        assert!(
            bad_xml.contains("ExceptionResourceInvalidLockHandle"),
            "{bad_xml}"
        );

        // 3. Include PUT with wrong lockHandle -> 403 Forbidden
        let bad_inc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(
                        "/sap/bc/adt/oo/classes/zcl_lock_test/includes/testclasses?lockHandle=NOPE",
                    )
                    .header(header::COOKIE, &cookie)
                    .body(Body::from("* test"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_inc.status(), StatusCode::FORBIDDEN);

        // 4. DELETE without lockHandle -> 423 Locked; with wrong lockHandle -> 403 Forbidden
        let del_missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/sap/bc/adt/oo/classes/zcl_lock_test")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_missing.status(), StatusCode::LOCKED);

        let del_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/sap/bc/adt/oo/classes/zcl_lock_test?lockHandle=OTHER_HANDLE")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_bad.status(), StatusCode::FORBIDDEN);

        // 5. UNLOCK with wrong handle -> 403 Forbidden
        let unlock_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/oo/classes/zcl_lock_test?_action=UNLOCK&lockHandle=WRONG")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlock_bad.status(), StatusCode::FORBIDDEN);

        // 6. PUT with matching handle -> 200 OK
        let good_put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!(
                        "/sap/bc/adt/oo/classes/zcl_lock_test/source/main?lockHandle={handle}"
                    ))
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(src_v1))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(good_put.status(), StatusCode::OK);

        // 7. UNLOCK with matching handle -> 200 OK, then DELETE without lockHandle succeeds!
        let unlock_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/sap/bc/adt/oo/classes/zcl_lock_test?_action=UNLOCK&lockHandle={handle}"
                    ))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlock_ok.status(), StatusCode::OK);

        let del_after_unlock = app
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/sap/bc/adt/oo/classes/zcl_lock_test")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_after_unlock.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn signature_help_odata_preview_and_authenticated_session_user_context_work() {
        let store = SessionStore::ephemeral();
        let ticket = store.issue_reentrance_ticket_for_user(Some("ALICE_DEV".to_owned()));
        let app = build_adt_router(AdtState::new(store, 4));

        // 1. Exchange user-bound ticket -> session cookie carries `ALICE_DEV`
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
        let cookie = sess_resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .find_map(|v| {
                let s = v.to_str().ok()?;
                s.starts_with("SAP_SESSIONID")
                    .then(|| s.split(';').next().unwrap().to_owned())
            })
            .unwrap();

        // System information reflects authenticated user
        let sysinfo = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/core/http/systeminformation")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sysinfo.status(), StatusCode::OK);
        assert!(
            read_body(sysinfo)
                .await
                .contains("\"userName\":\"ALICE_DEV\"")
        );

        // 2. Signature Help inside `greet( ` (XML and JSON content negotiation)
        let sig_buf = "CLASS zcl_demo_hello DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\n    CLASS-METHODS greet\n      IMPORTING iv_name TYPE string\n      RETURNING VALUE(rv_result) TYPE string.\nENDCLASS.\nCLASS zcl_demo_hello IMPLEMENTATION.\n  METHOD greet.\n    rv_result = iv_name.\n  ENDMETHOD.\n  METHOD if_oo_adt_classrun~main.\n    out->write( greet( \n  ENDMETHOD.\nENDCLASS.\n";
        let sig_xml_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/abapsource/signaturehelp?uri=%2Fsap%2Fbc%2Fadt%2Foo%2Fclasses%2Fzcl_demo_hello%2Fsource%2Fmain%23start%3D13%2C23")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(sig_buf))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sig_xml_resp.status(), StatusCode::OK);
        assert!(
            sig_xml_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("application/vnd.sap.adt.abapsource.signaturehelp.v1+xml")
        );
        let sig_xml = read_body(sig_xml_resp).await;
        assert!(
            sig_xml.contains("abapsource:callableName=\"greet\""),
            "{sig_xml}"
        );
        assert!(sig_xml.contains("abapsource:name=\"iv_name\""), "{sig_xml}");
        assert!(
            sig_xml.contains("abapsource:kind=\"IMPORTING\""),
            "{sig_xml}"
        );

        let sig_json_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/abapsource/codecompletion/signaturehelp?uri=%2Fsap%2Fbc%2Fadt%2Foo%2Fclasses%2Fzcl_demo_hello%2Fsource%2Fmain%23start%3D13%2C23")
                    .header(header::COOKIE, &cookie)
                    .header(header::ACCEPT, "application/json")
                    .body(Body::from(sig_buf))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sig_json_resp.status(), StatusCode::OK);
        let sig_json: serde_json::Value =
            serde_json::from_str(&read_body(sig_json_resp).await).unwrap();
        assert_eq!(sig_json["callableName"], "greet");
        assert_eq!(sig_json["parameters"][0]["name"], "iv_name");

        // 3. OData V4 Preview against SRVD + SRVB in active workspace
        let create_srvd = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/ddic/srvd/sources")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(
                        r#"<srvd:srvdSource adtcore:name="ZUI_FLIGHT_O4" adtcore:description="Flight OData V4"/>"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_srvd.status(), StatusCode::CREATED);

        let srvd_src = "@EndUserText.label: 'Flight Service'\ndefine service ZUI_FLIGHT_O4 {\n  expose ZI_DEMO_FLIGHT as Flights;\n}\n";
        let put_srvd = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/ddic/srvd/sources/zui_flight_o4/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(srvd_src))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_srvd.status(), StatusCode::OK);

        // Also create a SRVB binding ZUI_FLIGHT_B4 -> ZUI_FLIGHT_O4
        let create_srvb = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/businessservices/bindings")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(
                        r#"<srvb:serviceBinding adtcore:name="ZUI_FLIGHT_B4" adtcore:description="Flight Binding"/>"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_srvb.status(), StatusCode::CREATED);
        let srvb_src = r#"{ "formatVersion": "1", "bindingType": "odataV4Ui", "services": [ { "serviceDefinition": "ZUI_FLIGHT_O4", "version": "0001" } ] }"#;
        let put_srvb = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/businessservices/bindings/zui_flight_b4/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(srvb_src))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_srvb.status(), StatusCode::OK);

        // Root listing
        let odata_root = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/playground/odata")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(odata_root.status(), StatusCode::OK);
        let root_json: serde_json::Value =
            serde_json::from_str(&read_body(odata_root).await).unwrap();
        assert_eq!(root_json["services"][0]["name"], "ZUI_FLIGHT_O4");

        // Service document, $metadata, and Flights collection with $top=2
        let odata_doc = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/playground/odata/ZUI_FLIGHT_O4/")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(odata_doc.status(), StatusCode::OK);
        assert!(read_body(odata_doc).await.contains("\"Flights\""));

        let odata_meta = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/playground/odata/ZUI_FLIGHT_O4/$metadata")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(odata_meta.status(), StatusCode::OK);
        assert!(
            read_body(odata_meta)
                .await
                .contains("EntitySet Name=\"Flights\"")
        );

        let odata_rows = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/playground/odata/ZUI_FLIGHT_O4/Flights?%24top=2")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(odata_rows.status(), StatusCode::OK);
        let rows_json: serde_json::Value =
            serde_json::from_str(&read_body(odata_rows).await).unwrap();
        assert_eq!(rows_json["value"].as_array().unwrap().len(), 2);

        // Resolving via SRVB binding name also works!
        let odata_via_srvb = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/playground/odata/ZUI_FLIGHT_B4/Flights?%24top=1")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(odata_via_srvb.status(), StatusCode::OK);
        let srvb_json: serde_json::Value =
            serde_json::from_str(&read_body(odata_via_srvb).await).unwrap();
        assert_eq!(srvb_json["value"].as_array().unwrap().len(), 1);

        // 4. Authenticated session user (`ALICE_DEV`) flows into `sy-uname` for BOTH F9 ClassRun and ABAP Unit!
        let create_usr = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/oo/classes")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(
                        r#"<class:abapClass adtcore:name="ZCL_USER_CTX" adtcore:description="User Context"/>"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_usr.status(), StatusCode::CREATED);

        let usr_main = "CLASS zcl_user_ctx DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\n    CLASS-METHODS whoami RETURNING VALUE(rv_user) TYPE string.\nENDCLASS.\nCLASS zcl_user_ctx IMPLEMENTATION.\n  METHOD whoami.\n    rv_user = sy-uname.\n  ENDMETHOD.\n  METHOD if_oo_adt_classrun~main.\n    out->write( |SY_UNAME={ sy-uname }| ).\n  ENDMETHOD.\nENDCLASS.\n";
        let usr_tests = "CLASS ltcl_user_ctx DEFINITION FINAL FOR TESTING DURATION SHORT RISK LEVEL HARMLESS.\n  PRIVATE SECTION.\n    METHODS test_sy_uname FOR TESTING.\nENDCLASS.\nCLASS ltcl_user_ctx IMPLEMENTATION.\n  METHOD test_sy_uname.\n    cl_abap_unit_assert=>assert_equals( act = zcl_user_ctx=>whoami( ) exp = `ALICE_DEV` ).\n  ENDMETHOD.\nENDCLASS.\n";

        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/oo/classes/zcl_user_ctx/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(usr_main))
                    .unwrap(),
            )
            .await
            .unwrap();
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/oo/classes/zcl_user_ctx/includes/testclasses")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(usr_tests))
                    .unwrap(),
            )
            .await
            .unwrap();

        let run_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/oo/classrun/ZCL_USER_CTX")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        assert!(
            read_body(run_resp).await.contains("SY_UNAME=ALICE_DEV"),
            "expected authenticated session user in sy-uname"
        );

        let aunit_req = r#"<aunit:runConfiguration xmlns:aunit="http://www.sap.com/adt/aunit" xmlns:adtcore="http://www.sap.com/adt/core"><adtcore:objectSets><objectSet kind="inclusive"><adtcore:objectReferences><adtcore:objectReference adtcore:uri="/sap/bc/adt/oo/classes/zcl_user_ctx"/></adtcore:objectReferences></objectSet></adtcore:objectSets></aunit:runConfiguration>"#;
        let aunit_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/abapunit/testruns")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(aunit_req))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(aunit_resp.status(), StatusCode::OK);
        let aunit_xml = read_body(aunit_resp).await;
        assert!(aunit_xml.contains("TEST_SY_UNAME"), "{aunit_xml}");
        assert!(
            !aunit_xml.contains("failedAssertion"),
            "expected ABAP Unit sy-uname assertion to pass: {aunit_xml}"
        );
    }

    #[tokio::test]
    async fn local_workspace_recursively_loads_src_skips_ignored_dirs_and_cleans_deleted_files() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "abap_cloud_adt_local_ws_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(tmp_dir.join("src/ddic")).unwrap();
        std::fs::create_dir_all(tmp_dir.join(".git")).unwrap();
        std::fs::create_dir_all(tmp_dir.join("target")).unwrap();
        std::fs::create_dir_all(tmp_dir.join("node_modules")).unwrap();

        let nested_cls = "CLASS zcl_nested DEFINITION PUBLIC FINAL CREATE PUBLIC.\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\nCLASS zcl_nested IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    out->write( `Nested` ).\n  ENDMETHOD.\nENDCLASS.\n";
        let nested_tests = "CLASS ltcl_nested DEFINITION FINAL FOR TESTING DURATION SHORT RISK LEVEL HARMLESS.\n  PRIVATE SECTION.\n    METHODS t1 FOR TESTING.\nENDCLASS.\nCLASS ltcl_nested IMPLEMENTATION.\n  METHOD t1.\n    cl_abap_unit_assert=>assert_equals( act = 1 exp = 1 ).\n  ENDMETHOD.\nENDCLASS.\n";
        let nested_tabl = "@EndUserText.label : 'Orders'\ndefine table zorders {\n  key client : abap.clnt not null;\n  key id     : abap.numc(8) not null;\n}\n";

        std::fs::write(tmp_dir.join("src/zcl_nested.clas.abap"), nested_cls).unwrap();
        std::fs::write(
            tmp_dir.join("src/zcl_nested.clas.testclasses.abap"),
            nested_tests,
        )
        .unwrap();
        std::fs::write(tmp_dir.join("src/ddic/zorders.tabl.abap"), nested_tabl).unwrap();
        // Files inside ignored dirs must NEVER be loaded
        std::fs::write(tmp_dir.join(".git/zcl_bad_git.clas.abap"), nested_cls).unwrap();
        std::fs::write(tmp_dir.join("target/zcl_bad_target.clas.abap"), nested_cls).unwrap();
        std::fs::write(
            tmp_dir.join("node_modules/zcl_bad_nm.clas.abap"),
            nested_cls,
        )
        .unwrap();
        // Non-AFF file must remain untouched across sync/delete
        std::fs::write(tmp_dir.join("README.md"), "# Keep me\n").unwrap();

        // Direct `load_from_dir` verification
        let discovered = load_from_dir(&tmp_dir).unwrap();
        let discovered_names: Vec<&str> = discovered.iter().map(|(_, n, _)| n.as_str()).collect();
        assert_eq!(
            discovered_names,
            vec![
                "zorders.tabl.abap",
                "zcl_nested.clas.abap",
                "zcl_nested.clas.testclasses.abap",
            ]
        );

        let store = SessionStore::local(tmp_dir.clone()).unwrap();
        let state = AdtState::new(store, 4);
        let app = build_adt_router(state.clone());
        let cookie = establish_session(&app).await;

        // 1. Both nested objects loaded; ignored objects absent
        let get_cls = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/oo/classes/zcl_nested/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_cls.status(), StatusCode::OK);
        assert!(read_body(get_cls).await.contains("Nested"));

        let get_tests = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/oo/classes/zcl_nested/includes/testclasses")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_tests.status(), StatusCode::OK);
        assert!(read_body(get_tests).await.contains("ltcl_nested"));

        let get_tbl = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/ddic/tables/zorders/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_tbl.status(), StatusCode::OK);
        assert!(read_body(get_tbl).await.contains("define table zorders"));

        let ignored_cls = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sap/bc/adt/oo/classes/zcl_bad_git")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ignored_cls.status(), StatusCode::NOT_FOUND);

        // 2. PUT updates `src/zcl_nested.clas.abap` IN PLACE (no duplicate at root!)
        let edited_cls = nested_cls.replace("Nested", "UpdatedInPlace");
        let put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/sap/bc/adt/oo/classes/zcl_nested/source/main")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(edited_cls.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put.status(), StatusCode::OK);
        assert_eq!(
            std::fs::read_to_string(tmp_dir.join("src/zcl_nested.clas.abap")).unwrap(),
            edited_cls
        );
        assert!(!tmp_dir.join("zcl_nested.clas.abap").exists());

        // 3. DELETE removes BOTH `src/zcl_nested.clas.abap` and `src/zcl_nested.clas.testclasses.abap` from disk,
        //    leaving `src/ddic/zorders.tabl.abap` and `README.md` untouched!
        let del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/sap/bc/adt/oo/classes/zcl_nested")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::OK);
        assert!(!tmp_dir.join("src/zcl_nested.clas.abap").exists());
        assert!(
            !tmp_dir
                .join("src/zcl_nested.clas.testclasses.abap")
                .exists()
        );
        assert!(tmp_dir.join("src/ddic/zorders.tabl.abap").exists());
        assert!(tmp_dir.join("README.md").exists());

        // 4. `try_sync_local` surfaces I/O errors instead of swallowing them!
        //    Create a directory at the exact filename where a new class wants to write.
        std::fs::create_dir_all(tmp_dir.join("zcl_blocked.clas.abap")).unwrap();
        let create_blocked = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/sap/bc/adt/oo/classes")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(
                        r#"<class:abapClass adtcore:name="ZCL_BLOCKED" adtcore:description="Blocked"/>"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_blocked.status(), StatusCode::CREATED);
        let sid = cookie.split_once('=').unwrap().1;
        assert!(
            state.store.try_sync_local(Some(sid)).is_err(),
            "expected try_sync_local to return Err when target path is a directory"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
