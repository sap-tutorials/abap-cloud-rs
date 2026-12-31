//! Axum HTTP handlers for the SAP ADT REST/XML protocol (`SAPSE.adt-vscode` compatible).

use std::collections::HashMap;
use std::sync::Arc;

use abap_cloud_hir::{
    CloudDiagnostic, Severity, SourceFileInput, builtin_dmo_schemas, complete_at, document_symbols,
    find_definition_at, find_references_at, format_source, hover_at, lower_workspace,
    signature_help_at,
};
use abap_cloud_vm::{
    HttpRequestData, JsonKeyMode, RuntimeContext, Vm, VmConfig, compile_workspace,
};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::store::{
    AdtObject, AdtObjectType, AdtSession, AtcStoredFinding, DEFAULT_CLIENT, DEFAULT_LANGUAGE,
    DEFAULT_PACKAGE, DEFAULT_SYSTEM_ID, DEFAULT_USER_FULL_NAME, IncludeKind, LockCheckError,
    SessionStore, parse_aff_filename, validate_object_name,
};
use crate::xml::{
    UsageReferenceEntry, abapunit_result_xml, activation_xml, atc_background_run_status_xml,
    atc_customizing_xml, atc_run_xml, atc_variants_xml, atc_worklist_xml, check_reporters_xml,
    checkruns_xml, compatibility_graph_xml, completion_proposals_xml, datapreview_xml,
    discovery_xml, dmo_table_ddl_source, dmo_table_metadata_xml, elementinfo_xml, empty_feeds_xml,
    exception_resource_xml, extract_all_xml_attrs, extract_xml_attr, extract_xml_tag_text,
    http_session_xml, inactive_objects_xml, lock_result_xml, navigation_target_xml,
    nodestructure_dmo_tables_xml, nodestructure_objects_xml, nodestructure_packages_xml,
    object_metadata_xml, objectstructure_xml, package_metadata_xml, prettyprinter_settings_xml,
    quickfix_evaluation_xml, quickfix_mutation_xml, quicksearch_xml, repository_nodepath_xml,
    repository_typestructure_xml, signature_help_xml, srvd_sourcetypes_xml,
    syntax_check_result_xml, transportchecks_xml, usage_references_xml, validation_ok_xml,
    xml_unescape,
};

/// Shared ADT server state.
#[derive(Clone)]
pub struct AdtState {
    pub store: Arc<SessionStore>,
    pub exec_semaphore: Arc<Semaphore>,
}

impl AdtState {
    #[must_use]
    pub fn new(store: SessionStore, max_concurrent: usize) -> Self {
        Self {
            store: Arc::new(store),
            exec_semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }
}

/// Extract the `SAP_SESSIONID_PLG_100` (or any `SAP_SESSIONID*`) cookie value.
#[must_use]
pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().starts_with("SAP_SESSIONID")
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// Strictly validate that `redirect-url` targets `adt-ls`'s local loopback callback
/// (`http://localhost:<port>/adt/redirect` or `http://127.0.0.1:<port>/adt/redirect`).
/// Prevents Open Redirect abuse on public endpoints.
#[must_use]
pub fn is_valid_adt_loopback_redirect(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.contains('\\')
        || trimmed.contains('@')
    {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return false;
    };
    let Some((authority, path_and_query)) = rest.split_once('/') else {
        return false;
    };
    let Some((host, port_str)) = authority.split_once(':') else {
        return false;
    };
    if host != "localhost" && host != "127.0.0.1" {
        return false;
    }
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    let path_only = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(p, _)| p);
    path_only == "adt/redirect" || path_only.starts_with("adt/redirect/")
}

fn xml_response(
    status: StatusCode,
    content_type: &'static str,
    body: String,
    csrf: &str,
    etag: Option<&str>,
) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(v) = HeaderValue::from_str(csrf) {
        resp.headers_mut().insert("x-csrf-token", v);
    }
    if let Some(et) = etag
        && let Ok(v) = HeaderValue::from_str(et)
    {
        resp.headers_mut().insert(header::ETAG, v);
    }
    resp
}

fn plain_response(status: StatusCode, body: String, csrf: &str, etag: Option<&str>) -> Response {
    xml_response(status, "text/plain; charset=utf-8", body, csrf, etag)
}

fn adt_exception_response(
    status: StatusCode,
    exc_type: &str,
    message: &str,
    csrf: &str,
) -> Response {
    xml_response(
        status,
        "application/xml; charset=utf-8",
        exception_resource_xml(exc_type, message),
        csrf,
        None,
    )
}

fn lock_error_response(err: LockCheckError, csrf: &str) -> Response {
    match err {
        LockCheckError::Missing { .. } => adt_exception_response(
            StatusCode::LOCKED,
            "ExceptionResourceLockError",
            &err.message(),
            csrf,
        ),
        LockCheckError::Mismatch { .. } => adt_exception_response(
            StatusCode::FORBIDDEN,
            "ExceptionResourceInvalidLockHandle",
            &err.message(),
            csrf,
        ),
    }
}

fn extract_lock_handle(params: &HashMap<String, String>) -> Option<&str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("lockHandle"))
        .map(|(_, v)| v.as_str())
}

fn session_runtime_context(session: &AdtSession, headers: &HeaderMap) -> RuntimeContext {
    let mut roles = Vec::new();
    if let Some(raw_roles) = headers.get("x-roles").and_then(|v| v.to_str().ok()) {
        for part in raw_roles.split([';', ',']) {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                roles.push(trimmed.to_owned());
            }
        }
    }
    RuntimeContext {
        uname: Some(session.effective_uname()),
        mandt: Some(DEFAULT_CLIENT.to_owned()),
        sysid: Some(DEFAULT_SYSTEM_ID.to_owned()),
        roles,
        ..RuntimeContext::default()
    }
}

fn decode_adt_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b as char);
            i += 3;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out.trim().to_ascii_uppercase()
}

// ---------------------------------------------------------------------------
// 1. Auth, Session, System Information & Discovery
// ---------------------------------------------------------------------------

/// `GET /sap/bc/adt/core/http/reentranceticket?redirect-url=http://localhost:<port>/adt/redirect`
pub async fn reentranceticket_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if let Some(redir) = params.get("redirect-url")
        && !is_valid_adt_loopback_redirect(redir)
    {
        return (
            StatusCode::BAD_REQUEST,
            "Invalid redirect-url: only http://localhost:<port>/adt/redirect is permitted.",
        )
            .into_response();
    }

    let user_id = state
        .store
        .remote_backend()
        .and_then(|remote| crate::hmac::verify_user_headers(remote.api_key(), &headers));
    let ticket = state.store.issue_reentrance_ticket_for_user(user_id);

    if let Some(redir) = params.get("redirect-url") {
        let sep = if redir.contains('?') { '&' } else { '?' };
        let location = format!("{redir}{sep}reentrance-ticket={ticket}");
        let mut resp = StatusCode::FOUND.into_response();
        if let Ok(loc) = HeaderValue::from_str(&location) {
            resp.headers_mut().insert(header::LOCATION, loc);
        }
        return resp;
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        ticket,
    )
        .into_response()
}

/// `GET /sap/bc/adt/core/http/sessions`
pub async fn sessions_get_handler(State(state): State<AdtState>, headers: HeaderMap) -> Response {
    let ticket = headers.get("mysapsso2").and_then(|v| v.to_str().ok());
    let cookie_sid = extract_session_cookie(&headers);
    let (sid, csrf) = state
        .store
        .ensure_session_async(ticket, cookie_sid.as_deref())
        .await;

    let xml = http_session_xml(&sid);
    let mut resp = xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.core.http.session.v3+xml; charset=utf-8",
        xml,
        &csrf,
        None,
    );
    if let Ok(c1) = HeaderValue::from_str(&format!(
        "SAP_SESSIONID_{DEFAULT_SYSTEM_ID}_{DEFAULT_CLIENT}={sid}; Path=/; HttpOnly; SameSite=Lax"
    )) {
        resp.headers_mut().append(header::SET_COOKIE, c1);
    }
    if let Ok(c2) = HeaderValue::from_str(&format!(
        "sap-usercontext=sap-client={DEFAULT_CLIENT}; Path=/"
    )) {
        resp.headers_mut().append(header::SET_COOKIE, c2);
    }
    resp
}

/// `DELETE /sap/bc/adt/core/http/sessions/{id}`
pub async fn sessions_delete_handler(
    State(state): State<AdtState>,
    Path(id): Path<String>,
) -> Response {
    state.store.end_session_async(&id).await;
    StatusCode::OK.into_response()
}

/// `GET /sap/public/bc/icf/virtualhost` — ADT Cloud Project wizard host-discovery endpoint.
/// Returning `{}` tells Eclipse ADT & `SAPSE.adt-vscode` to use the entered host for both UI and API
/// when connecting directly (the portal AppRouter overrides this with `{ relatedUrls: { ui, api } }`
/// when fronted by a CDN that restricts `PUT`/`DELETE`).
pub async fn virtualhost_handler() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        "{}",
    )
        .into_response()
}

/// `GET /sap/bc/adt/feeds` — empty Atom feed for Eclipse ADT's `FeedsLogonListener`.
pub async fn feeds_handler(State(state): State<AdtState>, headers: HeaderMap) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    xml_response(
        StatusCode::OK,
        "application/atom+xml; type=feed; charset=utf-8",
        empty_feeds_xml(),
        &csrf,
        None,
    )
}

/// `GET /sap/public/bc/icf/logoff`
pub async fn logoff_handler(State(state): State<AdtState>, headers: HeaderMap) -> Response {
    if let Some(sid) = extract_session_cookie(&headers) {
        state.store.end_session_async(&sid).await;
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "logged off",
    )
        .into_response()
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct EvictUserPayload {
    user_id: String,
}

/// `POST /internal/adt/evict-user` — HMAC-protected internal cache eviction called by CAP.
/// Drops all in-RAM sessions for `userId` immediately **without** flushing stale buffers back.
pub async fn evict_user_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(remote) = state.store.remote_backend() else {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": "remote_persistence_not_configured" })),
        )
            .into_response();
    };
    if !crate::hmac::verify_service_request(
        remote.api_key(),
        "POST",
        "/internal/adt/evict-user",
        &headers,
        &body,
    ) {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": "invalid_signature" })),
        )
            .into_response();
    }

    let payload = match serde_json::from_slice::<EvictUserPayload>(&body) {
        Ok(p) if !p.user_id.trim().is_empty() => p,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({ "error": "invalid_request", "message": "userId is required" })),
            )
                .into_response();
        }
    };

    let evicted = state
        .store
        .evict_user_sessions_without_flush(payload.user_id.trim());
    (StatusCode::OK, axum::Json(json!({ "evicted": evicted }))).into_response()
}

/// `GET /sap/bc/adt/core/http/systeminformation`
pub async fn systeminformation_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (csrf, uname) = state.store.with_session(cookie_sid.as_deref(), |session| {
        (session.csrf_token.clone(), session.effective_uname())
    });
    let body = json!({
        "systemID": DEFAULT_SYSTEM_ID,
        "userName": uname,
        "userFullName": DEFAULT_USER_FULL_NAME,
        "client": DEFAULT_CLIENT,
        "language": DEFAULT_LANGUAGE,
    })
    .to_string();
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.core.http.systeminformation.v1+json; charset=utf-8",
        body,
        &csrf,
        None,
    )
}

/// `GET /sap/bc/adt/core/discovery` & `GET /sap/bc/adt/discovery`
pub async fn discovery_handler(State(state): State<AdtState>, headers: HeaderMap) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    xml_response(
        StatusCode::OK,
        "application/atomsvc+xml; charset=utf-8",
        discovery_xml(),
        &csrf,
        None,
    )
}

/// `GET /sap/bc/adt/compatibility/graph`
pub async fn compatibility_graph_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    xml_response(
        StatusCode::OK,
        "application/xml; charset=utf-8",
        compatibility_graph_xml(),
        &csrf,
        None,
    )
}

// ---------------------------------------------------------------------------
// 2. Repository Tree, Packages, Search & Local Transport Checks
// ---------------------------------------------------------------------------

/// `POST /sap/bc/adt/repository/nodestructure`
pub async fn nodestructure_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let body_str = String::from_utf8_lossy(&body);
    let node_key = extract_xml_tag_text(&body_str, "TV_NODEKEY");
    let parent_name = params
        .get("parent_name")
        .map(|s| decode_adt_name(s))
        .unwrap_or_default();

    let (csrf, xml) = state.store.with_session(cookie_sid.as_deref(), |session| {
        let csrf = session.csrf_token.clone();
        let xml = if parent_name.is_empty() {
            nodestructure_packages_xml()
        } else if parent_name == "/DMO/FLIGHT" {
            let schemas = builtin_dmo_schemas();
            nodestructure_dmo_tables_xml(&schemas, node_key.as_deref())
        } else if parent_name == DEFAULT_PACKAGE || parent_name == "$TMP" || parent_name == "ZLOCAL"
        {
            let objs: Vec<&AdtObject> = session.objects.values().collect();
            nodestructure_objects_xml(&objs, node_key.as_deref())
        } else {
            nodestructure_objects_xml(&[], node_key.as_deref())
        };
        (csrf, xml)
    });

    xml_response(
        StatusCode::OK,
        "application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.RepositoryObjectTreeContent",
        xml,
        &csrf,
        None,
    )
}

/// `GET /sap/bc/adt/packages/{name}`
pub async fn package_get_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    let up = decode_adt_name(&name);
    let desc = if up == "/DMO/FLIGHT" {
        "Flight Reference Scenario Tables (Read-Only)"
    } else {
        "ABAP Cloud Playground Package (Language Version 5)"
    };
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.packages.v2+xml; charset=utf-8",
        package_metadata_xml(&up, desc),
        &csrf,
        Some("\"1\""),
    )
}

/// `GET /sap/bc/adt/repository/informationsystem/search`
pub async fn quicksearch_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let raw_query = params
        .get("query")
        .map(String::as_str)
        .unwrap_or("*")
        .trim()
        .to_ascii_uppercase();
    let max_results = params
        .get("maxResults")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(50)
        .min(100);
    let obj_type_filter = params
        .get("objectType")
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();

    let (csrf, xml) = state.store.with_session(cookie_sid.as_deref(), |session| {
        let mut hits: Vec<(String, String, String, String, String)> = Vec::new();

        // Packages (`ZPLAYGROUND`, `ZLOCAL` default Eclipse Cloud favorite, and `$TMP` alias)
        if obj_type_filter.is_empty() || obj_type_filter.contains("DEVC") {
            if wildcard_match(&raw_query, DEFAULT_PACKAGE) {
                hits.push((
                    "/sap/bc/adt/packages/zplayground".into(),
                    "DEVC/K".into(),
                    DEFAULT_PACKAGE.into(),
                    DEFAULT_PACKAGE.into(),
                    "ABAP Cloud Playground Package".into(),
                ));
            }
            if wildcard_match(&raw_query, "ZLOCAL") {
                hits.push((
                    "/sap/bc/adt/packages/zlocal".into(),
                    "DEVC/K".into(),
                    "ZLOCAL".into(),
                    "ZLOCAL".into(),
                    "Local Cloud Package (mapped to ZPLAYGROUND)".into(),
                ));
            }
            if wildcard_match(&raw_query, "$TMP") {
                hits.push((
                    "/sap/bc/adt/packages/%24tmp".into(),
                    "DEVC/K".into(),
                    "$TMP".into(),
                    "$TMP".into(),
                    "Local Playground Package (mapped to ZPLAYGROUND)".into(),
                ));
            }
        }

        // Session workspace objects
        for obj in session.objects.values() {
            let type_ok = obj_type_filter.is_empty()
                || obj_type_filter.contains(obj.obj_type.short_type())
                || obj_type_filter.contains(obj.obj_type.adt_type())
                || (obj.obj_type == AdtObjectType::Ddls && obj_type_filter.contains("STOB"));
            if type_ok && wildcard_match(&raw_query, &obj.name) {
                hits.push((
                    obj.uri(),
                    obj.obj_type.adt_type().into(),
                    obj.name.clone(),
                    obj.package.clone(),
                    obj.description.clone(),
                ));
            }
        }

        // Read-only /DMO/* DDIC tables
        if obj_type_filter.is_empty() || obj_type_filter.contains("TABL") {
            for s in builtin_dmo_schemas() {
                if wildcard_match(&raw_query, &s.name) {
                    let encoded = s.name.to_ascii_lowercase().replace('/', "%2f");
                    hits.push((
                        format!("/sap/bc/adt/ddic/tables/{encoded}"),
                        "TABL/DT".into(),
                        s.name,
                        "/DMO/FLIGHT".into(),
                        "Pre-seeded /DMO/ Flight Reference Table".into(),
                    ));
                }
            }
        }

        hits.truncate(max_results);
        (session.csrf_token.clone(), quicksearch_xml(&hits))
    });

    xml_response(
        StatusCode::OK,
        "application/xml; charset=utf-8",
        xml,
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/cts/transportchecks`
pub async fn transportchecks_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    let body_str = String::from_utf8_lossy(&body);
    let pkg = extract_xml_tag_text(&body_str, "DEVCLASS")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_PACKAGE.to_owned());
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.transport.service.checkData",
        transportchecks_xml(&pkg),
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/repository/nodepath?uri=...` — maps an ADT URI to its package/category tree path.
pub async fn nodepath_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let raw_uri = params.get("uri").map(String::as_str).unwrap_or_default();

    let found = state.store.with_session(cookie_sid.as_deref(), |session| {
        let csrf = session.csrf_token.clone();
        if let Some(obj) = session.find_by_uri(raw_uri) {
            return Some((
                csrf,
                repository_nodepath_xml(
                    &obj.package,
                    &obj.uri(),
                    obj.obj_type.adt_type(),
                    &obj.name,
                    obj.obj_type.category_tag(),
                ),
            ));
        }
        // Also support read-only /DMO/* DDIC tables
        let lower = raw_uri.to_ascii_lowercase();
        if let Some(idx) = lower.find("/sap/bc/adt/ddic/tables/") {
            let seg = lower[idx + "/sap/bc/adt/ddic/tables/".len()..]
                .split(['/', '?', '#'])
                .next()
                .unwrap_or_default();
            let tbl_name = decode_adt_name(seg);
            if let Some(schema) = builtin_dmo_schemas()
                .into_iter()
                .find(|s| s.name == tbl_name)
            {
                let encoded = schema.name.to_ascii_lowercase().replace('/', "%2f");
                return Some((
                    csrf,
                    repository_nodepath_xml(
                        "/DMO/FLIGHT",
                        &format!("/sap/bc/adt/ddic/tables/{encoded}"),
                        "TABL/DT",
                        &schema.name,
                        "dictionary",
                    ),
                ));
            }
        }
        None
    });

    match found {
        Some((csrf, xml)) => xml_response(
            StatusCode::OK,
            "application/xml; charset=utf-8",
            xml,
            &csrf,
            None,
        ),
        None => (
            StatusCode::NOT_FOUND,
            format!("ADT URI `{raw_uri}` not found."),
        )
            .into_response(),
    }
}

/// `POST /sap/bc/adt/repository/typestructure` — Workbench Object Type Registry (`WbTypeRegistry`).
pub async fn typestructure_handler(State(state): State<AdtState>, headers: HeaderMap) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.RepositoryTypeList",
        repository_typestructure_xml(),
        &csrf,
        None,
    )
}

/// `GET /sap/bc/adt/ddic/srvd/sourcetypes` — Service Definition source types value list.
pub async fn srvd_sourcetypes_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.nameditems.v1+xml; charset=utf-8",
        srvd_sourcetypes_xml(),
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/oo/validation/objectname` & CDS/RAP creation validation endpoints.
pub async fn validation_objectname_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let objname = params
        .get("objname")
        .or_else(|| params.get("name"))
        .map(String::as_str)
        .unwrap_or_default();

    let validated = match validate_object_name(objname) {
        Ok(n) => n,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };

    let objtype = params
        .get("objtype")
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();

    let check = state.store.with_session(cookie_sid.as_deref(), |session| {
        let duplicate = session.objects.values().any(|o| {
            o.name == validated
                && (objtype.is_empty() || o.obj_type.adt_type().eq_ignore_ascii_case(&objtype))
        });
        if duplicate {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Object `{validated}` already exists in this playground session."),
            ));
        }
        if let Err(limit_err) = session.check_sandbox_limits(1, 0) {
            return Err((StatusCode::BAD_REQUEST, limit_err));
        }
        Ok(session.csrf_token.clone())
    });

    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let content_type = if accept.contains("com.sap.adt.StatusMessage") {
        "application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.StatusMessage"
    } else {
        "application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.oo.clifname.check"
    };

    match check {
        Ok(csrf) => xml_response(
            StatusCode::OK,
            content_type,
            validation_ok_xml(),
            &csrf,
            None,
        ),
        Err((status, msg)) => (status, msg).into_response(),
    }
}

// ---------------------------------------------------------------------------
// 3. Generic Object CRUD + LOCK/UNLOCK + Source/Include Read & Write
// ---------------------------------------------------------------------------

pub async fn create_object_typed(
    state: &AdtState,
    headers: &HeaderMap,
    obj_type: AdtObjectType,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(headers);
    let body_str = String::from_utf8_lossy(&body);
    let raw_name = extract_xml_attr(&body_str, "name").unwrap_or_default();
    let name = match validate_object_name(&raw_name) {
        Ok(n) => n,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let description = extract_xml_attr(&body_str, "description")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{} {name}", obj_type.type_label()));
    let pkg = extract_xml_attr(&body_str, "packageName")
        .or_else(|| {
            // Look for <adtcore:packageRef adtcore:name="...">
            body_str
                .find("packageRef")
                .and_then(|idx| extract_xml_attr(&body_str[idx..], "name"))
        })
        .unwrap_or_else(|| DEFAULT_PACKAGE.to_owned());

    let template = obj_type.default_template(&name);

    let res = state.store.with_session(cookie_sid.as_deref(), |session| {
        if session.get_object(obj_type, &name).is_some() {
            return Err((
                StatusCode::CONFLICT,
                format!("Object `{name}` already exists."),
            ));
        }
        if let Err(limit_err) = session.check_sandbox_limits(1, template.len()) {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, limit_err));
        }
        let obj = AdtObject::new(obj_type, &name, &pkg, &description, template);
        let (ct, xml) = object_metadata_xml(&obj);
        let etag = obj.etag();
        let location = obj.uri();
        session.insert_object(obj);
        let flush_info = session.can_flush_remote().then(|| {
            let flush_gen = session.mark_dirty();
            (session.id.clone(), flush_gen, session.remote_debounce_ms)
        });
        Ok((
            session.csrf_token.clone(),
            ct,
            xml,
            etag,
            location,
            flush_info,
        ))
    });

    match res {
        Ok((csrf, ct, xml, etag, location, flush_info)) => {
            if let Some((sid, flush_gen, debounce_ms)) = flush_info {
                state
                    .store
                    .schedule_debounced_flush(sid, flush_gen, debounce_ms);
            }
            let mut resp = xml_response(StatusCode::CREATED, ct, xml, &csrf, Some(&etag));
            if let Ok(loc) = HeaderValue::from_str(&location) {
                resp.headers_mut().insert(header::LOCATION, loc);
            }
            resp
        }
        Err((status, msg)) => (status, msg).into_response(),
    }
}

pub async fn get_object_typed(
    state: &AdtState,
    headers: &HeaderMap,
    obj_type: AdtObjectType,
    raw_name: &str,
) -> Response {
    let cookie_sid = extract_session_cookie(headers);
    let name = decode_adt_name(raw_name);
    let found = state.store.with_session(cookie_sid.as_deref(), |session| {
        let obj = session.get_object(obj_type, &name)?;
        let (ct, xml) = object_metadata_xml(obj);
        Some((session.csrf_token.clone(), ct, xml, obj.etag()))
    });

    match found {
        Some((csrf, ct, xml, etag)) => xml_response(StatusCode::OK, ct, xml, &csrf, Some(&etag)),
        None => (StatusCode::NOT_FOUND, format!("Object `{name}` not found.")).into_response(),
    }
}

pub async fn post_object_action_typed(
    state: &AdtState,
    headers: &HeaderMap,
    obj_type: AdtObjectType,
    raw_name: &str,
    params: &HashMap<String, String>,
) -> Response {
    let cookie_sid = extract_session_cookie(headers);
    let name = decode_adt_name(raw_name);
    let action = params
        .get("_action")
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();

    let provided_lock = extract_lock_handle(params).map(str::to_owned);

    let res = state.store.with_session(cookie_sid.as_deref(), |session| {
        let csrf = session.csrf_token.clone();
        let Some(obj) = session.get_object_mut(obj_type, &name) else {
            return Err(Err((
                StatusCode::NOT_FOUND,
                format!("Object `{name}` not found."),
            )));
        };
        match action.as_str() {
            "LOCK" => {
                let handle = format!("PLG_LOCK_{}", Uuid::new_v4().simple());
                obj.lock_handle = Some(handle.clone());
                Ok((
                    csrf,
                    "application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.lock.result",
                    lock_result_xml(&handle),
                ))
            }
            "UNLOCK" => {
                if let Some(ref provided) = provided_lock
                    && let Err(lock_err) = obj.verify_lock_handle(Some(provided.as_str()))
                {
                    return Err(Ok((csrf, lock_err)));
                }
                obj.lock_handle = None;
                Ok((csrf, "text/plain; charset=utf-8", String::new()))
            }
            other => Err(Err((
                StatusCode::BAD_REQUEST,
                format!("Unsupported ADT object action `{other}`."),
            ))),
        }
    });

    match res {
        Ok((csrf, ct, body)) => xml_response(StatusCode::OK, ct, body, &csrf, None),
        Err(Ok((csrf, lock_err))) => lock_error_response(lock_err, &csrf),
        Err(Err((status, msg))) => (status, msg).into_response(),
    }
}

pub async fn delete_object_typed(
    state: &AdtState,
    headers: &HeaderMap,
    obj_type: AdtObjectType,
    raw_name: &str,
    params: &HashMap<String, String>,
) -> Response {
    let cookie_sid = extract_session_cookie(headers);
    let name = decode_adt_name(raw_name);
    let provided_lock = extract_lock_handle(params).map(str::to_owned);

    let res = state.store.with_session(cookie_sid.as_deref(), |session| {
        let csrf = session.csrf_token.clone();
        let Some(obj) = session.get_object(obj_type, &name) else {
            return Err(Err((
                StatusCode::NOT_FOUND,
                format!("Object `{name}` not found."),
            )));
        };
        if let Err(lock_err) = obj.verify_lock_handle(provided_lock.as_deref()) {
            return Err(Ok((csrf, lock_err)));
        }
        session.remove_object(obj_type, &name);
        let flush_info = session.can_flush_remote().then(|| {
            let flush_gen = session.mark_dirty();
            (session.id.clone(), flush_gen, session.remote_debounce_ms)
        });
        Ok((csrf, flush_info))
    });
    match res {
        Ok((csrf, flush_info)) => {
            if let Some((sid, flush_gen, debounce_ms)) = flush_info {
                state
                    .store
                    .schedule_debounced_flush(sid, flush_gen, debounce_ms);
            }
            plain_response(StatusCode::OK, String::new(), &csrf, None)
        }
        Err(Ok((csrf, lock_err))) => lock_error_response(lock_err, &csrf),
        Err(Err((status, msg))) => (status, msg).into_response(),
    }
}

pub async fn get_source_typed(
    state: &AdtState,
    headers: &HeaderMap,
    obj_type: AdtObjectType,
    raw_name: &str,
    include: IncludeKind,
    params: &HashMap<String, String>,
) -> Response {
    let cookie_sid = extract_session_cookie(headers);
    let name = decode_adt_name(raw_name);
    let version = params
        .get("version")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "workingarea".to_owned());
    let prefer_inactive = version != "active";

    let found = state.store.with_session(cookie_sid.as_deref(), |session| {
        let obj = session.get_object(obj_type, &name)?;
        let text = obj.read_include(include, prefer_inactive);
        Some((session.csrf_token.clone(), text, obj.etag()))
    });

    match found {
        Some((csrf, text, etag)) => plain_response(StatusCode::OK, text, &csrf, Some(&etag)),
        None => (StatusCode::NOT_FOUND, format!("Object `{name}` not found.")).into_response(),
    }
}

pub async fn put_source_typed(
    state: &AdtState,
    headers: &HeaderMap,
    obj_type: AdtObjectType,
    raw_name: &str,
    include: IncludeKind,
    params: &HashMap<String, String>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(headers);
    let name = decode_adt_name(raw_name);
    let provided_lock = extract_lock_handle(params).map(str::to_owned);
    let content = match String::from_utf8(body.to_vec()) {
        Ok(s) => s,
        Err(_) => return (StatusCode::BAD_REQUEST, "Source must be valid UTF-8.").into_response(),
    };

    let res = state.store.with_session(cookie_sid.as_deref(), |session| {
        if let Err(limit_err) = session.check_sandbox_limits(0, content.len()) {
            return Err(Err((StatusCode::PAYLOAD_TOO_LARGE, limit_err)));
        }
        let csrf = session.csrf_token.clone();
        let Some(obj) = session.get_object_mut(obj_type, &name) else {
            return Err(Err((
                StatusCode::NOT_FOUND,
                format!("Object `{name}` not found."),
            )));
        };
        if let Err(lock_err) = obj.verify_lock_handle(provided_lock.as_deref()) {
            return Err(Ok((csrf, lock_err)));
        }
        obj.write_include(include, content);
        let etag = obj.etag();
        let flush_info = session.can_flush_remote().then(|| {
            let flush_gen = session.mark_dirty();
            (session.id.clone(), flush_gen, session.remote_debounce_ms)
        });
        Ok((csrf, etag, flush_info))
    });

    match res {
        Ok((csrf, etag, flush_info)) => {
            if let Some((sid, flush_gen, debounce_ms)) = flush_info {
                state
                    .store
                    .schedule_debounced_flush(sid, flush_gen, debounce_ms);
            }
            plain_response(StatusCode::OK, String::new(), &csrf, Some(&etag))
        }
        Err(Ok((csrf, lock_err))) => lock_error_response(lock_err, &csrf),
        Err(Err((status, msg))) => (status, msg).into_response(),
    }
}

/// `POST /sap/bc/adt/.../source/main?_action=CHECK&TRANSPORT_URIS=X` (legacy `SyntaxCheckService`).
pub async fn post_source_action_typed(
    state: &AdtState,
    headers: &HeaderMap,
    obj_type: AdtObjectType,
    raw_name: &str,
    include: IncludeKind,
    params: &HashMap<String, String>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(headers);
    let name = decode_adt_name(raw_name);
    let action = params
        .get("_action")
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();

    if action != "CHECK" {
        return (
            StatusCode::BAD_REQUEST,
            format!("Unsupported ADT source action `{action}`."),
        )
            .into_response();
    }

    let body_str = String::from_utf8_lossy(&body).into_owned();
    let dirty_entries = extract_source_list_entries(&body_str);
    let source_uri = match include {
        IncludeKind::Main => format!("{}/source/main", obj_type.object_uri(&name)),
        IncludeKind::TestClasses => format!("{}/includes/testclasses", obj_type.object_uri(&name)),
        IncludeKind::LocalsDef => format!("{}/includes/definitions", obj_type.object_uri(&name)),
        IncludeKind::LocalsImp => {
            format!("{}/includes/implementations", obj_type.object_uri(&name))
        }
    };

    let found = state.store.with_session(cookie_sid.as_deref(), |session| {
        let obj = session.get_object(obj_type, &name)?;
        let prefix = format!("{}.", obj.name.to_ascii_lowercase());
        let mut files = session.collect_source_files(true);
        for (ident_uri, content) in &dirty_entries {
            overlay_source_buffer(session, &mut files, ident_uri, content);
        }
        Some((session.csrf_token.clone(), files, prefix))
    });

    let Some((csrf, files, prefix)) = found else {
        return (StatusCode::NOT_FOUND, format!("Object `{name}` not found.")).into_response();
    };

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let diags = tokio::task::spawn_blocking(move || {
        let ws = lower_workspace(&files);
        filter_diags_for_prefix(ws.diagnostics, Some(&prefix))
    })
    .await
    .unwrap_or_default();

    xml_response(
        StatusCode::OK,
        "application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.SyntaxCheckResult",
        syntax_check_result_xml(&source_uri, &diags),
        &csrf,
        None,
    )
}

// Concrete thin route wrappers per ADT object type

pub async fn clas_create(State(st): State<AdtState>, h: HeaderMap, b: Bytes) -> Response {
    create_object_typed(&st, &h, AdtObjectType::Clas, b).await
}
pub async fn clas_get(State(st): State<AdtState>, h: HeaderMap, Path(n): Path<String>) -> Response {
    get_object_typed(&st, &h, AdtObjectType::Clas, &n).await
}
pub async fn clas_post(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    post_object_action_typed(&st, &h, AdtObjectType::Clas, &n, &q).await
}
pub async fn clas_delete(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    delete_object_typed(&st, &h, AdtObjectType::Clas, &n, &q).await
}
pub async fn clas_get_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    get_source_typed(&st, &h, AdtObjectType::Clas, &n, IncludeKind::Main, &q).await
}
pub async fn clas_put_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    b: Bytes,
) -> Response {
    put_source_typed(&st, &h, AdtObjectType::Clas, &n, IncludeKind::Main, &q, b).await
}
pub async fn clas_post_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    b: Bytes,
) -> Response {
    post_source_action_typed(&st, &h, AdtObjectType::Clas, &n, IncludeKind::Main, &q, b).await
}
pub async fn clas_get_include(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path((n, inc)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(kind) = IncludeKind::from_adt_segment(&inc) else {
        return (StatusCode::NOT_FOUND, format!("Unknown include `{inc}`.")).into_response();
    };
    get_source_typed(&st, &h, AdtObjectType::Clas, &n, kind, &q).await
}
pub async fn clas_put_include(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path((n, inc)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
    b: Bytes,
) -> Response {
    let Some(kind) = IncludeKind::from_adt_segment(&inc) else {
        return (StatusCode::NOT_FOUND, format!("Unknown include `{inc}`.")).into_response();
    };
    put_source_typed(&st, &h, AdtObjectType::Clas, &n, kind, &q, b).await
}
pub async fn clas_post_include(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path((n, inc)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
    b: Bytes,
) -> Response {
    let Some(kind) = IncludeKind::from_adt_segment(&inc) else {
        return (StatusCode::NOT_FOUND, format!("Unknown include `{inc}`.")).into_response();
    };
    post_source_action_typed(&st, &h, AdtObjectType::Clas, &n, kind, &q, b).await
}

macro_rules! define_adt_object_handlers {
    (
        $create:ident, $get:ident, $post:ident, $delete:ident,
        $get_main:ident, $put_main:ident, $post_main:ident, $objectstructure:ident,
        $variant:expr
    ) => {
        pub async fn $create(State(st): State<AdtState>, h: HeaderMap, b: Bytes) -> Response {
            create_object_typed(&st, &h, $variant, b).await
        }
        pub async fn $get(
            State(st): State<AdtState>,
            h: HeaderMap,
            Path(n): Path<String>,
        ) -> Response {
            get_object_typed(&st, &h, $variant, &n).await
        }
        pub async fn $post(
            State(st): State<AdtState>,
            h: HeaderMap,
            Path(n): Path<String>,
            Query(q): Query<HashMap<String, String>>,
        ) -> Response {
            post_object_action_typed(&st, &h, $variant, &n, &q).await
        }
        pub async fn $delete(
            State(st): State<AdtState>,
            h: HeaderMap,
            Path(n): Path<String>,
            Query(q): Query<HashMap<String, String>>,
        ) -> Response {
            delete_object_typed(&st, &h, $variant, &n, &q).await
        }
        pub async fn $get_main(
            State(st): State<AdtState>,
            h: HeaderMap,
            Path(n): Path<String>,
            Query(q): Query<HashMap<String, String>>,
        ) -> Response {
            get_source_typed(&st, &h, $variant, &n, IncludeKind::Main, &q).await
        }
        pub async fn $put_main(
            State(st): State<AdtState>,
            h: HeaderMap,
            Path(n): Path<String>,
            Query(q): Query<HashMap<String, String>>,
            b: Bytes,
        ) -> Response {
            put_source_typed(&st, &h, $variant, &n, IncludeKind::Main, &q, b).await
        }
        pub async fn $post_main(
            State(st): State<AdtState>,
            h: HeaderMap,
            Path(n): Path<String>,
            Query(q): Query<HashMap<String, String>>,
            b: Bytes,
        ) -> Response {
            post_source_action_typed(&st, &h, $variant, &n, IncludeKind::Main, &q, b).await
        }
        pub async fn $objectstructure(
            State(st): State<AdtState>,
            h: HeaderMap,
            Path(n): Path<String>,
            Query(q): Query<HashMap<String, String>>,
        ) -> Response {
            objectstructure_typed(&st, &h, $variant, &n, &q).await
        }
    };
}

define_adt_object_handlers!(
    intf_create,
    intf_get,
    intf_post,
    intf_delete,
    intf_get_main,
    intf_put_main,
    intf_post_main,
    intf_objectstructure_handler,
    AdtObjectType::Intf
);
define_adt_object_handlers!(
    ddls_create,
    ddls_get,
    ddls_post,
    ddls_delete,
    ddls_get_main,
    ddls_put_main,
    ddls_post_main,
    ddls_objectstructure_handler,
    AdtObjectType::Ddls
);
define_adt_object_handlers!(
    bdef_create,
    bdef_get,
    bdef_post,
    bdef_delete,
    bdef_get_main,
    bdef_put_main,
    bdef_post_main,
    bdef_objectstructure_handler,
    AdtObjectType::Bdef
);
define_adt_object_handlers!(
    srvd_create,
    srvd_get,
    srvd_post,
    srvd_delete,
    srvd_get_main,
    srvd_put_main,
    srvd_post_main,
    srvd_objectstructure_handler,
    AdtObjectType::Srvd
);
define_adt_object_handlers!(
    ddlx_create,
    ddlx_get,
    ddlx_post,
    ddlx_delete,
    ddlx_get_main,
    ddlx_put_main,
    ddlx_post_main,
    ddlx_objectstructure_handler,
    AdtObjectType::Ddlx
);
define_adt_object_handlers!(
    dcls_create,
    dcls_get,
    dcls_post,
    dcls_delete,
    dcls_get_main,
    dcls_put_main,
    dcls_post_main,
    dcls_objectstructure_handler,
    AdtObjectType::Dcls
);
define_adt_object_handlers!(
    dtel_create,
    dtel_get,
    dtel_post,
    dtel_delete,
    dtel_get_main,
    dtel_put_main,
    dtel_post_main,
    dtel_objectstructure_handler,
    AdtObjectType::Dtel
);
define_adt_object_handlers!(
    doma_create,
    doma_get,
    doma_post,
    doma_delete,
    doma_get_main,
    doma_put_main,
    doma_post_main,
    doma_objectstructure_handler,
    AdtObjectType::Doma
);
define_adt_object_handlers!(
    stru_create,
    stru_get,
    stru_post,
    stru_delete,
    stru_get_main,
    stru_put_main,
    stru_post_main,
    stru_objectstructure_handler,
    AdtObjectType::Stru
);
define_adt_object_handlers!(
    msag_create,
    msag_get,
    msag_post,
    msag_delete,
    msag_get_main,
    msag_put_main,
    msag_post_main,
    msag_objectstructure_handler,
    AdtObjectType::Msag
);
define_adt_object_handlers!(
    srvb_create,
    srvb_get,
    srvb_post,
    srvb_delete,
    srvb_get_main,
    srvb_put_main,
    srvb_post_main,
    srvb_objectstructure_handler,
    AdtObjectType::Srvb
);

// DDIC Database Tables (`TABL`): full CRUD for customer `Z*`/`Y*` tables + seamless read-only fallback for built-in `/DMO/*` reference tables.

pub async fn tabl_create(State(st): State<AdtState>, h: HeaderMap, b: Bytes) -> Response {
    create_object_typed(&st, &h, AdtObjectType::Tabl, b).await
}

/// Customer `Z*`/`Y*` `TABL` or read-only `/DMO/*` DDIC table metadata (`GET /sap/bc/adt/ddic/tables/{name}`).
pub async fn ddic_table_get(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let name = decode_adt_name(&raw_name);
    let (csrf, custom_found) = state.store.with_session(cookie_sid.as_deref(), |session| {
        let found = session.get_object(AdtObjectType::Tabl, &name).map(|obj| {
            let (ct, xml) = object_metadata_xml(obj);
            (ct, xml, obj.etag())
        });
        (session.csrf_token.clone(), found)
    });
    if let Some((ct, xml, etag)) = custom_found {
        return xml_response(StatusCode::OK, ct, xml, &csrf, Some(&etag));
    }
    let Some(schema) = builtin_dmo_schemas().into_iter().find(|s| s.name == name) else {
        return (StatusCode::NOT_FOUND, format!("Table `{name}` not found.")).into_response();
    };
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.blues.v1+xml; charset=utf-8",
        dmo_table_metadata_xml(&schema),
        &csrf,
        Some("\"1\""),
    )
}

pub async fn tabl_post(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let name = decode_adt_name(&raw_name);
    let (csrf, has_custom) = state.store.with_session(cookie_sid.as_deref(), |session| {
        (
            session.csrf_token.clone(),
            session.get_object(AdtObjectType::Tabl, &name).is_some(),
        )
    });
    if has_custom {
        return post_object_action_typed(&state, &headers, AdtObjectType::Tabl, &raw_name, &params)
            .await;
    }
    if builtin_dmo_schemas().iter().any(|s| s.name == name) {
        return adt_exception_response(
            StatusCode::FORBIDDEN,
            "ExceptionResourceReadOnly",
            &format!("Built-in `/DMO/*` reference table `{name}` is read-only."),
            &csrf,
        );
    }
    (StatusCode::NOT_FOUND, format!("Table `{name}` not found.")).into_response()
}

pub async fn tabl_delete(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let name = decode_adt_name(&raw_name);
    let (csrf, has_custom) = state.store.with_session(cookie_sid.as_deref(), |session| {
        (
            session.csrf_token.clone(),
            session.get_object(AdtObjectType::Tabl, &name).is_some(),
        )
    });
    if has_custom {
        return delete_object_typed(&state, &headers, AdtObjectType::Tabl, &raw_name, &params)
            .await;
    }
    if builtin_dmo_schemas().iter().any(|s| s.name == name) {
        return adt_exception_response(
            StatusCode::FORBIDDEN,
            "ExceptionResourceReadOnly",
            &format!(
                "Built-in `/DMO/*` reference table `{name}` is read-only and cannot be deleted."
            ),
            &csrf,
        );
    }
    (StatusCode::NOT_FOUND, format!("Table `{name}` not found.")).into_response()
}

/// Customer `Z*`/`Y*` `TABL` or read-only `/DMO/*` DDIC table DDL source (`GET /sap/bc/adt/ddic/tables/{name}/source/main`).
pub async fn ddic_table_get_main(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let name = decode_adt_name(&raw_name);
    let version = params
        .get("version")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "workingarea".to_owned());
    let prefer_inactive = version != "active";

    let (csrf, custom_found) = state.store.with_session(cookie_sid.as_deref(), |session| {
        let found = session.get_object(AdtObjectType::Tabl, &name).map(|obj| {
            (
                obj.read_include(IncludeKind::Main, prefer_inactive),
                obj.etag(),
            )
        });
        (session.csrf_token.clone(), found)
    });
    if let Some((text, etag)) = custom_found {
        return plain_response(StatusCode::OK, text, &csrf, Some(&etag));
    }
    let Some(schema) = builtin_dmo_schemas().into_iter().find(|s| s.name == name) else {
        return (StatusCode::NOT_FOUND, format!("Table `{name}` not found.")).into_response();
    };
    plain_response(
        StatusCode::OK,
        dmo_table_ddl_source(&schema),
        &csrf,
        Some("\"1\""),
    )
}

pub async fn tabl_put_main(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let name = decode_adt_name(&raw_name);
    let (csrf, has_custom) = state.store.with_session(cookie_sid.as_deref(), |session| {
        (
            session.csrf_token.clone(),
            session.get_object(AdtObjectType::Tabl, &name).is_some(),
        )
    });
    if has_custom {
        return put_source_typed(
            &state,
            &headers,
            AdtObjectType::Tabl,
            &raw_name,
            IncludeKind::Main,
            &params,
            body,
        )
        .await;
    }
    if builtin_dmo_schemas().iter().any(|s| s.name == name) {
        return adt_exception_response(
            StatusCode::FORBIDDEN,
            "ExceptionResourceReadOnly",
            &format!("Built-in `/DMO/*` reference table `{name}` is read-only."),
            &csrf,
        );
    }
    (StatusCode::NOT_FOUND, format!("Table `{name}` not found.")).into_response()
}

/// Customer `Z*`/`Y*` `TABL` or read-only `/DMO/*` DDIC table syntax check (`POST /sap/bc/adt/ddic/tables/{name}/source/main?_action=CHECK`).
pub async fn ddic_table_post_main(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let name = decode_adt_name(&raw_name);
    let (csrf, has_custom) = state.store.with_session(cookie_sid.as_deref(), |session| {
        (
            session.csrf_token.clone(),
            session.get_object(AdtObjectType::Tabl, &name).is_some(),
        )
    });
    if has_custom {
        return post_source_action_typed(
            &state,
            &headers,
            AdtObjectType::Tabl,
            &raw_name,
            IncludeKind::Main,
            &params,
            body,
        )
        .await;
    }
    let action = params
        .get("_action")
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();
    if action != "CHECK" {
        return (
            StatusCode::BAD_REQUEST,
            format!("Unsupported ADT table source action `{action}`."),
        )
            .into_response();
    }
    let Some(schema) = builtin_dmo_schemas().into_iter().find(|s| s.name == name) else {
        return (StatusCode::NOT_FOUND, format!("Table `{name}` not found.")).into_response();
    };
    let encoded = schema.name.to_ascii_lowercase().replace('/', "%2f");
    let source_uri = format!("/sap/bc/adt/ddic/tables/{encoded}/source/main");
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.SyntaxCheckResult",
        syntax_check_result_xml(&source_uri, &[]),
        &csrf,
        None,
    )
}

pub async fn tabl_objectstructure_handler(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    objectstructure_typed(&st, &h, AdtObjectType::Tabl, &n, &q).await
}

// ---------------------------------------------------------------------------
// 4. Checkruns, Activation, Pretty Printer, F9 ClassRun, ABAP Unit & Data Preview
// ---------------------------------------------------------------------------

/// `GET /sap/bc/adt/checkruns/reporters` — lists supported checkrun object types.
pub async fn checkruns_reporters_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.reporters+xml; charset=utf-8",
        check_reporters_xml(),
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/checkruns` — runs `abap_cloud_hir::lower_workspace` + Gatekeeper v5.
pub async fn checkruns_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let body_str = String::from_utf8_lossy(&body).into_owned();
    let triggering_uri = extract_xml_attr(&body_str, "uri")
        .unwrap_or_else(|| "/sap/bc/adt/oo/classes/zcl_demo_hello".to_owned());
    let artifacts = extract_checkrun_artifacts(&body_str);

    let (csrf, files, target_file_prefix) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            let prefix = session
                .find_by_uri(&triggering_uri)
                .map(|o| format!("{}.", o.name.to_ascii_lowercase()));
            let mut files = session.collect_source_files(true);
            for (art_uri, content) in &artifacts {
                overlay_source_buffer(session, &mut files, art_uri, content);
            }
            (session.csrf_token.clone(), files, prefix)
        });

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let diags = tokio::task::spawn_blocking(move || {
        let ws = lower_workspace(&files);
        filter_diags_for_prefix(ws.diagnostics, target_file_prefix.as_deref())
    })
    .await
    .unwrap_or_default();

    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.checkmessages+xml; charset=utf-8",
        checkruns_xml(&triggering_uri, &diags),
        &csrf,
        None,
    )
}

/// `GET /sap/bc/adt/activation/inactiveobjects`
pub async fn inactive_objects_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (csrf, xml) = state.store.with_session(cookie_sid.as_deref(), |session| {
        let objs: Vec<&AdtObject> = session.objects.values().collect();
        (session.csrf_token.clone(), inactive_objects_xml(&objs))
    });
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.inactivectsobjects.v1+xml; charset=utf-8",
        xml,
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/activation` — lowers & compiles workspace; promotes inactive buffers on success.
pub async fn activation_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let body_str = String::from_utf8_lossy(&body).into_owned();
    let uris = extract_all_xml_attrs(&body_str, "uri");

    let (csrf, files) = state.store.with_session(cookie_sid.as_deref(), |session| {
        (
            session.csrf_token.clone(),
            session.collect_source_files(true),
        )
    });

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let diags = tokio::task::spawn_blocking(move || {
        let ws = lower_workspace(&files);
        if !ws.has_errors() {
            let _ = compile_workspace(&ws);
        }
        ws.diagnostics
    })
    .await
    .unwrap_or_default();

    let has_errors = diags.iter().any(|d| d.severity == Severity::Error);
    if !has_errors {
        let sid_to_flush = state.store.with_session(cookie_sid.as_deref(), |session| {
            if uris.is_empty() {
                for obj in session.objects.values_mut() {
                    obj.promote_to_active();
                }
            } else {
                for u in &uris {
                    if let Some(obj) = session.find_by_uri_mut(u) {
                        obj.promote_to_active();
                    }
                }
            }
            if session.can_flush_remote() {
                session.mark_dirty();
                Some(session.id.clone())
            } else {
                None
            }
        });
        if let Some(sid) = sid_to_flush {
            state.store.flush_session_now(&sid).await;
        }
    }

    xml_response(
        StatusCode::OK,
        "application/xml; charset=utf-8",
        activation_xml(&diags),
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/oo/classrun/{name}` — `F9` Console Run via `abap_cloud_vm::Vm::execute(false)`.
pub async fn classrun_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let target_class = decode_adt_name(&raw_name);

    let (csrf, files, exists, runtime_ctx) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            let exists = session
                .get_object(AdtObjectType::Clas, &target_class)
                .is_some();
            (
                session.csrf_token.clone(),
                session.collect_source_files(true),
                exists,
                session_runtime_context(session, &headers),
            )
        });

    if !exists {
        return (
            StatusCode::NOT_FOUND,
            format!("Class `{target_class}` not found."),
        )
            .into_response();
    }

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let output = tokio::task::spawn_blocking(move || {
        let mut ws = lower_workspace(&files);
        if ws.has_errors() {
            let mut err_text = String::from("Compilation failed:\n");
            for d in &ws.diagnostics {
                err_text.push_str(&format!(
                    "  {}:{}:{}: [{}] {}\n",
                    d.loc.file, d.loc.line, d.loc.column, d.code, d.message
                ));
            }
            return err_text;
        }
        ws.entrypoint_class = Some(target_class);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &runtime_ctx);
        let exec = vm.execute(false);
        let mut out = exec.console.plain_text();
        if let Some(rt_err) = exec.runtime_error {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&format!(
                "Runtime Error [{}]: {}\n",
                rt_err.exception_class, rt_err.message
            ));
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
    })
    .await
    .unwrap_or_else(|e| format!("Internal execution error: {e}\n"));

    plain_response(StatusCode::OK, output, &csrf, None)
}

/// `POST /sap/bc/adt/abapunit/testruns` — ABAP Unit execution via `Vm::execute(true)`.
pub async fn abapunit_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let body_str = String::from_utf8_lossy(&body).into_owned();
    let target_uri = extract_xml_attr(&body_str, "uri")
        .unwrap_or_else(|| "/sap/bc/adt/oo/classes/zcl_demo_hello".to_owned());

    let (csrf, files, program_uri, program_name, runtime_ctx) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            let (uri, name) = session
                .find_by_uri(&target_uri)
                .map(|o| (o.uri(), o.name.clone()))
                .unwrap_or_else(|| (target_uri.clone(), "ZCL_DEMO_HELLO".to_owned()));
            (
                session.csrf_token.clone(),
                session.collect_source_files(true),
                uri,
                name,
                session_runtime_context(session, &headers),
            )
        });

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let results = tokio::task::spawn_blocking(move || {
        let ws = lower_workspace(&files);
        if ws.has_errors() {
            return Vec::new();
        }
        let prog = compile_workspace(&ws);
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &runtime_ctx);
        let exec = vm.execute(true);
        exec.unit_tests
    })
    .await
    .unwrap_or_default();

    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.abapunit.testruns.result.v2+xml; charset=utf-8",
        abapunit_result_xml(&program_uri, &program_name, &results),
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/abapsource/prettyprinter` & `/prettyprinter/format` — `Shift+F1` ABAP/CDS formatter.
pub async fn prettyprinter_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    let src = String::from_utf8_lossy(&body);
    let formatted = format_source("source.clas.abap", &src);
    plain_response(StatusCode::OK, formatted, &csrf, None)
}

/// `GET /sap/bc/adt/abapsource/prettyprinter/settings`
pub async fn prettyprinter_settings_get_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (csrf, xml) = state.store.with_session(cookie_sid.as_deref(), |session| {
        (
            session.csrf_token.clone(),
            prettyprinter_settings_xml(
                session.pretty_printer_indentation,
                &session.pretty_printer_style,
            ),
        )
    });
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.ppsettings+xml; charset=utf-8",
        xml,
        &csrf,
        None,
    )
}

/// `PUT /sap/bc/adt/abapsource/prettyprinter/settings`
pub async fn prettyprinter_settings_put_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let body_str = String::from_utf8_lossy(&body);
    let indent = extract_xml_attr(&body_str, "indentation")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(true);
    let style = extract_xml_attr(&body_str, "style").unwrap_or_else(|| "keywordUpper".to_owned());

    let csrf = state.store.with_session(cookie_sid.as_deref(), |session| {
        session.pretty_printer_indentation = indent;
        session.pretty_printer_style = style;
        session.csrf_token.clone()
    });
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.StatusMessage",
        validation_ok_xml(),
        &csrf,
        None,
    )
}

// ---------------------------------------------------------------------------
// 5. Phase 2: Code Intelligence (Completion, Hover ElementInfo, Object Structure)
// ---------------------------------------------------------------------------

/// `POST /sap/bc/adt/abapsource/codecompletion/proposal?uri=...#start=L,C`
pub async fn codecompletion_proposal_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let uri = params.get("uri").map(String::as_str).unwrap_or("");
    let body_src = String::from_utf8_lossy(&body).into_owned();
    let (base_uri, line, col) = parse_adt_uri_position(uri);

    let (csrf, mut files, active_file) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            let active = resolve_active_aff_name(session, &base_uri);
            (
                session.csrf_token.clone(),
                session.collect_source_files(true),
                active,
            )
        });

    // Replace active buffer with unsaved editor source sent in POST body when non-empty.
    if !body_src.is_empty() {
        override_workspace_file(&mut files, &active_file, body_src);
    }
    let active_content = files
        .iter()
        .find(|f| f.name == active_file)
        .map(|f| f.content.as_str())
        .unwrap_or("");
    let utf16_offset = line_col_to_utf16_offset(active_content, line, col);

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let comp = tokio::task::spawn_blocking(move || complete_at(&files, &active_file, utf16_offset))
        .await
        .unwrap_or_else(|_| abap_cloud_hir::CompletionResponse {
            from_utf16: utf16_offset,
            to_utf16: utf16_offset,
            items: Vec::new(),
        });

    xml_response(
        StatusCode::OK,
        "application/vnd.sap.as+xml; charset=utf-8; dataname=com.sap.adt.abapsource.codecompletion.proposal",
        completion_proposals_xml(&comp),
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/abapsource/codecompletion/insertion?uri=...&patternKey=...`
pub async fn codecompletion_insertion_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let uri = params.get("uri").map(String::as_str).unwrap_or("");
    let pattern_key = params
        .get("patternKey")
        .map(String::as_str)
        .unwrap_or("")
        .to_owned();
    let body_src = String::from_utf8_lossy(&body).into_owned();
    let (base_uri, line, col) = parse_adt_uri_position(uri);

    let (csrf, mut files, active_file) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            let active = resolve_active_aff_name(session, &base_uri);
            (
                session.csrf_token.clone(),
                session.collect_source_files(true),
                active,
            )
        });
    if !body_src.is_empty() {
        override_workspace_file(&mut files, &active_file, body_src);
    }
    let active_content = files
        .iter()
        .find(|f| f.name == active_file)
        .map(|f| f.content.as_str())
        .unwrap_or("");
    let utf16_offset = line_col_to_utf16_offset(active_content, line, col);

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let insertion = tokio::task::spawn_blocking(move || {
        let comp = complete_at(&files, &active_file, utf16_offset);
        if let Some(item) = comp
            .items
            .iter()
            .find(|it| it.label.eq_ignore_ascii_case(&pattern_key))
        {
            if let Some(ref snip) = item.snippet {
                return strip_snippet_tabstops(snip);
            }
            return item.label.clone();
        }
        pattern_key
    })
    .await
    .unwrap_or_default();

    plain_response(StatusCode::OK, insertion, &csrf, None)
}

/// `POST /sap/bc/adt/abapsource/codecompletion/elementinfo?uri=...#start=L,C`
pub async fn codecompletion_elementinfo_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let uri = params.get("uri").map(String::as_str).unwrap_or("");
    let fullname = params.get("fullname").map(String::as_str).unwrap_or("");
    let body_src = String::from_utf8_lossy(&body).into_owned();
    let (base_uri, line, col) = parse_adt_uri_position(uri);

    let (csrf, mut files, active_file) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            let active = resolve_active_aff_name(session, &base_uri);
            (
                session.csrf_token.clone(),
                session.collect_source_files(true),
                active,
            )
        });
    if !body_src.is_empty() {
        override_workspace_file(&mut files, &active_file, body_src);
    }

    let active_content = files
        .iter()
        .find(|f| f.name == active_file)
        .map(|f| f.content.clone())
        .unwrap_or_default();
    let utf16_offset = line_col_to_utf16_offset(&active_content, line, col);
    let fallback_name = if !fullname.is_empty() {
        fullname
            .rsplit(':')
            .next()
            .unwrap_or(fullname)
            .to_ascii_uppercase()
    } else {
        extract_word_at_utf16(&active_content, utf16_offset)
    };

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let hover = tokio::task::spawn_blocking(move || hover_at(&files, &active_file, utf16_offset))
        .await
        .ok()
        .flatten();

    match hover {
        Some(info) => xml_response(
            StatusCode::OK,
            "application/vnd.sap.adt.elementinfo+xml; charset=utf-8",
            elementinfo_xml(&info, &fallback_name),
            &csrf,
            None,
        ),
        None => plain_response(StatusCode::OK, String::new(), &csrf, None),
    }
}

/// `POST /sap/bc/adt/abapsource/signaturehelp?uri=...#start=L,C` — parameter info / signature help
/// backed by [`abap_cloud_hir::signature_help_at`].
pub async fn signature_help_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let uri = params.get("uri").map(String::as_str).unwrap_or("");
    let body_src = String::from_utf8_lossy(&body).into_owned();
    let (base_uri, parsed_line, parsed_col) = parse_adt_uri_position(uri);

    let line = params
        .get("line")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(parsed_line.max(1) as u32)
        .max(1);
    let col_1based = params
        .get("column")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or((parsed_col + 1) as u32)
        .max(1);

    let (csrf, mut files, active_file) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            let active = resolve_active_aff_name(session, &base_uri);
            (
                session.csrf_token.clone(),
                session.collect_source_files(true),
                active,
            )
        });

    let trimmed_body = body_src.trim_start();
    if !trimmed_body.is_empty() && !trimmed_body.starts_with('<') {
        override_workspace_file(&mut files, &active_file, body_src);
    }

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let sig = tokio::task::spawn_blocking(move || {
        signature_help_at(&files, &active_file, line, col_1based)
    })
    .await
    .ok()
    .flatten();

    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"));

    if wants_json {
        let json_body = serde_json::to_string(&sig).unwrap_or_else(|_| "null".to_owned());
        return xml_response(
            StatusCode::OK,
            "application/json; charset=utf-8",
            json_body,
            &csrf,
            None,
        );
    }

    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.abapsource.signaturehelp.v1+xml; charset=utf-8",
        signature_help_xml(sig.as_ref()),
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/navigation/target?uri=...#start=L,C` — `F3` Go-to-Definition.
pub async fn navigation_target_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let body_str = String::from_utf8_lossy(&body).into_owned();
    let raw_uri = params
        .get("uri")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| extract_xml_attr(&body_str, "uri"))
        .unwrap_or_default();
    let (base_uri, line_1based, col_0based) = parse_adt_uri_position(&raw_uri);

    let (csrf, mut files, active_file) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            let active = resolve_active_aff_name(session, &base_uri);
            (
                session.csrf_token.clone(),
                session.collect_source_files(true),
                active,
            )
        });

    // If the POST body carries an unsaved plain-text editor buffer, overlay it onto `active_file`.
    let trimmed_body = body_str.trim_start();
    if !trimmed_body.is_empty() && !trimmed_body.starts_with('<') {
        override_workspace_file(&mut files, &active_file, body_str);
    }

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let line = line_1based.max(1) as u32;
    let col_1based = (col_0based + 1) as u32;
    let def_opt = tokio::task::spawn_blocking(move || {
        find_definition_at(&files, &active_file, line, col_1based)
    })
    .await
    .ok()
    .flatten();

    let Some(def) = def_opt else {
        return plain_response(
            StatusCode::NOT_FOUND,
            "No navigation target found at cursor position.".to_owned(),
            &csrf,
            None,
        );
    };

    let (source_uri, _obj_uri, adt_type, _obj_name, package) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            aff_file_to_adt_meta(session, &def.file, &def.symbol, &def.kind)
        });
    let uri_with_frag = format!(
        "{source_uri}#start={},{};end={},{}",
        def.line.max(1),
        def.column.saturating_sub(1),
        def.end_line.max(1),
        def.end_column.saturating_sub(1),
    );
    let desc = def.detail.as_deref().unwrap_or(&def.kind);

    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.navigation.target.v1+xml; charset=utf-8",
        navigation_target_xml(&uri_with_frag, &adt_type, &def.symbol, &package, desc),
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/repository/informationsystem/usageReferences?uri=...#start=L,C` — `Ctrl+Shift+G` Where-Used List.
pub async fn usage_references_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let body_str = String::from_utf8_lossy(&body).into_owned();
    let raw_uri = params
        .get("uri")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| extract_xml_attr(&body_str, "uri"))
        .unwrap_or_default();
    let (base_uri, line_1based, col_0based) = parse_adt_uri_position(&raw_uri);

    let (csrf, mut files, active_file) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            let active = resolve_active_aff_name(session, &base_uri);
            (
                session.csrf_token.clone(),
                session.collect_source_files(true),
                active,
            )
        });

    let trimmed_body = body_str.trim_start();
    if !trimmed_body.is_empty() && !trimmed_body.starts_with('<') {
        override_workspace_file(&mut files, &active_file, body_str);
    }

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let line = line_1based.max(1) as u32;
    let col_1based = (col_0based + 1) as u32;
    let refs = tokio::task::spawn_blocking(move || {
        find_references_at(&files, &active_file, line, col_1based)
    })
    .await
    .unwrap_or_default();

    let entries: Vec<UsageReferenceEntry> =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            refs.into_iter()
                .map(|r| {
                    let (src_base, obj_uri, adt_type, obj_name, pkg) =
                        aff_file_to_adt_meta(session, &r.file, &r.symbol, "");
                    let source_uri = format!(
                        "{src_base}#start={},{};end={},{}",
                        r.line.max(1),
                        r.column.saturating_sub(1),
                        r.end_line.max(1),
                        r.end_column.saturating_sub(1),
                    );
                    UsageReferenceEntry {
                        source_uri,
                        object_uri: obj_uri,
                        adt_type,
                        object_name: obj_name,
                        package: pkg,
                        symbol: r.symbol,
                        line_preview: r.line_preview,
                        is_definition: r.is_definition,
                    }
                })
                .collect()
        });

    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.repository.usagereferences.result.v1+xml; charset=utf-8",
        usage_references_xml(&entries),
        &csrf,
        None,
    )
}

/// Map an AFF workspace filename (or built-in `/DMO/*` table) to its canonical ADT URIs and metadata:
/// `(source_uri, object_uri, adt_type, object_name, package)`.
fn aff_file_to_adt_meta(
    session: &crate::store::AdtSession,
    file: &str,
    symbol: &str,
    kind: &str,
) -> (String, String, String, String, String) {
    let low = file.to_ascii_lowercase();
    if low.starts_with("/dmo/")
        || (kind == "table" && symbol.to_ascii_uppercase().starts_with("/DMO/"))
    {
        let tbl_name = if !symbol.is_empty() && kind == "table" {
            symbol.to_ascii_uppercase()
        } else {
            low.trim_end_matches(".tabl.abap")
                .trim_end_matches(".tabl.acds")
                .trim_end_matches(".astabl")
                .to_ascii_uppercase()
        };
        let encoded = tbl_name.to_ascii_lowercase().replace('/', "%2f");
        let obj_uri = format!("/sap/bc/adt/ddic/tables/{encoded}");
        return (
            format!("{obj_uri}/source/main"),
            obj_uri,
            "TABL/DT".to_owned(),
            tbl_name,
            "/DMO/FLIGHT".to_owned(),
        );
    }

    if let Some((obj_type, obj_name, include)) = parse_aff_filename(file) {
        let obj_uri = obj_type.object_uri(&obj_name);
        let source_uri = match include {
            IncludeKind::Main => format!("{obj_uri}/source/main"),
            IncludeKind::TestClasses => format!("{obj_uri}/includes/testclasses"),
            IncludeKind::LocalsDef => format!("{obj_uri}/includes/definitions"),
            IncludeKind::LocalsImp => format!("{obj_uri}/includes/implementations"),
        };
        let pkg = session
            .get_object(obj_type, &obj_name)
            .map(|o| o.package.clone())
            .unwrap_or_else(|| DEFAULT_PACKAGE.to_owned());
        return (
            source_uri,
            obj_uri,
            obj_type.adt_type().to_owned(),
            obj_name,
            pkg,
        );
    }

    if kind == "table" || low.ends_with(".tabl.abap") || low.ends_with(".astabl") {
        let tbl_name = if !symbol.is_empty() && kind == "table" {
            symbol.to_ascii_uppercase()
        } else {
            low.trim_end_matches(".tabl.abap")
                .trim_end_matches(".astabl")
                .to_ascii_uppercase()
        };
        let encoded = tbl_name.to_ascii_lowercase().replace('/', "%2f");
        let obj_uri = format!("/sap/bc/adt/ddic/tables/{encoded}");
        let pkg = if tbl_name.starts_with("/DMO/") {
            "/DMO/FLIGHT".to_owned()
        } else {
            DEFAULT_PACKAGE.to_owned()
        };
        return (
            format!("{obj_uri}/source/main"),
            obj_uri,
            "TABL/DT".to_owned(),
            tbl_name,
            pkg,
        );
    }

    let fallback_name = file
        .split('.')
        .next()
        .unwrap_or(symbol)
        .to_ascii_uppercase();
    let obj_uri = AdtObjectType::Clas.object_uri(&fallback_name);
    (
        format!("{obj_uri}/source/main"),
        obj_uri,
        "CLAS/OC".to_owned(),
        fallback_name,
        DEFAULT_PACKAGE.to_owned(),
    )
}

/// `GET /sap/bc/adt/oo/classes/{name}/objectstructure`
pub async fn clas_objectstructure_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    objectstructure_typed(&state, &headers, AdtObjectType::Clas, &raw_name, &params).await
}

async fn objectstructure_typed(
    state: &AdtState,
    headers: &HeaderMap,
    obj_type: AdtObjectType,
    raw_name: &str,
    params: &HashMap<String, String>,
) -> Response {
    let cookie_sid = extract_session_cookie(headers);
    let name = decode_adt_name(raw_name);
    let prefer_inactive = params
        .get("version")
        .map(|s| !s.eq_ignore_ascii_case("active"))
        .unwrap_or(true);

    let found = state.store.with_session(cookie_sid.as_deref(), |session| {
        let obj = session.get_object(obj_type, &name)?.clone();
        Some((session.csrf_token.clone(), obj))
    });

    let Some((csrf, obj)) = found else {
        return (StatusCode::NOT_FOUND, format!("Object `{name}` not found.")).into_response();
    };
    let main_src = obj.read_include(IncludeKind::Main, prefer_inactive);
    let fname = IncludeKind::Main.aff_filename(obj_type, &obj.name);
    let symbols = document_symbols(&fname, &main_src);
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.objectstructure.v2+xml; charset=utf-8",
        objectstructure_xml(&obj, &symbols),
        &csrf,
        Some(&obj.etag()),
    )
}

// ---------------------------------------------------------------------------
// 6. Phase 2: ATC Clean-Core Checks & 1-Click Quick Fixes
// ---------------------------------------------------------------------------

/// `GET /sap/bc/adt/atc/customizing`
pub async fn atc_customizing_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.atc.customizing-v1+xml; charset=utf-8",
        atc_customizing_xml(),
        &csrf,
        None,
    )
}

/// `GET /sap/bc/adt/atc/variants`
pub async fn atc_variants_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    let filter = params
        .get("name")
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_else(|| "*".to_owned());

    let all_variants = [
        (
            "ABAP_CLOUD_DEVELOPMENT_DEFAULT",
            "ABAP Cloud Language Version 5 Gatekeeper (Default)",
        ),
        (
            "CLOUD_READINESS",
            "SAP Clean Core / ABAP Cloud Readiness Checks",
        ),
    ];
    let filtered: Vec<(&str, &str)> = all_variants
        .into_iter()
        .filter(|(n, _)| wildcard_match(&filter, n))
        .collect();

    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.nameditems.v1+xml; charset=utf-8",
        atc_variants_xml(&filtered),
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/atc/worklists?checkVariant=...` — allocates a worklist ID for a subsequent ATC run.
pub async fn atc_worklist_create_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let worklist_id = Uuid::new_v4().simple().to_string().to_ascii_uppercase();
    let csrf = state.store.with_session(cookie_sid.as_deref(), |session| {
        if session.atc_worklists.len() >= 16 {
            session.atc_worklists.clear();
        }
        session
            .atc_worklists
            .insert(worklist_id.clone(), Vec::new());
        session.csrf_token.clone()
    });
    plain_response(StatusCode::CREATED, worklist_id, &csrf, None)
}

/// `POST /sap/bc/adt/atc/runs` — runs ABAP Cloud Gatekeeper v5 as an ATC check run.
pub async fn atc_runs_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let body_str = String::from_utf8_lossy(&body).into_owned();
    let requested_uris = extract_all_xml_attrs(&body_str, "uri");
    let explicit_wl_id = params
        .get("worklistId")
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());

    let (csrf, files, obj_meta) = state.store.with_session(cookie_sid.as_deref(), |session| {
        let mut meta: HashMap<String, (String, String, String, String)> = HashMap::new();
        for obj in session.objects.values() {
            let main_aff = IncludeKind::Main
                .aff_filename(obj.obj_type, &obj.name)
                .to_ascii_lowercase();
            meta.insert(
                main_aff,
                (
                    obj.obj_type.short_type().to_owned(),
                    obj.name.clone(),
                    obj.package.clone(),
                    format!("{}/source/main", obj.uri()),
                ),
            );
        }
        (
            session.csrf_token.clone(),
            session.collect_source_files(true),
            meta,
        )
    });

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let diags = tokio::task::spawn_blocking(move || lower_workspace(&files).diagnostics)
        .await
        .unwrap_or_default();

    let mut findings: Vec<AtcStoredFinding> = Vec::new();
    for d in &diags {
        let key = d.loc.file.to_ascii_lowercase();
        let (otype, oname, pkg, src_uri) = obj_meta.get(&key).cloned().unwrap_or_else(|| {
            (
                "CLAS".to_owned(),
                "ZCL_DEMO_HELLO".to_owned(),
                DEFAULT_PACKAGE.to_owned(),
                "/sap/bc/adt/oo/classes/zcl_demo_hello/source/main".to_owned(),
            )
        });
        if !requested_uris.is_empty()
            && !requested_uris.iter().any(|u| {
                let u_low = u.to_ascii_lowercase();
                src_uri.starts_with(&u_low) || u_low.contains(&oname.to_ascii_lowercase())
            })
        {
            continue;
        }
        let priority = match d.severity {
            Severity::Error => 1,
            Severity::Warning => 2,
            Severity::Info => 3,
        };
        findings.push(AtcStoredFinding {
            object_type: otype,
            object_name: oname,
            package: pkg,
            location_uri: format!(
                "{src_uri}#start={},{}",
                d.loc.line.max(1),
                d.loc.column.saturating_sub(1)
            ),
            priority,
            code: d.code.clone(),
            message: d.message.clone(),
            has_quick_fix: d.quick_fix.is_some(),
        });
    }

    let worklist_id =
        explicit_wl_id.unwrap_or_else(|| Uuid::new_v4().simple().to_string().to_ascii_uppercase());
    let count = findings.len();
    state.store.with_session(cookie_sid.as_deref(), |session| {
        if session.atc_worklists.len() >= 16 {
            session.atc_worklists.clear();
        }
        session.atc_worklists.insert(worklist_id.clone(), findings);
    });

    let mut resp = xml_response(
        StatusCode::OK,
        "application/xml; charset=utf-8",
        atc_run_xml(&worklist_id, count),
        &csrf,
        None,
    );
    if let Ok(loc) = HeaderValue::from_str(&format!("/sap/bc/adt/atc/runs/{worklist_id}")) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    resp
}

/// `GET /sap/bc/adt/atc/runs/{id}` — async background-run poll (`IBackgroundRun`).
pub async fn atc_run_status_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    let key = id.trim().to_ascii_uppercase();
    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.backgroundrun.v1+xml; charset=utf-8",
        atc_background_run_status_xml(&key),
        &csrf,
        None,
    )
}

/// `GET /sap/bc/adt/atc/runs/{id}/result` — async background-run result (`atcworklist:worklistRun`).
pub async fn atc_run_result_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let key = id.trim().to_ascii_uppercase();
    let (csrf, count) = state.store.with_session(cookie_sid.as_deref(), |session| {
        let c = session.atc_worklists.get(&key).map_or(0, Vec::len);
        (session.csrf_token.clone(), c)
    });
    xml_response(
        StatusCode::OK,
        "application/xml; charset=utf-8",
        atc_run_xml(&key, count),
        &csrf,
        None,
    )
}

/// `GET /sap/bc/adt/atc/worklists/{id}`
pub async fn atc_worklist_get_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let key = id.trim().to_ascii_uppercase();
    let (csrf, findings) = state.store.with_session(cookie_sid.as_deref(), |session| {
        let list = session.atc_worklists.get(&key).cloned().unwrap_or_default();
        (session.csrf_token.clone(), list)
    });

    xml_response(
        StatusCode::OK,
        "application/atc.worklist.v1+xml; charset=utf-8",
        atc_worklist_xml(&key, &findings),
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/quickfixes/evaluation` — exposes deterministic Gatekeeper Quick Fixes.
pub async fn quickfixes_evaluation_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let body_str = String::from_utf8_lossy(&body).into_owned();
    let raw_uri = extract_xml_attr(&body_str, "uri")
        .unwrap_or_else(|| "/sap/bc/adt/oo/classes/zcl_demo_hello/source/main".to_owned());
    let (base_uri, _, _) = parse_adt_uri_position(&raw_uri);

    let (csrf, files, active_file) = state.store.with_session(cookie_sid.as_deref(), |session| {
        let active = resolve_active_aff_name(session, &base_uri);
        (
            session.csrf_token.clone(),
            session.collect_source_files(true),
            active,
        )
    });

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let diags = tokio::task::spawn_blocking(move || {
        let ws = lower_workspace(&files);
        ws.diagnostics
            .into_iter()
            .filter(|d| d.loc.file.eq_ignore_ascii_case(&active_file) && d.quick_fix.is_some())
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();

    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.quickfixes.evaluation+xml; charset=utf-8",
        quickfix_evaluation_xml(&base_uri, &diags),
        &csrf,
        None,
    )
}

/// `POST /sap/bc/adt/quickfixes/mutation` — applies deterministic Gatekeeper Quick Fixes in reverse offset order.
pub async fn quickfixes_mutation_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let body_str = String::from_utf8_lossy(&body).into_owned();
    let raw_uri = extract_xml_attr(&body_str, "uri")
        .unwrap_or_else(|| "/sap/bc/adt/oo/classes/zcl_demo_hello/source/main".to_owned());
    let (base_uri, _, _) = parse_adt_uri_position(&raw_uri);

    let (csrf, files, active_file) = state.store.with_session(cookie_sid.as_deref(), |session| {
        let active = resolve_active_aff_name(session, &base_uri);
        (
            session.csrf_token.clone(),
            session.collect_source_files(true),
            active,
        )
    });

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let patched = tokio::task::spawn_blocking(move || {
        let mut content = files
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(&active_file))
            .map(|f| f.content.clone())
            .unwrap_or_default();
        let ws = lower_workspace(&files);
        let mut fixes: Vec<(usize, usize, String)> = ws
            .diagnostics
            .into_iter()
            .filter(|d| d.loc.file.eq_ignore_ascii_case(&active_file))
            .filter_map(|d| {
                let qf = d.quick_fix?;
                Some((qf.start_byte as usize, qf.end_byte as usize, qf.replacement))
            })
            .collect();
        // Apply in reverse byte-offset order so earlier spans stay valid.
        fixes.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (start, end, repl) in fixes {
            if start <= end
                && end <= content.len()
                && content.is_char_boundary(start)
                && content.is_char_boundary(end)
            {
                content.replace_range(start..end, &repl);
            }
        }
        content
    })
    .await
    .unwrap_or_default();

    // Update the session's inactive buffer with the patched source.
    let flush_info = state.store.with_session(cookie_sid.as_deref(), |session| {
        if let Some(obj) = session.find_by_uri_mut(&base_uri) {
            obj.write_include(IncludeKind::Main, patched.clone());
            if session.can_flush_remote() {
                let flush_gen = session.mark_dirty();
                return Some((session.id.clone(), flush_gen, session.remote_debounce_ms));
            }
        }
        None
    });
    if let Some((sid, flush_gen, debounce_ms)) = flush_info {
        state
            .store
            .schedule_debounced_flush(sid, flush_gen, debounce_ms);
    }

    xml_response(
        StatusCode::OK,
        "application/vnd.sap.adt.quickfixes.mutation+xml; charset=utf-8",
        quickfix_mutation_xml(&base_uri, &patched),
        &csrf,
        None,
    )
}

/// Parse `/sap/bc/adt/.../source/main#start=12,8` into `(base_uri, 1-based line, 0-based col)`.
fn parse_adt_uri_position(uri: &str) -> (String, usize, usize) {
    let Some((base, frag)) = uri.split_once('#') else {
        return (uri.to_owned(), 1, 0);
    };
    let mut line = 1usize;
    let mut col = 0usize;
    for part in frag.split(';') {
        if let Some(coords) = part.strip_prefix("start=") {
            let mut it = coords.split(',');
            if let Some(l) = it.next().and_then(|s| s.parse::<usize>().ok()) {
                line = l.max(1);
            }
            if let Some(c) = it.next().and_then(|s| s.parse::<usize>().ok()) {
                col = c;
            }
        }
    }
    (base.to_owned(), line, col)
}

fn line_col_to_utf16_offset(content: &str, line_1based: usize, col_0based: usize) -> u32 {
    let mut offset_u16 = 0u32;
    let target_line = line_1based.max(1);
    for (idx, line_str) in content.split('\n').enumerate() {
        let cur_line = idx + 1;
        if cur_line == target_line {
            let line_u16: u32 = line_str.encode_utf16().count() as u32;
            return offset_u16 + (col_0based as u32).min(line_u16);
        }
        offset_u16 += line_str.encode_utf16().count() as u32 + 1; // +1 for '\n'
    }
    content.encode_utf16().count() as u32
}

fn resolve_active_aff_name(session: &crate::store::AdtSession, base_uri: &str) -> String {
    if let Some(obj) = session.find_by_uri(base_uri) {
        let low = base_uri.to_ascii_lowercase();
        let kind = if low.ends_with("/testclasses") {
            IncludeKind::TestClasses
        } else if low.ends_with("/definitions") {
            IncludeKind::LocalsDef
        } else if low.ends_with("/implementations") {
            IncludeKind::LocalsImp
        } else {
            IncludeKind::Main
        };
        return kind.aff_filename(obj.obj_type, &obj.name);
    }
    "zcl_demo_hello.clas.abap".to_owned()
}

fn override_workspace_file(files: &mut Vec<SourceFileInput>, active_file: &str, content: String) {
    if let Some(existing) = files
        .iter_mut()
        .find(|f| f.name.eq_ignore_ascii_case(active_file))
    {
        existing.content = content;
    } else {
        files.push(SourceFileInput {
            name: active_file.to_owned(),
            content,
        });
    }
}

fn extract_word_at_utf16(content: &str, utf16_offset: u32) -> String {
    let mut byte_pos = 0usize;
    let mut u16_pos = 0u32;
    for (idx, ch) in content.char_indices() {
        if u16_pos >= utf16_offset {
            byte_pos = idx;
            break;
        }
        u16_pos += ch.len_utf16() as u32;
        byte_pos = idx + ch.len_utf8();
    }
    let bytes = content.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'/' || b == b'~';
    let mut start = byte_pos.min(bytes.len());
    while start > 0 && is_ident(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = byte_pos.min(bytes.len());
    while end < bytes.len() && is_ident(bytes[end]) {
        end += 1;
    }
    let word = &content[start..end];
    if word.is_empty() {
        "SYMBOL".to_owned()
    } else {
        word.to_ascii_uppercase()
    }
}

/// Convert CodeMirror snippet `${1:data}` into clean plain ABAP text `data`.
fn strip_snippet_tabstops(snippet: &str) -> String {
    let mut out = String::with_capacity(snippet.len());
    let chars: Vec<char> = snippet.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && i + 1 < chars.len() && chars[i + 1] == '{' {
            i += 2;
            while i < chars.len() && chars[i] != ':' && chars[i] != '}' {
                i += 1;
            }
            if i < chars.len() && chars[i] == ':' {
                i += 1;
                while i < chars.len() && chars[i] != '}' {
                    out.push(chars[i]);
                    i += 1;
                }
            }
            if i < chars.len() && chars[i] == '}' {
                i += 1;
            }
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// `POST /sap/bc/adt/datapreview/freestyle` — `F8` Data Preview / SQL Notebook entity preview.
pub async fn datapreview_freestyle_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    datapreview_execute(&state, &headers, &params, &body).await
}

/// `GET` / `POST /sap/bc/adt/datapreview/cds` — Eclipse ADT `F8` Data Preview on CDS View Entities.
pub async fn datapreview_cds_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    datapreview_execute(&state, &headers, &params, &body).await
}

/// `GET` / `POST /sap/bc/adt/datapreview/ddic` — Eclipse ADT `F8` Data Preview on DDIC tables.
pub async fn datapreview_ddic_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    datapreview_execute(&state, &headers, &params, &body).await
}

async fn datapreview_execute(
    state: &AdtState,
    headers: &HeaderMap,
    params: &HashMap<String, String>,
    body: &Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(headers);
    let sql = String::from_utf8_lossy(body).into_owned();
    let max_rows = params
        .get("rowNumber")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .min(500);

    let entity_from_query = params
        .get("object_name")
        .or_else(|| params.get("cdsEntityName"))
        .or_else(|| params.get("ddlSourceName"))
        .or_else(|| params.get("ddicEntityName"))
        .map(|s| decode_adt_name(s))
        .filter(|s| !s.is_empty());

    let entity_name = entity_from_query
        .or_else(|| extract_from_entity(&sql))
        .unwrap_or_else(|| "/DMO/FLIGHT".to_owned());

    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let content_type = if accept.contains("application/vnd.sap.adt.datapreview.table+xml")
        && !accept.contains("application/vnd.sap.adt.datapreview.table.v1+xml")
    {
        "application/vnd.sap.adt.datapreview.table+xml; charset=utf-8"
    } else {
        "application/vnd.sap.adt.datapreview.table.v1+xml; charset=utf-8"
    };

    let (csrf, files, runtime_ctx) = state.store.with_session(cookie_sid.as_deref(), |session| {
        (
            session.csrf_token.clone(),
            session.collect_source_files(true),
            session_runtime_context(session, headers),
        )
    });

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let preview = tokio::task::spawn_blocking(move || {
        let ws = lower_workspace(&files);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &runtime_ctx);
        vm.preview_entity(&entity_name, &HashMap::new(), max_rows)
            .map_err(|e| e.message)
    })
    .await;

    match preview {
        Ok(Ok(data)) => xml_response(
            StatusCode::OK,
            content_type,
            datapreview_xml(&data),
            &csrf,
            None,
        ),
        Ok(Err(msg)) => (StatusCode::BAD_REQUEST, msg).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")).into_response(),
    }
}

/// `GET /sap/bc/adt/playground/odata` — lists exposed OData V4 services (`SRVD`) in the active workspace.
pub async fn odata_preview_root_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (csrf, files) = state.store.with_session(cookie_sid.as_deref(), |session| {
        (
            session.csrf_token.clone(),
            session.collect_source_files(true),
        )
    });

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let listing = tokio::task::spawn_blocking(move || {
        let ws = lower_workspace(&files);
        if ws.has_errors() {
            let diags: Vec<serde_json::Value> = ws
                .diagnostics
                .iter()
                .map(|d| {
                    json!({
                        "file": d.loc.file,
                        "line": d.loc.line,
                        "column": d.loc.column,
                        "code": d.code,
                        "message": d.message,
                    })
                })
                .collect();
            return Err(json!({
                "error": {
                    "code": "COMPILATION_FAILED",
                    "message": "Workspace contains compilation errors",
                    "diagnostics": diags,
                }
            }));
        }
        let prog = compile_workspace(&ws);
        let services = prog.odata_services();
        Ok(json!({ "services": services }))
    })
    .await;

    match listing {
        Ok(Ok(val)) => xml_response(
            StatusCode::OK,
            "application/json; charset=utf-8",
            val.to_string(),
            &csrf,
            None,
        ),
        Ok(Err(val)) => xml_response(
            StatusCode::BAD_REQUEST,
            "application/json; charset=utf-8",
            val.to_string(),
            &csrf,
            None,
        ),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")).into_response(),
    }
}

/// `ANY /sap/bc/adt/playground/odata/{*path}` — OData V4 live preview backed by
/// [`abap_cloud_vm::Vm::handle_odata_request`] against the active ADT workspace.
pub async fn odata_preview_handler(
    State(state): State<AdtState>,
    method: Method,
    headers: HeaderMap,
    Path(raw_path): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let body_str = String::from_utf8_lossy(&body).into_owned();

    let mut req_headers: HashMap<String, String> = HashMap::new();
    for (k, v) in &headers {
        if let Ok(s) = v.to_str() {
            req_headers.insert(k.as_str().to_owned(), s.to_owned());
        }
    }

    let (csrf, files, srvb_bindings, runtime_ctx) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            // Map any `SRVB` object names in the session to their bound `SRVD` name so clients
            // can invoke either `/odata/<SRVD>/...` or `/odata/<SRVB>/...`.
            let mut bindings: HashMap<String, String> = HashMap::new();
            for obj in session.objects.values() {
                if obj.obj_type == AdtObjectType::Srvb {
                    let src = obj.read_include(IncludeKind::Main, true);
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&src)
                        && let Some(srvd_name) = val
                            .get("services")
                            .and_then(|s| s.as_array())
                            .and_then(|arr| arr.first())
                            .and_then(|first| first.get("serviceDefinition"))
                            .and_then(serde_json::Value::as_str)
                    {
                        bindings.insert(obj.name.clone(), srvd_name.trim().to_ascii_uppercase());
                    }
                }
            }
            (
                session.csrf_token.clone(),
                session.collect_source_files(true),
                bindings,
                session_runtime_context(session, &headers),
            )
        });

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };

    let method_str = method.as_str().to_owned();
    let result = tokio::task::spawn_blocking(move || {
        let ws = lower_workspace(&files);
        if ws.has_errors() {
            let diags: Vec<serde_json::Value> = ws
                .diagnostics
                .iter()
                .map(|d| {
                    json!({
                        "file": d.loc.file,
                        "line": d.loc.line,
                        "column": d.loc.column,
                        "code": d.code,
                        "message": d.message,
                    })
                })
                .collect();
            return Err(json!({
                "error": {
                    "code": "COMPILATION_FAILED",
                    "message": "Workspace contains compilation errors",
                    "diagnostics": diags,
                }
            }));
        }
        let prog = compile_workspace(&ws);

        // Normalize path: strip optional leading `/` or `v4/` prefix.
        let trimmed = raw_path.trim_start_matches('/');
        let without_v4 = trimmed
            .strip_prefix("v4/")
            .or_else(|| trimmed.strip_prefix("V4/"))
            .unwrap_or(trimmed);

        let mut segs = without_v4.splitn(2, '/');
        let first_seg = segs.next().unwrap_or("");
        let rest = segs.next().unwrap_or("");
        let first_up = decode_adt_name(first_seg);

        let (explicit_srv, odata_path) = if first_seg.is_empty()
            || first_seg.eq_ignore_ascii_case("$metadata")
            || first_seg.eq_ignore_ascii_case("$batch")
        {
            (None, format!("/{without_v4}"))
        } else if prog.services.contains_key(&first_up) {
            (Some(first_up), format!("/{rest}"))
        } else if let Some(bound_srvd) = srvb_bindings.get(&first_up)
            && prog.services.contains_key(bound_srvd)
        {
            (Some(bound_srvd.clone()), format!("/{rest}"))
        } else {
            (Some(first_up), format!("/{rest}"))
        };

        let req_data = HttpRequestData {
            method: method_str,
            path: odata_path,
            query,
            headers: req_headers,
            body: body_str,
        };
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &runtime_ctx);
        Ok(vm.handle_odata_request(explicit_srv.as_deref(), &req_data, JsonKeyMode::CamelCase))
    })
    .await;

    match result {
        Ok(Ok(invoke)) => {
            let status = StatusCode::from_u16(invoke.response.status)
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let mut resp = (status, invoke.response.body).into_response();
            let mut has_ct = false;
            for (k, v) in invoke.response.headers {
                if let (Ok(name), Ok(val)) = (
                    axum::http::HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    if name == header::CONTENT_TYPE {
                        has_ct = true;
                    }
                    resp.headers_mut().insert(name, val);
                }
            }
            if !has_ct {
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                );
            }
            if let Ok(v) = HeaderValue::from_str(&csrf) {
                resp.headers_mut().insert("x-csrf-token", v);
            }
            resp
        }
        Ok(Err(val)) => xml_response(
            StatusCode::BAD_REQUEST,
            "application/json; charset=utf-8",
            val.to_string(),
            &csrf,
            None,
        ),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")).into_response(),
    }
}

fn filter_diags_for_prefix(
    diags: Vec<CloudDiagnostic>,
    prefix: Option<&str>,
) -> Vec<CloudDiagnostic> {
    let Some(pref) = prefix else {
        return diags;
    };
    diags
        .into_iter()
        .filter(|d| d.loc.file.is_empty() || d.loc.file.to_ascii_lowercase().starts_with(pref))
        .collect()
}

/// Overlay an unsaved source buffer (identified by its ADT URI) onto `files` for live syntax checking.
fn overlay_source_buffer(
    session: &crate::store::AdtSession,
    files: &mut Vec<SourceFileInput>,
    uri: &str,
    content: &str,
) {
    if content.len() > crate::MAX_ADT_BODY_BYTES {
        return;
    }
    let Some(obj) = session.find_by_uri(uri) else {
        return;
    };
    let include = include_kind_from_uri(uri);
    let aff_name = include.aff_filename(obj.obj_type, &obj.name);
    if let Some(existing) = files
        .iter_mut()
        .find(|f| f.name.eq_ignore_ascii_case(&aff_name))
    {
        existing.content = content.to_owned();
    } else {
        files.push(SourceFileInput {
            name: aff_name,
            content: content.to_owned(),
        });
    }
}

fn include_kind_from_uri(uri: &str) -> IncludeKind {
    let lower = uri.to_ascii_lowercase();
    if let Some(idx) = lower.find("/includes/") {
        let seg = lower[idx + "/includes/".len()..]
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if let Some(kind) = IncludeKind::from_adt_segment(seg) {
            return kind;
        }
    }
    IncludeKind::Main
}

/// Parse `<chkrun:artifact ... uri="..."><chkrun:content>BASE64</chkrun:content></chkrun:artifact>`
/// entries from a `POST /sap/bc/adt/checkruns` request body.
fn extract_checkrun_artifacts(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(rel) = xml[pos..].find("artifact") {
        let abs = pos + rel;
        // Require opening tag `<artifact` or `<prefix:artifact`
        let Some(tag_open) = xml[..abs].rfind('<') else {
            pos = abs + 8;
            continue;
        };
        let prefix_ok = xml[tag_open + 1..abs]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == ':' || c == '_' || c == '-');
        let after = abs + "artifact".len();
        let next_ch = xml.as_bytes().get(after).copied();
        if !prefix_ok || !matches!(next_ch, Some(b' ' | b'\t' | b'\n' | b'\r' | b'>')) {
            pos = after;
            continue;
        }
        let Some(open_end_rel) = xml[after..].find('>') else {
            break;
        };
        let open_end = after + open_end_rel;
        if xml.as_bytes().get(open_end.saturating_sub(1)) == Some(&b'/') {
            pos = open_end + 1;
            continue;
        }
        let open_tag = &xml[tag_open..=open_end];
        let Some(uri) = extract_xml_attr(open_tag, "uri") else {
            pos = open_end + 1;
            continue;
        };
        // Find matching closing `artifact>` tag
        let Some(close_rel) = xml[open_end + 1..].find("artifact>") else {
            break;
        };
        let inner = &xml[open_end + 1..open_end + 1 + close_rel];
        if let Some(b64) = extract_local_tag_text(inner, "content")
            && let Some(decoded) = decode_base64_utf8(&b64)
        {
            out.push((uri, decoded));
        }
        pos = open_end + 1 + close_rel + "artifact>".len();
    }
    out
}

/// Extract inner text of `<tag>...</tag>` or `<prefix:tag>...</prefix:tag>`.
fn extract_local_tag_text(xml: &str, local_name: &str) -> Option<String> {
    let mut pos = 0;
    while let Some(rel) = xml[pos..].find(local_name) {
        let abs = pos + rel;
        let tag_open = xml[..abs].rfind('<')?;
        let prefix = &xml[tag_open + 1..abs];
        let prefix_ok = !prefix.starts_with('/')
            && prefix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == ':' || c == '_' || c == '-');
        let after = abs + local_name.len();
        let next_ch = xml.as_bytes().get(after).copied();
        if prefix_ok && matches!(next_ch, Some(b' ' | b'\t' | b'\n' | b'\r' | b'>')) {
            let open_end = after + xml[after..].find('>')?;
            if xml.as_bytes().get(open_end.saturating_sub(1)) == Some(&b'/') {
                return Some(String::new());
            }
            let close_needle = format!("{local_name}>");
            let mut cpos = open_end + 1;
            while let Some(crel) = xml[cpos..].find(&close_needle) {
                let cabs = cpos + crel;
                if let Some(ctag) = xml[open_end + 1..cabs].rfind("</") {
                    let body = &xml[open_end + 1..open_end + 1 + ctag];
                    return Some(xml_unescape(body.trim()));
                }
                cpos = cabs + close_needle.len();
            }
        }
        pos = after;
    }
    None
}

/// Parse `com.sap.adt.SourceList` (`<asx:abap>...<item><IDENTIFIER>uri</IDENTIFIER><SOURCE><item>line</item>...</SOURCE></item>...`).
fn extract_source_list_entries(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(id_rel) = xml[pos..].find("<IDENTIFIER>") {
        let id_start = pos + id_rel + "<IDENTIFIER>".len();
        let Some(id_end_rel) = xml[id_start..].find("</IDENTIFIER>") else {
            break;
        };
        let ident = xml_unescape(xml[id_start..id_start + id_end_rel].trim());
        let after_id = id_start + id_end_rel + "</IDENTIFIER>".len();
        let Some(src_rel) = xml[after_id..].find("<SOURCE>") else {
            pos = after_id;
            continue;
        };
        let src_start = after_id + src_rel + "<SOURCE>".len();
        let Some(src_end_rel) = xml[src_start..].find("</SOURCE>") else {
            break;
        };
        let src_block = &xml[src_start..src_start + src_end_rel];
        let mut lines = Vec::new();
        let mut lpos = 0;
        while let Some(item_rel) = src_block[lpos..].find("<item") {
            let item_abs = lpos + item_rel;
            let Some(gt_rel) = src_block[item_abs..].find('>') else {
                break;
            };
            let open_end = item_abs + gt_rel;
            if src_block.as_bytes().get(open_end.saturating_sub(1)) == Some(&b'/') {
                lines.push(String::new());
                lpos = open_end + 1;
                continue;
            }
            let Some(close_rel) = src_block[open_end + 1..].find("</item>") else {
                break;
            };
            lines.push(xml_unescape(
                &src_block[open_end + 1..open_end + 1 + close_rel],
            ));
            lpos = open_end + 1 + close_rel + "</item>".len();
        }
        if !ident.is_empty() && !lines.is_empty() {
            out.push((ident, lines.join("\n")));
        }
        pos = src_start + src_end_rel + "</SOURCE>".len();
    }
    out
}

/// Minimal RFC 4648 Base64 decoder (UTF-8 output, ignores ASCII whitespace).
fn decode_base64_utf8(input: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    String::from_utf8(bytes).ok()
}

/// Extract the first table/view identifier after `FROM` in a simple freestyle SQL query.
fn extract_from_entity(sql: &str) -> Option<String> {
    let tokens: Vec<&str> = sql.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0].eq_ignore_ascii_case("FROM") {
            let cleaned = pair[1].trim_matches(|c: char| c == ',' || c == ';' || c == '.');
            if !cleaned.is_empty() {
                return Some(cleaned.to_ascii_uppercase());
            }
        }
    }
    None
}

/// Simple `*` / `?` wildcard matcher (case-insensitive, uppercase inputs).
#[must_use]
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star_p, mut star_t) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
