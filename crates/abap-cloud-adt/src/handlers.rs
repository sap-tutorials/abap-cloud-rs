//! Axum HTTP handlers for the SAP ADT REST/XML protocol (`SAPSE.adt-vscode` compatible).

use std::collections::HashMap;
use std::sync::Arc;

use abap_cloud_hir::{
    CloudDiagnostic, Severity, builtin_dmo_schemas, format_source, lower_workspace,
};
use abap_cloud_vm::{Vm, VmConfig, compile_workspace};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::store::{
    AdtObject, AdtObjectType, DEFAULT_CLIENT, DEFAULT_LANGUAGE, DEFAULT_PACKAGE, DEFAULT_SYSTEM_ID,
    DEFAULT_USER, DEFAULT_USER_FULL_NAME, IncludeKind, SessionStore, validate_object_name,
};
use crate::xml::{
    abapunit_result_xml, activation_xml, checkruns_xml, compatibility_graph_xml, datapreview_xml,
    discovery_xml, dmo_table_ddl_source, dmo_table_metadata_xml, extract_all_xml_attrs,
    extract_xml_attr, extract_xml_tag_text, http_session_xml, inactive_objects_xml,
    lock_result_xml, nodestructure_dmo_tables_xml, nodestructure_objects_xml,
    nodestructure_packages_xml, object_metadata_xml, package_metadata_xml, quicksearch_xml,
    transportchecks_xml,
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
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let ticket = state.store.issue_reentrance_ticket();
    if let Some(redir) = params.get("redirect-url") {
        if !is_valid_adt_loopback_redirect(redir) {
            return (
                StatusCode::BAD_REQUEST,
                "Invalid redirect-url: only http://localhost:<port>/adt/redirect is permitted.",
            )
                .into_response();
        }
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
    let (sid, csrf) = state.store.ensure_session(ticket, cookie_sid.as_deref());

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
    state.store.end_session(&id);
    StatusCode::OK.into_response()
}

/// `GET /sap/public/bc/icf/logoff`
pub async fn logoff_handler(State(state): State<AdtState>, headers: HeaderMap) -> Response {
    if let Some(sid) = extract_session_cookie(&headers) {
        state.store.end_session(&sid);
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "logged off",
    )
        .into_response()
}

/// `GET /sap/bc/adt/core/http/systeminformation`
pub async fn systeminformation_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    let body = json!({
        "systemID": DEFAULT_SYSTEM_ID,
        "userName": DEFAULT_USER,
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
        } else if parent_name == DEFAULT_PACKAGE || parent_name == "$TMP" {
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

        // Packages
        if (obj_type_filter.is_empty() || obj_type_filter.contains("DEVC"))
            && wildcard_match(&raw_query, DEFAULT_PACKAGE)
        {
            hits.push((
                "/sap/bc/adt/packages/zplayground".into(),
                "DEVC/K".into(),
                DEFAULT_PACKAGE.into(),
                DEFAULT_PACKAGE.into(),
                "ABAP Cloud Playground Package".into(),
            ));
        }

        // Session workspace objects
        for obj in session.objects.values() {
            let type_ok = obj_type_filter.is_empty()
                || obj_type_filter.contains(obj.obj_type.short_type())
                || obj_type_filter.contains(obj.obj_type.adt_type());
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
        Ok((session.csrf_token.clone(), ct, xml, etag, location))
    });

    match res {
        Ok((csrf, ct, xml, etag, location)) => {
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

    let res = state.store.with_session(cookie_sid.as_deref(), |session| {
        let csrf = session.csrf_token.clone();
        let Some(obj) = session.get_object_mut(obj_type, &name) else {
            return Err((StatusCode::NOT_FOUND, format!("Object `{name}` not found.")));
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
                obj.lock_handle = None;
                Ok((csrf, "text/plain; charset=utf-8", String::new()))
            }
            other => Err((
                StatusCode::BAD_REQUEST,
                format!("Unsupported ADT object action `{other}`."),
            )),
        }
    });

    match res {
        Ok((csrf, ct, body)) => xml_response(StatusCode::OK, ct, body, &csrf, None),
        Err((status, msg)) => (status, msg).into_response(),
    }
}

pub async fn delete_object_typed(
    state: &AdtState,
    headers: &HeaderMap,
    obj_type: AdtObjectType,
    raw_name: &str,
) -> Response {
    let cookie_sid = extract_session_cookie(headers);
    let name = decode_adt_name(raw_name);
    let removed = state.store.with_session(cookie_sid.as_deref(), |session| {
        let csrf = session.csrf_token.clone();
        session.remove_object(obj_type, &name).map(|_| csrf)
    });
    match removed {
        Some(csrf) => plain_response(StatusCode::OK, String::new(), &csrf, None),
        None => (StatusCode::NOT_FOUND, format!("Object `{name}` not found.")).into_response(),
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
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(headers);
    let name = decode_adt_name(raw_name);
    let content = match String::from_utf8(body.to_vec()) {
        Ok(s) => s,
        Err(_) => return (StatusCode::BAD_REQUEST, "Source must be valid UTF-8.").into_response(),
    };

    let res = state.store.with_session(cookie_sid.as_deref(), |session| {
        if let Err(limit_err) = session.check_sandbox_limits(0, content.len()) {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, limit_err));
        }
        let csrf = session.csrf_token.clone();
        let Some(obj) = session.get_object_mut(obj_type, &name) else {
            return Err((StatusCode::NOT_FOUND, format!("Object `{name}` not found.")));
        };
        obj.write_include(include, content);
        Ok((csrf, obj.etag()))
    });

    match res {
        Ok((csrf, etag)) => plain_response(StatusCode::OK, String::new(), &csrf, Some(&etag)),
        Err((status, msg)) => (status, msg).into_response(),
    }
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
) -> Response {
    delete_object_typed(&st, &h, AdtObjectType::Clas, &n).await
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
    b: Bytes,
) -> Response {
    put_source_typed(&st, &h, AdtObjectType::Clas, &n, IncludeKind::Main, b).await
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
    b: Bytes,
) -> Response {
    let Some(kind) = IncludeKind::from_adt_segment(&inc) else {
        return (StatusCode::NOT_FOUND, format!("Unknown include `{inc}`.")).into_response();
    };
    put_source_typed(&st, &h, AdtObjectType::Clas, &n, kind, b).await
}

// Explicit non-macro thin wrappers (zero extra proc-macro dependencies!)
pub async fn intf_create(State(st): State<AdtState>, h: HeaderMap, b: Bytes) -> Response {
    create_object_typed(&st, &h, AdtObjectType::Intf, b).await
}
pub async fn intf_get(State(st): State<AdtState>, h: HeaderMap, Path(n): Path<String>) -> Response {
    get_object_typed(&st, &h, AdtObjectType::Intf, &n).await
}
pub async fn intf_post(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    post_object_action_typed(&st, &h, AdtObjectType::Intf, &n, &q).await
}
pub async fn intf_delete(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
) -> Response {
    delete_object_typed(&st, &h, AdtObjectType::Intf, &n).await
}
pub async fn intf_get_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    get_source_typed(&st, &h, AdtObjectType::Intf, &n, IncludeKind::Main, &q).await
}
pub async fn intf_put_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    b: Bytes,
) -> Response {
    put_source_typed(&st, &h, AdtObjectType::Intf, &n, IncludeKind::Main, b).await
}

pub async fn ddls_create(State(st): State<AdtState>, h: HeaderMap, b: Bytes) -> Response {
    create_object_typed(&st, &h, AdtObjectType::Ddls, b).await
}
pub async fn ddls_get(State(st): State<AdtState>, h: HeaderMap, Path(n): Path<String>) -> Response {
    get_object_typed(&st, &h, AdtObjectType::Ddls, &n).await
}
pub async fn ddls_post(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    post_object_action_typed(&st, &h, AdtObjectType::Ddls, &n, &q).await
}
pub async fn ddls_delete(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
) -> Response {
    delete_object_typed(&st, &h, AdtObjectType::Ddls, &n).await
}
pub async fn ddls_get_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    get_source_typed(&st, &h, AdtObjectType::Ddls, &n, IncludeKind::Main, &q).await
}
pub async fn ddls_put_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    b: Bytes,
) -> Response {
    put_source_typed(&st, &h, AdtObjectType::Ddls, &n, IncludeKind::Main, b).await
}

pub async fn bdef_create(State(st): State<AdtState>, h: HeaderMap, b: Bytes) -> Response {
    create_object_typed(&st, &h, AdtObjectType::Bdef, b).await
}
pub async fn bdef_get(State(st): State<AdtState>, h: HeaderMap, Path(n): Path<String>) -> Response {
    get_object_typed(&st, &h, AdtObjectType::Bdef, &n).await
}
pub async fn bdef_post(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    post_object_action_typed(&st, &h, AdtObjectType::Bdef, &n, &q).await
}
pub async fn bdef_delete(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
) -> Response {
    delete_object_typed(&st, &h, AdtObjectType::Bdef, &n).await
}
pub async fn bdef_get_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    get_source_typed(&st, &h, AdtObjectType::Bdef, &n, IncludeKind::Main, &q).await
}
pub async fn bdef_put_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    b: Bytes,
) -> Response {
    put_source_typed(&st, &h, AdtObjectType::Bdef, &n, IncludeKind::Main, b).await
}

pub async fn srvd_create(State(st): State<AdtState>, h: HeaderMap, b: Bytes) -> Response {
    create_object_typed(&st, &h, AdtObjectType::Srvd, b).await
}
pub async fn srvd_get(State(st): State<AdtState>, h: HeaderMap, Path(n): Path<String>) -> Response {
    get_object_typed(&st, &h, AdtObjectType::Srvd, &n).await
}
pub async fn srvd_post(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    post_object_action_typed(&st, &h, AdtObjectType::Srvd, &n, &q).await
}
pub async fn srvd_delete(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
) -> Response {
    delete_object_typed(&st, &h, AdtObjectType::Srvd, &n).await
}
pub async fn srvd_get_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    get_source_typed(&st, &h, AdtObjectType::Srvd, &n, IncludeKind::Main, &q).await
}
pub async fn srvd_put_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    b: Bytes,
) -> Response {
    put_source_typed(&st, &h, AdtObjectType::Srvd, &n, IncludeKind::Main, b).await
}

pub async fn ddlx_create(State(st): State<AdtState>, h: HeaderMap, b: Bytes) -> Response {
    create_object_typed(&st, &h, AdtObjectType::Ddlx, b).await
}
pub async fn ddlx_get(State(st): State<AdtState>, h: HeaderMap, Path(n): Path<String>) -> Response {
    get_object_typed(&st, &h, AdtObjectType::Ddlx, &n).await
}
pub async fn ddlx_post(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    post_object_action_typed(&st, &h, AdtObjectType::Ddlx, &n, &q).await
}
pub async fn ddlx_delete(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
) -> Response {
    delete_object_typed(&st, &h, AdtObjectType::Ddlx, &n).await
}
pub async fn ddlx_get_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    get_source_typed(&st, &h, AdtObjectType::Ddlx, &n, IncludeKind::Main, &q).await
}
pub async fn ddlx_put_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    b: Bytes,
) -> Response {
    put_source_typed(&st, &h, AdtObjectType::Ddlx, &n, IncludeKind::Main, b).await
}

pub async fn dcls_create(State(st): State<AdtState>, h: HeaderMap, b: Bytes) -> Response {
    create_object_typed(&st, &h, AdtObjectType::Dcls, b).await
}
pub async fn dcls_get(State(st): State<AdtState>, h: HeaderMap, Path(n): Path<String>) -> Response {
    get_object_typed(&st, &h, AdtObjectType::Dcls, &n).await
}
pub async fn dcls_post(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    post_object_action_typed(&st, &h, AdtObjectType::Dcls, &n, &q).await
}
pub async fn dcls_delete(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
) -> Response {
    delete_object_typed(&st, &h, AdtObjectType::Dcls, &n).await
}
pub async fn dcls_get_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    get_source_typed(&st, &h, AdtObjectType::Dcls, &n, IncludeKind::Main, &q).await
}
pub async fn dcls_put_main(
    State(st): State<AdtState>,
    h: HeaderMap,
    Path(n): Path<String>,
    b: Bytes,
) -> Response {
    put_source_typed(&st, &h, AdtObjectType::Dcls, &n, IncludeKind::Main, b).await
}

/// Read-only `/DMO/*` DDIC tables metadata (`GET /sap/bc/adt/ddic/tables/{name}`)
pub async fn ddic_table_get(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    let name = decode_adt_name(&raw_name);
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

/// Read-only `/DMO/*` DDIC tables DDL source (`GET /sap/bc/adt/ddic/tables/{name}/source/main`)
pub async fn ddic_table_get_main(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let (_, csrf) = state.store.ensure_session(None, cookie_sid.as_deref());
    let name = decode_adt_name(&raw_name);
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

// ---------------------------------------------------------------------------
// 4. Checkruns, Activation, Pretty Printer, F9 ClassRun, ABAP Unit & Data Preview
// ---------------------------------------------------------------------------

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

    let (csrf, files, target_file_prefix) =
        state.store.with_session(cookie_sid.as_deref(), |session| {
            let prefix = session
                .find_by_uri(&triggering_uri)
                .map(|o| format!("{}.", o.name.to_ascii_lowercase()));
            (
                session.csrf_token.clone(),
                session.collect_source_files(true),
                prefix,
            )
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
        state.store.with_session(cookie_sid.as_deref(), |session| {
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
        });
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

    let (csrf, files, exists) = state.store.with_session(cookie_sid.as_deref(), |session| {
        let exists = session
            .get_object(AdtObjectType::Clas, &target_class)
            .is_some();
        (
            session.csrf_token.clone(),
            session.collect_source_files(true),
            exists,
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
        let mut vm = Vm::new(&prog, VmConfig::default());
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

    let (csrf, files, program_uri, program_name) =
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
        let mut vm = Vm::new(&prog, VmConfig::default());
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

/// `POST /sap/bc/adt/abapsource/prettyprinter/format` — `Shift+F1` ABAP/CDS formatter.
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

/// `POST /sap/bc/adt/datapreview/freestyle` — `F8` Data Preview / SQL Notebook entity preview.
pub async fn datapreview_freestyle_handler(
    State(state): State<AdtState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let cookie_sid = extract_session_cookie(&headers);
    let sql = String::from_utf8_lossy(&body).into_owned();
    let max_rows = params
        .get("rowNumber")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .min(500);

    let entity_name = extract_from_entity(&sql).unwrap_or_else(|| "/DMO/FLIGHT".to_owned());

    let (csrf, files) = state.store.with_session(cookie_sid.as_deref(), |session| {
        (
            session.csrf_token.clone(),
            session.collect_source_files(true),
        )
    });

    let Ok(_permit) = state.exec_semaphore.clone().acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let preview = tokio::task::spawn_blocking(move || {
        let ws = lower_workspace(&files);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        vm.preview_entity(&entity_name, &HashMap::new(), max_rows)
            .map_err(|e| e.message)
    })
    .await;

    match preview {
        Ok(Ok(data)) => xml_response(
            StatusCode::OK,
            "application/vnd.sap.adt.datapreview.table.v1+xml; charset=utf-8",
            datapreview_xml(&data),
            &csrf,
            None,
        ),
        Ok(Err(msg)) => (StatusCode::BAD_REQUEST, msg).into_response(),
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
    let matching: Vec<CloudDiagnostic> = diags
        .iter()
        .filter(|d| d.loc.file.to_ascii_lowercase().starts_with(pref))
        .cloned()
        .collect();
    if matching.is_empty() { diags } else { matching }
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
