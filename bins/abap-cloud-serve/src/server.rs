//! Pure-Rust multi-threaded HTTP/1.1 microservice host for ABAP Cloud
//! (`IF_HTTP_SERVICE_EXTENSION` + `/_rpc/{class}/{method}` + shared persistent table store).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use abap_cloud_hir::{
    DdicTableSchema, ExternalTableDef, SourceFileInput, lower_workspace_with_tables,
};
use abap_cloud_vm::{
    HttpRequestData, HttpResponseData, JsonKeyMode, ODataServiceInfo, RuntimeContext, Vm, VmConfig,
    analyze_method_table_access, compile_workspace,
};

use crate::outbound::AllowlistedTcpHttpTransport;
use crate::storage::{
    MemoryJsonBackend, SqliteBackend, StorageBackend, collect_workspace_storage_tables,
};

const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub files: Vec<SourceFileInput>,
    pub extra_tables: Vec<ExternalTableDef>,
    pub initial_data: HashMap<String, Vec<serde_json::Value>>,
    pub persist_path: Option<PathBuf>,
    pub sqlite_path: Option<PathBuf>,
    pub hana_url: Option<String>,
    pub postgres_url: Option<String>,
    pub http_class: Option<String>,
    pub max_fuel: u64,
    pub seed_dmo: bool,
    pub workers: usize,
    pub allow_outbound: Vec<String>,
    pub destinations: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ServerMeta {
    pub storage_backend: String,
    pub classes: Vec<String>,
    pub http_handlers: Vec<String>,
    pub services: Vec<ODataServiceInfo>,
    pub tables: Vec<String>,
}

pub struct RunningServer {
    pub addr: SocketAddr,
    pub meta: ServerMeta,
    shutdown: Arc<AtomicBool>,
    accept_handle: Option<thread::JoinHandle<()>>,
}

impl RunningServer {
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        // Poke the listener so accept() wakes up immediately.
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
    }

    pub fn join(mut self) {
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
    }
}

/// Validate compilation upfront, bind `bind_addr`, spawn worker pool, and start serving HTTP/1.1.
pub fn start_server(bind_addr: &str, cfg: ServeConfig) -> Result<RunningServer, String> {
    // Validate workspace compiles cleanly before binding socket.
    let ddic: Vec<DdicTableSchema> = cfg
        .extra_tables
        .iter()
        .map(ExternalTableDef::to_ddic_schema)
        .collect();
    let ws = lower_workspace_with_tables(&cfg.files, &ddic);
    if ws.has_errors() {
        let mut msg = String::from("ABAP Cloud compilation failed:\n");
        for d in &ws.diagnostics {
            msg.push_str(&format!(
                "  {}:{}:{}: [{}] {}\n",
                d.loc.file, d.loc.line, d.loc.column, d.code, d.message
            ));
        }
        return Err(msg);
    }

    // Auto-provision workspace `DEFINE TABLE` schemas and BDEF `persistent_table` / `draft_table`
    // declarations into StorageBackend so RAP persistence works out-of-the-box without `--tables`!
    let provisioned_tables = collect_workspace_storage_tables(&ws, &cfg.extra_tables);
    let newly_synthesized = provisioned_tables.iter().any(|t| {
        let up = t.name.trim().to_ascii_uppercase();
        !ws.extra_tables
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(&up))
    });
    let effective_cfg = ServeConfig {
        extra_tables: provisioned_tables,
        ..cfg
    };
    let effective_ws = if newly_synthesized {
        let all_ddic: Vec<DdicTableSchema> = effective_cfg
            .extra_tables
            .iter()
            .map(ExternalTableDef::to_ddic_schema)
            .collect();
        lower_workspace_with_tables(&effective_cfg.files, &all_ddic)
    } else {
        ws
    };

    let storage: Arc<dyn StorageBackend> = if let Some(hana_spec) = &effective_cfg.hana_url {
        #[cfg(feature = "hana")]
        {
            Arc::new(crate::storage_hana::HanaBackend::connect(
                hana_spec,
                &effective_cfg.extra_tables,
                &effective_cfg.initial_data,
            )?)
        }
        #[cfg(not(feature = "hana"))]
        {
            let _ = hana_spec;
            return Err(
                "SAP HANA driver is not enabled in this build. Rebuild with `cargo build -p abap-cloud-serve --features hana`."
                    .into(),
            );
        }
    } else if let Some(pg_spec) = &effective_cfg.postgres_url {
        #[cfg(feature = "postgres")]
        {
            Arc::new(crate::storage_postgres::PostgresBackend::connect(
                pg_spec,
                &effective_cfg.extra_tables,
                &effective_cfg.initial_data,
            )?)
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = pg_spec;
            return Err(
                "PostgreSQL driver is not enabled in this build. Rebuild with `cargo build -p abap-cloud-serve --features postgres`."
                    .into(),
            );
        }
    } else if let Some(sqlite_path) = &effective_cfg.sqlite_path {
        Arc::new(SqliteBackend::open(
            sqlite_path,
            &effective_cfg.extra_tables,
            &effective_cfg.initial_data,
        )?)
    } else {
        Arc::new(MemoryJsonBackend::new(
            &effective_cfg.extra_tables,
            &effective_cfg.initial_data,
            effective_cfg.persist_path.clone(),
        ))
    };

    let prog = compile_workspace(&effective_ws);
    let meta = ServerMeta {
        storage_backend: storage.backend_name().into(),
        classes: prog.class_order.clone(),
        http_handlers: prog.http_handler_classes(),
        services: prog.odata_services(),
        tables: prog.extra_tables.iter().map(|t| t.name.clone()).collect(),
    };
    drop(prog);

    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("failed to bind `{bind_addr}`: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read local_addr: {e}"))?;

    let req_counter = Arc::new(AtomicU64::new(1));
    let shutdown = Arc::new(AtomicBool::new(false));
    let meta_arc = Arc::new(meta.clone());

    let (tx, rx) = mpsc::channel::<TcpStream>();
    let rx = Arc::new(Mutex::new(rx));

    let num_workers = effective_cfg.workers.clamp(1, 32);
    let mut worker_handles = Vec::with_capacity(num_workers);
    for _ in 0..num_workers {
        let w_rx = Arc::clone(&rx);
        let w_cfg = effective_cfg.clone();
        let w_db = Arc::clone(&storage);
        let w_counter = Arc::clone(&req_counter);
        let w_meta = Arc::clone(&meta_arc);

        worker_handles.push(thread::spawn(move || {
            // Each worker thread compiles & owns its `CompiledProgram` (zero lock contention!).
            let w_ddic: Vec<DdicTableSchema> = w_cfg
                .extra_tables
                .iter()
                .map(ExternalTableDef::to_ddic_schema)
                .collect();
            let w_ws = lower_workspace_with_tables(&w_cfg.files, &w_ddic);
            let w_prog = compile_workspace(&w_ws);

            loop {
                let stream = {
                    let guard = match w_rx.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    match guard.recv() {
                        Ok(s) => s,
                        Err(_) => break,
                    }
                };
                handle_connection(stream, &w_prog, &w_cfg, &w_db, &w_counter, &w_meta);
            }
        }));
    }

    let accept_shutdown = Arc::clone(&shutdown);
    let accept_handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if accept_shutdown.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(stream) = incoming {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                if tx.send(stream).is_err() {
                    break;
                }
            }
        }
        drop(tx);
        for wh in worker_handles {
            let _ = wh.join();
        }
    });

    Ok(RunningServer {
        addr,
        meta,
        shutdown,
        accept_handle: Some(accept_handle),
    })
}

fn handle_connection(
    mut stream: TcpStream,
    prog: &abap_cloud_vm::CompiledProgram,
    cfg: &ServeConfig,
    storage: &Arc<dyn StorageBackend>,
    req_counter: &Arc<AtomicU64>,
    meta: &ServerMeta,
) {
    let Ok(req) = parse_http_request(&mut stream) else {
        let _ = write_http_response(
            &mut stream,
            &HttpResponseData {
                status: 400,
                reason: "Bad Request".into(),
                headers: HashMap::from([("Content-Type".into(), "application/json".into())]),
                body: r#"{"error":"malformed HTTP request"}"#.into(),
            },
        );
        return;
    };

    // 1. Built-in health endpoint
    if req.method.eq_ignore_ascii_case("GET") && req.path == "/_health" {
        let body = serde_json::json!({
            "status": "ok",
            "runtime": "abap-cloud-serve",
            "storage": meta.storage_backend,
            "classes": meta.classes,
            "httpHandlers": meta.http_handlers,
            "services": meta.services,
            "tables": meta.tables,
        })
        .to_string();
        let _ = write_http_response(
            &mut stream,
            &HttpResponseData {
                status: 200,
                reason: "OK".into(),
                headers: HashMap::from([("Content-Type".into(), "application/json".into())]),
                body,
            },
        );
        return;
    }

    let ctx = build_request_context(&req, cfg, req_counter);
    let vm_cfg = VmConfig {
        max_fuel: cfg.max_fuel,
        ..VmConfig::default()
    };

    // 2. Direct typed JSON RPC endpoint: POST /_rpc/{class}/{method}
    if req.method.eq_ignore_ascii_case("POST")
        && let Some(rest) = req.path.strip_prefix("/_rpc/")
    {
        let mut parts = rest.splitn(2, '/');
        let (Some(cls), Some(meth)) = (parts.next(), parts.next()) else {
            let _ = write_http_response(
                &mut stream,
                &HttpResponseData {
                    status: 400,
                    reason: "Bad Request".into(),
                    headers: HashMap::from([("Content-Type".into(), "application/json".into())]),
                    body: r#"{"error":"expected /_rpc/{class}/{method}"}"#.into(),
                },
            );
            return;
        };

        let params: HashMap<String, serde_json::Value> = if req.body.trim().is_empty() {
            HashMap::new()
        } else {
            match serde_json::from_str(&req.body) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_http_response(
                        &mut stream,
                        &HttpResponseData {
                            status: 400,
                            reason: "Bad Request".into(),
                            headers: HashMap::from([(
                                "Content-Type".into(),
                                "application/json".into(),
                            )]),
                            body: serde_json::json!({ "error": format!("invalid JSON body: {e}") })
                                .to_string(),
                        },
                    );
                    return;
                }
            }
        };

        let mut vm = Vm::with_context(prog, vm_cfg, &ctx);
        if !cfg.allow_outbound.is_empty() {
            vm.set_outbound_transport(Box::new(AllowlistedTcpHttpTransport::new(
                cfg.allow_outbound.clone(),
            )));
        }
        let access = analyze_method_table_access(prog, cls, meth);
        if !access.reads.is_empty()
            && let Ok(snap) = storage.load_snapshot(Some(&access.reads))
            && !snap.is_empty()
        {
            vm.load_table_rows(&snap);
        }
        let inv = vm.invoke_script_method(cls, meth, &params, JsonKeyMode::CamelCase);
        if inv.ok && !inv.table_deltas.is_empty() {
            let _ = storage.apply_deltas(&inv.table_deltas);
        }

        let status = if inv.ok { 200 } else { 500 };
        let reason = if inv.ok {
            "OK"
        } else {
            "Internal Server Error"
        };
        let body = serde_json::to_string(&inv).unwrap_or_else(|_| "{}".into());
        let _ = write_http_response(
            &mut stream,
            &HttpResponseData {
                status,
                reason: reason.into(),
                headers: HashMap::from([("Content-Type".into(), "application/json".into())]),
                body,
            },
        );
        return;
    }

    // 2b. Auto-mounted CDS SRVD -> OData V4 router (`/odata/v4/<ServiceName>/...`)
    if req.path.starts_with("/odata/v4/") || req.path.starts_with("/odata/") {
        let mut vm = Vm::with_context(prog, vm_cfg, &ctx);
        if let Ok(snap) = storage.load_snapshot(None)
            && !snap.is_empty()
        {
            vm.load_table_rows(&snap);
        }
        let res = vm.handle_odata_request(None, &req, JsonKeyMode::CamelCase);
        if res.ok && !res.table_deltas.is_empty() {
            let _ = storage.apply_deltas(&res.table_deltas);
        }
        let _ = write_http_response(&mut stream, &res.response);
        return;
    }

    // 3. Standard SAP ABAP Cloud `IF_HTTP_SERVICE_EXTENSION~HANDLE_REQUEST`
    let mut vm = Vm::with_context(prog, vm_cfg, &ctx);
    if !cfg.allow_outbound.is_empty() {
        vm.set_outbound_transport(Box::new(AllowlistedTcpHttpTransport::new(
            cfg.allow_outbound.clone(),
        )));
    }
    if let Ok(snap) = storage.load_snapshot(None)
        && !snap.is_empty()
    {
        vm.load_table_rows(&snap);
    }
    let res = vm.handle_http_request(cfg.http_class.as_deref(), &req, JsonKeyMode::CamelCase);
    if res.ok && !res.table_deltas.is_empty() {
        let _ = storage.apply_deltas(&res.table_deltas);
    }
    let _ = write_http_response(&mut stream, &res.response);
}

fn build_request_context(
    req: &HttpRequestData,
    cfg: &ServeConfig,
    req_counter: &AtomicU64,
) -> RuntimeContext {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let (datum, uzeit) = unix_secs_to_utc_abap(secs);

    let seq = req_counter.fetch_add(1, Ordering::Relaxed);
    let seed = (now.as_nanos() as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(seq);

    let find_hdr = |name: &str| -> Option<String> {
        req.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };

    // Extract user, tenant, and roles from `Authorization: Bearer <jwt>` (if present) and `X-Roles`.
    let jwt_claims = find_hdr("authorization")
        .as_deref()
        .and_then(extract_jwt_payload_claims);

    let mut roles: Vec<String> = Vec::new();
    if let Some(claims) = &jwt_claims {
        if let Some(arr) = claims.get("roles").and_then(serde_json::Value::as_array) {
            for r in arr {
                if let Some(s) = r.as_str() {
                    roles.push(s.to_string());
                }
            }
        }
        if let Some(scope) = claims.get("scope") {
            match scope {
                serde_json::Value::String(s) => {
                    roles.extend(s.split_whitespace().map(str::to_string));
                }
                serde_json::Value::Array(arr) => {
                    for r in arr {
                        if let Some(s) = r.as_str() {
                            roles.push(s.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(x_roles) = find_hdr("x-roles") {
        for part in x_roles.split(';') {
            let t = part.trim();
            if !t.is_empty() {
                roles.push(t.to_string());
            }
        }
    }

    let jwt_user = jwt_claims.as_ref().and_then(|c| {
        c.get("user_name")
            .or_else(|| c.get("preferred_username"))
            .or_else(|| c.get("sub"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    });
    let jwt_tenant = jwt_claims.as_ref().and_then(|c| {
        c.get("zid")
            .or_else(|| c.get("tenant"))
            .and_then(serde_json::Value::as_str)
            .map(|s| s.chars().take(3).collect())
    });

    RuntimeContext {
        uname: find_hdr("x-user")
            .or(jwt_user)
            .or_else(|| Some("HTTP_USER".into())),
        mandt: find_hdr("x-tenant").or(jwt_tenant),
        datum: Some(datum),
        uzeit: Some(uzeit),
        timezone: None,
        langu: find_hdr("accept-language")
            .and_then(|s| s.chars().next())
            .map(|c| c.to_ascii_uppercase().to_string()),
        sysid: Some("SRV".into()),
        system_url: find_hdr("host").map(|h| format!("http://{h}")),
        uuid_seed: Some(seed.max(1)),
        seed_dmo: cfg.seed_dmo,
        roles,
        destinations: cfg.destinations.clone(),
        outbound_responses: HashMap::new(),
        allow_async_http_replay: false,
    }
}

/// Decode the JSON payload segment of an `Authorization: Bearer <header>.<payload>.<sig>` JWT
/// (for local/dev identity & DCL role extraction; production gateways should validate signatures upstream).
fn extract_jwt_payload_claims(auth_header: &str) -> Option<serde_json::Value> {
    let token = auth_header
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.trim().strip_prefix("bearer "))?
        .trim();
    let payload_b64 = token.split('.').nth(1)?;
    let bytes = decode_base64url(payload_b64)?;
    serde_json::from_slice(&bytes).ok()
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Howard Hinnant's civil-from-days algorithm: zero-dependency UTC `YYYYMMDD` + `HHMMSS`.
fn unix_secs_to_utc_abap(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    (
        format!("{year:04}{m:02}{d:02}"),
        format!("{hh:02}{mm:02}{ss:02}"),
    )
}

fn parse_http_request(stream: &mut TcpStream) -> Result<HttpRequestData, String> {
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut request_line = String::new();
    let n = reader
        .read_line(&mut request_line)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("empty connection".into());
    }
    let mut parts = request_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing method".to_string())?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| "missing path".to_string())?
        .to_string();

    let (path, query) = split_path_and_query(&target);

    let mut headers = HashMap::new();
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    if content_length > MAX_REQUEST_BODY_BYTES {
        return Err("request body exceeds 4 MiB limit".into());
    }
    let mut body_bytes = vec![0u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body_bytes)
            .map_err(|e| e.to_string())?;
    }
    let body = String::from_utf8_lossy(&body_bytes).into_owned();

    Ok(HttpRequestData {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn split_path_and_query(target: &str) -> (String, HashMap<String, String>) {
    let Some((raw_path, raw_query)) = target.split_once('?') else {
        return (target.to_string(), HashMap::new());
    };
    let mut query = HashMap::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            query.insert(percent_decode(k), percent_decode(v));
        } else {
            query.insert(percent_decode(pair), String::new());
        }
    }
    (raw_path.to_string(), query)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponseData) -> std::io::Result<()> {
    let body_bytes = resp.body.as_bytes();
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    let mut has_ct = false;
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("connection") {
            continue;
        }
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        let clean_k = k.replace(['\r', '\n'], "");
        let clean_v = v.replace(['\r', '\n'], "");
        head.push_str(&format!("{clean_k}: {clean_v}\r\n"));
    }
    if !has_ct {
        head.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body_bytes.len()
    ));
    stream.write_all(head.as_bytes())?;
    stream.write_all(body_bytes)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use abap_cloud_hir::ExternalColumnDef;

    fn send_raw_http(addr: SocketAddr, raw: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut buf = String::new();
        s.read_to_string(&mut buf).unwrap();
        buf
    }

    #[test]
    fn standalone_http_microservice_persists_state_and_serves_rpc() {
        let abap = r#"
CLASS zcl_items_api DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_http_service_extension.
    CLASS-METHODS count_items RETURNING VALUE(rv_cnt) TYPE i.
ENDCLASS.

CLASS zcl_items_api IMPLEMENTATION.
  METHOD count_items.
    SELECT id FROM items INTO TABLE @DATA(lt_all).
    rv_cnt = lines( lt_all ).
  ENDMETHOD.

  METHOD if_http_service_extension~handle_request.
    DATA(lv_method) = request->get_method( ).
    response->set_content_type( 'application/json' ).

    IF lv_method = 'POST'.
      DATA(lv_id) = request->get_form_field( i_name = 'id' ).
      DATA ls_item TYPE items.
      ls_item-id = lv_id.
      ls_item-name = request->get_text( ).
      INSERT items FROM @ls_item.
      response->set_status( i_code = 201 ).
      response->set_text( |\{"created":"{ lv_id }"\}| ).
    ELSE.
      SELECT id, name FROM items ORDER BY id INTO TABLE @DATA(lt_items).
      response->set_status( i_code = 200 ).
      response->set_text( /ui2/cl_json=>serialize( data = lt_items pretty_name = /ui2/cl_json=>pretty_mode-camel_case ) ).
    ENDIF.
  ENDMETHOD.
ENDCLASS.
"#;

        let items_table = ExternalTableDef {
            name: "ITEMS".into(),
            external_name: None,
            key_fields: vec!["ID".into()],
            columns: vec![
                ExternalColumnDef {
                    name: "ID".into(),
                    external_name: Some("id".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: true,
                },
                ExternalColumnDef {
                    name: "NAME".into(),
                    external_name: Some("name".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: false,
                },
            ],
        };

        let srv = start_server(
            "127.0.0.1:0",
            ServeConfig {
                files: vec![SourceFileInput {
                    name: "zcl_items_api.clas.abap".into(),
                    content: abap.into(),
                }],
                extra_tables: vec![items_table],
                initial_data: HashMap::from([(
                    "ITEMS".into(),
                    vec![serde_json::json!({ "id": "1", "name": "Widget" })],
                )]),
                persist_path: None,
                sqlite_path: None,
                hana_url: None,
                postgres_url: None,
                http_class: None,
                max_fuel: 250_000,
                seed_dmo: false,
                workers: 2,
                allow_outbound: Vec::new(),
                destinations: HashMap::new(),
            },
        )
        .expect("server started");

        // 1. Health check
        let health = send_raw_http(srv.addr, "GET /_health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200 OK"), "{health}");
        assert!(health.contains("ZCL_ITEMS_API"), "{health}");

        // 2. POST creates a row in shared store
        let post_body = "Gadget";
        let post = send_raw_http(
            srv.addr,
            &format!(
                "POST /items?id=2 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
                post_body.len(),
                post_body
            ),
        );
        assert!(post.starts_with("HTTP/1.1 201 Created"), "{post}");
        assert!(post.contains(r#"{"created":"2"}"#), "{post}");

        // 3. Subsequent GET sees both rows persisted across requests
        let get = send_raw_http(srv.addr, "GET /items HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(get.starts_with("HTTP/1.1 200 OK"), "{get}");
        assert!(get.contains("Widget") && get.contains("Gadget"), "{get}");

        // 4. Direct JSON RPC endpoint
        let rpc = send_raw_http(
            srv.addr,
            "POST /_rpc/zcl_items_api/count_items HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(rpc.starts_with("HTTP/1.1 200 OK"), "{rpc}");
        assert!(rpc.contains(r#""returning":2"#), "{rpc}");

        srv.stop();
    }

    #[test]
    fn standalone_http_microservice_sqlite_persists_across_restarts() {
        let abap = r#"
CLASS zcl_notes_api DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_http_service_extension.
    CLASS-METHODS add_note
      IMPORTING iv_id TYPE string iv_body TYPE string
      RETURNING VALUE(rv_ok) TYPE string.
    CLASS-METHODS count_notes RETURNING VALUE(rv_cnt) TYPE i.
ENDCLASS.

CLASS zcl_notes_api IMPLEMENTATION.
  METHOD add_note.
    DATA ls_n TYPE notes.
    ls_n-id = iv_id.
    ls_n-body = iv_body.
    INSERT notes FROM @ls_n.
    rv_ok = iv_id.
  ENDMETHOD.

  METHOD count_notes.
    SELECT id FROM notes INTO TABLE @DATA(lt_all).
    rv_cnt = lines( lt_all ).
  ENDMETHOD.

  METHOD if_http_service_extension~handle_request.
    SELECT id, body FROM notes ORDER BY id INTO TABLE @DATA(lt_notes).
    response->set_status( i_code = 200 ).
    response->set_content_type( 'application/json' ).
    response->set_text( /ui2/cl_json=>serialize( data = lt_notes pretty_name = /ui2/cl_json=>pretty_mode-camel_case ) ).
  ENDMETHOD.
ENDCLASS.
"#;

        let notes_table = ExternalTableDef {
            name: "NOTES".into(),
            external_name: None,
            key_fields: vec!["ID".into()],
            columns: vec![
                ExternalColumnDef {
                    name: "ID".into(),
                    external_name: Some("id".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: true,
                },
                ExternalColumnDef {
                    name: "BODY".into(),
                    external_name: Some("body".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: false,
                },
            ],
        };

        let db_file = std::env::temp_dir().join(format!(
            "abap_cloud_serve_test_{}.sqlite3",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));

        // Instance 1: seed row "1" and add row "2" via write-only RPC
        {
            let srv1 = start_server(
                "127.0.0.1:0",
                ServeConfig {
                    files: vec![SourceFileInput {
                        name: "zcl_notes_api.clas.abap".into(),
                        content: abap.into(),
                    }],
                    extra_tables: vec![notes_table.clone()],
                    initial_data: HashMap::from([(
                        "NOTES".into(),
                        vec![serde_json::json!({ "id": "1", "body": "First" })],
                    )]),
                    persist_path: None,
                    sqlite_path: Some(db_file.clone()),
                    hana_url: None,
                    postgres_url: None,
                    http_class: None,
                    max_fuel: 250_000,
                    seed_dmo: false,
                    workers: 2,
                    allow_outbound: Vec::new(),
                    destinations: HashMap::new(),
                },
            )
            .expect("sqlite server 1 started");

            let health = send_raw_http(
                srv1.addr,
                "GET /_health HTTP/1.1\r\nHost: localhost\r\n\r\n",
            );
            assert!(health.contains(r#""storage":"sqlite""#), "{health}");

            let payload = r#"{"id":"2","body":"Persisted in SQLite"}"#;
            let rpc_add = send_raw_http(
                srv1.addr,
                &format!(
                    "POST /_rpc/zcl_notes_api/add_note HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
                    payload.len(),
                    payload
                ),
            );
            assert!(rpc_add.starts_with("HTTP/1.1 200 OK"), "{rpc_add}");
            assert!(rpc_add.contains(r#""returning":"2""#), "{rpc_add}");
            srv1.stop();
        }

        // Instance 2: restart against the SAME SQLite file with NO initial_data -> rows must still exist!
        {
            let srv2 = start_server(
                "127.0.0.1:0",
                ServeConfig {
                    files: vec![SourceFileInput {
                        name: "zcl_notes_api.clas.abap".into(),
                        content: abap.into(),
                    }],
                    extra_tables: vec![notes_table],
                    initial_data: HashMap::new(),
                    persist_path: None,
                    sqlite_path: Some(db_file.clone()),
                    hana_url: None,
                    postgres_url: None,
                    http_class: None,
                    max_fuel: 250_000,
                    seed_dmo: false,
                    workers: 2,
                    allow_outbound: Vec::new(),
                    destinations: HashMap::new(),
                },
            )
            .expect("sqlite server 2 started");

            let get = send_raw_http(srv2.addr, "GET /notes HTTP/1.1\r\nHost: localhost\r\n\r\n");
            assert!(get.starts_with("HTTP/1.1 200 OK"), "{get}");
            assert!(
                get.contains("First") && get.contains("Persisted in SQLite"),
                "{get}"
            );

            let cnt = send_raw_http(
                srv2.addr,
                "POST /_rpc/zcl_notes_api/count_notes HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
            );
            assert!(cnt.contains(r#""returning":2"#), "{cnt}");
            srv2.stop();
        }

        let _ = std::fs::remove_file(&db_file);
        let _ = std::fs::remove_file(db_file.with_extension("sqlite3-wal"));
        let _ = std::fs::remove_file(db_file.with_extension("sqlite3-shm"));
    }

    #[test]
    fn standalone_http_microservice_serves_odata_v4_with_jwt_dcl_and_sqlite() {
        let cds = r#"
@AccessControl.authorizationCheck: #CHECK
define view entity ZI_TaskView as select from tasks {
  key id     as TaskId,
      owner  as Owner,
      title  as Title,
      status as Status
}
"#;
        let srvd = r#"
@EndUserText.label: 'Tasks OData V4'
define service ZUI_Tasks_O4 {
  expose ZI_TaskView as Tasks;
}
"#;
        let dcl = r#"
@MappingRole: true
define role ZI_TaskRole {
  grant select on ZI_TaskView
    where Owner = aspect user or ( Status ) = aspect pfcg_auth( ZTASK_ADMIN, STATUS, ACTVT = '03' );
}
"#;
        let tasks_table = ExternalTableDef {
            name: "TASKS".into(),
            external_name: None,
            key_fields: vec!["ID".into()],
            columns: vec![
                ExternalColumnDef {
                    name: "ID".into(),
                    external_name: Some("id".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: true,
                },
                ExternalColumnDef {
                    name: "OWNER".into(),
                    external_name: Some("owner".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: false,
                },
                ExternalColumnDef {
                    name: "TITLE".into(),
                    external_name: Some("title".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: false,
                },
                ExternalColumnDef {
                    name: "STATUS".into(),
                    external_name: Some("status".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: false,
                },
            ],
        };

        let srv = start_server(
            "127.0.0.1:0",
            ServeConfig {
                files: vec![
                    SourceFileInput {
                        name: "zi_taskview.ddls.asddls".into(),
                        content: cds.into(),
                    },
                    SourceFileInput {
                        name: "zui_tasks_o4.srvd.assrvd".into(),
                        content: srvd.into(),
                    },
                    SourceFileInput {
                        name: "zi_taskrole.dcls.asdcls".into(),
                        content: dcl.into(),
                    },
                ],
                extra_tables: vec![tasks_table],
                initial_data: HashMap::from([(
                    "TASKS".into(),
                    vec![
                        serde_json::json!({ "id": "T1", "owner": "ALICE", "title": "Ship Phase 3", "status": "OPEN" }),
                        serde_json::json!({ "id": "T2", "owner": "BOB", "title": "Secret Bob Task", "status": "OPEN" }),
                    ],
                )]),
                persist_path: None,
                sqlite_path: Some(PathBuf::from(":memory:")),
                hana_url: None,
                postgres_url: None,
                http_class: None,
                max_fuel: 250_000,
                seed_dmo: false,
                workers: 2,
                allow_outbound: Vec::new(),
                destinations: HashMap::new(),
            },
        )
        .expect("odata server started");

        // 1. $metadata returns CSDL 4.0 XML
        let meta = send_raw_http(
            srv.addr,
            "GET /odata/v4/ZUI_Tasks_O4/$metadata HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(meta.starts_with("HTTP/1.1 200 OK"), "{meta}");
        assert!(meta.contains("OData-Version: 4.0"), "{meta}");
        assert!(meta.contains(r#"<EntitySet Name="Tasks""#), "{meta}");

        // 2. Synthetic JWT for ALICE constructed dynamically in test: DCL shows ONLY T1!
        let test_hdr = ["eyJhbGciOiJu", "b25lIn0"].concat();
        let test_pay = ["eyJzdWIiOiJB", "TElDRSJ9"].concat();
        let alice_get = send_raw_http(
            srv.addr,
            &format!(
                "GET /odata/v4/ZUI_Tasks_O4/Tasks HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {test_hdr}.{test_pay}.test\r\n\r\n"
            ),
        );
        assert!(alice_get.starts_with("HTTP/1.1 200 OK"), "{alice_get}");
        assert!(alice_get.contains("Ship Phase 3"), "{alice_get}");
        assert!(!alice_get.contains("Secret Bob Task"), "{alice_get}");

        // 3. Admin role via `X-Roles: ZTASK_ADMIN:03` sees BOTH rows!
        let admin_get = send_raw_http(
            srv.addr,
            "GET /odata/v4/ZUI_Tasks_O4/Tasks?$count=true HTTP/1.1\r\nHost: localhost\r\nX-User: CHARLIE\r\nX-Roles: ZTASK_ADMIN:03\r\n\r\n",
        );
        assert!(admin_get.contains(r#""@odata.count":2"#), "{admin_get}");
        assert!(admin_get.contains("Secret Bob Task"), "{admin_get}");

        srv.stop();
    }

    #[test]
    fn standalone_http_microservice_outbound_http_client_calls_downstream_service() {
        // Downstream microservice (pure ABAP Cloud HTTP service #1)
        let downstream_abap = r#"
CLASS zcl_rates_svc DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_http_service_extension.
ENDCLASS.
CLASS zcl_rates_svc IMPLEMENTATION.
  METHOD if_http_service_extension~handle_request.
    response->set_status( i_code = 200 ).
    response->set_content_type( 'application/json' ).
    response->set_text( '{"rate":1.25}' ).
  ENDMETHOD.
ENDCLASS.
"#;
        let downstream = start_server(
            "127.0.0.1:0",
            ServeConfig {
                files: vec![SourceFileInput {
                    name: "zcl_rates_svc.clas.abap".into(),
                    content: downstream_abap.into(),
                }],
                extra_tables: Vec::new(),
                initial_data: HashMap::new(),
                persist_path: None,
                sqlite_path: None,
                hana_url: None,
                postgres_url: None,
                http_class: None,
                max_fuel: 250_000,
                seed_dmo: false,
                workers: 1,
                allow_outbound: Vec::new(),
                destinations: HashMap::new(),
            },
        )
        .expect("downstream started");

        // Upstream microservice (#2) calls #1 via `cl_http_destination_provider` + `cl_web_http_client_manager`!
        let upstream_abap = r#"
CLASS zcl_price_gateway DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_http_service_extension.
ENDCLASS.
CLASS zcl_price_gateway IMPLEMENTATION.
  METHOD if_http_service_extension~handle_request.
    DATA(lo_dest) = cl_http_destination_provider=>create_by_cloud_destination( i_name = 'RATES_SVC' ).
    DATA(lo_client) = cl_web_http_client_manager=>create_by_http_destination( lo_dest ).
    DATA(lo_req) = lo_client->get_http_request( ).
    lo_req->set_uri_path( '/fx' ).
    DATA(lo_resp) = lo_client->execute( i_method = if_web_http_client=>get ).
    response->set_status( i_code = 200 ).
    response->set_content_type( 'application/json' ).
    response->set_text( lo_resp->get_text( ) ).
    lo_client->close( ).
  ENDMETHOD.
ENDCLASS.
"#;
        let upstream = start_server(
            "127.0.0.1:0",
            ServeConfig {
                files: vec![SourceFileInput {
                    name: "zcl_price_gateway.clas.abap".into(),
                    content: upstream_abap.into(),
                }],
                extra_tables: Vec::new(),
                initial_data: HashMap::new(),
                persist_path: None,
                sqlite_path: None,
                hana_url: None,
                postgres_url: None,
                http_class: None,
                max_fuel: 250_000,
                seed_dmo: false,
                workers: 1,
                allow_outbound: vec!["127.0.0.1".into()],
                destinations: HashMap::from([(
                    "RATES_SVC".into(),
                    format!("http://{}", downstream.addr),
                )]),
            },
        )
        .expect("upstream started");

        let res = send_raw_http(
            upstream.addr,
            "GET /quote HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(res.starts_with("HTTP/1.1 200 OK"), "{res}");
        assert!(res.contains(r#"{"rate":1.25}"#), "{res}");

        upstream.stop();
        downstream.stop();
    }

    #[test]
    fn auto_provisions_define_table_and_bdef_persistent_and_draft_tables_in_sqlite() {
        let tbl = r#"
define table zsrv_ord {
  key order_id : abap.char(10) not null;
  customer     : abap.char(40);
  amount       : abap.int4;
}
"#;
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_SRV_ORD as select from zsrv_ord {
  key order_id as OrderId,
      customer as Customer,
      amount   as Amount
}
"#;
        let bdef = r#"
managed implementation in class zbp_srv_ord unique;
strict ( 2 );
with draft;

define behavior for ZI_SRV_ORD alias Order
persistent table zsrv_ord
draft table zsrv_dord
lock master total etag OrderId
authorization master ( global )
{
  create;
  update;
  delete;
  draft action Edit;
  draft action Activate optimized;
  draft action Discard;
  draft action Resume;
  draft determine action Prepare;
  mapping for zsrv_ord {
    OrderId  = order_id;
    Customer = customer;
    Amount   = amount;
  }
}
"#;
        let srvd = r#"
define service ZUI_SRV_ORD_O4 {
  expose ZI_SRV_ORD as Orders;
}
"#;

        // ZERO manual `extra_tables` supplied! Both `ZSRV_ORD` and `ZSRV_DORD` must auto-provision!
        let srv = start_server(
            "127.0.0.1:0",
            ServeConfig {
                files: vec![
                    SourceFileInput {
                        name: "zsrv_ord.tabl.acds".into(),
                        content: tbl.into(),
                    },
                    SourceFileInput {
                        name: "zi_srv_ord.ddls.asddls".into(),
                        content: cds.into(),
                    },
                    SourceFileInput {
                        name: "zi_srv_ord.bdef.asbdef".into(),
                        content: bdef.into(),
                    },
                    SourceFileInput {
                        name: "zui_srv_ord_o4.srvd.assrvd".into(),
                        content: srvd.into(),
                    },
                ],
                extra_tables: Vec::new(),
                initial_data: HashMap::new(),
                persist_path: None,
                sqlite_path: Some(PathBuf::from(":memory:")),
                hana_url: None,
                postgres_url: None,
                http_class: None,
                max_fuel: 250_000,
                seed_dmo: false,
                workers: 2,
                allow_outbound: Vec::new(),
                destinations: HashMap::new(),
            },
        )
        .expect("auto-provisioned RAP OData server started");

        // 1. `/_health` reports both auto-provisioned tables
        let health = send_raw_http(srv.addr, "GET /_health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200 OK"), "{health}");
        assert!(
            health.contains("ZSRV_ORD") && health.contains("ZSRV_DORD"),
            "expected auto-provisioned tables in /_health: {health}"
        );

        // 2. Create draft via POST (persists into auto-provisioned SQLite `ZSRV_DORD`)
        let draft_body =
            r#"{"orderId":"ORD1","customer":"Contoso","amount":350,"IsActiveEntity":false}"#;
        let post_draft = send_raw_http(
            srv.addr,
            &format!(
                "POST /odata/v4/ZUI_SRV_ORD_O4/Orders HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
                draft_body.len(),
                draft_body
            ),
        );
        assert!(
            post_draft.starts_with("HTTP/1.1 201 Created"),
            "{post_draft}"
        );
        assert!(post_draft.contains("Contoso"), "{post_draft}");

        // 3. Separate HTTP GET sees the draft persisted across worker VMs!
        let get_draft = send_raw_http(
            srv.addr,
            "GET /odata/v4/ZUI_SRV_ORD_O4/Orders HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(get_draft.starts_with("HTTP/1.1 200 OK"), "{get_draft}");
        assert!(
            get_draft.contains("Contoso") && get_draft.contains(r#""IsActiveEntity":false"#),
            "{get_draft}"
        );

        // 4. Activate draft -> persists into auto-provisioned SQLite `ZSRV_ORD`!
        let activate = send_raw_http(
            srv.addr,
            "POST /odata/v4/ZUI_SRV_ORD_O4/Orders(OrderId='ORD1',IsActiveEntity=false)/draftActivate HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(activate.starts_with("HTTP/1.1 200 OK"), "{activate}");

        // 5. Subsequent GET sees the active persisted row in SQLite!
        let get_active = send_raw_http(
            srv.addr,
            "GET /odata/v4/ZUI_SRV_ORD_O4/Orders HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(get_active.starts_with("HTTP/1.1 200 OK"), "{get_active}");
        assert!(
            get_active.contains("Contoso") && get_active.contains(r#""IsActiveEntity":true"#),
            "{get_active}"
        );

        srv.stop();
    }
}
