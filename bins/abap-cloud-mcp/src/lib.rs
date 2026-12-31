//! Library root for `abap-cloud-mcp` — exposes [`McpState`], [`build_router`], and [`handle_rpc_request`]
//! for both the HTTP/stdio binary and integration tests.

pub mod hardening;
pub mod protocol;
pub mod resources;
pub mod runner;
pub mod tools;
pub mod workspace;

pub use runner::{McpServerArgs, run_mcp_server};

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::hardening::{MAX_MCP_BODY_BYTES, RateLimiter, extract_client_key, verify_bearer_token};
use crate::protocol::{
    JsonRpcRequest, JsonRpcResponse, SERVER_NAME, SERVER_VERSION, initialize_result_for_version,
    render_rpc_response,
};
use crate::resources::{list_resources_json, read_resource};
use crate::tools::{ToolRuntime, dispatch_tool, list_tools};

#[derive(Clone)]
pub struct McpState {
    pub runtime: Arc<ToolRuntime>,
    pub bearer_token: Option<String>,
    pub rate_limiter: Arc<RateLimiter>,
    /// When `true`, consult the rightmost `X-Forwarded-For` hop for per-IP rate limiting
    /// (for deployments behind a trusted reverse proxy / Cloud Foundry gorouter).
    pub trust_proxy: bool,
}

impl McpState {
    #[must_use]
    pub fn mode_label(&self) -> &'static str {
        if self.runtime.workspace.is_local() {
            "local-workspace"
        } else {
            "stateless-cloud"
        }
    }
}

#[derive(Clone)]
struct RateLimitState {
    rate_limiter: Arc<RateLimiter>,
    trust_proxy: bool,
}

/// Build the Axum router serving:
/// - `GET /health/ready` (Cloud Foundry readiness probe)
/// - `POST /mcp` (local `SAPSE.adt-vscode`-compatible path: `http://localhost:<port>/mcp`)
/// - `POST /mcp/abap` (`developers.sap.com` public approuter path: `https://developers.sap.com/mcp/abap`)
pub fn build_router(state: McpState) -> Router {
    build_router_with_adt(state, None)
}

/// Build the Axum router with optional SAP ADT HTTP/XML emulator endpoints
/// (`/sap/bc/adt/*` and `/sap/public/bc/icf/logoff`) for `SAPSE.adt-vscode`.
///
/// Per-IP rate limiting is enforced uniformly across both MCP and merged ADT routes
/// (exempting `/health/ready` for readiness probes).
pub fn build_router_with_adt(state: McpState, adt: Option<abap_cloud_adt::AdtState>) -> Router {
    let rl_state = RateLimitState {
        rate_limiter: Arc::clone(&state.rate_limiter),
        trust_proxy: state.trust_proxy,
    };

    let base = Router::new()
        .route("/health/ready", get(health_ready))
        .route("/mcp", post(mcp_http_handler))
        .route("/mcp/abap", post(mcp_http_handler))
        .layer(DefaultBodyLimit::max(MAX_MCP_BODY_BYTES))
        .with_state(state);

    let merged = if let Some(adt_state) = adt {
        base.merge(abap_cloud_adt::build_adt_router(adt_state))
    } else {
        base
    };

    merged.layer(middleware::from_fn_with_state(
        rl_state,
        rate_limit_middleware,
    ))
}

async fn rate_limit_middleware(
    State(rl): State<RateLimitState>,
    req: Request,
    next: Next,
) -> Response {
    if req.uri().path() == "/health/ready" {
        return next.run(req).await;
    }

    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip().to_string());
    let client_key = extract_client_key(req.headers(), peer_ip.as_deref(), rl.trust_proxy);
    if let Err(retry_after) = rl.rate_limiter.check(&client_key) {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "Rate limit exceeded for ABAP Cloud Playground MCP. Please retry shortly."
            })),
        )
            .into_response();
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, val);
        }
        return resp;
    }

    next.run(req).await
}

async fn health_ready(State(state): State<McpState>) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": SERVER_NAME,
            "version": SERVER_VERSION,
            "mode": state.mode_label(),
        })),
    )
        .into_response()
}

async fn mcp_http_handler(
    State(state): State<McpState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // 1. Optional Bearer token authentication (local HTTP mode matching `SAPSE.adt-vscode`)
    if let Some(ref expected) = state.bearer_token
        && !verify_bearer_token(&headers, expected)
    {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "Unauthorized: valid `Authorization: Bearer <token>` header required."
            })),
        )
            .into_response();
        resp.headers_mut().insert(
            axum::http::header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer"),
        );
        return resp;
    }

    // 2. Parse JSON-RPC 2.0 request
    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => {
            let resp =
                JsonRpcResponse::err(Value::Null, -32700, format!("Parse error: {err}"), None);
            return render_rpc_response(StatusCode::BAD_REQUEST, &headers, &resp);
        }
    };

    // JSON-RPC notifications (no `id` and `notifications/*`) return 202 Accepted with empty body.
    if req.method.starts_with("notifications/") && req.id.is_none() {
        return StatusCode::ACCEPTED.into_response();
    }

    let rpc_resp = handle_rpc_request(&state, req).await;
    render_rpc_response(StatusCode::OK, &headers, &rpc_resp)
}

/// Core protocol-agnostic JSON-RPC 2.0 dispatcher (shared by Streamable HTTP and `--stdio`).
pub async fn handle_rpc_request(state: &McpState, req: JsonRpcRequest) -> JsonRpcResponse {
    let id = req.id.unwrap_or(Value::Null);
    let include_edit_file = state.runtime.workspace.is_local() && state.runtime.enable_edit_file;

    match req.method.as_str() {
        "initialize" => {
            let requested = req.params.get("protocolVersion").and_then(Value::as_str);
            JsonRpcResponse::ok(
                id,
                initialize_result_for_version(state.mode_label(), requested),
            )
        }
        "ping" | "notifications/initialized" | "notifications/cancelled" => {
            JsonRpcResponse::ok(id, json!({}))
        }
        "tools/list" => {
            let tools = list_tools(include_edit_file);
            JsonRpcResponse::ok(id, json!({ "tools": tools }))
        }
        "tools/call" => {
            let tool_name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            if tool_name.is_empty() {
                JsonRpcResponse::err(id, -32602, "tools/call requires params.name", None)
            } else {
                let tool_args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let outcome = dispatch_tool(tool_name, &tool_args, &state.runtime).await;
                JsonRpcResponse::ok(id, outcome)
            }
        }
        "resources/list" => JsonRpcResponse::ok(id, list_resources_json()),
        "resources/templates/list" => JsonRpcResponse::ok(id, json!({ "resourceTemplates": [] })),
        "resources/read" => {
            let uri = req.params.get("uri").and_then(Value::as_str).unwrap_or("");
            match read_resource(uri) {
                Ok(text) => JsonRpcResponse::ok(
                    id,
                    json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": text
                        }]
                    }),
                ),
                Err(msg) => JsonRpcResponse::err(id, -32602, msg, None),
            }
        }
        other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}"), None),
    }
}
