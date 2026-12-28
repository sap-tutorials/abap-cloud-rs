//! Stateless Streamable HTTP & stdio MCP (JSON-RPC 2.0) envelope and formatting.
//!
//! Aligned with `tutorials-mcp-rs` (`developers.sap.com/mcp/*`) and `SAPSE.adt-vscode`'s
//! local HTTP transport (`http://localhost:<port>/mcp`).

use axum::Json;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const SERVER_NAME: &str = "abap-cloud-mcp";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Inbound JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    #[serde(default)]
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Outbound JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    #[must_use]
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    #[must_use]
    pub fn err(id: Value, code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// MCP Tool definition returned by `tools/list`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Wrap a structured JSON tool result into the standard MCP `tools/call` response shape.
#[must_use]
pub fn tool_result_json(payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".into());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false,
    })
}

/// Wrap an application-level tool error into MCP `tools/call` `isError: true`.
#[must_use]
pub fn tool_error(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true,
    })
}

/// Return true if caller explicitly requested SSE stream framing without `application/json`.
#[must_use]
pub fn prefers_sse(headers: &HeaderMap) -> bool {
    let Some(accept) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let lower = accept.to_ascii_lowercase();
    lower.contains("text/event-stream") && !lower.contains("application/json")
}

/// Serialize a JSON-RPC response either as `application/json` or Streamable HTTP SSE.
#[must_use]
pub fn render_rpc_response(
    status: StatusCode,
    headers: &HeaderMap,
    payload: &JsonRpcResponse,
) -> Response {
    if prefers_sse(headers) {
        let data = serde_json::to_string(payload).unwrap_or_else(|_| "{}".into());
        let body = format!("event: message\ndata: {data}\n\n");
        let mut resp = (status, body).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        resp
    } else {
        (status, Json(payload)).into_response()
    }
}

/// Standard `initialize` result advertising protocol version, capabilities, and educational sandbox scope.
#[must_use]
pub fn initialize_result(mode_label: &str) -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false }
        },
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION,
            "mode": mode_label,
            "adtCompatibility": "SAPSE.adt-vscode",
            "license": "SAP Developer License Agreement v3.2 (educational sandbox; non-production; AI model training prohibited)"
        },
        "instructions": "Educational ABAP Cloud (Language Version 5, 2611/2702) & CDS/RAP sandbox MCP server surface-compatible with SAPSE.adt-vscode. Pre-seeded solely with the public /DMO/* Flight Reference dataset in package $TMP. Use abap_object_check, abap_object_activate, abap_unit_run_tests, abap_object_run_action, or abap_playground_run to validate, test, and execute clean-core ABAP Cloud code."
    })
}
