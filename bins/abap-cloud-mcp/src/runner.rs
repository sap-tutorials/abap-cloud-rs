//! Reusable CLI arguments & server entrypoint for both `abap-cloud-mcp` and `abap-cloud mcp`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use abap_cloud_adt::{
    AdtState, DEFAULT_DEBOUNCE_MS, DEFAULT_MAX_SESSIONS_PER_USER, RemoteCapConfig, SessionStore,
};
use clap::Args;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

use crate::hardening::RateLimiter;
use crate::protocol::{JsonRpcRequest, JsonRpcResponse};
use crate::tools::ToolRuntime;
use crate::workspace::WorkspaceStore;
use crate::{McpState, build_router_with_adt, handle_rpc_request};

/// Shared CLI flags for launching the ADT-compatible ABAP Cloud Playground MCP Server.
#[derive(Debug, Clone, Args)]
pub struct McpServerArgs {
    /// Run over line-delimited JSON-RPC 2.0 on stdin/stdout instead of HTTP.
    #[arg(long, env = "ABAP_MCP_STDIO")]
    pub stdio: bool,

    /// Run strictly stateless (no local filesystem access; for developers.sap.com/mcp/abap).
    #[arg(long, env = "ABAP_MCP_STATELESS")]
    pub stateless: bool,

    /// Local directory containing AFF ABAP/CDS source files (`*.clas.abap`, `*.ddls.acds`, etc.).
    #[arg(long, env = "ABAP_MCP_WORKSPACE")]
    pub workspace: Option<PathBuf>,

    /// Opt-in to expose `abap_object_edit_file` in local `--workspace` mode
    /// (mirrors `adt.mcpServer.enableEditFileToolForABAPObjects` in SAPSE.adt-vscode).
    #[arg(long, env = "ABAP_MCP_ENABLE_EDIT_FILE")]
    pub enable_edit_file: bool,

    /// HTTP bind host (default: `127.0.0.1` locally, or `0.0.0.0` when `--stateless` is set).
    #[arg(long, env = "ABAP_MCP_HOST")]
    pub host: Option<String>,

    /// HTTP listen port (default: `$PORT` if set, otherwise `2236` matching SAPSE.adt-vscode).
    #[arg(long, env = "PORT", default_value_t = 2236)]
    pub port: u16,

    /// Explicit Bearer token for HTTP mode. In local HTTP mode without `--no-auth`, a random token
    /// is auto-generated and printed to stderr. Ignored in `--stateless` public mode unless explicitly set.
    #[arg(long, env = "ABAP_MCP_TOKEN")]
    pub token: Option<String>,

    /// Disable Bearer token requirement in local HTTP mode.
    #[arg(long, env = "ABAP_MCP_NO_AUTH")]
    pub no_auth: bool,

    /// Maximum concurrent CPU-bound ABAP HIR/VM executions.
    #[arg(long, env = "ABAP_MCP_MAX_CONCURRENT", default_value_t = 8)]
    pub max_concurrent: usize,

    /// Per-IP requests per minute limit (0 = unlimited; default: 120 in `--stateless` mode, 0 locally).
    #[arg(long, env = "ABAP_MCP_RATE_LIMIT_RPM")]
    pub rate_limit_rpm: Option<u32>,

    /// Trust `X-Forwarded-For` (rightmost proxy hop) when keying per-IP rate limits
    /// behind a reverse proxy or Cloud Foundry gorouter.
    #[arg(long, env = "ABAP_MCP_TRUST_PROXY")]
    pub trust_proxy: bool,

    /// Enable the SAP ADT HTTP/XML emulator (`/sap/bc/adt/*`) for `SAPSE.adt-vscode`.
    #[arg(long, env = "ABAP_ADT_ENABLED", default_value_t = true, action = clap::ArgAction::Set)]
    pub enable_adt: bool,

    /// Remote CAP workspace persistence base URL (optional; active in `--stateless` mode when
    /// paired with `ABAP_WORKSPACE_API_KEY`).
    #[arg(long, env = "ABAP_WORKSPACE_API_URL")]
    pub workspace_api_url: Option<String>,

    /// Shared HMAC-SHA256 secret for CAP workspace persistence and AppRouter user-header signing.
    #[arg(long, env = "ABAP_WORKSPACE_API_KEY", hide_env_values = true)]
    pub workspace_api_key: Option<String>,

    /// Debounce delay in milliseconds before flushing dirty ADT workspaces to CAP.
    #[arg(long, env = "ABAP_WORKSPACE_DEBOUNCE_MS", default_value_t = DEFAULT_DEBOUNCE_MS)]
    pub workspace_debounce_ms: u64,

    /// Maximum concurrent in-RAM ADT sessions per authenticated user.
    #[arg(long, env = "ABAP_ADT_MAX_SESSIONS_PER_USER", default_value_t = DEFAULT_MAX_SESSIONS_PER_USER)]
    pub adt_max_sessions_per_user: usize,
}

/// Start the ABAP Cloud Playground MCP server in `--stdio` or Streamable HTTP mode.
pub async fn run_mcp_server(cli: McpServerArgs) -> ExitCode {
    let workspace_dir = cli.workspace.clone();
    let workspace = if cli.stateless {
        WorkspaceStore::stateless()
    } else if let Some(dir) = cli.workspace {
        match WorkspaceStore::local(dir) {
            Ok(ws) => ws,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else if cli.stdio {
        match std::env::current_dir()
            .and_then(|d| WorkspaceStore::local(d).map_err(std::io::Error::other))
        {
            Ok(ws) => ws,
            Err(e) => {
                eprintln!("error: failed to open current directory as workspace: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        WorkspaceStore::stateless()
    };

    let enable_edit_file = !cli.stateless && cli.enable_edit_file && workspace.is_local();
    let default_rpm = if cli.stateless { 120 } else { 0 };
    let rpm = cli.rate_limit_rpm.unwrap_or(default_rpm);

    let bearer_token = if cli.stdio || cli.no_auth {
        None
    } else if let Some(tok) = cli.token.filter(|t| !t.trim().is_empty()) {
        Some(tok)
    } else if cli.stateless {
        None
    } else {
        // Local HTTP mode mirrors SAPSE.adt-vscode: auto-generate a session bearer token.
        Some(Uuid::new_v4().to_string())
    };

    let state = McpState {
        runtime: Arc::new(ToolRuntime::new(
            workspace,
            enable_edit_file,
            cli.max_concurrent,
        )),
        bearer_token: bearer_token.clone(),
        rate_limiter: Arc::new(RateLimiter::new(rpm)),
        trust_proxy: cli.trust_proxy,
    };

    if cli.stdio {
        if let Err(e) = run_stdio_loop(state).await {
            eprintln!("error: stdio MCP loop terminated: {e}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    let host = cli.host.unwrap_or_else(|| {
        if cli.stateless {
            "0.0.0.0".into()
        } else {
            "127.0.0.1".into()
        }
    });
    let addr: SocketAddr = match format!("{host}:{}", cli.port).parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: invalid bind address `{host}:{}`: {e}", cli.port);
            return ExitCode::FAILURE;
        }
    };

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: failed to bind {addr}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let adt_state = if cli.enable_adt {
        let remote_cfg = if cli.stateless {
            let api_url = cli
                .workspace_api_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let api_key = cli
                .workspace_api_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match (api_url, api_key) {
                (Some(url), Some(key)) => Some(RemoteCapConfig {
                    base_url: url.to_owned(),
                    api_key: key.to_owned(),
                    debounce_ms: cli.workspace_debounce_ms,
                    max_sessions_per_user: cli.adt_max_sessions_per_user.max(1),
                }),
                (Some(_), None) | (None, Some(_)) => {
                    eprintln!(
                        "warning: both ABAP_WORKSPACE_API_URL and ABAP_WORKSPACE_API_KEY must be set for remote CAP persistence; falling back to ephemeral ADT sessions."
                    );
                    None
                }
                (None, None) => None,
            }
        } else {
            None
        };

        let adt_store = if let Some(cfg) = remote_cfg {
            SessionStore::remote(cfg)
        } else if cli.stateless {
            SessionStore::ephemeral()
        } else if let Some(dir) = workspace_dir {
            match SessionStore::local(dir) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: failed to initialize ADT local store: {e}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            SessionStore::ephemeral()
        };
        Some(AdtState::new(adt_store, cli.max_concurrent))
    } else {
        None
    };

    eprintln!("abap-cloud-mcp listening on http://{addr}/mcp (and /mcp/abap)");
    eprintln!("  mode:           {}", state.mode_label());
    if let Some(ref st) = adt_state {
        eprintln!(
            "  ADT endpoint:   http://{addr}/sap/bc/adt/discovery (note: SAPSE.adt-vscode requires HTTPS proxy or CF TLS route)"
        );
        if let Some(remote) = st.store.remote_backend() {
            eprintln!(
                "  ADT persistence: remote CAP ({}, debounce={}ms, max_sessions_per_user={})",
                remote.config().base_url,
                remote.config().debounce_ms,
                remote.max_sessions_per_user()
            );
        }
    }
    if let Some(root) = state.runtime.workspace.root_display() {
        eprintln!("  workspace:      {root}");
        eprintln!("  edit-file tool: {enable_edit_file}");
    }
    eprintln!("  health:         http://{addr}/health/ready");
    if let Some(tok) = bearer_token {
        eprintln!("  bearer token:   {tok}");
        eprintln!(
            "  VS Code config: {{\"type\":\"http\",\"url\":\"http://{addr}/mcp\",\"headers\":{{\"Authorization\":\"Bearer {tok}\"}}}}"
        );
    } else {
        eprintln!("  auth:           none (public anonymous)");
    }

    let app = build_router_with_adt(state, adt_state);
    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        eprintln!("error: HTTP server failed: {e}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

async fn run_stdio_loop(state: McpState) -> Result<(), std::io::Error> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let resp =
                    JsonRpcResponse::err(Value::Null, -32700, format!("Parse error: {err}"), None);
                let out = serde_json::to_string(&resp).unwrap_or_default();
                stdout.write_all(out.as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
                continue;
            }
        };
        if req.method.starts_with("notifications/") && req.id.is_none() {
            continue;
        }
        let resp = handle_rpc_request(&state, req).await;
        let out = serde_json::to_string(&resp).unwrap_or_default();
        stdout.write_all(out.as_bytes()).await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
