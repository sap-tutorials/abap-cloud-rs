//! `abap-cloud-mcp` — Pure-Rust ABAP Cloud Playground MCP Server.
//!
//! Surface-compatible with SAP's official `SAPSE.adt-vscode` ADT MCP Server.
//! Supports:
//! - Local HTTP mode (`http://localhost:2236/mcp` + auto-generated Bearer token)
//! - Local stdio mode (`--stdio` for Claude Code, OpenCode, Cursor, VS Code)
//! - Stateless public cloud mode (`--stateless` for `https://developers.sap.com/mcp/abap`)

use std::process::ExitCode;

use abap_cloud_mcp::{McpServerArgs, run_mcp_server};
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "abap-cloud-mcp",
    version,
    about = "ADT-compatible ABAP Cloud Playground MCP Server (local workspace + developers.sap.com cloud)"
)]
struct Cli {
    #[command(flatten)]
    server: McpServerArgs,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    run_mcp_server(cli.server).await
}
