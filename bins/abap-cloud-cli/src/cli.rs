//! Command-line argument definitions (`clap`) and standardized exit codes.

use std::ffi::OsString;
use std::path::PathBuf;

use abap_cloud_mcp::McpServerArgs;
use abap_cloud_vm::{CompiledProgram, RuntimeContext, SqlDialect, Vm, VmConfig};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};

pub const DEFAULT_REMOTE_MCP_URL: &str = "https://developers.sap.com/mcp/abap";
pub const CLI_VERSION: &str = match option_env!("ABAP_CLOUD_CLI_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};
pub const EXIT_OK: u8 = 0;
pub const EXIT_FAIL: u8 = 1;
pub const EXIT_ERR: u8 = 2;

#[derive(Debug, Parser)]
#[command(
    name = "abap-cloud",
    version = CLI_VERSION,
    about = "ABAP Cloud Playground & Clean Core Lint CLI (SAP Developer License 3.2; /DMO/ sample data only; not a production ABAP runtime)"
)]
pub struct Cli {
    /// Execute against a remote Streamable HTTP MCP endpoint instead of the embedded local engine
    /// (defaults to `https://developers.sap.com/mcp/abap` when passed without a URL).
    #[arg(
        long,
        global = true,
        num_args = 0..=1,
        default_missing_value = DEFAULT_REMOTE_MCP_URL,
        value_name = "URL",
        env = "ABAP_CLOUD_REMOTE"
    )]
    pub remote: Option<String>,

    /// Bearer token for `--remote` MCP endpoints (e.g., local `abap-cloud-mcp` or `SAPSE.adt-vscode`).
    #[arg(long, global = true, value_name = "SECRET", env = "ABAP_CLOUD_TOKEN")]
    pub token: Option<String>,

    /// HTTP timeout in seconds for `--remote` MCP requests.
    #[arg(
        long,
        global = true,
        default_value_t = 30,
        value_name = "SECS",
        env = "ABAP_CLOUD_TIMEOUT"
    )]
    pub timeout: u64,

    /// Suppress informational stderr notices (e.g., auto-static fallback or ceiling clamp notes).
    #[arg(short, long, global = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Command,
}

/// Shared runtime environment context flags (`--user`, `--roles`, `--date`, `--timezone`)
/// for `run`, `test`, `preview`, `debug`, and `odata`.
#[derive(Debug, Clone, Default, Args)]
pub struct RuntimeContextArgs {
    /// Optional ABAP user name (`sy-uname` / `$session.user`).
    #[arg(long, value_name = "NAME")]
    pub user: Option<String>,
    /// Optional comma-separated (or repeatable) caller authorization roles/scopes evaluated by CDS DCL `pfcg_auth(...)`
    /// (preserves `OBJ:K1=V1,K2=V2` PFCG attribute lists).
    #[arg(long, value_name = "ROLES")]
    pub roles: Vec<String>,
    /// Optional system/user date in `YYYYMMDD` format (`sy-datum` / `cl_abap_context_info=>get_user_date`).
    #[arg(long, value_name = "YYYYMMDD")]
    pub date: Option<String>,
    /// Optional user timezone (e.g., `UTC`, `CET`, `EST`) for `cl_abap_context_info=>get_user_time_zone`.
    #[arg(long, value_name = "TZ")]
    pub timezone: Option<String>,
}

/// Split `--roles` flag values cleanly while preserving `AUTH_OBJ:FIELD1=VAL1,FIELD2=VAL2` constraints.
#[must_use]
pub fn parse_roles_list(raw: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for entry in raw {
        for semi_part in entry.split(';') {
            let mut local: Vec<String> = Vec::new();
            for seg in semi_part.split(',') {
                let s = seg.trim();
                if s.is_empty() {
                    continue;
                }
                if s.contains('=')
                    && !s.contains(':')
                    && let Some(prev) = local.last_mut()
                    && prev.contains(':')
                {
                    prev.push(',');
                    prev.push_str(s);
                } else {
                    local.push(s.to_owned());
                }
            }
            out.extend(local);
        }
    }
    out
}

impl RuntimeContextArgs {
    /// Build a VM configured with these runtime context overrides.
    #[must_use]
    pub fn build_vm<'p>(&self, prog: &'p CompiledProgram, cfg: VmConfig) -> Vm<'p> {
        let user = self
            .user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let date = self
            .date
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let roles = parse_roles_list(&self.roles);
        let ctx = RuntimeContext {
            uname: user,
            datum: date.clone(),
            roles,
            ..RuntimeContext::default()
        };
        let mut vm = Vm::with_context(prog, cfg, &ctx);
        if let Some(d) = date {
            vm.set_user_date(d);
        }
        if let Some(tz) = self
            .timezone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            vm.set_user_timezone(tz);
        }
        vm
    }

    /// Populate optional MCP tool JSON arguments (`user`, `roles`, `date`, `timezone`).
    pub fn insert_into_json(&self, args: &mut Value) {
        let Some(map) = args.as_object_mut() else {
            return;
        };
        if let Some(u) = self
            .user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            map.insert("user".into(), json!(u));
        }
        let roles = parse_roles_list(&self.roles);
        if !roles.is_empty() {
            map.insert("roles".into(), json!(roles));
        }
        if let Some(d) = self
            .date
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            map.insert("date".into(), json!(d));
        }
        if let Some(tz) = self
            .timezone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            map.insert("timezone".into(), json!(tz));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CheckFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TestFormat {
    Text,
    Json,
    Junit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PreviewFormat {
    Table,
    Json,
    Csv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TextJsonFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SqlDialectArg {
    Hana,
    Postgres,
    Sqlite,
}

impl SqlDialectArg {
    #[must_use]
    pub fn into_dialect(self) -> SqlDialect {
        match self {
            Self::Hana => SqlDialect::Hana,
            Self::Postgres => SqlDialect::Postgres,
            Self::Sqlite => SqlDialect::Sqlite,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hana => "hana",
            Self::Postgres => "postgres",
            Self::Sqlite => "sqlite",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run syntax & ABAP Cloud (`abap_for_cloud_development`, v5) Gatekeeper checks.
    Check {
        /// Files or directories to check (defaults to `.`; pass `-` for stdin).
        paths: Vec<PathBuf>,
        /// Auto-apply deterministic Gatekeeper Quick Fixes in place.
        #[arg(long)]
        fix: bool,
        /// With `--fix`, report what would be fixed without modifying files on disk.
        #[arg(long)]
        dry_run: bool,
        /// Restrict `--fix` (or check reporting) to comma-separated diagnostic codes.
        #[arg(long, value_delimiter = ',')]
        codes: Vec<String>,
        /// Force per-file static Gatekeeper mode (skip cross-file HIR lowering; also honored with `--remote`).
        #[arg(long = "static")]
        static_only: bool,
        /// Output format (`text`, `json`, or `sarif`).
        #[arg(long, value_enum, default_value_t = CheckFormat::Text)]
        format: CheckFormat,
        /// Shorthand for `--format json`.
        #[arg(long)]
        json: bool,
        /// Treat warnings as errors (exit code 1).
        #[arg(long)]
        strict: bool,
    },
    /// Format ABAP Cloud and CDS files with the `Shift+F1` Pretty Printer.
    Fmt {
        /// Files or directories to format (defaults to `.`; pass `-` for stdin).
        paths: Vec<PathBuf>,
        /// Check formatting without writing changes (exit 1 if any file differs).
        #[arg(long)]
        check: bool,
        /// Write formatted output back to files in place.
        #[arg(short, long)]
        write: bool,
    },
    /// Compile and execute ABAP Cloud file(s) (`if_oo_adt_classrun` or Scratchpad mode).
    Run {
        /// Files or directories to run (defaults to `.`; pass `-` for stdin).
        paths: Vec<PathBuf>,
        #[arg(long, default_value_t = 250_000)]
        max_fuel: u64,
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        ctx: RuntimeContextArgs,
    },
    /// Execute `FOR TESTING` ABAP Unit test classes.
    Test {
        /// Files or directories containing ABAP Unit tests (defaults to `.`).
        paths: Vec<PathBuf>,
        #[arg(long, default_value_t = 250_000)]
        max_fuel: u64,
        /// Filter executed/reported unit tests by method name (case-insensitive substring match).
        #[arg(long = "method", value_name = "NAME")]
        test_method: Option<String>,
        /// Output format (`text`, `json`, or `junit`).
        #[arg(long, value_enum, default_value_t = TestFormat::Text)]
        format: TestFormat,
        /// Shorthand for `--format json`.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        ctx: RuntimeContextArgs,
    },
    /// Run ADT-style Data Preview (`F8`) on a `/DMO/*` table or CDS View Entity.
    Preview {
        /// Table or CDS View Entity name (e.g., `/DMO/TRAVEL` or `ZI_TRAVEL`).
        entity: String,
        /// Optional workspace files/directories defining custom CDS views or DDIC tables.
        paths: Vec<PathBuf>,
        #[arg(long, default_value_t = 50)]
        max_rows: usize,
        /// CDS view parameter in `KEY=VALUE` format (repeatable).
        #[arg(long = "param")]
        params: Vec<String>,
        /// Bypass CDS DCL row authorization (`true` matches ADT F8; pass `--privileged false` to enforce DCL with `--user`/`--roles`).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        privileged: bool,
        /// Output format (`table`, `json`, or `csv`).
        #[arg(long, value_enum, default_value_t = PreviewFormat::Table)]
        format: PreviewFormat,
        #[command(flatten)]
        ctx: RuntimeContextArgs,
    },
    /// Record a deterministic `/h` statement-level execution trace & RAP buffer snapshot.
    Debug {
        /// Files or directories to trace (defaults to `.`; pass `-` for stdin).
        paths: Vec<PathBuf>,
        #[arg(long, default_value_t = 250_000)]
        max_fuel: u64,
        #[arg(long, default_value_t = 500)]
        max_steps: usize,
        /// Print only explicit `BREAK-POINT.` stops in text mode.
        #[arg(long)]
        breakpoints_only: bool,
        /// Trace `FOR TESTING` ABAP Unit methods instead of `if_oo_adt_classrun~main`.
        #[arg(long)]
        unit_tests: bool,
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        ctx: RuntimeContextArgs,
    },
    /// Compile an ABAP CDS View Entity to parameterized SQL (`hana`, `postgres`, or `sqlite`).
    Sql {
        /// CDS View Entity name defined in the workspace.
        entity: String,
        /// Files or directories defining the CDS View Entity (defaults to `.`).
        paths: Vec<PathBuf>,
        /// Target SQL dialect.
        #[arg(long, value_enum, default_value_t = SqlDialectArg::Hana)]
        dialect: SqlDialectArg,
        /// CDS view parameter in `KEY=VALUE` format (repeatable).
        #[arg(long = "param")]
        params: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Invoke an OData V4 endpoint against a workspace CDS Service Definition (`SRVD`/`DDLS`/`BDEF`).
    Odata {
        /// Workspace file or directory containing `SRVD`, `DDLS`, `BDEF`, and optional `CLAS`/`DCLS`.
        workspace: PathBuf,
        /// OData V4 path (e.g., `/odata/v4/ZUI_TRAVEL/$metadata` or `/odata/v4/ZUI_TRAVEL/Travel?$search=LH`).
        odata_path: String,
        /// HTTP method (`GET`, `POST`, `PATCH`, `PUT`, `DELETE`).
        #[arg(long, default_value = "GET")]
        method: String,
        /// Optional HTTP request body (UTF-8 / JSON).
        #[arg(long)]
        body: Option<String>,
        /// Optional HTTP request header in `KEY:VALUE` format (repeatable).
        #[arg(long = "header", value_name = "K:V")]
        headers: Vec<String>,
        /// Optional explicit SRVD service name (auto-detected from path or single workspace SRVD when omitted).
        #[arg(long)]
        service: Option<String>,
        /// JSON key casing for OData payloads (`camelCase`, `lower`, or `upper`).
        #[arg(long, default_value = "camelCase")]
        key_mode: String,
        #[arg(long, default_value_t = 250_000)]
        max_fuel: u64,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = TextJsonFormat::Text)]
        format: TextJsonFormat,
        /// Shorthand for `--format json`.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        ctx: RuntimeContextArgs,
    },
    /// Scaffold a new ABAP Cloud AFF object (all 13 AFF types: `clas`, `intf`, `ddls`, `bdef`, `ddlx`, `dcls`, `srvd`, `tabl`, `dtel`, `doma`, `stru`, `msag`, `srvb`).
    New {
        /// AFF object type (`clas`, `intf`, `ddls`, `bdef`, `ddlx`, `dcls`, `srvd`, `tabl`, `dtel`, `doma`, `stru`, `msag`, `srvb`).
        object_type: String,
        /// Object name in customer (`Z*`/`Y*`) or local (`LCL_*`, `LTCL_*`) namespace.
        name: String,
        /// Target directory (defaults to `.`).
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Use `.acds` extension for CDS/DDIC files (matching `SAPSE.adt-vscode`).
        #[arg(long)]
        acds: bool,
        /// For `clas`, also scaffold `<name>.clas.testclasses.abap`.
        #[arg(long)]
        with_tests: bool,
        /// Optional description / `@EndUserText.label`.
        #[arg(long)]
        description: Option<String>,
        /// Overwrite existing files if they already exist.
        #[arg(long)]
        force: bool,
    },
    /// List document symbols (classes, interfaces, methods, types, CDS views, BDEF actions).
    Symbols {
        /// Files or directories to inspect (defaults to `.`; pass `-` for stdin).
        paths: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Resolve Go-to-Definition (`F12` / `F3`) for an ABAP Cloud or CDS symbol at a 1-based position.
    Def {
        /// Workspace files/directories (or `<FILE>:<LINE>:<COL>` shorthand; defaults to `.`).
        paths: Vec<String>,
        /// Target file within the workspace (defaults to the single input file when omitted).
        #[arg(long)]
        file: Option<String>,
        /// 1-based line number.
        #[arg(long)]
        line: Option<u32>,
        /// 1-based UTF-16 column number.
        #[arg(long)]
        column: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Find all Where-Used references (`Shift+F12` / `Ctrl+Shift+G`) for a symbol across the workspace.
    Refs {
        /// Workspace files/directories (or `<FILE>:<LINE>:<COL>` shorthand; defaults to `.`).
        paths: Vec<String>,
        /// Target file within the workspace (defaults to the single input file when omitted).
        #[arg(long)]
        file: Option<String>,
        /// 1-based line number.
        #[arg(long)]
        line: Option<u32>,
        /// 1-based UTF-16 column number.
        #[arg(long)]
        column: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Display Hover type signature, category, documentation, and structure fields at a 1-based `(line, col)` position.
    Hover {
        /// Target ABAP/CDS source file.
        file: PathBuf,
        /// 1-based line number.
        line: u32,
        /// 1-based UTF-16 column number.
        col: u32,
        /// Optional workspace directory/file for cross-file symbol resolution.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = TextJsonFormat::Text)]
        format: TextJsonFormat,
        /// Shorthand for `--format json`.
        #[arg(long)]
        json: bool,
    },
    /// Display Signature Help (callable signature, parameters, and active parameter) at a 1-based `(line, col)` position.
    Sig {
        /// Target ABAP source file.
        file: PathBuf,
        /// 1-based line number.
        line: u32,
        /// 1-based UTF-16 column number.
        col: u32,
        /// Optional workspace directory/file for cross-file callable resolution.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = TextJsonFormat::Text)]
        format: TextJsonFormat,
        /// Shorthand for `--format json`.
        #[arg(long)]
        json: bool,
    },
    /// Search workspace AFF objects, built-in `/DMO/*` schemas, and released stdlib classes.
    Search {
        /// Name or wildcard pattern (`*` and `?` supported; plain text does substring match).
        query: String,
        /// Optional workspace files/directories to include in search.
        paths: Vec<PathBuf>,
        /// Optional object type filter (`CLAS`, `INTF`, `DDLS`, `BDEF`, `DDLX`, `DCLS`, `SRVD`, `TABL`, `DTEL`, `DOMA`, `STRU`, `MSAG`, `SRVB`).
        #[arg(long = "type")]
        object_type: Option<String>,
        #[arg(long, default_value_t = 50)]
        max_results: usize,
        #[arg(long)]
        json: bool,
    },
    /// List built-in `/DMO/*` Flight Reference schemas or print generated DDIC DDL for one entity.
    Schemas {
        /// Optional entity name (e.g., `/DMO/TRAVEL`) to print DDL for.
        entity: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Expand a Scratchpad snippet into a full `if_oo_adt_classrun` global class.
    Expand {
        /// Scratchpad source file (or `-` for stdin).
        file: PathBuf,
        #[arg(long, default_value = "zcl_playground_demo")]
        class_name: String,
    },
    /// Print compiled VM bytecode disassembly.
    Disasm {
        /// Files or directories to disassemble (defaults to `.`; pass `-` for stdin).
        paths: Vec<PathBuf>,
    },
    /// Generate shell completion scripts for `bash`, `zsh`, `fish`, or `powershell`.
    Completions {
        /// Target shell (`bash`, `zsh`, `fish`, or `powershell`).
        #[arg(value_enum)]
        shell: CompletionShell,
    },
    /// Start the ADT-compatible ABAP Cloud Playground MCP server (`--stdio` or Streamable HTTP).
    Mcp(McpServerArgs),
}

/// Normalize `--remote` before handing `argv` to `clap`.
///
/// With `num_args = 0..=1`, `clap` greedily consumes the following token as `--remote`'s
/// optional `<URL>`, which breaks invocations like `abap-cloud --remote preview /DMO/TRAVEL`
/// (`preview` is parsed as the URL and `/DMO/TRAVEL` fails as an unrecognized subcommand)
/// and `abap-cloud check --remote ./src` (`./src` is parsed as the URL).
///
/// Rewriting bare `--remote` to `--remote=<URL>` (consuming the next token only when it
/// has a URI scheme `scheme://...`, otherwise injecting [`DEFAULT_REMOTE_MCP_URL`]) lets
/// every natural flag style work:
/// - `abap-cloud --remote preview /DMO/TRAVEL`
/// - `abap-cloud --remote http://localhost:2236/mcp check ./src`
/// - `abap-cloud --remote=http://localhost:2236/mcp check ./src`
/// - `abap-cloud preview /DMO/TRAVEL --remote`
/// - `abap-cloud check --remote ./src`
#[must_use]
pub fn normalize_remote_args<I, T>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let raw: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    let mut after_double_dash = false;

    while i < raw.len() {
        let arg = &raw[i];
        if after_double_dash {
            out.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            out.push(arg.clone());
            i += 1;
            continue;
        }
        let prev_is_token = i > 0 && raw[i - 1] == "--token";
        if arg == "--remote" && !prev_is_token {
            if let Some(next) = raw.get(i + 1)
                && let Some(next_str) = next.to_str()
                && looks_like_remote_url(next_str)
            {
                let mut combined = OsString::from("--remote=");
                combined.push(next);
                out.push(combined);
                i += 2;
                continue;
            }
            out.push(OsString::from(format!("--remote={DEFAULT_REMOTE_MCP_URL}")));
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }

    out
}

fn looks_like_remote_url(s: &str) -> bool {
    matches!(
        s.find("://"),
        Some(idx)
            if idx > 0
                && s[..idx]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::parse_from(normalize_remote_args(args))
    }

    #[test]
    fn bare_remote_before_subcommand_uses_default_url() {
        let cli = parse(&[
            "abap-cloud",
            "--remote",
            "preview",
            "/DMO/TRAVEL",
            "--max-rows",
            "5",
        ]);
        assert_eq!(cli.remote.as_deref(), Some(DEFAULT_REMOTE_MCP_URL));
        match cli.command {
            Command::Preview {
                entity, max_rows, ..
            } => {
                assert_eq!(entity, "/DMO/TRAVEL");
                assert_eq!(max_rows, 5);
            }
            other => panic!("expected Preview, got {other:?}"),
        }
    }

    #[test]
    fn remote_with_space_separated_url_before_subcommand() {
        let cli = parse(&[
            "abap-cloud",
            "--remote",
            "http://localhost:2236/mcp",
            "--token",
            "secret",
            "check",
            "./src",
        ]);
        assert_eq!(cli.remote.as_deref(), Some("http://localhost:2236/mcp"));
        assert_eq!(cli.token.as_deref(), Some("secret"));
        match cli.command {
            Command::Check { paths, .. } => assert_eq!(paths, vec![PathBuf::from("./src")]),
            other => panic!("expected Check, got {other:?}"),
        }
    }

    #[test]
    fn remote_with_equals_url_before_subcommand() {
        let cli = parse(&[
            "abap-cloud",
            "--remote=https://example.org/mcp",
            "schemas",
            "/DMO/TRAVEL",
        ]);
        assert_eq!(cli.remote.as_deref(), Some("https://example.org/mcp"));
        match cli.command {
            Command::Schemas { entity, .. } => assert_eq!(entity.as_deref(), Some("/DMO/TRAVEL")),
            other => panic!("expected Schemas, got {other:?}"),
        }
    }

    #[test]
    fn bare_remote_after_subcommand_or_before_path_does_not_swallow_path() {
        let trailing = parse(&["abap-cloud", "preview", "/DMO/TRAVEL", "--remote"]);
        assert_eq!(trailing.remote.as_deref(), Some(DEFAULT_REMOTE_MCP_URL));

        let mid = parse(&["abap-cloud", "check", "--remote", "./src"]);
        assert_eq!(mid.remote.as_deref(), Some(DEFAULT_REMOTE_MCP_URL));
        match mid.command {
            Command::Check { paths, .. } => assert_eq!(paths, vec![PathBuf::from("./src")]),
            other => panic!("expected Check, got {other:?}"),
        }
    }

    #[test]
    fn remote_after_double_dash_or_token_value_is_untouched() {
        let after_dd = normalize_remote_args(["abap-cloud", "check", "--", "--remote"]);
        assert_eq!(
            after_dd,
            vec![
                OsString::from("abap-cloud"),
                OsString::from("check"),
                OsString::from("--"),
                OsString::from("--remote"),
            ]
        );

        let as_token = normalize_remote_args(["abap-cloud", "--token", "--remote", "schemas"]);
        assert_eq!(
            as_token,
            vec![
                OsString::from("abap-cloud"),
                OsString::from("--token"),
                OsString::from("--remote"),
                OsString::from("schemas"),
            ]
        );
    }

    #[test]
    fn parse_roles_list_supports_simple_csv_and_pfcg_kv_roles() {
        assert_eq!(
            parse_roles_list(&["ADMIN,ZVIEWER".into()]),
            vec!["ADMIN".to_owned(), "ZVIEWER".to_owned()]
        );
        assert_eq!(
            parse_roles_list(&["ZAGENCY:AGENCY=070001,ACTVT=03".into()]),
            vec!["ZAGENCY:AGENCY=070001,ACTVT=03".to_owned()]
        );
        assert_eq!(
            parse_roles_list(&["ZAGENCY:AGENCY=070001,ACTVT=03,ZBOOK:ACTVT=02".into()]),
            vec![
                "ZAGENCY:AGENCY=070001,ACTVT=03".to_owned(),
                "ZBOOK:ACTVT=02".to_owned()
            ]
        );
    }
}
