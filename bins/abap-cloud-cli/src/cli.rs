//! Command-line argument definitions (`clap`) and standardized exit codes.

use std::path::PathBuf;

use abap_cloud_mcp::McpServerArgs;
use abap_cloud_vm::SqlDialect;
use clap::{Parser, Subcommand, ValueEnum};

pub const DEFAULT_REMOTE_MCP_URL: &str = "https://developers.sap.com/mcp/abap";
pub const EXIT_OK: u8 = 0;
pub const EXIT_FAIL: u8 = 1;
pub const EXIT_ERR: u8 = 2;

#[derive(Debug, Parser)]
#[command(
    name = "abap-cloud",
    version,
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
        /// Force per-file static Gatekeeper mode (skip cross-file HIR lowering).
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
    },
    /// Execute `FOR TESTING` ABAP Unit test classes.
    Test {
        /// Files or directories containing ABAP Unit tests (defaults to `.`).
        paths: Vec<PathBuf>,
        #[arg(long, default_value_t = 250_000)]
        max_fuel: u64,
        /// Output format (`text`, `json`, or `junit`).
        #[arg(long, value_enum, default_value_t = TestFormat::Text)]
        format: TestFormat,
        /// Shorthand for `--format json`.
        #[arg(long)]
        json: bool,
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
        /// Output format (`table`, `json`, or `csv`).
        #[arg(long, value_enum, default_value_t = PreviewFormat::Table)]
        format: PreviewFormat,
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
    /// Scaffold a new ABAP Cloud AFF object (`clas`, `intf`, `ddls`, `bdef`, `ddlx`, `dcls`, `srvd`).
    New {
        /// AFF object type (`clas`, `intf`, `ddls`, `bdef`, `ddlx`, `dcls`, `srvd`).
        object_type: String,
        /// Object name in customer (`Z*`/`Y*`) or local (`LCL_*`, `LTCL_*`) namespace.
        name: String,
        /// Target directory (defaults to `.`).
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Use `.acds` extension for CDS files (matching `SAPSE.adt-vscode`).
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
    /// Search workspace AFF objects, built-in `/DMO/*` schemas, and released stdlib classes.
    Search {
        /// Name or wildcard pattern (`*` and `?` supported; plain text does substring match).
        query: String,
        /// Optional workspace files/directories to include in search.
        paths: Vec<PathBuf>,
        /// Optional object type filter (`CLAS`, `INTF`, `DDLS`, `BDEF`, `DDLX`, `DCLS`, `SRVD`, `TABL`).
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
    /// Start the ADT-compatible ABAP Cloud Playground MCP server (`--stdio` or Streamable HTTP).
    Mcp(McpServerArgs),
}
