//! `abap-cloud-serve` — Lightweight pure-Rust ABAP Cloud HTTP microservice runtime.

mod outbound;
mod server;
mod storage;
mod storage_hana;
mod storage_postgres;

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use abap_cloud_hir::{ExternalTableDef, SourceFileInput};
use clap::Parser;

use crate::server::{ServeConfig, start_server};

#[derive(Parser)]
#[command(
    name = "abap-cloud-serve",
    version,
    about = "Pure-Rust ABAP Cloud HTTP microservice runtime (IF_HTTP_SERVICE_EXTENSION + JSON RPC)"
)]
struct Cli {
    /// ABAP Cloud (.abap), CDS (.asddls/.ddls), and BDEF (.asbdef/.bdef) source files or directories.
    #[arg(required = true)]
    files: Vec<PathBuf>,

    /// Bind address (`host:port`).
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: String,

    /// Explicit `IF_HTTP_SERVICE_EXTENSION` handler class (auto-discovered if omitted).
    #[arg(long)]
    class: Option<String>,

    /// JSON file defining custom external DDIC table schemas (`ExternalTableDef[]`).
    #[arg(long)]
    tables: Option<PathBuf>,

    /// JSON file with initial table rows (`{ "TABLE": [ ... ] }`).
    #[arg(long)]
    data: Option<PathBuf>,

    /// Persist table mutations back to the `--data` JSON file after each write request.
    #[arg(long)]
    persist: bool,

    /// Path to a SQLite database file (or `:memory:`) for ACID transactional table persistence.
    #[arg(long)]
    sqlite: Option<PathBuf>,

    /// SAP HANA connection URL (`hdbsqls://...`) or `vcap` (reads BTP `VCAP_SERVICES` / `HANA_URL`). Requires `--features hana`.
    #[arg(long, env = "HANA_URL")]
    hana: Option<String>,

    /// PostgreSQL connection URL (`postgres://...`) or `vcap` (reads BTP `VCAP_SERVICES` / `DATABASE_URL`). Requires `--features postgres`.
    #[arg(long, env = "DATABASE_URL")]
    postgres: Option<String>,

    /// Worker thread count (each thread holds a precompiled program).
    #[arg(long, default_value_t = 4)]
    workers: usize,

    /// Maximum VM instruction fuel per HTTP request.
    #[arg(long, default_value_t = 250_000)]
    max_fuel: u64,

    /// Disable built-in `/DMO/*` reference flight tables.
    #[arg(long)]
    no_dmo: bool,

    /// Allowlisted outbound HTTP hostnames (repeatable, e.g. `--allow-outbound 127.0.0.1`).
    #[arg(long = "allow-outbound")]
    allow_outbound: Vec<String>,

    /// Named BTP/Cloud destination mapping `NAME=URL` (repeatable, e.g. `--destination FX_API=http://127.0.0.1:9000`).
    #[arg(long = "destination")]
    destinations: Vec<String>,
}

fn collect_source_files(paths: &[PathBuf]) -> Result<Vec<SourceFileInput>, String> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            let entries = fs::read_dir(p)
                .map_err(|e| format!("failed to read dir `{}`: {e}", p.display()))?;
            let mut sub: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|sp| {
                    sp.is_file()
                        && sp.extension().and_then(|s| s.to_str()).is_some_and(|ext| {
                            matches!(
                                ext.to_ascii_lowercase().as_str(),
                                "abap"
                                    | "asddls"
                                    | "ddls"
                                    | "asbdef"
                                    | "bdef"
                                    | "asddlx"
                                    | "asdcls"
                                    | "assrvd"
                            )
                        })
                })
                .collect();
            sub.sort();
            for sp in sub {
                let content = fs::read_to_string(&sp)
                    .map_err(|e| format!("failed to read `{}`: {e}", sp.display()))?;
                let name = sp.file_name().map_or_else(
                    || sp.display().to_string(),
                    |s| s.to_string_lossy().into_owned(),
                );
                out.push(SourceFileInput { name, content });
            }
        } else {
            let content = fs::read_to_string(p)
                .map_err(|e| format!("failed to read `{}`: {e}", p.display()))?;
            let name = p.file_name().map_or_else(
                || p.display().to_string(),
                |s| s.to_string_lossy().into_owned(),
            );
            out.push(SourceFileInput { name, content });
        }
    }
    Ok(out)
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let files = match collect_source_files(&cli.files) {
        Ok(f) if !f.is_empty() => f,
        Ok(_) => {
            eprintln!("error: no ABAP/CDS source files found");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let extra_tables: Vec<ExternalTableDef> = if let Some(tp) = &cli.tables {
        match fs::read_to_string(tp).and_then(|s| {
            serde_json::from_str(&s)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("error reading --tables `{}`: {e}", tp.display());
                return ExitCode::FAILURE;
            }
        }
    } else {
        Vec::new()
    };

    let initial_data: HashMap<String, Vec<serde_json::Value>> = if let Some(dp) = &cli.data {
        if dp.exists() {
            match fs::read_to_string(dp).and_then(|s| {
                serde_json::from_str(&s)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
            }) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error reading --data `{}`: {e}", dp.display());
                    return ExitCode::FAILURE;
                }
            }
        } else {
            HashMap::new()
        }
    } else {
        HashMap::new()
    };

    let persist_path = if cli.persist { cli.data.clone() } else { None };
    let mut dest_map = HashMap::new();
    for entry in &cli.destinations {
        if let Some((k, v)) = entry.split_once('=') {
            dest_map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    match start_server(
        &cli.bind,
        ServeConfig {
            files,
            extra_tables,
            initial_data,
            persist_path,
            sqlite_path: cli.sqlite,
            hana_url: cli.hana,
            postgres_url: cli.postgres,
            http_class: cli.class,
            max_fuel: cli.max_fuel,
            seed_dmo: !cli.no_dmo,
            workers: cli.workers,
            allow_outbound: cli.allow_outbound,
            destinations: dest_map,
        },
    ) {
        Ok(srv) => {
            println!("abap-cloud-serve listening on http://{}", srv.addr);
            println!("  storage:       {}", srv.meta.storage_backend);
            println!("  classes:       {:?}", srv.meta.classes);
            println!("  http handlers: {:?}", srv.meta.http_handlers);
            for odata in &srv.meta.services {
                println!("  odata v4:      http://{}{}/", srv.addr, odata.base_path);
            }
            println!("  extra tables:  {:?}", srv.meta.tables);
            println!("  health:        http://{}/_health", srv.addr);
            println!(
                "  rpc:           POST http://{}/_rpc/{{class}}/{{method}}",
                srv.addr
            );
            srv.join();
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
