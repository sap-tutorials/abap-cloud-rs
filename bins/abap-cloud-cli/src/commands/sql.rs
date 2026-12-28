//! `abap-cloud sql` — Compile an ABAP CDS View Entity to parameterized HANA / PostgreSQL / SQLite SQL.

use std::path::PathBuf;

use abap_cloud_hir::lower_workspace;
use abap_cloud_vm::{compile_query_plan_with_string_params, compile_workspace};
use serde_json::json;

use crate::cli::{EXIT_ERR, EXIT_FAIL, EXIT_OK, SqlDialectArg};
use crate::discovery::{load_inputs, parse_kv_params, to_source_inputs};
use crate::output::text::print_diagnostics;

pub fn run(
    entity: String,
    paths: Vec<PathBuf>,
    dialect: SqlDialectArg,
    raw_params: Vec<String>,
    json_out: bool,
) -> u8 {
    let params = match parse_kv_params(&raw_params) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    if files.is_empty() {
        eprintln!("error: no ABAP/CDS files found");
        return EXIT_ERR;
    }

    let inputs = to_source_inputs(&files);
    let ws = lower_workspace(&inputs);
    if ws.has_errors() {
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": false,
                    "diagnostics": ws.diagnostics
                }))
                .unwrap_or_default()
            );
        } else {
            print_diagnostics(&ws.diagnostics, &files);
        }
        return EXIT_FAIL;
    }

    let target = entity.trim().to_ascii_uppercase();
    let prog = compile_workspace(&ws);
    let Some(view) = prog.cds_views.get(&target) else {
        eprintln!("error: CDS View Entity `{target}` not found in workspace");
        return EXIT_FAIL;
    };

    match compile_query_plan_with_string_params(&view.query, dialect.into_dialect(), &params) {
        Ok(compiled) => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "entity": target,
                        "dialect": dialect.as_str(),
                        "compiled": compiled,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("{}", compiled.sql);
                if !compiled.params.is_empty() {
                    eprintln!("-- params ({}):", compiled.params.len());
                    for (idx, p) in compiled.params.iter().enumerate() {
                        eprintln!("--   ${}: {:?}", idx + 1, p);
                    }
                }
            }
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAIL
        }
    }
}
