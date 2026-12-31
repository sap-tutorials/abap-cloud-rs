//! `abap-cloud preview` — ADT-style `F8` Data Preview on `/DMO/*` tables or CDS View Entities.

use std::path::PathBuf;

use abap_cloud_hir::lower_workspace;
use abap_cloud_mcp::tools::filter_preview_by_dcl;
use abap_cloud_vm::{HARD_MAX_PREVIEW_ROWS, VmConfig, compile_workspace};

use crate::cli::{EXIT_ERR, EXIT_FAIL, EXIT_OK, PreviewFormat, RuntimeContextArgs};
use crate::discovery::{load_inputs, parse_kv_params, to_source_inputs};
use crate::output::text::print_diagnostics;

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_owned()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    entity: String,
    paths: Vec<PathBuf>,
    max_rows: usize,
    raw_params: Vec<String>,
    privileged: bool,
    format: PreviewFormat,
    ctx: RuntimeContextArgs,
    quiet: bool,
) -> u8 {
    let params = match parse_kv_params(&raw_params) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let files = match load_inputs(&paths, false) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    let inputs = to_source_inputs(&files);
    let ws = lower_workspace(&inputs);
    if ws.has_errors() {
        print_diagnostics(&ws.diagnostics, &files);
        return EXIT_FAIL;
    }

    if max_rows > HARD_MAX_PREVIEW_ROWS && !quiet {
        eprintln!(
            "note: --max-rows {max_rows} clamped to educational sandbox ceiling ({HARD_MAX_PREVIEW_ROWS})"
        );
    }

    let eff_max_rows = max_rows.clamp(1, HARD_MAX_PREVIEW_ROWS);
    let fetch_limit = if privileged {
        eff_max_rows
    } else {
        HARD_MAX_PREVIEW_ROWS
    };

    let prog = compile_workspace(&ws);
    let mut vm = ctx.build_vm(&prog, VmConfig::default());
    match vm.preview_entity(&entity, &params, fetch_limit) {
        Ok(mut prev) => {
            if !privileged {
                filter_preview_by_dcl(&mut vm, &mut prev, eff_max_rows);
            }
            print_preview_result(&prev, format);
            EXIT_OK
        }
        Err(e) => {
            eprintln!("{}: {}", e.exception_class, e.message);
            EXIT_FAIL
        }
    }
}

pub(crate) fn print_preview_result(prev: &abap_cloud_vm::DataPreviewResult, format: PreviewFormat) {
    match format {
        PreviewFormat::Json => {
            println!("{}", serde_json::to_string_pretty(prev).unwrap_or_default());
        }
        PreviewFormat::Csv => {
            let hdr: Vec<String> = prev.columns.iter().map(|(c, _)| csv_escape(c)).collect();
            println!("{}", hdr.join(","));
            for r in &prev.rows {
                let line: Vec<String> = r.iter().map(|v| csv_escape(v)).collect();
                println!("{}", line.join(","));
            }
        }
        PreviewFormat::Table => {
            let cols: Vec<&str> = prev.columns.iter().map(|(c, _)| c.as_str()).collect();
            println!("{}", cols.join(" | "));
            for r in &prev.rows {
                println!("{}", r.join(" | "));
            }
            println!("\n({} rows, {} ops)", prev.row_count, prev.fuel_used);
        }
    }
}
