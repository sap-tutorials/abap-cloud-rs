//! `abap-cloud run` — Compile and execute ABAP Cloud file(s) in the fuel-capped VM.

use std::path::PathBuf;

use abap_cloud_hir::lower_workspace;
use abap_cloud_vm::{HARD_MAX_FUEL, VmConfig, compile_workspace};

use crate::cli::{EXIT_ERR, EXIT_FAIL, EXIT_OK, RuntimeContextArgs};
use crate::discovery::{load_inputs, to_source_inputs};
use crate::output::text::print_diagnostics;

pub fn run(
    paths: Vec<PathBuf>,
    max_fuel: u64,
    json: bool,
    ctx: RuntimeContextArgs,
    quiet: bool,
) -> u8 {
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    if files.is_empty() {
        eprintln!("error: no ABAP/CDS files found to run");
        return EXIT_ERR;
    }

    let inputs = to_source_inputs(&files);
    let ws = lower_workspace(&inputs);
    if ws.has_errors() {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&ws.diagnostics).unwrap_or_default()
            );
        } else {
            print_diagnostics(&ws.diagnostics, &files);
        }
        return EXIT_FAIL;
    }

    if max_fuel > HARD_MAX_FUEL && !quiet {
        eprintln!(
            "note: --max-fuel {max_fuel} clamped to educational sandbox ceiling ({HARD_MAX_FUEL})"
        );
    }

    let prog = compile_workspace(&ws);
    let mut vm = ctx.build_vm(
        &prog,
        VmConfig {
            max_fuel,
            ..VmConfig::default()
        }
        .clamped(),
    );
    let res = vm.execute(false);

    if json {
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
    } else {
        let text = res.console.plain_text();
        if !text.is_empty() {
            println!("{text}");
        }
        if let Some(err) = &res.runtime_error {
            eprintln!(
                "Runtime error {} at {}:{}:{}: {}",
                err.exception_class, err.loc.file, err.loc.line, err.loc.column, err.message
            );
            return EXIT_FAIL;
        }
    }

    if res.runtime_error.is_some() {
        EXIT_FAIL
    } else {
        EXIT_OK
    }
}
