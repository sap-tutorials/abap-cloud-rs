//! `abap-cloud test` — Execute `FOR TESTING` ABAP Unit suites with text, JSON, or JUnit XML output.

use std::path::PathBuf;

use abap_cloud_hir::lower_workspace;
use abap_cloud_vm::{HARD_MAX_FUEL, Vm, VmConfig, compile_workspace};
use serde_json::json;

use crate::cli::{EXIT_ERR, EXIT_FAIL, EXIT_OK, TestFormat};
use crate::discovery::{load_inputs, to_source_inputs};
use crate::output::{junit::render_junit, text::print_diagnostics};

pub fn run(paths: Vec<PathBuf>, max_fuel: u64, format: TestFormat, quiet: bool) -> u8 {
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };
    if files.is_empty() {
        eprintln!("error: no ABAP/CDS files found to test");
        return EXIT_ERR;
    }

    let inputs = to_source_inputs(&files);
    let ws = lower_workspace(&inputs);
    if ws.has_errors() {
        match format {
            TestFormat::Json => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": false,
                        "diagnostics": ws.diagnostics,
                        "unitTests": []
                    }))
                    .unwrap_or_default()
                );
            }
            TestFormat::Junit => {
                let err_summary = ws
                    .diagnostics
                    .iter()
                    .map(|d| format!("{}:{}: {} {}", d.loc.file, d.loc.line, d.code, d.message))
                    .collect::<Vec<_>>()
                    .join("\n");
                print!("{}", render_junit(&[], Some(&err_summary)));
            }
            TestFormat::Text => print_diagnostics(&ws.diagnostics, &files),
        }
        return EXIT_FAIL;
    }

    if max_fuel > HARD_MAX_FUEL && !quiet {
        eprintln!(
            "note: --max-fuel {max_fuel} clamped to educational sandbox ceiling ({HARD_MAX_FUEL})"
        );
    }

    let prog = compile_workspace(&ws);
    let mut vm = Vm::new(
        &prog,
        VmConfig {
            max_fuel,
            ..VmConfig::default()
        }
        .clamped(),
    );
    let res = vm.execute(true);

    let failed = res.unit_tests.iter().filter(|u| !u.passed).count();
    let passed = res.unit_tests.len().saturating_sub(failed);
    let runtime_err_str = res.runtime_error.as_ref().map(|e| {
        format!(
            "{} at {}:{}:{}: {}",
            e.exception_class, e.loc.file, e.loc.line, e.loc.column, e.message
        )
    });

    match format {
        TestFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": failed == 0 && res.runtime_error.is_none(),
                    "passed": passed,
                    "failed": failed,
                    "total": res.unit_tests.len(),
                    "fuelUsed": res.fuel_used,
                    "unitTests": res.unit_tests,
                    "runtimeError": res.runtime_error,
                }))
                .unwrap_or_default()
            );
        }
        TestFormat::Junit => {
            print!(
                "{}",
                render_junit(&res.unit_tests, runtime_err_str.as_deref())
            );
        }
        TestFormat::Text => {
            for u in &res.unit_tests {
                if u.passed {
                    println!("  PASS  {}->{}", u.class_name, u.method_name);
                } else {
                    println!(
                        "  FAIL  {}->{}: {}",
                        u.class_name,
                        u.method_name,
                        u.failure_message.as_deref().unwrap_or("assertion failed")
                    );
                }
            }
            if let Some(err) = &runtime_err_str {
                eprintln!("Runtime error: {err}");
            }
            println!(
                "\n{passed} passed, {failed} failed (fuel used: {})",
                res.fuel_used
            );
        }
    }

    if failed > 0 || res.runtime_error.is_some() {
        EXIT_FAIL
    } else {
        EXIT_OK
    }
}
