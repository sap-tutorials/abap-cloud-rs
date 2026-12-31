//! `abap-cloud debug` — Deterministic `/h` statement-level execution trace & RAP buffer snapshot.

use std::path::PathBuf;

use abap_cloud_hir::lower_workspace;
use abap_cloud_vm::{
    DebugValueView, HARD_MAX_FUEL, HARD_MAX_TRACE_STEPS, VmConfig, compile_workspace,
};

use crate::cli::{EXIT_ERR, EXIT_FAIL, EXIT_OK, RuntimeContextArgs};
use crate::discovery::{load_inputs, to_source_inputs};
use crate::output::text::print_diagnostics;

fn format_debug_val(v: &DebugValueView) -> String {
    match v {
        DebugValueView::Scalar { value, .. } => value.clone(),
        DebugValueView::Struct { fields, .. } => {
            let parts: Vec<String> = fields
                .iter()
                .take(4)
                .map(|(k, fv)| format!("{k}={}", format_debug_val(fv)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        DebugValueView::Table { row_count, .. } => format!("[table: {row_count} rows]"),
        DebugValueView::ObjRef {
            type_label,
            object_id,
            ..
        } => match object_id {
            Some(id) => format!("ref<{type_label}#{id}>"),
            None => format!("ref<{type_label}:initial>"),
        },
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    paths: Vec<PathBuf>,
    max_fuel: u64,
    max_steps: usize,
    breakpoints_only: bool,
    unit_tests: bool,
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
        eprintln!("error: no ABAP/CDS files found to debug");
        return EXIT_ERR;
    }

    let inputs = to_source_inputs(&files);
    let ws = lower_workspace(&inputs);
    if ws.has_errors() {
        print_diagnostics(&ws.diagnostics, &files);
        return EXIT_FAIL;
    }

    if max_fuel > HARD_MAX_FUEL && !quiet {
        eprintln!(
            "note: --max-fuel {max_fuel} clamped to educational sandbox ceiling ({HARD_MAX_FUEL})"
        );
    }
    if max_steps > HARD_MAX_TRACE_STEPS && !quiet {
        eprintln!(
            "note: --max-steps {max_steps} clamped to educational sandbox ceiling ({HARD_MAX_TRACE_STEPS})"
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
    let trace = vm.execute_with_trace(unit_tests, max_steps.clamp(1, HARD_MAX_TRACE_STEPS));
    print_debug_trace(&trace, breakpoints_only, json, quiet)
}

pub(crate) fn print_debug_trace(
    trace: &abap_cloud_vm::DebugSessionTrace,
    breakpoints_only: bool,
    json: bool,
    quiet: bool,
) -> u8 {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(trace).unwrap_or_default()
        );
    } else {
        for step in &trace.steps {
            if breakpoints_only && !step.is_explicit_breakpoint {
                continue;
            }
            let bp = if step.is_explicit_breakpoint {
                " [BREAK-POINT]"
            } else {
                ""
            };
            println!(
                "#{:04} {}:{}:{} (depth={}, sy-subrc={}, sy-index={}){bp}",
                step.step_index,
                step.loc.file,
                step.loc.line,
                step.loc.column,
                step.stack_depth,
                step.sy.subrc,
                step.sy.index
            );
            if !step.variables.is_empty() {
                let vars: Vec<String> = step
                    .variables
                    .iter()
                    .take(8)
                    .map(|(k, v)| format!("{k}={}", format_debug_val(v)))
                    .collect();
                println!("      vars: {}", vars.join(", "));
            }
            for rap in &step.rap_buffer {
                println!(
                    "      rap[{}]: +{} ~{} -{}",
                    rap.entity_name, rap.created_count, rap.updated_count, rap.deleted_count
                );
            }
        }
        if trace.trace_truncated && !quiet {
            eprintln!(
                "note: trace truncated at {} steps (limit: {HARD_MAX_TRACE_STEPS})",
                trace.steps.len()
            );
        }
        let console_txt = trace.execution.console.plain_text();
        if !console_txt.is_empty() {
            println!("\n--- console ---\n{console_txt}");
        }
        if let Some(err) = &trace.execution.runtime_error {
            eprintln!(
                "Runtime error {} at {}:{}:{}: {}",
                err.exception_class, err.loc.file, err.loc.line, err.loc.column, err.message
            );
            return EXIT_FAIL;
        }
    }

    if trace.execution.runtime_error.is_some() {
        EXIT_FAIL
    } else {
        EXIT_OK
    }
}
