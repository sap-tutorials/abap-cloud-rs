//! `abap-cloud` CLI (`run`, `check`, `test`, `expand`, `disasm`).

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use abap_cloud_hir::{SourceFileInput, expand_scratchpad_to_adt_class, lower_workspace};
use abap_cloud_vm::{
    HARD_MAX_FUEL, HARD_MAX_PREVIEW_ROWS, Vm, VmConfig, compile_workspace, disassemble_program,
};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "abap-cloud",
    version,
    about = "Internal educational ABAP Cloud sandbox CLI (SAP Developer License 3.2; /DMO/ sample data only; not a production ABAP runtime)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Compile and execute ABAP Cloud file(s) (`if_oo_adt_classrun` or Scratchpad mode).
    Run {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[arg(long, default_value_t = 250_000)]
        max_fuel: u64,
        #[arg(long)]
        json: bool,
    },
    /// Run syntax & ABAP Cloud (`abap_for_cloud_development`) Gatekeeper checks.
    Check {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Execute `FOR TESTING` ABAP Unit test classes.
    Test {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[arg(long, default_value_t = 250_000)]
        max_fuel: u64,
    },
    /// Expand a Scratchpad snippet into a full `if_oo_adt_classrun` global class.
    Expand {
        file: PathBuf,
        #[arg(long, default_value = "zcl_playground_demo")]
        class_name: String,
    },
    /// Print compiled VM bytecode disassembly.
    Disasm {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Run ADT-style Data Preview (`F8`) on a `/DMO/*` table or CDS View Entity.
    Preview {
        entity: String,
        files: Vec<PathBuf>,
        #[arg(long, default_value_t = 50)]
        max_rows: usize,
    },
}

fn load_inputs(paths: &[PathBuf]) -> Result<Vec<SourceFileInput>, String> {
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let content =
            fs::read_to_string(p).map_err(|e| format!("failed to read `{}`: {e}", p.display()))?;
        let name = p.file_name().map_or_else(
            || p.display().to_string(),
            |s| s.to_string_lossy().into_owned(),
        );
        out.push(SourceFileInput { name, content });
    }
    Ok(out)
}

fn print_diagnostics(diags: &[abap_cloud_hir::CloudDiagnostic]) {
    for d in diags {
        eprintln!(
            "{}:{}:{}: [{:?}] {}: {}",
            d.loc.file, d.loc.line, d.loc.column, d.severity, d.code, d.message
        );
        if let Some(fix) = &d.quick_fix {
            eprintln!("  help: {}", fix.title);
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Check { files, json } => {
            let inputs = match load_inputs(&files) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let ws = lower_workspace(&inputs);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&ws.diagnostics).unwrap_or_default()
                );
            } else {
                print_diagnostics(&ws.diagnostics);
                if !ws.has_errors() {
                    println!("OK ({:?} mode, 0 errors)", ws.mode);
                }
            }
            if ws.has_errors() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Command::Run {
            files,
            max_fuel,
            json,
        } => {
            let inputs = match load_inputs(&files) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let ws = lower_workspace(&inputs);
            if ws.has_errors() {
                print_diagnostics(&ws.diagnostics);
                return ExitCode::FAILURE;
            }
            if max_fuel > HARD_MAX_FUEL {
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
                        err.exception_class,
                        err.loc.file,
                        err.loc.line,
                        err.loc.column,
                        err.message
                    );
                    return ExitCode::FAILURE;
                }
            }
            if res.runtime_error.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Command::Test { files, max_fuel } => {
            let inputs = match load_inputs(&files) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let ws = lower_workspace(&inputs);
            if ws.has_errors() {
                print_diagnostics(&ws.diagnostics);
                return ExitCode::FAILURE;
            }
            if max_fuel > HARD_MAX_FUEL {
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
            let mut failed = 0usize;
            for u in &res.unit_tests {
                if u.passed {
                    println!("  PASS  {}->{}", u.class_name, u.method_name);
                } else {
                    failed += 1;
                    println!(
                        "  FAIL  {}->{}: {}",
                        u.class_name,
                        u.method_name,
                        u.failure_message.as_deref().unwrap_or("assertion failed")
                    );
                }
            }
            println!(
                "\n{} passed, {} failed (fuel used: {})",
                res.unit_tests.len().saturating_sub(failed),
                failed,
                res.fuel_used
            );
            if failed > 0 || res.runtime_error.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Command::Expand { file, class_name } => match fs::read_to_string(&file) {
            Ok(snippet) => {
                print!("{}", expand_scratchpad_to_adt_class(&snippet, &class_name));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error reading `{}`: {e}", file.display());
                ExitCode::FAILURE
            }
        },
        Command::Disasm { files } => {
            let inputs = match load_inputs(&files) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let ws = lower_workspace(&inputs);
            if ws.has_errors() {
                print_diagnostics(&ws.diagnostics);
                return ExitCode::FAILURE;
            }
            let prog = compile_workspace(&ws);
            print!("{}", disassemble_program(&prog));
            ExitCode::SUCCESS
        }
        Command::Preview {
            entity,
            files,
            max_rows,
        } => {
            let inputs = match load_inputs(&files) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let ws = lower_workspace(&inputs);
            if ws.has_errors() {
                print_diagnostics(&ws.diagnostics);
                return ExitCode::FAILURE;
            }
            if max_rows > HARD_MAX_PREVIEW_ROWS {
                eprintln!(
                    "note: --max-rows {max_rows} clamped to educational sandbox ceiling ({HARD_MAX_PREVIEW_ROWS})"
                );
            }
            let prog = compile_workspace(&ws);
            let mut vm = Vm::new(&prog, VmConfig::default());
            match vm.preview_entity(
                &entity,
                &std::collections::HashMap::new(),
                max_rows.clamp(1, HARD_MAX_PREVIEW_ROWS),
            ) {
                Ok(prev) => {
                    let cols: Vec<&str> = prev.columns.iter().map(|(c, _)| c.as_str()).collect();
                    println!("{}", cols.join(" | "));
                    for r in &prev.rows {
                        println!("{}", r.join(" | "));
                    }
                    println!("\n({} rows, {} ops)", prev.row_count, prev.fuel_used);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{}: {}", e.exception_class, e.message);
                    ExitCode::FAILURE
                }
            }
        }
    }
}
