//! `abap-cloud check` — ABAP Cloud Gatekeeper v5 linter, Quick Fix applier, and SARIF emitter.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use abap_cloud_hir::{
    CloudDiagnostic, MAX_WORKSPACE_FILES, MAX_WORKSPACE_SOURCE_BYTES, Severity, apply_quick_fixes,
    lint_file, lower_workspace,
};
use serde_json::json;

use crate::cli::{CheckFormat, EXIT_ERR, EXIT_FAIL, EXIT_OK};
use crate::discovery::{DiscoveredFile, load_inputs, to_source_inputs};
use crate::output::{sarif::render_sarif, text::print_diagnostics};

#[allow(clippy::too_many_arguments)]
pub fn run(
    paths: Vec<PathBuf>,
    fix: bool,
    dry_run: bool,
    codes: Vec<String>,
    static_only: bool,
    format: CheckFormat,
    strict: bool,
    quiet: bool,
) -> u8 {
    let mut files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    if files.is_empty() {
        emit_empty(format, quiet);
        return EXIT_OK;
    }

    let total_bytes: usize = files.iter().map(|f| f.content.len()).sum();
    let auto_static = !static_only
        && (files.len() > MAX_WORKSPACE_FILES || total_bytes > MAX_WORKSPACE_SOURCE_BYTES);
    let use_static = static_only || auto_static;

    if auto_static && !quiet {
        eprintln!(
            "note: {} files ({} bytes) exceed sandbox workspace cap; running per-file static ABAP Cloud v5 checks",
            files.len(),
            total_bytes
        );
    }

    let (mut mode_label, mut diagnostics) = run_diagnostics(&files, use_static);

    if fix {
        let mut diags_by_file: HashMap<String, Vec<CloudDiagnostic>> = HashMap::new();
        for d in &diagnostics {
            diags_by_file
                .entry(d.loc.file.clone())
                .or_default()
                .push(d.clone());
        }

        let mut total_applied = 0usize;
        let mut modified_files = 0usize;

        for f in &mut files {
            let Some(file_diags) = diags_by_file.get(&f.display_name) else {
                continue;
            };
            let (updated, applied) = apply_quick_fixes(&f.content, file_diags, &codes);
            if applied.is_empty() {
                continue;
            }
            total_applied += applied.len();
            modified_files += 1;

            if dry_run {
                if !quiet {
                    for a in &applied {
                        eprintln!(
                            "would fix {}:{}: [{}] {}",
                            f.display_name, a.line, a.code, a.title
                        );
                    }
                }
            } else if let Some(path) = &f.path {
                if let Err(e) = fs::write(path, &updated) {
                    eprintln!("error: failed to write `{}`: {e}", path.display());
                    return EXIT_ERR;
                }
                f.content = updated;
            } else {
                // Stdin mode: update in-memory and write fixed text to stdout if text mode
                f.content = updated;
                if format == CheckFormat::Text {
                    print!("{}", f.content);
                }
            }
        }

        if !quiet && total_applied > 0 {
            let verb = if dry_run { "Would apply" } else { "Applied" };
            eprintln!("{verb} {total_applied} Quick Fix(es) across {modified_files} file(s).");
        }

        if !dry_run && total_applied > 0 {
            let (new_mode, new_diags) = run_diagnostics(&files, use_static);
            mode_label = new_mode;
            diagnostics = new_diags;
        }
    } else if !codes.is_empty() {
        diagnostics.retain(|d| codes.iter().any(|c| c.eq_ignore_ascii_case(&d.code)));
    }

    match format {
        CheckFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&diagnostics).unwrap_or_else(|_| "[]".into())
            );
        }
        CheckFormat::Sarif => {
            let sarif = render_sarif(&diagnostics);
            println!(
                "{}",
                serde_json::to_string_pretty(&sarif).unwrap_or_default()
            );
        }
        CheckFormat::Text => {
            print_diagnostics(&diagnostics, &files);
            let errors = diagnostics
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .count();
            let warnings = diagnostics
                .iter()
                .filter(|d| d.severity == Severity::Warning)
                .count();
            if errors == 0 && (!strict || warnings == 0) {
                if !quiet {
                    println!(
                        "OK ({mode_label}, {} file(s), 0 errors, {warnings} warning(s))",
                        files.len()
                    );
                }
            } else if !quiet {
                eprintln!(
                    "Found {errors} error(s), {warnings} warning(s) across {} file(s).",
                    files.len()
                );
            }
        }
    }

    let has_failure = diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error || (strict && d.severity == Severity::Warning));
    if has_failure { EXIT_FAIL } else { EXIT_OK }
}

fn run_diagnostics(files: &[DiscoveredFile], use_static: bool) -> (String, Vec<CloudDiagnostic>) {
    if use_static {
        let mut all = Vec::new();
        for f in files {
            all.extend(lint_file(&f.display_name, &f.content));
        }
        ("static per-file mode".to_owned(), all)
    } else {
        let inputs = to_source_inputs(files);
        let ws = lower_workspace(&inputs);
        (format!("{:?} mode", ws.mode), ws.diagnostics)
    }
}

fn emit_empty(format: CheckFormat, quiet: bool) {
    match format {
        CheckFormat::Json => println!("[]"),
        CheckFormat::Sarif => {
            let sarif = render_sarif(&[]);
            println!(
                "{}",
                serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| json!({}).to_string())
            );
        }
        CheckFormat::Text => {
            if !quiet {
                println!("OK (0 ABAP/CDS files found)");
            }
        }
    }
}
