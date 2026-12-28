//! Human-readable diagnostic formatting with source line preview, caret indicator, and Quick Fix hints.

use std::collections::HashMap;

use abap_cloud_hir::{CloudDiagnostic, Severity};

use crate::discovery::DiscoveredFile;

pub fn print_diagnostics(diags: &[CloudDiagnostic], files: &[DiscoveredFile]) {
    let sources: HashMap<&str, &str> = files
        .iter()
        .map(|f| (f.display_name.as_str(), f.content.as_str()))
        .collect();

    for d in diags {
        let sev = match d.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        };
        eprintln!(
            "{}:{}:{}: {sev}[{}]: {}",
            d.loc.file, d.loc.line, d.loc.column, d.code, d.message
        );
        if let Some(src) = sources.get(d.loc.file.as_str())
            && d.loc.line >= 1
            && let Some(raw_line) = src.lines().nth((d.loc.line - 1) as usize)
        {
            let line_str = raw_line.trim_end_matches('\r');
            let line_no = d.loc.line.to_string();
            let pad = " ".repeat(line_no.len());
            eprintln!(" {pad} |");
            eprintln!(" {line_no} | {line_str}");
            let col0 = d.loc.column.saturating_sub(1) as usize;
            let caret_pad = " ".repeat(col0.min(line_str.chars().count()));
            let span_len = if d.loc.end_line == d.loc.line && d.loc.end_column > d.loc.column {
                (d.loc.end_column - d.loc.column) as usize
            } else {
                1
            };
            let carets = "^".repeat(span_len.clamp(1, 80));
            eprintln!(" {pad} | {caret_pad}{carets}");
        }
        if let Some(fix) = &d.quick_fix {
            eprintln!("  help: {}", fix.title);
        }
    }
}
