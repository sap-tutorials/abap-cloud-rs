//! ABAP Cloud (`abap_for_cloud_development`, Language Version 5) Gatekeeper.
//!
//! Inspects the lossless `abap-cloud-syntax` CST and rejects classic R/3 statements
//! with educational Cloud-migration explanations and 1-click Quick Fixes.

use std::collections::HashSet;

use abap_cloud_syntax::abap::SyntaxKind as K;
use abap_cloud_syntax::abap::ast::{AstNode, Block, SourceFile, Statement};
use abap_cloud_syntax::{LineIndex, Span};

use crate::diagnostics::{CloudDiagnostic, QuickFix, Severity, SourceLoc, Utf16Map};

/// Returns `true` if `name` belongs to an allowed customer (`Z*`/`Y*`), local ABAP
/// (`LCL_*`, `LIF_*`, `LTC_*`, `LTCL_*`, `LHC_*`, `LSC_*`, `LCX_*`), or `/DMO/*`
/// Flight Reference namespace. SAP standard / reserved namespaces (`CL_*`, `IF_*`,
/// `I_*`, `C_*`, `/SAP*`, etc.) are rejected when declaring objects in the playground.
#[must_use]
pub fn is_allowed_playground_object_name(name: &str) -> bool {
    let up = name.trim().to_ascii_uppercase();
    if up.is_empty() {
        return false;
    }
    up == "__SCRATCHPAD"
        || up.starts_with('Z')
        || up.starts_with('Y')
        || up.starts_with("LCL_")
        || up.starts_with("LIF_")
        || up.starts_with("LTC_")
        || up.starts_with("LTCL_")
        || up.starts_with("LHC_")
        || up.starts_with("LSC_")
        || up.starts_with("LCX_")
        || up.starts_with("/DMO/")
}

#[must_use]
pub fn check_abap_cloud_rules(
    file_name: &str,
    text: &str,
    line_index: &LineIndex<'_>,
    u16_map: &Utf16Map,
    sf: &SourceFile,
) -> Vec<CloudDiagnostic> {
    let mut out = Vec::new();

    let mut rap_behavior_classes: HashSet<String> = HashSet::new();

    for blk in sf.blocks() {
        if matches!(blk.kind(), K::ClassDefinitionBlock | K::InterfaceBlock)
            && let Some(name) = blk.name()
        {
            if !is_allowed_playground_object_name(&name) {
                let range = blk.syntax().text_range();
                let span = Span::new(range.start().into(), range.end().into());
                let loc = SourceLoc::from_span_utf16(file_name, line_index, u16_map, span);
                let kind_label = if blk.kind() == K::InterfaceBlock {
                    "interface"
                } else {
                    "class"
                };
                out.push(CloudDiagnostic {
                    code: "CLOUD_SAP_NAMESPACE".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Declaring {kind_label} `{name}` in an SAP-reserved namespace is forbidden in the ABAP Cloud Playground. Use a customer (`Z*` / `Y*`), local (`LCL_*` / `LIF_*` / `LTCL_*` / `LHC_*` / `LCX_*`), or `/DMO/*` name."
                    ),
                    loc,
                    quick_fix: None,
                });
            }
            if blk.kind() == K::ClassDefinitionBlock && is_rap_behavior_class_def(&blk) {
                rap_behavior_classes.insert(name.to_ascii_uppercase());
            }
        }
    }

    if !rap_behavior_classes.is_empty() {
        for blk in sf.blocks() {
            if blk.kind() == K::ClassImplementationBlock
                && let Some(name) = blk.name()
                && rap_behavior_classes.contains(&name.to_ascii_uppercase())
            {
                for stmt in blk.syntax().descendants().filter_map(Statement::cast) {
                    if matches!(stmt.kind(), K::CommitWorkStmt | K::RollbackWorkStmt) {
                        let range = stmt.trimmed_range();
                        let start_b: u32 = range.start().into();
                        let end_b: u32 = if stmt.chain().is_some() {
                            range.end().into()
                        } else {
                            stmt.period()
                                .map_or_else(|| range.end().into(), |p| p.text_range().end().into())
                        };
                        let loc = SourceLoc::from_span_utf16(
                            file_name,
                            line_index,
                            u16_map,
                            Span::new(start_b, end_b),
                        );
                        let kw = if stmt.kind() == K::RollbackWorkStmt {
                            "ROLLBACK WORK"
                        } else {
                            "COMMIT WORK"
                        };
                        out.push(CloudDiagnostic {
                            code: "CLOUD_RAP_NO_COMMIT_WORK".into(),
                            severity: Severity::Error,
                            message: format!(
                                "Explicit `{kw}` inside RAP behavior handler/saver class `{}` violates the RAP transactional LUW. Let the RAP framework manage commits and rollbacks via the save sequence.",
                                name.to_ascii_uppercase()
                            ),
                            loc,
                            quick_fix: None,
                        });
                    }
                }
            }
        }
    }

    for stmt in sf.statements() {
        let range = stmt.trimmed_range();
        let start_b: u32 = range.start().into();
        let end_b: u32 = if stmt.chain().is_some() {
            range.end().into()
        } else {
            stmt.period()
                .map_or_else(|| range.end().into(), |p| p.text_range().end().into())
        };
        let span = Span::new(start_b, end_b);
        let loc = SourceLoc::from_span_utf16(file_name, line_index, u16_map, span);
        let start_u16 = loc.start_utf16;
        let end_u16 = loc.end_utf16;

        match stmt.kind() {
            K::WriteStmt => {
                // Allow open-abap style `@KERNEL`? No — in ABAP Cloud Playground, reject `@KERNEL` too!
                let quick_fix =
                    build_write_quick_fix(text, &stmt, start_b, end_b, start_u16, end_u16);
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_WRITE".into(),
                    severity: Severity::Error,
                    message: "Classic list output (`WRITE`) is forbidden in ABAP Cloud (`abap_for_cloud_development`). Use `out->write( ... )` via `if_oo_adt_classrun`.".into(),
                    loc,
                    quick_fix,
                });
            }
            K::UlineStmt | K::SkipStmt | K::FormatStmt | K::NewLineStmt | K::NewPageStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_CLASSIC_LIST".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Classic list statement `{}` is forbidden in ABAP Cloud. Format console output with string templates or pass structures/tables to `out->write( ... )`.",
                        stmt.keywords()
                    ),
                    loc,
                    quick_fix: None,
                });
            }
            K::ReportStmt | K::ProgramStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_REPORT".into(),
                    severity: Severity::Error,
                    message: format!(
                        "`{}` programs are not permitted in ABAP Cloud. Implement `if_oo_adt_classrun` in a global class, or omit `{}` to run directly in Scratchpad Mode.",
                        stmt.keywords(),
                        stmt.keywords()
                    ),
                    loc,
                    quick_fix: Some(QuickFix {
                        title: format!("Remove `{}` header", stmt.keywords()),
                        start_byte: start_b,
                        end_byte: end_b,
                        start_utf16: start_u16,
                        end_utf16: end_u16,
                        replacement: String::new(),
                    }),
                });
            }
            K::FormStmt | K::FormDefinitionStmt | K::PerformStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_SUBROUTINES".into(),
                    severity: Severity::Error,
                    message: "Subroutines (`FORM` / `PERFORM`) are obsolete and forbidden in ABAP Cloud. Use private helper methods on a local or global class.".into(),
                    loc,
                    quick_fix: None,
                });
            }
            K::TablesStmt | K::NodesStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_TABLES".into(),
                    severity: Severity::Error,
                    message: "`TABLES` work areas are forbidden in ABAP Cloud. Declare explicit typed variables or inline `DATA(...)` / `FINAL(...)` targets.".into(),
                    loc,
                    quick_fix: None,
                });
            }
            K::ParametersStmt
            | K::SelectOptionsStmt
            | K::SelectionScreenStmt
            | K::CallScreenStmt
            | K::CallSelectionScreenStmt
            | K::CallTransactionStmt
            | K::SetScreenStmt
            | K::SetPfStatusStmt
            | K::SetTitlebarStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_CLASSIC_UI".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Classic SAP GUI screen statement `{}` is not supported in ABAP Cloud. Build UIs with SAP Fiori Elements & RAP Service Bindings, or use `if_oo_adt_classrun` for console execution.",
                        stmt.keywords()
                    ),
                    loc,
                    quick_fix: None,
                });
            }
            K::MoveStmt => {
                let quick_fix =
                    build_move_quick_fix(text, &stmt, start_b, end_b, start_u16, end_u16);
                out.push(CloudDiagnostic {
                    code: "CLOUD_OBSOLETE_MOVE".into(),
                    severity: Severity::Error,
                    message: "Obsolete `MOVE src TO dst.` statement is forbidden in ABAP Cloud. Use `dst = src.`.".into(),
                    loc,
                    quick_fix,
                });
            }
            K::MoveCorrespondingStmt => {
                let quick_fix = build_move_corresponding_quick_fix(
                    text, &stmt, start_b, end_b, start_u16, end_u16,
                );
                out.push(CloudDiagnostic {
                    code: "CLOUD_OBSOLETE_MOVE_CORRESPONDING".into(),
                    severity: Severity::Error,
                    message: "Prefer the constructor expression `dst = CORRESPONDING #( BASE ( dst ) src ).` in ABAP Cloud instead of `MOVE-CORRESPONDING`.".into(),
                    loc,
                    quick_fix,
                });
            }
            K::ComputeStmt => {
                let quick_fix =
                    build_compute_quick_fix(text, &stmt, start_b, end_b, start_u16, end_u16);
                out.push(CloudDiagnostic {
                    code: "CLOUD_OBSOLETE_COMPUTE".into(),
                    severity: Severity::Error,
                    message: "Obsolete `COMPUTE` keyword is forbidden in ABAP Cloud. Write the assignment expression directly.".into(),
                    loc,
                    quick_fix,
                });
            }
            K::AddStmt | K::SubtractStmt | K::MultiplyStmt | K::DivideStmt => {
                let quick_fix =
                    build_arith_quick_fix(text, &stmt, start_b, end_b, start_u16, end_u16);
                out.push(CloudDiagnostic {
                    code: "CLOUD_OBSOLETE_ARITHMETIC".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Keyword arithmetic (`{}`) is obsolete in ABAP Cloud. Use calculation assignment operators (`+=`, `-=`, `*=`, `/=`).",
                        stmt.keywords()
                    ),
                    loc,
                    quick_fix,
                });
            }
            K::DefineStmt | K::MacroCallStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_MACROS".into(),
                    severity: Severity::Error,
                    message: "ABAP macros (`DEFINE`) are forbidden in ABAP Cloud. Use methods with clear typed signatures.".into(),
                    loc,
                    quick_fix: None,
                });
            }
            K::ExecSqlStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_EXEC_SQL".into(),
                    severity: Severity::Error,
                    message: "Native `EXEC SQL` is forbidden in ABAP Cloud. Use ABAP SQL (`SELECT`) over CDS View Entities.".into(),
                    loc,
                    quick_fix: None,
                });
            }
            K::CallFunctionStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_CALL_FUNCTION".into(),
                    severity: Severity::Error,
                    message: "Classic function module calls (`CALL FUNCTION`) are forbidden in ABAP Cloud (`abap_for_cloud_development`). Use released ABAP Cloud APIs/classes or RAP Business Objects.".into(),
                    loc,
                    quick_fix: None,
                });
            }
            K::SubmitStmt | K::LeaveStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_CLASSIC_CONTROL".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Classic program control statement `{}` is forbidden in ABAP Cloud. Structure application flow with ABAP OO classes, RAP actions, or Application Jobs.",
                        stmt.keywords()
                    ),
                    loc,
                    quick_fix: None,
                });
            }
            K::OpenDatasetStmt
            | K::ReadDatasetStmt
            | K::TransferStmt
            | K::CloseDatasetStmt
            | K::DeleteDatasetStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_DATASET_IO".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Direct application-server file I/O (`{}`) is forbidden in ABAP Cloud. Use HTTP/OData APIs, cloud object storage, or RAP Large Objects.",
                        stmt.keywords()
                    ),
                    loc,
                    quick_fix: None,
                });
            }
            K::ExportStmt | K::ImportStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_ABAP_MEMORY".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Classic ABAP Memory / Shared Buffer / INDX cluster statement `{}` is forbidden in ABAP Cloud. Pass data explicitly via typed parameters, class state, or persistent database tables.",
                        stmt.keywords()
                    ),
                    loc,
                    quick_fix: None,
                });
            }
            K::FieldGroupsStmt | K::ExtractStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_FIELD_GROUPS".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Obsolete extract dataset statement `{}` is forbidden in ABAP Cloud. Use typed internal tables with `SORT` and `LOOP AT ... GROUP BY`.",
                        stmt.keywords()
                    ),
                    loc,
                    quick_fix: None,
                });
            }
            K::OnChangeOfStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_OBSOLETE_ON_CHANGE".into(),
                    severity: Severity::Error,
                    message: "Obsolete `ON CHANGE OF` control-break statement is forbidden in ABAP Cloud. Use `LOOP AT ... GROUP BY` or explicit comparison variables.".into(),
                    loc,
                    quick_fix: None,
                });
            }
            K::RangesStmt => {
                let quick_fix =
                    build_ranges_quick_fix(text, &stmt, start_b, end_b, start_u16, end_u16);
                out.push(CloudDiagnostic {
                    code: "CLOUD_OBSOLETE_RANGES".into(),
                    severity: Severity::Error,
                    message: "Obsolete `RANGES <name> FOR <type>.` statement (creates a header-line table) is forbidden in ABAP Cloud. Use `DATA <name> TYPE RANGE OF <type>.`.".into(),
                    loc,
                    quick_fix,
                });
            }
            K::SearchStmt => {
                let quick_fix =
                    build_search_quick_fix(text, &stmt, start_b, end_b, start_u16, end_u16);
                out.push(CloudDiagnostic {
                    code: "CLOUD_OBSOLETE_SEARCH".into(),
                    severity: Severity::Error,
                    message: "Obsolete `SEARCH <src> FOR <pat>.` statement is forbidden in ABAP Cloud. Use `FIND <pat> IN <src>.` or the `find( ... )` built-in function.".into(),
                    loc,
                    quick_fix,
                });
            }
            K::OverlayStmt => {
                let quick_fix =
                    build_overlay_quick_fix(text, &stmt, start_b, end_b, start_u16, end_u16);
                out.push(CloudDiagnostic {
                    code: "CLOUD_OBSOLETE_OVERLAY".into(),
                    severity: Severity::Error,
                    message: "Obsolete `OVERLAY` statement is forbidden in ABAP Cloud. Use string expressions, `replace( ... )`, or character-processing functions.".into(),
                    loc,
                    quick_fix,
                });
            }
            K::GenerateSubroutinePoolStmt
            | K::InsertReportStmt
            | K::ReadReportStmt
            | K::SystemCallStmt => {
                out.push(CloudDiagnostic {
                    code: "CLOUD_NO_DYNAMIC_GEN".into(),
                    severity: Severity::Error,
                    message: format!(
                        "Dynamic program generation / kernel statement `{}` is forbidden in ABAP Cloud (`abap_for_cloud_development`).",
                        stmt.keywords()
                    ),
                    loc,
                    quick_fix: None,
                });
            }
            K::DataStmt | K::TypesStmt | K::ClassDataStmt | K::StaticsStmt => {
                let toks = stmt.tokens();
                let has_occurs = toks.iter().any(|t| t.text().eq_ignore_ascii_case("OCCURS"));
                let has_header_line = toks.windows(2).any(|w| {
                    w[0].text().eq_ignore_ascii_case("HEADER")
                        && w[1].text().eq_ignore_ascii_case("LINE")
                });
                if has_occurs || has_header_line {
                    out.push(CloudDiagnostic {
                        code: "CLOUD_NO_HEADER_LINE".into(),
                        severity: Severity::Error,
                        message: "Internal tables with header lines (`OCCURS` / `WITH HEADER LINE`) are forbidden in ABAP Cloud. Declare `TYPE STANDARD TABLE OF ... WITH EMPTY KEY`.".into(),
                        loc,
                        quick_fix: None,
                    });
                }
            }
            _ => {}
        }
    }

    out
}

fn build_write_quick_fix(
    text: &str,
    stmt: &Statement,
    start_b: u32,
    end_b: u32,
    start_utf16: u32,
    end_utf16: u32,
) -> Option<QuickFix> {
    if stmt.chain().is_some() {
        return None;
    }
    let toks = stmt.tokens();
    if toks.len() < 2 {
        return None;
    }
    // Strip optional leading `/` or `/10` classic line-feed specifier after `WRITE`
    let mut arg_idx = 1;
    if toks[arg_idx].text().starts_with('/') {
        arg_idx += 1;
    }
    let first_arg = toks.get(arg_idx)?;
    let last_arg = toks.last()?;
    let arg_start: usize = first_arg.text_range().start().into();
    let arg_end: usize = last_arg.text_range().end().into();
    let expr_src = text.get(arg_start..arg_end)?.trim();
    Some(QuickFix {
        title: format!("Replace with `out->write( {expr_src} ).`"),
        start_byte: start_b,
        end_byte: end_b,
        start_utf16,
        end_utf16,
        replacement: format!("out->write( {expr_src} )."),
    })
}

fn build_move_quick_fix(
    text: &str,
    stmt: &Statement,
    start_b: u32,
    end_b: u32,
    start_utf16: u32,
    end_utf16: u32,
) -> Option<QuickFix> {
    if stmt.chain().is_some() {
        return None;
    }
    let toks = stmt.tokens();
    let to_pos = toks
        .iter()
        .position(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("TO"))?;
    if to_pos < 2 || to_pos + 1 >= toks.len() {
        return None;
    }
    let src_s: usize = toks[1].text_range().start().into();
    let src_e: usize = toks[to_pos - 1].text_range().end().into();
    let dst_s: usize = toks[to_pos + 1].text_range().start().into();
    let dst_e: usize = toks.last()?.text_range().end().into();
    let src = text.get(src_s..src_e)?.trim();
    let dst = text.get(dst_s..dst_e)?.trim();
    Some(QuickFix {
        title: format!("Replace with `{dst} = {src}.`"),
        start_byte: start_b,
        end_byte: end_b,
        start_utf16,
        end_utf16,
        replacement: format!("{dst} = {src}."),
    })
}

fn build_move_corresponding_quick_fix(
    text: &str,
    stmt: &Statement,
    start_b: u32,
    end_b: u32,
    start_utf16: u32,
    end_utf16: u32,
) -> Option<QuickFix> {
    if stmt.chain().is_some() {
        return None;
    }
    let toks = stmt.tokens();
    let to_pos = toks
        .iter()
        .position(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("TO"))?;
    let mut src_start_idx = 1usize;
    if toks
        .get(src_start_idx)
        .is_some_and(|t| t.text().eq_ignore_ascii_case("EXACT"))
    {
        src_start_idx += 1;
    }
    if to_pos <= src_start_idx || to_pos + 1 >= toks.len() {
        return None;
    }
    let dst_end_idx = toks[to_pos + 1..]
        .iter()
        .position(|t| {
            let up = t.text().to_ascii_uppercase();
            matches!(up.as_str(), "EXPANDING" | "KEEPING")
        })
        .map_or(toks.len(), |p| to_pos + 1 + p);
    if dst_end_idx <= to_pos + 1 {
        return None;
    }
    let src_s: usize = toks[src_start_idx].text_range().start().into();
    let src_e: usize = toks[to_pos - 1].text_range().end().into();
    let dst_s: usize = toks[to_pos + 1].text_range().start().into();
    let dst_e: usize = toks[dst_end_idx - 1].text_range().end().into();
    let src = text.get(src_s..src_e)?.trim();
    let dst = text.get(dst_s..dst_e)?.trim();
    let replacement = format!("{dst} = CORRESPONDING #( BASE ( {dst} ) {src} ).");
    Some(QuickFix {
        title: format!("Replace with `{replacement}`"),
        start_byte: start_b,
        end_byte: end_b,
        start_utf16,
        end_utf16,
        replacement,
    })
}

fn build_overlay_quick_fix(
    text: &str,
    stmt: &Statement,
    start_b: u32,
    end_b: u32,
    start_utf16: u32,
    end_utf16: u32,
) -> Option<QuickFix> {
    if stmt.chain().is_some() {
        return None;
    }
    let toks = stmt.tokens();
    let with_pos = toks
        .iter()
        .position(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("WITH"))?;
    if with_pos < 2 || with_pos + 1 >= toks.len() {
        return None;
    }
    let only_pos = toks[with_pos + 1..]
        .iter()
        .position(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("ONLY"))
        .map(|p| with_pos + 1 + p);
    let b_end_idx = only_pos.unwrap_or(toks.len());
    if b_end_idx <= with_pos + 1 {
        return None;
    }
    let a_s: usize = toks[1].text_range().start().into();
    let a_e: usize = toks[with_pos - 1].text_range().end().into();
    let b_s: usize = toks[with_pos + 1].text_range().start().into();
    let b_e: usize = toks[b_end_idx - 1].text_range().end().into();
    let a = text.get(a_s..a_e)?.trim();
    let b = text.get(b_s..b_e)?.trim();
    let replacement = if let Some(op) = only_pos
        && op + 1 < toks.len()
    {
        let m_s: usize = toks[op + 1].text_range().start().into();
        let m_e: usize = toks.last()?.text_range().end().into();
        let mask = text.get(m_s..m_e)?.trim();
        format!("{a} = translate( val = {a} from = {mask} to = {b} ).")
    } else {
        format!("{a} = replace( val = {a} sub = ' ' with = {b} occ = 0 ).")
    };
    Some(QuickFix {
        title: format!("Replace with `{replacement}`"),
        start_byte: start_b,
        end_byte: end_b,
        start_utf16,
        end_utf16,
        replacement,
    })
}

fn build_compute_quick_fix(
    text: &str,
    stmt: &Statement,
    start_b: u32,
    end_b: u32,
    start_utf16: u32,
    end_utf16: u32,
) -> Option<QuickFix> {
    if stmt.chain().is_some() {
        return None;
    }
    let toks = stmt.tokens();
    if toks.len() < 4 {
        return None;
    }
    let body_s: usize = toks[1].text_range().start().into();
    let body_e: usize = toks.last()?.text_range().end().into();
    let body = text.get(body_s..body_e)?.trim();
    Some(QuickFix {
        title: format!("Replace with `{body}.`"),
        start_byte: start_b,
        end_byte: end_b,
        start_utf16,
        end_utf16,
        replacement: format!("{body}."),
    })
}

fn build_arith_quick_fix(
    text: &str,
    stmt: &Statement,
    start_b: u32,
    end_b: u32,
    start_utf16: u32,
    end_utf16: u32,
) -> Option<QuickFix> {
    if stmt.chain().is_some() {
        return None;
    }
    let toks = stmt.tokens();
    let (sep_kw, op, lhs_is_target) = match stmt.kind() {
        K::AddStmt => ("TO", "+=", false),
        K::SubtractStmt => ("FROM", "-=", false),
        K::MultiplyStmt => ("BY", "*=", true),
        K::DivideStmt => ("BY", "/=", true),
        _ => return None,
    };
    let sep_pos = toks
        .iter()
        .position(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case(sep_kw))?;
    if sep_pos < 2 || sep_pos + 1 >= toks.len() {
        return None;
    }
    let a_s: usize = toks[1].text_range().start().into();
    let a_e: usize = toks[sep_pos - 1].text_range().end().into();
    let b_s: usize = toks[sep_pos + 1].text_range().start().into();
    let b_e: usize = toks.last()?.text_range().end().into();
    let a = text.get(a_s..a_e)?.trim();
    let b = text.get(b_s..b_e)?.trim();
    let (target, rhs) = if lhs_is_target { (a, b) } else { (b, a) };
    Some(QuickFix {
        title: format!("Replace with `{target} {op} {rhs}.`"),
        start_byte: start_b,
        end_byte: end_b,
        start_utf16,
        end_utf16,
        replacement: format!("{target} {op} {rhs}."),
    })
}

fn build_ranges_quick_fix(
    text: &str,
    stmt: &Statement,
    start_b: u32,
    end_b: u32,
    start_utf16: u32,
    end_utf16: u32,
) -> Option<QuickFix> {
    if stmt.chain().is_some() {
        return None;
    }
    let toks = stmt.tokens();
    let for_pos = toks
        .iter()
        .position(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("FOR"))?;
    if for_pos < 2 || for_pos + 1 >= toks.len() {
        return None;
    }
    let end_idx = toks[for_pos + 1..]
        .iter()
        .position(|t| t.text().eq_ignore_ascii_case("OCCURS"))
        .map_or(toks.len(), |p| for_pos + 1 + p);
    if end_idx <= for_pos + 1 {
        return None;
    }
    let name_s: usize = toks[1].text_range().start().into();
    let name_e: usize = toks[for_pos - 1].text_range().end().into();
    let ty_s: usize = toks[for_pos + 1].text_range().start().into();
    let ty_e: usize = toks[end_idx - 1].text_range().end().into();
    let name = text.get(name_s..name_e)?.trim();
    let ty = text.get(ty_s..ty_e)?.trim();
    let replacement = format!("DATA {name} TYPE RANGE OF {ty}.");
    Some(QuickFix {
        title: format!("Replace with `{replacement}`"),
        start_byte: start_b,
        end_byte: end_b,
        start_utf16,
        end_utf16,
        replacement,
    })
}

fn build_search_quick_fix(
    text: &str,
    stmt: &Statement,
    start_b: u32,
    end_b: u32,
    start_utf16: u32,
    end_utf16: u32,
) -> Option<QuickFix> {
    if stmt.chain().is_some() {
        return None;
    }
    let toks = stmt.tokens();
    let for_pos = toks
        .iter()
        .position(|t| t.kind() == K::Keyword && t.text().eq_ignore_ascii_case("FOR"))?;
    if for_pos < 2 || for_pos + 1 >= toks.len() {
        return None;
    }
    let pat_end_idx = toks[for_pos + 2..]
        .iter()
        .position(|t| {
            let up = t.text().to_ascii_uppercase();
            matches!(
                up.as_str(),
                "IN" | "STARTING" | "ENDING" | "ABBREVIATED" | "AND"
            )
        })
        .map_or(toks.len(), |p| for_pos + 2 + p);
    let src_s: usize = toks[1].text_range().start().into();
    let src_e: usize = toks[for_pos - 1].text_range().end().into();
    let pat_s: usize = toks[for_pos + 1].text_range().start().into();
    let pat_e: usize = toks[pat_end_idx - 1].text_range().end().into();
    let src = text.get(src_s..src_e)?.trim();
    let pat = text.get(pat_s..pat_e)?.trim();
    let replacement = format!("FIND {pat} IN {src}.");
    Some(QuickFix {
        title: format!("Replace with `{replacement}`"),
        start_byte: start_b,
        end_byte: end_b,
        start_utf16,
        end_utf16,
        replacement,
    })
}

fn is_rap_behavior_class_def(blk: &Block) -> bool {
    if let Some(opener) = blk.opener() {
        let toks = opener.tokens();
        for w in toks.windows(3) {
            if w[0].text().eq_ignore_ascii_case("INHERITING")
                && w[1].text().eq_ignore_ascii_case("FROM")
            {
                let sup = w[2].text().to_ascii_uppercase();
                if matches!(
                    sup.as_str(),
                    "CL_ABAP_BEHAVIOR_HANDLER"
                        | "CL_ABAP_BEHAVIOR_SAVER"
                        | "CL_ABAP_BEHAVIOR_SAVER_FAILED"
                ) {
                    return true;
                }
            }
        }
    }
    for stmt in blk.body_statements() {
        if matches!(stmt.kind(), K::MethodsStmt | K::ClassMethodsStmt) {
            let toks = stmt.tokens();
            if toks.windows(2).any(|w| {
                w[0].text().eq_ignore_ascii_case("FOR")
                    && matches!(
                        w[1].text().to_ascii_uppercase().as_str(),
                        "MODIFY"
                            | "VALIDATE"
                            | "DETERMINE"
                            | "INSTANCE"
                            | "GLOBAL"
                            | "READ"
                            | "LOCK"
                            | "PRECHECK"
                            | "NUMBERING"
                    )
            }) {
                return true;
            }
        }
    }
    false
}
