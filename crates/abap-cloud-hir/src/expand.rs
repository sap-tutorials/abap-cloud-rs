//! 1-Click "Expand to ADT Class" source transformer for Scratchpad snippets.

use abap_cloud_syntax::SourceText;
use abap_cloud_syntax::abap::SyntaxKind as K;
use abap_cloud_syntax::abap::ast::AstNode;

/// Wraps a Scratchpad snippet in an idiomatic ABAP Cloud `if_oo_adt_classrun` global class,
/// keeping any local helper classes/interfaces (`CLASS lcl_...` / `INTERFACE lif_...`)
/// cleanly above the global class (equivalent to ADT `Local Types` include).
#[must_use]
pub fn expand_scratchpad_to_adt_class(snippet: &str, class_name: &str) -> String {
    let cls = if class_name.trim().is_empty() {
        "zcl_playground_demo"
    } else {
        class_name.trim()
    };
    let src = SourceText::from_normalized(snippet);
    let parsed = abap_cloud_syntax::abap::parse(&src);
    let sf = parsed.source_file();

    // If it already defines a global class with PUBLIC, return normalized text unchanged.
    let already_global = sf.blocks().any(|b| {
        b.kind() == K::ClassDefinitionBlock
            && b.opener().is_some_and(|op| {
                op.tokens()
                    .iter()
                    .any(|t| t.text().eq_ignore_ascii_case("PUBLIC"))
            })
    });
    if already_global {
        return snippet.to_string();
    }

    let text = src.text();
    let mut local_defs = String::new();
    let mut main_body = String::new();

    for child in sf.syntax().children() {
        let range = child.text_range();
        let s: usize = range.start().into();
        let e: usize = range.end().into();
        let slice = text.get(s..e).unwrap_or("").trim();
        if slice.is_empty() {
            continue;
        }
        if matches!(
            child.kind(),
            K::ClassDefinitionBlock | K::ClassImplementationBlock | K::InterfaceBlock
        ) {
            if !local_defs.is_empty() {
                local_defs.push_str("\n\n");
            }
            local_defs.push_str(slice);
        } else {
            for line in slice.lines() {
                main_body.push_str("    ");
                main_body.push_str(line);
                main_body.push('\n');
            }
        }
    }

    let mut out = String::new();
    if !local_defs.is_empty() {
        out.push_str("* Local helper types (in ADT: Local Types tab)\n");
        out.push_str(&local_defs);
        out.push_str("\n\n");
    }
    out.push_str(&format!(
        "CLASS {cls} DEFINITION\n  PUBLIC\n  FINAL\n  CREATE PUBLIC.\n\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\n\nCLASS {cls} IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n{main_body}  ENDMETHOD.\nENDCLASS.\n"
    ));
    out
}
