//! ABAP Cloud HIR, Gatekeeper, and Scratchpad/ADT mode resolver (`abap-cloud-hir`).

pub mod bdef_lower;
pub mod cds_lower;
pub mod diagnostics;
pub mod dmo_schema;
pub mod eml_lower;
pub mod expand;
pub mod expr_lower;
pub mod format;
pub mod gatekeeper;
pub mod intel;
pub mod lower;
pub mod model;
pub mod rap_ir;
pub mod sql_ir;
pub mod sql_lower;
pub mod types_lower;

pub use diagnostics::{CloudDiagnostic, QuickFix, Severity, SourceLoc, Utf16Map};
pub use dmo_schema::{DdicTableSchema, builtin_dmo_schemas, register_dmo_types};
pub use expand::expand_scratchpad_to_adt_class;
pub use format::format_source;
pub use intel::{
    CompletionItem, CompletionResponse, HighlightKind, HighlightSpan, HoverInfo, complete_at,
    highlight_source, hover_at,
};
pub use lower::{SCRATCHPAD_CLASS_NAME, detect_cds_dialect, lower_workspace};
pub use model::*;
pub use rap_ir::*;
pub use sql_ir::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gatekeeper_rejects_classic_write_and_emits_quick_fix() {
        let ws = lower_workspace(&[SourceFileInput {
            name: "demo.abap".into(),
            content: "WRITE 'Hello Classic ABAP'.\nPERFORM old_subroutine.\n".into(),
        }]);
        assert_eq!(ws.diagnostics.len(), 2);
        assert_eq!(ws.diagnostics[0].code, "CLOUD_NO_WRITE");
        assert_eq!(ws.diagnostics[0].loc.line, 1);
        assert_eq!(
            ws.diagnostics[0].quick_fix.as_ref().unwrap().replacement,
            "out->write( 'Hello Classic ABAP' )."
        );
        assert_eq!(ws.diagnostics[1].code, "CLOUD_NO_SUBROUTINES");
        assert_eq!(ws.diagnostics[1].loc.line, 2);
    }

    #[test]
    fn scratchpad_auto_detection_preserves_line_numbers() {
        let snippet = "FINAL(lv_x) = 40 + 2.\nout->write( |Answer: { lv_x }| ).\n";
        let ws = lower_workspace(&[SourceFileInput {
            name: "scratch.abap".into(),
            content: snippet.into(),
        }]);
        assert!(!ws.has_errors(), "unexpected errors: {:?}", ws.diagnostics);
        assert_eq!(ws.mode, ExecutionMode::Scratchpad);
        assert_eq!(ws.entrypoint_class.as_deref(), Some(SCRATCHPAD_CLASS_NAME));

        let main = &ws.classes.last().unwrap().methods[0];
        assert_eq!(main.body.len(), 2);
        assert_eq!(main.body[0].loc.line, 1);
        assert_eq!(main.body[1].loc.line, 2);
    }

    #[test]
    fn expand_scratchpad_produces_valid_adt_class() {
        let snippet = "FINAL(lv_msg) = `Hello Cloud`.\nout->write( lv_msg ).";
        let expanded = expand_scratchpad_to_adt_class(snippet, "zcl_my_demo");
        assert!(expanded.contains("CLASS zcl_my_demo DEFINITION"));
        assert!(expanded.contains("INTERFACES if_oo_adt_classrun."));

        let ws = lower_workspace(&[SourceFileInput {
            name: "zcl_my_demo.clas.abap".into(),
            content: expanded,
        }]);
        assert!(
            !ws.has_errors(),
            "expanded class had errors: {:?}",
            ws.diagnostics
        );
        assert_eq!(ws.mode, ExecutionMode::AdtClass);
        assert_eq!(ws.entrypoint_class.as_deref(), Some("ZCL_MY_DEMO"));
    }

    #[test]
    fn highlight_distinguishes_contextual_keyword_from_variable_and_utf16_offsets() {
        let src = "* Note — UTF-16 em-dash\nDATA data TYPE string.";
        let spans = highlight_source("demo.abap", src);

        let utf16_slice = |sp: &HighlightSpan| -> String {
            let u16s: Vec<u16> = src.encode_utf16().collect();
            String::from_utf16(&u16s[sp.start_utf16 as usize..sp.end_utf16 as usize]).unwrap()
        };

        let kw = spans
            .iter()
            .find(|s| utf16_slice(s) == "DATA")
            .expect("DATA span");
        assert_eq!(kw.kind, HighlightKind::Keyword);

        let var = spans
            .iter()
            .find(|s| utf16_slice(s) == "data")
            .expect("data variable span");
        assert_eq!(var.kind, HighlightKind::Variable);

        let ty = spans
            .iter()
            .find(|s| utf16_slice(s) == "string")
            .expect("string type span");
        assert_eq!(ty.kind, HighlightKind::Type);
    }

    #[test]
    fn highlight_supports_cds_view_entities() {
        let cds = "@AccessControl.authorizationCheck: #NOT_REQUIRED\ndefine view entity ZI_Travel as select from /dmo/travel {\n  key travel_id as TravelId,\n      $session.system_date as Today\n}";
        let spans = highlight_source("zi_travel.ddls.asddls", cds);
        assert!(spans.iter().any(|s| s.kind == HighlightKind::Annotation));
        assert!(spans.iter().any(|s| s.kind == HighlightKind::Enum));
        assert!(spans.iter().any(|s| s.kind == HighlightKind::Keyword));
        assert!(spans.iter().any(|s| s.kind == HighlightKind::Definition));
        assert!(
            spans
                .iter()
                .any(|s| s.kind == HighlightKind::VariableSpecial)
        );
    }

    #[test]
    fn completion_and_hover_infer_inline_final_and_method_chains() {
        let code = r#"TYPES: BEGIN OF ty_flight,
         carrid TYPE c LENGTH 3,
         price  TYPE p LENGTH 8 DECIMALS 2,
       END OF ty_flight.
TYPES ty_flights TYPE STANDARD TABLE OF ty_flight WITH EMPTY KEY.
FINAL(lt_flights) = VALUE ty_flights( ( carrid = 'LH' price = '400.00' ) ).
out->
"#;
        let files = vec![SourceFileInput {
            name: "demo.abap".into(),
            content: code.into(),
        }];

        let out_pos = code.find("out->").unwrap() + 5;
        let comp = complete_at(&files, "demo.abap", out_pos as u32);
        assert!(comp.items.iter().any(|i| i.label == "write"));

        let lt_pos = code.find("lt_flights").unwrap() + 3;
        let hov = hover_at(&files, "demo.abap", lt_pos as u32).expect("hover on lt_flights");
        assert!(hov.signature.contains("lt_flights"));
        assert_eq!(
            hov.fields,
            vec![
                ("carrid".into(), "c(3)".into()),
                ("price".into(), "p(8) DECIMALS 2".into())
            ]
        );

        let code2 = format!("{code}\nFINAL(ls_one) = lt_flights[ ");
        let pos2 = code2.encode_utf16().count() as u32;
        let comp2 = complete_at(
            &[SourceFileInput {
                name: "demo.abap".into(),
                content: code2,
            }],
            "demo.abap",
            pos2,
        );
        assert_eq!(comp2.items[0].label, "carrid");
        assert_eq!(comp2.items[1].label, "price");
    }

    #[test]
    fn pretty_printer_uppercases_contextual_keywords_and_indents_blocks() {
        let ugly = "class zcl_demo definition public final.\npublic section.\nmethods run.\nendclass.\nclass zcl_demo implementation.\nmethod run.\ndata data type string value 'keep lower'.\nif data is not initial.\nout->write( data ).\nendif.\nendmethod.\nendclass.";
        let formatted = format_source("zcl_demo.clas.abap", ugly);
        assert!(formatted.contains("CLASS zcl_demo DEFINITION PUBLIC FINAL."));
        assert!(formatted.contains("  PUBLIC SECTION."));
        assert!(formatted.contains("    METHODS run."));
        assert!(formatted.contains("    DATA data TYPE string VALUE 'keep lower'."));
        assert!(formatted.contains("      out->write( data )."));
    }
}
