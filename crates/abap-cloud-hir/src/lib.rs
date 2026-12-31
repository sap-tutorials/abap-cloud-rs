//! ABAP Cloud HIR, Gatekeeper, and Scratchpad/ADT mode resolver (`abap-cloud-hir`).

pub mod bdef_lower;
pub mod cds_lower;
pub mod ddlx_lower;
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
pub mod srvd_dcl_lower;
pub mod table_lower;
pub mod types_lower;
pub mod visibility;

pub use cds_lower::{CdsEnumTypeDef, lower_cds_enum_types};
pub use ddlx_lower::{
    ConsumptionFilterDef, EntityUiMetadata, LargeObjectDef, MetadataLayer, UiActionAnnotation,
    UiFacetDef, UiFieldAnnotation, UiHeaderInfo, ValueHelpDef,
};
pub use diagnostics::{
    AppliedQuickFix, CloudDiagnostic, QuickFix, Severity, SourceLoc, Utf16Map, apply_quick_fixes,
};
pub use dmo_schema::{
    DdicTableSchema, ExternalColumnDef, ExternalTableDef, builtin_dmo_schemas, register_dmo_types,
    register_table_schemas,
};
pub use expand::expand_scratchpad_to_adt_class;
pub use format::format_source;
pub use gatekeeper::is_allowed_playground_object_name;
pub use intel::{
    CompletionItem, CompletionResponse, DefinitionLocation, DocumentSymbol, HighlightKind,
    HighlightSpan, HoverInfo, ReferenceLocation, SignatureHelp, SignatureParamInfo, complete_at,
    document_symbols, find_definition_at, find_references_at, highlight_source, hover_at,
    signature_help_at,
};
pub use lower::{
    MAX_WORKSPACE_FILES, MAX_WORKSPACE_SOURCE_BYTES, SCRATCHPAD_CLASS_NAME, detect_cds_dialect,
    detect_cds_dialect_with_content, lint_file, lower_workspace, lower_workspace_with_tables,
};
pub use model::*;
pub use rap_ir::*;
pub use sql_ir::*;
pub use srvd_dcl_lower::{
    DclAspectDef, DclCompareOp, DclReplacingRule, DclRoleDef, DclRule, DclValue, ServiceDefinition,
    ServiceExposure,
};
pub use table_lower::{ParsedDdicTable, TableIncludeSpec, parse_define_table_metadata};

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

    #[test]
    fn gatekeeper_rejects_sap_reserved_class_interface_and_cds_namespaces() {
        assert!(is_allowed_playground_object_name("zcl_demo"));
        assert!(is_allowed_playground_object_name("Y_CUSTOM"));
        assert!(is_allowed_playground_object_name("lcl_helper"));
        assert!(is_allowed_playground_object_name("ltcl_unit"));
        assert!(is_allowed_playground_object_name("lhc_travel"));
        assert!(is_allowed_playground_object_name("lcx_err"));
        assert!(is_allowed_playground_object_name("/DMO/I_Travel"));
        assert!(!is_allowed_playground_object_name("CL_S4_STANDARD"));
        assert!(!is_allowed_playground_object_name("IF_BAPI_SALES"));
        assert!(!is_allowed_playground_object_name("I_SalesOrder"));
        assert!(!is_allowed_playground_object_name("/SAP/CL_CORE"));

        let cls_ws = lower_workspace(&[SourceFileInput {
            name: "cl_s4_standard.clas.abap".into(),
            content: "CLASS cl_s4_standard DEFINITION PUBLIC FINAL.\nENDCLASS.".into(),
        }]);
        assert!(
            cls_ws
                .diagnostics
                .iter()
                .any(|d| d.code == "CLOUD_SAP_NAMESPACE"),
            "expected CLOUD_SAP_NAMESPACE for SAP class: {:?}",
            cls_ws.diagnostics
        );

        let intf_ws = lower_workspace(&[SourceFileInput {
            name: "if_s4_api.intf.abap".into(),
            content: "INTERFACE if_s4_api PUBLIC.\nENDINTERFACE.".into(),
        }]);
        assert!(
            intf_ws
                .diagnostics
                .iter()
                .any(|d| d.code == "CLOUD_SAP_NAMESPACE"),
            "expected CLOUD_SAP_NAMESPACE for SAP interface: {:?}",
            intf_ws.diagnostics
        );

        let cds_ws = lower_workspace(&[SourceFileInput {
            name: "i_salesorder.ddls.asddls".into(),
            content: "define view entity I_SalesOrder as select from /dmo/travel { key travel_id }"
                .into(),
        }]);
        assert!(
            cds_ws
                .diagnostics
                .iter()
                .any(|d| d.code == "CLOUD_SAP_NAMESPACE"),
            "expected CLOUD_SAP_NAMESPACE for SAP CDS view: {:?}",
            cds_ws.diagnostics
        );
    }

    #[test]
    fn sandbox_enforces_workspace_file_count_and_source_byte_ceilings() {
        let too_many: Vec<SourceFileInput> = (0..=MAX_WORKSPACE_FILES)
            .map(|i| SourceFileInput {
                name: format!("zfile_{i}.abap"),
                content: "DATA lv_x TYPE i.".into(),
            })
            .collect();
        let ws_files = lower_workspace(&too_many);
        assert!(ws_files.has_errors());
        assert_eq!(ws_files.diagnostics[0].code, "SANDBOX_LIMIT_FILES");

        let huge_src = " ".repeat(MAX_WORKSPACE_SOURCE_BYTES + 1);
        let ws_size = lower_workspace(&[SourceFileInput {
            name: "z_huge.abap".into(),
            content: huge_src,
        }]);
        assert!(ws_size.has_errors());
        assert_eq!(ws_size.diagnostics[0].code, "SANDBOX_LIMIT_SIZE");
    }

    #[test]
    fn acds_extension_detects_all_cds_dialects_and_sniffs_plain_acds() {
        use abap_cloud_syntax::cds::Dialect;
        assert_eq!(
            detect_cds_dialect("zi_travel.ddls.acds"),
            Some(Dialect::Ddls)
        );
        assert_eq!(
            detect_cds_dialect("zi_travel.bdef.acds"),
            Some(Dialect::Bdef)
        );
        assert_eq!(
            detect_cds_dialect("zi_travel.ddlx.acds"),
            Some(Dialect::Ddlx)
        );
        assert_eq!(
            detect_cds_dialect("zi_travel.dcls.acds"),
            Some(Dialect::Dcl)
        );
        assert_eq!(
            detect_cds_dialect("zui_travel.srvd.acds"),
            Some(Dialect::Srvd)
        );
        assert_eq!(
            detect_cds_dialect_with_content(
                "zi_travel.acds",
                "// comment\nmanaged implementation in class zbp_i_travel unique;\ndefine behavior for ZI_Travel { create; }"
            ),
            Some(Dialect::Bdef)
        );
        assert_eq!(
            detect_cds_dialect_with_content(
                "zi_travel.acds",
                "@EndUserText.label: 'Travel'\ndefine view entity ZI_Travel as select from /dmo/travel { key travel_id }"
            ),
            Some(Dialect::Ddls)
        );
        assert_eq!(
            detect_cds_dialect_with_content(
                "zui_travel.acds",
                "define service ZUI_Travel { expose ZI_Travel; }"
            ),
            Some(Dialect::Srvd)
        );
    }

    #[test]
    fn document_symbols_extracts_classes_methods_types_and_cds_views() {
        let abap = r#"CLASS zcl_outline DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    TYPES ty_id TYPE i.
    CONSTANTS c_max TYPE i VALUE 10.
    METHODS compute IMPORTING iv_x TYPE i RETURNING VALUE(rv_y) TYPE i.
ENDCLASS.
CLASS zcl_outline IMPLEMENTATION.
  METHOD compute.
    rv_y = iv_x + c_max.
  ENDMETHOD.
ENDCLASS."#;
        let syms = document_symbols("zcl_outline.clas.abap", abap);
        assert!(
            syms.iter()
                .any(|s| s.kind == "class" && s.name == "ZCL_OUTLINE" && s.line == 1)
        );
        assert!(
            syms.iter()
                .any(|s| s.kind == "type" && s.name == "TY_ID" && s.line == 3)
        );
        assert!(
            syms.iter()
                .any(|s| s.kind == "constant" && s.name == "C_MAX" && s.line == 4)
        );
        assert!(
            syms.iter()
                .any(|s| s.kind == "method" && s.name == "COMPUTE")
        );

        let cds =
            "define view entity ZI_Sym as select from /dmo/travel { key travel_id as TravelId }";
        let cds_syms = document_symbols("zi_sym.ddls.acds", cds);
        assert_eq!(cds_syms.len(), 1);
        assert_eq!(cds_syms[0].kind, "cds_view");
        assert_eq!(cds_syms[0].name, "ZI_SYM");
    }

    #[test]
    fn srvd_and_dcl_lowering_parses_exposures_rules_and_enforces_namespace() {
        let srvd = r#"
@EndUserText.label: 'Travel OData Service'
define service ZUI_Travel_O4 {
  expose ZI_Travel as Travel;
  expose /DMO/CARRIER as Carrier;
}
"#;
        let dcl = r#"
@MappingRole: true
define role ZC_Travel_Role {
  grant select on ZI_Travel
    where OverallStatus <> 'X' and ( AgencyId ) = aspect pfcg_auth( ZAGENCY, AGENCY, ACTVT = '03' );
}
"#;
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "zui_travel_o4.srvd.assrvd".into(),
                content: srvd.into(),
            },
            SourceFileInput {
                name: "zc_travel_role.dcls.asdcls".into(),
                content: dcl.into(),
            },
        ]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        assert_eq!(ws.services.len(), 1);
        assert_eq!(ws.services[0].name, "ZUI_TRAVEL_O4");
        assert_eq!(
            ws.services[0].label.as_deref(),
            Some("Travel OData Service")
        );
        assert_eq!(ws.services[0].exposures.len(), 2);
        assert_eq!(ws.services[0].exposures[0].alias, "Travel");
        assert_eq!(ws.services[0].exposures[0].entity_name, "ZI_TRAVEL");

        assert_eq!(ws.dcl_roles.len(), 1);
        assert_eq!(ws.dcl_roles[0].target_entity, "ZI_TRAVEL");
        assert!(matches!(ws.dcl_roles[0].rule, DclRule::And { .. }));

        // Namespace guard blocks SAP-reserved service name
        let bad = lower_workspace(&[SourceFileInput {
            name: "i_bad.assrvd".into(),
            content: "define service I_Standard_Srv { expose /DMO/TRAVEL as Travel; }".into(),
        }]);
        assert!(
            bad.diagnostics
                .iter()
                .any(|d| d.code == "CLOUD_SAP_NAMESPACE")
        );
    }

    #[test]
    fn ddic_table_and_abstract_entity_lowering_enforces_namespace_guard() {
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "zcustom_tbl.tabl.abap".into(),
                content: r#"
@EndUserText.label : 'Custom Table'
define table zcustom_tbl {
  key client : abap.clnt not null;
  key id     : abap.numc(8) not null;
  amount     : abap.curr(16,2);
  note       : abap.char(40);
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zcustom_param.ddls.asddls".into(),
                content: r#"
@EndUserText.label: 'Discount Param'
define abstract entity ZCustom_Param {
  discount_pct : abap.int4;
}
"#
                .into(),
            },
        ]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        assert!(ws.extra_tables.iter().any(|t| t.name == "ZCUSTOM_TBL"));
        assert!(ws.global_types.contains_key("ZCUSTOM_PARAM"));

        let bad_tbl = lower_workspace(&[SourceFileInput {
            name: "sflight.tabl.abap".into(),
            content: "define table sflight { key carrid : abap.char(3); }".into(),
        }]);
        assert!(
            bad_tbl
                .diagnostics
                .iter()
                .any(|d| d.code == "CLOUD_SAP_NAMESPACE")
        );
    }

    #[test]
    fn lint_file_checks_abap_cds_and_tables_per_file() {
        let abap_diags = lint_file("zdemo.abap", "WRITE 'Hello'.\nPERFORM old_sub.\n");
        assert_eq!(abap_diags.len(), 2);
        assert_eq!(abap_diags[0].code, "CLOUD_NO_WRITE");
        assert_eq!(abap_diags[1].code, "CLOUD_NO_SUBROUTINES");

        // DDLS referencing an unseen view should still lint cleanly if in Z* namespace
        let cds_ok = lint_file(
            "zc_travel.ddls.asddls",
            "define view entity ZC_Travel as select from ZI_External { key travel_id }",
        );
        assert!(cds_ok.is_empty(), "unexpected CDS diags: {cds_ok:?}");

        let cds_bad_ns = lint_file(
            "i_bad.ddls.asddls",
            "define view entity I_BadView as select from /dmo/travel { key travel_id }",
        );
        assert!(cds_bad_ns.iter().any(|d| d.code == "CLOUD_SAP_NAMESPACE"));

        let tbl_bad_ns = lint_file(
            "sflight.tabl.abap",
            "define table sflight { key carrid : abap.char(3); }",
        );
        assert!(tbl_bad_ns.iter().any(|d| d.code == "CLOUD_SAP_NAMESPACE"));
    }

    #[test]
    fn apply_quick_fixes_handles_crlf_unicode_and_code_filtering() {
        let src = "\" Grüß Gott\r\nWRITE 'Hallo'.\r\nMOVE lv_a TO lv_b.\r\n";
        let diags = lint_file("zfix.abap", src);
        assert!(diags.iter().any(|d| d.code == "CLOUD_NO_WRITE"));
        assert!(diags.iter().any(|d| d.code == "CLOUD_OBSOLETE_MOVE"));

        // Filtered fix: only CLOUD_NO_WRITE
        let (partial, applied_partial) =
            apply_quick_fixes(src, &diags, &["CLOUD_NO_WRITE".to_owned()]);
        assert_eq!(applied_partial.len(), 1);
        assert_eq!(applied_partial[0].code, "CLOUD_NO_WRITE");
        assert!(partial.contains("out->write( 'Hallo' ).\r\n"));
        assert!(partial.contains("MOVE lv_a TO lv_b.\r\n"));

        // Unfiltered fix: applies both and preserves CRLF
        let (fixed, applied_all) = apply_quick_fixes(src, &diags, &[]);
        assert_eq!(applied_all.len(), 2);
        assert_eq!(applied_all[0].code, "CLOUD_NO_WRITE");
        assert_eq!(applied_all[1].code, "CLOUD_OBSOLETE_MOVE");
        assert_eq!(
            fixed,
            "\" Grüß Gott\r\nout->write( 'Hallo' ).\r\nlv_b = lv_a.\r\n"
        );
    }

    #[test]
    fn pretty_printer_is_idempotent_across_abap_and_all_cds_dialects() {
        let samples = [
            (
                "zcl_idemp.clas.abap",
                concat!(
                    "* Column-1 comment\n",
                    "class zcl_idemp definition public final create public.\n",
                    "public section.\n",
                    "interfaces if_oo_adt_classrun.\n",
                    "endclass.\n",
                    "class zcl_idemp implementation.\n",
                    "method if_oo_adt_classrun~main.\n",
                    "data: data type string value 'keep',\n",
                    "      result type i value 1.\n",
                    "if data is not initial.\n",
                    "out->write( |val={ data } res={ result }| ).\n",
                    "else.\n",
                    "clear result.\n",
                    "endif.\n",
                    "endmethod.\n",
                    "endclass.",
                ),
            ),
            (
                "zi_idemp.ddls.asddls",
                "@EndUserText.label: 'Test'\nDEFINE ROOT VIEW ENTITY ZI_IDEMP\nAS SELECT FROM /dmo/travel\n{\nKEY travel_id AS TravelId,\ntotal_price AS TotalPrice\n}",
            ),
            (
                "zi_idemp.bdef.asbdef",
                "MANAGED IMPLEMENTATION IN CLASS zbp_i_idemp UNIQUE;\nSTRICT ( 2 );\nDEFINE BEHAVIOR FOR ZI_IDEMP ALIAS Travel\nPERSISTENT TABLE /dmo/travel\n{\nCREATE;\nUPDATE;\nDELETE;\n}",
            ),
            (
                "zc_idemp.ddlx.asddlxs",
                "@Metadata.layer: #CUSTOMER\nANNOTATE VIEW ZC_IDEMP WITH {\n@UI.lineItem: [{ position: 10 }]\nTravelId;\n}",
            ),
            (
                "zui_idemp.srvd.srvdsrv",
                "DEFINE SERVICE ZUI_IDEMP {\nEXPOSE ZC_IDEMP AS Travel;\n}",
            ),
            (
                "zr_idemp.dcls.asdcls",
                "DEFINE ROLE ZR_IDEMP {\nGRANT SELECT ON ZI_IDEMP WHERE OverallStatus = 'A';\n}",
            ),
        ];

        for (name, input) in samples {
            let once = format_source(name, input);
            let twice = format_source(name, &once);
            assert_eq!(once, twice, "formatter not idempotent for {name}");
        }
    }

    fn line_col_of(src: &str, needle: &str) -> (u32, u32) {
        let idx = src
            .find(needle)
            .unwrap_or_else(|| panic!("needle `{needle}` not found in:\n{src}"));
        let li = abap_cloud_syntax::LineIndex::new(src);
        let pos = li.position(idx as u32);
        (pos.line, pos.column)
    }

    fn nth_line_col_of(src: &str, needle: &str, occurrence_0based: usize) -> (u32, u32) {
        let mut start = 0;
        let mut seen = 0;
        while let Some(rel) = src[start..].find(needle) {
            let abs = start + rel;
            if seen == occurrence_0based {
                let li = abap_cloud_syntax::LineIndex::new(src);
                let pos = li.position(abs as u32);
                return (pos.line, pos.column);
            }
            seen += 1;
            start = abs + needle.len();
        }
        panic!("occurrence {occurrence_0based} of `{needle}` not found");
    }

    #[test]
    fn s2_wt5_find_definition_and_references_locals_params_and_comment_exclusion() {
        let src = concat!(
            "CLASS zcl_nav_local DEFINITION PUBLIC FINAL CREATE PUBLIC.\n",
            "  PUBLIC SECTION.\n",
            "    METHODS compute\n",
            "      IMPORTING iv_input  TYPE i\n",
            "      RETURNING VALUE(rv_total) TYPE i.\n",
            "    METHODS other.\n",
            "ENDCLASS.\n",
            "CLASS zcl_nav_local IMPLEMENTATION.\n",
            "  METHOD compute.\n",
            "    FINAL(lv_val) = iv_input * 2.\n",
            "    DATA(lv_copy) = lv_val + 1.\n",
            "    FIELD-SYMBOLS <fs_num> TYPE i.\n",
            "    ASSIGN lv_copy TO <fs_num>.\n",
            "* lv_val in star comment must be ignored\n",
            "    \" lv_val in quote comment must be ignored\n",
            "    DATA(lv_lit) = 'lv_val in char literal must be ignored'.\n",
            "    DATA(lv_tpl) = |Value is { lv_val } and { <fs_num> }|.\n",
            "    rv_total = lv_val + iv_input.\n",
            "  ENDMETHOD.\n",
            "  METHOD other.\n",
            "    FINAL(lv_val) = 99.\n",
            "    DATA(lv_x) = lv_val.\n",
            "  ENDMETHOD.\n",
            "ENDCLASS.\n",
        );
        let files = vec![SourceFileInput {
            name: "zcl_nav_local.clas.abap".into(),
            content: src.into(),
        }];

        // 1. Inline FINAL(lv_val) definition from usage in `rv_total = lv_val + iv_input.`
        let (use_line, use_col) = line_col_of(src, "rv_total = lv_val");
        let def_lv = find_definition_at(&files, "zcl_nav_local.clas.abap", use_line, use_col + 11)
            .expect("def for lv_val");
        assert_eq!(def_lv.file, "zcl_nav_local.clas.abap");
        assert_eq!(def_lv.symbol, "LV_VAL");
        assert_eq!(def_lv.kind, "variable");
        assert_eq!(def_lv.line, 10);
        assert_eq!(def_lv.column, 11);
        assert_eq!(def_lv.end_column, 17);

        // 2. Parameter `iv_input` resolves to IMPORTING declaration on line 4
        let def_param =
            find_definition_at(&files, "zcl_nav_local.clas.abap", use_line, use_col + 20)
                .expect("def for iv_input");
        assert_eq!(def_param.symbol, "IV_INPUT");
        assert_eq!(def_param.kind, "parameter");
        assert_eq!(def_param.line, 4);
        assert_eq!(def_param.column, 17);

        // 3. Returning VALUE(rv_total) resolves to line 5
        let def_ret = find_definition_at(&files, "zcl_nav_local.clas.abap", use_line, use_col)
            .expect("def for rv_total");
        assert_eq!(def_ret.symbol, "RV_TOTAL");
        assert_eq!(def_ret.kind, "parameter");
        assert_eq!(def_ret.line, 5);
        assert_eq!(def_ret.column, 23);

        // 4. Field-symbol `<fs_num>` inside string template interpolation resolves to line 12
        let (fs_line, fs_col) = line_col_of(src, "{ <fs_num> }");
        let def_fs = find_definition_at(&files, "zcl_nav_local.clas.abap", fs_line, fs_col + 2)
            .expect("def for <fs_num>");
        assert_eq!(def_fs.symbol, "<FS_NUM>");
        assert_eq!(def_fs.kind, "variable");
        assert_eq!(def_fs.line, 12);

        // 5. References for `lv_val` inside `compute` must:
        //    - stay scoped to `compute` (exclude `METHOD other` lines 21-22!)
        //    - exclude star comment (line 14), quote comment (line 15), char literal (line 16)
        //    - INCLUDE template interpolation `{ lv_val }` (line 17)
        //    - mark line 10 as `is_definition = true`
        let refs_lv = find_references_at(&files, "zcl_nav_local.clas.abap", use_line, use_col + 11);
        let ref_lines: Vec<(u32, bool)> =
            refs_lv.iter().map(|r| (r.line, r.is_definition)).collect();
        assert_eq!(
            ref_lines,
            vec![(10, true), (11, false), (17, false), (18, false)],
            "unexpected lv_val refs: {refs_lv:?}"
        );

        // 6. References for parameter `iv_input` include declaration (line 4) + both usages (lines 10, 18)
        let refs_param =
            find_references_at(&files, "zcl_nav_local.clas.abap", use_line, use_col + 20);
        let param_lines: Vec<(u32, bool)> = refs_param
            .iter()
            .map(|r| (r.line, r.is_definition))
            .collect();
        assert_eq!(
            param_lines,
            vec![(4, true), (10, false), (18, false)],
            "unexpected iv_input refs: {refs_param:?}"
        );

        // 7. Clicking inside a comment or string literal returns None / empty
        let (cmt_line, cmt_col) = line_col_of(src, "* lv_val");
        assert!(
            find_definition_at(&files, "zcl_nav_local.clas.abap", cmt_line, cmt_col + 3).is_none()
        );
        assert!(
            find_references_at(&files, "zcl_nav_local.clas.abap", cmt_line, cmt_col + 3).is_empty()
        );
        let (str_line, str_col) = line_col_of(src, "'lv_val");
        assert!(
            find_definition_at(&files, "zcl_nav_local.clas.abap", str_line, str_col + 2).is_none()
        );
    }

    #[test]
    fn s2_wt5_find_definition_and_references_cross_file_class_method_interface_inheritance_and_cds()
    {
        let intf_src = concat!(
            "INTERFACE zif_calc PUBLIC.\n",
            "  CONSTANTS c_factor TYPE i VALUE 10.\n",
            "  METHODS add\n",
            "    IMPORTING iv_a TYPE i\n",
            "    RETURNING VALUE(rv_sum) TYPE i.\n",
            "ENDINTERFACE.\n",
        );
        let base_src = concat!(
            "CLASS zcl_base DEFINITION PUBLIC CREATE PUBLIC.\n",
            "  PUBLIC SECTION.\n",
            "    INTERFACES zif_calc.\n",
            "    ALIASES sum FOR zif_calc~add.\n",
            "    TYPES ty_num TYPE i.\n",
            "    CONSTANTS c_tag TYPE string VALUE 'BASE'.\n",
            "    DATA mv_bias TYPE i VALUE 1.\n",
            "    METHODS scale\n",
            "      IMPORTING iv_n TYPE ty_num\n",
            "      RETURNING VALUE(rv_out) TYPE ty_num.\n",
            "ENDCLASS.\n",
            "CLASS zcl_base IMPLEMENTATION.\n",
            "  METHOD zif_calc~add.\n",
            "    rv_sum = iv_a + mv_bias.\n",
            "  ENDMETHOD.\n",
            "  METHOD scale.\n",
            "    rv_out = iv_n * zif_calc=>c_factor.\n",
            "  ENDMETHOD.\n",
            "ENDCLASS.\n",
        );
        let sub_src = concat!(
            "CLASS zcl_sub DEFINITION PUBLIC FINAL INHERITING FROM zcl_base CREATE PUBLIC.\n",
            "  PUBLIC SECTION.\n",
            "    METHODS run_sub RETURNING VALUE(rv_r) TYPE i.\n",
            "ENDCLASS.\n",
            "CLASS zcl_sub IMPLEMENTATION.\n",
            "  METHOD run_sub.\n",
            "    rv_r = me->scale( mv_bias ).\n",
            "  ENDMETHOD.\n",
            "ENDCLASS.\n",
        );
        let caller_src = concat!(
            "CLASS zcl_caller DEFINITION PUBLIC FINAL CREATE PUBLIC.\n",
            "  PUBLIC SECTION.\n",
            "    INTERFACES if_oo_adt_classrun.\n",
            "ENDCLASS.\n",
            "CLASS zcl_caller IMPLEMENTATION.\n",
            "  METHOD if_oo_adt_classrun~main.\n",
            "    DATA lv_n TYPE zcl_base=>ty_num VALUE 5.\n",
            "    FINAL(lo_sub) = NEW zcl_sub( ).\n",
            "    FINAL(lv_a) = lo_sub->sum( lv_n ).\n",
            "    FINAL(lv_b) = lo_sub->scale( lv_a ).\n",
            "    DATA lo_intf TYPE REF TO zif_calc.\n",
            "    lo_intf = lo_sub.\n",
            "    FINAL(lv_c) = lo_intf->add( 2 ).\n",
            "    out->write( zcl_base=>c_tag ).\n",
            "    SELECT FROM zi_nav_travel FIELDS TravelId INTO TABLE @FINAL(lt_t).\n",
            "    SELECT FROM /dmo/flight FIELDS carrier_id INTO TABLE @FINAL(lt_f).\n",
            "    \" zcl_base and zi_nav_travel in comment must not count\n",
            "    DATA(lv_s) = 'zcl_base zi_nav_travel'.\n",
            "    out->write( lv_b + lv_c ).\n",
            "  ENDMETHOD.\n",
            "ENDCLASS.\n",
        );
        let ddls_src = concat!(
            "@AccessControl.authorizationCheck: #NOT_REQUIRED\n",
            "define root view entity ZI_Nav_Travel\n",
            "  as select from /dmo/travel\n",
            "{\n",
            "  key travel_id as TravelId\n",
            "}\n",
        );
        let bdef_src = concat!(
            "managed implementation in class zbp_i_nav_travel unique;\n",
            "strict ( 2 );\n",
            "define behavior for ZI_Nav_Travel alias NavTravel\n",
            "persistent table /dmo/travel\n",
            "{\n",
            "  create;\n",
            "}\n",
        );

        let files = vec![
            SourceFileInput {
                name: "zif_calc.intf.abap".into(),
                content: intf_src.into(),
            },
            SourceFileInput {
                name: "zcl_base.clas.abap".into(),
                content: base_src.into(),
            },
            SourceFileInput {
                name: "zcl_sub.clas.abap".into(),
                content: sub_src.into(),
            },
            SourceFileInput {
                name: "zcl_caller.clas.abap".into(),
                content: caller_src.into(),
            },
            SourceFileInput {
                name: "zi_nav_travel.ddls.asddls".into(),
                content: ddls_src.into(),
            },
            SourceFileInput {
                name: "zi_nav_travel.bdef.asbdef".into(),
                content: bdef_src.into(),
            },
        ];

        // 1. `lo_sub->sum(` resolves via inheritance + ALIASES to `METHOD zif_calc~add` in `zcl_base.clas.abap`
        let (sum_l, sum_c) = line_col_of(caller_src, "lo_sub->sum");
        let def_sum = find_definition_at(&files, "zcl_caller.clas.abap", sum_l, sum_c + 8)
            .expect("def for lo_sub->sum");
        assert_eq!(def_sum.file, "zcl_base.clas.abap");
        assert_eq!(def_sum.kind, "method");
        assert_eq!(def_sum.symbol, "ZIF_CALC~ADD");
        assert_eq!(def_sum.line, 13);

        // 2. `lo_sub->scale(` resolves via inheritance to `METHOD scale` in `zcl_base.clas.abap`
        let (sc_l, sc_c) = line_col_of(caller_src, "lo_sub->scale");
        let def_scale = find_definition_at(&files, "zcl_caller.clas.abap", sc_l, sc_c + 8)
            .expect("def for lo_sub->scale");
        assert_eq!(def_scale.file, "zcl_base.clas.abap");
        assert_eq!(def_scale.kind, "method");
        assert_eq!(def_scale.symbol, "SCALE");
        assert_eq!(def_scale.line, 16);

        // 3. `lo_intf->add(` on interface ref resolves to `METHODS add` in `zif_calc.intf.abap`
        let (add_l, add_c) = line_col_of(caller_src, "lo_intf->add");
        let def_add = find_definition_at(&files, "zcl_caller.clas.abap", add_l, add_c + 9)
            .expect("def for lo_intf->add");
        assert_eq!(def_add.file, "zif_calc.intf.abap");
        assert_eq!(def_add.kind, "method");
        assert_eq!(def_add.symbol, "ADD");
        assert_eq!(def_add.line, 3);

        // 4. Inherited attribute `mv_bias` in `zcl_sub` resolves to `DATA mv_bias` in `zcl_base.clas.abap`
        let (bias_l, bias_c) = line_col_of(sub_src, "mv_bias");
        let def_bias = find_definition_at(&files, "zcl_sub.clas.abap", bias_l, bias_c)
            .expect("def for mv_bias");
        assert_eq!(def_bias.file, "zcl_base.clas.abap");
        assert_eq!(def_bias.kind, "attribute");
        assert_eq!(def_bias.symbol, "MV_BIAS");
        assert_eq!(def_bias.line, 7);

        // 5. Static constant `zcl_base=>c_tag` & class type `zcl_base=>ty_num`
        let (tag_l, tag_c) = line_col_of(caller_src, "zcl_base=>c_tag");
        let def_tag = find_definition_at(&files, "zcl_caller.clas.abap", tag_l, tag_c + 10)
            .expect("def for c_tag");
        assert_eq!(def_tag.file, "zcl_base.clas.abap");
        assert_eq!(def_tag.kind, "constant");
        assert_eq!(def_tag.line, 6);

        let (ty_l, ty_c) = line_col_of(caller_src, "zcl_base=>ty_num");
        let def_ty = find_definition_at(&files, "zcl_caller.clas.abap", ty_l, ty_c + 10)
            .expect("def for ty_num");
        assert_eq!(def_ty.file, "zcl_base.clas.abap");
        assert_eq!(def_ty.kind, "type");
        assert_eq!(def_ty.line, 5);

        // 6. CDS View Entity `zi_nav_travel` from ABAP SQL AND from `.bdef`
        let (cds_l, cds_c) = line_col_of(caller_src, "zi_nav_travel");
        let def_cds = find_definition_at(&files, "zcl_caller.clas.abap", cds_l, cds_c)
            .expect("def for zi_nav_travel");
        assert_eq!(def_cds.file, "zi_nav_travel.ddls.asddls");
        assert_eq!(def_cds.kind, "cds_view");
        assert_eq!(def_cds.symbol, "ZI_NAV_TRAVEL");
        assert_eq!(def_cds.line, 2);

        let (bdef_cds_l, bdef_cds_c) = line_col_of(bdef_src, "ZI_Nav_Travel");
        let def_cds_from_bdef =
            find_definition_at(&files, "zi_nav_travel.bdef.asbdef", bdef_cds_l, bdef_cds_c)
                .expect("def for ZI_Nav_Travel from bdef");
        assert_eq!(def_cds_from_bdef.file, "zi_nav_travel.ddls.asddls");
        assert_eq!(def_cds_from_bdef.kind, "cds_view");

        // 7. Built-in DDIC table `/dmo/flight`
        let (fl_l, fl_c) = line_col_of(caller_src, "/dmo/flight");
        let def_fl = find_definition_at(&files, "zcl_caller.clas.abap", fl_l, fl_c + 2)
            .expect("def for /dmo/flight");
        assert_eq!(def_fl.kind, "table");
        assert_eq!(def_fl.symbol, "/DMO/FLIGHT");

        // 8. Cross-file Where-Used on `scale`: spans zcl_base (decl + impl), zcl_sub (`me->scale`), zcl_caller (`lo_sub->scale`)
        let scale_refs = find_references_at(&files, "zcl_caller.clas.abap", sc_l, sc_c + 8);
        let scale_files: Vec<(&str, u32, bool)> = scale_refs
            .iter()
            .map(|r| (r.file.as_str(), r.line, r.is_definition))
            .collect();
        assert_eq!(
            scale_files,
            vec![
                ("zcl_base.clas.abap", 8, false),
                ("zcl_base.clas.abap", 16, true),
                ("zcl_caller.clas.abap", 10, false),
                ("zcl_sub.clas.abap", 7, false),
            ],
            "unexpected scale refs: {scale_refs:?}"
        );

        // 9. Cross-file Where-Used on `ZI_Nav_Travel`: spans ABAP SQL, DDLS definition, and BDEF (excluding comment & string!)
        let cds_refs = find_references_at(&files, "zcl_caller.clas.abap", cds_l, cds_c);
        let cds_summary: Vec<(&str, u32, bool)> = cds_refs
            .iter()
            .map(|r| (r.file.as_str(), r.line, r.is_definition))
            .collect();
        assert_eq!(
            cds_summary,
            vec![
                ("zcl_caller.clas.abap", 15, false),
                ("zi_nav_travel.bdef.asbdef", 3, false),
                ("zi_nav_travel.ddls.asddls", 2, true),
            ],
            "unexpected ZI_Nav_Travel refs: {cds_refs:?}"
        );

        // 10. Cross-file Where-Used on `ZCL_BASE`: excludes comment (line 17) & string literal (line 18) in zcl_caller
        let (b_l, b_c) = nth_line_col_of(caller_src, "zcl_base", 0);
        let base_refs = find_references_at(&files, "zcl_caller.clas.abap", b_l, b_c);
        assert!(
            base_refs
                .iter()
                .any(|r| r.file == "zcl_base.clas.abap" && r.line == 1 && r.is_definition)
        );
        assert!(
            base_refs
                .iter()
                .any(|r| r.file == "zcl_sub.clas.abap" && r.line == 1)
        );
        assert!(
            !base_refs
                .iter()
                .any(|r| r.file == "zcl_caller.clas.abap" && (r.line == 17 || r.line == 18)),
            "comments/strings must be excluded: {base_refs:?}"
        );
    }

    #[test]
    fn s2_wt2_gatekeeper_detects_all_classic_r3_statements_without_lowering_duplicates() {
        let src = concat!(
            "CALL FUNCTION 'BAPI_USER_GET_DETAIL'.\n",
            "SUBMIT zclassic_prog WITH p_x = 1 AND RETURN.\n",
            "LEAVE TO TRANSACTION 'SE38'.\n",
            "LEAVE PROGRAM.\n",
            "LEAVE LIST-PROCESSING.\n",
            "OPEN DATASET lv_file FOR OUTPUT.\n",
            "READ DATASET lv_file INTO lv_line.\n",
            "TRANSFER lv_line TO lv_file.\n",
            "CLOSE DATASET lv_file.\n",
            "DELETE DATASET lv_file.\n",
            "EXPORT lv_a = lv_a TO MEMORY ID 'ZID'.\n",
            "EXPORT lv_a TO DATABASE indx(za) ID 'ZID'.\n",
            "EXPORT lv_a TO SHARED BUFFER indx(za) ID 'ZID'.\n",
            "IMPORT lv_a = lv_a FROM MEMORY ID 'ZID'.\n",
            "IMPORT lv_a FROM DATABASE indx(za) ID 'ZID'.\n",
            "IMPORT lv_a FROM SHARED BUFFER indx(za) ID 'ZID'.\n",
            "FIELD-GROUPS header.\n",
            "EXTRACT header.\n",
            "ON CHANGE OF lv_a.\n",
            "ENDON.\n",
            "RANGES lr_id FOR lv_id.\n",
            "SEARCH lv_str FOR 'abc'.\n",
            "OVERLAY lv_dst WITH lv_src.\n",
            "GENERATE SUBROUTINE POOL lt_src NAME lv_prog.\n",
            "INSERT REPORT lv_prog FROM lt_src.\n",
            "READ REPORT lv_prog INTO lt_src.\n",
            "SYSTEM-CALL OBJMGR CLONE lv_a TO lv_b.\n",
        );

        let ws = lower_workspace(&[SourceFileInput {
            name: "zclassic.abap".into(),
            content: src.into(),
        }]);
        let codes: Vec<&str> = ws.diagnostics.iter().map(|d| d.code.as_str()).collect();
        assert!(
            !codes.contains(&"HIR_LOWER_ERROR") && !codes.contains(&"SYNTAX_ERROR"),
            "Gatekeeper-flagged statements must skip silently in lower.rs: {codes:?}"
        );
        assert_eq!(
            codes
                .iter()
                .filter(|&&c| c == "CLOUD_NO_CALL_FUNCTION")
                .count(),
            1
        );
        assert_eq!(
            codes
                .iter()
                .filter(|&&c| c == "CLOUD_NO_CLASSIC_CONTROL")
                .count(),
            4
        );
        assert_eq!(
            codes
                .iter()
                .filter(|&&c| c == "CLOUD_NO_DATASET_IO")
                .count(),
            5
        );
        assert_eq!(
            codes
                .iter()
                .filter(|&&c| c == "CLOUD_NO_ABAP_MEMORY")
                .count(),
            6
        );
        assert_eq!(
            codes
                .iter()
                .filter(|&&c| c == "CLOUD_NO_FIELD_GROUPS")
                .count(),
            2
        );
        assert_eq!(
            codes
                .iter()
                .filter(|&&c| c == "CLOUD_OBSOLETE_ON_CHANGE")
                .count(),
            1
        );
        assert_eq!(
            codes
                .iter()
                .filter(|&&c| c == "CLOUD_OBSOLETE_RANGES")
                .count(),
            1
        );
        assert_eq!(
            codes
                .iter()
                .filter(|&&c| c == "CLOUD_OBSOLETE_SEARCH")
                .count(),
            1
        );
        assert_eq!(
            codes
                .iter()
                .filter(|&&c| c == "CLOUD_OBSOLETE_OVERLAY")
                .count(),
            1
        );
        assert_eq!(
            codes
                .iter()
                .filter(|&&c| c == "CLOUD_NO_DYNAMIC_GEN")
                .count(),
            4
        );
    }

    #[test]
    fn s2_wt2_gatekeeper_allows_call_method_call_transformation_and_keyword_named_variables() {
        let src = r#"
CLASS zcl_safe DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS helper.
    METHODS run.
ENDCLASS.
CLASS zcl_safe IMPLEMENTATION.
  METHOD helper.
  ENDMETHOD.
  METHOD run.
    DATA leave TYPE string.
    DATA submit TYPE i.
    DATA transfer TYPE i.
    DATA export TYPE i.
    DATA import TYPE i.
    DATA extract TYPE i.
    DATA ranges TYPE i.
    DATA search TYPE string.
    DATA overlay TYPE string.
    leave = 'stay'.
    submit = 10.
    submit += 5.
    transfer = 1.
    export = 2.
    import = 3.
    extract = 4.
    ranges = 5.
    search = 'ok'.
    overlay = 'ok'.
    CALL METHOD me->helper.
    DATA lv_xml TYPE string.
    CALL TRANSFORMATION id SOURCE val = leave RESULT XML lv_xml.
  ENDMETHOD.
ENDCLASS.
"#;
        let ws = lower_workspace(&[SourceFileInput {
            name: "zcl_safe.clas.abap".into(),
            content: src.into(),
        }]);
        assert!(
            !ws.has_errors(),
            "Valid ABAP Cloud code should not be flagged by Gatekeeper: {:?}",
            ws.diagnostics
        );
    }

    #[test]
    fn s2_wt2_ranges_and_search_quick_fixes_roundtrip_with_crlf_and_unicode() {
        let src = concat!(
            "\" Grüß Gott 🚀\r\n",
            "DATA lv_str TYPE string VALUE 'hello abc world'.\r\n",
            "RANGES lr_id FOR i.\r\n",
            "SEARCH lv_str FOR 'abc'.\r\n",
        );
        let diags = lint_file("zfix_rs.abap", src);
        let ranges_d = diags
            .iter()
            .find(|d| d.code == "CLOUD_OBSOLETE_RANGES")
            .expect("CLOUD_OBSOLETE_RANGES");
        assert_eq!(
            ranges_d.quick_fix.as_ref().unwrap().replacement,
            "DATA lr_id TYPE RANGE OF i."
        );
        let search_d = diags
            .iter()
            .find(|d| d.code == "CLOUD_OBSOLETE_SEARCH")
            .expect("CLOUD_OBSOLETE_SEARCH");
        assert_eq!(
            search_d.quick_fix.as_ref().unwrap().replacement,
            "FIND 'abc' IN lv_str."
        );

        let (fixed, applied) = apply_quick_fixes(src, &diags, &[]);
        assert_eq!(applied.len(), 2);
        assert_eq!(
            fixed,
            concat!(
                "\" Grüß Gott 🚀\r\n",
                "DATA lv_str TYPE string VALUE 'hello abc world'.\r\n",
                "DATA lr_id TYPE RANGE OF i.\r\n",
                "FIND 'abc' IN lv_str.\r\n",
            )
        );
        let recheck = lower_workspace(&[SourceFileInput {
            name: "zfix_rs.abap".into(),
            content: fixed,
        }]);
        assert!(
            !recheck.has_errors(),
            "Fixed RANGES/SEARCH code should lower cleanly: {:?}",
            recheck.diagnostics
        );
    }

    #[test]
    fn s2_wt2_rap_handler_and_saver_reject_commit_and_rollback_work() {
        // 1. Single-file handler + saver + non-RAP class
        let single = r#"
CLASS lhc_travel DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS validate_price FOR VALIDATE ON SAVE
      IMPORTING keys FOR travel~validate_price.
ENDCLASS.
CLASS lhc_travel IMPLEMENTATION.
  METHOD validate_price.
    COMMIT WORK.
  ENDMETHOD.
ENDCLASS.

CLASS lsc_travel DEFINITION INHERITING FROM cl_abap_behavior_saver.
  PROTECTED SECTION.
    METHODS save_modified REDEFINITION.
ENDCLASS.
CLASS lsc_travel IMPLEMENTATION.
  METHOD save_modified.
    ROLLBACK WORK.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_handler_by_method DEFINITION.
  PRIVATE SECTION.
    METHODS det_status FOR DETERMINE ON MODIFY
      IMPORTING keys FOR travel~det_status.
ENDCLASS.
CLASS lcl_handler_by_method IMPLEMENTATION.
  METHOD det_status.
    COMMIT WORK.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_normal DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS run.
ENDCLASS.
CLASS zcl_normal IMPLEMENTATION.
  METHOD run.
    COMMIT WORK.
    ROLLBACK WORK.
  ENDMETHOD.
ENDCLASS.
"#;
        let ws = lower_workspace(&[SourceFileInput {
            name: "zbp_travel.clas.locals_imp.abap".into(),
            content: single.into(),
        }]);
        let rap_diags: Vec<&CloudDiagnostic> = ws
            .diagnostics
            .iter()
            .filter(|d| d.code == "CLOUD_RAP_NO_COMMIT_WORK")
            .collect();
        assert_eq!(
            rap_diags.len(),
            3,
            "expected exactly 3 CLOUD_RAP_NO_COMMIT_WORK diagnostics (no duplicates, normal class allowed): {rap_diags:?}"
        );
        assert!(rap_diags.iter().all(|d| d.severity == Severity::Error));

        // 2. Multi-file split (DEFINITION in locals_def, IMPLEMENTATION in locals_imp)
        let def_file = r#"
CLASS lhc_booking DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS check_dates FOR VALIDATE ON SAVE
      IMPORTING keys FOR booking~check_dates.
ENDCLASS.
"#;
        let imp_file = r#"
CLASS lhc_booking IMPLEMENTATION.
  METHOD check_dates.
    IF 1 = 1.
      COMMIT WORK.
    ENDIF.
  ENDMETHOD.
ENDCLASS.
"#;
        let multi_ws = lower_workspace(&[
            SourceFileInput {
                name: "zbp_booking.clas.locals_def.abap".into(),
                content: def_file.into(),
            },
            SourceFileInput {
                name: "zbp_booking.clas.locals_imp.abap".into(),
                content: imp_file.into(),
            },
        ]);
        let multi_rap: Vec<&CloudDiagnostic> = multi_ws
            .diagnostics
            .iter()
            .filter(|d| d.code == "CLOUD_RAP_NO_COMMIT_WORK")
            .collect();
        assert_eq!(
            multi_rap.len(),
            1,
            "expected cross-file CLOUD_RAP_NO_COMMIT_WORK: {multi_rap:?}"
        );
        assert_eq!(multi_rap[0].loc.file, "zbp_booking.clas.locals_imp.abap");
    }

    #[test]
    fn s2_wt2_oo_missing_redefinition_quick_fix_standalone_and_chained_crlf() {
        let src = concat!(
            "\" ÄÖÜ — café 🚀\r\n",
            "CLASS lcl_base DEFINITION.\r\n",
            "  PUBLIC SECTION.\r\n",
            "    METHODS alpha.\r\n",
            "    METHODS beta.\r\n",
            "    METHODS gamma.\r\n",
            "ENDCLASS.\r\n",
            "CLASS lcl_base IMPLEMENTATION.\r\n",
            "  METHOD alpha.\r\n",
            "  ENDMETHOD.\r\n",
            "  METHOD beta.\r\n",
            "  ENDMETHOD.\r\n",
            "  METHOD gamma.\r\n",
            "  ENDMETHOD.\r\n",
            "ENDCLASS.\r\n",
            "CLASS lcl_sub DEFINITION INHERITING FROM lcl_base.\r\n",
            "  PUBLIC SECTION.\r\n",
            "    METHODS alpha.\r\n",
            "    METHODS:\r\n",
            "      beta,\r\n",
            "      gamma.\r\n",
            "ENDCLASS.\r\n",
            "CLASS lcl_sub IMPLEMENTATION.\r\n",
            "  METHOD alpha.\r\n",
            "  ENDMETHOD.\r\n",
            "  METHOD beta.\r\n",
            "  ENDMETHOD.\r\n",
            "  METHOD gamma.\r\n",
            "  ENDMETHOD.\r\n",
            "ENDCLASS.\r\n",
        );
        let ws = lower_workspace(&[SourceFileInput {
            name: "zcl_redef.clas.abap".into(),
            content: src.into(),
        }]);
        let redef_diags: Vec<&CloudDiagnostic> = ws
            .diagnostics
            .iter()
            .filter(|d| d.code == "OO_MISSING_REDEFINITION")
            .collect();
        assert_eq!(redef_diags.len(), 3, "diags: {:?}", ws.diagnostics);
        assert!(
            redef_diags.iter().all(|d| d.quick_fix.is_some()),
            "every OO_MISSING_REDEFINITION should have a QuickFix: {redef_diags:?}"
        );

        let (fixed, applied) = apply_quick_fixes(src, &ws.diagnostics, &[]);
        assert_eq!(applied.len(), 3);
        assert!(fixed.contains("METHODS alpha REDEFINITION.\r\n"));
        assert!(fixed.contains("beta REDEFINITION,\r\n"));
        assert!(fixed.contains("gamma REDEFINITION.\r\n"));

        let recheck = lower_workspace(&[SourceFileInput {
            name: "zcl_redef.clas.abap".into(),
            content: fixed,
        }]);
        assert!(
            !recheck.has_errors(),
            "Fixed REDEFINITION class should lower cleanly: {:?}",
            recheck.diagnostics
        );
    }

    #[test]
    fn s2_wt2_semantic_final_write_quick_fix_crlf_unicode_and_multi_write() {
        let src = concat!(
            "\" Grüß Gott 🚀\r\n",
            "FINAL(lv_x) = 10.\r\n",
            "SPLIT 'a,b' AT ',' INTO FINAL(lv_a) FINAL(lv_b).\r\n",
            "lv_x = 20.\r\n",
            "lv_x = 30.\r\n",
            "lv_b = 'z'.\r\n",
        );
        let ws = lower_workspace(&[SourceFileInput {
            name: "zfinal.abap".into(),
            content: src.into(),
        }]);
        let final_diags: Vec<&CloudDiagnostic> = ws
            .diagnostics
            .iter()
            .filter(|d| d.code == "SEMANTIC_FINAL_WRITE")
            .collect();
        assert_eq!(final_diags.len(), 3, "diags: {:?}", ws.diagnostics);
        assert!(final_diags.iter().all(|d| d.quick_fix.is_some()));

        let (fixed, applied) = apply_quick_fixes(src, &ws.diagnostics, &[]);
        // Two writes to lv_x share one declaration edit; lv_b gets its own edit -> 2 applied edits
        assert_eq!(applied.len(), 2, "applied: {applied:?}");
        assert_eq!(
            fixed,
            concat!(
                "\" Grüß Gott 🚀\r\n",
                "DATA(lv_x) = 10.\r\n",
                "SPLIT 'a,b' AT ',' INTO FINAL(lv_a) DATA(lv_b).\r\n",
                "lv_x = 20.\r\n",
                "lv_x = 30.\r\n",
                "lv_b = 'z'.\r\n",
            )
        );

        let recheck = lower_workspace(&[SourceFileInput {
            name: "zfinal.abap".into(),
            content: fixed,
        }]);
        assert!(
            !recheck.has_errors(),
            "Fixed FINAL->DATA code should lower cleanly: {:?}",
            recheck.diagnostics
        );
    }

    #[test]
    fn s2_wt2_semantic_final_write_on_importing_param_has_no_quick_fix() {
        let src = r#"
CLASS zcl_imp DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS bump IMPORTING iv_n TYPE i.
ENDCLASS.
CLASS zcl_imp IMPLEMENTATION.
  METHOD bump.
    iv_n = 99.
  ENDMETHOD.
ENDCLASS.
"#;
        let ws = lower_workspace(&[SourceFileInput {
            name: "zcl_imp.clas.abap".into(),
            content: src.into(),
        }]);
        let diag = ws
            .diagnostics
            .iter()
            .find(|d| d.code == "SEMANTIC_FINAL_WRITE")
            .expect("SEMANTIC_FINAL_WRITE on IMPORTING param");
        assert!(
            diag.quick_fix.is_none(),
            "IMPORTING parameter write should not get a FINAL->DATA QuickFix"
        );
    }

    #[test]
    fn s3_wt3_signature_help_workspace_class_interface_inherited_and_aliases() {
        let intf_src = r#"INTERFACE zif_fmt PUBLIC.
  METHODS format_msg
    IMPORTING iv_prefix TYPE string
              iv_body   TYPE string
              iv_upper  TYPE abap_bool OPTIONAL
    RETURNING VALUE(rv_out) TYPE string.
ENDINTERFACE.
"#;
        let base_src = r#"CLASS zcl_base DEFINITION PUBLIC CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES zif_fmt.
    ALIASES fmt FOR zif_fmt~format_msg.
    METHODS greet
      IMPORTING iv_name TYPE string
      RETURNING VALUE(rv_msg) TYPE string.
    CLASS-METHODS compute
      IMPORTING iv_a TYPE i
                iv_b TYPE i DEFAULT 10
      RETURNING VALUE(rv_sum) TYPE i.
ENDCLASS.
CLASS zcl_base IMPLEMENTATION.
  METHOD zif_fmt~format_msg.
    rv_out = |{ iv_prefix }: { iv_body }|.
  ENDMETHOD.
  METHOD greet.
    rv_msg = |Hello { iv_name }|.
  ENDMETHOD.
  METHOD compute.
    rv_sum = iv_a + iv_b.
  ENDMETHOD.
ENDCLASS.
"#;
        let sub_src = r#"CLASS zcl_sub DEFINITION PUBLIC INHERITING FROM zcl_base FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS greet REDEFINITION.
    METHODS run.
ENDCLASS.
CLASS zcl_sub IMPLEMENTATION.
  METHOD greet.
    rv_msg = super->greet( iv_name ).
  ENDMETHOD.
  METHOD run.
    FINAL(lo_sub) = NEW zcl_sub( ).
    DATA(lv_a) = lo_sub->greet( 'ABAP' ).
    DATA(lv_b) = lo_sub->fmt( iv_prefix = 'LOG' iv_body = 'ok' ).
    DATA(lv_c) = zcl_sub=>compute( iv_a = 1 iv_b = 2 ).
    DATA(lv_d) = greet( 'Self' ).
  ENDMETHOD.
ENDCLASS.
"#;
        let files = vec![
            SourceFileInput {
                name: "zif_fmt.intf.abap".into(),
                content: intf_src.into(),
            },
            SourceFileInput {
                name: "zcl_base.clas.abap".into(),
                content: base_src.into(),
            },
            SourceFileInput {
                name: "zcl_sub.clas.abap".into(),
                content: sub_src.into(),
            },
        ];

        // 1. Inherited + redefined method on subclass (`lo_sub->greet( 'ABAP' )`)
        // Line 12: `    DATA(lv_a) = lo_sub->greet( 'ABAP' ).`
        let sh_greet = signature_help_at(&files, "zcl_sub.clas.abap", 12, 34)
            .expect("signature help on lo_sub->greet(");
        assert_eq!(sh_greet.callable_name, "greet");
        assert_eq!(
            sh_greet.label,
            "greet( IMPORTING iv_name TYPE string ) -> string"
        );
        assert_eq!(sh_greet.active_parameter, 0);
        assert_eq!(sh_greet.parameters.len(), 2);
        assert_eq!(sh_greet.parameters[0].name, "iv_name");
        assert_eq!(sh_greet.parameters[0].kind, "IMPORTING");
        assert_eq!(sh_greet.parameters[1].kind, "RETURNING");

        // 2. Interface ALIAS method (`lo_sub->fmt( iv_prefix = 'LOG' iv_body = 'ok' )`)
        // Line 13: `    DATA(lv_b) = lo_sub->fmt( iv_prefix = 'LOG' iv_body = 'ok' ).`
        let sh_fmt = signature_help_at(&files, "zcl_sub.clas.abap", 13, 60)
            .expect("signature help on aliased interface method");
        assert_eq!(sh_fmt.callable_name, "fmt");
        assert_eq!(sh_fmt.active_parameter, 1); // iv_body
        assert_eq!(sh_fmt.parameters[1].name, "iv_body");
        assert!(sh_fmt.parameters[2].optional);

        // 3. Inherited static method (`zcl_sub=>compute( iv_a = 1 iv_b = 2 )`)
        // Line 14: `    DATA(lv_c) = zcl_sub=>compute( iv_a = 1 iv_b = 2 ).`
        let sh_static = signature_help_at(&files, "zcl_sub.clas.abap", 14, 52)
            .expect("signature help on inherited static method");
        assert_eq!(sh_static.callable_name, "compute");
        assert_eq!(sh_static.active_parameter, 1); // iv_b
        assert!(sh_static.parameters[1].optional);

        // 4. Bare implicit-me method call (`greet( 'Self' )`)
        // Line 15: `    DATA(lv_d) = greet( 'Self' ).`
        let sh_bare = signature_help_at(&files, "zcl_sub.clas.abap", 15, 26)
            .expect("signature help on bare method call");
        assert_eq!(sh_bare.callable_name, "greet");
        assert_eq!(sh_bare.active_parameter, 0);
    }

    #[test]
    fn s3_wt3_signature_help_named_vs_positional_active_parameter_and_constructor() {
        let src = r#"CLASS lcl_point DEFINITION FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS constructor
      IMPORTING iv_x TYPE i
                iv_y TYPE i
                iv_label TYPE string OPTIONAL.
    METHODS shift
      IMPORTING iv_dx TYPE i
                iv_dy TYPE i
      EXPORTING ev_dist TYPE i.
ENDCLASS.
CLASS lcl_point IMPLEMENTATION.
  METHOD constructor.
  ENDMETHOD.
  METHOD shift.
    ev_dist = iv_dx + iv_dy.
  ENDMETHOD.
ENDCLASS.
CLASS zcl_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS run.
ENDCLASS.
CLASS zcl_demo IMPLEMENTATION.
  METHOD run.
    DATA(lo_p) = NEW lcl_point( iv_y = 20 iv_x = 10 ).
    DATA lv_d TYPE i.
    lo_p->shift( EXPORTING iv_dx = 1 + 2 iv_dy = 3 IMPORTING ev_dist = lv_d ).
    lo_p->shift( 10 20 ).
  ENDMETHOD.
ENDCLASS.
"#;
        let files = vec![SourceFileInput {
            name: "zcl_demo.clas.abap".into(),
            content: src.into(),
        }];

        // Out-of-order named params in `NEW lcl_point( iv_y = 20 iv_x = 10 )`
        // Line 25: `    DATA(lo_p) = NEW lcl_point( iv_y = 20 iv_x = 10 ).`
        let line25 = src.lines().nth(24).unwrap();
        let col_ivy = (line25.find("20").unwrap() + 2) as u32;
        let col_ivx = (line25.find("10").unwrap() + 2) as u32;

        let sh_ctor_y = signature_help_at(&files, "zcl_demo.clas.abap", 25, col_ivy)
            .expect("constructor signature help on iv_y");
        assert_eq!(sh_ctor_y.callable_name, "constructor");
        assert_eq!(sh_ctor_y.active_parameter, 1); // iv_y is param index 1
        assert!(sh_ctor_y.label.starts_with("NEW lcl_point("));

        let sh_ctor_x = signature_help_at(&files, "zcl_demo.clas.abap", 25, col_ivx)
            .expect("constructor signature help on iv_x");
        assert_eq!(sh_ctor_x.active_parameter, 0); // iv_x is param index 0

        // Multi-section call with IMPORTING (call-site) -> EXPORTING (method sig)
        let line27 = src.lines().nth(26).unwrap();
        let col_dx_expr = (line27.find("1 + 2").unwrap() + 5) as u32;
        let col_ev = (line27.find("lv_d").unwrap() + 2) as u32;

        let sh_dx = signature_help_at(&files, "zcl_demo.clas.abap", 27, col_dx_expr)
            .expect("shift sig help on iv_dx = 1 + 2");
        assert_eq!(sh_dx.active_parameter, 0);

        let sh_ev = signature_help_at(&files, "zcl_demo.clas.abap", 27, col_ev)
            .expect("shift sig help on ev_dist");
        assert_eq!(sh_ev.active_parameter, 2);
        assert_eq!(sh_ev.parameters[2].kind, "EXPORTING");

        // Positional arguments: `lo_p->shift( 10 20 ).`
        let line28 = src.lines().nth(27).unwrap();
        let col_pos1 = (line28.find("10").unwrap() + 2) as u32;
        let col_pos2 = (line28.find("20").unwrap() + 2) as u32;
        let sh_p1 = signature_help_at(&files, "zcl_demo.clas.abap", 28, col_pos1)
            .expect("positional arg 0");
        assert_eq!(sh_p1.active_parameter, 0);
        let sh_p2 = signature_help_at(&files, "zcl_demo.clas.abap", 28, col_pos2)
            .expect("positional arg 1");
        assert_eq!(sh_p2.active_parameter, 1);
    }

    #[test]
    fn s3_wt3_signature_help_builtins_and_stdlib() {
        let src = r#"FINAL(lv_r) = round( val = '3.1415' dec = 2 ).
FINAL(lv_s) = substring( val = 'hello' off = 1 len = 3 ).
FINAL(lv_e) = escape( val = '<a>' format = 1 ).
FINAL(lv_n) = lines( VALUE string_table( ) ).
out->write( data = lv_r name = 'Rounded' ).
cl_abap_unit_assert=>assert_equals( act = lv_n exp = 0 ).
FINAL(lo_td) = cl_abap_typedescr=>describe_by_data( lv_r ).
FINAL(lo_rx) = cl_abap_regex=>create_pcre( pattern = '\d+' ignore_case = abap_true ).
"#;
        let files = vec![SourceFileInput {
            name: "scratch.abap".into(),
            content: src.into(),
        }];

        // Built-in `round(`, active param `dec` (index 1)
        let l1 = src.lines().next().unwrap();
        let sh_round = signature_help_at(
            &files,
            "scratch.abap",
            1,
            (l1.find("dec = 2").unwrap() + 7) as u32,
        )
        .expect("round sig help");
        assert_eq!(sh_round.callable_name, "round");
        assert_eq!(sh_round.active_parameter, 1);
        assert!(sh_round.documentation.is_some());

        // Built-in `substring(`, active param `len` (index 2)
        let l2 = src.lines().nth(1).unwrap();
        let sh_sub = signature_help_at(
            &files,
            "scratch.abap",
            2,
            (l2.find("len = 3").unwrap() + 7) as u32,
        )
        .expect("substring sig help");
        assert_eq!(sh_sub.callable_name, "substring");
        assert_eq!(sh_sub.active_parameter, 2);

        // Built-in `escape(`, active param `format` (index 1)
        let l3 = src.lines().nth(2).unwrap();
        let sh_esc = signature_help_at(
            &files,
            "scratch.abap",
            3,
            (l3.find("format = 1").unwrap() + 10) as u32,
        )
        .expect("escape sig help");
        assert_eq!(sh_esc.callable_name, "escape");
        assert_eq!(sh_esc.active_parameter, 1);

        // Built-in `lines(` even with nested non-callable `VALUE string_table( )`
        let l4 = src.lines().nth(3).unwrap();
        let sh_lines = signature_help_at(
            &files,
            "scratch.abap",
            4,
            (l4.find("VALUE").unwrap() + 3) as u32,
        )
        .expect("lines sig help");
        assert_eq!(sh_lines.callable_name, "lines");
        assert_eq!(sh_lines.active_parameter, 0);

        // Stdlib `out->write( data = lv_r name = 'Rounded' )`
        let l5 = src.lines().nth(4).unwrap();
        let sh_out = signature_help_at(
            &files,
            "scratch.abap",
            5,
            (l5.find("'Rounded'").unwrap() + 4) as u32,
        )
        .expect("out->write sig help");
        assert_eq!(sh_out.callable_name, "write");
        assert_eq!(sh_out.active_parameter, 1); // `name`

        // Stdlib `cl_abap_unit_assert=>assert_equals( act = lv_n exp = 0 )`
        let l6 = src.lines().nth(5).unwrap();
        let sh_assert = signature_help_at(
            &files,
            "scratch.abap",
            6,
            (l6.find("exp = 0").unwrap() + 7) as u32,
        )
        .expect("assert_equals sig help");
        assert_eq!(sh_assert.callable_name, "assert_equals");
        assert_eq!(sh_assert.active_parameter, 1); // `exp`

        // Stdlib `cl_abap_typedescr=>describe_by_data(`
        let l7 = src.lines().nth(6).unwrap();
        let sh_td = signature_help_at(
            &files,
            "scratch.abap",
            7,
            (l7.find("lv_r").unwrap() + 2) as u32,
        )
        .expect("describe_by_data sig help");
        assert_eq!(sh_td.callable_name, "describe_by_data");
        assert_eq!(sh_td.active_parameter, 0);

        // Stdlib `cl_abap_regex=>create_pcre(`
        let l8 = src.lines().nth(7).unwrap();
        let sh_rx = signature_help_at(
            &files,
            "scratch.abap",
            8,
            (l8.find("abap_true").unwrap() + 4) as u32,
        )
        .expect("create_pcre sig help");
        assert_eq!(sh_rx.callable_name, "create_pcre");
        assert_eq!(sh_rx.active_parameter, 1); // `ignore_case`
    }

    #[test]
    fn s3_wt1_format_at_control_level_blocks_and_idempotent() {
        let raw = concat!(
            "loop at lt_tab into data(ls).\n",
            "at first.\n",
            "lv_hdr = 'H'.\n",
            "endat.\n",
            "at new carrid.\n",
            "lv_cnt = 0.\n",
            "endat.\n",
            "lv_cnt += 1.\n",
            "at end of carrid.\n",
            "out->write( lv_cnt ).\n",
            "endat.\n",
            "at last.\n",
            "lv_ftr = 'F'.\n",
            "endat.\n",
            "endloop.\n",
        );
        let formatted = format_source("zcl_at.abap", raw);
        let expected = concat!(
            "LOOP AT lt_tab INTO DATA(ls).\n",
            "  AT FIRST.\n",
            "    lv_hdr = 'H'.\n",
            "  ENDAT.\n",
            "  AT NEW carrid.\n",
            "    lv_cnt = 0.\n",
            "  ENDAT.\n",
            "  lv_cnt += 1.\n",
            "  AT END OF carrid.\n",
            "    out->write( lv_cnt ).\n",
            "  ENDAT.\n",
            "  AT LAST.\n",
            "    lv_ftr = 'F'.\n",
            "  ENDAT.\n",
            "ENDLOOP.\n",
        );
        assert_eq!(formatted, expected);
        // Verify strict formatter idempotency
        assert_eq!(format_source("zcl_at.abap", &formatted), formatted);
    }

    #[test]
    fn s3_wt1_dcl_define_aspect_parses_and_lowers_cleanly() {
        let dcl = r#"
define aspect z_user_agency as select from zuser_agency
  with user element uname
{
  agency_id
}
where active = 'X';

@MappingRole: true
define role zi_asp_travel {
  grant select on zi_asp_travel
    where ( AgencyId ) = aspect z_user_agency;
}
"#;
        let ws = lower_workspace(&[SourceFileInput {
            name: "zi_asp_travel.dcls.asdcls".into(),
            content: dcl.into(),
        }]);
        assert!(
            !ws.has_errors(),
            "unexpected diagnostics: {:?}",
            ws.diagnostics
        );
        assert_eq!(ws.dcl_aspects.len(), 1);
        let asp = &ws.dcl_aspects[0];
        assert_eq!(asp.name, "Z_USER_AGENCY");
        assert_eq!(asp.source_entity, "ZUSER_AGENCY");
        assert_eq!(asp.user_element.as_deref(), Some("UNAME"));
        assert_eq!(
            asp.fields,
            vec![("AGENCY_ID".to_string(), "AGENCY_ID".to_string())]
        );
        assert!(asp.where_rule.is_some());

        assert_eq!(ws.dcl_roles.len(), 1);
        assert_eq!(
            ws.dcl_roles[0].rule,
            DclRule::CustomAspect {
                fields: vec!["AGENCYID".into()],
                aspect_name: "Z_USER_AGENCY".into(),
            }
        );
    }

    #[test]
    fn aff_ddic_json_and_structure_lowering_registers_types_messages_and_bindings() {
        let files = vec![
            SourceFileInput {
                name: "zdom_status.doma.json".into(),
                content: r#"{
                    "formatVersion": "1",
                    "header": { "description": "Travel Status Domain" },
                    "format": { "dataType": "CHAR", "length": 1 },
                    "fixedValues": [
                        { "fixedValue": "O", "description": "Open" },
                        { "fixedValue": "A", "description": "Accepted" }
                    ]
                }"#
                .into(),
            },
            SourceFileInput {
                name: "zdt_status.dtel.json".into(),
                content: r#"{
                    "formatVersion": "1",
                    "header": { "description": "Travel Status" },
                    "dataType": { "typeKind": "domain", "typeName": "ZDOM_STATUS" },
                    "fieldLabels": { "short": "Status", "medium": "Travel Status", "long": "Overall Travel Status" }
                }"#
                .into(),
            },
            SourceFileInput {
                name: "zdt_amount.dtel.json".into(),
                content: r#"{
                    "formatVersion": "1",
                    "dataType": { "typeKind": "predefinedAbapType", "dataType": "DEC", "length": 11, "decimals": 2 },
                    "fieldLabels": { "short": "Amt", "long": "Total Amount" }
                }"#
                .into(),
            },
            SourceFileInput {
                name: "zmsg_trv.msag.json".into(),
                content: r#"{
                    "formatVersion": "1",
                    "messages": [
                        { "number": "001", "text": "Travel &1 exceeds limit &2" },
                        { "number": "42", "text": "Status & is invalid" }
                    ]
                }"#
                .into(),
            },
            SourceFileInput {
                name: "zui_trv_o4.srvb.json".into(),
                content: r#"{
                    "formatVersion": "1",
                    "bindingType": "odataV4Ui",
                    "services": [
                        { "serviceDefinition": "ZUI_TRV_SRVD", "version": "0001" }
                    ]
                }"#
                .into(),
            },
            SourceFileInput {
                name: "zst_summary.stru.acds".into(),
                content: r#"
@EndUserText.label : 'Summary Structure'
define structure zst_summary {
  status : zdt_status;
  amount : zdt_amount;
}
"#
                .into(),
            },
            // Unrelated AFF metadata JSON must be cleanly skipped with 0 errors
            SourceFileInput {
                name: "zcl_demo.clas.json".into(),
                content: r#"{ "formatVersion": "1", "header": { "description": "Demo" } }"#.into(),
            },
            SourceFileInput {
                name: "zi_demo.ddls.json".into(),
                content: r#"{ "formatVersion": "1" }"#.into(),
            },
        ];

        let ws = lower_workspace(&files);
        assert!(!ws.has_errors(), "unexpected errors: {:?}", ws.diagnostics);

        assert_eq!(
            ws.global_types.get("ZDOM_STATUS"),
            Some(&abap_cloud_value::AbapType::Char(1))
        );
        assert_eq!(
            ws.global_types.get("ZDT_STATUS"),
            Some(&abap_cloud_value::AbapType::Char(1))
        );
        assert_eq!(
            ws.global_types.get("ZDT_AMOUNT"),
            Some(&abap_cloud_value::AbapType::Packed {
                len: 6,
                decimals: 2
            })
        );
        assert_eq!(ws.domains["ZDOM_STATUS"].fixed_values.len(), 2);
        assert_eq!(
            ws.data_elements["ZDT_STATUS"].long_label.as_deref(),
            Some("Overall Travel Status")
        );
        assert_eq!(
            ws.message_classes
                .get(&("ZMSG_TRV".into(), "001".into()))
                .map(String::as_str),
            Some("Travel &1 exceeds limit &2")
        );
        assert_eq!(
            ws.message_classes
                .get(&("ZMSG_TRV".into(), "042".into()))
                .map(String::as_str),
            Some("Status & is invalid")
        );
        assert_eq!(ws.service_bindings.len(), 1);
        assert_eq!(ws.service_bindings[0].name, "ZUI_TRV_O4");
        assert_eq!(ws.service_bindings[0].service_definition, "ZUI_TRV_SRVD");
        assert_eq!(ws.service_bindings[0].binding_type, "odataV4Ui");

        let abap_cloud_value::AbapType::Struct(st) =
            ws.global_types.get("ZST_SUMMARY").expect("ZST_SUMMARY")
        else {
            panic!("expected struct");
        };
        assert_eq!(st.fields.len(), 2);
        assert_eq!(st.fields[0].ty, abap_cloud_value::AbapType::Char(1));
        assert_eq!(
            st.fields[1].ty,
            abap_cloud_value::AbapType::Packed {
                len: 6,
                decimals: 2
            }
        );
    }

    #[test]
    fn cds_hover_intelligence_covers_annotations_entities_fields_assocs_ddlx_and_bdef() {
        let ddls = r#"@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Hover Travel View'
@Metadata.allowExtensions: true
define root view entity ZI_HOV_TRAVEL
  as select from /dmo/travel
  association [0..*] to /dmo/booking as _Booking on $projection.TravelId = _Booking.travel_id
{
  key travel_id    as TravelId,
      @Semantics.amount.currencyCode: 'CurrencyCode'
      total_price  as TotalPrice,
      currency_code as CurrencyCode,
      _Booking
}
"#;
        let ddlx = r#"@Metadata.layer: #CORE
annotate view ZI_HOV_TRAVEL with {
  @UI.lineItem: [{ position: 10 }]
  TotalPrice;
}
"#;
        let bdef = r#"managed implementation in class zbp_hov_travel unique;
strict ( 2 );
define behavior for ZI_HOV_TRAVEL alias Travel
persistent table /dmo/travel
lock master
etag master lastchangedat
{
  create;
  update;
  action acceptTravel result [1] $self;
  function calcSummary result [1] $self;
  determination setDefaults on modify { create; }
  validation checkDates on save { create; }
  event TravelAccepted;
}
"#;
        let files = vec![
            SourceFileInput {
                name: "zi_hov_travel.ddls.asddls".into(),
                content: ddls.into(),
            },
            SourceFileInput {
                name: "zi_hov_travel.ddlx.asddlx".into(),
                content: ddlx.into(),
            },
            SourceFileInput {
                name: "zi_hov_travel.bdef.asbdef".into(),
                content: bdef.into(),
            },
        ];

        // 1. Annotation hover
        let ann_pos = ddls.find("authorizationCheck").unwrap() as u32;
        let h_ann = hover_at(&files, "zi_hov_travel.ddls.asddls", ann_pos).expect("ann hover");
        assert_eq!(h_ann.category, "annotation");
        assert!(
            h_ann
                .signature
                .contains("@AccessControl.authorizationCheck")
        );
        assert!(h_ann.documentation.unwrap().contains("#NOT_REQUIRED"));

        // 2. CDS view entity & /dmo/travel table hover
        let view_pos = ddls.find("ZI_HOV_TRAVEL").unwrap() as u32 + 2;
        let h_view = hover_at(&files, "zi_hov_travel.ddls.asddls", view_pos).expect("view hover");
        assert!(h_view.category.contains("view entity"));
        assert!(
            h_view
                .documentation
                .as_deref()
                .unwrap()
                .contains("Hover Travel View")
        );
        assert!(h_view.fields.iter().any(|(n, _)| n == "TotalPrice"));

        let dmo_pos = ddls.find("/dmo/travel").unwrap() as u32 + 3;
        let h_dmo = hover_at(&files, "zi_hov_travel.ddls.asddls", dmo_pos).expect("dmo hover");
        assert_eq!(h_dmo.category, "DDIC table");
        assert!(h_dmo.fields.iter().any(|(n, _)| n == "travel_id"));

        // 3. Association hover
        let assoc_pos = ddls.rfind("_Booking").unwrap() as u32 + 2;
        let h_assoc =
            hover_at(&files, "zi_hov_travel.ddls.asddls", assoc_pos).expect("assoc hover");
        assert_eq!(h_assoc.category, "CDS association");
        assert!(h_assoc.signature.contains("[0..*]"));
        assert!(h_assoc.signature.contains("/DMO/BOOKING"));

        // 4. Field hover in DDLS & DDLX
        let fld_pos = ddls.find("TotalPrice").unwrap() as u32 + 2;
        let h_fld = hover_at(&files, "zi_hov_travel.ddls.asddls", fld_pos).expect("field hover");
        assert_eq!(h_fld.category, "CDS element");
        assert!(h_fld.signature.contains("TotalPrice"));

        let ddlx_pos = ddlx.find("TotalPrice").unwrap() as u32 + 2;
        let h_ddlx = hover_at(&files, "zi_hov_travel.ddlx.asddlx", ddlx_pos).expect("ddlx hover");
        assert_eq!(h_ddlx.category, "CDS element");
        assert!(
            h_ddlx
                .documentation
                .unwrap()
                .contains("@UI.lineItem.position: 10")
        );

        // 5. BDEF entity / action / function / determination / validation / event hover
        let act_pos = bdef.find("acceptTravel").unwrap() as u32 + 2;
        let h_act = hover_at(&files, "zi_hov_travel.bdef.asbdef", act_pos).expect("action hover");
        assert_eq!(h_act.category, "RAP action");
        assert!(h_act.signature.contains("result [1] $self"));

        let fn_pos = bdef.find("calcSummary").unwrap() as u32 + 2;
        let h_fn = hover_at(&files, "zi_hov_travel.bdef.asbdef", fn_pos).expect("fn hover");
        assert_eq!(h_fn.category, "RAP function");

        let det_pos = bdef.find("setDefaults").unwrap() as u32 + 2;
        let h_det = hover_at(&files, "zi_hov_travel.bdef.asbdef", det_pos).expect("det hover");
        assert_eq!(h_det.category, "RAP determination");
        assert!(h_det.signature.contains("on modify"));

        let val_pos = bdef.find("checkDates").unwrap() as u32 + 2;
        let h_val = hover_at(&files, "zi_hov_travel.bdef.asbdef", val_pos).expect("val hover");
        assert_eq!(h_val.category, "RAP validation");

        let ev_pos = bdef.find("TravelAccepted").unwrap() as u32 + 2;
        let h_ev = hover_at(&files, "zi_hov_travel.bdef.asbdef", ev_pos).expect("event hover");
        assert_eq!(h_ev.category, "RAP business event");
    }

    #[test]
    fn gatekeeper_quick_fixes_for_move_corresponding_compute_and_overlay() {
        let src = "\
MOVE-CORRESPONDING ls_src TO ls_dst.
COMPUTE lv_sum = lv_a + lv_b.
OVERLAY lv_text WITH lv_mask.
OVERLAY lv_text WITH lv_mask ONLY 'AB'.
";
        let diags = lint_file("demo.abap", src);
        let mc = diags
            .iter()
            .find(|d| d.code == "CLOUD_OBSOLETE_MOVE_CORRESPONDING")
            .expect("MOVE-CORRESPONDING diag");
        assert_eq!(
            mc.quick_fix.as_ref().unwrap().replacement,
            "ls_dst = CORRESPONDING #( BASE ( ls_dst ) ls_src )."
        );
        let comp = diags
            .iter()
            .find(|d| d.code == "CLOUD_OBSOLETE_COMPUTE")
            .expect("COMPUTE diag");
        assert_eq!(
            comp.quick_fix.as_ref().unwrap().replacement,
            "lv_sum = lv_a + lv_b."
        );
        let overlays: Vec<&CloudDiagnostic> = diags
            .iter()
            .filter(|d| d.code == "CLOUD_OBSOLETE_OVERLAY")
            .collect();
        assert_eq!(overlays.len(), 2);
        assert_eq!(
            overlays[0].quick_fix.as_ref().unwrap().replacement,
            "lv_text = replace( val = lv_text sub = ' ' with = lv_mask occ = 0 )."
        );
        assert_eq!(
            overlays[1].quick_fix.as_ref().unwrap().replacement,
            "lv_text = translate( val = lv_text from = 'AB' to = lv_mask )."
        );

        let (patched, applied) = apply_quick_fixes(src, &diags, &[]);
        assert_eq!(applied.len(), 4);
        let after = lint_file("demo.abap", &patched);
        assert!(
            after.is_empty(),
            "expected 0 diagnostics after fixes: {after:?}"
        );
    }
}
