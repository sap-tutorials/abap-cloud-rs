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

pub use ddlx_lower::{
    EntityUiMetadata, LargeObjectDef, UiActionAnnotation, UiFacetDef, UiFieldAnnotation,
    UiHeaderInfo, ValueHelpDef,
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
    CompletionItem, CompletionResponse, DocumentSymbol, HighlightKind, HighlightSpan, HoverInfo,
    complete_at, document_symbols, highlight_source, hover_at,
};
pub use lower::{
    MAX_WORKSPACE_FILES, MAX_WORKSPACE_SOURCE_BYTES, SCRATCHPAD_CLASS_NAME, detect_cds_dialect,
    detect_cds_dialect_with_content, lint_file, lower_workspace, lower_workspace_with_tables,
};
pub use model::*;
pub use rap_ir::*;
pub use sql_ir::*;
pub use srvd_dcl_lower::{
    DclCompareOp, DclRoleDef, DclRule, DclValue, ServiceDefinition, ServiceExposure,
};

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
}
