//! ABAP Cloud Bytecode Compiler, Deterministic Fuel-Capped VM, and Unit Runner (`abap-cloud-vm`).

pub mod bytecode;
pub mod compiler;
pub mod console;
pub mod debug;
pub mod dmo_seed;
pub mod http_client;
pub mod http_runtime;
pub mod odata_runtime;
pub mod rap_exec;
pub mod script;
pub mod sql_compiler;
pub mod sql_exec;
pub mod stdlib;
pub mod stdlib_classes;
mod stdlib_cloud;
pub mod vm;
mod xco;

use abap_cloud_hir::{SourceFileInput, lower_workspace};

pub use bytecode::{
    Chunk, CompiledClass, CompiledMethod, CompiledProgram, Op, disassemble_program,
};
pub use compiler::compile_workspace;
pub use console::{ConsoleEntry, MAX_CONSOLE_ENTRIES, MAX_CONSOLE_TEXT_BYTES, MemoryConsole};
pub use debug::{DebugSessionTrace, DebugStepSnapshot, DebugValueView, RapBufferEntitySnapshot};
pub use dmo_seed::{DbTableStore, InMemoryDb};
pub use http_client::{
    OutboundHttpRequest, OutboundHttpResponse, OutboundHttpTransport, outbound_cache_key,
};
pub use http_runtime::{HttpInvokeResult, HttpRequestData, HttpResponseData};
pub use odata_runtime::{ODataServiceInfo, ServiceActionInfo, ServiceEntityInfo, ServiceFieldInfo};
pub use rap_exec::{InstanceFeatureFlags, RapRaisedEvent};
pub use script::{JsonKeyMode, RuntimeContext, ScriptInvokeResult, TableDelta, TableSnapshot};
pub use sql_compiler::{
    CompiledSql, MethodTableAccess, SqlDialect, SqlParam, analyze_method_table_access,
    compile_cds_view_to_sql, compile_create_table_ddl, compile_dml_delta_to_sql,
    compile_query_plan_to_sql, compile_query_plan_with_string_params, expand_cds_views_as_ctes,
    quote_ident,
};
pub use stdlib::SyState;
pub use vm::{
    DataPreviewResult, ExecutionResult, HARD_MAX_FUEL, HARD_MAX_HEAP_OBJECTS,
    HARD_MAX_PREVIEW_ROWS, HARD_MAX_TRACE_STEPS, MAX_DB_TABLE_ROWS, RuntimeError, StackFrameInfo,
    UnitMethodResult, Vm, VmConfig,
};

/// Convenience helper: parse + Gatekeeper check + HIR lower + bytecode compile + execute.
#[must_use]
pub fn run_sources(
    files: &[SourceFileInput],
    config: VmConfig,
    run_unit_tests: bool,
) -> (abap_cloud_hir::HirWorkspace, Option<ExecutionResult>) {
    let ws = lower_workspace(files);
    if ws.has_errors() {
        return (ws, None);
    }
    let prog = compile_workspace(&ws);
    let mut vm = Vm::new(&prog, config);
    let res = vm.execute(run_unit_tests);
    (ws, Some(res))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_ok(abap: &str) -> ExecutionResult {
        let (ws, res) = run_sources(
            &[SourceFileInput {
                name: "demo.abap".into(),
                content: abap.into(),
            }],
            VmConfig::default(),
            false,
        );
        assert!(
            !ws.has_errors(),
            "unexpected compile/cloud errors: {:?}",
            ws.diagnostics
        );
        let exec = res.expect("expected execution result");
        assert!(
            exec.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            exec.runtime_error
        );
        exec
    }

    #[test]
    fn g01_scratchpad_three_liner_and_templates() {
        let res = eval_ok(
            r#"
FINAL(lv_answer) = 40 + 2.
FINAL(lv_padded) = |Code:{ lv_answer WIDTH = 5 ALIGN = RIGHT PAD = '0' }|.
out->write( |Hello ABAP Cloud! { lv_padded }| ).
"#,
        );
        assert_eq!(res.console.plain_text(), "Hello ABAP Cloud! Code:00042");
    }

    #[test]
    fn g01b_template_date_time_xsd_timestamp_country_and_number_options() {
        let res = eval_ok(
            r#"
FINAL(lv_departure)   = D`20271231`.
FINAL(lv_boarding)    = T`1253`.
FINAL(lv_morning)     = T`080509`.
FINAL(lv_fare)        = P`1849.50`.
DATA lv_active        TYPE b VALUE true.
DATA lv_inactive      TYPE xsdboolean VALUE abap_false.
FINAL(lv_is_longhaul) = lv_active AND lv_fare >= P`500.00`.
FINAL(lv_ts)          = utclong_current( ).
FINAL(lv_bytes)       = cl_abap_conv_codepage=>create_out( )->convert( `Hi` ).

" Default (predefined RAW) formats remain locale-independent
out->write( |Raw={ lv_departure }/{ lv_boarding }/{ lv_is_longhaul }/{ lv_inactive }| ).

" DATE formatting options
out->write( |Date={ lv_departure DATE = RAW }\|{ lv_departure DATE = ISO }\|{ lv_departure DATE = USER }\|{ lv_departure DATE = ENVIRONMENT }| ).

" TIME formatting options
out->write( |Time={ lv_boarding TIME = RAW }\|{ lv_boarding TIME = ISO }\|{ lv_boarding TIME = USER }\|{ lv_boarding TIME = ENVIRONMENT }| ).

" XSD = YES / NO (Boolean, Date, Time, XString + CASE interaction)
out->write( |Xsd={ lv_is_longhaul XSD = YES }\|{ lv_inactive XSD = YES }\|{ lv_is_longhaul XSD = NO }\|{ lv_is_longhaul XSD = YES CASE = UPPER }| ).
out->write( |XsdDT={ lv_departure XSD = YES }\|{ lv_boarding XSD = YES }\|{ lv_bytes XSD = YES CASE = LOWER }| ).

" COUNTRY overrides for Date, Time, Number
out->write( |CtyDE={ lv_departure COUNTRY = 'DE ' }\|{ lv_boarding COUNTRY = 'DE' }\|{ lv_fare COUNTRY = 'DE' }| ).
out->write( |CtyUS={ lv_departure COUNTRY = 'US' }\|{ lv_boarding COUNTRY = 'US' }\|{ lv_morning COUNTRY = 'US' }\|{ lv_fare NUMBER = USER }| ).
out->write( |CtyJP={ lv_departure COUNTRY = 'JP' }\|{ lv_departure COUNTRY = 'GB' }| ).

" TIMESTAMP formatting options
out->write( |Ts={ lv_ts TIMESTAMP = SPACE }\|{ lv_ts TIMESTAMP = ISO }\|{ lv_ts TIMESTAMP = USER }| ).
out->write( |TsCty={ lv_ts TIMESTAMP = ENVIRONMENT COUNTRY = 'DE' }\|{ lv_ts COUNTRY = 'US' }| ).
"#,
        );
        let text = res.console.plain_text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "Raw=20271231/125300/X/");
        assert_eq!(lines[1], "Date=20271231|2027-12-31|12/31/2027|12/31/2027");
        assert_eq!(lines[2], "Time=125300|12:53:00|12:53:00|12:53:00");
        assert_eq!(lines[3], "Xsd=true|false|X|TRUE");
        assert_eq!(lines[4], "XsdDT=2027-12-31|12:53:00|SGk=");
        assert_eq!(lines[5], "CtyDE=31.12.2027|12:53:00|1.849,50");
        assert_eq!(
            lines[6],
            "CtyUS=12/31/2027|12:53:00 PM|08:05:09 AM|1,849.50"
        );
        assert_eq!(lines[7], "CtyJP=2027/12/31|31/12/2027");
        assert_eq!(
            lines[8],
            "Ts=2026-12-27 12:00:00.0000000|2026-12-27T12:00:00,0000000|12/27/2026 12:00:00.0000000"
        );
        assert_eq!(
            lines[9],
            "TsCty=27.12.2026 12:00:00,0000000|12/27/2026 12:00:00.0000000 PM"
        );
    }

    #[test]
    fn g01c_template_user_format_respects_sy_langu_from_runtime_context() {
        let ws = lower_workspace(&[SourceFileInput {
            name: "langu.abap".into(),
            content: r#"
FINAL(lv_d) = D`20271231`.
FINAL(lv_p) = P`12345.67`.
out->write( |{ lv_d DATE = USER }\|{ lv_p NUMBER = USER }\|{ lv_d COUNTRY = '' }| ).
"#
            .into(),
        }]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);
        let ctx = RuntimeContext {
            langu: Some("D".into()),
            ..RuntimeContext::default()
        };
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &ctx);
        let exec = vm.execute(false);
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(exec.console.plain_text(), "31.12.2027|12.345,67|31.12.2027");
    }

    #[test]
    fn g02_strict_adt_classrun_and_chained_write() {
        let res = eval_ok(
            r#"
CLASS zcl_hello_cloud DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_hello_cloud IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    out->write( 'First' )->write( 'Second' ).
  ENDMETHOD.
ENDCLASS.
"#,
        );
        assert_eq!(res.console.plain_text(), "First\nSecond");
    }

    #[test]
    fn g03_oo_inheritance_interfaces_polymorphism_and_super() {
        let res = eval_ok(
            r#"
INTERFACE zif_pricer.
  METHODS calc
    IMPORTING base TYPE i
    RETURNING VALUE(rv_total) TYPE i.
ENDINTERFACE.

CLASS lcl_base DEFINITION.
  PUBLIC SECTION.
    INTERFACES zif_pricer.
    METHODS constructor IMPORTING factor TYPE i.
  PROTECTED SECTION.
    DATA mv_factor TYPE i.
ENDCLASS.

CLASS lcl_base IMPLEMENTATION.
  METHOD constructor.
    mv_factor = factor.
  ENDMETHOD.
  METHOD zif_pricer~calc.
    rv_total = base * mv_factor.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_vip DEFINITION INHERITING FROM lcl_base.
  PUBLIC SECTION.
    METHODS zif_pricer~calc REDEFINITION.
ENDCLASS.

CLASS lcl_vip IMPLEMENTATION.
  METHOD zif_pricer~calc.
    rv_total = super->zif_pricer~calc( base ) - 15.
  ENDMETHOD.
ENDCLASS.

DATA lo_pricer TYPE REF TO zif_pricer.
lo_pricer = NEW lcl_vip( 3 ).
out->write( lo_pricer->calc( 100 ) ).
"#,
        );
        assert_eq!(res.console.plain_text(), "285");
    }

    #[test]
    fn g04_value_structures_tables_base_and_for_comprehensions() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_flight,
         carrid TYPE c LENGTH 3,
         seats  TYPE i,
       END OF ty_flight.
TYPES ty_flights TYPE STANDARD TABLE OF ty_flight WITH EMPTY KEY.

DATA(lt_src) = VALUE ty_flights(
  ( carrid = 'LH' seats = 180 )
  ( carrid = 'AA' seats = 90 )
  ( carrid = 'UA' seats = 220 )
).

DATA(lt_big) = VALUE ty_flights(
  FOR ls IN lt_src WHERE ( seats >= 150 )
  ( carrid = ls-carrid seats = ls-seats + 10 )
).

out->write( lt_big ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "carrid | seats\nLH | 190\nUA | 230"
        );
    }

    #[test]
    fn g05_reduce_over_table_and_conditional_iteration() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_item,
         price TYPE p LENGTH 8 DECIMALS 2,
       END OF ty_item.
TYPES ty_items TYPE STANDARD TABLE OF ty_item WITH EMPTY KEY.

FINAL(lt_items) = VALUE ty_items(
  ( price = '19.95' )
  ( price = '30.05' )
  ( price = '50.00' )
).

FINAL(lv_sum_tab) = REDUCE i(
  INIT acc = 0
  FOR wa IN lt_items
  NEXT acc = acc + wa-price
).

FINAL(lv_gauss) = REDUCE i(
  INIT s = 0
  FOR n = 1 UNTIL n > 10
  NEXT s = s + n
).

out->write( |{ lv_sum_tab } / { lv_gauss }| ).
"#,
        );
        assert_eq!(res.console.plain_text(), "100 / 55");
    }

    #[test]
    fn g06_cond_switch_and_conv_expressions() {
        let res = eval_ok(
            r#"
FINAL(lv_score) = 85.
FINAL(lv_grade) = COND string(
  WHEN lv_score >= 90 THEN `A`
  WHEN lv_score >= 80 THEN `B`
  ELSE `C`
).
FINAL(lv_label) = SWITCH string( lv_grade
  WHEN `A` THEN `Excellent`
  WHEN `B` THEN `Good`
  ELSE `Keep practicing`
).
FINAL(lv_numc) = CONV n( 7 ).
out->write( |{ lv_grade }:{ lv_label }:{ lv_numc }| ).
"#,
        );
        assert_eq!(res.console.plain_text(), "B:Good:7");
    }

    #[test]
    fn g07_corresponding_mapping_and_filter() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_src,
         airline_code TYPE c LENGTH 3,
         fare         TYPE i,
       END OF ty_src,
       BEGIN OF ty_dst,
         carrid TYPE c LENGTH 3,
         price  TYPE i,
       END OF ty_dst.
TYPES ty_src_tab TYPE STANDARD TABLE OF ty_src WITH EMPTY KEY.
TYPES ty_dst_tab TYPE STANDARD TABLE OF ty_dst WITH EMPTY KEY.

FINAL(lt_src) = VALUE ty_src_tab(
  ( airline_code = 'LH' fare = 400 )
  ( airline_code = 'SQ' fare = 950 )
  ( airline_code = 'BA' fare = 250 )
).

FINAL(lt_filtered) = FILTER ty_src_tab( lt_src WHERE fare >= 400 ).
DATA lt_dst TYPE ty_dst_tab.
lt_dst = CORRESPONDING #( lt_filtered MAPPING carrid = airline_code price = fare ).

out->write( lt_dst ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "carrid | price\nLH | 400\nSQ | 950"
        );
    }

    #[test]
    fn g08_packed_decimal_rounding_and_date_math() {
        let res = eval_ok(
            r#"
DATA lv_net TYPE p LENGTH 8 DECIMALS 2 VALUE '100.00'.
DATA lv_tax_rate TYPE p LENGTH 4 DECIMALS 3 VALUE '0.195'.
DATA lv_gross TYPE p LENGTH 8 DECIMALS 2.
lv_gross = lv_net * ( 1 + lv_tax_rate ) / 3.

DATA lv_dep TYPE d VALUE '20261227'.
DATA lv_ret TYPE d.
lv_ret = lv_dep + 14.
FINAL(lv_days) = lv_ret - lv_dep.

out->write( |GrossShare={ lv_gross } Ret={ lv_ret } Days={ lv_days }| ).
"#,
        );
        // 100.00 * 1.195 = 119.50; 119.50 / 3 = 39.833333 -> rounded to 2 dec = 39.83
        assert_eq!(
            res.console.plain_text(),
            "GrossShare=39.83 Ret=20270110 Days=14"
        );
    }

    #[test]
    fn g09_internal_tables_read_table_expr_sort_delete_and_cow() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_conn,
         carrid TYPE c LENGTH 3,
         connid TYPE n LENGTH 4,
         dist   TYPE i,
       END OF ty_conn.
TYPES ty_conns TYPE STANDARD TABLE OF ty_conn WITH DEFAULT KEY.

DATA lt_conns TYPE ty_conns.
APPEND VALUE #( carrid = 'LH' connid = 400 dist = 6200 ) TO lt_conns.
APPEND VALUE #( carrid = 'AA' connid = 17  dist = 4100 ) TO lt_conns.
APPEND VALUE #( carrid = 'UA' connid = 900 dist = 8900 ) TO lt_conns.

DATA(lt_snapshot) = lt_conns.
SORT lt_conns BY dist DESCENDING.
DELETE lt_conns WHERE dist < 5000.

FINAL(lv_top_carr) = lt_conns[ 1 ]-carrid.
FINAL(ls_missing) = VALUE ty_conn( lt_conns[ carrid = 'ZZ' ] OPTIONAL ).

out->write( |Top={ lv_top_carr } Now={ lines( lt_conns ) } Snap={ lines( lt_snapshot ) } MissInit={ xsdbool( ls_missing IS INITIAL ) }| ).
"#,
        );
        assert_eq!(res.console.plain_text(), "Top=UA Now=2 Snap=3 MissInit=X");
    }

    #[test]
    fn g10_field_symbols_mutate_table_rows_in_place() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_row,
         code  TYPE string,
         price TYPE i,
       END OF ty_row.
DATA lt_rows TYPE STANDARD TABLE OF ty_row WITH EMPTY KEY.

APPEND INITIAL LINE TO lt_rows ASSIGNING FIELD-SYMBOL(<fs_new>).
<fs_new>-code = `FL1`.
<fs_new>-price = 100.

APPEND VALUE #( code = `FL2` price = 250 ) TO lt_rows.

LOOP AT lt_rows ASSIGNING FIELD-SYMBOL(<fs>) WHERE price >= 100.
  <fs>-price *= 2.
ENDLOOP.

out->write( |{ lt_rows[ 1 ]-price }/{ lt_rows[ 2 ]-price }| ).
"#,
        );
        assert_eq!(res.console.plain_text(), "200/500");
    }

    #[test]
    fn g11_try_catch_custom_exception_and_cleanup_unwinding() {
        let res = eval_ok(
            r#"
CLASS lcx_domain_err DEFINITION INHERITING FROM cx_static_check.
  PUBLIC SECTION.
    METHODS constructor IMPORTING msg TYPE string.
    METHODS get_text REDEFINITION.
  PRIVATE SECTION.
    DATA mv_msg TYPE string.
ENDCLASS.

CLASS lcx_domain_err IMPLEMENTATION.
  METHOD constructor.
    mv_msg = msg.
  ENDMETHOD.
  METHOD get_text.
    result = mv_msg.
  ENDMETHOD.
ENDCLASS.

DATA lv_log TYPE string.

TRY.
    TRY.
        RAISE EXCEPTION NEW lcx_domain_err( msg = `Invalid booking` ).
      CATCH cx_sy_zerodivide.
        lv_log &&= `wrong;`.
      CLEANUP.
        lv_log &&= `cleanup_ran;`.
    ENDTRY.
  CATCH lcx_domain_err INTO DATA(lx).
    lv_log &&= lx->get_text( ).
ENDTRY.

out->write( lv_log ).
"#,
        );
        // Wait: check `METHODS get_text REDEFINITION` parameter name if `cx_static_check` wasn't defined with `r_result`!
        assert_eq!(res.console.plain_text(), "cleanup_ran;Invalid booking");
    }

    #[test]
    fn g12_string_and_table_builtins() {
        let res = eval_ok(
            r#"
DATA lv_raw TYPE string VALUE `   sap   abap   cloud   `.
CONDENSE lv_raw.
FINAL(lv_up) = to_upper( lv_raw ).
FINAL(lv_sub) = substring( val = lv_up off = 4 len = 4 ).

TYPES ty_strs TYPE STANDARD TABLE OF string WITH EMPTY KEY.
FINAL(lt_tags) = VALUE ty_strs( ( `cds` ) ( `rap` ) ( `cloud` ) ).
FINAL(lv_has_rap) = xsdbool( line_exists( lt_tags[ table_line = `rap` ] ) ).
FINAL(lv_idx) = line_index( lt_tags[ table_line = `cloud` ] ).

out->write( |{ lv_up }\|{ lv_sub }\|{ lv_has_rap }\|{ lv_idx }| ).
"#,
        );
        assert_eq!(res.console.plain_text(), "SAP ABAP CLOUD|ABAP|X|3");
    }

    #[test]
    fn g13_abap_unit_for_testing_runner_pass_and_fail() {
        let code = r#"
CLASS lcl_math DEFINITION.
  PUBLIC SECTION.
    CLASS-METHODS double IMPORTING x TYPE i RETURNING VALUE(rv) TYPE i.
ENDCLASS.

CLASS lcl_math IMPLEMENTATION.
  METHOD double.
    rv = x * 2.
  ENDMETHOD.
ENDCLASS.

CLASS ltcl_math_test DEFINITION FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.
  PRIVATE SECTION.
    METHODS test_double_ok FOR TESTING.
    METHODS test_double_bad FOR TESTING.
ENDCLASS.

CLASS ltcl_math_test IMPLEMENTATION.
  METHOD test_double_ok.
    cl_abap_unit_assert=>assert_equals(
      act = lcl_math=>double( 21 )
      exp = 42 ).
  ENDMETHOD.

  METHOD test_double_bad.
    cl_abap_unit_assert=>assert_equals(
      act = lcl_math=>double( 5 )
      exp = 99
      msg = 'Intentional mismatch' ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_sources(
            &[SourceFileInput {
                name: "math.clas.abap".into(),
                content: code.into(),
            }],
            VmConfig::default(),
            true,
        );
        assert!(!ws.has_errors());
        let exec = res.unwrap();
        assert_eq!(exec.unit_tests.len(), 2);
        assert!(exec.unit_tests[0].passed);
        assert!(!exec.unit_tests[1].passed);
        assert_eq!(exec.unit_tests[1].expected.as_deref(), Some("99"));
        assert_eq!(exec.unit_tests[1].actual.as_deref(), Some("10"));
        assert_eq!(
            exec.unit_tests[1].failure_message.as_deref(),
            Some("Intentional mismatch")
        );
    }

    #[test]
    fn g14_cloud_gatekeeper_blocks_classic_statements_with_quick_fixes() {
        let (ws, res) = run_sources(
            &[SourceFileInput {
                name: "legacy.abap".into(),
                content: "DATA lv_a TYPE i.\nMOVE 10 TO lv_a.\nWRITE lv_a.\n".into(),
            }],
            VmConfig::default(),
            false,
        );
        assert!(ws.has_errors());
        assert!(res.is_none());
        assert_eq!(ws.diagnostics.len(), 2);
        assert_eq!(ws.diagnostics[0].code, "CLOUD_OBSOLETE_MOVE");
        assert_eq!(
            ws.diagnostics[0].quick_fix.as_ref().unwrap().replacement,
            "lv_a = 10."
        );
        assert_eq!(ws.diagnostics[1].code, "CLOUD_NO_WRITE");
        assert_eq!(
            ws.diagnostics[1].quick_fix.as_ref().unwrap().replacement,
            "out->write( lv_a )."
        );
    }

    #[test]
    fn g15_infinite_loop_halts_deterministically_on_fuel_exhaustion() {
        let (ws, res) = run_sources(
            &[SourceFileInput {
                name: "infinite.abap".into(),
                content: "DATA lv_n TYPE i.\nDO.\n  lv_n += 1.\nENDDO.\n".into(),
            }],
            VmConfig {
                max_fuel: 1_000,
                max_heap_objects: 1_000,
            },
            false,
        );
        assert!(!ws.has_errors());
        let exec = res.unwrap();
        let err = exec.runtime_error.expect("expected fuel limit error");
        assert_eq!(err.exception_class, "CX_ABAP_PLAYGROUND_FUEL_LIMIT");
        assert!(err.loc.line >= 2);
        assert_eq!(exec.fuel_used, 1_000);
    }

    // ─── Milestone 2: ABAP SQL + CDS View Entities + /DMO/FLIGHT Conformance ─

    #[test]
    fn s01_select_from_dmo_flight_modern_fields_where_order_upto() {
        let res = eval_ok(
            r#"
FINAL(lv_curr) = 'EUR'.
SELECT FROM /dmo/flight
  FIELDS carrier_id, connection_id, price
  WHERE currency_code = @lv_curr
  ORDER BY price DESCENDING
  INTO TABLE @FINAL(lt_top)
  UP TO 3 ROWS.

out->write( lt_top ).
out->write( |dbcnt={ sy-dbcnt } subrc={ sy-subrc }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "carrier_id | connection_id | price\nSQ | 0026 | 1150.00\nJL | 0408 | 1120.00\nLH | 0400 | 920.00\ndbcnt=3 subrc=0"
        );
    }

    #[test]
    fn s02_select_inner_join_group_by_having_aggregates() {
        let res = eval_ok(
            r#"
SELECT FROM /dmo/flight AS f
  INNER JOIN /dmo/carrier AS c ON f~carrier_id = c~carrier_id
  FIELDS c~name AS airline, COUNT( * ) AS flights, SUM( f~price ) AS total_fare
  WHERE f~currency_code = 'EUR'
  GROUP BY c~name
  HAVING COUNT( * ) >= 2
  INTO TABLE @FINAL(lt_stats).

out->write( lt_stats ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "airline | flights | total_fare\nLufthansa | 4 | 3204.50"
        );
    }

    #[test]
    fn s03_select_from_internal_table_and_hybrid_join_with_dmo_table() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_pref,
         carr TYPE c LENGTH 3,
         tier TYPE string,
       END OF ty_pref.
TYPES ty_prefs TYPE STANDARD TABLE OF ty_pref WITH EMPTY KEY.

FINAL(lt_prefs) = VALUE ty_prefs(
  ( carr = 'SQ' tier = `Star Alliance Gold` )
  ( carr = 'BA' tier = `Oneworld Emerald` )
).

SELECT FROM @lt_prefs AS p
  INNER JOIN /dmo/carrier AS c ON p~carr = c~carrier_id
  FIELDS c~carrier_id, c~name, p~tier
  ORDER BY c~carrier_id ASCENDING
  INTO TABLE @FINAL(lt_joined).

out->write( lt_joined ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "carrier_id | name | tier\nBA | British Airways | Oneworld Emerald\nSQ | Singapore Airlines | Star Alliance Gold"
        );
    }

    #[test]
    fn s04_cds_view_entity_with_association_path_and_f8_data_preview() {
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Accepted EUR Travels with Customer'
define view entity ZI_Accepted_Travel
  as select from /dmo/travel as Travel
  association [0..1] to /dmo/customer as _Customer
    on $projection.CustomerId = _Customer.customer_id
{
  key Travel.travel_id       as TravelId,
      Travel.customer_id     as CustomerId,
      _Customer.last_name    as CustomerLastName,
      Travel.total_price     as TotalPrice,
      Travel.currency_code   as CurrencyCode
}
where Travel.overall_status = 'A'
  and Travel.currency_code = 'EUR'
"#;
        let abap = r#"
SELECT FROM ZI_Accepted_Travel
  FIELDS TravelId, CustomerLastName, TotalPrice
  ORDER BY TotalPrice DESCENDING
  INTO TABLE @FINAL(lt_accepted).

out->write( lt_accepted ).
"#;
        let files = vec![
            SourceFileInput {
                name: "zi_accepted_travel.ddls.asddls".into(),
                content: cds.into(),
            },
            SourceFileInput {
                name: "zcl_run.abap".into(),
                content: abap.into(),
            },
        ];
        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(!ws.has_errors(), "errors: {:?}", ws.diagnostics);
        let exec = res.unwrap();
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(
            exec.console.plain_text(),
            "travelid | customerlastname | totalprice\n00000003 | Chen | 2360.00\n00000001 | Weber | 1689.50"
        );

        // Also test F8 Data Preview directly on `ZI_Accepted_Travel`!
        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let preview = vm
            .preview_entity("ZI_Accepted_Travel", &std::collections::HashMap::new(), 50)
            .expect("preview ok");
        assert_eq!(
            preview.label.as_deref(),
            Some("Accepted EUR Travels with Customer")
        );
        assert_eq!(preview.row_count, 2);
        assert_eq!(preview.columns.len(), 5);
    }

    #[test]
    fn s05_parameterized_cds_view_and_stacked_consumption_projection() {
        let cds_i = r#"
define view entity ZI_Flight_By_Curr
  with parameters p_curr : abap.cuky(5)
  as select from /dmo/flight
{
  key carrier_id     as CarrierId,
  key connection_id  as ConnectionId,
      price          as Price,
      currency_code  as CurrencyCode,
      dats_add_days( flight_date, 7 ) as CheckInCloseDate
}
where currency_code = $parameters.p_curr
"#;
        let abap = r#"
SELECT FROM ZI_Flight_By_Curr( p_curr = 'USD' )
  FIELDS CarrierId, Price, CheckInCloseDate
  ORDER BY Price DESCENDING
  INTO TABLE @FINAL(lt_usd).

out->write( lt_usd ).
"#;
        let (ws, res) = run_sources(
            &[
                SourceFileInput {
                    name: "zi_flight_by_curr.ddls.asddls".into(),
                    content: cds_i.into(),
                },
                SourceFileInput {
                    name: "run.abap".into(),
                    content: abap.into(),
                },
            ],
            VmConfig::default(),
            false,
        );
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        assert_eq!(
            res.unwrap().console.plain_text(),
            "carrierid | price | checkinclosedate\nUA | 980.00 | 20270208\nAA | 420.00 | 20270221"
        );
    }

    #[test]
    fn s06_abap_sql_dml_insert_modify_and_delete_in_session() {
        let res = eval_ok(
            r#"
DATA ls_new TYPE /dmo/carrier.
ls_new-carrier_id    = 'LX'.
ls_new-name          = `Swiss International`.
ls_new-currency_code = 'CHF'.

INSERT /dmo/carrier FROM @ls_new.
SELECT SINGLE name FROM /dmo/carrier WHERE carrier_id = 'LX' INTO @FINAL(lv_name).

DELETE FROM /dmo/carrier WHERE carrier_id = 'LX'.
SELECT SINGLE name FROM /dmo/carrier WHERE carrier_id = 'LX' INTO @FINAL(lv_after).

out->write( |Inserted={ lv_name } AfterDelSubrc={ sy-subrc }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "Inserted=Swiss International AfterDelSubrc=4"
        );
    }

    // ─── Milestone 3: RAP (BDEF + Behavior Pools + EML + Save Sequence) ──────

    fn rap_travel_fixtures() -> Vec<SourceFileInput> {
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_RAP_Travel
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      customer_id    as CustomerId,
      begin_date     as BeginDate,
      end_date       as EndDate,
      total_price    as TotalPrice,
      currency_code  as CurrencyCode,
      description    as Description,
      overall_status as OverallStatus
}
"#;
        let bdef = r#"
managed implementation in class zbp_i_rap_travel unique;
strict ( 2 );

define behavior for ZI_RAP_Travel alias Travel
persistent table /dmo/travel
lock master
authorization master ( instance )
{
  create;
  update;
  delete;

  field ( readonly, numbering : managed ) TravelId;

  action acceptTravel result [1] $self;

  determination setInitialStatus on modify { create; }
  validation validateDates on save { create; update; field BeginDate, EndDate; }

  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    AgencyId      = agency_id;
    CustomerId    = customer_id;
    BeginDate     = begin_date;
    EndDate       = end_date;
    TotalPrice    = total_price;
    CurrencyCode  = currency_code;
    Description   = description;
    OverallStatus = overall_status;
  }
}
"#;
        let bhp = r#"
CLASS lhc_travel DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS acceptTravel FOR MODIFY
      IMPORTING keys FOR ACTION Travel~acceptTravel
      RESULT result.

    METHODS setInitialStatus FOR DETERMINE ON MODIFY
      IMPORTING keys FOR Travel~setInitialStatus.

    METHODS validateDates FOR VALIDATE ON SAVE
      IMPORTING keys FOR Travel~validateDates.
ENDCLASS.

CLASS lhc_travel IMPLEMENTATION.
  METHOD setInitialStatus.
    READ ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel
      FIELDS ( OverallStatus ) WITH CORRESPONDING #( keys )
      RESULT FINAL(lt_travels).

    MODIFY ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel
      UPDATE FIELDS ( OverallStatus )
      WITH VALUE #( FOR t IN lt_travels WHERE ( OverallStatus IS INITIAL )
                    ( %tky = t-%tky OverallStatus = 'O' ) ).
  ENDMETHOD.

  METHOD acceptTravel.
    MODIFY ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel
      UPDATE FIELDS ( OverallStatus )
      WITH VALUE #( FOR k IN keys ( %tky = k-%tky OverallStatus = 'A' ) ).

    READ ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel
      ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT FINAL(lt_updated).

    result = VALUE #( FOR t IN lt_updated ( %tky = t-%tky %param = t ) ).
  ENDMETHOD.

  METHOD validateDates.
    READ ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
      ENTITY Travel
      FIELDS ( BeginDate EndDate ) WITH CORRESPONDING #( keys )
      RESULT FINAL(lt_travels).

    LOOP AT lt_travels INTO FINAL(ls_travel).
      IF ls_travel-EndDate < ls_travel-BeginDate.
        APPEND VALUE #( %tky = ls_travel-%tky ) TO failed-travel.
        APPEND VALUE #(
          %tky = ls_travel-%tky
          %msg = new_message_with_text( text = `EndDate must not precede BeginDate` )
        ) TO reported-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#;
        vec![
            SourceFileInput {
                name: "zi_rap_travel.ddls.asddls".into(),
                content: cds.into(),
            },
            SourceFileInput {
                name: "zi_rap_travel.bdef.asbdef".into(),
                content: bdef.into(),
            },
            SourceFileInput {
                name: "zbp_i_rap_travel.clas.abap".into(),
                content: bhp.into(),
            },
        ]
    }

    #[test]
    fn r01_rap_managed_create_determination_action_and_commit_to_db() {
        let mut files = rap_travel_fixtures();
        files.push(SourceFileInput {
            name: "zcl_eml_runner.abap".into(),
            content: r#"
MODIFY ENTITIES OF ZI_RAP_Travel
  ENTITY Travel
  CREATE FIELDS ( AgencyId CustomerId BeginDate EndDate TotalPrice CurrencyCode Description )
  WITH VALUE #( (
    %cid         = 'NEW1'
    AgencyId     = '070001'
    CustomerId   = '000001'
    BeginDate    = '20270601'
    EndDate      = '20270610'
    TotalPrice   = '1500.00'
    CurrencyCode = 'EUR'
    Description  = `Devtoberfest Keynote`
  ) )
  MAPPED FINAL(ls_mapped)
  FAILED FINAL(ls_failed).

FINAL(lv_new_id) = ls_mapped-travel[ 1 ]-TravelId.

* Before acceptTravel, setInitialStatus determination already set OverallStatus = 'O' in buffer!
READ ENTITIES OF ZI_RAP_Travel
  ENTITY Travel
  FIELDS ( OverallStatus )
  WITH VALUE #( ( TravelId = lv_new_id ) )
  RESULT FINAL(lt_before_act).
FINAL(lv_init_status) = lt_before_act[ 1 ]-OverallStatus.

* Execute RAP action `acceptTravel` -> flips status to 'A'
MODIFY ENTITIES OF ZI_RAP_Travel
  ENTITY Travel
  EXECUTE acceptTravel
  FROM VALUE #( ( TravelId = lv_new_id ) )
  RESULT FINAL(lt_act_res).

COMMIT ENTITIES RESPONSE OF ZI_RAP_Travel FAILED FINAL(ls_commit_failed).

* Verify persisted in /dmo/travel via ABAP SQL!
SELECT SINGLE overall_status, description
  FROM /dmo/travel
  WHERE travel_id = @lv_new_id
  INTO @FINAL(ls_db).

out->write( |Id={ lv_new_id } Init={ lv_init_status } Act={ lt_act_res[ 1 ]-%param-OverallStatus } Db={ ls_db-overall_status }:{ ls_db-description }| ).
"#
            .into(),
        });

        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(!ws.has_errors(), "errors: {:?}", ws.diagnostics);
        let exec = res.unwrap();
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(
            exec.console.plain_text(),
            "Id=00000007 Init=O Act=A Db=A:Devtoberfest Keynote"
        );
    }

    #[test]
    fn r02_rap_on_save_validation_blocks_commit_and_populates_reported() {
        let mut files = rap_travel_fixtures();
        files.push(SourceFileInput {
            name: "zcl_bad_dates.abap".into(),
            content: r#"
MODIFY ENTITIES OF ZI_RAP_Travel
  ENTITY Travel
  CREATE FIELDS ( AgencyId CustomerId BeginDate EndDate TotalPrice CurrencyCode )
  WITH VALUE #( (
    %cid         = 'BAD1'
    AgencyId     = '070001'
    CustomerId   = '000001'
    BeginDate    = '20270820'
    EndDate      = '20270805'
    TotalPrice   = '500.00'
    CurrencyCode = 'EUR'
  ) )
  MAPPED FINAL(ls_mapped).

FINAL(lv_bad_id) = ls_mapped-travel[ 1 ]-TravelId.

COMMIT ENTITIES
  RESPONSE OF ZI_RAP_Travel
  FAILED FINAL(ls_failed)
  REPORTED FINAL(ls_reported).

FINAL(lv_commit_subrc) = sy-subrc.
SELECT SINGLE travel_id FROM /dmo/travel WHERE travel_id = @lv_bad_id INTO @FINAL(lv_in_db).

out->write( |CommitSubrc={ lv_commit_subrc } FailedCnt={ lines( ls_failed-travel ) } Msg={ ls_reported-travel[ 1 ]-%msg } DbSubrc={ sy-subrc }| ).
"#
            .into(),
        });

        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let exec = res.unwrap();
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(
            exec.console.plain_text(),
            "CommitSubrc=4 FailedCnt=1 Msg=EndDate must not precede BeginDate DbSubrc=4"
        );
    }

    #[test]
    fn r03_rap_rollback_entities_discards_transactional_buffer() {
        let mut files = rap_travel_fixtures();
        files.push(SourceFileInput {
            name: "zcl_rollback.abap".into(),
            content: r#"
MODIFY ENTITIES OF ZI_RAP_Travel
  ENTITY Travel
  UPDATE FIELDS ( Description )
  WITH VALUE #( ( TravelId = '00000001' Description = `Uncommitted Edit` ) ).

READ ENTITIES OF ZI_RAP_Travel
  ENTITY Travel FIELDS ( Description )
  WITH VALUE #( ( TravelId = '00000001' ) )
  RESULT FINAL(lt_buf).

ROLLBACK ENTITIES.

READ ENTITIES OF ZI_RAP_Travel
  ENTITY Travel FIELDS ( Description )
  WITH VALUE #( ( TravelId = '00000001' ) )
  RESULT FINAL(lt_after_rb).

out->write( |InBuf={ lt_buf[ 1 ]-Description }\|AfterRollback={ lt_after_rb[ 1 ]-Description }| ).
"#
            .into(),
        });

        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        assert_eq!(
            res.unwrap().console.plain_text(),
            "InBuf=Uncommitted Edit|AfterRollback=SAP TechEd Speaker Trip NYC"
        );
    }

    #[test]
    fn r04_rap_derived_types_table_for_create_and_hover() {
        let mut files = rap_travel_fixtures();
        let abap = r#"DATA lt_create TYPE TABLE FOR CREATE ZI_RAP_Travel.
APPEND VALUE #( %cid = 'C1' AgencyId = '070002' CustomerId = '000004' BeginDate = '20270501' EndDate = '20270505' ) TO lt_create.
out->write( |Cid={ lt_create[ 1 ]-%cid } Agency={ lt_create[ 1 ]-AgencyId }| ).
"#;
        files.push(SourceFileInput {
            name: "derived.abap".into(),
            content: abap.into(),
        });

        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        assert_eq!(res.unwrap().console.plain_text(), "Cid=C1 Agency=070002");

        // Verify hover on `lt_create` exposes RAP `%cid`, `travelid`, ..., `%control`!
        let pos = abap.find("lt_create").unwrap() as u32 + 2;
        let hov = abap_cloud_hir::hover_at(&files, "derived.abap", pos).expect("hover lt_create");
        assert!(hov.fields.iter().any(|(f, _)| f == "%cid"));
        assert!(hov.fields.iter().any(|(f, _)| f == "%control"));
        assert!(hov.fields.iter().any(|(f, _)| f == "travelid"));
    }

    // ─── Milestone 4: Deterministic Time-Travel ABAP Debugger (`/h`) ─────────

    #[test]
    fn d01_debugger_records_cross_method_stack_locals_tables_and_break_points() {
        let code = r#"CLASS lcl_calc DEFINITION.
  PUBLIC SECTION.
    CLASS-METHODS double IMPORTING x TYPE i RETURNING VALUE(rv) TYPE i.
ENDCLASS.
CLASS lcl_calc IMPLEMENTATION.
  METHOD double.
    BREAK-POINT.
    rv = x * 2.
  ENDMETHOD.
ENDCLASS.

FINAL(lv_in) = 21.
FINAL(lv_out) = lcl_calc=>double( lv_in ).
out->write( lv_out ).
"#;
        let ws = lower_workspace(&[SourceFileInput {
            name: "debug_demo.abap".into(),
            content: code.into(),
        }]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let trace = vm.execute_with_trace(false, 500);

        assert!(trace.execution.runtime_error.is_none());
        assert_eq!(trace.execution.console.plain_text(), "42");
        assert!(!trace.trace_truncated);

        // Verify explicit `BREAK-POINT.` inside `LCL_CALC->DOUBLE` was captured at depth 2 with `x = 21`!
        let bp_step = trace
            .steps
            .iter()
            .find(|s| s.is_explicit_breakpoint)
            .expect("expected BREAK-POINT step");
        assert_eq!(bp_step.stack_depth, 2);
        assert_eq!(bp_step.stack[0].class_name, "LCL_CALC");
        assert_eq!(bp_step.stack[0].method_name, "DOUBLE");
        assert!(bp_step.variables.iter().any(|(k, v)| {
            k == "x" && matches!(v, DebugValueView::Scalar { value, .. } if value == "21")
        }));

        // Verify final post-execution snapshot has `lv_out = 42`!
        let last = trace.steps.last().unwrap();
        assert!(last.variables.iter().any(|(k, v)| {
            k == "lv_out" && matches!(v, DebugValueView::Scalar { value, .. } if value == "42")
        }));
    }

    #[test]
    fn d02_debugger_traces_into_rap_behavior_pool_and_captures_tx_buffer() {
        let mut files = rap_travel_fixtures();
        files.push(SourceFileInput {
            name: "eml_debug.abap".into(),
            content: r#"
MODIFY ENTITIES OF ZI_RAP_Travel
  ENTITY Travel
  CREATE FIELDS ( AgencyId CustomerId BeginDate EndDate TotalPrice CurrencyCode Description )
  WITH VALUE #( ( %cid = 'DBG1' AgencyId = '070001' CustomerId = '000001' BeginDate = '20270601' EndDate = '20270605' TotalPrice = '400.00' CurrencyCode = 'EUR' Description = `Debug Trip` ) )
  MAPPED FINAL(ls_mapped).
COMMIT ENTITIES.
"#
            .into(),
        });
        let ws = lower_workspace(&files);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let trace = vm.execute_with_trace(false, 500);

        // Debugger stepped automatically into `zbp_i_rap_travel.clas.abap` (`SETINITIALSTATUS` & `VALIDATEDATES`)
        // AND captured the live uncommitted `ZI_RAP_TRAVEL` transactional buffer!
        assert!(
            trace
                .steps
                .iter()
                .any(|s| s.loc.file == "zbp_i_rap_travel.clas.abap")
        );
        assert!(trace.steps.iter().any(|s| {
            s.rap_buffer
                .iter()
                .any(|b| b.entity_name == "ZI_RAP_TRAVEL" && b.created_count == 1)
        }));
    }

    // ─── Milestone 5: Expanded ABAP Cloud Standard Library & Advanced SQL ────

    #[test]
    fn e01_json_serialize_deserialize_camel_case_and_xco_cp_json() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_booking_dto,
         travel_id    TYPE n LENGTH 8,
         carrier_code TYPE c LENGTH 3,
         ticket_price TYPE p LENGTH 8 DECIMALS 2,
         confirmed    TYPE abap_bool,
       END OF ty_booking_dto.
TYPES ty_dtos TYPE STANDARD TABLE OF ty_booking_dto WITH EMPTY KEY.

FINAL(lt_src) = VALUE ty_dtos(
  ( travel_id = '00000042' carrier_code = 'LH' ticket_price = '849.50' confirmed = abap_true )
  ( travel_id = '00000099' carrier_code = 'SQ' ticket_price = '0.00'   confirmed = abap_false )
).

FINAL(lv_json) = /ui2/cl_json=>serialize(
  data        = lt_src
  pretty_name = /ui2/cl_json=>pretty_mode-camel_case
  compress    = abap_true ).

DATA lt_roundtrip TYPE ty_dtos.
/ui2/cl_json=>deserialize(
  EXPORTING json = lv_json
  CHANGING  data = lt_roundtrip ).

* Also verify XCO_CP_JSON fluent builder roundtrip!
FINAL(lv_single_json) = xco_cp_json=>data->from_abap( lt_src[ 1 ] )->apply(
  VALUE #( ( xco_cp_json=>name_transformations-underscore_to_camel_case ) ) )->to_string( ).

DATA ls_xco_back TYPE ty_booking_dto.
xco_cp_json=>data->from_string( lv_single_json )->write_to( REF #( ls_xco_back ) ).

out->write( lv_json ).
out->write( |RT={ lt_roundtrip[ 1 ]-travel_id }/{ lt_roundtrip[ 1 ]-ticket_price }/{ lt_roundtrip[ 1 ]-confirmed } XCO={ ls_xco_back-carrier_code }:{ ls_xco_back-ticket_price }| ).
"#,
        );
        let out = res.console.plain_text();
        assert!(out.contains("\"travelId\":\"00000042\""), "got: {out}");
        assert!(out.contains("\"confirmed\":true"), "got: {out}");
        assert!(
            out.ends_with("RT=00000042/849.50/X XCO=LH:849.50"),
            "got: {out}"
        );
    }

    #[test]
    fn e02_uuid_rtti_typedescr_structdescr_and_cast() {
        let res = eval_ok(
            r#"
FINAL(lv_u36) = cl_system_uuid=>create_uuid_c36_static( ).
FINAL(lv_u32) = cl_system_uuid=>create_uuid_c32_static( ).
FINAL(lv_x16) = cl_system_uuid=>create_uuid_x16_static( ).

FINAL(lv_uuid_ok) = matches(
  val  = lv_u36
  pcre = '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' ).

DATA ls_flight TYPE /dmo/flight.
FINAL(lo_descr) = CAST cl_abap_structdescr( cl_abap_typedescr=>describe_by_data( ls_flight ) ).
FINAL(lt_comps) = lo_descr->get_components( ).

FINAL(lo_by_name) = CAST cl_abap_structdescr( cl_abap_typedescr=>describe_by_name( '/DMO/CARRIER' ) ).

out->write( |u36={ lv_uuid_ok } len32={ strlen( lv_u32 ) } xlen={ xstrlen( lv_x16 ) } kind={ lo_descr->kind } comps={ lines( lt_comps ) } first={ lt_comps[ 1 ]-name } carrier_comps={ lines( lo_by_name->components ) }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "u36=X len32=32 xlen=16 kind=S comps=8 first=CARRIER_ID carrier_comps=3"
        );
    }

    #[test]
    fn e03_pcre_regex_builtins_and_cl_abap_regex_matcher() {
        let res = eval_ok(
            r#"
FINAL(lv_code) = `Flight LH-0400 and SQ-0026 confirmed`.
FINAL(lv_second) = match( val = lv_code pcre = '[A-Z]{2}-\d{4}' occ = 2 ).
FINAL(lv_cnt)    = count( val = lv_code pcre = '\d{4}' ).
FINAL(lv_swapped) = replace(
  val  = `LH-0400 / SQ-0026`
  pcre = '([A-Z]{2})-(\d{4})'
  with = '$2($1)'
  occ  = 0 ).

FINAL(lo_re) = cl_abap_regex=>create_pcre( pattern = '([A-Z]{2})-(\d{4})' ).
FINAL(lo_m)  = lo_re->create_matcher( text = lv_code ).

DATA lv_pairs TYPE string.
WHILE lo_m->find_next( ) = abap_true.
  lv_pairs &&= |{ lo_m->get_submatch( 1 ) }#{ lo_m->get_submatch( 2 ) };|.
ENDWHILE.

out->write( |2nd={ lv_second } cnt={ lv_cnt } swap={ lv_swapped } pairs={ lv_pairs }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "2nd=SQ-0026 cnt=2 swap=0400(LH) / 0026(SQ) pairs=LH#0400;SQ#0026;"
        );
    }

    #[test]
    fn e04_string_utclong_conv_codepage_and_random_int() {
        let res = eval_ok(
            r#"
FINAL(lv_seg2)  = segment( val = `SAP-BTP-ABAP-CLOUD` index = 2 sep = `-` ).
FINAL(lv_last)  = segment( val = `SAP-BTP-ABAP-CLOUD` index = -1 sep = `-` ).
FINAL(lv_camel) = to_mixed( val = `OVERALL_TRAVEL_STATUS` ).
FINAL(lv_snake) = from_mixed( val = lv_camel ).
FINAL(lv_trim0) = shift_left( val = `00000420` sub = `0` ).
FINAL(lv_dist)  = distance( val1 = `Lufthansa` val2 = `Lufthnasa` ).

FINAL(lv_t0) = utclong_current( ).
FINAL(lv_t1) = utclong_add( val = lv_t0 days = 5 hours = 2 minutes = 30 ).
FINAL(lv_dt) = utclong_diff( high = lv_t1 low = lv_t0 ).

FINAL(lv_bytes) = cl_abap_conv_codepage=>create_out( )->convert( source = `Hello Zürich` ).
FINAL(lv_str)   = cl_abap_conv_codepage=>create_in( )->convert( source = lv_bytes ).

FINAL(lo_rng) = cl_abap_random_int=>create( seed = 7 min = 10 max = 20 ).
FINAL(lv_r1)  = lo_rng->get_next( ).
FINAL(lv_ok_rng) = xsdbool( lv_r1 BETWEEN 10 AND 20 ).

out->write( |{ lv_seg2 }/{ lv_last }/{ lv_camel }/{ lv_snake }/{ lv_trim0 }/d={ lv_dist }/dt={ lv_dt }/{ lv_str }/rng={ lv_ok_rng }| ).
"#,
        );
        // 5 days (432000s) + 2h (7200s) + 30m (1800s) = 441000s; `Lufthansa` vs `Lufthnasa` = 2 edits
        assert_eq!(
            res.console.plain_text(),
            "BTP/CLOUD/overallTravelStatus/OVERALL_TRAVEL_STATUS/420/d=2/dt=441000/Hello Zürich/rng=X"
        );
    }

    #[test]
    fn e05_let_bindings_range_tables_and_loop_at_group_by() {
        let res = eval_ok(
            r#"
DATA lr_carr TYPE RANGE OF /dmo/carrier_id.
lr_carr = VALUE #(
  LET lc_inc = 'I' lc_exc = 'E' IN
  ( sign = lc_inc option = 'CP' low = 'L*' )
  ( sign = lc_inc option = 'EQ' low = 'SQ' )
  ( sign = lc_exc option = 'EQ' low = 'LX' )
).

FINAL(lv_lh_in) = xsdbool( 'LH' IN lr_carr ).
FINAL(lv_lx_in) = xsdbool( 'LX' IN lr_carr ).

SELECT FROM /dmo/flight
  FIELDS carrier_id, seats_occupied
  WHERE carrier_id IN @lr_carr
  ORDER BY carrier_id ASCENDING
  INTO TABLE @FINAL(lt_flights).

DATA lv_summary TYPE string.
LOOP AT lt_flights INTO FINAL(ls_f)
  GROUP BY ( carrid = ls_f-carrier_id cnt = GROUP SIZE idx = GROUP INDEX )
  INTO FINAL(ls_grp).

  FINAL(lv_seats_sum) = REDUCE i(
    INIT total = 0
    FOR m IN GROUP ls_grp
    NEXT total = total + m-seats_occupied ).

  DATA lv_loop_cnt TYPE i.
  lv_loop_cnt = 0.
  LOOP AT GROUP ls_grp INTO FINAL(ls_member).
    lv_loop_cnt += 1.
  ENDLOOP.

  lv_summary &&= |#{ ls_grp-idx }:{ ls_grp-carrid }({ ls_grp-cnt }={ lv_loop_cnt })={ lv_seats_sum };|.
ENDLOOP.

out->write( |lh={ lv_lh_in } lx={ lv_lx_in } { lv_summary }| ).
"#,
        );
        // LH has 4 flights (285 + 304 + 312 + 190 = 1091), SQ has 2 flights (448 + 251 = 699)
        assert_eq!(
            res.console.plain_text(),
            "lh=X lx= #1:LH(4=4)=1091;#2:SQ(2=2)=699;"
        );
    }

    #[test]
    fn s07_abap_sql_with_cte_and_window_functions_over_partition() {
        let res = eval_ok(
            r#"
WITH +eur_flights AS (
  SELECT FROM /dmo/flight
    FIELDS carrier_id, connection_id, price
    WHERE currency_code = 'EUR'
)
SELECT FROM +eur_flights
  FIELDS carrier_id,
         price,
         ROW_NUMBER( ) OVER( PARTITION BY carrier_id ORDER BY price DESCENDING ) AS rn,
         SUM( price ) OVER( PARTITION BY carrier_id ) AS carrier_sum
  ORDER BY carrier_id ASCENDING, price DESCENDING
  INTO TABLE @FINAL(lt_ranked).

FINAL(ls_lh1) = lt_ranked[ carrier_id = 'LH' rn = 1 ].
FINAL(ls_lh2) = lt_ranked[ carrier_id = 'LH' rn = 2 ].

out->write( |rows={ lines( lt_ranked ) } LH1={ ls_lh1-price }/sum={ ls_lh1-carrier_sum } LH2={ ls_lh2-price }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "rows=6 LH1=920.00/sum=3204.50 LH2=849.50"
        );
    }

    #[test]
    fn s08_abap_sql_subqueries_exists_in_for_all_entries_and_set_ops() {
        let res = eval_ok(
            r#"
* 1. Correlated EXISTS subquery (/dmo/travel has bookings in /dmo/booking)
SELECT FROM /dmo/travel AS t
  FIELDS t~travel_id
  WHERE EXISTS (
    SELECT booking_id FROM /dmo/booking AS b
      WHERE b~travel_id = t~travel_id AND b~carrier_id = 'SQ'
  )
  ORDER BY t~travel_id ASCENDING
  INTO TABLE @FINAL(lt_sq_travels).

* 2. Uncorrelated IN ( SELECT ... )
SELECT FROM /dmo/flight
  FIELDS carrier_id, price
  WHERE carrier_id IN ( SELECT carrier_id FROM /dmo/carrier WHERE currency_code = 'USD' )
  ORDER BY price DESCENDING
  INTO TABLE @FINAL(lt_usd_flights).

* 3. FOR ALL ENTRIES IN @lt_keys (with duplicate keys verifying implicit DISTINCT!)
TYPES: BEGIN OF ty_key,
         carr TYPE c LENGTH 3,
       END OF ty_key.
DATA lt_keys TYPE STANDARD TABLE OF ty_key WITH EMPTY KEY.
lt_keys = VALUE #( ( carr = 'BA' ) ( carr = 'BA' ) ( carr = 'JL' ) ).

SELECT FROM /dmo/carrier
  FIELDS carrier_id, name
  FOR ALL ENTRIES IN @lt_keys
  WHERE carrier_id = @lt_keys-carr
  ORDER BY carrier_id ASCENDING
  INTO TABLE @FINAL(lt_fae).

* 4. INTERSECT & EXCEPT set operations
SELECT carrier_id FROM /dmo/carrier WHERE currency_code = 'EUR' OR currency_code = 'USD'
INTERSECT
SELECT carrier_id FROM /dmo/flight WHERE price >= 950
INTO TABLE @FINAL(lt_inter).

out->write( |exists={ lt_sq_travels[ 1 ]-travel_id }({ lines( lt_sq_travels ) }) usd={ lines( lt_usd_flights ) } fae={ lines( lt_fae ) } inter={ lt_inter[ 1 ]-carrier_id }({ lines( lt_inter ) })| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "exists=00000003(1) usd=2 fae=2 inter=UA(1)"
        );
    }

    #[test]
    fn s09_abap_sql_scalar_functions_currency_unit_conversion_and_update_set() {
        let res = eval_ok(
            r#"
UPDATE /dmo/flight
  SET seats_occupied = seats_occupied + 10
  WHERE carrier_id = 'AA' AND connection_id = '0017'.

SELECT SINGLE
    seats_occupied,
    LEFT( plane_type_id, 4 ) AS model_prefix,
    LPAD( carrier_id, 5, '*' ) AS padded_carr,
    DATS_ADD_MONTHS( flight_date, 1 ) AS next_month,
    CURRENCY_CONVERSION(
      amount             = price,
      source_currency    = currency_code,
      target_currency    = 'EUR',
      exchange_rate_date = flight_date ) AS price_eur
  FROM /dmo/flight
  WHERE carrier_id = 'AA' AND connection_id = '0017'
  INTO @FINAL(ls_aa).

SELECT SINGLE
    UNIT_CONVERSION(
      quantity    = distance,
      source_unit = distance_unit,
      target_unit = 'MI' ) AS miles
  FROM /dmo/connection
  WHERE carrier_id = 'LH' AND connection_id = '0400'
  INTO @FINAL(lv_miles).

out->write( |occ={ ls_aa-seats_occupied } pfx={ ls_aa-model_prefix } pad={ ls_aa-padded_carr } nm={ ls_aa-next_month } eur={ ls_aa-price_eur } mi={ lv_miles }| ).
"#,
        );
        // AA 0017: 180 + 10 = 190; A321neo -> A321; ***AA; 20270214 + 1m -> 20270314; 420 USD * 0.92 = 386.40 EUR; 6162 KM = 3828.89 MI
        assert_eq!(
            res.console.plain_text(),
            "occ=190 pfx=A321 pad=***AA nm=20270314 eur=386.40 mi=3828.89"
        );
    }

    // ─── Milestone 6: ABAP 2611 / 2702 / 2027 Next-Gen Syntax & Runtime ──────

    #[test]
    fn n2611_01_rap_read_entity_with_changes_create_update_and_delete() {
        let mut files = rap_travel_fixtures();
        files.push(SourceFileInput {
            name: "zcl_rap_with_changes.abap".into(),
            content: r#"
* 1. Create a new Travel, update '00000002', and delete '00000005' in one RAP LUW
MODIFY ENTITIES OF ZI_RAP_Travel
  ENTITY Travel
  CREATE FIELDS ( AgencyId CustomerId BeginDate EndDate TotalPrice CurrencyCode Description )
    WITH VALUE #( ( %cid = 'C1' AgencyId = '070001' CustomerId = '000001' BeginDate = '20270701' EndDate = '20270710' TotalPrice = '990.00' CurrencyCode = 'EUR' Description = `2611 Created` ) )
  UPDATE FIELDS ( Description )
    WITH VALUE #( ( TravelId = '00000002' Description = `2611 Updated` ) )
  DELETE FROM VALUE #( ( TravelId = '00000005' ) )
  MAPPED FINAL(ls_mapped).

FINAL(lv_created_id) = ls_mapped-travel[ 1 ]-TravelId.

DATA lt_changes TYPE TABLE FOR READ CHANGES ZI_RAP_Travel.

READ ENTITIES OF ZI_RAP_Travel IN LOCAL MODE
  ENTITY Travel
  WITH CHANGES
  ALL FIELDS WITH VALUE #(
    ( TravelId = lv_created_id )
    ( TravelId = '00000002' )
    ( TravelId = '00000005' )
    ( TravelId = '00000001' )
  )
  RESULT lt_changes
  FAILED FINAL(ls_failed).

FINAL(ls_c) = lt_changes[ TravelId = lv_created_id ].
FINAL(ls_u) = lt_changes[ TravelId = '00000002' ].
FINAL(ls_d) = lt_changes[ TravelId = '00000005' ].
FINAL(ls_n) = lt_changes[ TravelId = '00000001' ].

out->write( |cnt={ lines( lt_changes ) } failed={ lines( ls_failed-travel ) } C={ xsdbool( ls_c-%chg = if_abap_behv=>cop-create ) } U={ xsdbool( ls_u-%chg = if_abap_behv=>cop-update ) }/{ ls_u-%control-Description }/{ ls_u-%control-TotalPrice } D={ xsdbool( ls_d-%chg = if_abap_behv=>cop-delete ) } N='{ ls_n-%chg }'| ).
"#
            .into(),
        });

        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(!ws.has_errors(), "errors: {:?}", ws.diagnostics);
        let exec = res.unwrap();
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(
            exec.console.plain_text(),
            "cnt=4 failed=0 C=X U=X/01/00 D=X N=''"
        );
    }

    #[test]
    fn n2611_02_polymorphic_structures_type_any_structure_containing() {
        let res = eval_ok(
            r#"
CLASS lcl_poly DEFINITION.
  PUBLIC SECTION.
    TYPES ty_pair TYPE ANY STRUCTURE CONTAINING
      col1 TYPE i
      col2 TYPE i.

    CLASS-METHODS sum_and_bump
      CHANGING cs_data TYPE ty_pair
      RETURNING VALUE(rv_sum) TYPE i.
ENDCLASS.

CLASS lcl_poly IMPLEMENTATION.
  METHOD sum_and_bump.
    rv_sum = cs_data-col1 + cs_data-col2.
    cs_data-col1 += 100.
  ENDMETHOD.
ENDCLASS.

* Concrete structure A: extra fields + normal order (col1, col2)
TYPES: BEGIN OF ty_doc_a,
         doc_no TYPE string,
         col1   TYPE i,
         col2   TYPE i,
         note   TYPE string,
       END OF ty_doc_a.

* Concrete structure B: reversed order (col2 before col1) + extra fields!
TYPES: BEGIN OF ty_doc_b,
         col2  TYPE i,
         badge TYPE c LENGTH 4,
         col1  TYPE i,
       END OF ty_doc_b.

* Incompatible structure C: missing `col2`
TYPES: BEGIN OF ty_bad,
         col1 TYPE i,
       END OF ty_bad.

DATA(ls_a) = VALUE ty_doc_a( doc_no = `INV-1` col1 = 10 col2 = 25 note = `KeptIntact` ).
DATA(ls_b) = VALUE ty_doc_b( col2 = 7 badge = 'GOLD' col1 = 3 ).

FINAL(lv_sum_a) = lcl_poly=>sum_and_bump( CHANGING cs_data = ls_a ).
FINAL(lv_sum_b) = lcl_poly=>sum_and_bump( CHANGING cs_data = ls_b ).

FIELD-SYMBOLS <fs_poly> TYPE lcl_poly=>ty_pair.
ASSIGN ls_a TO <fs_poly>.
<fs_poly>-col2 += 5.

DATA lv_caught TYPE abap_bool.
DATA ls_bad TYPE ty_bad.
TRY.
    ASSIGN ls_bad TO <fs_poly>.
  CATCH cx_sy_move_cast_error.
    lv_caught = abap_true.
ENDTRY.

out->write( |sumA={ lv_sum_a } a1={ ls_a-col1 } a2={ ls_a-col2 } note={ ls_a-note } sumB={ lv_sum_b } b1={ ls_b-col1 } badge={ ls_b-badge } caught={ lv_caught }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "sumA=35 a1=110 a2=30 note=KeptIntact sumB=10 b1=103 badge=GOLD caught=X"
        );
    }

    #[test]
    fn n2611_03_typed_literals_in_abap_and_sql() {
        let res = eval_ok(
            r#"
FINAL(lv_str)  = string`mystring`.
FINAL(lv_d1)   = d`20271231`.
FINAL(lv_d2)   = d`9991231`.
FINAL(lv_time) = t`1253`.
FINAL(lv_i8)   = int8`5000000000`.
FINAL(lv_pack) = p`19.95`.
FINAL(lv_bool) = b`true`.
FINAL(lv_hex)  = xstring`4869`.

SELECT SINGLE price
  FROM /dmo/flight
  WHERE carrier_id = c`LH`
    AND flight_date = d`20270115`
  INTO @FINAL(lv_sql_price).

out->write( |{ lv_str }\|{ lv_d1 }\|{ lv_d2 }\|{ lv_time }\|{ lv_i8 }\|{ lv_pack }\|{ lv_bool }\|{ xstrlen( lv_hex ) }\|{ lv_sql_price }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "mystring|20271231|09991231|125300|5000000000|19.95|X|2|849.50"
        );
    }

    #[test]
    fn n2611_04_delete_duplicates_without_sorting() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_leg,
         carrid TYPE c LENGTH 3,
         city   TYPE string,
       END OF ty_leg.
TYPES ty_legs TYPE STANDARD TABLE OF ty_leg WITH KEY carrid.

DATA(lt_legs) = VALUE ty_legs(
  ( carrid = 'SQ' city = `Singapore` )
  ( carrid = 'LH' city = `Frankfurt` )
  ( carrid = 'SQ' city = `Changi Dup` )
  ( carrid = 'AA' city = `Dallas` )
  ( carrid = 'LH' city = `Munich Dup` )
).

* Delete non-adjacent duplicates WITHOUT sorting — keeps SQ, LH, AA in exact original order!
DELETE DUPLICATES FROM lt_legs COMPARING carrid.

DATA lv_order TYPE string.
LOOP AT lt_legs INTO FINAL(ls).
  lv_order &&= |{ ls-carrid }:{ ls-city };|.
ENDLOOP.

out->write( |subrc={ sy-subrc } cnt={ lines( lt_legs ) } { lv_order }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "subrc=0 cnt=3 SQ:Singapore;LH:Frankfurt;AA:Dallas;"
        );
    }

    #[test]
    fn n2611_05_recursive_structure_references_type_safe_linked_list() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_struc,
         data TYPE i,
         next TYPE REF TO ty_struc,
       END OF ty_struc.

DATA(lr_head) = NEW ty_struc(
  data = 10
  next = NEW ty_struc(
    data = 20
    next = NEW ty_struc( data = 30 )
  )
).

* Mutate middle node through chained data reference dereference!
lr_head->next->data = 25.

DATA lv_chain TYPE string.
DATA(lr_cur) = lr_head.
WHILE lr_cur IS BOUND.
  lv_chain &&= |{ lr_cur->data }->|.
  lr_cur = lr_cur->next.
ENDWHILE.

out->write( lv_chain ).
"#,
        );
        assert_eq!(res.console.plain_text(), "10->25->30->");
    }

    #[test]
    fn n2611_06_circular_structure_references_mutual_graph() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_team,
         title  TYPE string,
         leader TYPE REF TO ty_member,
       END OF ty_team,
       BEGIN OF ty_member,
         name TYPE string,
         team TYPE REF TO ty_team,
       END OF ty_member.

DATA(lr_team)   = NEW ty_team( title = `ABAP Cloud Runtime` ).
DATA(lr_member) = NEW ty_member( name = `Anna` team = lr_team ).
lr_team->leader = lr_member.

* Traverse circular reference cycle: team -> leader -> team -> leader!
out->write( |{ lr_team->leader->name }@{ lr_team->leader->team->title }={ lr_member->team->leader->name }| ).
"#,
        );
        assert_eq!(res.console.plain_text(), "Anna@ABAP Cloud Runtime=Anna");
    }

    #[test]
    fn n2611_07_call_transformation_id_camel_case_roundtrip() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_payload,
         travel_id    TYPE n LENGTH 8,
         carrier_code TYPE c LENGTH 3,
         comp__c      TYPE string,
         _internal_   TYPE string,
       END OF ty_payload.

FINAL(ls_in) = VALUE ty_payload(
  travel_id    = '00000077'
  carrier_code = 'LH'
  comp__c      = `double`
  _internal_   = `edge`
).

DATA lv_camel_json TYPE string.
CALL TRANSFORMATION id
  OPTIONS name_handling = `lower_camel_case`
  SOURCE travel_info = ls_in
  RESULT JSON lv_camel_json.

DATA ls_out TYPE ty_payload.
CALL TRANSFORMATION id
  OPTIONS name_handling = `lower_camel_case`
          clear         = `all`
  SOURCE JSON lv_camel_json
  RESULT travel_info = ls_out.

out->write( lv_camel_json ).
out->write( |RT={ ls_out-travel_id }/{ ls_out-carrier_code }/{ ls_out-comp__c }/{ ls_out-_internal_ }| ).
"#,
        );
        let out = res.console.plain_text();
        assert!(out.contains("\"travelInfo\":{"), "got: {out}");
        assert!(out.contains("\"travelId\":\"00000077\""), "got: {out}");
        assert!(out.contains("\"comp_c\":\"double\""), "got: {out}");
        assert!(out.contains("\"_internal_\":\"edge\""), "got: {out}");
        assert!(out.ends_with("RT=00000077/LH/double/edge"), "got: {out}");
    }

    #[test]
    fn n2611_08_cl_csv_writer_kernel_api_and_rfc4180_escaping() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_export,
         code  TYPE c LENGTH 3,
         title TYPE string,
         fare  TYPE p LENGTH 8 DECIMALS 2,
       END OF ty_export.
TYPES ty_exports TYPE STANDARD TABLE OF ty_export WITH EMPTY KEY.

FINAL(lt_rows) = VALUE ty_exports(
  ( code = 'LH' title = `Frankfurt, Main`     fare = '849.50' )
  ( code = 'SQ' title = `Suite "First" Class` fare = '1290.00' )
).

FINAL(lo_csv) = cl_csv_writer=>new( separator = ',' header = abap_true ).
lo_csv->write_table( lt_rows ).
FINAL(lv_csv) = lo_csv->get_csv( ).
FINAL(lv_raw) = lo_csv->get_xstring( ).

out->write( lv_csv ).
out->write( |bytes={ xstrlen( lv_raw ) }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "code,title,fare\nLH,\"Frankfurt, Main\",849.50\nSQ,\"Suite \"\"First\"\" Class\",1290.00\nbytes=78"
        );
    }

    #[test]
    fn n2611_09_native_boolean_type_b_first_class_bool_exprs_and_case_data_type_of() {
        let res = eval_ok(
            r#"
DATA lv_active TYPE b VALUE true.
DATA lv_price  TYPE i VALUE 750.

* First-class ABAP 2611 / 2702 Boolean Value Expressions WITHOUT xsdbool( )!
FINAL(lv_premium) = lv_active AND lv_price >= 500.
FINAL(lv_cheap)   = lv_price < 200.

TYPES ty_has_price TYPE ANY STRUCTURE CONTAINING price TYPE p LENGTH 8 DECIMALS 2.
DATA ls_flight TYPE /dmo/flight.
ls_flight-carrier_id = 'LH'.
ls_flight-price      = '920.00'.

FINAL(lv_compat) = ls_flight IS COMPATIBLE WITH ty_has_price.

DATA lv_matched_branch TYPE string.
CASE DATA TYPE OF ls_flight.
  WHEN COMPATIBLE WITH i.
    lv_matched_branch = `int`.
  WHEN COMPATIBLE WITH ty_has_price ASSIGNING FIELD-SYMBOL(<fs_f>).
    lv_matched_branch = |poly:{ <fs_f>-price }|.
  WHEN OTHERS.
    lv_matched_branch = `other`.
ENDCASE.

out->write( |prem={ lv_premium } cheap='{ lv_cheap }' compat={ lv_compat } case={ lv_matched_branch } tpl={ 10 > 3 }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "prem=X cheap='' compat=X case=poly:920.00 tpl=X"
        );
    }

    #[test]
    fn polymorphic_struct_inline_length_and_decimals_multi_component() {
        let res = eval_ok(
            r#"
CLASS lcl_fare_calc DEFINITION.
  PUBLIC SECTION.
    TYPES ty_fare_input TYPE ANY STRUCTURE CONTAINING
      base_fare TYPE p LENGTH 8 DECIMALS 2
      surcharge TYPE p LENGTH 8 DECIMALS 2.

    CLASS-METHODS total_with_tax
      IMPORTING is_fare TYPE ty_fare_input
      RETURNING VALUE(rv_total) TYPE p.
ENDCLASS.

CLASS lcl_fare_calc IMPLEMENTATION.
  METHOD total_with_tax.
    rv_total = is_fare-base_fare + is_fare-surcharge.
  ENDMETHOD.
ENDCLASS.

TYPES: BEGIN OF ty_b,
         carrid    TYPE c LENGTH 3,
         surcharge TYPE p LENGTH 8 DECIMALS 2,
         base_fare TYPE p LENGTH 8 DECIMALS 2,
       END OF ty_b.
FINAL(ls_b) = VALUE ty_b( carrid = 'SQ' surcharge = p`20.00` base_fare = p`100.00` ).
out->write( |sum={ lcl_fare_calc=>total_with_tax( ls_b ) }| ).
"#,
        );
        assert_eq!(res.console.plain_text(), "sum=120");
    }

    #[test]
    fn rap_phase2_parent_child_composition_create_and_read_by_booking() {
        let files = vec![
            SourceFileInput {
                name: "zi_rap_travel_c.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_RAP_Travel_C
  as select from /dmo/travel
  composition [0..*] of ZI_RAP_Booking_C as _Booking
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      customer_id    as CustomerId,
      begin_date     as BeginDate,
      end_date       as EndDate,
      total_price    as TotalPrice,
      currency_code  as CurrencyCode,
      description    as Description,
      overall_status as OverallStatus,
      _Booking
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_rap_booking_c.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_RAP_Booking_C
  as select from /dmo/booking
  association to parent ZI_RAP_Travel_C as _Travel
    on $projection.TravelId = _Travel.TravelId
{
  key travel_id      as TravelId,
  key booking_id     as BookingId,
      booking_date   as BookingDate,
      customer_id    as CustomerId,
      carrier_id     as CarrierId,
      connection_id  as ConnectionId,
      flight_date    as FlightDate,
      flight_price   as FlightPrice,
      currency_code  as CurrencyCode,
      booking_status as BookingStatus,
      _Travel
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_rap_travel_c.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_i_rap_travel_c unique;
strict ( 2 );

define behavior for ZI_RAP_Travel_C alias Travel
persistent table /dmo/travel
lock master
authorization master ( instance )
{
  create;
  update;
  delete;
  field ( readonly, numbering : managed ) TravelId;
  determination setInitialStatus on modify { create; }
  association _Booking { create; }
  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    AgencyId      = agency_id;
    CustomerId    = customer_id;
    BeginDate     = begin_date;
    EndDate       = end_date;
    TotalPrice    = total_price;
    CurrencyCode  = currency_code;
    Description   = description;
    OverallStatus = overall_status;
  }
}

define behavior for ZI_RAP_Booking_C alias Booking
persistent table /dmo/booking
lock dependent by _Travel
authorization dependent by _Travel
{
  update;
  delete;
  field ( readonly ) TravelId;
  field ( readonly, numbering : managed ) BookingId;
  determination setBookingStatus on modify { create; }
  association _Travel;
  mapping for /dmo/booking
  {
    TravelId      = travel_id;
    BookingId     = booking_id;
    BookingDate   = booking_date;
    CustomerId    = customer_id;
    CarrierId     = carrier_id;
    ConnectionId  = connection_id;
    FlightDate    = flight_date;
    FlightPrice   = flight_price;
    CurrencyCode  = currency_code;
    BookingStatus = booking_status;
  }
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zbp_i_rap_travel_c.clas.abap".into(),
                content: r#"
CLASS lhc_travel DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS setInitialStatus FOR DETERMINE ON MODIFY
      IMPORTING keys FOR Travel~setInitialStatus.
    METHODS setBookingStatus FOR DETERMINE ON MODIFY
      IMPORTING keys FOR Booking~setBookingStatus.
ENDCLASS.

CLASS lhc_travel IMPLEMENTATION.
  METHOD setInitialStatus.
    MODIFY ENTITIES OF ZI_RAP_Travel_C IN LOCAL MODE
      ENTITY Travel
      UPDATE FIELDS ( OverallStatus )
      WITH VALUE #( FOR k IN keys ( %tky = k-%tky OverallStatus = 'O' ) ).
  ENDMETHOD.

  METHOD setBookingStatus.
    MODIFY ENTITIES OF ZI_RAP_Travel_C IN LOCAL MODE
      ENTITY Booking
      UPDATE FIELDS ( BookingStatus )
      WITH VALUE #( FOR k IN keys ( %tky = k-%tky BookingStatus = 'N' ) ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_run_comp.abap".into(),
                content: r#"
DATA lt_cba TYPE TABLE FOR CREATE ZI_RAP_Travel_C\_Booking.
lt_cba = VALUE #( (
  %cid_ref = 'NEW_TRV'
  %target  = VALUE #(
    ( %cid = 'B1' BookingDate = '20270501' CustomerId = '000001' CarrierId = 'LH' ConnectionId = '0400' FlightDate = '20270601' FlightPrice = '640.00' CurrencyCode = 'EUR' )
    ( %cid = 'B2' BookingDate = '20270501' CustomerId = '000001' CarrierId = 'SQ' ConnectionId = '0001' FlightDate = '20270605' FlightPrice = '980.00' CurrencyCode = 'EUR' )
  )
) ).

MODIFY ENTITIES OF ZI_RAP_Travel_C
  ENTITY Travel
    CREATE FIELDS ( AgencyId CustomerId BeginDate EndDate TotalPrice CurrencyCode Description )
    WITH VALUE #( ( %cid = 'NEW_TRV' AgencyId = '070001' CustomerId = '000001' BeginDate = '20270601' EndDate = '20270610' TotalPrice = '1620.00' CurrencyCode = 'EUR' Description = `Multi-Leg Trip` ) )
    CREATE BY \_Booking FROM lt_cba
  MAPPED FINAL(ls_mapped)
  FAILED FINAL(ls_failed).

FINAL(lv_tid) = ls_mapped-travel[ 1 ]-TravelId.
DATA lt_links TYPE TABLE FOR READ LINK ZI_RAP_Travel_C\_Booking.

READ ENTITIES OF ZI_RAP_Travel_C
  ENTITY Travel BY \_Booking
  ALL FIELDS WITH VALUE #( ( TravelId = lv_tid ) )
  RESULT FINAL(lt_bookings)
  LINK lt_links.

COMMIT ENTITIES.

SELECT FROM /dmo/booking
  FIELDS booking_id, carrier_id, booking_status
  WHERE travel_id = @lv_tid
  ORDER BY booking_id ASCENDING
  INTO TABLE @FINAL(lt_db_bookings).

out->write( |Trv={ lv_tid } MappedBookings={ lines( ls_mapped-booking ) } ReadBookings={ lines( lt_bookings ) } Links={ lines( lt_links ) } DbRows={ lines( lt_db_bookings ) } First={ lt_db_bookings[ 1 ]-carrier_id }/{ lt_db_bookings[ 1 ]-booking_status } Second={ lt_db_bookings[ 2 ]-carrier_id }/{ lt_db_bookings[ 2 ]-booking_status }| ).
"#
                .into(),
            },
        ];

        let (ws, opt_res) = run_sources(&files, VmConfig::default(), false);
        assert!(
            ws.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            ws.diagnostics
        );
        let res = opt_res.unwrap();
        assert!(res.runtime_error.is_none(), "{:?}", res.runtime_error);
        assert_eq!(
            res.console.plain_text(),
            "Trv=00000007 MappedBookings=2 ReadBookings=2 Links=2 DbRows=2 First=LH/N Second=SQ/N"
        );

        // Also verify Time-Travel Debugger `/h` captures both `ZI_RAP_TRAVEL_C` and `ZI_RAP_BOOKING_C` in RAP buffer!
        let prog = compile_workspace(&ws);
        let mut dbg_vm = Vm::new(&prog, VmConfig::default());
        let trace = dbg_vm.execute_with_trace(false, 500);
        assert!(
            trace.steps.iter().any(|s| {
                s.rap_buffer
                    .iter()
                    .any(|b| b.entity_name == "ZI_RAP_BOOKING_C" && b.created_count == 2)
            }),
            "expected child ZI_RAP_BOOKING_C in Time-Travel RAP buffer!"
        );
    }

    #[test]
    fn rap_phase2_managed_draft_edit_prepare_activate_and_discard() {
        let files = vec![
            SourceFileInput {
                name: "zi_rap_travel_d.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_RAP_Travel_D
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      customer_id    as CustomerId,
      begin_date     as BeginDate,
      end_date       as EndDate,
      total_price    as TotalPrice,
      currency_code  as CurrencyCode,
      description    as Description,
      overall_status as OverallStatus
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_rap_travel_d.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_i_rap_travel_d unique;
strict ( 2 );
with draft;

define behavior for ZI_RAP_Travel_D alias Travel
persistent table /dmo/travel
draft table zrap_d_travel
lock master total etag BeginDate
authorization master ( instance )
{
  create;
  update;
  delete;
  field ( readonly, numbering : managed ) TravelId;
  validation validateDates on save { create; update; field BeginDate, EndDate; }
  draft action Edit;
  draft action Activate optimized;
  draft action Discard;
  draft action Resume;
  draft determine action Prepare
  {
    validation validateDates;
  }
  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    AgencyId      = agency_id;
    CustomerId    = customer_id;
    BeginDate     = begin_date;
    EndDate       = end_date;
    TotalPrice    = total_price;
    CurrencyCode  = currency_code;
    Description   = description;
    OverallStatus = overall_status;
  }
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zbp_i_rap_travel_d.clas.abap".into(),
                content: r#"
CLASS lhc_travel DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS validateDates FOR VALIDATE ON SAVE
      IMPORTING keys FOR Travel~validateDates.
ENDCLASS.

CLASS lhc_travel IMPLEMENTATION.
  METHOD validateDates.
    READ ENTITIES OF ZI_RAP_Travel_D IN LOCAL MODE
      ENTITY Travel
      FIELDS ( BeginDate EndDate )
      WITH CORRESPONDING #( keys )
      RESULT FINAL(lt_travels).

    LOOP AT lt_travels INTO FINAL(ls_trv).
      IF ls_trv-EndDate < ls_trv-BeginDate.
        APPEND VALUE #( %tky = ls_trv-%tky %fail = `END_BEFORE_BEGIN` ) TO failed-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_run_draft.abap".into(),
                content: r#"
" 1. Edit active Travel 00000001 into Draft (%is_draft = if_abap_behv=>mk-on = '01')
MODIFY ENTITIES OF ZI_RAP_Travel_D
  ENTITY Travel
  EXECUTE Edit FROM VALUE #( ( TravelId = '00000001' ) )
  MAPPED FINAL(ls_edit_map).

FINAL(ls_draft_tky) = ls_edit_map-travel[ 1 ]-%tky.
out->write( |DraftFlag={ ls_draft_tky-%is_draft } EqMkOn={ ls_draft_tky-%is_draft = if_abap_behv=>mk-on }| ).

" 2. Modify draft with INVALID dates first and verify Prepare catches it without touching active DB
MODIFY ENTITIES OF ZI_RAP_Travel_D
  ENTITY Travel
  UPDATE FIELDS ( BeginDate EndDate Description )
  WITH VALUE #( ( %tky = ls_draft_tky BeginDate = '20271010' EndDate = '20271001' Description = `Draft V2` ) ).

COMMIT ENTITIES.
SELECT SINGLE description FROM /dmo/travel WHERE travel_id = '00000001' INTO @FINAL(lv_active_before).

MODIFY ENTITIES OF ZI_RAP_Travel_D
  ENTITY Travel
  EXECUTE Prepare FROM VALUE #( ( %tky = ls_draft_tky ) )
  FAILED FINAL(ls_prep_fail).
out->write( |PrepInvalidFailed={ lines( ls_prep_fail-travel ) } ActiveChangedEarly={ lv_active_before = `Draft V2` }| ).

" 3. Fix dates on draft, Prepare -> 0 failures, Activate + COMMIT ENTITIES -> promotes to active DB!
MODIFY ENTITIES OF ZI_RAP_Travel_D
  ENTITY Travel
  UPDATE FIELDS ( EndDate )
  WITH VALUE #( ( %tky = ls_draft_tky EndDate = '20271020' ) ).

MODIFY ENTITIES OF ZI_RAP_Travel_D
  ENTITY Travel
  EXECUTE Activate FROM VALUE #( ( %tky = ls_draft_tky ) )
  MAPPED FINAL(ls_act_map)
  FAILED FINAL(ls_act_fail).
COMMIT ENTITIES.

SELECT SINGLE description FROM /dmo/travel WHERE travel_id = '00000001' INTO @FINAL(lv_active_after).
out->write( |ActFlag={ ls_act_map-travel[ 1 ]-%is_draft } ActFail={ lines( ls_act_fail-travel ) } ActiveAfter={ lv_active_after }| ).

" 4. Edit Travel 00000002 -> Discard -> READ WITH CHANGES must place discarded draft in FAILED (not RESULT)!
MODIFY ENTITIES OF ZI_RAP_Travel_D
  ENTITY Travel
  EXECUTE Edit FROM VALUE #( ( TravelId = '00000002' ) )
  MAPPED FINAL(ls_edit2).
FINAL(ls_d2_tky) = ls_edit2-travel[ 1 ]-%tky.

MODIFY ENTITIES OF ZI_RAP_Travel_D
  ENTITY Travel
  EXECUTE Discard FROM VALUE #( ( %tky = ls_d2_tky ) ).

DATA lt_chg TYPE TABLE FOR READ CHANGES ZI_RAP_Travel_D.
READ ENTITIES OF ZI_RAP_Travel_D IN LOCAL MODE
  ENTITY Travel WITH CHANGES
  ALL FIELDS WITH VALUE #( ( %tky = ls_d2_tky ) )
  RESULT lt_chg
  FAILED FINAL(ls_disc_fail).

out->write( |DiscardedResult={ lines( lt_chg ) } DiscardedFailed={ lines( ls_disc_fail-travel ) }| ).
"#
                .into(),
            },
        ];

        let (ws, opt_res) = run_sources(&files, VmConfig::default(), false);
        assert!(
            ws.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            ws.diagnostics
        );
        let res = opt_res.unwrap();
        assert!(res.runtime_error.is_none(), "{:?}", res.runtime_error);
        assert_eq!(
            res.console.plain_text(),
            "DraftFlag=01 EqMkOn=X\nPrepInvalidFailed=1 ActiveChangedEarly=\nActFlag=00 ActFail=0 ActiveAfter=Draft V2\nDiscardedResult=0 DiscardedFailed=1"
        );
    }

    #[test]
    fn sandbox_clamps_fuel_and_heap_config_to_hard_ceilings() {
        let clamped = VmConfig {
            max_fuel: u64::MAX,
            max_heap_objects: usize::MAX,
        }
        .clamped();
        assert_eq!(clamped.max_fuel, HARD_MAX_FUEL);
        assert_eq!(clamped.max_heap_objects, HARD_MAX_HEAP_OBJECTS);

        let (_, opt_res) = run_sources(
            &[SourceFileInput {
                name: "z_loop.abap".into(),
                content: "DO.\nENDDO.".into(),
            }],
            VmConfig {
                max_fuel: u64::MAX,
                max_heap_objects: usize::MAX,
            },
            false,
        );
        let res = opt_res.unwrap();
        let err = res.runtime_error.expect("expected fuel limit error");
        assert_eq!(err.exception_class, "CX_ABAP_PLAYGROUND_FUEL_LIMIT");
        assert!(res.fuel_used <= HARD_MAX_FUEL);
    }

    #[test]
    fn sandbox_enforces_console_output_and_db_row_limits() {
        let (_, opt_console) = run_sources(
            &[SourceFileInput {
                name: "z_spam.abap".into(),
                content: "DO 1100 TIMES.\n  out->write( sy-index ).\nENDDO.".into(),
            }],
            VmConfig::default(),
            false,
        );
        let console_res = opt_console.unwrap();
        assert!(console_res.runtime_error.is_none());
        assert_eq!(console_res.console.entries.len(), MAX_CONSOLE_ENTRIES + 1);
        assert!(
            console_res
                .console
                .plain_text()
                .contains("Console output truncated")
        );

        let db_code = format!(
            r#"
DATA lt_rows TYPE STANDARD TABLE OF /dmo/travel WITH EMPTY KEY.
DO {} TIMES.
  APPEND VALUE #( travel_id = sy-index description = `Bulk` ) TO lt_rows.
ENDDO.
INSERT /dmo/travel FROM TABLE @lt_rows.
"#,
            MAX_DB_TABLE_ROWS + 10
        );
        let (_, opt_db) = run_sources(
            &[SourceFileInput {
                name: "z_bulk_db.abap".into(),
                content: db_code,
            }],
            VmConfig {
                max_fuel: HARD_MAX_FUEL,
                ..VmConfig::default()
            },
            false,
        );
        let db_res = opt_db.unwrap();
        let err = db_res.runtime_error.expect("expected DB row limit error");
        assert_eq!(err.exception_class, "CX_ABAP_PLAYGROUND_DB_LIMIT");
    }

    #[test]
    fn ms01_script_invoke_typed_params_context_and_uuid_entropy() {
        let abap = r#"
CLASS zcl_pricing_rules DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    TYPES: BEGIN OF ty_quote,
             order_id     TYPE string,
             net_total    TYPE p LENGTH 8 DECIMALS 2,
             discount_pct TYPE i,
             priced_by    TYPE string,
             priced_on    TYPE d,
           END OF ty_quote.

    CLASS-METHODS calculate_quote
      IMPORTING iv_unit_price TYPE p
                iv_quantity   TYPE i
                out           TYPE REF TO if_oo_adt_classrun_out OPTIONAL
      EXPORTING ev_tier       TYPE string
      CHANGING  cv_note       TYPE string
      RETURNING VALUE(rs_out) TYPE ty_quote.
ENDCLASS.

CLASS zcl_pricing_rules IMPLEMENTATION.
  METHOD calculate_quote.
    DATA(lv_disc) = COND i( WHEN iv_quantity >= 10 THEN 15
                            WHEN iv_quantity >= 5  THEN 10
                            ELSE 0 ).
    DATA(lv_gross) = iv_unit_price * iv_quantity.
    DATA(lv_net) = lv_gross - ( lv_gross * lv_disc / 100 ).
    ev_tier = COND string( WHEN lv_disc >= 15 THEN `GOLD`
                           WHEN lv_disc >= 10 THEN `SILVER`
                           ELSE `STANDARD` ).
    cv_note = |{ cv_note } [priced:{ ev_tier }]|.
    out->write( |Quoted qty={ iv_quantity } tier={ ev_tier }| ).
    rs_out = VALUE ty_quote(
      order_id     = cl_system_uuid=>create_uuid_c36_static( )
      net_total    = lv_net
      discount_pct = lv_disc
      priced_by    = cl_abap_context_info=>get_user_technical_name( )
      priced_on    = cl_abap_context_info=>get_system_date( )
    ).
  ENDMETHOD.
ENDCLASS.
"#;
        let ws = lower_workspace(&[SourceFileInput {
            name: "zcl_pricing_rules.clas.abap".into(),
            content: abap.into(),
        }]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);

        let ctx1 = RuntimeContext {
            uname: Some("ALICE".into()),
            datum: Some("20261228".into()),
            uuid_seed: Some(42),
            seed_dmo: false,
            ..RuntimeContext::default()
        };
        let mut params = std::collections::HashMap::new();
        params.insert("unitPrice".into(), serde_json::json!(20.00));
        params.insert("quantity".into(), serde_json::json!(10));
        params.insert("note".into(), serde_json::json!("CAP-Order"));

        let mut vm1 = Vm::with_context(&prog, VmConfig::default(), &ctx1);
        let r1 = vm1.invoke_script_method(
            "zcl_pricing_rules",
            "calculate_quote",
            &params,
            JsonKeyMode::CamelCase,
        );
        assert!(r1.ok, "{:?}", r1.runtime_error);
        let ret1 = r1.returning.as_ref().unwrap();
        assert_eq!(ret1["netTotal"], serde_json::json!(170.0));
        assert_eq!(ret1["discountPct"], serde_json::json!(15));
        assert_eq!(ret1["pricedBy"], serde_json::json!("ALICE"));
        assert_eq!(ret1["pricedOn"], serde_json::json!("2026-12-28"));
        assert_eq!(r1.exporting["evTier"], serde_json::json!("GOLD"));
        assert_eq!(
            r1.changing["cvNote"],
            serde_json::json!("CAP-Order [priced:GOLD]")
        );
        assert_eq!(r1.plain_console, "Quoted qty=10 tier=GOLD");

        // Different uuid_seed produces a distinct RFC 4122 UUID
        let ctx2 = RuntimeContext {
            uuid_seed: Some(99999),
            ..ctx1
        };
        let mut vm2 = Vm::with_context(&prog, VmConfig::default(), &ctx2);
        let r2 = vm2.invoke_script_method(
            "zcl_pricing_rules",
            "calculate_quote",
            &params,
            JsonKeyMode::CamelCase,
        );
        assert!(r2.ok);
        assert_ne!(
            ret1["orderId"].as_str(),
            r2.returning.as_ref().unwrap()["orderId"].as_str()
        );
    }

    #[test]
    fn ms02_custom_cap_tables_select_dml_and_exact_table_deltas() {
        use abap_cloud_hir::{ExternalColumnDef, ExternalTableDef, lower_workspace_with_tables};

        let books_schema = ExternalTableDef {
            name: "BOOKS".into(),
            external_name: Some("BookshopService.Books".into()),
            key_fields: vec!["ID".into()],
            columns: vec![
                ExternalColumnDef {
                    name: "ID".into(),
                    external_name: Some("ID".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: true,
                },
                ExternalColumnDef {
                    name: "TITLE".into(),
                    external_name: Some("title".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: false,
                },
                ExternalColumnDef {
                    name: "STOCK".into(),
                    external_name: Some("stock".into()),
                    col_type: "int4".into(),
                    length: None,
                    decimals: None,
                    key: false,
                },
                ExternalColumnDef {
                    name: "PRICE".into(),
                    external_name: Some("price".into()),
                    col_type: "packed".into(),
                    length: Some(8),
                    decimals: Some(2),
                    key: false,
                },
            ],
        }
        .to_ddic_schema();

        let orders_schema = ExternalTableDef {
            name: "ORDERS".into(),
            external_name: Some("BookshopService.Orders".into()),
            key_fields: vec!["ID".into()],
            columns: vec![
                ExternalColumnDef {
                    name: "ID".into(),
                    external_name: Some("ID".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: true,
                },
                ExternalColumnDef {
                    name: "BOOK_ID".into(),
                    external_name: Some("book_ID".into()),
                    col_type: "string".into(),
                    length: None,
                    decimals: None,
                    key: false,
                },
                ExternalColumnDef {
                    name: "QUANTITY".into(),
                    external_name: Some("quantity".into()),
                    col_type: "int4".into(),
                    length: None,
                    decimals: None,
                    key: false,
                },
                ExternalColumnDef {
                    name: "TOTAL_PRICE".into(),
                    external_name: Some("totalPrice".into()),
                    col_type: "packed".into(),
                    length: Some(8),
                    decimals: Some(2),
                    key: false,
                },
            ],
        }
        .to_ddic_schema();

        let abap = r#"
CLASS zcl_bookshop DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    TYPES: BEGIN OF ty_receipt,
             order_id    TYPE string,
             total_price TYPE p LENGTH 8 DECIMALS 2,
             stock_left  TYPE i,
           END OF ty_receipt.

    CLASS-METHODS submit_order
      IMPORTING iv_book_id  TYPE string
                iv_quantity TYPE i
      RETURNING VALUE(rs_receipt) TYPE ty_receipt.
ENDCLASS.

CLASS zcl_bookshop IMPLEMENTATION.
  METHOD submit_order.
    SELECT SINGLE id, title, stock, price
      FROM books
      WHERE id = @iv_book_id
      INTO @DATA(ls_book).
    IF sy-subrc <> 0.
      RAISE EXCEPTION TYPE cx_sy_itab_line_not_found.
    ENDIF.

    DATA(lv_new_stock) = ls_book-stock - iv_quantity.
    UPDATE books SET stock = @lv_new_stock WHERE id = @iv_book_id.

    DATA(lv_total) = ls_book-price * iv_quantity.
    DATA ls_order TYPE orders.
    ls_order-id = `ORD-100`.
    ls_order-book_id = iv_book_id.
    ls_order-quantity = iv_quantity.
    ls_order-total_price = lv_total.
    INSERT orders FROM @ls_order.

    rs_receipt = VALUE ty_receipt(
      order_id    = ls_order-id
      total_price = lv_total
      stock_left  = lv_new_stock
    ).
  ENDMETHOD.
ENDCLASS.
"#;

        let ws = lower_workspace_with_tables(
            &[SourceFileInput {
                name: "zcl_bookshop.clas.abap".into(),
                content: abap.into(),
            }],
            &[books_schema, orders_schema],
        );
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);

        let prog = compile_workspace(&ws);
        let ctx = RuntimeContext {
            seed_dmo: false,
            ..RuntimeContext::default()
        };
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &ctx);

        let mut snapshots = std::collections::HashMap::new();
        snapshots.insert(
            "BookshopService.Books".into(),
            vec![
                serde_json::json!({ "ID": "B1", "title": "Clean ABAP", "stock": 12, "price": 49.50 }),
                serde_json::json!({ "ID": "B2", "title": "CAP Guide", "stock": 5, "price": 39.00 }),
            ],
        );
        snapshots.insert("BookshopService.Orders".into(), vec![]);
        vm.load_table_rows(&snapshots);

        let mut params = std::collections::HashMap::new();
        params.insert("bookId".into(), serde_json::json!("B1"));
        params.insert("quantity".into(), serde_json::json!(3));

        let res = vm.invoke_script_method(
            "zcl_bookshop",
            "submit_order",
            &params,
            JsonKeyMode::CamelCase,
        );
        assert!(res.ok, "{:?}", res.runtime_error);
        let ret = res.returning.as_ref().unwrap();
        assert_eq!(ret["orderId"], serde_json::json!("ORD-100"));
        assert_eq!(ret["totalPrice"], serde_json::json!(148.5));
        assert_eq!(ret["stockLeft"], serde_json::json!(9));

        assert_eq!(res.table_deltas.len(), 2);
        let books_delta = res
            .table_deltas
            .iter()
            .find(|d| d.table == "BOOKS")
            .unwrap();
        assert_eq!(
            books_delta.external_name.as_deref(),
            Some("BookshopService.Books")
        );
        assert_eq!(books_delta.updated.len(), 1);
        assert_eq!(books_delta.updated[0]["ID"], serde_json::json!("B1"));
        assert_eq!(books_delta.updated[0]["stock"], serde_json::json!(9));

        let orders_delta = res
            .table_deltas
            .iter()
            .find(|d| d.table == "ORDERS")
            .unwrap();
        assert_eq!(orders_delta.inserted.len(), 1);
        assert_eq!(orders_delta.inserted[0]["book_ID"], serde_json::json!("B1"));
        assert_eq!(
            orders_delta.inserted[0]["totalPrice"],
            serde_json::json!(148.5)
        );
    }

    #[test]
    fn ms03_http_service_extension_get_post_headers_query_and_json() {
        let abap = r#"
CLASS zcl_http_echo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_http_service_extension.
ENDCLASS.

CLASS zcl_http_echo IMPLEMENTATION.
  METHOD if_http_service_extension~handle_request.
    DATA(lv_method) = request->get_method( ).
    DATA(lv_path)   = request->get_uri_path( ).
    DATA(lv_name)   = request->get_form_field( i_name = 'name' ).
    DATA(lv_hdr)    = request->get_header_field( i_name = 'x-tenant' ).

    response->set_status( i_code = 201 i_reason = 'Created' ).
    response->set_content_type( 'application/json' ).
    response->set_header_field( i_name = 'X-Abap-User' i_value = cl_abap_context_info=>get_user_technical_name( ) ).
    response->set_text( |\{"method":"{ lv_method }","path":"{ lv_path }","name":"{ lv_name }","tenant":"{ lv_hdr }","body":"{ request->get_text( ) }"\}| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let ws = lower_workspace(&[SourceFileInput {
            name: "zcl_http_echo.clas.abap".into(),
            content: abap.into(),
        }]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);

        let prog = compile_workspace(&ws);
        assert_eq!(prog.http_handler_classes(), vec!["ZCL_HTTP_ECHO"]);

        let ctx = RuntimeContext {
            uname: Some("SVC_USER".into()),
            seed_dmo: false,
            ..RuntimeContext::default()
        };
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &ctx);

        let req = HttpRequestData {
            method: "POST".into(),
            path: "/api/v1/hello".into(),
            query: std::collections::HashMap::from([("name".into(), "CAP".into())]),
            headers: std::collections::HashMap::from([("X-Tenant".into(), "t01".into())]),
            body: "ping".into(),
        };
        let res = vm.handle_http_request(None, &req, JsonKeyMode::CamelCase);
        assert!(res.ok, "{:?}", res.runtime_error);
        assert_eq!(res.response.status, 201);
        assert_eq!(
            res.response.headers.get("Content-Type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            res.response.headers.get("X-Abap-User").map(String::as_str),
            Some("SVC_USER")
        );
        let parsed: serde_json::Value = serde_json::from_str(&res.response.body).unwrap();
        assert_eq!(parsed["method"], "POST");
        assert_eq!(parsed["path"], "/api/v1/hello");
        assert_eq!(parsed["name"], "CAP");
        assert_eq!(parsed["tenant"], "t01");
        assert_eq!(parsed["body"], "ping");
    }

    #[test]
    fn p2_01_static_table_access_analyzer_separates_reads_writes_and_expands_cds_views() {
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_LowStockBooks as select from books {
  key id as Id,
      stock as Stock
} where stock < 5
"#;
        let abap = r#"
CLASS zcl_stock_mgr DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS reorder_and_log.
    CLASS-METHODS log_only IMPORTING iv_id TYPE string.
ENDCLASS.

CLASS zcl_stock_mgr IMPLEMENTATION.
  METHOD reorder_and_log.
    SELECT id, stock FROM zi_lowstockbooks INTO TABLE @DATA(lt_low).
    LOOP AT lt_low INTO DATA(ls_row).
      UPDATE books SET stock = 20 WHERE id = @ls_row-id.
      DATA ls_ord TYPE orders.
      ls_ord-id = ls_row-id.
      INSERT orders FROM @ls_ord.
    ENDLOOP.
  ENDMETHOD.

  METHOD log_only.
    DATA ls_ord TYPE orders.
    ls_ord-id = iv_id.
    INSERT orders FROM @ls_ord.
  ENDMETHOD.
ENDCLASS.
"#;
        use abap_cloud_hir::{ExternalColumnDef, ExternalTableDef, lower_workspace_with_tables};
        let mk_tbl = |name: &str| {
            ExternalTableDef {
                name: name.into(),
                external_name: None,
                key_fields: vec!["ID".into()],
                columns: vec![
                    ExternalColumnDef {
                        name: "ID".into(),
                        external_name: None,
                        col_type: "string".into(),
                        length: None,
                        decimals: None,
                        key: true,
                    },
                    ExternalColumnDef {
                        name: "STOCK".into(),
                        external_name: None,
                        col_type: "int4".into(),
                        length: None,
                        decimals: None,
                        key: false,
                    },
                ],
            }
            .to_ddic_schema()
        };
        let ws = lower_workspace_with_tables(
            &[
                SourceFileInput {
                    name: "zi_lowstockbooks.ddls.asddls".into(),
                    content: cds.into(),
                },
                SourceFileInput {
                    name: "zcl_stock_mgr.clas.abap".into(),
                    content: abap.into(),
                },
            ],
            &[mk_tbl("BOOKS"), mk_tbl("ORDERS")],
        );
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);

        let a1 = analyze_method_table_access(&prog, "zcl_stock_mgr", "reorder_and_log");
        assert_eq!(a1.reads, vec!["BOOKS"]);
        assert_eq!(a1.writes, vec!["BOOKS", "ORDERS"]);

        // Write-only method must have EMPTY `reads` so CAP skips SELECT.from(Orders)!
        let a2 = analyze_method_table_access(&prog, "zcl_stock_mgr", "log_only");
        assert!(a2.reads.is_empty());
        assert_eq!(a2.writes, vec!["ORDERS"]);
    }

    #[test]
    fn p2_02_query_plan_to_parameterized_sql_for_sqlite_postgres_and_hana() {
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_CarrierStats
  with parameters p_curr : abap.cuky(5)
  as select from /dmo/flight as f
    inner join /dmo/carrier as c on f.carrier_id = c.carrier_id
{
  key c.carrier_id          as CarrierId,
      c.name                as CarrierName,
      count( * )            as FlightCount,
      sum( f.price )        as TotalRevenue
}
where f.currency_code = $parameters.p_curr
group by c.carrier_id, c.name
"#;
        let ws = lower_workspace(&[SourceFileInput {
            name: "zi_carrierstats.ddls.asddls".into(),
            content: cds.into(),
        }]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let view = &ws.cds_views[0];
        let mut params = std::collections::HashMap::new();
        params.insert(
            "P_CURR".into(),
            abap_cloud_value::AbapValue::Str(std::rc::Rc::from("EUR")),
        );

        let sqlite = compile_query_plan_to_sql(&view.query, SqlDialect::Sqlite, &params).unwrap();
        assert!(sqlite.sql.contains("INNER JOIN \"/DMO/CARRIER\" AS \"C\""));
        assert!(sqlite.sql.contains("WHERE \"F\".\"CURRENCY_CODE\" = ?"));
        assert!(
            sqlite
                .sql
                .contains("GROUP BY \"C\".\"CARRIER_ID\", \"C\".\"NAME\"")
        );
        assert_eq!(sqlite.params, vec![SqlParam::Text("EUR".into())]);

        let pg = compile_query_plan_to_sql(&view.query, SqlDialect::Postgres, &params).unwrap();
        assert!(pg.sql.contains("WHERE \"F\".\"CURRENCY_CODE\" = $1"));

        let hana = compile_query_plan_to_sql(&view.query, SqlDialect::Hana, &params).unwrap();
        assert!(hana.sql.contains("WHERE \"F\".\"CURRENCY_CODE\" = ?"));

        // Verify DDL generation across dialects
        let schema = &abap_cloud_hir::builtin_dmo_schemas()[2]; // /DMO/FLIGHT
        let ddl_sqlite = compile_create_table_ddl(schema, SqlDialect::Sqlite);
        let ddl_pg = compile_create_table_ddl(schema, SqlDialect::Postgres);
        let ddl_hana = compile_create_table_ddl(schema, SqlDialect::Hana);
        assert!(
            ddl_sqlite.contains("PRIMARY KEY (\"CARRIER_ID\", \"CONNECTION_ID\", \"FLIGHT_DATE\")")
        );
        assert!(ddl_pg.contains("\"PRICE\" NUMERIC(15, 2)"));
        assert!(ddl_hana.contains("\"PRICE\" DECIMAL(15, 2)"));
    }

    #[test]
    fn p3_01_srvd_odata_v4_with_dcl_authorization_and_managed_rap_crud_actions() {
        let files = vec![
            SourceFileInput {
                name: "zi_o4_travel.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #CHECK
define root view entity ZI_O4_Travel
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      customer_id    as CustomerId,
      begin_date     as BeginDate,
      end_date       as EndDate,
      total_price    as TotalPrice,
      currency_code  as CurrencyCode,
      description    as Description,
      overall_status as OverallStatus
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_o4_travel.bdef.asbdef".into(),
                content: r#"
managed implementation in class zbp_i_o4_travel unique;
strict ( 2 );

define behavior for ZI_O4_Travel alias Travel
persistent table /dmo/travel
lock master
authorization master ( instance )
{
  create;
  update;
  delete;
  field ( readonly, numbering : managed ) TravelId;
  action acceptTravel result [1] $self;
  determination setInitialStatus on modify { create; }
  validation validateDates on save { create; update; field BeginDate, EndDate; }
  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    AgencyId      = agency_id;
    CustomerId    = customer_id;
    BeginDate     = begin_date;
    EndDate       = end_date;
    TotalPrice    = total_price;
    CurrencyCode  = currency_code;
    Description   = description;
    OverallStatus = overall_status;
  }
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zbp_i_o4_travel.clas.abap".into(),
                content: r#"
CLASS zbp_i_o4_travel DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_o4_travel.
ENDCLASS.
CLASS zbp_i_o4_travel IMPLEMENTATION.
ENDCLASS.

CLASS lhc_travel DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS setInitialStatus FOR DETERMINE ON MODIFY
      IMPORTING keys FOR Travel~setInitialStatus.
    METHODS validateDates FOR VALIDATE ON SAVE
      IMPORTING keys FOR Travel~validateDates.
    METHODS acceptTravel FOR MODIFY
      IMPORTING keys FOR ACTION Travel~acceptTravel RESULT result.
ENDCLASS.

CLASS lhc_travel IMPLEMENTATION.
  METHOD setInitialStatus.
    READ ENTITIES OF zi_o4_travel IN LOCAL MODE
      ENTITY Travel FIELDS ( OverallStatus ) WITH CORRESPONDING #( keys )
      RESULT DATA(lt_travels).
    MODIFY ENTITIES OF zi_o4_travel IN LOCAL MODE
      ENTITY Travel UPDATE FIELDS ( OverallStatus )
      WITH VALUE #( FOR ls IN lt_travels ( %tky = ls-%tky OverallStatus = 'O' ) ).
  ENDMETHOD.

  METHOD validateDates.
    READ ENTITIES OF zi_o4_travel IN LOCAL MODE
      ENTITY Travel FIELDS ( BeginDate EndDate ) WITH CORRESPONDING #( keys )
      RESULT DATA(lt_travels).
    LOOP AT lt_travels INTO DATA(ls_t).
      IF ls_t-EndDate < ls_t-BeginDate.
        APPEND VALUE #( %tky = ls_t-%tky ) TO failed-travel.
        APPEND VALUE #( %tky = ls_t-%tky
                        %msg = new_message_with_text( text = `End date cannot precede begin date` ) )
               TO reported-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.

  METHOD acceptTravel.
    MODIFY ENTITIES OF zi_o4_travel IN LOCAL MODE
      ENTITY Travel UPDATE FIELDS ( OverallStatus )
      WITH VALUE #( FOR k IN keys ( %tky = k-%tky OverallStatus = 'A' ) ).
    READ ENTITIES OF zi_o4_travel IN LOCAL MODE
      ENTITY Travel ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT DATA(lt_updated).
    result = VALUE #( FOR ls IN lt_updated ( %tky = ls-%tky %param = ls ) ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
            SourceFileInput {
                name: "zui_o4_travel.srvd.assrvd".into(),
                content: r#"
@EndUserText.label: 'Travel OData V4 Service'
define service ZUI_O4_Travel {
  expose ZI_O4_Travel as Travel;
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_o4_travel.dcls.asdcls".into(),
                content: r#"
@MappingRole: true
define role ZI_O4_Travel {
  grant select on ZI_O4_Travel
    where OverallStatus <> 'X' and ( AgencyId ) = aspect pfcg_auth( ZAGENCY, AGENCY, ACTVT = '03' );
}
"#
                .into(),
            },
        ];

        let ws = lower_workspace(&files);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);

        let svcs = prog.odata_services();
        assert_eq!(svcs.len(), 1);
        assert_eq!(svcs[0].base_path, "/odata/v4/ZUI_O4_Travel");
        assert!(svcs[0].entities[0].has_bdef);
        assert!(svcs[0].entities[0].has_dcl);

        // 1. Unauthorized user (no roles) sees 0 Travel rows via DCL!
        let mut vm_unauth =
            Vm::with_context(&prog, VmConfig::default(), &RuntimeContext::default());
        let unauth_res = vm_unauth.handle_odata_request(
            None,
            &HttpRequestData {
                method: "GET".into(),
                path: "/odata/v4/ZUI_O4_Travel/Travel".into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(unauth_res.response.status, 200);
        let unauth_json: serde_json::Value =
            serde_json::from_str(&unauth_res.response.body).unwrap();
        assert_eq!(unauth_json["value"].as_array().unwrap().len(), 0);

        // 2. Authorized user for Agency 070001 with ACTVT=03
        let auth_ctx = RuntimeContext {
            uname: Some("AGENT_01".into()),
            roles: vec!["ZAGENCY:AGENCY=070001,ACTVT=03".into()],
            ..RuntimeContext::default()
        };
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &auth_ctx);

        // 2a. Service document & $metadata
        let doc = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "GET".into(),
                path: "/odata/v4/ZUI_O4_Travel/".into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(doc.response.status, 200);
        assert!(doc.response.body.contains("\"url\":\"Travel\""));

        let meta = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "GET".into(),
                path: "/odata/v4/ZUI_O4_Travel/$metadata".into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(meta.response.status, 200);
        assert!(meta.response.body.contains(r#"<EntitySet Name="Travel""#));
        assert!(meta.response.body.contains(r#"IsBound="true""#));

        // 2b. Collection GET with $filter + $orderby + $count=true (DCL restricts to agency 070001!)
        let list = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "GET".into(),
                path: "/odata/v4/ZUI_O4_Travel/Travel".into(),
                query: std::collections::HashMap::from([
                    ("$filter".into(), "CurrencyCode eq 'EUR'".into()),
                    ("$orderby".into(), "TotalPrice desc".into()),
                    ("$count".into(), "true".into()),
                ]),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(list.response.status, 200);
        let list_json: serde_json::Value = serde_json::from_str(&list.response.body).unwrap();
        let arr = list_json["value"].as_array().unwrap();
        assert!(!arr.is_empty());
        assert!(
            arr.iter()
                .all(|r| r["agencyId"] == "070001" && r["currencyCode"] == "EUR")
        );
        assert_eq!(list_json["@odata.count"], serde_json::json!(arr.len()));

        // 2c. POST with invalid dates triggers RAP validation -> 400 Bad Request
        let bad_post = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: "/odata/v4/ZUI_O4_Travel/Travel".into(),
                body: serde_json::json!({
                    "agencyId": "070001",
                    "customerId": "000001",
                    "beginDate": "2027-06-10",
                    "endDate": "2027-06-01",
                    "totalPrice": 500.0,
                    "currencyCode": "EUR",
                    "description": "Invalid dates"
                })
                .to_string(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(bad_post.response.status, 400);
        assert!(
            bad_post
                .response
                .body
                .contains("End date cannot precede begin date")
        );

        // 2d. Valid POST runs RAP managed numbering + determination (OverallStatus = 'O') -> 201 Created!
        let good_post = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: "/odata/v4/ZUI_O4_Travel/Travel".into(),
                body: serde_json::json!({
                    "agencyId": "070001",
                    "customerId": "000001",
                    "beginDate": "2027-06-01",
                    "endDate": "2027-06-10",
                    "totalPrice": 999.50,
                    "currencyCode": "EUR",
                    "description": "OData V4 Trip"
                })
                .to_string(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(
            good_post.response.status, 201,
            "{}",
            good_post.response.body
        );
        let created: serde_json::Value = serde_json::from_str(&good_post.response.body).unwrap();
        let new_id = created["travelId"].as_str().unwrap().to_string();
        assert_eq!(created["overallStatus"], "O");

        // 2e. Bound RAP Action `POST /Travel('<id>')/acceptTravel` -> OverallStatus = 'A'!
        let act_res = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: format!("/odata/v4/ZUI_O4_Travel/Travel('{new_id}')/acceptTravel"),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(act_res.response.status, 200, "{}", act_res.response.body);
        let accepted: serde_json::Value = serde_json::from_str(&act_res.response.body).unwrap();
        assert_eq!(accepted["overallStatus"], "A");

        // 2f. DELETE -> 204 No Content
        let del_res = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "DELETE".into(),
                path: format!("/odata/v4/ZUI_O4_Travel/Travel('{new_id}')"),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(del_res.response.status, 204);
    }

    #[test]
    fn p4_01_outbound_http_client_stubs_async_replay_and_multi_dialect_delta_sql() {
        let abap = r#"
CLASS zcl_fx_client DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    TYPES: BEGIN OF ty_fx,
             rate TYPE p LENGTH 8 DECIMALS 4,
           END OF ty_fx.
    CLASS-METHODS convert_eur
      IMPORTING iv_amount TYPE i
      RETURNING VALUE(rv_usd) TYPE p.
ENDCLASS.

CLASS zcl_fx_client IMPLEMENTATION.
  METHOD convert_eur.
    DATA(lo_dest) = cl_http_destination_provider=>create_by_cloud_destination( i_name = 'FX_API' ).
    DATA(lo_client) = cl_web_http_client_manager=>create_by_http_destination( lo_dest ).
    DATA(lo_req) = lo_client->get_http_request( ).
    lo_req->set_uri_path( '/v1/latest' ).
    lo_req->set_query( 'base=EUR&to=USD' ).
    lo_req->set_header_field( i_name = 'Accept' i_value = 'application/json' ).
    DATA(lo_resp) = lo_client->execute( i_method = if_web_http_client=>get ).
    DATA(lv_body) = lo_resp->get_text( ).
    lo_client->close( ).

    DATA ls_fx TYPE ty_fx.
    /ui2/cl_json=>deserialize( EXPORTING json = lv_body CHANGING data = ls_fx ).
    rv_usd = iv_amount * ls_fx-rate.
  ENDMETHOD.
ENDCLASS.
"#;
        let ws = lower_workspace(&[SourceFileInput {
            name: "zcl_fx_client.clas.abap".into(),
            content: abap.into(),
        }]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);

        let mut params = std::collections::HashMap::new();
        params.insert("amount".into(), serde_json::json!(100));

        // 1. Default sandbox mode blocks unconfigured outbound HTTP cleanly
        let mut vm_blocked =
            Vm::with_context(&prog, VmConfig::default(), &RuntimeContext::default());
        let r_blocked = vm_blocked.invoke_script_method(
            "zcl_fx_client",
            "convert_eur",
            &params,
            JsonKeyMode::CamelCase,
        );
        assert!(!r_blocked.ok);
        assert_eq!(
            r_blocked.runtime_error.as_ref().unwrap().exception_class,
            "CX_WEB_HTTP_CLIENT_ERROR"
        );

        // 2. Async effect replay mode yields `pending_http_request` cleanly
        let mut ctx = RuntimeContext {
            destinations: std::collections::HashMap::from([(
                "FX_API".into(),
                "https://api.example.test".into(),
            )]),
            allow_async_http_replay: true,
            ..RuntimeContext::default()
        };
        let mut vm_p1 = Vm::with_context(&prog, VmConfig::default(), &ctx);
        let r_p1 = vm_p1.invoke_script_method(
            "zcl_fx_client",
            "convert_eur",
            &params,
            JsonKeyMode::CamelCase,
        );
        assert!(!r_p1.ok);
        assert!(r_p1.runtime_error.is_none());
        let pending = r_p1
            .pending_http_request
            .expect("expected pending HTTP request");
        assert_eq!(pending.method, "GET");
        assert_eq!(
            pending.url,
            "https://api.example.test/v1/latest?base=EUR&to=USD"
        );
        assert_eq!(pending.destination.as_deref(), Some("FX_API"));

        // 3. Host fulfills request & replays with cached response -> succeeds!
        ctx.outbound_responses.insert(
            outbound_cache_key(&pending.method, &pending.url),
            OutboundHttpResponse {
                status: 200,
                reason: "OK".into(),
                headers: std::collections::HashMap::new(),
                body: r#"{"rate":1.10}"#.into(),
            },
        );
        let mut vm_p2 = Vm::with_context(&prog, VmConfig::default(), &ctx);
        let r_p2 = vm_p2.invoke_script_method(
            "zcl_fx_client",
            "convert_eur",
            &params,
            JsonKeyMode::CamelCase,
        );
        assert!(r_p2.ok, "{:?}", r_p2.runtime_error);
        assert_eq!(r_p2.returning, Some(serde_json::json!(110.0)));

        // 4. Multi-dialect DML delta SQL compiler (SQLite, Postgres ON CONFLICT, HANA UPSERT)
        let schema = &abap_cloud_hir::builtin_dmo_schemas()[0]; // /DMO/CARRIER
        let delta = TableDelta {
            table: "/DMO/CARRIER".into(),
            external_name: None,
            inserted: vec![
                serde_json::json!({ "CARRIER_ID": "ZZ", "NAME": "Zen Air", "CURRENCY_CODE": "EUR" }),
            ],
            updated: vec![
                serde_json::json!({ "CARRIER_ID": "LH", "NAME": "Lufthansa Group", "CURRENCY_CODE": "EUR" }),
            ],
            deleted: vec![serde_json::json!({ "CARRIER_ID": "AA" })],
        };
        let pg_sql = compile_dml_delta_to_sql(schema, &delta, SqlDialect::Postgres);
        assert_eq!(pg_sql.len(), 3);
        assert!(
            pg_sql[0]
                .sql
                .contains("DELETE FROM \"/DMO/CARRIER\" WHERE \"CARRIER_ID\" = $1")
        );
        assert!(pg_sql[1].sql.contains("UPDATE \"/DMO/CARRIER\" SET \"NAME\" = $1, \"CURRENCY_CODE\" = $2 WHERE \"CARRIER_ID\" = $3"));
        assert!(
            pg_sql[2]
                .sql
                .contains("ON CONFLICT (\"CARRIER_ID\") DO UPDATE SET")
        );

        let hana_sql = compile_dml_delta_to_sql(schema, &delta, SqlDialect::Hana);
        assert!(hana_sql[2].sql.contains("UPSERT \"/DMO/CARRIER\""));
        assert!(hana_sql[2].sql.contains("WITH PRIMARY KEY"));
    }

    #[test]
    fn p5_01_odata_v4_expand_and_batch_json_and_multipart() {
        let files = vec![
            SourceFileInput {
                name: "zi_exp_booking.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_Exp_Booking as select from /dmo/booking {
  key travel_id    as TravelId,
  key booking_id   as BookingId,
      carrier_id   as CarrierId,
      flight_price as FlightPrice
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_exp_travel.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_Exp_Travel as select from /dmo/travel
  association [0..*] to ZI_Exp_Booking  as _Booking  on $projection.TravelId = _Booking.TravelId
  association [1..1] to /dmo/customer   as _Customer on $projection.CustomerId = _Customer.customer_id
{
  key travel_id      as TravelId,
      customer_id    as CustomerId,
      description    as Description,
      overall_status as OverallStatus,
      _Booking,
      _Customer
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zui_exp_travel.srvd.assrvd".into(),
                content: r#"
define service ZUI_Exp_Travel {
  expose ZI_Exp_Travel  as Travel;
  expose ZI_Exp_Booking as Booking;
}
"#
                .into(),
            },
        ];

        let ws = lower_workspace(&files);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &RuntimeContext::default());

        // 1. $metadata includes `<NavigationProperty>` for both `_BOOKING` (Collection) and `_CUSTOMER` (to-one)
        let meta = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "GET".into(),
                path: "/odata/v4/ZUI_Exp_Travel/$metadata".into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert!(
            meta.response
                .body
                .contains(r#"<NavigationProperty Name="_BOOKING" Type="Collection("#)
        );
        assert!(
            meta.response
                .body
                .contains(r#"<NavigationProperty Name="_CUSTOMER""#)
        );

        // 2. Single-entity GET with `$expand=_Booking($select=BookingId,CarrierId),_Customer`
        let expanded = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "GET".into(),
                path: "/odata/v4/ZUI_Exp_Travel/Travel('00000001')".into(),
                query: std::collections::HashMap::from([(
                    "$expand".into(),
                    "_Booking($select=BookingId,CarrierId),_Customer".into(),
                )]),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(expanded.response.status, 200, "{}", expanded.response.body);
        let ej: serde_json::Value = serde_json::from_str(&expanded.response.body).unwrap();
        let bookings = ej["_Booking"].as_array().expect("_Booking array");
        assert_eq!(bookings.len(), 2);
        assert!(
            bookings[0].get("flightPrice").is_none(),
            "$select must prune flightPrice"
        );
        assert_eq!(bookings[0]["carrierId"], "LH");
        assert!(ej["_Customer"].is_object(), "_Customer to-one object");

        // 3. OData V4 JSON `$batch`
        let json_batch = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: "/odata/v4/ZUI_Exp_Travel/$batch".into(),
                headers: std::collections::HashMap::from([(
                    "Content-Type".into(),
                    "application/json".into(),
                )]),
                body: serde_json::json!({
                    "requests": [
                        { "id": "r1", "method": "GET", "url": "Travel?$top=2&$count=true" },
                        { "id": "r2", "method": "GET", "url": "Travel('00000001')?$expand=_Booking" }
                    ]
                })
                .to_string(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(json_batch.response.status, 200);
        let bj: serde_json::Value = serde_json::from_str(&json_batch.response.body).unwrap();
        let resps = bj["responses"].as_array().unwrap();
        assert_eq!(resps.len(), 2);
        assert_eq!(resps[0]["id"], "r1");
        assert_eq!(resps[0]["body"]["value"].as_array().unwrap().len(), 2);
        assert_eq!(resps[1]["body"]["_Booking"].as_array().unwrap().len(), 2);

        // 4. SAP Fiori Elements `multipart/mixed` `$batch`
        let mp_body = concat!(
            "--batch_ui5\r\n",
            "Content-Type: application/http\r\n",
            "Content-Transfer-Encoding: binary\r\n",
            "\r\n",
            "GET Travel('00000001') HTTP/1.1\r\n",
            "Accept: application/json\r\n",
            "\r\n",
            "--batch_ui5\r\n",
            "Content-Type: application/http\r\n",
            "Content-Transfer-Encoding: binary\r\n",
            "\r\n",
            "GET Booking?$top=1 HTTP/1.1\r\n",
            "\r\n",
            "--batch_ui5--\r\n",
        );
        let mp_batch = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: "/odata/v4/ZUI_Exp_Travel/$batch".into(),
                headers: std::collections::HashMap::from([(
                    "Content-Type".into(),
                    "multipart/mixed; boundary=batch_ui5".into(),
                )]),
                body: mp_body.into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(mp_batch.response.status, 200);
        assert!(mp_batch.response.headers["Content-Type"].contains("multipart/mixed; boundary="));
        assert!(mp_batch.response.body.contains("HTTP/1.1 200 OK"));
        assert!(mp_batch.response.body.contains("\"travelId\":\"00000001\""));
    }

    #[test]
    fn rap100_full_workshop_exercises_1_through_9_end_to_end() {
        let files = vec![
            // Ex 1: Custom ADT DDL Database Table
            SourceFileInput {
                name: "zrap100_atravsol.tabl.abap".into(),
                content: r#"
@EndUserText.label : 'Travel data for RAP100'
@AbapCatalog.tableCategory : #TRANSPARENT
define table zrap100_atravsol {
  key client            : abap.clnt not null;
  key travel_id         : /dmo/travel_id not null;
  agency_id             : /dmo/agency_id;
  customer_id           : /dmo/customer_id;
  begin_date            : /dmo/begin_date;
  end_date              : /dmo/end_date;
  @Semantics.amount.currencyCode : 'zrap100_atravsol.currency_code'
  booking_fee           : /dmo/booking_fee;
  @Semantics.amount.currencyCode : 'zrap100_atravsol.currency_code'
  total_price           : /dmo/total_price;
  currency_code         : /dmo/currency_code;
  description           : /dmo/description;
  overall_status        : /dmo/overall_status;
  attachment            : /dmo/attachment;
  mime_type             : /dmo/mime_type;
  file_name             : /dmo/filename;
  created_by            : abp_creation_user;
  created_at            : abp_creation_tstmpl;
  local_last_changed_by : abp_locinst_lastchange_user;
  local_last_changed_at : abp_locinst_lastchange_tstmpl;
  last_changed_at       : abp_lastchange_tstmpl;
}
"#
                .into(),
            },
            // Ex 1 & 2: Root Interface CDS View Entity with VH associations & Large Object semantics
            SourceFileInput {
                name: "zrap100_r_traveltp_sol.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'RAP100 Root Travel BO'
define root view entity ZRAP100_R_TRAVELTP_SOL
  as select from zrap100_atravsol as Travel
  association [0..1] to /DMO/I_Agency            as _Agency        on $projection.AgencyID = _Agency.AgencyID
  association [0..1] to /DMO/I_Customer          as _Customer      on $projection.CustomerID = _Customer.CustomerID
  association [1..1] to /DMO/I_Overall_Status_VH as _OverallStatus on $projection.OverallStatus = _OverallStatus.OverallStatus
  association [0..1] to I_Currency               as _Currency      on $projection.CurrencyCode = _Currency.Currency
{
  key travel_id as TravelID,
  agency_id as AgencyID,
  customer_id as CustomerID,
  begin_date as BeginDate,
  end_date as EndDate,
  @Semantics.amount.currencyCode: 'CurrencyCode'
  booking_fee as BookingFee,
  @Semantics.amount.currencyCode: 'CurrencyCode'
  total_price as TotalPrice,
  currency_code as CurrencyCode,
  description as Description,
  overall_status as OverallStatus,
  @Semantics.largeObject: { mimeType: 'MimeType',
                            fileName: 'FileName',
                            acceptableMimeTypes: ['image/png', 'image/jpeg'],
                            contentDispositionPreference: #ATTACHMENT }
  attachment as Attachment,
  @Semantics.mimeType: true
  mime_type as MimeType,
  file_name as FileName,
  created_by as CreatedBy,
  created_at as CreatedAt,
  local_last_changed_by as LocalLastChangedBy,
  local_last_changed_at as LocalLastChangedAt,
  last_changed_at as LastChangedAt,
  _Customer,
  _Agency,
  _OverallStatus,
  _Currency
}
"#
                .into(),
            },
            // Ex 2: Projection CDS View Entity with Value Helps, Text Elements & `: localized`
            SourceFileInput {
                name: "zrap100_c_traveltp_sol.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
@Metadata.allowExtensions: true
@EndUserText.label: 'RAP100 Travel Projection App'
@Search.searchable: true
@ObjectModel.semanticKey: ['TravelID']
define root view entity ZRAP100_C_TRAVELTP_SOL
  provider contract transactional_query
  as projection on ZRAP100_R_TRAVELTP_SOL
{
  @Search.defaultSearchElement: true
  key TravelID,

  @Search.defaultSearchElement: true
  @ObjectModel.text.element: ['AgencyName']
  @Consumption.valueHelpDefinition: [{ entity : {name: '/DMO/I_Agency_StdVH', element: 'AgencyID' }, useForValidation: true }]
  AgencyID,
  _Agency.Name as AgencyName,

  @Search.defaultSearchElement: true
  @ObjectModel.text.element: ['CustomerName']
  @Consumption.valueHelpDefinition: [{ entity : {name: '/DMO/I_Customer_StdVH', element: 'CustomerID' }, useForValidation: true }]
  CustomerID,
  _Customer.LastName as CustomerName,

  BeginDate,
  EndDate,
  BookingFee,
  TotalPrice,

  @Consumption.valueHelpDefinition: [{ entity: {name: 'I_CurrencyStdVH', element: 'Currency' }, useForValidation: true }]
  CurrencyCode,
  Description,

  @ObjectModel.text.element: ['OverallStatusText']
  @Consumption.valueHelpDefinition: [{ entity: {name: '/DMO/I_Overall_Status_VH', element: 'OverallStatus' }, useForValidation: true }]
  OverallStatus,
  _OverallStatus._Text.Text as OverallStatusText : localized,

  Attachment,
  MimeType,
  FileName,
  LocalLastChangedAt
}
"#
                .into(),
            },
            // Ex 2: DDLX Metadata Extension
            SourceFileInput {
                name: "zrap100_c_traveltp_sol.ddlx.asddlxs".into(),
                content: r#"
@Metadata.layer: #CUSTOMER
@UI: {
  headerInfo: {
    typeName: 'Travel',
    typeNamePlural: 'Travels',
    imageUrl: 'Attachment',
    description: { type: #STANDARD, value: 'TravelID' }
  }
}
annotate view ZRAP100_C_TRAVELTP_SOL with
{
  @UI.facet: [ {
    id: 'idIdentification',
    type: #IDENTIFICATION_REFERENCE,
    label: 'Travel',
    position: 10
  } ]

  @UI: {
    lineItem:       [ { position: 10, importance: #HIGH } ],
    identification: [ { position: 10 } ],
    selectionField: [ { position: 10 } ]
  }
  TravelID;

  @UI: {
    lineItem:       [ { position: 20, importance: #HIGH } ],
    identification: [ { position: 20 } ],
    selectionField: [ { position: 20 } ]
  }
  AgencyID;

  @UI: {
    lineItem:       [ { position: 100, importance: #HIGH },
                      { type: #FOR_ACTION, dataAction: 'copyTravel', label: 'Copy Travel' },
                      { type: #FOR_ACTION, dataAction: 'acceptTravel', label: 'Accept Travel' },
                      { type: #FOR_ACTION, dataAction: 'rejectTravel', label: 'Reject Travel' } ],
    identification: [ { position: 100 },
                      { type: #FOR_ACTION, dataAction: 'deductDiscount', label: 'Deduct Discount' } ],
    textArrangement: #TEXT_ONLY
  }
  OverallStatus;

  @UI.hidden: true
  LocalLastChangedAt;
}
"#
                .into(),
            },
            // Ex 3-7: Root Managed BDEF (early numbering, draft, determinations, validations, actions, factory action, dynamic feature control)
            SourceFileInput {
                name: "zrap100_r_traveltp_sol.bdef.asbdef".into(),
                content: r#"
managed implementation in class ZRAP100_BP_TravelTP_SOL unique;
strict ( 2 );
with draft;
define behavior for ZRAP100_R_TRAVELTP_SOL alias Travel
persistent table zrap100_atravsol
draft table zrap100_dtravsol
etag master LocalLastChangedAt
lock master total etag LastChangedAt
authorization master ( global )
early numbering
{
  field ( readonly ) TravelID, CreatedAt, CreatedBy, LastChangedAt, LocalLastChangedAt, LocalLastChangedBy;
  field ( mandatory ) CustomerID, BeginDate, EndDate;

  create;
  update ( features : instance );
  delete ( features : instance );

  determination setStatusToOpen on modify { create; }
  validation validateCustomer on save { create; field CustomerID; }
  validation validateDates on save { create; field BeginDate, EndDate; }

  action ( features : instance ) deductDiscount parameter /dmo/a_travel_discount result [1] $self;
  factory action copyTravel [1];
  action ( features : instance ) acceptTravel result [1] $self;
  action ( features : instance ) rejectTravel result [1] $self;

  draft action ( features : instance ) Edit;
  draft action Activate optimized;
  draft action Discard;
  draft action Resume;
  draft determine action Prepare {
    validation validateCustomer;
    validation validateDates;
  }

  mapping for zrap100_atravsol
  {
    TravelID           = travel_id;
    AgencyID           = agency_id;
    CustomerID         = customer_id;
    BeginDate          = begin_date;
    EndDate            = end_date;
    BookingFee         = booking_fee;
    TotalPrice         = total_price;
    CurrencyCode       = currency_code;
    Description        = description;
    OverallStatus      = overall_status;
    Attachment         = attachment;
    MimeType           = mime_type;
    FileName           = file_name;
    CreatedBy          = created_by;
    CreatedAt          = created_at;
    LocalLastChangedBy = local_last_changed_by;
    LocalLastChangedAt = local_last_changed_at;
    LastChangedAt      = last_changed_at;
  }
}
"#
                .into(),
            },
            // Ex 1 & 6: Projection BDEF
            SourceFileInput {
                name: "zrap100_c_traveltp_sol.bdef.asbdef".into(),
                content: r#"
projection;
strict ( 2 );
use draft;
define behavior for ZRAP100_C_TRAVELTP_SOL alias Travel
use etag
{
  use create;
  use update;
  use delete;

  use action Edit;
  use action Activate;
  use action Discard;
  use action Resume;
  use action Prepare;
  use action deductDiscount;
  use action copyTravel;
  use action acceptTravel;
  use action rejectTravel;
}
"#
                .into(),
            },
            // Ex 1: Service Definition exposing the Projection View
            SourceFileInput {
                name: "zrap100_ui_travel_sol.srvd.srvdsrv".into(),
                content: r#"
@EndUserText.label: 'Service definition for ZRAP100_C_TRAVELTP_SOL'
define service ZRAP100_UI_TRAVEL_SOL {
  expose ZRAP100_C_TRAVELTP_SOL as Travel;
}
"#
                .into(),
            },
            // Ex 3-7: Verbatim RAP100 Behavior Implementation Pool
            SourceFileInput {
                name: "zrap100_bp_traveltp_sol.clas.locals_imp.abap".into(),
                content: r#"
CLASS LHC_TRAVEL DEFINITION INHERITING FROM CL_ABAP_BEHAVIOR_HANDLER.
  PRIVATE SECTION.
    CONSTANTS:
      BEGIN OF travel_status,
        open     TYPE c LENGTH 1 VALUE 'O',
        accepted TYPE c LENGTH 1 VALUE 'A',
        rejected TYPE c LENGTH 1 VALUE 'X',
      END OF travel_status.

    METHODS:
      GET_GLOBAL_AUTHORIZATIONS FOR GLOBAL AUTHORIZATION
        IMPORTING REQUEST requested_authorizations FOR Travel RESULT result,
      earlynumbering_create FOR NUMBERING
        IMPORTING entities FOR CREATE Travel,
      setStatusToOpen FOR DETERMINE ON MODIFY
        IMPORTING keys FOR Travel~setStatusToOpen,
      validateCustomer FOR VALIDATE ON SAVE
        IMPORTING keys FOR Travel~validateCustomer,
      validateDates FOR VALIDATE ON SAVE
        IMPORTING keys FOR Travel~validateDates,
      deductDiscount FOR MODIFY
        IMPORTING keys FOR ACTION Travel~deductDiscount RESULT result,
      copyTravel FOR MODIFY
        IMPORTING keys FOR ACTION Travel~copyTravel,
      acceptTravel FOR MODIFY
        IMPORTING keys FOR ACTION Travel~acceptTravel RESULT result,
      rejectTravel FOR MODIFY
        IMPORTING keys FOR ACTION Travel~rejectTravel RESULT result,
      get_instance_features FOR INSTANCE FEATURES
        IMPORTING keys REQUEST requested_features FOR Travel RESULT result.
ENDCLASS.

CLASS LHC_TRAVEL IMPLEMENTATION.
  METHOD GET_GLOBAL_AUTHORIZATIONS.
  ENDMETHOD.

  METHOD earlynumbering_create.
    DATA:
      entity        TYPE STRUCTURE FOR CREATE ZRAP100_R_TravelTP_sol,
      travel_id_max TYPE /dmo/travel_id.

    LOOP AT entities INTO entity WHERE TravelID IS NOT INITIAL.
      APPEND CORRESPONDING #( entity ) TO mapped-travel.
    ENDLOOP.

    DATA(entities_wo_travelid) = entities.
    DELETE entities_wo_travelid WHERE TravelID IS NOT INITIAL.

    SELECT SINGLE FROM zrap100_atravsol FIELDS MAX( travel_id ) AS travelID INTO @travel_id_max.
    SELECT SINGLE FROM zrap100_dtravsol FIELDS MAX( travelid ) INTO @DATA(max_travelid_draft).
    IF max_travelid_draft > travel_id_max.
      travel_id_max = max_travelid_draft.
    ENDIF.

    LOOP AT entities_wo_travelid INTO entity.
      travel_id_max += 1.
      entity-TravelID = travel_id_max.
      APPEND VALUE #( %cid      = entity-%cid
                      %key      = entity-%key
                      %is_draft = entity-%is_draft ) TO mapped-travel.
    ENDLOOP.
  ENDMETHOD.

  METHOD setStatusToOpen.
    READ ENTITIES OF ZRAP100_R_TravelTP_sol IN LOCAL MODE
      ENTITY Travel FIELDS ( OverallStatus ) WITH CORRESPONDING #( keys )
      RESULT DATA(travels)
      FAILED DATA(read_failed).

    DELETE travels WHERE OverallStatus IS NOT INITIAL.
    CHECK travels IS NOT INITIAL.

    MODIFY ENTITIES OF ZRAP100_R_TravelTP_sol IN LOCAL MODE
      ENTITY Travel
        UPDATE SET FIELDS
        WITH VALUE #( FOR travel IN travels ( %tky = travel-%tky OverallStatus = travel_status-open ) )
      REPORTED DATA(update_reported).

    reported = CORRESPONDING #( DEEP update_reported ).
  ENDMETHOD.

  METHOD validateCustomer.
    READ ENTITIES OF ZRAP100_R_TravelTP_sol IN LOCAL MODE
      ENTITY Travel FIELDS ( CustomerID ) WITH CORRESPONDING #( keys )
      RESULT DATA(travels).

    DATA customers TYPE SORTED TABLE OF /dmo/customer WITH UNIQUE KEY customer_id.
    customers = CORRESPONDING #( travels DISCARDING DUPLICATES MAPPING customer_id = customerID EXCEPT * ).
    DELETE customers WHERE customer_id IS INITIAL.
    IF customers IS NOT INITIAL.
      SELECT FROM /dmo/customer FIELDS customer_id
        FOR ALL ENTRIES IN @customers
        WHERE customer_id = @customers-customer_id
        INTO TABLE @DATA(valid_customers).
    ENDIF.

    LOOP AT travels INTO DATA(travel).
      APPEND VALUE #( %tky        = travel-%tky
                      %state_area = 'VALIDATE_CUSTOMER' ) TO reported-travel.
      IF travel-CustomerID IS INITIAL.
        APPEND VALUE #( %tky = travel-%tky ) TO failed-travel.
        APPEND VALUE #( %tky = travel-%tky
                        %state_area = 'VALIDATE_CUSTOMER'
                        %msg = NEW /dmo/cm_flight_messages(
                                 textid = /dmo/cm_flight_messages=>enter_customer_id
                                 severity = if_abap_behv_message=>severity-error )
                        %element-CustomerID = if_abap_behv=>mk-on ) TO reported-travel.
      ELSEIF travel-CustomerID IS NOT INITIAL AND NOT line_exists( valid_customers[ customer_id = travel-CustomerID ] ).
        APPEND VALUE #( %tky = travel-%tky ) TO failed-travel.
        APPEND VALUE #( %tky = travel-%tky
                        %state_area = 'VALIDATE_CUSTOMER'
                        %msg = NEW /dmo/cm_flight_messages(
                                 customer_id = travel-customerid
                                 textid = /dmo/cm_flight_messages=>customer_unkown
                                 severity = if_abap_behv_message=>severity-error )
                        %element-CustomerID = if_abap_behv=>mk-on ) TO reported-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.

  METHOD validateDates.
    READ ENTITIES OF ZRAP100_R_TravelTP_sol IN LOCAL MODE
      ENTITY Travel FIELDS ( BeginDate EndDate TravelID ) WITH CORRESPONDING #( keys )
      RESULT DATA(travels).

    LOOP AT travels INTO DATA(travel).
      APPEND VALUE #( %tky        = travel-%tky
                      %state_area = 'VALIDATE_DATES' ) TO reported-travel.
      IF travel-BeginDate IS INITIAL.
        APPEND VALUE #( %tky = travel-%tky ) TO failed-travel.
        APPEND VALUE #( %tky = travel-%tky
                        %state_area = 'VALIDATE_DATES'
                        %msg = NEW /dmo/cm_flight_messages(
                                 textid = /dmo/cm_flight_messages=>enter_begin_date
                                 severity = if_abap_behv_message=>severity-error )
                        %element-BeginDate = if_abap_behv=>mk-on ) TO reported-travel.
      ENDIF.
      IF travel-EndDate < travel-BeginDate AND travel-BeginDate IS NOT INITIAL AND travel-EndDate IS NOT INITIAL.
        APPEND VALUE #( %tky = travel-%tky ) TO failed-travel.
        APPEND VALUE #( %tky = travel-%tky
                        %state_area = 'VALIDATE_DATES'
                        %msg = NEW /dmo/cm_flight_messages(
                                 textid = /dmo/cm_flight_messages=>begin_date_bef_end_date
                                 begin_date = travel-BeginDate
                                 end_date = travel-EndDate
                                 severity = if_abap_behv_message=>severity-error )
                        %element-BeginDate = if_abap_behv=>mk-on
                        %element-EndDate = if_abap_behv=>mk-on ) TO reported-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.

  METHOD deductDiscount.
    DATA travels_for_update TYPE TABLE FOR UPDATE ZRAP100_R_TravelTP_sol.
    DATA(keys_with_valid_discount) = keys.

    LOOP AT keys_with_valid_discount ASSIGNING FIELD-SYMBOL(<key_with_valid_discount>)
      WHERE %param-discount_percent IS INITIAL OR %param-discount_percent > 100 OR %param-discount_percent <= 0.
      APPEND VALUE #( %tky = <key_with_valid_discount>-%tky ) TO failed-travel.
      APPEND VALUE #( %tky = <key_with_valid_discount>-%tky
                      %msg = NEW /dmo/cm_flight_messages(
                               textid = /dmo/cm_flight_messages=>discount_invalid
                               severity = if_abap_behv_message=>severity-error )
                      %element-TotalPrice = if_abap_behv=>mk-on
                      %op-%action-deductDiscount = if_abap_behv=>mk-on ) TO reported-travel.
      DELETE keys_with_valid_discount.
    ENDLOOP.

    CHECK keys_with_valid_discount IS NOT INITIAL.

    READ ENTITIES OF ZRAP100_R_TravelTP_sol IN LOCAL MODE
      ENTITY Travel FIELDS ( BookingFee ) WITH CORRESPONDING #( keys_with_valid_discount )
      RESULT DATA(travels).

    LOOP AT travels ASSIGNING FIELD-SYMBOL(<travel>).
      DATA percentage TYPE decfloat16.
      DATA(discount_percent) = keys_with_valid_discount[ KEY draft %tky = <travel>-%tky ]-%param-discount_percent.
      percentage = discount_percent / 100.
      DATA(reduced_fee) = <travel>-BookingFee * ( 1 - percentage ).
      APPEND VALUE #( %tky = <travel>-%tky BookingFee = reduced_fee ) TO travels_for_update.
    ENDLOOP.

    MODIFY ENTITIES OF ZRAP100_R_TravelTP_sol IN LOCAL MODE
      ENTITY Travel UPDATE FIELDS ( BookingFee ) WITH travels_for_update.

    READ ENTITIES OF ZRAP100_R_TravelTP_sol IN LOCAL MODE
      ENTITY Travel ALL FIELDS WITH CORRESPONDING #( travels )
      RESULT DATA(travels_with_discount).

    result = VALUE #( FOR travel IN travels_with_discount ( %tky = travel-%tky %param = travel ) ).
  ENDMETHOD.

  METHOD copyTravel.
    DATA travels TYPE TABLE FOR CREATE zrap100_r_traveltp_sol\\travel.

    READ ENTITIES OF zrap100_r_traveltp_sol IN LOCAL MODE
      ENTITY travel ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT DATA(travel_read_result)
      FAILED failed.

    LOOP AT travel_read_result ASSIGNING FIELD-SYMBOL(<travel>).
      APPEND VALUE #( %cid      = keys[ KEY entity %key = <travel>-%key ]-%cid
                      %is_draft = keys[ KEY entity %key = <travel>-%key ]-%param-%is_draft
                      %data     = CORRESPONDING #( <travel> EXCEPT TravelID ) )
        TO travels ASSIGNING FIELD-SYMBOL(<new_travel>).
      <new_travel>-BeginDate     = cl_abap_context_info=>get_system_date( ).
      <new_travel>-EndDate       = cl_abap_context_info=>get_system_date( ) + 30.
      <new_travel>-OverallStatus = travel_status-open.
    ENDLOOP.

    MODIFY ENTITIES OF zrap100_r_traveltp_sol IN LOCAL MODE
      ENTITY travel
      CREATE FIELDS ( AgencyID CustomerID BeginDate EndDate BookingFee
                      TotalPrice CurrencyCode OverallStatus Description )
      WITH travels
      MAPPED DATA(mapped_create).

    mapped-travel = mapped_create-travel.
  ENDMETHOD.

  METHOD acceptTravel.
    MODIFY ENTITIES OF zrap100_r_traveltp_sol IN LOCAL MODE
      ENTITY Travel UPDATE FIELDS ( OverallStatus )
      WITH VALUE #( FOR key IN keys ( %tky = key-%tky OverallStatus = travel_status-accepted ) )
      FAILED failed REPORTED reported.
    READ ENTITIES OF zrap100_r_traveltp_sol IN LOCAL MODE
      ENTITY Travel ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT DATA(travels).
    result = VALUE #( FOR travel IN travels ( %tky = travel-%tky %param = travel ) ).
  ENDMETHOD.

  METHOD rejectTravel.
    MODIFY ENTITIES OF zrap100_r_traveltp_sol IN LOCAL MODE
      ENTITY Travel UPDATE FIELDS ( OverallStatus )
      WITH VALUE #( FOR key IN keys ( %tky = key-%tky OverallStatus = travel_status-rejected ) )
      FAILED failed REPORTED reported.
    READ ENTITIES OF zrap100_r_traveltp_sol IN LOCAL MODE
      ENTITY Travel ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT DATA(travels).
    result = VALUE #( FOR travel IN travels ( %tky = travel-%tky %param = travel ) ).
  ENDMETHOD.

  METHOD get_instance_features.
    READ ENTITIES OF ZRAP100_R_TravelTP_sol IN LOCAL MODE
      ENTITY travel FIELDS ( TravelID OverallStatus ) WITH CORRESPONDING #( keys )
      RESULT DATA(travels)
      FAILED failed.

    result = VALUE #( FOR travel IN travels (
      %tky                   = travel-%tky
      %features-%update      = COND #( WHEN travel-OverallStatus = travel_status-accepted
                                       THEN if_abap_behv=>fc-o-disabled ELSE if_abap_behv=>fc-o-enabled )
      %features-%delete      = COND #( WHEN travel-OverallStatus = travel_status-open
                                       THEN if_abap_behv=>fc-o-enabled ELSE if_abap_behv=>fc-o-disabled )
      %action-deductDiscount = COND #( WHEN travel-OverallStatus = travel_status-open
                                       THEN if_abap_behv=>fc-o-enabled ELSE if_abap_behv=>fc-o-disabled )
    ) ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
            // Ex 1: Data Generator (`INSERT dbtab FROM ( SELECT ... )` + `COMMIT WORK`)
            SourceFileInput {
                name: "zcl_rap100_gen_data_sol.clas.abap".into(),
                content: r#"
CLASS zcl_rap100_gen_data_sol DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_rap100_gen_data_sol IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA:
      attachment TYPE /dmo/attachment,
      file_name  TYPE /dmo/filename,
      mime_type  TYPE /dmo/mime_type.

    DELETE FROM zrap100_atravsol.
    INSERT zrap100_atravsol FROM (
      SELECT FROM /dmo/travel AS travel
        FIELDS
          travel~travel_id     AS travel_id,
          travel~agency_id     AS agency_id,
          travel~customer_id   AS customer_id,
          travel~begin_date    AS begin_date,
          travel~end_date      AS end_date,
          travel~booking_fee   AS booking_fee,
          travel~total_price   AS total_price,
          travel~currency_code AS currency_code,
          travel~description   AS description,
          CASE travel~status
            WHEN 'N' THEN 'O'
            WHEN 'P' THEN 'O'
            WHEN 'B' THEN 'A'
            ELSE 'X'
          END                  AS overall_status,
          @attachment          AS attachment,
          @mime_type           AS mime_type,
          @file_name           AS file_name,
          travel~createdby     AS created_by,
          travel~createdat     AS created_at,
          travel~lastchangedby AS last_changed_by,
          travel~lastchangedat AS last_changed_at,
          travel~lastchangedat AS local_last_changed_at
        ORDER BY travel_id UP TO 10 ROWS
    ).
    COMMIT WORK.
    out->write( |Generated rows: { sy-dbcnt }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
            // Ex 8: Verbatim RAP100 ABAP Unit Test with `cl_cds_test_environment` & `cl_osql_test_environment`
            SourceFileInput {
                name: "zrap100_tc_travel_eml_sol.clas.abap".into(),
                content: r#"
CLASS zrap100_tc_travel_eml_sol DEFINITION PUBLIC FINAL CREATE PUBLIC
  FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.
  PRIVATE SECTION.
    CLASS-DATA:
      cds_test_environment TYPE REF TO if_cds_test_environment,
      sql_test_environment TYPE REF TO if_osql_test_environment,
      begin_date           TYPE /dmo/begin_date,
      end_date             TYPE /dmo/end_date,
      agency_mock_data     TYPE STANDARD TABLE OF /dmo/agency,
      customer_mock_data   TYPE STANDARD TABLE OF /dmo/customer.
    CLASS-METHODS:
      class_setup,
      class_teardown.
    METHODS:
      setup,
      teardown,
      create_with_action FOR TESTING RAISING cx_static_check,
      copy_travel_factory FOR TESTING RAISING cx_static_check.
ENDCLASS.

CLASS zrap100_tc_travel_eml_sol IMPLEMENTATION.
  METHOD class_setup.
    cds_test_environment = cl_cds_test_environment=>create_for_multiple_cds(
      i_for_entities = VALUE #( ( i_for_entity = 'ZRAP100_R_TravelTP_sol' ) ) ).
    sql_test_environment = cl_osql_test_environment=>create(
      i_dependency_list = VALUE #( ( '/DMO/AGENCY' ) ( '/DMO/CUSTOMER' ) ) ).
    begin_date = cl_abap_context_info=>get_system_date( ) + 10.
    end_date   = cl_abap_context_info=>get_system_date( ) + 30.
    agency_mock_data   = VALUE #( ( agency_id = '070041' name = 'Agency 070041' ) ).
    customer_mock_data = VALUE #( ( customer_id = '000093' last_name = 'Customer 000093' ) ).
  ENDMETHOD.

  METHOD class_teardown.
    cds_test_environment->destroy( ).
    sql_test_environment->destroy( ).
  ENDMETHOD.

  METHOD setup.
    cds_test_environment->clear_doubles( ).
    sql_test_environment->clear_doubles( ).
    sql_test_environment->insert_test_data( agency_mock_data ).
    sql_test_environment->insert_test_data( customer_mock_data ).
  ENDMETHOD.

  METHOD teardown.
    ROLLBACK ENTITIES.
  ENDMETHOD.

  METHOD create_with_action.
    MODIFY ENTITIES OF ZRAP100_R_TravelTP_sol
      ENTITY Travel
        CREATE FIELDS ( AgencyID CustomerID BeginDate EndDate Description TotalPrice BookingFee CurrencyCode )
        WITH VALUE #( ( %cid         = 'ROOT1'
                        AgencyID     = agency_mock_data[ 1 ]-agency_id
                        CustomerID   = customer_mock_data[ 1 ]-customer_id
                        BeginDate    = begin_date
                        EndDate      = end_date
                        Description  = 'TestTravel 1'
                        TotalPrice   = '1100'
                        BookingFee   = '20'
                        CurrencyCode = 'EUR' ) )
      ENTITY Travel
        EXECUTE acceptTravel FROM VALUE #( ( %cid_ref = 'ROOT1' ) )
      ENTITY Travel
        EXECUTE deductDiscount FROM VALUE #( ( %cid_ref = 'ROOT1' %param-discount_percent = '20' ) )
      MAPPED   DATA(mapped)
      FAILED   DATA(failed)
      REPORTED DATA(reported).

    cl_abap_unit_assert=>assert_initial( msg = 'failed'   act = failed ).
    cl_abap_unit_assert=>assert_initial( msg = 'reported' act = reported ).
    cl_abap_unit_assert=>assert_not_initial( msg = 'mapped-travel' act = mapped-travel ).

    COMMIT ENTITIES RESPONSES
      FAILED   DATA(commit_failed)
      REPORTED DATA(commit_reported).

    cl_abap_unit_assert=>assert_initial( msg = 'commit_failed'   act = commit_failed ).
    cl_abap_unit_assert=>assert_initial( msg = 'commit_reported' act = commit_reported ).

    SELECT * FROM ZRAP100_R_TravelTP_sol INTO TABLE @DATA(lt_travel).
    cl_abap_unit_assert=>assert_not_initial( msg = 'travel from db' act = lt_travel ).
    cl_abap_unit_assert=>assert_not_initial( msg = 'travel-id' act = lt_travel[ 1 ]-TravelID ).
    cl_abap_unit_assert=>assert_equals( msg = 'overall status' exp = 'A' act = lt_travel[ 1 ]-OverallStatus ).
    cl_abap_unit_assert=>assert_equals( msg = 'discounted booking_fee' exp = '16' act = lt_travel[ 1 ]-BookingFee ).
  ENDMETHOD.

  METHOD copy_travel_factory.
    MODIFY ENTITIES OF ZRAP100_R_TravelTP_sol
      ENTITY Travel
        CREATE FIELDS ( AgencyID CustomerID BeginDate EndDate Description TotalPrice BookingFee CurrencyCode )
        WITH VALUE #( ( %cid = 'ORIG' AgencyID = '070041' CustomerID = '000093'
                        BeginDate = begin_date EndDate = end_date Description = 'Original Trip'
                        TotalPrice = '500' BookingFee = '50' CurrencyCode = 'EUR' ) )
      MAPPED DATA(m1).
    COMMIT ENTITIES.
    FINAL(lv_orig_id) = m1-travel[ 1 ]-TravelID.

    MODIFY ENTITIES OF ZRAP100_R_TravelTP_sol
      ENTITY Travel
        EXECUTE copyTravel FROM VALUE #( ( %cid = 'COPY1' TravelID = lv_orig_id ) )
      MAPPED DATA(m2)
      FAILED DATA(f2).
    cl_abap_unit_assert=>assert_initial( msg = 'copy failed' act = f2 ).
    cl_abap_unit_assert=>assert_not_initial( msg = 'copy mapped' act = m2-travel ).
    COMMIT ENTITIES.

    SELECT * FROM ZRAP100_R_TravelTP_sol INTO TABLE @DATA(lt_all).
    cl_abap_unit_assert=>assert_equals( msg = 'two rows after copy' exp = 2 act = lines( lt_all ) ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ];

        let ws = lower_workspace(&files);
        assert!(
            !ws.has_errors(),
            "RAP100 workspace diagnostics: {:?}",
            ws.diagnostics
        );

        // Verify Ex 2 DDLX + DDLS UI metadata merged cleanly on projection view!
        let ui = ws
            .ui_metadata
            .get("ZRAP100_C_TRAVELTP_SOL")
            .expect("merged UI metadata for ZRAP100_C_TRAVELTP_SOL");
        assert!(ui.searchable);
        assert_eq!(ui.semantic_keys, vec!["TravelID"]);
        assert_eq!(
            ui.header_info.as_ref().and_then(|h| h.type_name.as_deref()),
            Some("Travel")
        );
        assert_eq!(ui.facets.len(), 1);
        let status_f = ui
            .fields
            .iter()
            .find(|f| f.field_upper == "OVERALLSTATUS")
            .expect("OverallStatus field annotations");
        assert_eq!(status_f.line_item_actions.len(), 3);
        assert_eq!(status_f.identification_actions.len(), 1);
        assert_eq!(
            status_f.value_help.as_ref().map(|v| v.entity_name.as_str()),
            Some("/DMO/I_Overall_Status_VH")
        );
        let fee_f = ui
            .fields
            .iter()
            .find(|f| f.field_upper == "BOOKINGFEE")
            .expect("BookingFee inherited semantics from base view");
        assert_eq!(fee_f.currency_code_field.as_deref(), Some("CurrencyCode"));

        let prog = compile_workspace(&ws);

        // 1. Run Ex 8 ABAP Unit test suite (early numbering, determinations, validations, actions, factory action, test doubles)!
        let mut vm_unit = Vm::new(&prog, VmConfig::default());
        let unit_res = vm_unit.execute(true);
        assert!(
            unit_res.runtime_error.is_none(),
            "unit runtime error: {:?}",
            unit_res.runtime_error
        );
        assert_eq!(unit_res.unit_tests.len(), 2);
        for ut in &unit_res.unit_tests {
            assert!(
                ut.passed,
                "RAP100 unit test {} failed: {:?} (exp={:?}, act={:?})",
                ut.method_name, ut.failure_message, ut.expected, ut.actual
            );
        }

        // 2. Run Ex 1 data generator (`INSERT zrap100_atravsol FROM ( SELECT ... )`)!
        let mut vm = Vm::new(&prog, VmConfig::default());
        let gen_res = vm.execute(false);
        assert!(
            gen_res.runtime_error.is_none(),
            "gen_data error: {:?}",
            gen_res.runtime_error
        );
        assert!(gen_res.console.plain_text().contains("Generated rows: 6"));

        // 3. Query OData V4 Projection Service (`ZRAP100_UI_TRAVEL_SOL/Travel`) -> verify joined VH & localized text!
        let get_res = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "GET".into(),
                path: "/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel".into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(get_res.response.status, 200, "{}", get_res.response.body);
        let get_json: serde_json::Value = serde_json::from_str(&get_res.response.body).unwrap();
        let rows = get_json["value"].as_array().unwrap();
        assert_eq!(rows.len(), 6, "rows: {rows:?}");
        assert_eq!(
            rows[0]["agencyName"], "Sunshine Travel",
            "row0: {}",
            rows[0]
        );
        assert_eq!(
            rows[0]["overallStatusText"], "Accepted",
            "row0: {}",
            rows[0]
        );

        // 4. OData POST through Projection BDEF -> early numbering + setStatusToOpen ('O') + validations!
        let post_res = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: "/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel".into(),
                body: serde_json::json!({
                    "AgencyID": "070001",
                    "CustomerID": "000001",
                    "BeginDate": "2027-08-01",
                    "EndDate": "2027-08-10",
                    "BookingFee": 40,
                    "TotalPrice": 1200,
                    "CurrencyCode": "EUR",
                    "Description": "Created through RAP100 Projection OData"
                })
                .to_string(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(post_res.response.status, 201, "{}", post_res.response.body);
        let created: serde_json::Value = serde_json::from_str(&post_res.response.body).unwrap();
        let new_id = created["travelID"]
            .as_str()
            .or_else(|| created["TravelID"].as_str())
            .unwrap_or_else(|| panic!("expected travelID in {created}"))
            .to_string();
        assert_eq!(new_id, "00000007", "created: {created}");
        assert_eq!(created["overallStatus"], "O", "created: {created}");

        // 5. OData parameterized bound action `deductDiscount` (`40 * 0.75 = 30`)!
        let disc_res = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: format!("/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel('{new_id}')/deductDiscount"),
                body: serde_json::json!({ "discount_percent": 25 }).to_string(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(disc_res.response.status, 200, "{}", disc_res.response.body);
        let disc_json: serde_json::Value = serde_json::from_str(&disc_res.response.body).unwrap();
        assert_eq!(disc_json["bookingFee"], 30.0, "disc_json: {disc_json}");

        // 5b. Negative parameterized bound action `deductDiscount` (150%):
        //     Verify Base→Projection `%ELEMENT-TotalPrice` maps by field NAME (not position -> endDate)!
        let bad_disc = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: format!("/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel('{new_id}')/deductDiscount"),
                body: serde_json::json!({ "discount_percent": 150 }).to_string(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(bad_disc.response.status, 400, "{}", bad_disc.response.body);
        let bad_disc_json: serde_json::Value =
            serde_json::from_str(&bad_disc.response.body).unwrap();
        let bad_disc_details = bad_disc_json["error"]["details"].as_array().unwrap();
        assert!(
            bad_disc_details.iter().any(|d| d["target"] == "totalPrice"),
            "expected %element-TotalPrice to map to totalPrice through projection BDEF, got: {bad_disc_details:?}"
        );

        // 6. Ex 7 Dynamic Instance Feature Control: Open ('O') vs Accepted ('A')!
        let proj_bdef = prog.bdefs.get("ZRAP100_C_TRAVELTP_SOL").unwrap().clone();
        let proj_eb = &proj_bdef.entities[0];
        let feats = vm
            .eval_instance_features(
                &proj_bdef,
                proj_eb,
                &[
                    (
                        vec![(
                            "TRAVELID".into(),
                            abap_cloud_value::AbapValue::Numc {
                                digits: "00000001".into(),
                                len: 8,
                            },
                        )],
                        false,
                    ),
                    (
                        vec![(
                            "TRAVELID".into(),
                            abap_cloud_value::AbapValue::Numc {
                                digits: new_id.clone(),
                                len: 8,
                            },
                        )],
                        false,
                    ),
                ],
                &abap_cloud_hir::SourceLoc::synthetic("test"),
            )
            .expect("eval_instance_features");
        // Travel 00000001 is Accepted ('A') -> update/delete/deductDiscount disabled
        assert!(!feats[0].update_enabled);
        assert!(!feats[0].delete_enabled);
        assert_eq!(feats[0].actions.get("DEDUCTDISCOUNT"), Some(&false));
        // Newly created travel is Open ('O') -> update/delete/deductDiscount enabled!
        assert!(feats[1].update_enabled);
        assert!(feats[1].delete_enabled);
        assert_eq!(feats[1].actions.get("DEDUCTDISCOUNT"), Some(&true));

        // 7. Ex 5 Negative Validation: unknown CustomerID triggers `/dmo/cm_flight_messages` & rejects OData POST!
        let bad_post = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: "/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel".into(),
                body: serde_json::json!({
                    "AgencyID": "070001",
                    "CustomerID": "999999",
                    "BeginDate": "2027-08-10",
                    "EndDate": "2027-08-01",
                    "CurrencyCode": "EUR",
                    "Description": "Invalid customer and dates"
                })
                .to_string(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(bad_post.response.status, 400, "{}", bad_post.response.body);
        assert!(
            bad_post.response.body.contains("Customer 999999 unknown"),
            "expected flight message in {}",
            bad_post.response.body
        );
        let bad_json: serde_json::Value = serde_json::from_str(&bad_post.response.body).unwrap();
        let bad_details = bad_json["error"]["details"]
            .as_array()
            .expect("structured validation error details");
        assert!(
            bad_details.iter().any(|d| d["target"] == "customerID"),
            "expected field-targeted validation detail: {bad_details:?}"
        );

        // 7b. Phase 3 OData V4 CSDL `$metadata` with DraftRoot & UI `<Annotations>`!
        let meta_res = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "GET".into(),
                path: "/odata/v4/ZRAP100_UI_TRAVEL_SOL/$metadata".into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(meta_res.response.status, 200);
        assert!(meta_res.response.body.contains("Common.v1.DraftRoot"));
        assert!(meta_res.response.body.contains("UI.v1.LineItem"));
        assert!(meta_res.response.body.contains("UI.v1.HeaderInfo"));
        assert!(meta_res.response.body.contains("draftActivate"));

        // 7c. Phase 3 OData V4 Managed Draft Lifecycle across stateless calls:
        //     POST draft -> PATCH invalid -> draftPrepare (400 + field target) -> PATCH fix -> draftActivate -> copyTravel (factory 201) -> draftEdit -> draftDiscard!
        let draft_create = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: "/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel".into(),
                body: serde_json::json!({
                    "IsActiveEntity": false,
                    "AgencyID": "070001",
                    "CustomerID": "999999",
                    "BeginDate": "2027-09-01",
                    "EndDate": "2027-09-10",
                    "BookingFee": 50,
                    "TotalPrice": 900,
                    "CurrencyCode": "EUR",
                    "Description": "Draft Trip"
                })
                .to_string(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(
            draft_create.response.status, 201,
            "{}",
            draft_create.response.body
        );
        let d_json: serde_json::Value = serde_json::from_str(&draft_create.response.body).unwrap();
        assert_eq!(d_json["IsActiveEntity"], false);
        let draft_id = d_json["travelID"].as_str().unwrap().to_string();

        // Draft Prepare rejects invalid customer `999999` with targeted detail!
        let prep_fail = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: format!(
                    "/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel(TravelID='{draft_id}',IsActiveEntity=false)/draftPrepare"
                ),
                body: "{}".into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(
            prep_fail.response.status, 400,
            "{}",
            prep_fail.response.body
        );
        assert!(prep_fail.response.body.contains("Customer 999999 unknown"));

        // PATCH draft with valid customer `000001` & updated description
        let draft_patch = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "PATCH".into(),
                path: format!(
                    "/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel(TravelID='{draft_id}',IsActiveEntity=false)"
                ),
                body: serde_json::json!({
                    "CustomerID": "000001",
                    "Description": "Activated Draft Trip"
                })
                .to_string(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(
            draft_patch.response.status, 200,
            "{}",
            draft_patch.response.body
        );

        // Activate draft -> promotes to Active (`IsActiveEntity: true`)!
        let draft_act = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: format!(
                    "/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel(TravelID='{draft_id}',IsActiveEntity=false)/draftActivate"
                ),
                body: "{}".into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(
            draft_act.response.status, 200,
            "{}",
            draft_act.response.body
        );
        let act_json: serde_json::Value = serde_json::from_str(&draft_act.response.body).unwrap();
        assert_eq!(act_json["IsActiveEntity"], true);
        assert_eq!(act_json["description"], "Activated Draft Trip");
        assert_eq!(act_json["@sap.features"]["update"], true);

        // Factory Action `copyTravel` via OData -> returns 201 with brand-new TravelID!
        let copy_res = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: format!(
                    "/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel(TravelID='{draft_id}',IsActiveEntity=true)/copyTravel"
                ),
                body: "{}".into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(copy_res.response.status, 201, "{}", copy_res.response.body);
        let copy_json: serde_json::Value = serde_json::from_str(&copy_res.response.body).unwrap();
        assert_ne!(copy_json["travelID"].as_str(), Some(draft_id.as_str()));

        // Edit active row into draft -> then Discard draft!
        let edit_res = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: format!(
                    "/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel(TravelID='{draft_id}',IsActiveEntity=true)/draftEdit"
                ),
                body: "{}".into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(edit_res.response.status, 200, "{}", edit_res.response.body);
        let edit_json: serde_json::Value = serde_json::from_str(&edit_res.response.body).unwrap();
        assert_eq!(edit_json["IsActiveEntity"], false);

        let discard_res = vm.handle_odata_request(
            None,
            &HttpRequestData {
                method: "POST".into(),
                path: format!(
                    "/odata/v4/ZRAP100_UI_TRAVEL_SOL/Travel(TravelID='{draft_id}',IsActiveEntity=false)/draftDiscard"
                ),
                body: "{}".into(),
                ..HttpRequestData::default()
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(
            discard_res.response.status, 204,
            "{}",
            discard_res.response.body
        );

        // 8. Ex 9 External EML (`TYPE TABLE FOR READ IMPORT`, `%fail-cause`, `COMMIT ENTITIES RESPONSE OF`)
        let mut ex9_files = files;
        ex9_files.push(SourceFileInput {
            name: "zrap100_cl_eml_sol.clas.abap".into(),
            content: r#"
CLASS zrap100_cl_eml_sol DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    CLASS-METHODS check_missing_read RETURNING VALUE(rv_cause) TYPE string.
ENDCLASS.
CLASS zrap100_cl_eml_sol IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    out->write( check_missing_read( ) ).
  ENDMETHOD.
  METHOD check_missing_read.
    DATA travels TYPE TABLE FOR READ IMPORT ZRAP100_R_TRAVELTP_SOL.
    travels = VALUE #( ( TravelID = '99999999' %is_draft = if_abap_behv=>mk-off ) ).
    READ ENTITIES OF ZRAP100_R_TRAVELTP_SOL
      ENTITY Travel ALL FIELDS WITH travels
      RESULT DATA(lt_read)
      FAILED DATA(failed).
    IF failed IS NOT INITIAL.
      rv_cause = failed-travel[ 1 ]-%fail-cause.
    ENDIF.
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        });
        let ws9 = lower_workspace(&ex9_files);
        assert!(!ws9.has_errors(), "{:?}", ws9.diagnostics);
        let prog9 = compile_workspace(&ws9);
        let mut vm9 = Vm::new(&prog9, VmConfig::default());
        let inv9 = vm9.invoke_script_method(
            "ZRAP100_CL_EML_SOL",
            "CHECK_MISSING_READ",
            &std::collections::HashMap::new(),
            JsonKeyMode::CamelCase,
        );
        assert!(inv9.ok, "inv9: {inv9:?}");
        assert_eq!(inv9.returning, Some(serde_json::json!("NOT_FOUND")));

        // 8b. Multi-class activeFile entrypoint selection (`resolve_entrypoint`)!
        assert_eq!(
            prog9.resolve_entrypoint(None, Some("zrap100_cl_eml_sol.clas.abap")),
            Some("ZRAP100_CL_EML_SOL".into())
        );
        assert_eq!(
            prog9.resolve_entrypoint(None, Some("zcl_rap100_gen_data_sol.clas.abap")),
            Some("ZCL_RAP100_GEN_DATA_SOL".into())
        );

        // 9. Cross-run EML draft persistence (Ex 9.4 CREATE draft with CustomerID='15'/AgencyID='070042'
        //    in VM run 1 -> persisted in ZRAP100_DTRAVSOL -> Ex 9.6 EXECUTE Activate in fresh VM run 2)!
        let mut cross_files = ex9_files;
        cross_files.push(SourceFileInput {
            name: "zcl_rap100_cross_draft.clas.abap".into(),
            content: r#"
CLASS zcl_rap100_cross_draft DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    CLASS-METHODS create_draft RETURNING VALUE(rv_id) TYPE /dmo/travel_id.
    CLASS-METHODS activate_draft IMPORTING iv_id TYPE /dmo/travel_id RETURNING VALUE(rv_ok) TYPE abap_bool.
ENDCLASS.
CLASS zcl_rap100_cross_draft IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    out->write( 'cross-run helper' ).
  ENDMETHOD.
  METHOD create_draft.
    MODIFY ENTITIES OF ZRAP100_R_TRAVELTP_SOL
      ENTITY Travel
        CREATE FIELDS ( CustomerID AgencyID BeginDate EndDate Description )
        WITH VALUE #( ( %cid = 'd1' %is_draft = if_abap_behv=>mk-on
                        CustomerID = '15' AgencyID = '070042'
                        BeginDate = cl_abap_context_info=>get_system_date( ) + 5
                        EndDate   = cl_abap_context_info=>get_system_date( ) + 15
                        Description = 'Cross-Run EML Draft' ) )
      MAPPED DATA(m) FAILED DATA(f).
    COMMIT ENTITIES RESPONSE OF ZRAP100_R_TRAVELTP_SOL FAILED DATA(fc) REPORTED DATA(rc).
    rv_id = m-travel[ 1 ]-TravelID.
  ENDMETHOD.
  METHOD activate_draft.
    MODIFY ENTITIES OF ZRAP100_R_TRAVELTP_SOL
      ENTITY Travel
        EXECUTE Activate FROM VALUE #( ( %cid = 'act1' %key-TravelID = iv_id ) )
      MAPPED DATA(m) FAILED DATA(f) REPORTED DATA(r).
    COMMIT ENTITIES RESPONSE OF ZRAP100_R_TRAVELTP_SOL FAILED DATA(fc) REPORTED DATA(rc).
    IF f IS INITIAL AND fc IS INITIAL.
      rv_ok = abap_true.
    ENDIF.
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        });
        let ws_cross = lower_workspace(&cross_files);
        assert!(!ws_cross.has_errors(), "{:?}", ws_cross.diagnostics);
        let prog_cross = compile_workspace(&ws_cross);

        // Run 1: seed active table + create draft
        let mut vm_run1 = Vm::new(&prog_cross, VmConfig::default());
        let _ = vm_run1.execute_with_entrypoint(Some("ZCL_RAP100_GEN_DATA_SOL"), false);
        let cr = vm_run1.invoke_script_method(
            "ZCL_RAP100_CROSS_DRAFT",
            "CREATE_DRAFT",
            &std::collections::HashMap::new(),
            JsonKeyMode::CamelCase,
        );
        assert!(cr.ok, "create_draft failed: {cr:?}");
        let created_draft_id = cr.returning.unwrap().as_str().unwrap().to_string();
        let active_rows = vm_run1
            .export_table_rows_json("ZRAP100_ATRAVSOL", JsonKeyMode::Upper)
            .unwrap();
        let draft_rows = vm_run1
            .export_table_rows_json("ZRAP100_DTRAVSOL", JsonKeyMode::Upper)
            .unwrap();
        assert_eq!(
            draft_rows.len(),
            1,
            "draft row persisted to ZRAP100_DTRAVSOL"
        );

        // Run 2 (brand-new stateless VM loaded with sessionTables): EXECUTE Activate hydrates draft!
        let mut vm_run2 = Vm::new(&prog_cross, VmConfig::default());
        let mut session = std::collections::HashMap::new();
        session.insert("ZRAP100_ATRAVSOL".into(), active_rows);
        session.insert("ZRAP100_DTRAVSOL".into(), draft_rows);
        vm_run2.load_table_rows(&session);
        let mut act_params = std::collections::HashMap::new();
        act_params.insert("IV_ID".into(), serde_json::json!(created_draft_id));
        let ar = vm_run2.invoke_script_method(
            "ZCL_RAP100_CROSS_DRAFT",
            "ACTIVATE_DRAFT",
            &act_params,
            JsonKeyMode::CamelCase,
        );
        assert!(ar.ok, "activate_draft failed: {ar:?}");
        assert_eq!(ar.returning, Some(serde_json::json!(true)));
        let after_active = vm_run2
            .export_table_rows_json("ZRAP100_ATRAVSOL", JsonKeyMode::Upper)
            .unwrap();
        let after_drafts = vm_run2
            .export_table_rows_json("ZRAP100_DTRAVSOL", JsonKeyMode::Upper)
            .unwrap();
        assert_eq!(
            after_active.len(),
            7,
            "activated draft promoted to active table"
        );
        assert_eq!(
            after_drafts.len(),
            0,
            "draft table cleared after activation"
        );
    }

    #[test]
    fn vm_flat_bytecode_lowers_hot_exprs_and_uses_indexed_slots() {
        let fixtures = [
            (
                "arith_loop.abap",
                "ZCL_BENCH_ARITH",
                include_str!("../benches/fixtures/arith_loop.abap"),
            ),
            (
                "string_templates.abap",
                "ZCL_BENCH_TEMPLATES",
                include_str!("../benches/fixtures/string_templates.abap"),
            ),
            (
                "loop_hashed_lookup.abap",
                "ZCL_BENCH_HASHED",
                include_str!("../benches/fixtures/loop_hashed_lookup.abap"),
            ),
            (
                "reduce_value_for.abap",
                "ZCL_BENCH_COMPREHENSION",
                include_str!("../benches/fixtures/reduce_value_for.abap"),
            ),
        ];

        fn scan_chunk(chunk: &Chunk, fname: &str, flags: &mut [bool; 11]) {
            for op in &chunk.code {
                assert!(
                    !matches!(op, Op::EvalExpr(_)),
                    "expected zero Op::EvalExpr in hot benchmark `{fname}`, got {op:?}"
                );
                match op {
                    Op::LoadSlot(_) => flags[0] = true,
                    Op::StoreSlot { .. } => flags[1] = true,
                    Op::LoadSyField(_) => flags[2] = true,
                    Op::LoadSlotField { .. } => flags[3] = true,
                    Op::StoreSlotField { .. } => flags[4] = true,
                    Op::CallBuiltin(_) => flags[5] = true,
                    Op::FormatTemplate(_) => flags[6] = true,
                    Op::TableLookupKeys { .. } => flags[7] = true,
                    Op::TableIterNext { .. } => flags[8] = true,
                    Op::MakeStruct(_) => flags[9] = true,
                    Op::TableAppendSlot { .. } => flags[10] = true,
                    _ => {}
                }
            }
            for lp in &chunk.loops {
                scan_chunk(&lp.body, fname, flags);
            }
        }

        let mut flags = [false; 11];
        for (fname, cls, src) in fixtures {
            let ws = lower_workspace(&[SourceFileInput {
                name: fname.into(),
                content: src.into(),
            }]);
            assert!(!ws.has_errors(), "{fname}: {:?}", ws.diagnostics);
            let prog = compile_workspace(&ws);
            let m = &prog.classes[cls].methods["RUN"];
            assert!(
                !m.local_names.is_empty(),
                "{fname}: expected indexed local slots"
            );
            scan_chunk(&m.chunk, fname, &mut flags);
        }
        let [
            saw_load_slot,
            saw_store_slot,
            saw_sy_field,
            saw_slot_field,
            saw_store_slot_field,
            saw_builtin,
            saw_template,
            saw_table_keys,
            saw_table_iter,
            saw_make_struct,
            saw_table_append,
        ] = flags;
        assert!(saw_load_slot && saw_store_slot && saw_sy_field);
        assert!(saw_slot_field && saw_store_slot_field);
        assert!(saw_builtin && saw_template && saw_table_keys);
        assert!(saw_table_iter && saw_make_struct && saw_table_append);
    }

    #[test]
    fn vm_short_circuit_and_or_skip_rhs_side_effects() {
        let res = eval_ok(
            r#"
DATA lv_zero TYPE i VALUE 0.
DATA lv_and  TYPE abap_bool VALUE abap_false.
DATA lv_or   TYPE abap_bool VALUE abap_false.
IF lv_zero <> 0 AND 10 / lv_zero > 1.
  lv_and = abap_true.
ENDIF.
IF lv_zero = 0 OR 10 / lv_zero > 1.
  lv_or = abap_true.
ENDIF.
FINAL(lv_expr_and) = xsdbool( lv_zero <> 0 AND 10 / lv_zero > 1 ).
FINAL(lv_expr_or)  = xsdbool( lv_zero = 0 OR 10 / lv_zero > 1 ).
out->write( |{ lv_and }/{ lv_or }/{ lv_expr_and }/{ lv_expr_or }| ).
"#,
        );
        assert_eq!(res.console.plain_text(), "/X//X");
    }

    #[test]
    fn vm_save_restore_slot_unwinds_cleanly_on_exception() {
        let res = eval_ok(
            r#"
DATA lv_i TYPE i VALUE 99.
DATA lv_caught TYPE abap_bool VALUE abap_false.
TRY.
    DATA(lv_r) = REDUCE i(
      INIT lv_acc = 0
      FOR lv_i = 0 UNTIL lv_i > 3
      NEXT lv_acc = lv_acc + 10 / lv_i ).
  CATCH cx_sy_zerodivide.
    lv_caught = abap_true.
ENDTRY.
out->write( |caught={ lv_caught } lv_i={ lv_i }| ).
"#,
        );
        assert_eq!(res.console.plain_text(), "caught=X lv_i=99");
    }

    #[test]
    fn d03_debugger_inspects_slotted_locals_templates_and_reduce_without_synthetics() {
        let ws = lower_workspace(&[SourceFileInput {
            name: "dbg_slots.abap".into(),
            content: r#"
DATA lv_a TYPE i VALUE 10.
DATA lv_b TYPE i VALUE 0.
DO 3 TIMES.
  lv_b = lv_b + COND i( WHEN sy-index MOD 2 = 1 THEN sy-index * 2 ELSE sy-index ).
ENDDO.
DATA(lv_msg) = |sum={ lv_b WIDTH = 3 ALIGN = RIGHT PAD = '0' }|.
DATA(lv_red) = REDUCE i( INIT s = 0 FOR i = 1 UNTIL i > 4 NEXT s = s + i ).
out->write( |{ lv_msg } red={ lv_red }| ).
"#
            .into(),
        }]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let trace = vm.execute_with_trace(false, 200);
        assert!(trace.execution.runtime_error.is_none());
        assert_eq!(trace.execution.console.plain_text(), "sum=010 red=10");
        assert!(!trace.steps.is_empty());

        // Synthetic slots (`__DO_LIM_*`, `__SW_*`, etc.) must never appear in debugger snapshots.
        for step in &trace.steps {
            for (vname, _) in &step.variables {
                assert!(
                    !vname.starts_with("__"),
                    "synthetic slot `{vname}` leaked into debugger snapshot"
                );
            }
        }

        // First step (at `DATA lv_a`) should not yet expose `lv_msg` or `lv_red`.
        let first_vars: Vec<&str> = trace.steps[0]
            .variables
            .iter()
            .map(|(n, _)| n.as_str())
            .collect();
        assert!(!first_vars.contains(&"lv_msg"));
        assert!(!first_vars.contains(&"lv_red"));

        // Final post-method snapshot must show all final slotted variable values accurately.
        let last = trace.steps.last().unwrap();
        let find_scalar = |name: &str| -> Option<String> {
            last.variables.iter().find_map(|(n, v)| {
                if n == name {
                    match v {
                        DebugValueView::Scalar { value, .. } => Some(value.clone()),
                        _ => None,
                    }
                } else {
                    None
                }
            })
        };
        assert_eq!(find_scalar("lv_a").as_deref(), Some("10"));
        assert_eq!(find_scalar("lv_b").as_deref(), Some("10"));
        assert_eq!(find_scalar("lv_msg").as_deref(), Some("sum=010"));
        assert_eq!(find_scalar("lv_red").as_deref(), Some("10"));
    }

    #[test]
    fn decfloat16_and_decfloat34_exact_arithmetic_rtti_and_overflow() {
        let res = eval_ok(
            r#"
DATA lv_a TYPE decfloat34 VALUE '0.1'.
DATA lv_b TYPE decfloat34 VALUE '0.2'.
DATA lv_sum TYPE decfloat34.
lv_sum = lv_a + lv_b.

DATA lv_big TYPE decfloat34 VALUE '1000000000000000000000000000000000'.
DATA lv_big1 TYPE decfloat34.
lv_big1 = lv_big + 1.

DATA lv_third16 TYPE decfloat16.
lv_third16 = decfloat16`1` / decfloat16`3`.

DATA lv_neg TYPE decfloat34 VALUE '-2.5'.
FINAL(lv_abs) = abs( lv_neg ).
FINAL(lv_floor) = floor( lv_neg ).
FINAL(lv_ceil) = ceil( lv_neg ).
FINAL(lv_round_even) = round( val = decfloat34`2.5` dec = 0 mode = cl_abap_math=>round_half_even ).

FINAL(lo_d16) = cl_abap_typedescr=>describe_by_data( lv_third16 ).
FINAL(lo_d34) = cl_abap_typedescr=>describe_by_data( lv_sum ).

DATA lv_ovf TYPE abap_bool VALUE abap_false.
TRY.
    DATA lv_bad TYPE decfloat16.
    lv_bad = '1E+385'.
  CATCH cx_sy_arithmetic_overflow.
    lv_ovf = abap_true.
ENDTRY.

out->write( |eq={ xsdbool( lv_sum = decfloat34`0.3` ) } sum={ lv_sum } big={ lv_big1 } t16={ lv_third16 } abs={ lv_abs } flr={ lv_floor } cl={ lv_ceil } re={ lv_round_even } tk={ lo_d16->type_kind }/{ lo_d34->type_kind } ovf={ lv_ovf }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "eq=X sum=0.3 big=1000000000000000000000000000000001 t16=0.3333333333333333 abs=2.5 flr=-3 cl=-2 re=2 tk=a/e ovf=X"
        );
    }

    #[test]
    fn oo_visibility_enforces_private_protected_readonly_create_private_and_friends() {
        // 1. Static HIR diagnostics (`OO_VISIBILITY_ERROR`) for illegal calls, attr access, READ-ONLY write, and CREATE PRIVATE
        let bad_ws = lower_workspace(&[SourceFileInput {
            name: "zcl_vis_bad.clas.abap".into(),
            content: r#"
CLASS lcl_secret DEFINITION CREATE PRIVATE.
  PUBLIC SECTION.
    DATA mv_ro TYPE i VALUE 7 READ-ONLY.
    CLASS-METHODS factory RETURNING VALUE(ro_self) TYPE REF TO lcl_secret.
  PROTECTED SECTION.
    METHODS prot_step RETURNING VALUE(rv_n) TYPE i.
  PRIVATE SECTION.
    DATA mv_hidden TYPE i VALUE 42.
    METHODS priv_step RETURNING VALUE(rv_n) TYPE i.
ENDCLASS.
CLASS lcl_secret IMPLEMENTATION.
  METHOD factory.
    ro_self = NEW lcl_secret( ).
  ENDMETHOD.
  METHOD prot_step.
    rv_n = 10.
  ENDMETHOD.
  METHOD priv_step.
    rv_n = mv_hidden.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_vis_bad DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_vis_bad IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo_direct) = NEW lcl_secret( ).
    FINAL(lo_ok) = lcl_secret=>factory( ).
    lo_ok->priv_step( ).
    lo_ok->prot_step( ).
    DATA(lv_h) = lo_ok->mv_hidden.
    lo_ok->mv_ro = 99.
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        let vis_errs: Vec<&str> = bad_ws
            .diagnostics
            .iter()
            .filter(|d| d.code == "OO_VISIBILITY_ERROR")
            .map(|d| d.message.as_str())
            .collect();
        assert!(
            vis_errs.len() >= 5,
            "expected >=5 OO_VISIBILITY_ERROR diagnostics, got: {vis_errs:?}"
        );
        assert!(vis_errs.iter().any(|m| m.contains("CREATE PRIVATE")));
        assert!(
            vis_errs
                .iter()
                .any(|m| m.contains("private method `PRIV_STEP`"))
        );
        assert!(
            vis_errs
                .iter()
                .any(|m| m.contains("protected method `PROT_STEP`"))
        );
        assert!(
            vis_errs
                .iter()
                .any(|m| m.contains("private attribute `MV_HIDDEN`"))
        );
        assert!(
            vis_errs
                .iter()
                .any(|m| m.contains("READ-ONLY attribute `MV_RO`"))
        );

        // 2. Runtime enforcement: dynamic/indirect call to private method raises CX_SY_DYN_CALL_ILLEGAL_METHOD
        let prog_bad = compile_workspace(&bad_ws);
        let mut vm_bad = Vm::new(&prog_bad, VmConfig::default());
        let exec_bad = vm_bad.execute(false);
        assert_eq!(
            exec_bad
                .runtime_error
                .as_ref()
                .map(|e| e.exception_class.as_str()),
            Some("CX_SY_CREATE_OBJECT_ERROR")
        );

        // 3. Valid OO patterns: self, subclass accessing PROTECTED, factory for CREATE PRIVATE,
        //    reading PUBLIC READ-ONLY, and `LOCAL FRIENDS` accessing PRIVATE members!
        let good_res = eval_ok(
            r#"
CLASS lcl_friend DEFINITION DEFERRED.
CLASS lcl_local_friend DEFINITION DEFERRED.
CLASS lcl_base DEFINITION CREATE PRIVATE FRIENDS lcl_friend.
  PUBLIC SECTION.
    DATA mv_ro TYPE i VALUE 7 READ-ONLY.
    CLASS-METHODS create RETURNING VALUE(ro_self) TYPE REF TO lcl_base.
    METHODS read_secret RETURNING VALUE(rv_v) TYPE i.
  PROTECTED SECTION.
    DATA mv_prot TYPE i VALUE 10.
    METHODS prot_double RETURNING VALUE(rv_v) TYPE i.
  PRIVATE SECTION.
    DATA mv_priv TYPE i VALUE 42.
    METHODS priv_add IMPORTING iv_x TYPE i RETURNING VALUE(rv_v) TYPE i.
ENDCLASS.
CLASS lcl_base DEFINITION LOCAL FRIENDS lcl_local_friend.
CLASS lcl_base IMPLEMENTATION.
  METHOD create.
    ro_self = NEW lcl_base( ).
  ENDMETHOD.
  METHOD read_secret.
    rv_v = me->priv_add( mv_prot ).
  ENDMETHOD.
  METHOD prot_double.
    rv_v = mv_prot * 2.
  ENDMETHOD.
  METHOD priv_add.
    rv_v = mv_priv + iv_x.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_sub DEFINITION INHERITING FROM lcl_base CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS run_sub RETURNING VALUE(rv_v) TYPE i.
ENDCLASS.
CLASS lcl_sub IMPLEMENTATION.
  METHOD run_sub.
    mv_ro = 15.
    rv_v = me->prot_double( ) + mv_ro.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_friend DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS inspect RETURNING VALUE(rv_v) TYPE i.
ENDCLASS.
CLASS lcl_friend IMPLEMENTATION.
  METHOD inspect.
    FINAL(lo_b) = NEW lcl_base( ).
    lo_b->mv_priv = 100.
    rv_v = lo_b->priv_add( 5 ).
  ENDMETHOD.
ENDCLASS.

CLASS lcl_local_friend DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS peek RETURNING VALUE(rv_v) TYPE i.
ENDCLASS.
CLASS lcl_local_friend IMPLEMENTATION.
  METHOD peek.
    FINAL(lo_b) = NEW lcl_base( ).
    rv_v = lo_b->priv_add( 8 ).
  ENDMETHOD.
ENDCLASS.

FINAL(lo_b) = lcl_base=>create( ).
FINAL(lo_s) = NEW lcl_sub( ).
out->write( |ro={ lo_b->mv_ro } sec={ lo_b->read_secret( ) } sub={ lo_s->run_sub( ) } fr={ lcl_friend=>inspect( ) } lfr={ lcl_local_friend=>peek( ) }| ).
"#,
        );
        assert_eq!(
            good_res.console.plain_text(),
            "ro=7 sec=52 sub=35 fr=105 lfr=50"
        );
    }

    #[test]
    fn static_semantics_reject_final_write_abstract_instantiation_unimplemented_and_missing_params()
    {
        let ws = lower_workspace(&[SourceFileInput {
            name: "zcl_sem_bad.clas.abap".into(),
            content: r#"
INTERFACE zif_worker.
  METHODS work IMPORTING iv_job TYPE string RETURNING VALUE(rv_ok) TYPE abap_bool.
ENDINTERFACE.

CLASS lcl_base DEFINITION ABSTRACT.
  PUBLIC SECTION.
    METHODS compute ABSTRACT RETURNING VALUE(rv_n) TYPE i.
ENDCLASS.
CLASS lcl_base IMPLEMENTATION.
ENDCLASS.

CLASS lcl_broken DEFINITION INHERITING FROM lcl_base CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES zif_worker.
    METHODS greet IMPORTING iv_first TYPE string iv_last TYPE string RETURNING VALUE(rv_msg) TYPE string.
ENDCLASS.
CLASS lcl_broken IMPLEMENTATION.
  METHOD greet.
    iv_first = 'hacked'.
    FINAL(lv_const) = 10.
    lv_const = 20.
    rv_msg = iv_first && iv_last.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_sem_bad DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sem_bad IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo_abs) = NEW lcl_base( ).
    FINAL(lo_b) = NEW lcl_broken( ).
    lo_b->greet( iv_first = 'Ada' ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);

        let codes: Vec<&str> = ws.diagnostics.iter().map(|d| d.code.as_str()).collect();
        assert!(
            codes.contains(&"OO_UNIMPLEMENTED_METHOD"),
            "expected OO_UNIMPLEMENTED_METHOD in {codes:?}"
        );
        assert_eq!(
            ws.diagnostics
                .iter()
                .filter(|d| d.code == "OO_UNIMPLEMENTED_METHOD")
                .count(),
            2,
            "expected 2 unimplemented method diagnostics (ABSTRACT + INTERFACE): {:?}",
            ws.diagnostics
        );
        assert_eq!(
            ws.diagnostics
                .iter()
                .filter(|d| d.code == "SEMANTIC_FINAL_WRITE")
                .count(),
            2,
            "expected 2 SEMANTIC_FINAL_WRITE diagnostics (IMPORTING + FINAL): {:?}",
            ws.diagnostics
        );
        assert!(
            codes.contains(&"OO_ABSTRACT_CLASS"),
            "expected OO_ABSTRACT_CLASS in {codes:?}"
        );
        assert!(
            codes.contains(&"OO_MISSING_MANDATORY_PARAM"),
            "expected OO_MISSING_MANDATORY_PARAM in {codes:?}"
        );

        // Runtime guard also blocks ABSTRACT instantiation
        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let exec = vm.execute(false);
        assert_eq!(
            exec.runtime_error
                .as_ref()
                .map(|e| e.exception_class.as_str()),
            Some("CX_SY_CREATE_OBJECT_ERROR")
        );
    }

    #[test]
    fn abap_cloud_substring_bitwise_enum_assign_component_and_secondary_keys() {
        let res = eval_ok(
            r#"
" 1. Offset/length substring on string & xstring
DATA lv_text TYPE string VALUE 'ABAP_CLOUD_2611'.
DATA lv_off TYPE i VALUE 5.
DATA lv_len TYPE i VALUE 5.
FINAL(lv_s1) = lv_text+0(4).
FINAL(lv_s2) = lv_text+11.
FINAL(lv_s3) = lv_text+lv_off(lv_len).

" 2. Bitwise operations on xstring
DATA lv_x1 TYPE xstring VALUE 'F00F'.
DATA lv_x2 TYPE xstring VALUE '0FF0'.
FINAL(lv_and) = lv_x1 BIT-AND lv_x2.
FINAL(lv_or)  = lv_x1 BIT-OR lv_x2.
FINAL(lv_xor) = lv_x1 BIT-XOR lv_x1.
FINAL(lv_not) = BIT-NOT lv_x1.
FINAL(lv_xslice) = lv_x1+1(1).

" 3. TYPES BEGIN OF ENUM (structured & flat)
TYPES: BEGIN OF ENUM ty_status STRUCTURE status BASE TYPE c,
         initial VALUE IS INITIAL,
         open    VALUE 'O',
         closed  VALUE 'C',
       END OF ENUM ty_status STRUCTURE status.
DATA lv_st TYPE ty_status VALUE status-open.

" 4. Dynamic ASSIGN COMPONENT ... OF STRUCTURE (read & in-place mutation + miss)
TYPES: BEGIN OF ty_prod,
         code  TYPE c LENGTH 4,
         price TYPE i,
       END OF ty_prod.
DATA ls_p TYPE ty_prod VALUE VALUE #( code = 'P01' price = 100 ).
ASSIGN COMPONENT 'PRICE' OF STRUCTURE ls_p TO FIELD-SYMBOL(<lv_price>).
<lv_price> = 250.
ASSIGN COMPONENT 1 OF STRUCTURE ls_p TO FIELD-SYMBOL(<lv_code>).
DATA lv_miss_subrc TYPE i.
ASSIGN COMPONENT 'NO_SUCH' OF STRUCTURE ls_p TO FIELD-SYMBOL(<lv_none>).
lv_miss_subrc = sy-subrc.

" 5. Secondary table keys (SORTED iteration order + UNIQUE HASHED duplicate guard)
TYPES ty_prods TYPE STANDARD TABLE OF ty_prod WITH EMPTY KEY
  WITH NON-UNIQUE SORTED KEY by_price COMPONENTS price
  WITH UNIQUE HASHED KEY by_code COMPONENTS code.
DATA lt_p TYPE ty_prods.
INSERT VALUE #( code = 'B' price = 300 ) INTO TABLE lt_p.
INSERT VALUE #( code = 'A' price = 100 ) INTO TABLE lt_p.
INSERT VALUE #( code = 'C' price = 200 ) INTO TABLE lt_p.
" Duplicate on UNIQUE secondary key `by_code` rejected (sy-subrc = 4)
INSERT VALUE #( code = 'A' price = 999 ) INTO TABLE lt_p.
FINAL(lv_dup_rc) = sy-subrc.

DATA lv_order TYPE string.
LOOP AT lt_p INTO DATA(ls_it) USING KEY by_price.
  lv_order = lv_order && ls_it-code.
ENDLOOP.
FINAL(lv_by_code) = lt_p[ KEY by_code code = 'C' ]-price.

out->write( |sub={ lv_s1 }/{ lv_s2 }/{ lv_s3 } bit={ lv_and }/{ lv_or }/{ lv_xor }/{ lv_not }/{ lv_xslice } enum={ lv_st } comp={ <lv_code> }:{ ls_p-price }/{ lv_miss_subrc } key={ lv_order }/{ lv_by_code }/{ lv_dup_rc }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "sub=ABAP/2611/CLOUD bit=0000/FFFF/0000/0FF0/0F enum=O comp=P01:250/4 key=ACB/200/4"
        );
    }

    #[test]
    fn tier1_instance_of_case_type_of_is_supplied_aliases_like_exact_and_final_guards() {
        // 1. Runtime test: IS INSTANCE OF, CASE TYPE OF ... INTO, IS SUPPLIED, ALIASES, LIKE, EXACT
        let res = eval_ok(
            r#"
INTERFACE lif_greeter.
  METHODS say_hi IMPORTING iv_name TYPE string OPTIONAL RETURNING VALUE(rv_txt) TYPE string.
ENDINTERFACE.

CLASS lcl_animal DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS sound RETURNING VALUE(rv_s) TYPE string.
ENDCLASS.
CLASS lcl_animal IMPLEMENTATION.
  METHOD sound.
    rv_s = '...'.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_dog DEFINITION INHERITING FROM lcl_animal CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES lif_greeter.
    ALIASES greet FOR lif_greeter~say_hi.
    METHODS sound REDEFINITION.
    METHODS bark RETURNING VALUE(rv_s) TYPE string.
ENDCLASS.
CLASS lcl_dog IMPLEMENTATION.
  METHOD sound.
    rv_s = 'woof'.
  ENDMETHOD.
  METHOD bark.
    rv_s = 'WOOF!'.
  ENDMETHOD.
  METHOD lif_greeter~say_hi.
    IF iv_name IS SUPPLIED.
      rv_txt = |Hi { iv_name }|.
    ELSE.
      rv_txt = 'Hi anon'.
    ENDIF.
  ENDMETHOD.
ENDCLASS.

DATA lo_a TYPE REF TO lcl_animal.
lo_a = NEW lcl_dog( ).
FINAL(lv_is_dog) = xsdbool( lo_a IS INSTANCE OF lcl_dog ).
FINAL(lv_is_intf) = xsdbool( lo_a IS INSTANCE OF lif_greeter ).

DATA lv_case_res TYPE string.
CASE TYPE OF lo_a.
  WHEN TYPE lcl_dog INTO FINAL(lo_d).
    lv_case_res = lo_d->bark( ) && '|' && lo_d->greet( ) && '|' && lo_d->greet( iv_name = 'Rex' ).
  WHEN OTHERS.
    lv_case_res = 'other'.
ENDCASE.

" LIKE declarations
DATA lv_orig TYPE p LENGTH 8 DECIMALS 2 VALUE '12.50'.
DATA lv_copy LIKE lv_orig VALUE '3.50'.
DATA lt_nums LIKE STANDARD TABLE OF lv_orig.
APPEND lv_orig TO lt_nums.
DATA ls_line LIKE LINE OF lt_nums.
ls_line = lt_nums[ 1 ] + lv_copy.

" EXACT lossless conversion: succeeds on exact integer, raises CX_SY_CONVERSION_ROUNDING on loss
DATA lv_exact_ok TYPE i.
lv_exact_ok = EXACT i( p`14.00` ).
DATA lv_exact_err TYPE abap_bool VALUE abap_false.
TRY.
    DATA(lv_bad) = EXACT i( p`14.25` ).
  CATCH cx_sy_conversion_rounding.
    lv_exact_err = abap_true.
ENDTRY.

out->write( |inst={ lv_is_dog }/{ lv_is_intf } case={ lv_case_res } like={ ls_line } ex={ lv_exact_ok }/{ lv_exact_err }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "inst=X/X case=WOOF!|Hi anon|Hi Rex like=16.00 ex=14/X"
        );

        // 2. Static checks: FINAL class inheritance, FINAL method redefinition, missing REDEFINITION
        let bad_ws = lower_workspace(&[SourceFileInput {
            name: "zcl_final_bad.clas.abap".into(),
            content: r#"
CLASS lcl_sealed DEFINITION FINAL.
ENDCLASS.
CLASS lcl_sealed IMPLEMENTATION.
ENDCLASS.
CLASS lcl_illegal_sub DEFINITION INHERITING FROM lcl_sealed.
ENDCLASS.
CLASS lcl_illegal_sub IMPLEMENTATION.
ENDCLASS.

CLASS lcl_parent DEFINITION.
  PUBLIC SECTION.
    METHODS locked FINAL.
    METHODS overridable.
ENDCLASS.
CLASS lcl_parent IMPLEMENTATION.
  METHOD locked.
  ENDMETHOD.
  METHOD overridable.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_child DEFINITION INHERITING FROM lcl_parent.
  PUBLIC SECTION.
    METHODS locked REDEFINITION.
    METHODS overridable.
ENDCLASS.
CLASS lcl_child IMPLEMENTATION.
  METHOD locked.
  ENDMETHOD.
  METHOD overridable.
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        let codes: Vec<&str> = bad_ws.diagnostics.iter().map(|d| d.code.as_str()).collect();
        assert!(codes.contains(&"OO_FINAL_CLASS"), "codes: {codes:?}");
        assert!(codes.contains(&"OO_FINAL_METHOD"), "codes: {codes:?}");
        assert!(
            codes.contains(&"OO_MISSING_REDEFINITION"),
            "codes: {codes:?}"
        );
    }

    #[test]
    fn tier2_shift_translate_find_events_statics_hex_int1_int2_timestamps_and_retry() {
        let res = eval_ok(
            r#"
" 1. SHIFT, TRANSLATE, FIND statements
DATA lv_s TYPE string VALUE '00042'.
SHIFT lv_s LEFT DELETING LEADING '0'.
DATA lv_up TYPE string VALUE 'hello'.
TRANSLATE lv_up TO UPPER CASE.
DATA lv_off TYPE i.
DATA lv_len TYPE i.
DATA lv_cnt TYPE i.
FIND ALL OCCURRENCES OF PCRE `\d+` IN 'a12b345c' MATCH OFFSET lv_off MATCH LENGTH lv_len MATCH COUNT lv_cnt.

" 2. ABAP OO EVENTS + SET HANDLER + RAISE EVENT + ACTIVATION
CLASS lcl_counter DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    EVENTS changed EXPORTING VALUE(ev_val) TYPE i.
    METHODS bump IMPORTING iv_n TYPE i.
    CLASS-METHODS next_id RETURNING VALUE(rv_id) TYPE i.
ENDCLASS.
CLASS lcl_counter IMPLEMENTATION.
  METHOD bump.
    RAISE EVENT changed EXPORTING ev_val = iv_n.
  ENDMETHOD.
  METHOD next_id.
    STATICS sv_seq TYPE i VALUE 10.
    sv_seq += 1.
    rv_id = sv_seq.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_listener DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    DATA mv_sum TYPE i VALUE 0.
    METHODS on_changed FOR EVENT changed OF lcl_counter IMPORTING ev_val.
ENDCLASS.
CLASS lcl_listener IMPLEMENTATION.
  METHOD on_changed.
    mv_sum += ev_val.
  ENDMETHOD.
ENDCLASS.

FINAL(lo_c) = NEW lcl_counter( ).
FINAL(lo_l) = NEW lcl_listener( ).
SET HANDLER lo_l->on_changed FOR lo_c.
lo_c->bump( 5 ).
lo_c->bump( 7 ).
SET HANDLER lo_l->on_changed FOR lo_c ACTIVATION abap_false.
lo_c->bump( 100 ).

" 3. STATICS persistence across method calls
FINAL(lv_id1) = lcl_counter=>next_id( ).
FINAL(lv_id2) = lcl_counter=>next_id( ).

" 4. Fixed-length TYPE x LENGTH 2 + INT1/INT2 overflow bounds
DATA lv_hex TYPE x LENGTH 2 VALUE 'AB'.
DATA lv_i1 TYPE int1 VALUE 255.
DATA lv_i1_ovf TYPE abap_bool VALUE abap_false.
TRY.
    lv_i1 = 256.
  CATCH cx_sy_arithmetic_overflow.
    lv_i1_ovf = abap_true.
ENDTRY.
DATA lv_i2_ovf TYPE abap_bool VALUE abap_false.
TRY.
    DATA lv_i2 TYPE int2.
    lv_i2 = 40000.
  CATCH cx_sy_arithmetic_overflow.
    lv_i2_ovf = abap_true.
ENDTRY.

" 5. GET TIME STAMP + CONVERT TIME STAMP / CONVERT DATE
DATA lv_ts TYPE string.
GET TIME STAMP FIELD lv_ts.
DATA lv_d TYPE d.
DATA lv_t TYPE t.
CONVERT TIME STAMP '20261230233000' TIME ZONE 'CET' INTO DATE lv_d TIME lv_t.
DATA lv_rt_ts TYPE string.
CONVERT DATE lv_d TIME lv_t INTO TIME STAMP lv_rt_ts TIME ZONE 'CET'.

" 6. RETRY inside CATCH block
DATA lv_try_count TYPE i VALUE 0.
TRY.
    lv_try_count += 1.
    IF lv_try_count < 3.
      RAISE EXCEPTION TYPE cx_sy_zerodivide.
    ENDIF.
  CATCH cx_sy_zerodivide.
    RETRY.
ENDTRY.

out->write( |str={ lv_s }/{ lv_up }/{ lv_off }:{ lv_len }:{ lv_cnt } evt={ lo_l->mv_sum } stat={ lv_id1 }/{ lv_id2 } hex={ lv_hex } ovf={ lv_i1_ovf }/{ lv_i2_ovf } tz={ lv_d }:{ lv_t }:{ lv_rt_ts } retry={ lv_try_count }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "str=42/HELLO/4:3:2 evt=12 stat=11/12 hex=AB00 ovf=X/X tz=20261231:003000:20261230233000 retry=3"
        );
    }

    #[test]
    fn tier3_undeclared_var_unknown_method_and_released_cloud_stdlib_classes() {
        // 1. Static compile-time detection of undeclared variables & unknown methods in untaken branches!
        let bad_ws = lower_workspace(&[SourceFileInput {
            name: "zcl_t3_bad.clas.abap".into(),
            content: r#"
CLASS lcl_svc DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS ping RETURNING VALUE(rv_ok) TYPE abap_bool.
ENDCLASS.
CLASS lcl_svc IMPLEMENTATION.
  METHOD ping.
    rv_ok = abap_true.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_t3_bad DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_t3_bad IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo_s) = NEW lcl_svc( ).
    IF 1 = 2.
      lv_never_declared = 42.
      out->write( lv_also_missing ).
      lo_s->does_not_exist( ).
    ENDIF.
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        let codes: Vec<&str> = bad_ws.diagnostics.iter().map(|d| d.code.as_str()).collect();
        assert_eq!(
            bad_ws
                .diagnostics
                .iter()
                .filter(|d| d.code == "SEMANTIC_UNDECLARED_VAR")
                .count(),
            2,
            "expected 2 SEMANTIC_UNDECLARED_VAR diagnostics: {:?}",
            bad_ws.diagnostics
        );
        assert!(
            codes.contains(&"OO_UNKNOWN_METHOD"),
            "expected OO_UNKNOWN_METHOD in {codes:?}"
        );

        // 2. Released ABAP Cloud stdlib: CL_ABAP_MATH, CL_ABAP_FORMAT + escape, XCO_CP,
        //    CL_ABAP_STRING_UTILITIES, and CL_ABAP_TABLEDESCR=>CREATE + CREATE DATA ... TYPE HANDLE!
        let res = eval_ok(
            r#"
FINAL(lv_r_even) = round( val = decfloat34`2.5` dec = 0 mode = cl_abap_math=>round_half_even ).
FINAL(lv_r_up)   = round( val = decfloat34`2.5` dec = 0 mode = cl_abap_math=>round_half_up ).
FINAL(lv_url)    = escape( val = 'a b&c' format = cl_abap_format=>e_url ).
FINAL(lv_json_e) = escape( val = 'hi "you"' format = cl_abap_format=>e_json_string ).
FINAL(lv_xco_s)  = xco_cp=>string( 'abap' )->to_upper_case( )->append( '_CLOUD' )->value.
FINAL(lv_xco_d)  = xco_cp=>sy->date( )->year.

DATA lv_pad TYPE string VALUE 'trim   '.
cl_abap_string_utilities=>del_trailing_blanks( CHANGING str = lv_pad ).

" Dynamic RTTI table creation via `CL_ABAP_TABLEDESCR=>CREATE` + `CREATE DATA ... TYPE HANDLE`
DATA lv_sample TYPE string.
FINAL(lo_elem) = cl_abap_typedescr=>describe_by_data( lv_sample ).
FINAL(lo_tabd) = cl_abap_tabledescr=>create( p_line_type = lo_elem ).
DATA lr_dyn TYPE REF TO data.
CREATE DATA lr_dyn TYPE HANDLE lo_tabd.
FIELD-SYMBOLS <lt_dyn> TYPE STANDARD TABLE.
ASSIGN lr_dyn->* TO <lt_dyn>.
APPEND 'dynamic_row' TO <lt_dyn>.

out->write( |rnd={ lv_r_even }/{ lv_r_up } url={ lv_url } je={ lv_json_e } xco={ lv_xco_s }:{ lv_xco_d } util=[{ lv_pad }] dyn={ lines( <lt_dyn> ) }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "rnd=2/3 url=a%20b%26c je=hi \\\"you\\\" xco=ABAP_CLOUD:2026 util=[trim] dyn=1"
        );
    }

    #[test]
    fn wt2_01_sql_offset_cross_join_and_sql_compiler_dialects() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_a,
         code TYPE c LENGTH 2,
       END OF ty_a,
       BEGIN OF ty_b,
         num TYPE i,
       END OF ty_b.
DATA lt_a TYPE STANDARD TABLE OF ty_a WITH EMPTY KEY.
DATA lt_b TYPE STANDARD TABLE OF ty_b WITH EMPTY KEY.
lt_a = VALUE #( ( code = 'A1' ) ( code = 'A2' ) ).
lt_b = VALUE #( ( num = 10 ) ( num = 20 ) ( num = 30 ) ).

" 1. CROSS JOIN (2 x 3 = 6 Cartesian product rows)
SELECT a~code, b~num
  FROM @lt_a AS a
  CROSS JOIN @lt_b AS b
  ORDER BY a~code ASCENDING, b~num ASCENDING
  INTO TABLE @FINAL(lt_cross).

" 2. Pagination: UP TO 2 ROWS OFFSET 2 -> (A1,30), (A2,10)
SELECT a~code, b~num
  FROM @lt_a AS a
  CROSS JOIN @lt_b AS b
  ORDER BY a~code ASCENDING, b~num ASCENDING
  UP TO 2 ROWS
  OFFSET 2
  INTO TABLE @FINAL(lt_page).

" 3. OFFSET alone (skip first 4 -> 2 remaining: (A2,20), (A2,30))
SELECT a~code, b~num
  FROM @lt_a AS a
  CROSS JOIN @lt_b AS b
  ORDER BY a~code ASCENDING, b~num ASCENDING
  OFFSET 4
  INTO TABLE @FINAL(lt_off_only).

out->write( |cross={ lines( lt_cross ) } page={ lt_page[ 1 ]-code }:{ lt_page[ 1 ]-num },{ lt_page[ 2 ]-code }:{ lt_page[ 2 ]-num }({ lines( lt_page ) }) off={ lt_off_only[ 1 ]-code }:{ lt_off_only[ 1 ]-num }({ lines( lt_off_only ) })| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "cross=6 page=A1:30,A2:10(2) off=A2:20(2)"
        );

        // Verify parameterized SQL compilation across HANA, Postgres, and SQLite
        let ws = lower_workspace(&[SourceFileInput {
            name: "zcl_sql_emit.clas.abap".into(),
            content: r#"
CLASS zcl_sql_emit DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_sql_emit IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT c~carrier_id,
           LEAD( f~price, 1, 0 ) OVER( PARTITION BY c~carrier_id ORDER BY f~flight_date ASCENDING ) AS next_p,
           LAST_VALUE( f~price ) OVER( PARTITION BY c~carrier_id ORDER BY f~flight_date ASCENDING ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING ) AS last_p,
           NTILE( 4 ) OVER( ORDER BY f~price DESCENDING ) AS qtile
      FROM /dmo/carrier AS c
      CROSS JOIN /dmo/flight AS f
      ORDER BY c~carrier_id ASCENDING
      UP TO 10 ROWS
      OFFSET 5
      INTO TABLE @DATA(lt_out).

    SELECT carrier_id, currency_code, GROUPING( carrier_id ) AS g_carr, SUM( price ) AS tot
      FROM /dmo/flight
      GROUP BY GROUPING SETS ( ( carrier_id, currency_code ), ( carrier_id ), ( ) )
      OFFSET 2
      INTO TABLE @DATA(lt_gs).
    out->write( lines( lt_out ) + lines( lt_gs ) ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);
        let main_chunk = &prog.classes["ZCL_SQL_EMIT"].methods["IF_OO_ADT_CLASSRUN~MAIN"].chunk;
        let plan1 = &main_chunk.selects[0].spec.query;
        let plan2 = &main_chunk.selects[1].spec.query;

        for dialect in [SqlDialect::Hana, SqlDialect::Postgres, SqlDialect::Sqlite] {
            let sql1 = compile_query_plan_to_sql(plan1, dialect, &std::collections::HashMap::new())
                .unwrap();
            assert!(sql1.sql.contains("CROSS JOIN"), "{dialect:?}: {}", sql1.sql);
            assert!(
                !sql1.sql.contains("CROSS JOIN \"/DMO/FLIGHT\" AS \"F\" ON"),
                "CROSS JOIN must not emit ON: {}",
                sql1.sql
            );
            assert!(sql1.sql.contains("LEAD("), "{}", sql1.sql);
            assert!(sql1.sql.contains("LAST_VALUE("), "{}", sql1.sql);
            assert!(
                sql1.sql
                    .contains("ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING"),
                "{}",
                sql1.sql
            );
            assert!(sql1.sql.contains("NTILE("), "{}", sql1.sql);
            assert!(
                sql1.sql.contains("LIMIT ") && sql1.sql.contains("OFFSET "),
                "{}",
                sql1.sql
            );

            let sql2 = compile_query_plan_to_sql(plan2, dialect, &std::collections::HashMap::new())
                .unwrap();
            assert!(sql2.sql.contains("GROUPING SETS"), "{}", sql2.sql);
            assert!(sql2.sql.contains("GROUPING("), "{}", sql2.sql);
            assert!(sql2.sql.contains("OFFSET "), "{}", sql2.sql);
        }
    }

    #[test]
    fn wt2_02_sql_window_functions_lead_lag_first_last_ntile_and_frames() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_sale,
         region TYPE c LENGTH 1,
         day    TYPE i,
         amt    TYPE i,
       END OF ty_sale.
DATA lt_sales TYPE STANDARD TABLE OF ty_sale WITH EMPTY KEY.
lt_sales = VALUE #(
  ( region = 'E' day = 1 amt = 10 )
  ( region = 'E' day = 2 amt = 20 )
  ( region = 'E' day = 3 amt = 30 )
  ( region = 'W' day = 1 amt = 100 )
  ( region = 'W' day = 2 amt = 200 )
).

SELECT region, day, amt,
       LEAD( amt, 1, -1 ) OVER( PARTITION BY region ORDER BY day ASCENDING ) AS next_amt,
       LAG( amt, 1, -1 )  OVER( PARTITION BY region ORDER BY day ASCENDING ) AS prev_amt,
       FIRST_VALUE( amt ) OVER( PARTITION BY region ORDER BY day ASCENDING ) AS first_amt,
       LAST_VALUE( amt )  OVER( PARTITION BY region ORDER BY day ASCENDING ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING ) AS last_amt,
       SUM( amt )         OVER( PARTITION BY region ORDER BY day ASCENDING ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING ) AS win_sum,
       NTILE( 2 )         OVER( ORDER BY amt ASCENDING ) AS bucket
  FROM @lt_sales AS s
  ORDER BY region ASCENDING, day ASCENDING
  INTO TABLE @FINAL(lt_win).

DATA(lv_out) = ||.
LOOP AT lt_win INTO DATA(ls_w).
  IF lv_out IS NOT INITIAL.
    lv_out = lv_out && `;`.
  ENDIF.
  lv_out = lv_out && |{ ls_w-region }{ ls_w-day }:{ ls_w-prev_amt }/{ ls_w-next_amt }/{ ls_w-first_amt }/{ ls_w-last_amt }/{ ls_w-win_sum }/b{ ls_w-bucket }|.
ENDLOOP.
out->write( lv_out ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "E1:-1/20/10/30/30/b1;E2:10/30/10/30/60/b1;E3:20/-1/10/30/50/b1;W1:-1/200/100/200/300/b2;W2:100/-1/100/200/300/b2"
        );
    }

    #[test]
    fn wt2_03_sql_grouping_sets_rollup_cube_and_grouping_helper() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_rev,
         dept TYPE c LENGTH 3,
         team TYPE c LENGTH 2,
         rev  TYPE i,
       END OF ty_rev.
DATA lt_rev TYPE STANDARD TABLE OF ty_rev WITH EMPTY KEY.
lt_rev = VALUE #(
  ( dept = 'ENG' team = 'T1' rev = 100 )
  ( dept = 'ENG' team = 'T2' rev = 200 )
  ( dept = 'SLS' team = 'T1' rev = 50 )
).

" 1. GROUPING SETS with GROUPING( col ) + CASE
SELECT CASE WHEN GROUPING( dept ) = 1 THEN 'ALL' ELSE dept END AS dept,
       CASE WHEN GROUPING( team ) = 1 THEN 'ALL' ELSE team END AS team,
       GROUPING( dept ) AS gd,
       GROUPING( team ) AS gt,
       SUM( rev ) AS total
  FROM @lt_rev AS r
  GROUP BY GROUPING SETS ( ( dept, team ), ( dept ), ( ) )
  INTO TABLE @FINAL(lt_gs).

" 2. ROLLUP( dept, team ) -> 3 detail + 2 dept subtotals + 1 grand total = 6 rows
SELECT dept, team, GROUPING( dept ) AS gd, GROUPING( team ) AS gt, SUM( rev ) AS total
  FROM @lt_rev AS r
  GROUP BY ROLLUP( dept, team )
  INTO TABLE @FINAL(lt_rollup).

" 3. CUBE( dept, team ) -> 3 detail + 2 dept + 2 team + 1 grand total = 8 rows
SELECT dept, team, GROUPING( dept ) AS gd, GROUPING( team ) AS gt, SUM( rev ) AS total
  FROM @lt_rev AS r
  GROUP BY CUBE( dept, team )
  INTO TABLE @FINAL(lt_cube).

DATA(lv_gs) = ||.
LOOP AT lt_gs INTO DATA(ls_g).
  IF lv_gs IS NOT INITIAL.
    lv_gs = lv_gs && `,`.
  ENDIF.
  lv_gs = lv_gs && |{ ls_g-dept }/{ ls_g-team }({ ls_g-gd }{ ls_g-gt })={ ls_g-total }|.
ENDLOOP.
out->write( |gs=[{ lv_gs }] rollup={ lines( lt_rollup ) } cube={ lines( lt_cube ) }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "gs=[ENG/T1(00)=100,ENG/T2(00)=200,SLS/T1(00)=50,ENG/ALL(01)=300,SLS/ALL(01)=50,ALL/ALL(11)=350] rollup=6 cube=8"
        );
    }

    #[test]
    fn wt2_04_sql_package_size_indicators_and_for_all_entries_empty_safe() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_item,
         id  TYPE i,
         val TYPE c LENGTH 4,
       END OF ty_item,
       BEGIN OF ty_extra,
         id   TYPE i,
         note TYPE c LENGTH 4,
       END OF ty_extra,
       BEGIN OF ty_ind,
         id   TYPE c LENGTH 1,
         val  TYPE c LENGTH 1,
         note TYPE c LENGTH 1,
       END OF ty_ind,
       BEGIN OF ty_joined_ind,
         id   TYPE i,
         val  TYPE c LENGTH 4,
         note TYPE c LENGTH 4,
         ind  TYPE ty_ind,
       END OF ty_joined_ind.

DATA lt_items TYPE STANDARD TABLE OF ty_item WITH EMPTY KEY.
lt_items = VALUE #(
  ( id = 1 val = 'ONE' )
  ( id = 2 val = 'TWO' )
  ( id = 3 val = 'THR' )
  ( id = 4 val = 'FOU' )
  ( id = 5 val = 'FIV' )
).
DATA lt_extra TYPE STANDARD TABLE OF ty_extra WITH EMPTY KEY.
lt_extra = VALUE #( ( id = 1 note = 'OK' ) ).

" 1. SELECT ... INTO TABLE <itab> PACKAGE SIZE 2 ... ENDSELECT.
DATA lt_batch TYPE STANDARD TABLE OF ty_item WITH EMPTY KEY.
DATA lv_batches TYPE string.
DATA lv_iter TYPE i VALUE 0.
SELECT id, val
  FROM @lt_items AS i
  ORDER BY id ASCENDING
  INTO TABLE @lt_batch
  PACKAGE SIZE 2.
  lv_iter += 1.
  IF lv_batches IS NOT INITIAL.
    lv_batches = lv_batches && `,`.
  ENDIF.
  lv_batches = lv_batches && |{ lines( lt_batch ) }@{ sy-dbcnt }|.
ENDSELECT.

" 2. PACKAGE SIZE with 0 matching rows must execute loop 0 times and set sy-subrc = 4
DATA lv_zero_iter TYPE i VALUE 0.
SELECT id, val
  FROM @lt_items AS i
  WHERE id > 999
  INTO TABLE @lt_batch
  PACKAGE SIZE 2.
  lv_zero_iter += 1.
ENDSELECT.
DATA(lv_zero_subrc) = sy-subrc.

" 3. INDICATORS SET STRUCTURE ind & INDICATORS NOT SET STRUCTURE ind on LEFT OUTER JOIN
DATA lt_set TYPE STANDARD TABLE OF ty_joined_ind WITH EMPTY KEY.
SELECT i~id, i~val, e~note
  FROM @lt_items AS i
  LEFT OUTER JOIN @lt_extra AS e ON i~id = e~id
  WHERE i~id <= 2
  ORDER BY i~id ASCENDING
  INTO CORRESPONDING FIELDS OF TABLE @lt_set
  INDICATORS SET STRUCTURE ind.

DATA lt_not_set TYPE STANDARD TABLE OF ty_joined_ind WITH EMPTY KEY.
SELECT i~id, i~val, e~note
  FROM @lt_items AS i
  LEFT OUTER JOIN @lt_extra AS e ON i~id = e~id
  WHERE i~id <= 2
  ORDER BY i~id ASCENDING
  INTO CORRESPONDING FIELDS OF TABLE @lt_not_set
  INDICATORS NOT SET STRUCTURE ind.

" 4. FOR ALL ENTRIES with EMPTY driver table -> 0 rows and sy-subrc = 4 (NEVER full table scan!)
DATA lt_empty_keys TYPE STANDARD TABLE OF ty_item WITH EMPTY KEY.
SELECT FROM /dmo/carrier
  FIELDS carrier_id, name
  FOR ALL ENTRIES IN @lt_empty_keys
  WHERE carrier_id = @lt_empty_keys-val
  INTO TABLE @FINAL(lt_fae_empty).
DATA(lv_fae_empty_subrc) = sy-subrc.
DATA(lv_fae_empty_dbcnt) = sy-dbcnt.

" 5. FOR ALL ENTRIES with duplicate keys -> deduplicated result
DATA lt_dup_keys TYPE STANDARD TABLE OF ty_item WITH EMPTY KEY.
lt_dup_keys = VALUE #( ( id = 1 val = 'LH' ) ( id = 2 val = 'LH' ) ( id = 3 val = 'AA' ) ).
SELECT FROM /dmo/carrier
  FIELDS carrier_id
  FOR ALL ENTRIES IN @lt_dup_keys
  WHERE carrier_id = @lt_dup_keys-val
  INTO TABLE @FINAL(lt_fae_dedup).

out->write( |pkg={ lv_iter }({ lv_batches }) zero={ lv_zero_iter }/{ lv_zero_subrc } set={ lt_set[ 1 ]-ind-val }{ lt_set[ 1 ]-ind-note }/{ lt_set[ 2 ]-ind-val }{ lt_set[ 2 ]-ind-note } nset={ lt_not_set[ 1 ]-ind-val }{ lt_not_set[ 1 ]-ind-note }/{ lt_not_set[ 2 ]-ind-val }{ lt_not_set[ 2 ]-ind-note } fae0={ lines( lt_fae_empty ) }/{ lv_fae_empty_subrc }/{ lv_fae_empty_dbcnt } faedup={ lines( lt_fae_dedup ) }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "pkg=3(2@2,2@4,1@5) zero=0/4 set=XX/X nset=/X fae0=0/4/0 faedup=2"
        );
    }

    #[test]
    fn wt2_05_cds_custom_entity_query_provider_end_to_end() {
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "zce_ext_flight.ddls.asddls".into(),
                content: r#"
@EndUserText.label: 'External Flights'
@ObjectModel.query.implementedBy: 'ABAP:ZCL_EXT_FLIGHT_QRY'
define custom entity ZCE_EXT_FLIGHT
{
  key carrier_id : abap.char( 3 );
      airline    : abap.char( 30 );
      fare       : abap.int4;
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_ext_flight_qry.clas.abap".into(),
                content: r#"
CLASS zcl_ext_flight_qry DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_rap_query_provider.
ENDCLASS.

CLASS zcl_ext_flight_qry IMPLEMENTATION.
  METHOD if_rap_query_provider~select.
    IF io_request->is_data_requested( ) = abap_true.
      FINAL(lv_psize) = io_request->get_paging( )->get_page_size( ).
      DATA lt_rows TYPE STANDARD TABLE OF zce_ext_flight WITH EMPTY KEY.
      lt_rows = VALUE #(
        ( carrier_id = 'EXT' airline = 'Cloud Air' fare = 450 )
        ( carrier_id = 'SKY' airline = 'Sky Express' fare = lv_psize )
      ).
      io_response->set_data( lt_rows ).
      io_response->set_total_number_of_records( lines( lt_rows ) ).
    ENDIF.
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_ce_runner.clas.abap".into(),
                content: r#"
CLASS zcl_ce_runner DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_ce_runner IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT carrier_id, airline, fare
      FROM zce_ext_flight
      ORDER BY carrier_id ASCENDING
      INTO TABLE @FINAL(lt_ce).
    out->write( |n={ lines( lt_ce ) } { lt_ce[ 1 ]-carrier_id }={ lt_ce[ 1 ]-airline }:{ lt_ce[ 1 ]-fare } { lt_ce[ 2 ]-carrier_id }={ lt_ce[ 2 ]-fare }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let exec = vm.execute(false);
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(exec.console.plain_text(), "n=2 EXT=Cloud Air:450 SKY=1000");

        // Also test F8 Data Preview directly on the Custom Entity!
        let mut vm2 = Vm::new(&prog, VmConfig::default());
        let preview = vm2
            .preview_entity("ZCE_EXT_FLIGHT", &std::collections::HashMap::new(), 50)
            .expect("custom entity preview");
        assert_eq!(preview.row_count, 2);
        assert_eq!(preview.rows[0][0], "EXT");
        assert_eq!(preview.rows[1][0], "SKY");
    }

    #[test]
    fn wt2_06_cds_hierarchy_parent_child_traversal_and_node_attributes() {
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "zemp_org.tabl.json".into(),
                content: r#"
define table zemp_org {
  key emp_id : abap.char(4) not null;
  mgr_id     : abap.char(4);
  emp_name   : abap.char(20);
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_org_emp.ddls.asddls".into(),
                content: r#"
define view entity ZI_ORG_EMP
  as select from zemp_org
  association [0..1] to ZI_ORG_EMP as _Manager
    on $projection.ManagerId = _Manager.EmpId
{
  key emp_id   as EmpId,
      mgr_id   as ManagerId,
      emp_name as EmpName,
      _Manager
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_org_hier.ddls.asddls".into(),
                content: r#"
@EndUserText.label: 'Org Hierarchy'
define hierarchy ZI_ORG_HIER
  as parent child hierarchy (
    source ZI_ORG_EMP
    child to parent association _Manager
    start where ManagerId is initial
    siblings order by EmpId ascending
    orphans root
  )
{
  EmpId,
  ManagerId,
  EmpName,
  $node.hierarchy_rank        as HierarchyRank,
  $node.hierarchy_level       as HierarchyLevel,
  $node.hierarchy_parent_rank as HierarchyParentRank,
  $node.hierarchy_tree_size   as HierarchyTreeSize,
  $node.hierarchy_is_orphan   as HierarchyIsOrphan
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_hier_demo.clas.abap".into(),
                content: r#"
CLASS zcl_hier_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_hier_demo IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lt_seed TYPE STANDARD TABLE OF zemp_org WITH EMPTY KEY.
    lt_seed = VALUE #(
      ( emp_id = 'E1' mgr_id = ''   emp_name = 'CEO' )
      ( emp_id = 'E2' mgr_id = 'E1' emp_name = 'VP_A' )
      ( emp_id = 'E3' mgr_id = 'E1' emp_name = 'VP_B' )
      ( emp_id = 'E4' mgr_id = 'E2' emp_name = 'DEV_1' )
      ( emp_id = 'E9' mgr_id = 'XX' emp_name = 'ORPHAN' )
    ).
    INSERT zemp_org FROM TABLE @lt_seed.

    SELECT EmpId, HierarchyRank, HierarchyLevel, HierarchyParentRank, HierarchyTreeSize, HierarchyIsOrphan
      FROM zi_org_hier
      INTO TABLE @FINAL(lt_h).

    DATA(lv_s) = ||.
    LOOP AT lt_h INTO DATA(ls_h).
      IF lv_s IS NOT INITIAL.
        lv_s = lv_s && `;`.
      ENDIF.
      lv_s = lv_s && |{ ls_h-empid }:r{ ls_h-hierarchyrank }/l{ ls_h-hierarchylevel }/p{ ls_h-hierarchyparentrank }/s{ ls_h-hierarchytreesize }/o{ ls_h-hierarchyisorphan }|.
    ENDLOOP.
    out->write( lv_s ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let exec = vm.execute(false);
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        // Preorder DFS:
        // E1 (rank 1, level 1, parent 0, size 4, orphan 0)
        //   E2 (rank 2, level 2, parent 1, size 2, orphan 0)
        //     E4 (rank 3, level 3, parent 2, size 1, orphan 0)
        //   E3 (rank 4, level 2, parent 1, size 1, orphan 0)
        // E9 (rank 5, level 1, parent 0, size 1, orphan 1)
        assert_eq!(
            exec.console.plain_text(),
            "E1:r1/l1/p0/s4/o0;E2:r2/l2/p1/s2/o0;E4:r3/l3/p2/s1/o0;E3:r4/l2/p1/s1/o0;E9:r5/l1/p0/s1/o1"
        );
    }

    #[test]
    fn wt2_07_cds_extend_view_table_scalar_functions_typed_literals_and_conversions() {
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "zi_base_flight.ddls.asddls".into(),
                content: r#"
define view entity ZI_BASE_FLIGHT
  as select from /dmo/flight as Flight
{
  key Flight.carrier_id    as CarrierId,
  key Flight.connection_id as ConnectionId,
      Flight.price         as Price,
      Flight.currency_code as CurrencyCode
}
"#
                .into(),
            },
            SourceFileInput {
                name: "ze_base_flight.ddls.asddls".into(),
                content: r#"
extend view entity ZI_BASE_FLIGHT with
  association [0..1] to /dmo/carrier as _ExtCarrier
    on $projection.CarrierId = _ExtCarrier.carrier_id
{
  Flight.plane_type_id as ExtPlaneType,
  _ExtCarrier.name     as ExtCarrierName,
  _ExtCarrier
}
"#
                .into(),
            },
            SourceFileInput {
                name: "ztf_demo.ddls.asddls".into(),
                content: r#"
define table function ZTF_DEMO
  with parameters p_carr : abap.char( 3 )
returns {
  carrier_id : abap.char( 3 );
  cnt        : abap.int4;
}
implemented by method zcl_amdp=>run;
"#
                .into(),
            },
            SourceFileInput {
                name: "zsf_demo.ddls.asddls".into(),
                content: r#"
define scalar function ZSF_DEMO
  with parameters p_val : abap.dec( 10, 2 )
  returns abap.dec( 10, 2 );
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_lits_and_conv.ddls.asddls".into(),
                content: r#"
define view entity ZI_LITS_AND_CONV
  as select from /dmo/carrier as c
{
  key c.carrier_id            as CarrierId,
      abap.char'X'            as LitChar,
      abap.int4'42'           as LitInt,
      abap.dec(10,2)'12.34'   as LitDec,
      abap.dats'20261231'     as LitDats,
      abap.curr'EUR'          as LitCurr,
      abap.unit'KG'           as LitUnit,
      abap.sstring'abc'       as LitStr,
      abap.fltp'1.5'          as LitFlt,
      abap.decfloat34'0.1'    as LitDf34,
      currency_conversion(
        amount             => abap.dec(10,2)'100.00',
        source_currency    => abap.curr'USD',
        target_currency    => abap.curr'EUR',
        exchange_rate_date => abap.dats'20261231'
      )                       as UsdToEur,
      unit_conversion(
        quantity    => abap.dec(10,2)'2.50',
        source_unit => abap.unit'KG',
        target_unit => abap.unit'G'
      )                       as KgToG,
      unit_conversion(
        quantity    => abap.dec(10,2)'1.50',
        source_unit => abap.unit'M',
        target_unit => abap.unit'CM'
      )                       as MToCm,
      unit_conversion(
        quantity    => abap.dec(10,2)'2.00',
        source_unit => abap.unit'L',
        target_unit => abap.unit'ML'
      )                       as LToMl
}
where c.carrier_id = 'LH'
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_ext_demo.clas.abap".into(),
                content: r#"
CLASS zcl_ext_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_ext_demo IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT SINGLE CarrierId, ExtPlaneType, ExtCarrierName
      FROM zi_base_flight
      WHERE CarrierId = 'LH' AND ConnectionId = '0400'
      INTO @FINAL(ls_ext).

    SELECT SINGLE LitChar, LitInt, LitDec, LitDats, LitCurr, LitUnit, LitStr, LitFlt, LitDf34,
                  UsdToEur, KgToG, MToCm, LToMl
      FROM zi_lits_and_conv
      INTO @FINAL(ls_lc).

    FINAL(lv_int_plus) = ls_lc-litint + 8.
    FINAL(lv_df_sum)   = ls_lc-litdf34 + decfloat34`0.2`.
    out->write( |ext={ ls_ext-carrierid }/{ ls_ext-extplanetype }/{ ls_ext-extcarriername } lits={ ls_lc-litchar }/{ lv_int_plus }/{ ls_lc-litdec }/{ ls_lc-litdats }/{ ls_lc-litcurr }/{ ls_lc-litunit }/{ ls_lc-litstr }/{ ls_lc-litflt }/{ lv_df_sum } conv={ ls_lc-usdtoeur }/{ ls_lc-kgtog }/{ ls_lc-mtocm }/{ ls_lc-ltoml }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        assert!(ws.global_types.contains_key("ZTF_DEMO"));
        assert!(ws.global_types.contains_key("ZSF_DEMO"));

        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let exec = vm.execute(false);
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(
            exec.console.plain_text(),
            "ext=LH/A350-900/Lufthansa lits=X/50/12.34/20261231/EUR/KG/abc/1.5/0.3 conv=92.00/2500.00/150.00/2000.00"
        );
    }

    #[test]
    fn wt2_08_cds_virtual_elements_and_redirected_associations() {
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "zi_p_travel.ddls.asddls".into(),
                content: r#"
define root view entity ZI_P_TRAVEL
  as select from /dmo/travel as Travel
  composition [0..*] of ZI_P_BOOKING as _Booking
{
  key Travel.travel_id     as TravelId,
      Travel.total_price   as TotalPrice,
      Travel.currency_code as CurrencyCode,
      _Booking
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_p_booking.ddls.asddls".into(),
                content: r#"
define view entity ZI_P_BOOKING
  as select from /dmo/booking as Booking
  association to parent ZI_P_TRAVEL as _Travel
    on $projection.TravelId = _Travel.TravelId
{
  key Booking.travel_id   as TravelId,
  key Booking.booking_id  as BookingId,
      Booking.carrier_id  as CarrierId,
      _Travel
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zc_p_travel.ddls.asddls".into(),
                content: r#"
define root view entity ZC_P_TRAVEL
  as projection on ZI_P_TRAVEL
{
  key TravelId,
      TotalPrice,
      CurrencyCode,
      @ObjectModel.virtualElementCalculatedBy: 'ABAP:ZCL_TRAVEL_VIRT'
      virtual DiscountedPrice : abap.dec( 16, 2 ),
      @ObjectModel.virtualElementCalculatedBy: 'ABAP:ZCL_TRAVEL_VIRT'
      virtual TierLabel       : abap.char( 10 ),
      _Booking : redirected to composition child ZC_P_BOOKING
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zc_p_booking.ddls.asddls".into(),
                content: r#"
define view entity ZC_P_BOOKING
  as projection on ZI_P_BOOKING
{
  key TravelId,
  key BookingId,
      CarrierId,
      _Travel : redirected to parent ZC_P_TRAVEL
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_travel_virt.clas.abap".into(),
                content: r#"
CLASS zcl_travel_virt DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_sadl_exit_calc_element_read.
ENDCLASS.
CLASS zcl_travel_virt IMPLEMENTATION.
  METHOD if_sadl_exit_calc_element_read~calculate.
    DATA lt_calc TYPE STANDARD TABLE OF zc_p_travel WITH EMPTY KEY.
    lt_calc = CORRESPONDING #( it_original_data ).
    LOOP AT lt_calc ASSIGNING FIELD-SYMBOL(<ls>).
      <ls>-discountedprice = <ls>-totalprice * 9 / 10.
      <ls>-tierlabel = COND #( WHEN <ls>-totalprice >= 5000 THEN 'VIP' ELSE 'STD' ).
    ENDLOOP.
    ct_calculated_data = CORRESPONDING #( lt_calc ).
  ENDMETHOD.
  METHOD if_sadl_exit_calc_element_read~get_calculation_info.
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_virt_runner.clas.abap".into(),
                content: r#"
CLASS zcl_virt_runner DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_virt_runner IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT SINGLE TravelId, TotalPrice, DiscountedPrice, TierLabel
      FROM zc_p_travel
      WHERE TravelId = '00000001'
      INTO @FINAL(ls_t).

    " Traverse redirected parent association from ZC_P_BOOKING -> ZC_P_TRAVEL (including virtual element!)
    SELECT SINGLE BookingId, \_Travel-TierLabel AS parent_tier
      FROM zc_p_booking
      WHERE TravelId = '00000001' AND BookingId = '0001'
      INTO @FINAL(ls_b).

    out->write( |t={ ls_t-travelid }:{ ls_t-totalprice }->{ ls_t-discountedprice }({ ls_t-tierlabel }) b={ ls_b-bookingid }:{ ls_b-parent_tier }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);

        // Verify redirected targets were resolved cleanly in `cds_lower.rs`!
        let zc_travel = ws
            .cds_views
            .iter()
            .find(|v| v.name == "ZC_P_TRAVEL")
            .unwrap();
        let b_assoc = zc_travel
            .query
            .associations
            .iter()
            .find(|a| a.name == "_BOOKING")
            .unwrap();
        assert_eq!(b_assoc.target, "ZC_P_BOOKING");

        let zc_booking = ws
            .cds_views
            .iter()
            .find(|v| v.name == "ZC_P_BOOKING")
            .unwrap();
        let t_assoc = zc_booking
            .query
            .associations
            .iter()
            .find(|a| a.name == "_TRAVEL")
            .unwrap();
        assert_eq!(t_assoc.target, "ZC_P_TRAVEL");

        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let exec = vm.execute(false);
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(
            exec.console.plain_text(),
            "t=00000001:1689.50->1520.55(STD) b=0001:STD"
        );

        // Also verify F8 Data Preview populates virtual elements!
        let mut vm2 = Vm::new(&prog, VmConfig::default());
        let prev = vm2
            .preview_entity("ZC_P_TRAVEL", &std::collections::HashMap::new(), 50)
            .expect("preview with virtual elements");
        let tier_col = prev
            .columns
            .iter()
            .position(|(n, _)| n == "TIERLABEL")
            .expect("TIERLABEL column");
        assert!(
            prev.rows
                .iter()
                .any(|r| r[tier_col] == "STD" || r[tier_col] == "VIP")
        );
    }

    #[test]
    fn wt5_real_clock_utclong_current() {
        let code = r#"
FINAL(lv_ts) = utclong_current( ).
SELECT SINGLE utclong_current( ) AS sql_ts
  FROM /dmo/carrier
  INTO @FINAL(lv_sql_ts).
out->write( |abap={ lv_ts } sql={ lv_sql_ts }| ).
"#;
        // 1. Default deterministic SyState (unit tests stay deterministic)
        let res_default = eval_ok(code);
        assert_eq!(
            res_default.console.plain_text(),
            "abap=2026-12-27T12:00:00.0000000 sql=2026-12-27T12:00:00.0000000"
        );

        // 2. Real/custom UTC clock passed via RuntimeContext (datum + uzeit)
        let ws = lower_workspace(&[SourceFileInput {
            name: "wt5_clock.abap".into(),
            content: code.into(),
        }]);
        assert!(!ws.has_errors(), "diagnostics: {:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);
        let ctx = RuntimeContext {
            datum: Some("20270315".into()),
            uzeit: Some("094530".into()),
            ..RuntimeContext::default()
        };
        let mut vm = Vm::with_context(&prog, VmConfig::default(), &ctx);
        let res_live = vm.execute(false);
        assert!(
            res_live.runtime_error.is_none(),
            "error: {:?}",
            res_live.runtime_error
        );
        assert_eq!(
            res_live.console.plain_text(),
            "abap=2027-03-15T09:45:30.0000000 sql=2027-03-15T09:45:30.0000000"
        );
    }

    #[test]
    fn wt5_math_and_rescale_builtins() {
        let res = eval_ok(
            r#"
FINAL(lv_sin0)  = round( val = sin( 0 ) dec = 4 ).
FINAL(lv_cos0)  = round( val = cos( 0 ) dec = 4 ).
FINAL(lv_tan0)  = round( val = tan( 0 ) dec = 4 ).
FINAL(lv_asin)  = round( val = asin( 0 ) dec = 4 ).
FINAL(lv_acos)  = round( val = acos( 1 ) dec = 4 ).
FINAL(lv_atan)  = round( val = atan( 1 ) dec = 4 ).
FINAL(lv_exp0)  = round( val = exp( 0 ) dec = 4 ).
FINAL(lv_exp1)  = round( val = exp( 1 ) dec = 4 ).
FINAL(lv_log1)  = round( val = log( 1 ) dec = 4 ).
FINAL(lv_log10) = round( val = log10( 1000 ) dec = 4 ).
FINAL(lv_cosh0) = round( val = cosh( 0 ) dec = 4 ).
FINAL(lv_sinh0) = round( val = sinh( 0 ) dec = 4 ).
FINAL(lv_tanh0) = round( val = tanh( 0 ) dec = 4 ).

" RESCALE on decfloat34, decfloat16, and packed values with DEC, PREC, and MODE
FINAL(lv_rs_dec)   = rescale( val = decfloat34`12.3456` dec = 2 ).
FINAL(lv_rs_even)  = rescale( val = decfloat34`1.225` dec = 2 mode = cl_abap_math=>round_half_even ).
FINAL(lv_rs_up)    = rescale( val = decfloat34`1.225` dec = 2 mode = cl_abap_math=>round_half_up ).
FINAL(lv_rs_down)  = rescale( val = decfloat34`1.299` dec = 1 mode = cl_abap_math=>round_down ).
FINAL(lv_rs_prec)  = rescale( val = decfloat16`12345.678` prec = 4 ).
FINAL(lv_rs_pack)  = rescale( val = P`9.876` dec = 2 ).

out->write( |trig={ lv_sin0 }/{ lv_cos0 }/{ lv_tan0 }/{ lv_asin }/{ lv_acos }/{ lv_atan }| ).
out->write( |explog={ lv_exp0 }/{ lv_exp1 }/{ lv_log1 }/{ lv_log10 }/{ lv_cosh0 }/{ lv_sinh0 }/{ lv_tanh0 }| ).
out->write( |rs={ lv_rs_dec }/{ lv_rs_even }/{ lv_rs_up }/{ lv_rs_down }/{ lv_rs_prec }/{ lv_rs_pack }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "trig=0.0000/1.0000/0.0000/0.0000/0.0000/0.7854\n\
explog=1.0000/2.7183/0.0000/3.0000/1.0000/0.0000/0.0000\n\
rs=12.35/1.22/1.23/1.2/12350/9.88"
        );
    }

    #[test]
    fn wt5_string_and_bit_builtins() {
        let res = eval_ok(
            r#"
DATA lv_c10 TYPE c LENGTH 10 VALUE 'hi'.
DATA lv_n4  TYPE n LENGTH 4  VALUE '42'.
DATA lv_d   TYPE d VALUE '20261227'.
DATA lv_t   TYPE t VALUE '120000'.
DATA lv_str TYPE string VALUE 'abap'.

FINAL(lv_cl_a)  = charlen( `hello` ).
FINAL(lv_cl_e)  = charlen( `` ).
FINAL(lv_cl_u)  = charlen( `😀ok` ).
FINAL(lv_dbm)   = |{ dbmaxlen( lv_c10 ) }/{ dbmaxlen( lv_n4 ) }/{ dbmaxlen( lv_d ) }/{ dbmaxlen( lv_t ) }/{ dbmaxlen( lv_str ) }|.

FINAL(lv_fao1)  = find_any_of( val = `abc-123_xyz` sub = `-_` ).
FINAL(lv_fao2)  = find_any_of( val = `abc-123_xyz` sub = `-_` occ = -1 ).
FINAL(lv_fano)  = find_any_not_of( val = `0000420` sub = `0` ).
FINAL(lv_fend1) = find_end( val = `one-two-three` sub = `two` ).
FINAL(lv_fend2) = find_end( val = `LH-0400 / SQ-0026` pcre = '\d{4}' occ = 2 ).
FINAL(lv_cao)   = count_any_of( val = `abap cloud 2026` sub = `aeiou` ).
FINAL(lv_cano)  = count_any_not_of( val = `001200` sub = `0` ).

FINAL(lv_sfrom1) = substring_from( val = `one-two-three` sub = `-` ).
FINAL(lv_sfrom2) = substring_from( val = `one-two-three` sub = `-` occ = 2 len = 4 ).
FINAL(lv_sto1)   = substring_to( val = `one-two-three` sub = `-` ).
FINAL(lv_sto2)   = substring_to( val = `one-two-three` sub = `-` occ = 2 ).
FINAL(lv_coff1)  = char_off( val = `abcdef` add = 3 ).
FINAL(lv_coff2)  = char_off( val = `abcdef` off = 4 add = -2 ).
FINAL(lv_coff3)  = char_off( val = `abcdef` off = 4 add = 5 ).

" Both hyphenated `bit-set(...)` and underscored `bit_set(...)`
FINAL(lv_b1)  = bit-set( 1 ).
FINAL(lv_b8)  = bit-set( 8 ).
FINAL(lv_b9)  = bit-set( 9 ).
FINAL(lv_b2)  = bit_set( 2 ).
FINAL(lv_b0)  = bit-set( 0 ).
FINAL(lv_bor) = lv_b1 BIT-OR lv_b8.

out->write( |cl={ lv_cl_a }/{ lv_cl_e }/{ lv_cl_u } dbm={ lv_dbm }| ).
out->write( |find={ lv_fao1 }/{ lv_fao2 }/{ lv_fano }/{ lv_fend1 }/{ lv_fend2 } cnt={ lv_cao }/{ lv_cano }| ).
out->write( |sub={ lv_sfrom1 }\|{ lv_sfrom2 }\|{ lv_sto1 }\|{ lv_sto2 } coff={ lv_coff1 }/{ lv_coff2 }/{ lv_coff3 }| ).
out->write( |bit={ lv_b1 }/{ lv_b2 }/{ lv_b8 }/{ lv_b9 }/{ lv_bor }/z={ xstrlen( lv_b0 ) }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "cl=1/0/2 dbm=10/4/8/6/0\n\
find=3/7/4/7/17 cnt=4/2\n\
sub=-two-three|-thr|one-|one-two- coff=3/2/-1\n\
bit=80/40/01/0080/81/z=0"
        );
    }

    #[test]
    fn wt5_rtti_elemdescr_structdescr_and_create_data_handle() {
        let res = eval_ok(
            r#"
" Exercise all 15 CL_ABAP_ELEMDESCR=>GET_* factories
FINAL(lo_c)   = cl_abap_elemdescr=>get_c( p_length = 12 ).
FINAL(lo_n)   = cl_abap_elemdescr=>get_n( p_length = 4 ).
FINAL(lo_x)   = cl_abap_elemdescr=>get_x( p_length = 2 ).
FINAL(lo_p)   = cl_abap_elemdescr=>get_p( p_length = 8 p_decimals = 2 ).
FINAL(lo_i)   = cl_abap_elemdescr=>get_i( ).
FINAL(lo_i8)  = cl_abap_elemdescr=>get_int8( ).
FINAL(lo_i1)  = cl_abap_elemdescr=>get_int1( ).
FINAL(lo_i2)  = cl_abap_elemdescr=>get_int2( ).
FINAL(lo_f)   = cl_abap_elemdescr=>get_f( ).
FINAL(lo_d)   = cl_abap_elemdescr=>get_d( ).
FINAL(lo_t)   = cl_abap_elemdescr=>get_t( ).
FINAL(lo_str) = cl_abap_elemdescr=>get_string( ).
FINAL(lo_xs)  = cl_abap_elemdescr=>get_xstring( ).
FINAL(lo_d16) = cl_abap_elemdescr=>get_decfloat16( ).
FINAL(lo_d34) = cl_abap_elemdescr=>get_decfloat34( ).

" Build dynamic structure via CL_ABAP_STRUCTDESCR=>CREATE + CREATE DATA TYPE HANDLE
DATA lt_comp TYPE cl_abap_structdescr=>component_table.
lt_comp = VALUE #(
  ( name = 'ID'     type = lo_n )
  ( name = 'TITLE'  type = lo_c )
  ( name = 'AMOUNT' type = lo_p )
  ( name = 'COUNT'  type = lo_i )
  ( name = 'EXACT'  type = lo_d34 )
).
FINAL(lo_struct) = cl_abap_structdescr=>create( p_components = lt_comp ).
DATA lr_row TYPE REF TO data.
CREATE DATA lr_row TYPE HANDLE lo_struct.
FIELD-SYMBOLS <ls_row> TYPE any.
ASSIGN lr_row->* TO <ls_row>.

FIELD-SYMBOLS: <lv_id> TYPE any, <lv_title> TYPE any, <lv_amt> TYPE any, <lv_cnt> TYPE any.
ASSIGN COMPONENT 'ID'     OF STRUCTURE <ls_row> TO <lv_id>.
ASSIGN COMPONENT 'TITLE'  OF STRUCTURE <ls_row> TO <lv_title>.
ASSIGN COMPONENT 'AMOUNT' OF STRUCTURE <ls_row> TO <lv_amt>.
ASSIGN COMPONENT 'COUNT'  OF STRUCTURE <ls_row> TO <lv_cnt>.
<lv_id>    = 7.
<lv_title> = 'Cloud'.
<lv_amt>   = '123.45'.
<lv_cnt>   = 42.

" Dynamic table of the dynamic structure!
FINAL(lo_tabd) = cl_abap_tabledescr=>create( p_line_type = lo_struct ).
DATA lr_tab TYPE REF TO data.
CREATE DATA lr_tab TYPE HANDLE lo_tabd.
FIELD-SYMBOLS <lt_dyn> TYPE STANDARD TABLE.
ASSIGN lr_tab->* TO <lt_dyn>.
APPEND <ls_row> TO <lt_dyn>.

out->write( |kinds={ lo_c->type_kind }{ lo_n->type_kind }{ lo_x->type_kind }{ lo_p->type_kind }{ lo_i->type_kind }{ lo_i8->type_kind }{ lo_i1->type_kind }{ lo_i2->type_kind }{ lo_f->type_kind }{ lo_d->type_kind }{ lo_t->type_kind }{ lo_str->type_kind }{ lo_xs->type_kind }{ lo_d16->type_kind }{ lo_d34->type_kind }| ).
out->write( |lens={ lo_c->length }/{ lo_p->length }.{ lo_p->decimals } comps={ lines( lo_struct->get_components( ) ) }| ).
out->write( |row={ <lv_id> }/{ <lv_title> }/{ <lv_amt> }/{ <lv_cnt> } tab={ lines( <lt_dyn> ) }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "kinds=CNXPI8bsFDTgyae\n\
lens=12/8.2 comps=5\n\
row=0007/Cloud/123.45/42 tab=1"
        );
    }

    #[test]
    fn wt5_web_http_utility_encoding_and_escaping() {
        let res = eval_ok(
            r#"
FINAL(lv_b64_1) = cl_web_http_utility=>encode_base64( unencoded = `Man` ).
FINAL(lv_b64_2) = cl_web_http_utility=>encode_base64( unencoded = `Ma` ).
FINAL(lv_b64_3) = cl_web_http_utility=>encode_base64( unencoded = `M` ).
FINAL(lv_b64_rt) = cl_web_http_utility=>decode_base64(
  encoded = cl_web_http_utility=>encode_base64( unencoded = `Hello ABAP Cloud!` ) ).

FINAL(lv_raw) = cl_abap_conv_codepage=>create_out( )->convert( `RawBytes!42` ).
FINAL(lv_xb64) = cl_web_http_utility=>encode_x_base64( unencoded = lv_raw ).
FINAL(lv_xdec) = cl_web_http_utility=>decode_x_base64( encoded = lv_xb64 ).
FINAL(lv_xstr) = cl_abap_conv_codepage=>create_in( )->convert( lv_xdec ).

FINAL(lv_url_e) = cl_web_http_utility=>escape_url( unescaped = `a b&c=1+2 Zürich` ).
FINAL(lv_url_u) = cl_web_http_utility=>unescape_url( escaped = lv_url_e ).
FINAL(lv_html)  = cl_web_http_utility=>escape_html( input = `<a href="x" title='y'>&</a>` ).
FINAL(lv_js)    = cl_web_http_utility=>escape_javascript( input = `a"b'c\d` ).

out->write( |b64={ lv_b64_1 }/{ lv_b64_2 }/{ lv_b64_3 }/{ lv_b64_rt }| ).
out->write( |xb64={ lv_xb64 }/{ lv_xstr }| ).
out->write( |url={ lv_url_e }=>{ lv_url_u }| ).
out->write( |html={ lv_html }| ).
out->write( |js={ lv_js }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "b64=TWFu/TWE=/TQ==/Hello ABAP Cloud!\n\
xb64=UmF3Qnl0ZXMhNDI=/RawBytes!42\n\
url=a%20b%26c%3D1%2B2%20Z%C3%BCrich=>a b&c=1+2 Zürich\n\
html=&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;\n\
js=a\\\"b\\'c\\\\d"
        );
    }

    #[test]
    fn wt5_message_digest_and_hmac_rfc_vectors() {
        let res = eval_ok(
            r#"
" Official NIST FIPS 180-4 vectors for "abc"
cl_abap_message_digest=>calculate_hash_for_char(
  EXPORTING if_algorithm = 'SHA256' if_data = `abc`
  IMPORTING ef_hashstring = DATA(lv_sha256)
            ef_hashxstring = DATA(lv_sha256_x)
            ef_hashb64string = DATA(lv_sha256_b64) ).

cl_abap_message_digest=>calculate_hash_for_char(
  EXPORTING if_algorithm = 'SHA1' if_data = `abc`
  IMPORTING ef_hashstring = DATA(lv_sha1) ).

cl_abap_message_digest=>calculate_hash_for_char(
  EXPORTING if_algorithm = 'SHA512' if_data = `abc`
  IMPORTING ef_hashstring = DATA(lv_sha512) ).

FINAL(lv_raw_abc) = cl_abap_conv_codepage=>create_out( )->convert( `abc` ).
cl_abap_message_digest=>calculate_hash_for_raw(
  EXPORTING if_algorithm = 'SHA256' if_data = lv_raw_abc
  IMPORTING ef_hashstring = DATA(lv_sha256_raw) ).

" Official RFC 4231 Test Case 2 (key = "Jefe", data = "what do ya want for nothing?")
FINAL(lv_key) = cl_abap_conv_codepage=>create_out( )->convert( `Jefe` ).
cl_abap_hmac=>calculate_hmac_for_char(
  EXPORTING if_algorithm = 'SHA256' if_key = lv_key if_data = `what do ya want for nothing?`
  IMPORTING ef_hmacstring = DATA(lv_hmac256)
            ef_hmacxstring = DATA(lv_hmac256_x)
            ef_hmacb64string = DATA(lv_hmac256_b64) ).

cl_abap_hmac=>calculate_hmac_for_char(
  EXPORTING if_algorithm = 'SHA1' if_key = lv_key if_data = `what do ya want for nothing?`
  IMPORTING ef_hmacstring = DATA(lv_hmac1) ).

cl_abap_hmac=>calculate_hmac_for_char(
  EXPORTING if_algorithm = 'SHA512' if_key = lv_key if_data = `what do ya want for nothing?`
  IMPORTING ef_hmacstring = DATA(lv_hmac512) ).

FINAL(lv_raw_msg) = cl_abap_conv_codepage=>create_out( )->convert( `what do ya want for nothing?` ).
cl_abap_hmac=>calculate_hmac_for_raw(
  EXPORTING if_algorithm = 'SHA256' if_key = lv_key if_data = lv_raw_msg
  IMPORTING ef_hmacstring = DATA(lv_hmac256_raw) ).

out->write( |sha256={ lv_sha256 }| ).
out->write( |sha256_eq={ xsdbool( lv_sha256 = lv_sha256_raw ) } xlen={ xstrlen( lv_sha256_x ) } b64={ lv_sha256_b64 }| ).
out->write( |sha1={ lv_sha1 }| ).
out->write( |sha512={ lv_sha512 }| ).
out->write( |hmac256={ lv_hmac256 }| ).
out->write( |hmac256_eq={ xsdbool( lv_hmac256 = lv_hmac256_raw ) } xlen={ xstrlen( lv_hmac256_x ) } b64={ lv_hmac256_b64 }| ).
out->write( |hmac1={ lv_hmac1 }| ).
out->write( |hmac512={ lv_hmac512 }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "sha256=BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD\n\
sha256_eq=X xlen=32 b64=ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=\n\
sha1=A9993E364706816ABA3E25717850C26C9CD0D89D\n\
sha512=DDAF35A193617ABACC417349AE20413112E6FA4E89A97EA20A9EEEE64B55D39A2192992A274FC1A836BA3C23A3FEEBBD454D4423643CE80E2A9AC94FA54CA49F\n\
hmac256=5BDCC146BF60754E6A042426089575C75A003F089D2739839DEC58B964EC3843\n\
hmac256_eq=X xlen=32 b64=W9zBRr9gdU5qBCQmCJV1x1oAPwidJzmDnexYuWTsOEM=\n\
hmac1=EFFCDF6AE5EB2FA2D27416D5F184DF9C259A7C79\n\
hmac512=164B7A7BFCF819E2E395FBE73B56E0A387BD64222E831FD610270CD7EA2505549758BF75C05A994A6D034F65F8F0E6FDCAEAB1A34D4A6B4B636E070A38BCE737"
        );
    }

    #[test]
    fn wt5_cl_abap_zip_roundtrip() {
        let res = eval_ok(
            r#"
FINAL(lo_zip) = NEW cl_abap_zip( ).
FINAL(lv_f1)  = cl_abap_conv_codepage=>create_out( )->convert( `Hello from ABAP ZIP!` ).
FINAL(lv_f2)  = cl_abap_conv_codepage=>create_out( )->convert( `temporary` ).
FINAL(lv_f3)  = cl_abap_conv_codepage=>create_out( )->convert( `{"ok":true}` ).

lo_zip->add( name = `hello.txt` content = lv_f1 ).
lo_zip->add( name = `temp.txt` content = lv_f2 ).
lo_zip->add( name = `dir/data.json` content = lv_f3 ).
FINAL(lv_cnt_before) = lines( lo_zip->files ).

lo_zip->delete( name = `temp.txt` ).
FINAL(lv_cnt_after) = lines( lo_zip->files ).

FINAL(lv_archive) = lo_zip->save( ).

" Reload into a fresh CL_ABAP_ZIP instance and verify PKZIP magic + entries + payload!
FINAL(lo_reader) = NEW cl_abap_zip( ).
lo_reader->load( zip = lv_archive ).

DATA lv_out1 TYPE xstring.
DATA lv_out3 TYPE xstring.
lo_reader->get( EXPORTING name = `hello.txt` IMPORTING content = lv_out1 ).
lo_reader->get( EXPORTING name = `dir/data.json` IMPORTING content = lv_out3 ).

FINAL(lv_txt1) = cl_abap_conv_codepage=>create_in( )->convert( lv_out1 ).
FINAL(lv_txt3) = cl_abap_conv_codepage=>create_in( )->convert( lv_out3 ).
FINAL(lv_magic) = substring( val = |{ lv_archive }| off = 0 len = 8 ).

out->write( |cnt={ lv_cnt_before }->{ lv_cnt_after }/{ lines( lo_reader->files ) } magic={ lv_magic }| ).
out->write( |f1={ lo_reader->files[ 1 ]-name }({ lo_reader->files[ 1 ]-size })={ lv_txt1 }| ).
out->write( |f2={ lo_reader->files[ 2 ]-name }({ lo_reader->files[ 2 ]-size })={ lv_txt3 }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "cnt=3->2/2 magic=504B0304\n\
f1=hello.txt(20)=Hello from ABAP ZIP!\n\
f2=dir/data.json(11)={\"ok\":true}"
        );
    }

    #[test]
    fn wt5_cl_abap_corresponding_xco_uuid_time_and_cl_abap_behv() {
        let res = eval_ok(
            r#"
TYPES: BEGIN OF ty_src,
         first_name TYPE string,
         age        TYPE i,
         secret     TYPE string,
       END OF ty_src,
       BEGIN OF ty_dst,
         given_name TYPE string,
         age        TYPE i,
         secret     TYPE string,
         preserved  TYPE string,
       END OF ty_dst.

FINAL(ls_src) = VALUE ty_src( first_name = `Ada` age = 36 secret = `hidden` ).
DATA(ls_dst)  = VALUE ty_dst( secret = `keep_secret` preserved = `stay` ).

DATA lt_map TYPE cl_abap_corresponding=>mapping_table.
lt_map = VALUE #(
  ( level = 0 kind = cl_abap_corresponding=>mapping_component srcname = 'FIRST_NAME' dstname = 'GIVEN_NAME' )
  ( level = 0 kind = cl_abap_corresponding=>mapping_except_component srcname = 'SECRET' )
).
FINAL(lo_mapper) = cl_abap_corresponding=>create(
  source      = ls_src
  destination = ls_dst
  mapping     = lt_map ).
lo_mapper->execute( EXPORTING source = ls_src CHANGING destination = ls_dst ).

" XCO_CP=>UUID & XCO_CP=>SY->TIME
FINAL(lv_u32) = xco_cp=>uuid( )->value.
FINAL(lv_u36) = xco_cp=>uuid( )->as( xco_cp_uuid=>format->c36 )->value.
FINAL(lv_u36_ok) = matches(
  val  = lv_u36
  pcre = '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' ).

FINAL(lo_time) = xco_cp=>sy->time( ).
FINAL(lv_t_hms) = |{ lo_time->hour }:{ lo_time->minute }:{ lo_time->second }|.
FINAL(lv_t_iso) = lo_time->as( xco_cp_time=>format->iso_8601_extended ).

" CL_ABAP_BEHV=>NEW_MESSAGE_WITH_TEXT & NEW_MESSAGE
FINAL(lv_m1) = cl_abap_behv=>new_message_with_text(
  severity = if_abap_behv_message=>severity-error
  text     = `Price must be positive` ).
FINAL(lv_m2) = cl_abap_behv=>new_message(
  id       = 'ZMSG'
  number   = '001'
  severity = if_abap_behv_message=>severity-warning
  v1       = 'LH' ).

out->write( |corr={ ls_dst-given_name }/{ ls_dst-age }/{ ls_dst-secret }/{ ls_dst-preserved }| ).
out->write( |uuid={ strlen( lv_u32 ) }/{ lv_u36_ok } time={ lv_t_hms }/{ lo_time->value }/{ lv_t_iso }| ).
out->write( |behv={ lv_m1 }\|{ lv_m2 }| ).
"#,
        );
        assert_eq!(
            res.console.plain_text(),
            "corr=Ada/36/keep_secret/stay\n\
uuid=32/X time=12:00:00/120000/12:00:00\n\
behv=Price must be positive|ZMSG 001 LH"
        );
    }

    #[test]
    fn wt4_unknown_struct_component_read_write_nested_global_and_valid() {
        let bad_ws = lower_workspace(&[SourceFileInput {
            name: "zcl_wt4_comp_bad.clas.abap".into(),
            content: r#"
CLASS zcl_wt4_comp_bad DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    TYPES: BEGIN OF ty_inner,
             code TYPE i,
           END OF ty_inner,
           BEGIN OF ty_outer,
             name  TYPE string,
             inner TYPE ty_inner,
           END OF ty_outer,
           BEGIN OF ty_node,
             val  TYPE i,
             next TYPE REF TO ty_node,
           END OF ty_node.
    TYPES ty_outers TYPE STANDARD TABLE OF ty_outer WITH EMPTY KEY.
ENDCLASS.
CLASS zcl_wt4_comp_bad IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA ls_o TYPE ty_outer.
    DATA ls_fl TYPE /dmo/flight.
    DATA lr_n TYPE REF TO ty_node.
    DATA lt_o TYPE ty_outers.

    " 1. Unknown component read
    out->write( ls_o-bogus_read ).
    " 2. Unknown component write
    ls_o-bogus_write = 1.
    " 3. Nested unknown component read & write
    out->write( ls_o-inner-missing_inner ).
    ls_o-inner-missing_write = 2.
    " 4. Global DDIC /DMO/FLIGHT unknown column
    out->write( ls_fl-no_such_col ).
    " 5. Recursive DataRef(NamedDataType) unknown field
    out->write( lr_n->bad_node_field ).
    lr_n->bad_node_write = 3.
    " 6. Inline VALUE struct & LOOP AT INTO DATA(...)
    FINAL(ls_inline) = VALUE ty_outer( name = 'ok' ).
    out->write( ls_inline-inline_bogus ).
    LOOP AT lt_o INTO DATA(ls_row).
      out->write( ls_row-row_bogus ).
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        let comp_diags: Vec<_> = bad_ws
            .diagnostics
            .iter()
            .filter(|d| d.code == "SEMANTIC_UNKNOWN_COMPONENT")
            .collect();
        assert_eq!(
            comp_diags.len(),
            9,
            "expected 9 SEMANTIC_UNKNOWN_COMPONENT diagnostics, got: {:?}",
            bad_ws.diagnostics
        );

        // Valid accesses must produce ZERO diagnostics (case-insensitive, sy-subrc, ->*, %* pseudo-fields)
        let ok_ws = lower_workspace(&[SourceFileInput {
            name: "zcl_wt4_comp_ok.clas.abap".into(),
            content: r#"
CLASS zcl_wt4_comp_ok DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    TYPES: BEGIN OF ty_inner,
             code TYPE i,
           END OF ty_inner,
           BEGIN OF ty_outer,
             name  TYPE string,
             inner TYPE ty_inner,
           END OF ty_outer,
           BEGIN OF ty_node,
             val  TYPE i,
             next TYPE REF TO ty_node,
           END OF ty_node.
ENDCLASS.
CLASS zcl_wt4_comp_ok IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA ls_o TYPE ty_outer.
    DATA ls_fl TYPE /dmo/flight.
    DATA lr_n TYPE REF TO ty_node.
    ls_o-Name = 'hi'.
    ls_o-inner-CODE = 42.
    ls_fl-carrier_id = 'LH'.
    lr_n = NEW ty_node( val = 7 ).
    FIELD-SYMBOLS <ls_n> TYPE ty_node.
    ASSIGN lr_n->* TO <ls_n>.
    out->write( |{ ls_o-name }:{ ls_o-inner-code }:{ ls_fl-carrier_id }:{ lr_n->val }:{ sy-subrc }| ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        assert!(
            !ok_ws.has_errors(),
            "unexpected diagnostics on valid struct access: {:?}",
            ok_ws.diagnostics
        );
    }

    #[test]
    fn wt4_incompatible_assignment_type_mismatch_and_valid_upcasts_casts() {
        let bad_ws = lower_workspace(&[SourceFileInput {
            name: "zcl_wt4_types_bad.clas.abap".into(),
            content: r#"
INTERFACE zif_alpha.
  METHODS ping.
ENDINTERFACE.
INTERFACE zif_beta.
  METHODS pong.
ENDINTERFACE.

CLASS lcl_base DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES zif_alpha.
ENDCLASS.
CLASS lcl_base IMPLEMENTATION.
  METHOD zif_alpha~ping.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_sub DEFINITION INHERITING FROM lcl_base CREATE PUBLIC.
ENDCLASS.
CLASS lcl_sub IMPLEMENTATION.
ENDCLASS.

CLASS lcl_other DEFINITION CREATE PUBLIC.
ENDCLASS.
CLASS lcl_other IMPLEMENTATION.
ENDCLASS.

CLASS zcl_wt4_types_bad DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    TYPES: BEGIN OF ty_s,
             a TYPE i,
           END OF ty_s.
    TYPES ty_t TYPE STANDARD TABLE OF ty_s WITH EMPTY KEY.
ENDCLASS.
CLASS zcl_wt4_types_bad IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lo_base  TYPE REF TO lcl_base.
    DATA lo_sub   TYPE REF TO lcl_sub.
    DATA lo_other TYPE REF TO lcl_other.
    DATA lo_beta  TYPE REF TO zif_beta.
    DATA lv_i     TYPE i.
    DATA lv_s     TYPE string.
    DATA ls_s     TYPE ty_s.
    DATA lt_t     TYPE ty_t.

    " 1-2. ObjRef <-> scalar
    lo_base = 42.
    lv_i = lo_base.
    " 3-4. ObjRef <-> Struct
    lo_base = ls_s.
    ls_s = lo_base.
    " 5-6. ObjRef <-> Table
    lo_base = lt_t.
    lt_t = lo_base.
    " 7-8. Table <-> scalar
    lt_t = lv_s.
    lv_s = lt_t.
    " 9-10. Table <-> Struct
    lt_t = ls_s.
    ls_s = lt_t.
    " 11. Unrelated classes
    lo_base = lo_other.
    " 12. Unchecked downcast without CAST / ?=
    lo_sub = lo_base.
    " 13. Unimplemented interface
    lo_beta = lo_base.
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        let mismatch_diags: Vec<_> = bad_ws
            .diagnostics
            .iter()
            .filter(|d| d.code == "SEMANTIC_TYPE_MISMATCH")
            .collect();
        assert_eq!(
            mismatch_diags.len(),
            13,
            "expected 13 SEMANTIC_TYPE_MISMATCH diagnostics, got: {:?}",
            bad_ws.diagnostics
        );

        // Valid assignments: scalar conversions, inline decls, upcasts, interface upcasts, OBJECT, CAST, ?=, NEW #( )
        let ok_ws = lower_workspace(&[SourceFileInput {
            name: "zcl_wt4_types_ok.clas.abap".into(),
            content: r#"
INTERFACE zif_alpha.
  METHODS ping.
ENDINTERFACE.

CLASS lcl_base DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES zif_alpha.
ENDCLASS.
CLASS lcl_base IMPLEMENTATION.
  METHOD zif_alpha~ping.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_sub DEFINITION INHERITING FROM lcl_base CREATE PUBLIC.
ENDCLASS.
CLASS lcl_sub IMPLEMENTATION.
ENDCLASS.

CLASS lcx_my_err DEFINITION INHERITING FROM cx_static_check CREATE PUBLIC.
ENDCLASS.
CLASS lcx_my_err IMPLEMENTATION.
ENDCLASS.

CLASS zcl_wt4_types_ok DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    TYPES ty_nums TYPE STANDARD TABLE OF i WITH EMPTY KEY.
ENDCLASS.
CLASS zcl_wt4_types_ok IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lo_base  TYPE REF TO lcl_base.
    DATA lo_sub   TYPE REF TO lcl_sub.
    DATA lo_alpha TYPE REF TO zif_alpha.
    DATA lo_obj   TYPE REF TO object.
    DATA lo_root  TYPE REF TO cx_root.
    DATA lv_i     TYPE i VALUE 5.
    DATA lv_s     TYPE string.
    DATA lt_nums  TYPE ty_nums.

    lo_sub = NEW #( ).
    lo_base = lo_sub.
    lo_alpha = lo_sub.
    lo_obj = lo_sub.
    lo_sub = CAST lcl_sub( lo_base ).
    lo_sub ?= lo_base.
    lo_root = NEW lcx_my_err( ).
    lv_s = lv_i.
    lv_i = '42'.
    lt_nums = VALUE #( ( 1 ) ( 2 ) ).
    DATA(lo_inline) = lo_sub.
    FINAL(lv_fin) = lv_s.
    out->write( |{ lv_i }:{ lv_fin }:{ lines( lt_nums ) }| ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        assert!(
            !ok_ws.has_errors(),
            "unexpected diagnostics on valid assignments: {:?}",
            ok_ws.diagnostics
        );
    }

    #[test]
    fn wt4_unknown_named_method_parameter_and_valid_calls() {
        let bad_ws = lower_workspace(&[SourceFileInput {
            name: "zcl_wt4_params_bad.clas.abap".into(),
            content: r#"
INTERFACE zif_runner.
  METHODS run IMPORTING iv_cmd TYPE string.
ENDINTERFACE.

CLASS lcl_calc DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES zif_runner.
    METHODS compute
      IMPORTING iv_a TYPE i
                iv_b TYPE i OPTIONAL
      EXPORTING ev_out TYPE i
      RETURNING VALUE(rv_sum) TYPE i.
    CLASS-METHODS add
      IMPORTING iv_x TYPE i
                iv_y TYPE i
      RETURNING VALUE(rv_z) TYPE i.
ENDCLASS.
CLASS lcl_calc IMPLEMENTATION.
  METHOD zif_runner~run.
  ENDMETHOD.
  METHOD compute.
    rv_sum = iv_a + iv_b.
    ev_out = rv_sum.
  ENDMETHOD.
  METHOD add.
    rv_z = iv_x + iv_y.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_wt4_params_bad DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_wt4_params_bad IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo_c) = NEW lcl_calc( ).
    DATA lo_r TYPE REF TO zif_runner.
    lo_r = lo_c.
    DATA lv_out TYPE i.
    DATA lv_res TYPE i.

    " 1. Unknown named IMPORTING arg
    lv_res = lo_c->compute( iv_a = 1 bogus_param = 2 ).
    " 2. Unknown named static method arg
    lv_res = lcl_calc=>add( iv_x = 1 iv_y = 2 extra = 3 ).
    " 3. Unknown named interface method arg
    lo_r->run( iv_cmd = 'go' bad_flag = 1 ).
    " 4. Unknown named EXPORTING/IMPORTING writeback arg
    lo_c->compute( EXPORTING iv_a = 1 IMPORTING no_such_out = lv_out ).
    out->write( lv_res ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        let param_diags: Vec<_> = bad_ws
            .diagnostics
            .iter()
            .filter(|d| d.code == "OO_UNKNOWN_PARAM")
            .collect();
        assert_eq!(
            param_diags.len(),
            4,
            "expected 4 OO_UNKNOWN_PARAM diagnostics, got: {:?}",
            bad_ws.diagnostics
        );

        // Valid calls: named params, optional params, EXPORTING/IMPORTING/RECEIVING, positional shorthand, redefinition
        let ok_ws = lower_workspace(&[SourceFileInput {
            name: "zcl_wt4_params_ok.clas.abap".into(),
            content: r#"
CLASS lcl_base DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS greet IMPORTING iv_who TYPE string RETURNING VALUE(rv_msg) TYPE string.
    METHODS pair  IMPORTING iv_a TYPE i EXPORTING ev_double TYPE i.
ENDCLASS.
CLASS lcl_base IMPLEMENTATION.
  METHOD greet.
    rv_msg = |Hi { iv_who }|.
  ENDMETHOD.
  METHOD pair.
    ev_double = iv_a * 2.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_child DEFINITION INHERITING FROM lcl_base CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS greet REDEFINITION.
ENDCLASS.
CLASS lcl_child IMPLEMENTATION.
  METHOD greet.
    rv_msg = |Hello { iv_who }|.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_wt4_params_ok DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_wt4_params_ok IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo) = NEW lcl_child( ).
    DATA lv_m TYPE string.
    DATA lv_d TYPE i.
    lv_m = lo->greet( 'Cloud' ).
    lo->greet( EXPORTING iv_who = 'ABAP' RECEIVING rv_msg = lv_m ).
    lo->pair( EXPORTING iv_a = 21 IMPORTING ev_double = lv_d ).
    out->write( |{ lv_m }:{ lv_d }| ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        assert!(
            !ok_ws.has_errors(),
            "unexpected diagnostics on valid method calls: {:?}",
            ok_ws.diagnostics
        );
    }

    #[test]
    fn wt4_unhandled_cx_static_check_raise_and_callee_raising() {
        let bad_ws = lower_workspace(&[SourceFileInput {
            name: "zcl_wt4_exc_bad.clas.abap".into(),
            content: r#"
CLASS lcx_domain DEFINITION INHERITING FROM cx_static_check CREATE PUBLIC.
ENDCLASS.
CLASS lcx_domain IMPLEMENTATION.
ENDCLASS.

CLASS lcx_sub DEFINITION INHERITING FROM lcx_domain CREATE PUBLIC.
ENDCLASS.
CLASS lcx_sub IMPLEMENTATION.
ENDCLASS.

CLASS lcl_worker DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS risky RAISING lcx_domain.
ENDCLASS.
CLASS lcl_worker IMPLEMENTATION.
  METHOD risky.
    RAISE EXCEPTION TYPE lcx_domain.
  ENDMETHOD.
ENDCLASS.

CLASS lcl_worker_sub DEFINITION INHERITING FROM lcl_worker CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS risky REDEFINITION.
ENDCLASS.
CLASS lcl_worker_sub IMPLEMENTATION.
  METHOD risky.
    RAISE EXCEPTION NEW lcx_sub( ).
  ENDMETHOD.
ENDCLASS.

CLASS zcl_wt4_exc_bad DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_wt4_exc_bad IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo_w) = NEW lcl_worker( ).
    FINAL(lo_ws) = NEW lcl_worker_sub( ).

    " 1. Unhandled RAISE EXCEPTION TYPE <custom CX_STATIC_CHECK>
    RAISE EXCEPTION TYPE lcx_domain.
    " 2. Unhandled RAISE EXCEPTION NEW <multi-level CX_STATIC_CHECK>
    RAISE EXCEPTION NEW lcx_sub( ).
    " 3. Unhandled stdlib CX_WEB_HTTP_CLIENT_ERROR (inherits from CX_STATIC_CHECK)
    RAISE EXCEPTION TYPE cx_web_http_client_error.
    " 4. Unhandled call to method with RAISING lcx_domain
    lo_w->risky( ).
    " 5. Unhandled call to REDEFINITION method inheriting RAISING lcx_domain
    lo_ws->risky( ).
    " 6. Wrong CATCH class does NOT cover CX_STATIC_CHECK
    TRY.
        lo_w->risky( ).
      CATCH cx_sy_zerodivide.
        " 7. Raising inside CATCH block is NOT covered by the same TRY's CATCH
        RAISE EXCEPTION TYPE lcx_domain.
    ENDTRY.
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        let exc_diags: Vec<_> = bad_ws
            .diagnostics
            .iter()
            .filter(|d| d.code == "SEMANTIC_UNHANDLED_STATIC_CHECK")
            .collect();
        assert_eq!(
            exc_diags.len(),
            7,
            "expected 7 SEMANTIC_UNHANDLED_STATIC_CHECK diagnostics, got: {:?}",
            bad_ws.diagnostics
        );

        // Properly handled CX_STATIC_CHECK (CATCH exact / superclass / CX_ROOT, RAISING propagation, RESUMABLE)
        // plus CX_DYNAMIC_CHECK / CX_NO_CHECK (do NOT require TRY or RAISING)
        let ok_ws = lower_workspace(&[SourceFileInput {
            name: "zcl_wt4_exc_ok.clas.abap".into(),
            content: r#"
CLASS lcx_domain DEFINITION INHERITING FROM cx_static_check CREATE PUBLIC.
ENDCLASS.
CLASS lcx_domain IMPLEMENTATION.
ENDCLASS.

CLASS lcx_sub DEFINITION INHERITING FROM lcx_domain CREATE PUBLIC.
ENDCLASS.
CLASS lcx_sub IMPLEMENTATION.
ENDCLASS.

CLASS lcl_worker DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS risky RAISING lcx_domain.
    METHODS propagate_parent RAISING cx_static_check.
    METHODS propagate_resumable RAISING RESUMABLE(lcx_domain).
    METHODS dynamic_only.
ENDCLASS.
CLASS lcl_worker IMPLEMENTATION.
  METHOD risky.
    RAISE EXCEPTION TYPE lcx_sub.
  ENDMETHOD.
  METHOD propagate_parent.
    me->risky( ).
  ENDMETHOD.
  METHOD propagate_resumable.
    RAISE RESUMABLE EXCEPTION TYPE lcx_domain.
  ENDMETHOD.
  METHOD dynamic_only.
    RAISE EXCEPTION TYPE cx_sy_zerodivide.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_wt4_exc_ok DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_wt4_exc_ok IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lo_w) = NEW lcl_worker( ).
    lo_w->dynamic_only( ).
    TRY.
        lo_w->risky( ).
      CATCH lcx_domain.
    ENDTRY.
    TRY.
        lo_w->propagate_parent( ).
      CATCH cx_static_check.
    ENDTRY.
    TRY.
        lo_w->propagate_resumable( ).
        RAISE EXCEPTION TYPE cx_http_dest_provider_error.
      CATCH cx_root.
    ENDTRY.
    out->write( 'ok' ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        }]);
        assert!(
            !ok_ws.has_errors(),
            "unexpected diagnostics on properly handled CX_STATIC_CHECK: {:?}",
            ok_ws.diagnostics
        );
    }

    // ─── WT3: Unmanaged RAP, Additional/Unmanaged Save, Late Numbering, Events, Side Effects,
    //          Auth/Precheck, BDEF Extensions & Abstract BDEFs, SET LOCKS & GET PERMISSIONS ───

    #[test]
    fn wt3_01_unmanaged_rap_crud_cba_read_lock_and_saver_save() {
        let cds_travel = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_UM_Travel
  as select from /dmo/travel
  composition [0..*] of ZI_UM_Booking as _Booking
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      customer_id    as CustomerId,
      total_price    as TotalPrice,
      currency_code  as CurrencyCode,
      description    as Description,
      overall_status as OverallStatus,
      _Booking
}
"#;
        let cds_booking = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_UM_Booking
  as select from /dmo/booking
  association to parent ZI_UM_Travel as _Travel
    on $projection.TravelId = _Travel.TravelId
{
  key travel_id     as TravelId,
  key booking_id    as BookingId,
      carrier_id    as CarrierId,
      flight_price  as FlightPrice,
      currency_code as CurrencyCode,
      _Travel
}
"#;
        let bdef = r#"
unmanaged implementation in class zbp_i_um_travel unique;
strict ( 2 );

define behavior for ZI_UM_Travel alias Travel
lock master
authorization master ( instance )
{
  create;
  update;
  delete;
  association _Booking { create; }
}

define behavior for ZI_UM_Booking alias Booking
lock dependent by _Travel
authorization dependent by _Travel
{
  update;
  delete;
  association _Travel;
}
"#;
        let bhp = r#"
CLASS zbp_i_um_travel DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_um_travel.
ENDCLASS.
CLASS zbp_i_um_travel IMPLEMENTATION.
ENDCLASS.

CLASS lcl_um_buf DEFINITION CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-DATA gt_travels  TYPE STANDARD TABLE OF /dmo/travel WITH EMPTY KEY.
    CLASS-DATA gt_bookings TYPE STANDARD TABLE OF /dmo/booking WITH EMPTY KEY.
    CLASS-DATA gt_deleted  TYPE STANDARD TABLE OF /dmo/travel_id WITH EMPTY KEY.
    CLASS-DATA gv_locked   TYPE i VALUE 0.
    CLASS-DATA gv_saved    TYPE i VALUE 0.
ENDCLASS.
CLASS lcl_um_buf IMPLEMENTATION.
ENDCLASS.

CLASS lhc_travel DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS create FOR MODIFY
      IMPORTING entities FOR CREATE Travel.
    METHODS update FOR MODIFY
      IMPORTING entities FOR UPDATE Travel.
    METHODS delete FOR MODIFY
      IMPORTING keys FOR DELETE Travel.
    METHODS read FOR READ
      IMPORTING keys FOR READ Travel RESULT result.
    METHODS lock FOR LOCK
      IMPORTING keys FOR LOCK Travel.
    METHODS cba_booking FOR MODIFY
      IMPORTING entities_cba FOR CREATE Travel\_Booking.
    METHODS rba_booking FOR READ
      IMPORTING keys_rba FOR READ Travel\_Booking FULL result_requested RESULT result LINK association_links.
ENDCLASS.

CLASS lhc_travel IMPLEMENTATION.
  METHOD create.
    LOOP AT entities INTO FINAL(ls_ent).
      APPEND VALUE /dmo/travel(
        travel_id      = ls_ent-TravelId
        agency_id      = ls_ent-AgencyId
        customer_id    = ls_ent-CustomerId
        total_price    = ls_ent-TotalPrice
        currency_code  = ls_ent-CurrencyCode
        description    = ls_ent-Description
        overall_status = ls_ent-OverallStatus
      ) TO lcl_um_buf=>gt_travels.
      APPEND VALUE #( %cid = ls_ent-%cid TravelId = ls_ent-TravelId ) TO mapped-travel.
    ENDLOOP.
  ENDMETHOD.

  METHOD update.
    LOOP AT entities INTO FINAL(ls_upd).
      LOOP AT lcl_um_buf=>gt_travels ASSIGNING FIELD-SYMBOL(<ls_t>) WHERE travel_id = ls_upd-TravelId.
        IF ls_upd-%control-Description = if_abap_behv=>mk-on.
          <ls_t>-description = ls_upd-Description.
        ENDIF.
        IF ls_upd-%control-OverallStatus = if_abap_behv=>mk-on.
          <ls_t>-overall_status = ls_upd-OverallStatus.
        ENDIF.
      ENDLOOP.
    ENDLOOP.
  ENDMETHOD.

  METHOD delete.
    LOOP AT keys INTO FINAL(ls_k).
      DELETE lcl_um_buf=>gt_travels WHERE travel_id = ls_k-TravelId.
      APPEND ls_k-TravelId TO lcl_um_buf=>gt_deleted.
    ENDLOOP.
  ENDMETHOD.

  METHOD read.
    LOOP AT keys INTO FINAL(ls_k).
      LOOP AT lcl_um_buf=>gt_travels INTO FINAL(ls_t) WHERE travel_id = ls_k-TravelId.
        APPEND VALUE #(
          TravelId      = ls_t-travel_id
          AgencyId      = ls_t-agency_id
          CustomerId    = ls_t-customer_id
          TotalPrice    = ls_t-total_price
          CurrencyCode  = ls_t-currency_code
          Description   = ls_t-description
          OverallStatus = ls_t-overall_status
        ) TO result.
      ENDLOOP.
    ENDLOOP.
  ENDMETHOD.

  METHOD lock.
    lcl_um_buf=>gv_locked = lcl_um_buf=>gv_locked + lines( keys ).
  ENDMETHOD.

  METHOD cba_booking.
    LOOP AT entities_cba INTO FINAL(ls_wrap).
      LOOP AT ls_wrap-%target INTO FINAL(ls_b).
        APPEND VALUE /dmo/booking(
          travel_id     = ls_wrap-TravelId
          booking_id    = ls_b-BookingId
          carrier_id    = ls_b-CarrierId
          flight_price  = ls_b-FlightPrice
          currency_code = ls_b-CurrencyCode
        ) TO lcl_um_buf=>gt_bookings.
        APPEND VALUE #( %cid = ls_b-%cid TravelId = ls_wrap-TravelId BookingId = ls_b-BookingId ) TO mapped-booking.
      ENDLOOP.
    ENDLOOP.
  ENDMETHOD.

  METHOD rba_booking.
    LOOP AT keys_rba INTO FINAL(ls_k).
      LOOP AT lcl_um_buf=>gt_bookings INTO FINAL(ls_b) WHERE travel_id = ls_k-TravelId.
        IF result_requested = abap_true.
          APPEND VALUE #(
            TravelId     = ls_b-travel_id
            BookingId    = ls_b-booking_id
            CarrierId    = ls_b-carrier_id
            FlightPrice  = ls_b-flight_price
            CurrencyCode = ls_b-currency_code
          ) TO result.
        ENDIF.
        APPEND VALUE #(
          source-TravelId  = ls_k-TravelId
          target-TravelId  = ls_b-travel_id
          target-BookingId = ls_b-booking_id
        ) TO association_links.
      ENDLOOP.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.

CLASS lsc_travel DEFINITION INHERITING FROM cl_abap_behavior_saver.
  PROTECTED SECTION.
    METHODS save REDEFINITION.
ENDCLASS.
CLASS lsc_travel IMPLEMENTATION.
  METHOD save.
    lcl_um_buf=>gv_saved += 1.
    LOOP AT lcl_um_buf=>gt_travels INTO FINAL(ls_t).
      INSERT /dmo/travel FROM @ls_t.
    ENDLOOP.
    LOOP AT lcl_um_buf=>gt_bookings INTO FINAL(ls_b).
      INSERT /dmo/booking FROM @ls_b.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#;
        let runner = r#"
MODIFY ENTITIES OF ZI_UM_Travel
  ENTITY Travel
  CREATE FIELDS ( TravelId AgencyId CustomerId TotalPrice CurrencyCode Description OverallStatus )
  WITH VALUE #(
    ( %cid = 't1' TravelId = '00008101' AgencyId = '070001' CustomerId = '000001'
      TotalPrice = 950 CurrencyCode = 'EUR' Description = 'Unmanaged Trip' OverallStatus = 'O' )
    ( %cid = 't2' TravelId = '00008102' AgencyId = '070001' CustomerId = '000002'
      TotalPrice = 400 CurrencyCode = 'USD' Description = 'Temp Trip' OverallStatus = 'O' )
  )
  CREATE BY \_Booking
  FIELDS ( BookingId CarrierId FlightPrice CurrencyCode )
  WITH VALUE #(
    ( TravelId = '00008101'
      %target = VALUE #( ( %cid = 'b1' BookingId = '0001' CarrierId = 'LH' FlightPrice = 450 CurrencyCode = 'EUR' ) ) )
  )
  MAPPED FINAL(ls_mapped)
  FAILED FINAL(ls_failed).

SET LOCKS OF ZI_UM_Travel
  ENTITY Travel
  FROM VALUE #( ( TravelId = '00008101' ) )
  FAILED DATA(ls_lfail).

MODIFY ENTITIES OF ZI_UM_Travel
  ENTITY Travel
  UPDATE FIELDS ( Description OverallStatus )
  WITH VALUE #( ( TravelId = '00008101' Description = 'Updated Unmanaged' OverallStatus = 'A' ) )
  DELETE FROM VALUE #( ( TravelId = '00008102' ) ).

READ ENTITIES OF ZI_UM_Travel
  ENTITY Travel
  ALL FIELDS WITH VALUE #( ( TravelId = '00008101' ) )
  RESULT FINAL(lt_read)
  BY \_Booking
  ALL FIELDS WITH VALUE #( ( TravelId = '00008101' ) )
  RESULT FINAL(lt_bk)
  LINK FINAL(lt_links).

COMMIT ENTITIES.

SELECT SINGLE description, overall_status
  FROM /dmo/travel
  WHERE travel_id = '00008101'
  INTO @DATA(ls_db_t).

SELECT SINGLE carrier_id
  FROM /dmo/booking
  WHERE travel_id = '00008101' AND booking_id = '0001'
  INTO @DATA(lv_db_carr).

out->write( |map={ lines( ls_mapped-travel ) }/{ lines( ls_mapped-booking ) } rd={ lt_read[ 1 ]-Description }/{ lt_read[ 1 ]-OverallStatus } bk={ lines( lt_bk ) }/{ lines( lt_links ) }/{ lt_bk[ 1 ]-CarrierId } lck={ lcl_um_buf=>gv_locked } sav={ lcl_um_buf=>gv_saved } db={ ls_db_t-description }/{ ls_db_t-overall_status }/{ lv_db_carr }| ).
"#;
        let files = vec![
            SourceFileInput {
                name: "zi_um_travel.ddls.asddls".into(),
                content: cds_travel.into(),
            },
            SourceFileInput {
                name: "zi_um_booking.ddls.asddls".into(),
                content: cds_booking.into(),
            },
            SourceFileInput {
                name: "zi_um_travel.bdef.asbdef".into(),
                content: bdef.into(),
            },
            SourceFileInput {
                name: "zbp_i_um_travel.clas.abap".into(),
                content: bhp.into(),
            },
            SourceFileInput {
                name: "zcl_um_runner.abap".into(),
                content: runner.into(),
            },
        ];
        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(!ws.has_errors(), "compile errors: {:?}", ws.diagnostics);
        assert!(ws.bdefs[0].is_unmanaged);
        assert!(ws.bdefs[0].entities[0].is_unmanaged);
        let exec = res.expect("exec result");
        assert!(
            exec.runtime_error.is_none(),
            "runtime error: {:?}",
            exec.runtime_error
        );
        assert_eq!(
            exec.console.plain_text(),
            "map=2/1 rd=Updated Unmanaged/A bk=1/1/LH lck=1 sav=1 db=Updated Unmanaged/A/LH"
        );
    }

    #[test]
    fn wt3_02_additional_save_and_unmanaged_save_invoke_save_modified() {
        let audit_tbl = r#"
define table z_travel_audit {
  key travel_id : /dmo/travel_id;
  key op_kind   : abap.char(10);
      note      : abap.char(40);
}
"#;
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_AddSave_Travel
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      description    as Description,
      overall_status as OverallStatus
}
"#;
        let bdef_add = r#"
managed implementation in class zbp_i_addsave unique;
strict ( 2 );

define behavior for ZI_AddSave_Travel alias Travel
persistent table /dmo/travel
with additional save
lock master
authorization master ( instance )
{
  create;
  update;
  delete;

  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    AgencyId      = agency_id;
    Description   = description;
    OverallStatus = overall_status;
  }
}
"#;
        let saver = r#"
CLASS zbp_i_addsave DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_addsave_travel.
ENDCLASS.
CLASS zbp_i_addsave IMPLEMENTATION.
ENDCLASS.

CLASS lsc_addsave DEFINITION INHERITING FROM cl_abap_behavior_saver.
  PROTECTED SECTION.
    METHODS save_modified REDEFINITION.
ENDCLASS.
CLASS lsc_addsave IMPLEMENTATION.
  METHOD save_modified.
    LOOP AT create-travel INTO FINAL(ls_c).
      INSERT z_travel_audit FROM @( VALUE z_travel_audit(
        travel_id = ls_c-TravelId op_kind = 'CREATE' note = ls_c-Description ) ).
    ENDLOOP.
    LOOP AT update-travel INTO FINAL(ls_u).
      INSERT z_travel_audit FROM @( VALUE z_travel_audit(
        travel_id = ls_u-TravelId op_kind = 'UPDATE' note = ls_u-Description ) ).
    ENDLOOP.
    LOOP AT delete-travel INTO FINAL(ls_d).
      INSERT z_travel_audit FROM @( VALUE z_travel_audit(
        travel_id = ls_d-TravelId op_kind = 'DELETE' note = 'REMOVED' ) ).
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#;
        let runner_add = r#"
MODIFY ENTITIES OF ZI_AddSave_Travel
  ENTITY Travel
  CREATE FIELDS ( TravelId AgencyId Description OverallStatus )
  WITH VALUE #( ( %cid = 'c1' TravelId = '00008201' AgencyId = '070001' Description = 'CreatedAudit' OverallStatus = 'O' ) )
  UPDATE FIELDS ( Description )
  WITH VALUE #( ( TravelId = '00000001' Description = 'UpdatedAudit' ) )
  DELETE FROM VALUE #( ( TravelId = '00000002' ) ).

COMMIT ENTITIES.

SELECT COUNT( * ) FROM z_travel_audit INTO @DATA(lv_audit_cnt).
SELECT SINGLE description FROM /dmo/travel WHERE travel_id = '00008201' INTO @DATA(lv_persisted).
SELECT SINGLE op_kind, note FROM z_travel_audit WHERE travel_id = '00000001' INTO @DATA(ls_uaudit).
SELECT SINGLE op_kind FROM z_travel_audit WHERE travel_id = '00000002' INTO @DATA(lv_dop).
out->write( |cnt={ lv_audit_cnt } db={ lv_persisted } upd={ ls_uaudit-op_kind }:{ ls_uaudit-note } del={ lv_dop }| ).
"#;
        let files_add = vec![
            SourceFileInput {
                name: "z_travel_audit.tabl.abap".into(),
                content: audit_tbl.into(),
            },
            SourceFileInput {
                name: "zi_addsave_travel.ddls.asddls".into(),
                content: cds.into(),
            },
            SourceFileInput {
                name: "zi_addsave_travel.bdef.asbdef".into(),
                content: bdef_add.into(),
            },
            SourceFileInput {
                name: "zbp_i_addsave.clas.abap".into(),
                content: saver.into(),
            },
            SourceFileInput {
                name: "zcl_add_run.abap".into(),
                content: runner_add.into(),
            },
        ];
        let (ws, res) = run_sources(&files_add, VmConfig::default(), false);
        assert!(
            !ws.has_errors(),
            "additional save errors: {:?}",
            ws.diagnostics
        );
        assert!(ws.bdefs[0].with_additional_save);
        let exec = res.expect("exec");
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(
            exec.console.plain_text(),
            "cnt=3 db=CreatedAudit upd=UPDATE:UpdatedAudit del=DELETE"
        );

        // Part B: `with unmanaged save` invokes `save_modified` and SKIPS managed DB flush!
        let bdef_um_save = bdef_add.replace("with additional save", "with unmanaged save");
        let runner_um_save = r#"
MODIFY ENTITIES OF ZI_AddSave_Travel
  ENTITY Travel
  CREATE FIELDS ( TravelId AgencyId Description OverallStatus )
  WITH VALUE #( ( %cid = 'c1' TravelId = '00008299' AgencyId = '070001' Description = 'OnlyInSaveMod' OverallStatus = 'O' ) ).
COMMIT ENTITIES.
SELECT COUNT( * ) FROM /dmo/travel WHERE travel_id = '00008299' INTO @DATA(lv_std_cnt).
SELECT SINGLE note FROM z_travel_audit WHERE travel_id = '00008299' INTO @DATA(lv_custom_note).
out->write( |std={ lv_std_cnt } custom={ lv_custom_note }| ).
"#;
        let files_um_save = vec![
            SourceFileInput {
                name: "z_travel_audit.tabl.abap".into(),
                content: audit_tbl.into(),
            },
            SourceFileInput {
                name: "zi_addsave_travel.ddls.asddls".into(),
                content: cds.into(),
            },
            SourceFileInput {
                name: "zi_addsave_travel.bdef.asbdef".into(),
                content: bdef_um_save,
            },
            SourceFileInput {
                name: "zbp_i_addsave.clas.abap".into(),
                content: saver.into(),
            },
            SourceFileInput {
                name: "zcl_umsave_run.abap".into(),
                content: runner_um_save.into(),
            },
        ];
        let (ws2, res2) = run_sources(&files_um_save, VmConfig::default(), false);
        assert!(
            !ws2.has_errors(),
            "unmanaged save errors: {:?}",
            ws2.diagnostics
        );
        assert!(ws2.bdefs[0].with_unmanaged_save);
        let exec2 = res2.expect("exec2");
        assert!(exec2.runtime_error.is_none(), "{:?}", exec2.runtime_error);
        assert_eq!(exec2.console.plain_text(), "std=0 custom=OnlyInSaveMod");
    }

    #[test]
    fn wt3_03_late_numbering_adjust_numbers_assigns_final_keys_before_persist() {
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_Late_Travel
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      description    as Description,
      overall_status as OverallStatus
}
"#;
        let bdef = r#"
managed implementation in class zbp_i_late unique;
strict ( 2 );

define behavior for ZI_Late_Travel alias Travel
persistent table /dmo/travel
late numbering
lock master
authorization master ( instance )
{
  create;
  update;
  delete;

  field ( readonly ) TravelId;

  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    AgencyId      = agency_id;
    Description   = description;
    OverallStatus = overall_status;
  }
}
"#;
        let saver = r#"
CLASS zbp_i_late DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_late_travel.
ENDCLASS.
CLASS zbp_i_late IMPLEMENTATION.
ENDCLASS.

CLASS lsc_late DEFINITION INHERITING FROM cl_abap_behavior_saver.
  PROTECTED SECTION.
    METHODS adjust_numbers REDEFINITION.
ENDCLASS.
CLASS lsc_late IMPLEMENTATION.
  METHOD adjust_numbers.
    DATA lv_next TYPE i VALUE 9500.
    LOOP AT mapped-travel ASSIGNING FIELD-SYMBOL(<ls_m>).
      lv_next += 1.
      <ls_m>-TravelId = |0000{ lv_next }|.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#;
        let runner = r#"
MODIFY ENTITIES OF ZI_Late_Travel
  ENTITY Travel
  CREATE FIELDS ( AgencyId Description OverallStatus )
  WITH VALUE #(
    ( %cid = 'l1' AgencyId = '070001' Description = 'Late One' OverallStatus = 'O' )
    ( %cid = 'l2' AgencyId = '070001' Description = 'Late Two' OverallStatus = 'O' )
  )
  MAPPED FINAL(ls_early_map).

COMMIT ENTITIES.

SELECT SINGLE description FROM /dmo/travel WHERE travel_id = '00009501' INTO @DATA(lv_d1).
SELECT SINGLE description FROM /dmo/travel WHERE travel_id = '00009502' INTO @DATA(lv_d2).
out->write( |pid1={ ls_early_map-travel[ 1 ]-%pid } d1={ lv_d1 } d2={ lv_d2 }| ).
"#;
        let files = vec![
            SourceFileInput {
                name: "zi_late_travel.ddls.asddls".into(),
                content: cds.into(),
            },
            SourceFileInput {
                name: "zi_late_travel.bdef.asbdef".into(),
                content: bdef.into(),
            },
            SourceFileInput {
                name: "zbp_i_late.clas.abap".into(),
                content: saver.into(),
            },
            SourceFileInput {
                name: "zcl_late_run.abap".into(),
                content: runner.into(),
            },
        ];
        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(
            !ws.has_errors(),
            "late numbering errors: {:?}",
            ws.diagnostics
        );
        assert!(ws.bdefs[0].entities[0].late_numbering);
        let exec = res.expect("exec");
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(exec.console.plain_text(), "pid1=l1 d1=Late One d2=Late Two");
    }

    #[test]
    fn wt3_04_rap_business_events_raise_commit_rollback_and_trace() {
        let abs_param = r#"
define abstract entity ZA_TravelEvtParam
{
  Reason : abap.char(30);
}
"#;
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_Evt_Travel
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      description    as Description,
      overall_status as OverallStatus
}
"#;
        let bdef = r#"
managed implementation in class zbp_i_evt unique;
strict ( 2 );

define behavior for ZI_Evt_Travel alias Travel
persistent table /dmo/travel
with additional save
lock master
authorization master ( instance )
{
  create;
  update;
  delete;

  action emitEvent result [1] $self;

  event TravelCreated parameter ZA_TravelEvtParam;
  event TravelApproved;

  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    Description   = description;
    OverallStatus = overall_status;
  }
}
"#;
        let bhp = r#"
CLASS zbp_i_evt DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_evt_travel.
ENDCLASS.
CLASS zbp_i_evt IMPLEMENTATION.
ENDCLASS.

CLASS lhc_evt DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS emitEvent FOR MODIFY
      IMPORTING keys FOR ACTION Travel~emitEvent RESULT result.
ENDCLASS.
CLASS lhc_evt IMPLEMENTATION.
  METHOD emitEvent.
    DATA lt_ev TYPE TABLE FOR EVENT ZI_Evt_Travel~TravelCreated.
    LOOP AT keys INTO FINAL(ls_k).
      APPEND VALUE #( TravelId = ls_k-TravelId %param-Reason = 'APPROVED_BY_ACTION' ) TO lt_ev.
    ENDLOOP.
    RAISE ENTITY EVENT ZI_Evt_Travel~TravelCreated FROM lt_ev.
  ENDMETHOD.
ENDCLASS.

CLASS lsc_evt DEFINITION INHERITING FROM cl_abap_behavior_saver.
  PROTECTED SECTION.
    METHODS save_modified REDEFINITION.
ENDCLASS.
CLASS lsc_evt IMPLEMENTATION.
  METHOD save_modified.
    IF create-travel IS NOT INITIAL.
      RAISE ENTITY EVENT ZI_Evt_Travel~TravelApproved
        FROM VALUE #( FOR t IN create-travel ( TravelId = t-TravelId ) ).
    ENDIF.
  ENDMETHOD.
ENDCLASS.
"#;
        let runner = r#"
" 1. Raise event then ROLLBACK -> must NOT appear in committed rap_events!
MODIFY ENTITIES OF ZI_Evt_Travel
  ENTITY Travel
  EXECUTE emitEvent FROM VALUE #( ( TravelId = '00000001' ) ).
ROLLBACK ENTITIES.

" 2. Create + Raise event + COMMIT -> both early & save_modified events flushed!
MODIFY ENTITIES OF ZI_Evt_Travel
  ENTITY Travel
  CREATE FIELDS ( TravelId Description OverallStatus )
  WITH VALUE #( ( %cid = 'e1' TravelId = '00008401' Description = 'EventTrip' OverallStatus = 'O' ) )
  EXECUTE emitEvent FROM VALUE #( ( TravelId = '00000002' ) ).
COMMIT ENTITIES.
out->write( 'EVENTS_OK' ).
"#;
        let files = vec![
            SourceFileInput {
                name: "za_travelevtparam.ddls.asddls".into(),
                content: abs_param.into(),
            },
            SourceFileInput {
                name: "zi_evt_travel.ddls.asddls".into(),
                content: cds.into(),
            },
            SourceFileInput {
                name: "zi_evt_travel.bdef.asbdef".into(),
                content: bdef.into(),
            },
            SourceFileInput {
                name: "zbp_i_evt.clas.abap".into(),
                content: bhp.into(),
            },
            SourceFileInput {
                name: "zcl_evt_run.abap".into(),
                content: runner.into(),
            },
        ];
        let ws = lower_workspace(&files);
        assert!(!ws.has_errors(), "event errors: {:?}", ws.diagnostics);
        assert_eq!(ws.bdefs[0].entities[0].events.len(), 2);
        assert_eq!(ws.bdefs[0].entities[0].events[0].name, "TRAVELCREATED");
        assert_eq!(
            ws.bdefs[0].entities[0].events[0].param_entity.as_deref(),
            Some("ZA_TRAVELEVTPARAM")
        );

        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let trace = vm.execute_with_trace(false, 500);
        assert!(
            trace.execution.runtime_error.is_none(),
            "{:?}",
            trace.execution.runtime_error
        );
        assert_eq!(trace.execution.console.plain_text(), "EVENTS_OK");
        assert_eq!(trace.execution.rap_events.len(), 2);
        assert_eq!(trace.execution.rap_events[0].entity, "ZI_EVT_TRAVEL");
        assert_eq!(trace.execution.rap_events[0].event, "TRAVELCREATED");
        assert!(trace.execution.rap_events[0].committed);
        // Rolled-back TravelId '00000001' must NOT be present; committed '00000002' must be!
        let p0 = trace.execution.rap_events[0].payloads[0].to_string();
        assert!(p0.contains("00000002"), "payload0: {p0}");
        assert!(p0.contains("APPROVED_BY_ACTION"), "payload0: {p0}");
        assert_eq!(trace.execution.rap_events[1].event, "TRAVELAPPROVED");
        assert!(
            trace.execution.rap_events[1].payloads[0]
                .to_string()
                .contains("00008401")
        );
        // Debugger trace must capture rap_events snapshots too!
        assert!(
            trace.steps.iter().any(|s| !s.rap_events.is_empty()),
            "expected debugger trace to include rap_events"
        );
    }

    #[test]
    fn wt3_05_rap_side_effects_bdef_lowering_and_odata_v4_metadata_xml() {
        let cds_t = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_SE_Travel
  as select from /dmo/travel
  composition [0..*] of ZI_SE_Booking as _Booking
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      currency_code  as CurrencyCode,
      total_price    as TotalPrice,
      overall_status as OverallStatus,
      _Booking
}
"#;
        let cds_b = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_SE_Booking
  as select from /dmo/booking
{
  key travel_id  as TravelId,
  key booking_id as BookingId
}
"#;
        let bdef = r#"
managed implementation in class zbp_i_se unique;
strict ( 2 );

define behavior for ZI_SE_Travel alias Travel
persistent table /dmo/travel
lock master
authorization master ( instance )
{
  create;
  update;
  delete;
  action acceptTravel result [1] $self;
  association _Booking { create; }

  side effects
  {
    field AgencyId affects field TotalPrice;
    field CurrencyCode affects entity _Booking, $self;
    field OverallStatus affects permissions ( update, delete, action acceptTravel );
    action acceptTravel affects $self;
  }
}

define behavior for ZI_SE_Booking alias Booking
persistent table /dmo/booking
lock dependent by _Travel
authorization dependent by _Travel
{
  update;
  delete;
}
"#;
        let srvd = r#"
define service ZUI_SE_Travel {
  expose ZI_SE_Travel as Travel;
  expose ZI_SE_Booking as Booking;
}
"#;
        let files = vec![
            SourceFileInput {
                name: "zi_se_travel.ddls.asddls".into(),
                content: cds_t.into(),
            },
            SourceFileInput {
                name: "zi_se_booking.ddls.asddls".into(),
                content: cds_b.into(),
            },
            SourceFileInput {
                name: "zi_se_travel.bdef.asbdef".into(),
                content: bdef.into(),
            },
            SourceFileInput {
                name: "zui_se_travel.srvd.assrvd".into(),
                content: srvd.into(),
            },
        ];
        let ws = lower_workspace(&files);
        assert!(
            !ws.has_errors(),
            "side effects errors: {:?}",
            ws.diagnostics
        );
        assert_eq!(ws.bdefs[0].entities[0].side_effects.len(), 4);

        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let resp = vm.handle_odata_request(
            Some("ZUI_SE_Travel"),
            &HttpRequestData {
                method: "GET".into(),
                path: "/odata/v4/ZUI_SE_Travel/$metadata".into(),
                headers: Default::default(),
                query: Default::default(),
                body: String::new(),
            },
            JsonKeyMode::CamelCase,
        );
        assert_eq!(resp.response.status, 200);
        let xml = &resp.response.body;
        assert!(
            xml.contains(r#"Term="com.sap.vocabularies.Common.v1.SideEffects""#),
            "missing SideEffects annotation in:\n{xml}"
        );
        assert!(
            xml.contains("<PropertyPath>agencyId</PropertyPath>"),
            "missing SourceProperties agencyId:\n{xml}"
        );
        assert!(
            xml.contains("<String>totalPrice</String>"),
            "missing TargetProperties totalPrice:\n{xml}"
        );
        assert!(
            xml.contains("<NavigationPropertyPath>_BOOKING</NavigationPropertyPath>"),
            "missing TargetEntities _BOOKING:\n{xml}"
        );
        assert!(
            xml.contains("<NavigationPropertyPath/>"),
            "missing $self NavigationPropertyPath:\n{xml}"
        );
        assert!(
            xml.contains("__OperationControl"),
            "missing permissions TargetProperties:\n{xml}"
        );
        assert!(
            xml.contains(r#"Target="com.sap.gateway.srvd.ZUI_SE_Travel.ACCEPTTRAVEL(com.sap.gateway.srvd.ZUI_SE_Travel.TravelType)""#),
            "missing bound action SideEffects target:\n{xml}"
        );
    }

    #[test]
    fn wt3_06_global_and_instance_authorization_plus_precheck() {
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_Auth_Travel
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      total_price    as TotalPrice,
      description    as Description,
      overall_status as OverallStatus
}
"#;
        let bdef = r#"
managed implementation in class zbp_i_auth unique;
strict ( 2 );

define behavior for ZI_Auth_Travel alias Travel
persistent table /dmo/travel
lock master
authorization master ( global, instance )
{
  create ( precheck );
  update ( precheck );
  delete ( precheck );

  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    TotalPrice    = total_price;
    Description   = description;
    OverallStatus = overall_status;
  }
}
"#;
        let bhp = r#"
CLASS zbp_i_auth DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_auth_travel.
  PUBLIC SECTION.
    CLASS-DATA gv_block_global_create TYPE abap_bool VALUE abap_false.
ENDCLASS.
CLASS zbp_i_auth IMPLEMENTATION.
ENDCLASS.

CLASS lhc_auth DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS get_global_authorizations FOR GLOBAL AUTHORIZATION
      IMPORTING REQUEST requested_authorizations FOR Travel RESULT result.
    METHODS get_instance_authorizations FOR INSTANCE AUTHORIZATION
      IMPORTING keys REQUEST requested_authorizations FOR Travel RESULT result.
    METHODS precheck_create FOR PRECHECK
      IMPORTING entities FOR CREATE Travel.
    METHODS precheck_update FOR PRECHECK
      IMPORTING entities FOR UPDATE Travel.
    METHODS precheck_delete FOR PRECHECK
      IMPORTING keys FOR DELETE Travel.
ENDCLASS.

CLASS lhc_auth IMPLEMENTATION.
  METHOD get_global_authorizations.
    IF requested_authorizations-%create = if_abap_behv=>mk-on
       AND zbp_i_auth=>gv_block_global_create = abap_true.
      result-%create = if_abap_behv=>auth-unauthorized.
    ENDIF.
  ENDMETHOD.

  METHOD get_instance_authorizations.
    READ ENTITIES OF ZI_Auth_Travel IN LOCAL MODE
      ENTITY Travel
      FIELDS ( OverallStatus ) WITH CORRESPONDING #( keys )
      RESULT FINAL(lt_travels).
    LOOP AT lt_travels INTO FINAL(ls_t).
      APPEND VALUE #(
        %tky    = ls_t-%tky
        %update = COND #( WHEN ls_t-OverallStatus = 'X' THEN if_abap_behv=>auth-unauthorized
                          ELSE if_abap_behv=>auth-allowed )
        %delete = COND #( WHEN ls_t-OverallStatus = 'X' THEN if_abap_behv=>auth-unauthorized
                          ELSE if_abap_behv=>auth-allowed )
      ) TO result.
    ENDLOOP.
  ENDMETHOD.

  METHOD precheck_create.
    LOOP AT entities INTO FINAL(ls_e).
      IF ls_e-TotalPrice < 0.
        APPEND VALUE #( %cid = ls_e-%cid ) TO failed-travel.
        APPEND VALUE #( %cid = ls_e-%cid %msg = new_message_with_text( text = `Negative price` ) ) TO reported-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.

  METHOD precheck_update.
    LOOP AT entities INTO FINAL(ls_e).
      IF ls_e-Description = 'FORBIDDEN'.
        APPEND VALUE #( %tky = ls_e-%tky ) TO failed-travel.
        APPEND VALUE #( %tky = ls_e-%tky %msg = new_message_with_text( text = `Forbidden desc` ) ) TO reported-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.

  METHOD precheck_delete.
    LOOP AT keys INTO FINAL(ls_k).
      IF ls_k-TravelId = '00000001'.
        APPEND VALUE #( %tky = ls_k-%tky ) TO failed-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#;
        let runner = r#"
" 1. precheck_create rejects negative TotalPrice while accepting positive row!
MODIFY ENTITIES OF ZI_Auth_Travel
  ENTITY Travel
  CREATE FIELDS ( TravelId TotalPrice Description OverallStatus )
  WITH VALUE #(
    ( %cid = 'bad'  TravelId = '00008601' TotalPrice = -50 Description = 'Bad'  OverallStatus = 'O' )
    ( %cid = 'good' TravelId = '00008602' TotalPrice = 200 Description = 'Good' OverallStatus = 'X' )
  )
  MAPPED FINAL(ls_m1)
  FAILED FINAL(ls_f1)
  REPORTED FINAL(ls_r1).

" 2. Instance authorization blocks UPDATE on status 'X' ('00008602')
MODIFY ENTITIES OF ZI_Auth_Travel
  ENTITY Travel
  UPDATE FIELDS ( Description )
  WITH VALUE #( ( TravelId = '00008602' Description = 'Hacked' ) )
  FAILED FINAL(ls_f2).

" 3. precheck_update blocks Description = 'FORBIDDEN' on active '00000001'
MODIFY ENTITIES OF ZI_Auth_Travel
  ENTITY Travel
  UPDATE FIELDS ( Description )
  WITH VALUE #( ( TravelId = '00000001' Description = 'FORBIDDEN' ) )
  FAILED FINAL(ls_f3).

" 4. precheck_delete blocks deleting '00000001'
MODIFY ENTITIES OF ZI_Auth_Travel
  ENTITY Travel
  DELETE FROM VALUE #( ( TravelId = '00000001' ) )
  FAILED FINAL(ls_f4).

" 5. Global authorization blocks external CREATE, but IN LOCAL MODE bypasses it!
zbp_i_auth=>gv_block_global_create = abap_true.
MODIFY ENTITIES OF ZI_Auth_Travel
  ENTITY Travel
  CREATE FIELDS ( TravelId TotalPrice Description OverallStatus )
  WITH VALUE #( ( %cid = 'g1' TravelId = '00008603' TotalPrice = 100 Description = 'Blocked' OverallStatus = 'O' ) )
  FAILED FINAL(ls_f5).

MODIFY ENTITIES OF ZI_Auth_Travel IN LOCAL MODE
  ENTITY Travel
  CREATE FIELDS ( TravelId TotalPrice Description OverallStatus )
  WITH VALUE #( ( %cid = 'g2' TravelId = '00008604' TotalPrice = 100 Description = 'LocalOK' OverallStatus = 'O' ) )
  MAPPED FINAL(ls_m6)
  FAILED FINAL(ls_f6).

out->write( |m1={ lines( ls_m1-travel ) } f1={ lines( ls_f1-travel ) } r1={ lines( ls_r1-travel ) } f2={ lines( ls_f2-travel ) }/{ ls_f2-travel[ 1 ]-%fail-cause } f3={ lines( ls_f3-travel ) } f4={ lines( ls_f4-travel ) } f5={ lines( ls_f5-travel ) }/{ ls_f5-travel[ 1 ]-%fail-cause } m6={ lines( ls_m6-travel ) } f6={ lines( ls_f6-travel ) }| ).
"#;
        let files = vec![
            SourceFileInput {
                name: "zi_auth_travel.ddls.asddls".into(),
                content: cds.into(),
            },
            SourceFileInput {
                name: "zi_auth_travel.bdef.asbdef".into(),
                content: bdef.into(),
            },
            SourceFileInput {
                name: "zbp_i_auth.clas.abap".into(),
                content: bhp.into(),
            },
            SourceFileInput {
                name: "zcl_auth_run.abap".into(),
                content: runner.into(),
            },
        ];
        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(
            !ws.has_errors(),
            "auth/precheck errors: {:?}",
            ws.diagnostics
        );
        let eb = &ws.bdefs[0].entities[0];
        assert!(eb.global_authorization && eb.instance_authorization);
        assert!(eb.create_precheck && eb.update_precheck && eb.delete_precheck);
        let exec = res.expect("exec");
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(
            exec.console.plain_text(),
            "m1=1 f1=1 r1=1 f2=1/UNAUTHORIZED f3=1 f4=1 f5=1/UNAUTHORIZED m6=1 f6=0"
        );
    }

    #[test]
    fn wt3_07_bdef_extensions_and_abstract_bdef_derived_types() {
        let abs_order = r#"
define root abstract entity ZA_Order
{
  OrderId  : abap.char(10);
  Customer : abap.char(20);
  _Items   : composition [0..*] of ZA_OrderItem;
}
"#;
        let abs_item = r#"
define abstract entity ZA_OrderItem
{
  ItemNo : abap.int4;
  Amount : abap.int4;
}
"#;
        let abs_bdef = r#"
abstract;
strict ( 2 );
with hierarchy;

define behavior for ZA_Order
{
  association _Items;
}

define behavior for ZA_OrderItem;
"#;
        let cds_travel = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_Ext_Travel
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      total_price    as TotalPrice,
      description    as Description,
      overall_status as OverallStatus
}
"#;
        let base_bdef = r#"
managed implementation in class zbp_ext_base unique;
strict ( 2 );
extensible;

define behavior for ZI_Ext_Travel alias Travel
persistent table /dmo/travel
lock master
authorization master ( instance )
{
  create;
  update;
  delete;

  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    AgencyId      = agency_id;
    TotalPrice    = total_price;
    Description   = description;
    OverallStatus = overall_status;
  }
}
"#;
        let ext_bdef = r#"
extension implementation in class zbp_ext_travel unique;

extend behavior for ZI_Ext_Travel
{
  field ( readonly ) AgencyId;
  action extBoost parameter ZA_Order result [1] $self;
  validation extCheck on save { create; }
  event TravelBoosted;
  side effects
  {
    action extBoost affects $self;
  }
}
"#;
        let ext_bhp = r#"
CLASS zbp_ext_travel DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_ext_travel.
ENDCLASS.
CLASS zbp_ext_travel IMPLEMENTATION.
ENDCLASS.

CLASS lhc_ext DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS extBoost FOR MODIFY
      IMPORTING keys FOR ACTION Travel~extBoost RESULT result.
    METHODS extCheck FOR VALIDATE ON SAVE
      IMPORTING keys FOR Travel~extCheck.
ENDCLASS.
CLASS lhc_ext IMPLEMENTATION.
  METHOD extBoost.
    LOOP AT keys INTO FINAL(ls_k).
      DATA lv_bonus TYPE i VALUE 0.
      LOOP AT ls_k-%param-_items INTO FINAL(ls_it).
        lv_bonus += ls_it-Amount.
      ENDLOOP.
      MODIFY ENTITIES OF ZI_Ext_Travel IN LOCAL MODE
        ENTITY Travel
        UPDATE FIELDS ( TotalPrice Description )
        WITH VALUE #( ( %tky = ls_k-%tky TotalPrice = lv_bonus Description = ls_k-%param-OrderId ) ).
      RAISE ENTITY EVENT ZI_Ext_Travel~TravelBoosted
        FROM VALUE #( ( TravelId = ls_k-TravelId ) ).
    ENDLOOP.
    READ ENTITIES OF ZI_Ext_Travel IN LOCAL MODE
      ENTITY Travel
      ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT FINAL(lt_res).
    result = VALUE #( FOR r IN lt_res ( %tky = r-%tky %param = r ) ).
  ENDMETHOD.

  METHOD extCheck.
    READ ENTITIES OF ZI_Ext_Travel IN LOCAL MODE
      ENTITY Travel
      FIELDS ( Description ) WITH CORRESPONDING #( keys )
      RESULT FINAL(lt_t).
    LOOP AT lt_t INTO FINAL(ls_t).
      IF ls_t-Description = 'INVALID_EXT'.
        APPEND VALUE #( %tky = ls_t-%tky ) TO failed-travel.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#;
        let runner = r#"
DATA ls_hier TYPE STRUCTURE FOR HIERARCHY ZA_Order.
ls_hier-OrderId = 'ORD-77'.
ls_hier-Customer = 'ACME'.
APPEND VALUE #( ItemNo = 1 Amount = 120 ) TO ls_hier-_items.
APPEND VALUE #( ItemNo = 2 Amount = 80 )  TO ls_hier-_items.

DATA lt_hier TYPE TABLE FOR HIERARCHY ZA_Order.
APPEND ls_hier TO lt_hier.

DATA lt_imp TYPE TABLE FOR ACTION IMPORT ZI_Ext_Travel~extBoost.
APPEND VALUE #( TravelId = '00000001' %param = ls_hier ) TO lt_imp.

MODIFY ENTITIES OF ZI_Ext_Travel
  ENTITY Travel
  EXECUTE extBoost FROM lt_imp
  RESULT FINAL(lt_boosted).

COMMIT ENTITIES.

out->write( |hier={ lines( lt_hier ) }/{ lines( ls_hier-_items ) } boosted={ lt_boosted[ 1 ]-%param-Description }/{ lt_boosted[ 1 ]-%param-TotalPrice }| ).
"#;
        let files = vec![
            SourceFileInput {
                name: "za_order.ddls.asddls".into(),
                content: abs_order.into(),
            },
            SourceFileInput {
                name: "za_orderitem.ddls.asddls".into(),
                content: abs_item.into(),
            },
            SourceFileInput {
                name: "za_order.bdef.asbdef".into(),
                content: abs_bdef.into(),
            },
            SourceFileInput {
                name: "zi_ext_travel.ddls.asddls".into(),
                content: cds_travel.into(),
            },
            SourceFileInput {
                name: "zi_ext_travel.bdef.asbdef".into(),
                content: base_bdef.into(),
            },
            SourceFileInput {
                name: "zext_travel.bdef.asbdef".into(),
                content: ext_bdef.into(),
            },
            SourceFileInput {
                name: "zbp_ext_travel.clas.abap".into(),
                content: ext_bhp.into(),
            },
            SourceFileInput {
                name: "zcl_ext_run.abap".into(),
                content: runner.into(),
            },
        ];
        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(
            !ws.has_errors(),
            "ext/abstract bdef errors: {:?}",
            ws.diagnostics
        );
        let abs_b = ws
            .bdefs
            .iter()
            .find(|b| b.root_entity == "ZA_ORDER")
            .expect("abstract BDEF");
        assert!(abs_b.is_abstract);
        let base_b = ws
            .bdefs
            .iter()
            .find(|b| b.root_entity == "ZI_EXT_TRAVEL")
            .expect("base BDEF");
        let base_eb = &base_b.entities[0];
        assert!(base_eb.actions.iter().any(|a| a.name == "EXTBOOST"));
        assert!(base_eb.validations.iter().any(|v| v.name == "EXTCHECK"));
        assert!(base_eb.events.iter().any(|e| e.name == "TRAVELBOOSTED"));
        assert_eq!(base_eb.side_effects.len(), 1);
        assert!(base_eb.readonly_fields.contains(&"AGENCYID".to_string()));

        let exec = res.expect("exec");
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(exec.console.plain_text(), "hier=1/2 boosted=ORD-77/200.00");
        assert_eq!(exec.rap_events.len(), 1);
        assert_eq!(exec.rap_events[0].event, "TRAVELBOOSTED");
    }

    #[test]
    fn wt3_08_set_locks_of_and_get_permissions_of_eml() {
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_Perm_Travel
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      customer_id    as CustomerId,
      overall_status as OverallStatus
}
"#;
        let bdef = r#"
managed implementation in class zbp_i_perm unique;
strict ( 2 );

define behavior for ZI_Perm_Travel alias Travel
persistent table /dmo/travel
lock master
authorization master ( global, instance )
{
  create;
  update ( features : instance );
  delete ( features : instance );

  field ( readonly ) TravelId;
  field ( mandatory ) CustomerId;

  action ( features : instance ) acceptTravel result [1] $self;
}
"#;
        let bhp = r#"
CLASS zbp_i_perm DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_perm_travel.
ENDCLASS.
CLASS zbp_i_perm IMPLEMENTATION.
ENDCLASS.

CLASS lhc_perm DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS get_global_authorizations FOR GLOBAL AUTHORIZATION
      IMPORTING REQUEST requested_authorizations FOR Travel RESULT result.
    METHODS get_instance_authorizations FOR INSTANCE AUTHORIZATION
      IMPORTING keys REQUEST requested_authorizations FOR Travel RESULT result.
    METHODS get_instance_features FOR INSTANCE FEATURES
      IMPORTING keys REQUEST requested_features FOR Travel RESULT result.
ENDCLASS.

CLASS lhc_perm IMPLEMENTATION.
  METHOD get_global_authorizations.
    result-%create = if_abap_behv=>auth-unauthorized.
  ENDMETHOD.

  METHOD get_instance_authorizations.
    LOOP AT keys INTO FINAL(ls_k).
      APPEND VALUE #(
        %tky    = ls_k-%tky
        %delete = COND #( WHEN ls_k-TravelId = '00000002' THEN if_abap_behv=>auth-unauthorized
                          ELSE if_abap_behv=>auth-allowed )
      ) TO result.
    ENDLOOP.
  ENDMETHOD.

  METHOD get_instance_features.
    LOOP AT keys INTO FINAL(ls_k).
      APPEND VALUE #(
        %tky                 = ls_k-%tky
        %update              = COND #( WHEN ls_k-TravelId = '00000001' THEN if_abap_behv=>fc-o-disabled
                                       ELSE if_abap_behv=>fc-o-enabled )
        %action-acceptTravel = COND #( WHEN ls_k-TravelId = '00000001' THEN if_abap_behv=>fc-o-disabled
                                       ELSE if_abap_behv=>fc-o-enabled )
      ) TO result.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#;
        let runner = r#"
" 1. SET LOCKS OF on valid + missing key (with inline DATA(...) targets!)
SET LOCKS OF ZI_Perm_Travel
  ENTITY Travel
  FROM VALUE #( ( TravelId = '00000001' ) )
  FAILED DATA(ls_lfail_ok)
  REPORTED DATA(ls_lrep_ok).
FINAL(lv_lock_ok_rc) = sy-subrc.

SET LOCKS OF ZI_Perm_Travel
  ENTITY Travel
  FROM VALUE #( ( TravelId = '99999999' ) )
  FAILED FINAL(ls_lfail_miss).
FINAL(lv_lock_miss_rc) = sy-subrc.

" 2. GET PERMISSIONS OF (full: global + instance features + instance auth)
DATA ls_req TYPE STRUCTURE FOR PERMISSIONS REQUEST ZI_Perm_Travel.
ls_req-%create = if_abap_behv=>mk-on.
ls_req-%update = if_abap_behv=>mk-on.
ls_req-%delete = if_abap_behv=>mk-on.
ls_req-%action-acceptTravel = if_abap_behv=>mk-on.

GET PERMISSIONS OF ZI_Perm_Travel
  ENTITY Travel
  FROM VALUE #( ( TravelId = '00000001' ) ( TravelId = '00000002' ) )
  REQUEST ls_req
  RESULT DATA(ls_perm)
  FAILED DATA(ls_pfail)
  REPORTED DATA(ls_prep).

" 3. GET PERMISSIONS ONLY GLOBAL AUTHORIZATION
GET PERMISSIONS ONLY GLOBAL AUTHORIZATION OF ZI_Perm_Travel
  ENTITY Travel
  REQUEST ls_req
  RESULT FINAL(ls_gperm).

" 4. GET PERMISSIONS ONLY INSTANCE FEATURES (excludes instance auth!)
GET PERMISSIONS ONLY INSTANCE FEATURES OF ZI_Perm_Travel
  ENTITY Travel
  FROM VALUE #( ( TravelId = '00000002' ) )
  REQUEST ls_req
  RESULT DATA(ls_iperm).

out->write( |lck={ lv_lock_ok_rc }/{ lv_lock_miss_rc }/{ ls_lfail_miss-travel[ 1 ]-%fail-cause } gc={ ls_perm-global-%create }/{ ls_gperm-%create } f={ ls_perm-global-%field-TravelId }/{ ls_perm-global-%field-CustomerId } i1={ ls_perm-instances[ 1 ]-%update }/{ ls_perm-instances[ 1 ]-%action-acceptTravel } i2={ ls_perm-instances[ 2 ]-%update }/{ ls_perm-instances[ 2 ]-%delete } ifeat2={ ls_iperm-instances[ 1 ]-%delete }| ).
"#;
        let files = vec![
            SourceFileInput {
                name: "zi_perm_travel.ddls.asddls".into(),
                content: cds.into(),
            },
            SourceFileInput {
                name: "zi_perm_travel.bdef.asbdef".into(),
                content: bdef.into(),
            },
            SourceFileInput {
                name: "zbp_i_perm.clas.abap".into(),
                content: bhp.into(),
            },
            SourceFileInput {
                name: "zcl_perm_run.abap".into(),
                content: runner.into(),
            },
        ];
        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(
            !ws.has_errors(),
            "locks/permissions errors: {:?}",
            ws.diagnostics
        );
        let exec = res.expect("exec");
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(
            exec.console.plain_text(),
            "lck=0/4/NOT_FOUND gc=01/01 f=01/02 i1=01/01 i2=00/01 ifeat2=00"
        );
    }

    fn run_wt1_adt(name: &str, code: &str) -> (abap_cloud_hir::HirWorkspace, ExecutionResult) {
        let (ws, res) = run_sources(
            &[SourceFileInput {
                name: name.into(),
                content: code.into(),
            }],
            VmConfig::default(),
            false,
        );
        assert!(
            ws.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            ws.diagnostics
        );
        (ws, res.expect("expected execution result"))
    }

    #[test]
    fn wt1_reference_into_live_mutation_on_all_itab_stmts() {
        let code = r#"
CLASS zcl_wt1_ref DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_wt1_ref IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TYPES: BEGIN OF ty_item,
             id    TYPE i,
             label TYPE string,
             price TYPE i,
           END OF ty_item.
    TYPES tt_items TYPE STANDARD TABLE OF ty_item WITH NON-UNIQUE KEY id.

    DATA(lt_items) = VALUE tt_items(
      ( id = 1 label = 'A' price = 10 )
      ( id = 2 label = 'B' price = 20 )
    ).

    " 1. LOOP AT ... REFERENCE INTO DATA(...) + live field mutation
    LOOP AT lt_items REFERENCE INTO DATA(lr_row).
      lr_row->price += 5.
    ENDLOOP.

    " 2. LOOP AT ... REFERENCE INTO FINAL(...) + live field mutation (no SEMANTIC_FINAL_WRITE)
    LOOP AT lt_items REFERENCE INTO FINAL(lr_fin) WHERE id = 2.
      lr_fin->label = 'B2'.
    ENDLOOP.

    " 3. READ TABLE ... REFERENCE INTO DATA(...) + lr->* full-row overwrite
    READ TABLE lt_items WITH KEY id = 1 REFERENCE INTO DATA(lr_hit).
    lr_hit->* = VALUE ty_item( id = 1 label = 'A1' price = 99 ).

    " 4. READ TABLE ... REFERENCE INTO pre-declared ref
    DATA lr_pre TYPE REF TO ty_item.
    READ TABLE lt_items INDEX 2 REFERENCE INTO lr_pre.
    lr_pre->price += 100.

    " 5. APPEND ... REFERENCE INTO DATA(...)
    APPEND VALUE ty_item( id = 3 label = 'C' price = 30 ) TO lt_items REFERENCE INTO DATA(lr_app).
    lr_app->price = 35.

    " 6. INSERT ... INTO TABLE ... REFERENCE INTO DATA(...)
    INSERT VALUE ty_item( id = 4 label = 'D' price = 40 ) INTO TABLE lt_items REFERENCE INTO DATA(lr_ins).
    lr_ins->label = 'D4'.

    DATA lv_out TYPE string.
    LOOP AT lt_items INTO DATA(ls).
      lv_out &&= |{ ls-id }:{ ls-label }={ ls-price };|.
    ENDLOOP.
    out->write( lv_out ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_wt1_ref.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(res.console.plain_text(), "1:A1=99;2:B2=125;3:C=35;4:D4=40;");
    }

    #[test]
    fn wt1_internal_table_modify_insert_collect_and_at_breaks() {
        let code = r#"
CLASS zcl_wt1_itab DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_wt1_itab IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TYPES: BEGIN OF ty_prod,
             code   TYPE c LENGTH 3,
             name   TYPE string,
             price  TYPE i,
             status TYPE c LENGTH 1,
           END OF ty_prod.
    TYPES tt_prod TYPE STANDARD TABLE OF ty_prod WITH NON-UNIQUE KEY code.

    DATA(lt_p) = VALUE tt_prod(
      ( code = 'P01' name = 'Pen'   price = 50  status = 'O' )
      ( code = 'P02' name = 'Book'  price = 150 status = 'O' )
      ( code = 'P03' name = 'Chair' price = 300 status = 'O' )
    ).

    " 1. MODIFY INDEX ... TRANSPORTING (partial field update)
    DATA(ls_upd) = VALUE ty_prod( code = 'XXX' name = 'IGNORED' price = 180 status = 'Z' ).
    MODIFY lt_p FROM ls_upd INDEX 2 TRANSPORTING price.

    " 2. MODIFY ... TRANSPORTING ... WHERE (conditional bulk update)
    DATA(ls_bulk) = VALUE ty_prod( status = 'H' ).
    MODIFY lt_p FROM ls_bulk TRANSPORTING status WHERE price > 100.

    " 3. MODIFY TABLE ... TRANSPORTING (key lookup)
    DATA(ls_key) = VALUE ty_prod( code = 'P01' name = 'FountainPen' ).
    MODIFY TABLE lt_p FROM ls_key TRANSPORTING name.

    " 4. INSERT INITIAL LINE ... ASSIGNING / REFERENCE INTO
    INSERT INITIAL LINE INTO TABLE lt_p ASSIGNING FIELD-SYMBOL(<ls_i>).
    <ls_i>-code = 'P04'.
    <ls_i>-name = 'Lamp'.
    <ls_i>-price = 90.
    <ls_i>-status = 'N'.

    INSERT INITIAL LINE INTO lt_p INDEX 1 REFERENCE INTO DATA(lr_first).
    lr_first->code = 'P00'.
    lr_first->name = 'Clip'.
    lr_first->price = 5.
    lr_first->status = 'N'.

    " 5. INSERT LINES OF ... FROM i TO j INTO ... INDEX k
    DATA(lt_extra) = VALUE tt_prod(
      ( code = 'E01' name = 'Skip' price = 1 status = 'X' )
      ( code = 'E02' name = 'Mid1' price = 2 status = 'X' )
      ( code = 'E03' name = 'Mid2' price = 3 status = 'X' )
    ).
    DATA lt_sub TYPE tt_prod.
    INSERT LINES OF lt_extra FROM 2 TO 3 INTO TABLE lt_sub.
    INSERT LINES OF lt_sub INTO lt_p INDEX 2.

    " 6. COLLECT (numeric aggregation for matching key fields)
    TYPES: BEGIN OF ty_sum,
             region TYPE c LENGTH 4,
             amount TYPE i,
             qty    TYPE i,
           END OF ty_sum.
    TYPES tt_sum TYPE STANDARD TABLE OF ty_sum WITH EMPTY KEY.
    DATA lt_sum TYPE tt_sum.
    COLLECT VALUE ty_sum( region = 'EMEA' amount = 100 qty = 2 ) INTO lt_sum.
    COLLECT VALUE ty_sum( region = 'AMER' amount = 250 qty = 5 ) INTO lt_sum.
    COLLECT VALUE ty_sum( region = 'EMEA' amount = 50  qty = 3 ) INTO lt_sum.

    " 7. LOOP AT control-level breaks: AT FIRST / AT NEW / AT END OF / AT LAST ... ENDAT
    TYPES: BEGIN OF ty_sale,
             region TYPE c LENGTH 4,
             item   TYPE string,
             amount TYPE i,
           END OF ty_sale.
    TYPES tt_sales TYPE STANDARD TABLE OF ty_sale WITH EMPTY KEY.
    DATA(lt_sales) = VALUE tt_sales(
      ( region = 'AMER' item = 'A' amount = 10 )
      ( region = 'AMER' item = 'B' amount = 25 )
      ( region = 'EMEA' item = 'C' amount = 40 )
    ).
    DATA lv_log TYPE string.
    DATA lv_sub_tot TYPE i.
    DATA lv_grand TYPE i.
    LOOP AT lt_sales INTO DATA(ls_s).
      AT FIRST.
        lv_log &&= '[F]'.
      ENDAT.
      AT NEW region.
        lv_sub_tot = 0.
        lv_log &&= |<{ ls_s-region }:|.
      ENDAT.
      lv_sub_tot += ls_s-amount.
      lv_grand += ls_s-amount.
      AT END OF region.
        lv_log &&= |{ lv_sub_tot }>|.
      ENDAT.
      AT LAST.
        lv_log &&= |[L={ lv_grand }]|.
      ENDAT.
    ENDLOOP.

    out->write( |p1={ lt_p[ 1 ]-code } p2={ lt_p[ 2 ]-code } p4={ lt_p[ 4 ]-name } p5={ lt_p[ 5 ]-price }/{ lt_p[ 5 ]-status } p6={ lt_p[ 6 ]-status } cnt={ lines( lt_p ) }| ).
    out->write( |col={ lt_sum[ 1 ]-region }:{ lt_sum[ 1 ]-amount }/{ lt_sum[ 1 ]-qty };{ lt_sum[ 2 ]-region }:{ lt_sum[ 2 ]-amount }/{ lt_sum[ 2 ]-qty }| ).
    out->write( |at={ lv_log }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_wt1_itab.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "p1=P00 p2=E02 p4=FountainPen p5=180/H p6=H cnt=7\ncol=EMEA:150/5;AMER:250/5\nat=[F]<AMER:35><EMEA:40>[L=75]"
        );
    }

    #[test]
    fn wt1_constructor_throw_lines_of_filter_corresponding_and_for_groups() {
        let code = r#"
CLASS zcx_wt1_err DEFINITION PUBLIC INHERITING FROM cx_static_check CREATE PUBLIC.
ENDCLASS.
CLASS zcx_wt1_err IMPLEMENTATION.
ENDCLASS.

CLASS zcl_wt1_ctor DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_wt1_ctor IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. THROW inside COND and SWITCH
    DATA(lv_ok) = COND i( WHEN 5 > 0 THEN 42 ELSE THROW zcx_wt1_err( text = 'neg' ) ).
    DATA lv_c_msg TYPE string.
    TRY.
        DATA(lv_bad) = COND i( WHEN 0 > 1 THEN 1 ELSE THROW zcx_wt1_err( text = 'cond_boom' ) ).
        out->write( lv_bad ).
      CATCH zcx_wt1_err INTO DATA(lx1).
        lv_c_msg = lx1->get_text( ).
    ENDTRY.

    DATA lv_s_msg TYPE string.
    TRY.
        DATA(lv_sw) = SWITCH string( 'Z'
          WHEN 'A' THEN 'alpha'
          ELSE THROW zcx_wt1_err( text = 'switch_boom' ) ).
        out->write( lv_sw ).
      CATCH zcx_wt1_err INTO DATA(lx2).
        lv_s_msg = lx2->get_text( ).
    ENDTRY.

    " 2. VALUE #( ... ( LINES OF <itab> [FROM i] [TO j] ) ... )
    TYPES tt_int TYPE STANDARD TABLE OF i WITH EMPTY KEY.
    DATA(lt_mid) = VALUE tt_int( ( 10 ) ( 20 ) ( 30 ) ( 40 ) ).
    DATA(lt_tail) = VALUE tt_int( ( 90 ) ( 99 ) ).
    DATA(lt_merged) = VALUE tt_int( ( 1 ) ( LINES OF lt_mid FROM 2 TO 3 ) ( LINES OF lt_tail ) ).

    " 3. Two-table FILTER #( <lt_src> [EXCEPT] IN <lt_filter> WHERE k1 = k2 [AND ...] )
    TYPES: BEGIN OF ty_fl,
             carrid TYPE c LENGTH 3,
             connid TYPE i,
             price  TYPE i,
           END OF ty_fl.
    TYPES tt_fl TYPE STANDARD TABLE OF ty_fl WITH NON-UNIQUE KEY carrid connid.
    TYPES: BEGIN OF ty_allow,
             carrid TYPE c LENGTH 3,
           END OF ty_allow.
    TYPES tt_allow TYPE SORTED TABLE OF ty_allow WITH UNIQUE KEY carrid.
    TYPES: BEGIN OF ty_blk,
             cid  TYPE c LENGTH 3,
             cnum TYPE i,
           END OF ty_blk.
    TYPES tt_blk TYPE SORTED TABLE OF ty_blk WITH UNIQUE KEY cid cnum.

    DATA(lt_src) = VALUE tt_fl(
      ( carrid = 'LH' connid = 400 price = 500 )
      ( carrid = 'AA' connid = 17  price = 300 )
      ( carrid = 'LH' connid = 402 price = 600 )
      ( carrid = 'UA' connid = 900 price = 400 )
    ).
    DATA(lt_allow) = VALUE tt_allow( ( carrid = 'LH' ) ( carrid = 'UA' ) ).
    DATA(lt_in) = FILTER tt_fl( lt_src IN lt_allow WHERE carrid = carrid ).

    DATA(lt_blk) = VALUE tt_blk( ( cid = 'LH' cnum = 402 ) ).
    DATA(lt_ex) = FILTER tt_fl( lt_in EXCEPT IN lt_blk WHERE carrid = cid AND connid = cnum ).

    " 4. CORRESPONDING #( <lt_a> FROM <lt_b> USING k1 = k2 [MAPPING ...] ) + DEEP
    TYPES: BEGIN OF ty_ord,
             ord_id    TYPE i,
             cust_id   TYPE i,
             cust_name TYPE string,
             city      TYPE string,
           END OF ty_ord.
    TYPES tt_ord TYPE STANDARD TABLE OF ty_ord WITH EMPTY KEY.
    TYPES: BEGIN OF ty_cust,
             cust_id TYPE i,
             name    TYPE string,
             city    TYPE string,
           END OF ty_cust.
    TYPES tt_cust TYPE HASHED TABLE OF ty_cust WITH UNIQUE KEY cust_id.

    DATA(lt_ord) = VALUE tt_ord(
      ( ord_id = 1 cust_id = 10 )
      ( ord_id = 2 cust_id = 20 )
      ( ord_id = 3 cust_id = 99 )
    ).
    DATA(lt_cust) = VALUE tt_cust(
      ( cust_id = 10 name = 'Acme'   city = 'Berlin' )
      ( cust_id = 20 name = 'Globex' city = 'Walldorf' )
    ).
    DATA(lt_enriched) = CORRESPONDING tt_ord(
      DEEP lt_ord FROM lt_cust USING cust_id = cust_id MAPPING cust_name = name ).

    " 5. FOR ... INDEX INTO and FOR GROUPS ... GROUP BY in VALUE & REDUCE
    TYPES: BEGIN OF ty_grp_out,
             cat   TYPE string,
             cnt   TYPE i,
             total TYPE i,
           END OF ty_grp_out.
    TYPES tt_grp_out TYPE STANDARD TABLE OF ty_grp_out WITH EMPTY KEY.
    DATA(lt_indexed) = VALUE string_table(
      FOR ls_f IN lt_ex INDEX INTO lv_i ( |{ lv_i }:{ ls_f-carrid }-{ ls_f-connid }| ) ).
    DATA(lt_grouped) = VALUE tt_grp_out(
      FOR GROUPS grp OF ls_g IN lt_src
      GROUP BY ( cat = ls_g-carrid size = GROUP SIZE )
      ( cat   = grp-cat
        cnt   = grp-size
        total = REDUCE i( INIT s = 0 FOR m IN GROUP grp NEXT s += m-price ) ) ).
    DATA(lv_gcount) = REDUCE i(
      INIT gc = 0
      FOR GROUPS g2 OF ls_g2 IN lt_src GROUP BY ls_g2-carrid
      NEXT gc += 1 ).

    out->write( |throw={ lv_ok }/{ lv_c_msg }/{ lv_s_msg } lines={ lines( lt_merged ) }:{ lt_merged[ 2 ] }:{ lt_merged[ 5 ] }| ).
    out->write( |flt={ lines( lt_in ) }/{ lines( lt_ex ) } idx={ concat_lines_of( table = lt_indexed sep = ',' ) }| ).
    out->write( |lkp={ lt_enriched[ 1 ]-cust_name }@{ lt_enriched[ 1 ]-city };{ lt_enriched[ 2 ]-cust_name }@{ lt_enriched[ 2 ]-city };{ lt_enriched[ 3 ]-cust_name }| ).
    out->write( |grp={ lv_gcount }:{ lt_grouped[ 1 ]-cat }({ lt_grouped[ 1 ]-cnt })={ lt_grouped[ 1 ]-total }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_wt1_ctor.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "throw=42/cond_boom/switch_boom lines=5:20:99\nflt=3/2 idx=1:LH-400,2:UA-900\nlkp=Acme@Berlin;Globex@Walldorf;\ngrp=3:LH(2)=1100"
        );

        // Also verify `THROW SHORTDUMP` inside SWITCH bypasses `CATCH cx_root`!
        let (_, sd_res) = run_wt1_adt(
            "zcl_wt1_sd.clas.abap",
            r#"
CLASS zcx_sd_test DEFINITION PUBLIC INHERITING FROM cx_no_check CREATE PUBLIC.
ENDCLASS.
CLASS zcx_sd_test IMPLEMENTATION.
ENDCLASS.
CLASS zcl_wt1_sd DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_wt1_sd IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TRY.
        DATA(lv) = SWITCH i( 'X' WHEN 'A' THEN 1 ELSE THROW SHORTDUMP zcx_sd_test( text = 'sd_switch' ) ).
        out->write( lv ).
      CATCH cx_root.
        out->write( 'MUST_NOT_CATCH' ).
    ENDTRY.
  ENDMETHOD.
ENDCLASS.
"#,
        );
        assert_eq!(sd_res.console.plain_text(), "");
        let err = sd_res
            .runtime_error
            .expect("THROW SHORTDUMP must bypass CATCH cx_root");
        assert_eq!(err.exception_class, "ZCX_SD_TEST");
        assert_eq!(err.message, "sd_switch");
    }

    #[test]
    fn wt1_rich_find_and_replace_pcre_results_submatches_and_tables() {
        let code = r#"
CLASS zcl_wt1_regex DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_wt1_regex IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. FIND ALL OCCURRENCES OF PCRE ... RESULTS + SUBMATCHES + MATCH OFFSET/LENGTH/COUNT
    DATA(lv_str) = |Order ab-101 and XY-202 done|.
    FIND ALL OCCURRENCES OF PCRE '([A-Z]{2})-(\d{3})' IN lv_str
      IGNORING CASE
      RESULTS DATA(lt_res)
      SUBMATCHES DATA(lv_g1) DATA(lv_g2)
      MATCH OFFSET DATA(lv_off)
      MATCH LENGTH DATA(lv_len)
      MATCH COUNT DATA(lv_cnt).

    DATA(ls_r1) = lt_res[ 1 ].
    DATA(ls_r1_sm1) = ls_r1-submatches[ 1 ].
    DATA(ls_r1_sm2) = ls_r1-submatches[ 2 ].

    " 2. FIND FIRST OCCURRENCE OF PCRE ... IN TABLE ... RESULTS + SUBMATCHES + MATCH LINE
    DATA(lt_lines) = VALUE string_table(
      ( |no match here| )
      ( |host=server01 port=8080| )
      ( |port=9090| )
    ).
    FIND FIRST OCCURRENCE OF PCRE '(\w+)=(\d+)' IN TABLE lt_lines
      IGNORING CASE
      RESULTS DATA(ls_tmatch)
      SUBMATCHES DATA(lv_k) DATA(lv_v)
      MATCH LINE DATA(lv_ln)
      MATCH OFFSET DATA(lv_to)
      MATCH LENGTH DATA(lv_tl).

    " 3. REPLACE ALL OCCURRENCES OF PCRE ... WITH backreferences + REPLACEMENT COUNT/OFFSET/LENGTH
    DATA(lv_txt) = |item1 and ITEM22|.
    REPLACE ALL OCCURRENCES OF PCRE '([a-z]+)(\d+)' IN lv_txt
      WITH '$1#$2'
      IGNORING CASE
      REPLACEMENT COUNT DATA(lv_rc)
      REPLACEMENT OFFSET DATA(lv_ro)
      REPLACEMENT LENGTH DATA(lv_rl).

    " 4. REPLACE ALL OCCURRENCES OF PCRE ... IN TABLE
    DATA(lt_doc) = VALUE string_table(
      ( |Foo and foo| )
      ( |foobar stays, FOO changes| )
    ).
    REPLACE ALL OCCURRENCES OF PCRE '\bfoo\b' IN TABLE lt_doc
      WITH 'bar'
      IGNORING CASE
      REPLACEMENT COUNT DATA(lv_tc).

    out->write( |find={ lv_cnt }/{ lv_off }:{ lv_len }/{ lv_g1 }-{ lv_g2 } r1={ ls_r1-offset }:{ ls_r1-length }({ ls_r1_sm1-offset }:{ ls_r1_sm1-length },{ ls_r1_sm2-offset }:{ ls_r1_sm2-length })| ).
    out->write( |tfind={ lv_ln }/{ ls_tmatch-line }:{ lv_to }:{ lv_tl }/{ lv_k }={ lv_v }| ).
    out->write( |rep=[{ lv_txt }] { lv_rc }/{ lv_ro }:{ lv_rl }| ).
    out->write( |trep={ lv_tc }/[{ lt_doc[ 1 ] }];[{ lt_doc[ 2 ] }]| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_wt1_regex.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "find=2/17:6/XY-202 r1=6:6(6:2,9:3)\ntfind=2/2:14:9/port=8080\nrep=[item#1 and ITEM#22] 2/11:7\ntrep=3/[bar and bar];[foobar stays, bar changes]"
        );
    }

    #[test]
    fn wt1_dynamic_oo_and_exceptions_message_shortdump_before_unwind() {
        let code = r#"
CLASS zcx_wt1_msg DEFINITION PUBLIC INHERITING FROM cx_static_check CREATE PUBLIC.
ENDCLASS.
CLASS zcx_wt1_msg IMPLEMENTATION.
ENDCLASS.

CLASS zcx_wt1_res DEFINITION PUBLIC INHERITING FROM cx_static_check CREATE PUBLIC.
ENDCLASS.
CLASS zcx_wt1_res IMPLEMENTATION.
ENDCLASS.

CLASS zcl_wt1_worker DEFINITION PUBLIC CREATE PUBLIC.
  PUBLIC SECTION.
    DATA mv_val TYPE i.
    METHODS constructor IMPORTING iv_seed TYPE i DEFAULT 1.
    METHODS compute
      IMPORTING iv_add TYPE i
      EXPORTING ev_dbl TYPE i
      CHANGING  cv_acc TYPE i
      RETURNING VALUE(rv_res) TYPE i.
    METHODS run_resumable
      RETURNING VALUE(rv_trace) TYPE string
      RAISING RESUMABLE(zcx_wt1_res).
    CLASS-METHODS static_mul
      IMPORTING iv_a TYPE i iv_b TYPE i
      RETURNING VALUE(rv_p) TYPE i.
ENDCLASS.

CLASS zcl_wt1_worker IMPLEMENTATION.
  METHOD constructor.
    mv_val = iv_seed.
  ENDMETHOD.
  METHOD compute.
    mv_val += iv_add.
    ev_dbl = mv_val * 2.
    cv_acc += mv_val.
    rv_res = mv_val.
  ENDMETHOD.
  METHOD run_resumable.
    DATA(lv_step) = `before`.
    RAISE RESUMABLE EXCEPTION TYPE zcx_wt1_res EXPORTING text = 'soft_warn'.
    lv_step &&= `_after`.
    rv_trace = lv_step.
  ENDMETHOD.
  METHOD static_mul.
    rv_p = iv_a * iv_b.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_wt1_dynoo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_wt1_dynoo IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. Dynamic ASSIGN (lv_name) TO <fs> and ASSIGN lo->(lv_attr) TO <fs>
    DATA lv_target TYPE i VALUE 10.
    DATA(lv_vname) = 'LV_TARGET'.
    ASSIGN (lv_vname) TO FIELD-SYMBOL(<lv_dyn>).
    <lv_dyn> = 25.

    " 2. Dynamic CREATE OBJECT TYPE (lv_cls) EXPORTING ... & PARAMETER-TABLE
    DATA(lv_cls) = 'ZCL_WT1_WORKER'.
    DATA lo_obj TYPE REF TO object.
    CREATE OBJECT lo_obj TYPE (lv_cls) EXPORTING iv_seed = 7.

    " Also test CREATE OBJECT ... TYPE (lv_cls) PARAMETER-TABLE ...
    DATA(lv_seed2) = 50.
    DATA(lt_ctor_ptab) = VALUE abap_parmbind_tab(
      ( name = 'IV_SEED' kind = cl_abap_objectdescr=>exporting value = REF #( lv_seed2 ) )
    ).
    DATA lo_obj2 TYPE REF TO object.
    CREATE OBJECT lo_obj2 TYPE (lv_cls) PARAMETER-TABLE lt_ctor_ptab.
    ASSIGN lo_obj2->('MV_VAL') TO FIELD-SYMBOL(<lv_v2>).

    DATA(lv_aname) = 'MV_VAL'.
    ASSIGN lo_obj->(lv_aname) TO FIELD-SYMBOL(<lv_attr>).
    <lv_attr> += 3.

    " 3. Dynamic CALL METHOD lo->(lv_meth) PARAMETER-TABLE ...
    DATA(lv_add) = 5.
    DATA lv_dbl TYPE i.
    DATA lv_acc TYPE i VALUE 100.
    DATA lv_ret TYPE i.
    DATA(lt_ptab) = VALUE abap_parmbind_tab(
      ( name = 'IV_ADD' kind = cl_abap_objectdescr=>exporting value = REF #( lv_add ) )
      ( name = 'EV_DBL' kind = cl_abap_objectdescr=>importing value = REF #( lv_dbl ) )
      ( name = 'CV_ACC' kind = cl_abap_objectdescr=>changing  value = REF #( lv_acc ) )
      ( name = 'RV_RES' kind = cl_abap_objectdescr=>receiving value = REF #( lv_ret ) )
    ).
    DATA(lv_meth) = 'COMPUTE'.
    CALL METHOD lo_obj->(lv_meth) PARAMETER-TABLE lt_ptab.

    " 4. Dynamic static CALL METHOD (lv_cls)=>(lv_smeth) PARAMETER-TABLE ...
    DATA(lv_a) = 6.
    DATA(lv_b) = 7.
    DATA lv_prod TYPE i.
    DATA(lt_sptab) = VALUE abap_parmbind_tab(
      ( name = 'IV_A' kind = cl_abap_objectdescr=>exporting value = REF #( lv_a ) )
      ( name = 'IV_B' kind = cl_abap_objectdescr=>exporting value = REF #( lv_b ) )
      ( name = 'RV_P' kind = cl_abap_objectdescr=>receiving value = REF #( lv_prod ) )
    ).
    DATA(lv_smeth) = 'STATIC_MUL'.
    CALL METHOD (lv_cls)=>(lv_smeth) PARAMETER-TABLE lt_sptab.

    " 5. RAISE EXCEPTION ... MESSAGE ID/TYPE/NUMBER, MESSAGE e001(zmsg), and USING MESSAGE
    DATA lv_m1 TYPE string.
    TRY.
        RAISE EXCEPTION TYPE zcx_wt1_msg MESSAGE ID 'ZAPP' TYPE 'E' NUMBER '042' WITH 'ORDER' '99'.
      CATCH zcx_wt1_msg INTO DATA(lx_m1).
        lv_m1 = lx_m1->get_text( ).
    ENDTRY.

    DATA lv_m2 TYPE string.
    TRY.
        RAISE EXCEPTION TYPE zcx_wt1_msg MESSAGE e001(zmsg) WITH 'FOO' 'BAR'.
      CATCH zcx_wt1_msg INTO DATA(lx_m2).
        lv_m2 = lx_m2->get_text( ).
    ENDTRY.

    DATA lv_m3 TYPE string.
    sy-msgid = 'ZSYS'.
    sy-msgty = 'W'.
    sy-msgno = '123'.
    sy-msgv1 = 'WARN1'.
    sy-msgv2 = ''.
    TRY.
        RAISE EXCEPTION TYPE zcx_wt1_msg USING MESSAGE.
      CATCH zcx_wt1_msg INTO DATA(lx_m3).
        lv_m3 = lx_m3->get_text( ).
    ENDTRY.

    " 6. CATCH BEFORE UNWIND + RESUME (preserves raising method's stack frame & resumes right after RAISE!)
    DATA(lo_w) = NEW zcl_wt1_worker( ).
    DATA lv_res_caught TYPE string.
    DATA lv_trace TYPE string.
    TRY.
        lv_trace = lo_w->run_resumable( ).
      CATCH BEFORE UNWIND zcx_wt1_res INTO DATA(lx_r).
        lv_res_caught = |{ lx_r->get_text( ) }:{ lx_r->is_resumable }|.
        RESUME.
    ENDTRY.

    out->write( |dyn={ lv_target }/{ lv_ret }/{ lv_dbl }/{ lv_acc }/{ lv_prod }/{ <lv_v2> }| ).
    out->write( |msg={ lv_m1 };{ lv_m2 };{ lv_m3 }| ).
    out->write( |bu={ lv_res_caught }->{ lv_trace }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_wt1_dynoo.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "dyn=25/15/30/115/42/50\nmsg=E042(ZAPP): ORDER 99;E001(ZMSG): FOO BAR;W123(ZSYS): WARN1\nbu=soft_warn:X->before_after"
        );

        // 7. Verify `RAISE SHORTDUMP TYPE ...` bypasses `CATCH cx_root`!
        let (_, sd_res) = run_wt1_adt(
            "zcl_wt1_shortdump.clas.abap",
            r#"
CLASS zcx_wt1_fatal DEFINITION PUBLIC INHERITING FROM cx_no_check CREATE PUBLIC.
ENDCLASS.
CLASS zcx_wt1_fatal IMPLEMENTATION.
ENDCLASS.
CLASS zcl_wt1_shortdump DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_wt1_shortdump IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TRY.
        RAISE SHORTDUMP TYPE zcx_wt1_fatal EXPORTING text = 'unrecoverable_dump'.
      CATCH cx_root.
        out->write( 'SHOULD_NOT_RUN' ).
    ENDTRY.
  ENDMETHOD.
ENDCLASS.
"#,
        );
        assert_eq!(sd_res.console.plain_text(), "");
        let err = sd_res
            .runtime_error
            .expect("RAISE SHORTDUMP must bypass CATCH cx_root");
        assert_eq!(err.exception_class, "ZCX_WT1_FATAL");
        assert_eq!(err.message, "unrecoverable_dump");
    }

    #[test]
    fn s2_wt2_quick_fixes_compile_and_execute_end_to_end_in_vm() {
        let broken = concat!(
            "\" Grüß Gott 🚀\r\n",
            "CLASS lcl_base DEFINITION CREATE PUBLIC.\r\n",
            "  PUBLIC SECTION.\r\n",
            "    METHODS label RETURNING VALUE(rv_txt) TYPE string.\r\n",
            "ENDCLASS.\r\n",
            "CLASS lcl_base IMPLEMENTATION.\r\n",
            "  METHOD label.\r\n",
            "    rv_txt = 'base'.\r\n",
            "  ENDMETHOD.\r\n",
            "ENDCLASS.\r\n",
            "CLASS lcl_sub DEFINITION INHERITING FROM lcl_base CREATE PUBLIC.\r\n",
            "  PUBLIC SECTION.\r\n",
            "    METHODS label.\r\n",
            "ENDCLASS.\r\n",
            "CLASS lcl_sub IMPLEMENTATION.\r\n",
            "  METHOD label.\r\n",
            "    rv_txt = 'sub'.\r\n",
            "  ENDMETHOD.\r\n",
            "ENDCLASS.\r\n",
            "CLASS zcl_s2_wt2 DEFINITION PUBLIC FINAL CREATE PUBLIC.\r\n",
            "  PUBLIC SECTION.\r\n",
            "    INTERFACES if_oo_adt_classrun.\r\n",
            "ENDCLASS.\r\n",
            "CLASS zcl_s2_wt2 IMPLEMENTATION.\r\n",
            "  METHOD if_oo_adt_classrun~main.\r\n",
            "    RANGES lr_num FOR i.\r\n",
            "    lr_num = VALUE #( ( sign = 'I' option = 'EQ' low = 42 ) ).\r\n",
            "    FINAL(lv_val) = 10.\r\n",
            "    lv_val = 42.\r\n",
            "    DATA(lv_text) = |hello cloud world|.\r\n",
            "    SEARCH lv_text FOR 'cloud'.\r\n",
            "    DATA(lv_found) = sy-subrc.\r\n",
            "    DATA(lo_sub) = NEW lcl_sub( ).\r\n",
            "    DATA(lv_in) = COND string( WHEN lv_val IN lr_num THEN 'Y' ELSE 'N' ).\r\n",
            "    out->write( |{ lo_sub->label( ) }:{ lv_in }:{ lv_found }:{ lv_val }| ).\r\n",
            "  ENDMETHOD.\r\n",
            "ENDCLASS.\r\n",
        );

        let ws = abap_cloud_hir::lower_workspace(&[SourceFileInput {
            name: "zcl_s2_wt2.clas.abap".into(),
            content: broken.into(),
        }]);
        let codes: Vec<&str> = ws.diagnostics.iter().map(|d| d.code.as_str()).collect();
        assert!(codes.contains(&"CLOUD_OBSOLETE_RANGES"), "codes: {codes:?}");
        assert!(codes.contains(&"CLOUD_OBSOLETE_SEARCH"), "codes: {codes:?}");
        assert!(
            codes.contains(&"OO_MISSING_REDEFINITION"),
            "codes: {codes:?}"
        );
        assert!(codes.contains(&"SEMANTIC_FINAL_WRITE"), "codes: {codes:?}");

        let (fixed, applied) = abap_cloud_hir::apply_quick_fixes(broken, &ws.diagnostics, &[]);
        assert_eq!(applied.len(), 4, "applied: {applied:?}");

        let (_, res) = run_wt1_adt("zcl_s2_wt2.clas.abap", &fixed);
        assert!(
            res.runtime_error.is_none(),
            "fixed code hit runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(res.console.plain_text(), "sub:Y:0:42");
    }

    // ─── Swarm 2 / WT4: DCL on SELECT, SQL Cursors, DML Polish, Inline HIERARCHY, STRING_AGG & Builtins ──

    #[test]
    fn s2_wt4_01_dcl_row_auth_on_select_and_with_privileged_access() {
        let tbl = r#"
@EndUserText.label : 'DCL Test Docs'
define table zdoc_s2 {
  key client   : abap.clnt not null;
  key doc_id   : abap.char(4) not null;
  owner_user   : abap.char(12);
  status       : abap.char(1);
  region       : abap.char(4);
}
"#;
        let cds_base = r#"
@AccessControl.authorizationCheck: #CHECK
@EndUserText.label: 'Base Docs View'
define view entity ZI_S2_DOC
  as select from zdoc_s2
{
  key doc_id     as DocId,
      owner_user as OwnerUser,
      status     as Status,
      region     as Region
}
"#;
        let cds_child = r#"
@AccessControl.authorizationCheck: #CHECK
@EndUserText.label: 'Projected Docs View'
define view entity ZC_S2_DOC
  as select from ZI_S2_DOC
{
  key DocId,
      OwnerUser,
      Status,
      Region
}
"#;
        let cds_open = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Unrestricted Docs View'
define view entity ZI_S2_DOC_OPEN
  as select from zdoc_s2
{
  key doc_id     as DocId,
      owner_user as OwnerUser,
      status     as Status
}
"#;
        // DCL on ZI_S2_DOC: owner = aspect user OR (status = 'P' AND NOT status = 'X')
        let dcl_base = r#"
@MappingRole: true
define role ZR_S2_DOC {
  grant select on ZI_S2_DOC
    where OwnerUser = aspect user or ( Status = 'P' and not ( Region = 'SEC' ) );
}
"#;
        // DCL on ZC_S2_DOC: inherits ZI_S2_DOC AND requires Region = 'EMEA'
        let dcl_child = r#"
@MappingRole: true
define role ZR_S2_DOC_CHILD {
  grant select on ZC_S2_DOC
    where inheriting conditions from entity ZI_S2_DOC and Region = 'EMEA';
}
"#;
        // DCL targeting ZI_S2_DOC_OPEN (which has #NOT_REQUIRED -> must be skipped!)
        let dcl_open = r#"
@MappingRole: true
define role ZR_S2_DOC_OPEN {
  grant select on ZI_S2_DOC_OPEN
    where Status = 'NEVER';
}
"#;
        let runner = r#"
CLASS zcl_s2_dcl_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_s2_dcl_demo IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lt_seed TYPE STANDARD TABLE OF zdoc_s2 WITH EMPTY KEY.
    lt_seed = VALUE #(
      ( doc_id = 'D1' owner_user = 'ALICE' status = 'D' region = 'EMEA' )
      ( doc_id = 'D2' owner_user = 'BOB'   status = 'D' region = 'EMEA' )
      ( doc_id = 'D3' owner_user = 'BOB'   status = 'P' region = 'EMEA' )
      ( doc_id = 'D4' owner_user = 'BOB'   status = 'P' region = 'SEC'  )
      ( doc_id = 'D5' owner_user = 'ALICE' status = 'P' region = 'AMER' )
    ).
    INSERT zdoc_s2 FROM TABLE @lt_seed.

    " 1. DCL-filtered SELECT on ZI_S2_DOC
    SELECT DocId FROM zi_s2_doc ORDER BY DocId INTO TABLE @FINAL(lt_base).
    " 2. Privileged SELECT (clause right after FROM)
    SELECT DocId FROM zi_s2_doc WITH PRIVILEGED ACCESS ORDER BY DocId INTO TABLE @FINAL(lt_priv1).
    " 3. Privileged SELECT (clause at tail after INTO)
    SELECT DocId FROM zi_s2_doc ORDER BY DocId INTO TABLE @FINAL(lt_priv2) WITH PRIVILEGED ACCESS.
    " 4. Inherited DCL SELECT on ZC_S2_DOC + privileged bypass
    SELECT DocId FROM zc_s2_doc ORDER BY DocId INTO TABLE @FINAL(lt_child).
    SELECT DocId FROM zc_s2_doc WITH PRIVILEGED ACCESS ORDER BY DocId INTO TABLE @FINAL(lt_child_priv).
    " 5. #NOT_REQUIRED view ignores DCL role
    SELECT DocId FROM zi_s2_doc_open ORDER BY DocId INTO TABLE @FINAL(lt_open).

    DATA(lv_base) = REDUCE string( INIT s = `` FOR r IN lt_base NEXT s = COND #( WHEN s IS INITIAL THEN r-docid ELSE |{ s },{ r-docid }| ) ).
    DATA(lv_child) = REDUCE string( INIT s = `` FOR r IN lt_child NEXT s = COND #( WHEN s IS INITIAL THEN r-docid ELSE |{ s },{ r-docid }| ) ).
    out->write( |user={ sy-uname } base={ lv_base } priv={ lines( lt_priv1 ) }/{ lines( lt_priv2 ) } child={ lv_child } cpriv={ lines( lt_child_priv ) } open={ lines( lt_open ) }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let files = vec![
            SourceFileInput {
                name: "zdoc_s2.tabl.astabl".into(),
                content: tbl.into(),
            },
            SourceFileInput {
                name: "zi_s2_doc.ddls.asddls".into(),
                content: cds_base.into(),
            },
            SourceFileInput {
                name: "zc_s2_doc.ddls.asddls".into(),
                content: cds_child.into(),
            },
            SourceFileInput {
                name: "zi_s2_doc_open.ddls.asddls".into(),
                content: cds_open.into(),
            },
            SourceFileInput {
                name: "zr_s2_doc.dcls.asdcls".into(),
                content: dcl_base.into(),
            },
            SourceFileInput {
                name: "zr_s2_doc_child.dcls.asdcls".into(),
                content: dcl_child.into(),
            },
            SourceFileInput {
                name: "zr_s2_doc_open.dcls.asdcls".into(),
                content: dcl_open.into(),
            },
            SourceFileInput {
                name: "zcl_s2_dcl_demo.clas.abap".into(),
                content: runner.into(),
            },
        ];

        let ws = lower_workspace(&files);
        assert!(
            !ws.has_errors(),
            "DCL workspace errors: {:?}",
            ws.diagnostics
        );
        let prog = compile_workspace(&ws);

        // Run as ALICE: sees D1 (own), D3 (published & non-SEC), D5 (own); child (EMEA) sees D1, D3
        let ctx_alice = RuntimeContext {
            uname: Some("ALICE".into()),
            ..RuntimeContext::default()
        };
        let mut vm_a = Vm::with_context(&prog, VmConfig::default(), &ctx_alice);
        let res_a = vm_a.execute(false);
        assert!(res_a.runtime_error.is_none(), "{:?}", res_a.runtime_error);
        assert_eq!(
            res_a.console.plain_text(),
            "user=ALICE base=D1,D3,D5 priv=5/5 child=D1,D3 cpriv=5 open=5"
        );

        // Run as BOB: sees D2 (own), D3 (own/pub), D4 (own), D5 (pub & non-SEC); child (EMEA) sees D2, D3
        let ctx_bob = RuntimeContext {
            uname: Some("BOB".into()),
            ..RuntimeContext::default()
        };
        let mut vm_b = Vm::with_context(&prog, VmConfig::default(), &ctx_bob);
        let res_b = vm_b.execute(false);
        assert!(res_b.runtime_error.is_none(), "{:?}", res_b.runtime_error);
        assert_eq!(
            res_b.console.plain_text(),
            "user=BOB base=D2,D3,D4,D5 priv=5/5 child=D2,D3 cpriv=5 open=5"
        );
    }

    #[test]
    fn s2_wt4_02_open_fetch_close_cursor_work_area_and_package_size() {
        let code = r#"
CLASS zcl_s2_cursor_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_s2_cursor_demo IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. Work-area cursor with explicit `TYPE cursor` + `WITH HOLD`
    DATA lv_cur TYPE cursor.
    OPEN CURSOR WITH HOLD @lv_cur FOR
      SELECT carrier_id, name
        FROM /dmo/carrier
        WHERE carrier_id IN ( 'AA', 'LH', 'SQ' )
        ORDER BY carrier_id ASCENDING.
    FINAL(lv_open_rc) = sy-subrc.
    FINAL(lv_open_handle) = lv_cur.

    DATA lv_wa_trace TYPE string.
    DO.
      FETCH NEXT CURSOR @lv_cur INTO @DATA(ls_c).
      IF sy-subrc <> 0.
        lv_wa_trace = |{ lv_wa_trace }EOF:{ sy-subrc }/{ sy-dbcnt }|.
        EXIT.
      ENDIF.
      lv_wa_trace = |{ lv_wa_trace }{ ls_c-carrier_id }:{ sy-dbcnt };|.
    ENDDO.
    CLOSE CURSOR @lv_cur.
    FINAL(lv_after_close) = lv_cur.

    " 2. Inline cursor declaration + PACKAGE SIZE batching
    OPEN CURSOR @DATA(lv_c2) FOR
      SELECT carrier_id
        FROM /dmo/carrier
        WHERE carrier_id IN ( 'AA', 'BA', 'JL', 'LH', 'SQ' )
        ORDER BY carrier_id ASCENDING.

    DATA lv_pkg_trace TYPE string.
    DATA lv_psize TYPE i VALUE 2.
    DO.
      FETCH NEXT CURSOR @lv_c2 INTO TABLE @DATA(lt_batch) PACKAGE SIZE @lv_psize.
      IF sy-subrc <> 0.
        lv_pkg_trace = |{ lv_pkg_trace }EOF:{ sy-subrc }/{ sy-dbcnt }/{ lines( lt_batch ) }|.
        EXIT.
      ENDIF.
      lv_pkg_trace = |{ lv_pkg_trace }{ lines( lt_batch ) }({ sy-dbcnt });|.
    ENDDO.
    CLOSE CURSOR @lv_c2.

    " 3. Scalar list target on FETCH NEXT CURSOR
    OPEN CURSOR @DATA(lv_c3) FOR
      SELECT carrier_id, currency_code
        FROM /dmo/carrier
        WHERE carrier_id = 'LH'.
    FETCH NEXT CURSOR @lv_c3 INTO (@DATA(lv_cid), @DATA(lv_curr)).
    FINAL(lv_sc_rc) = sy-subrc.
    CLOSE CURSOR @lv_c3.

    out->write( |open={ lv_open_rc }/{ COND i( WHEN lv_open_handle >= 1 THEN 1 ELSE 0 ) }/{ lv_after_close }| ).
    out->write( |wa={ lv_wa_trace }| ).
    out->write( |pkg={ lv_pkg_trace }/c2={ lv_c2 }| ).
    out->write( |sc={ lv_sc_rc }/{ lv_cid }/{ lv_curr }/c3={ lv_c3 }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s2_cursor_demo.clas.abap", code);
        assert!(res.runtime_error.is_none(), "{:?}", res.runtime_error);
        assert_eq!(
            res.console.plain_text(),
            "open=0/1/0\nwa=AA:1;LH:2;SQ:3;EOF:4/3\npkg=2(2);2(4);1(5);EOF:4/5/0/c2=0\nsc=0/LH/EUR/c3=0"
        );
    }

    #[test]
    fn s2_wt4_03_update_set_compound_plus_minus_and_insert_accepting_duplicate_keys() {
        let code = r#"
CLASS zcl_s2_dml_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_s2_dml_demo IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. UPDATE SET col += expr, col -= expr
    SELECT SINGLE price, seats_occupied
      FROM /dmo/flight
      WHERE carrier_id = 'LH' AND connection_id = '0400'
      INTO (@FINAL(lv_p0), @FINAL(lv_s0)).

    DATA lv_bump TYPE i VALUE 25.
    UPDATE /dmo/flight
      SET price += @lv_bump + 75,
          seats_occupied -= 3
      WHERE carrier_id = 'LH' AND connection_id = '0400'.
    FINAL(lv_upd_rc) = sy-subrc.
    FINAL(lv_upd_cnt) = sy-dbcnt.

    SELECT SINGLE price, seats_occupied
      FROM /dmo/flight
      WHERE carrier_id = 'LH' AND connection_id = '0400'
      INTO (@FINAL(lv_p1), @FINAL(lv_s1)).

    " 2. INSERT dbtab FROM TABLE @lt ACCEPTING DUPLICATE KEYS (mixed dup + new)
    DATA lt_mix TYPE STANDARD TABLE OF /dmo/carrier WITH EMPTY KEY.
    lt_mix = VALUE #(
      ( carrier_id = 'LH' name = 'DupLufthansa' currency_code = 'USD' )
      ( carrier_id = 'Z1' name = 'Zeta One'     currency_code = 'EUR' )
      ( carrier_id = 'AA' name = 'DupAmerican'  currency_code = 'EUR' )
      ( carrier_id = 'Z2' name = 'Zeta Two'     currency_code = 'CHF' )
    ).
    INSERT /dmo/carrier FROM TABLE @lt_mix ACCEPTING DUPLICATE KEYS.
    FINAL(lv_ins1_rc) = sy-subrc.
    FINAL(lv_ins1_cnt) = sy-dbcnt.

    " Verify LH was untouched and Z1/Z2 were inserted
    SELECT SINGLE name FROM /dmo/carrier WHERE carrier_id = 'LH' INTO @FINAL(lv_lh).
    SELECT SINGLE name FROM /dmo/carrier WHERE carrier_id = 'Z1' INTO @FINAL(lv_z1).
    SELECT SINGLE name FROM /dmo/carrier WHERE carrier_id = 'Z2' INTO @FINAL(lv_z2).

    " 3. INSERT ... ACCEPTING DUPLICATE KEYS with zero duplicates -> sy-subrc = 0
    DATA lt_fresh TYPE STANDARD TABLE OF /dmo/carrier WITH EMPTY KEY.
    lt_fresh = VALUE #(
      ( carrier_id = 'Z3' name = 'Zeta Three' currency_code = 'USD' )
    ).
    INSERT /dmo/carrier FROM TABLE @lt_fresh ACCEPTING DUPLICATE KEYS.
    FINAL(lv_ins2_rc) = sy-subrc.
    FINAL(lv_ins2_cnt) = sy-dbcnt.

    out->write( |upd={ lv_upd_rc }/{ COND i( WHEN lv_upd_cnt >= 1 THEN 1 ELSE 0 ) }/dp={ lv_p1 - lv_p0 }/ds={ lv_s1 - lv_s0 }| ).
    out->write( |ins1={ lv_ins1_rc }/{ lv_ins1_cnt }/{ lv_lh }/{ lv_z1 }/{ lv_z2 }| ).
    out->write( |ins2={ lv_ins2_rc }/{ lv_ins2_cnt }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s2_dml_demo.clas.abap", code);
        assert!(res.runtime_error.is_none(), "{:?}", res.runtime_error);
        assert_eq!(
            res.console.plain_text(),
            "upd=0/1/dp=100.00/ds=-3\nins1=4/2/Lufthansa/Zeta One/Zeta Two\nins2=0/1"
        );
    }

    #[test]
    fn s2_wt4_04_inline_from_hierarchy_traversal_and_node_attributes() {
        let ws = lower_workspace(&[
            SourceFileInput {
                name: "zemp_s2_hier.tabl.astabl".into(),
                content: r#"
@EndUserText.label : 'Employee Org Inline Hierarchy'
define table zemp_s2_hier {
  key client   : abap.clnt not null;
  key emp_id   : abap.char(4) not null;
  mgr_id       : abap.char(4);
  emp_name     : abap.char(20);
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zi_s2_emp.ddls.asddls".into(),
                content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Employee Source View'
define view entity ZI_S2_EMP
  as select from zemp_s2_hier
  association [0..1] to ZI_S2_EMP as _Manager
    on $projection.ManagerId = _Manager.EmpId
{
  key emp_id   as EmpId,
      mgr_id   as ManagerId,
      emp_name as EmpName,
      _Manager
}
"#
                .into(),
            },
            SourceFileInput {
                name: "zcl_s2_inline_hier.clas.abap".into(),
                content: r#"
CLASS zcl_s2_inline_hier DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_s2_inline_hier IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lt_seed TYPE STANDARD TABLE OF zemp_s2_hier WITH EMPTY KEY.
    lt_seed = VALUE #(
      ( emp_id = 'E1' mgr_id = ''   emp_name = 'CEO' )
      ( emp_id = 'E2' mgr_id = 'E1' emp_name = 'VP_A' )
      ( emp_id = 'E3' mgr_id = 'E1' emp_name = 'VP_B' )
      ( emp_id = 'E4' mgr_id = 'E2' emp_name = 'DEV_1' )
      ( emp_id = 'E9' mgr_id = 'XX' emp_name = 'ORPHAN' )
    ).
    INSERT zemp_s2_hier FROM TABLE @lt_seed.

    SELECT h~EmpId,
           h~EmpName,
           h~hierarchy_rank,
           h~hierarchy_level,
           h~hierarchy_parent_rank,
           h~hierarchy_tree_size,
           h~hierarchy_is_orphan
      FROM HIERARCHY(
        SOURCE zi_s2_emp
        CHILD TO PARENT ASSOCIATION _Manager
        START WHERE ManagerId IS INITIAL
        SIBLINGS ORDER BY EmpId ASCENDING
        ORPHANS ROOT
      ) AS h
      INTO TABLE @FINAL(lt_all).

    SELECT EmpId, hierarchy_level
      FROM HIERARCHY(
        SOURCE zi_s2_emp
        CHILD TO PARENT ASSOCIATION \_Manager
        START WHERE ManagerId IS INITIAL
        SIBLINGS ORDER BY EmpId ASCENDING
      )
      WHERE hierarchy_level <= 2
      INTO TABLE @FINAL(lt_top).

    DATA(lv_all) = ||.
    LOOP AT lt_all INTO FINAL(ls_r).
      IF lv_all IS NOT INITIAL.
        lv_all = lv_all && `;`.
      ENDIF.
      lv_all = lv_all && |{ ls_r-empid }({ ls_r-empname }):r{ ls_r-hierarchy_rank }/l{ ls_r-hierarchy_level }/p{ ls_r-hierarchy_parent_rank }/s{ ls_r-hierarchy_tree_size }/o{ ls_r-hierarchy_is_orphan }|.
    ENDLOOP.

    DATA(lv_top) = REDUCE string( INIT s = `` FOR r IN lt_top NEXT s = COND #( WHEN s IS INITIAL THEN r-empid ELSE |{ s },{ r-empid }| ) ).
    out->write( lv_all ).
    out->write( |top={ lv_top }| ).
  ENDMETHOD.
ENDCLASS.
"#
                .into(),
            },
        ]);
        assert!(!ws.has_errors(), "{:?}", ws.diagnostics);
        let prog = compile_workspace(&ws);
        let mut vm = Vm::new(&prog, VmConfig::default());
        let exec = vm.execute(false);
        assert!(exec.runtime_error.is_none(), "{:?}", exec.runtime_error);
        assert_eq!(
            exec.console.plain_text(),
            "E1(CEO):r1/l1/p0/s4/o0;E2(VP_A):r2/l2/p1/s2/o0;E4(DEV_1):r3/l3/p2/s1/o0;E3(VP_B):r4/l2/p1/s1/o0;E9(ORPHAN):r5/l1/p0/s1/o1\ntop=E1,E2,E3"
        );
    }

    #[test]
    fn s2_wt4_05_string_agg_and_timestamp_utclong_uuid_hex_sql_builtins() {
        let code = r#"
CLASS zcl_s2_builtins_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_s2_builtins_demo IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. STRING_AGG with ORDER BY ASCENDING and DESCENDING + GROUP BY
    SELECT airport_from_id,
           STRING_AGG( carrier_id, ',' ORDER BY carrier_id ASCENDING ) AS asc_list,
           STRING_AGG( carrier_id, `-` ORDER BY carrier_id DESCENDING ) AS desc_list
      FROM /dmo/connection
      WHERE airport_from_id IN ( 'FRA', 'JFK' )
      GROUP BY airport_from_id
      ORDER BY airport_from_id ASCENDING
      INTO TABLE @FINAL(lt_agg).

    DATA(lv_agg) = ||.
    LOOP AT lt_agg INTO FINAL(ls_a).
      IF lv_agg IS NOT INITIAL.
        lv_agg = lv_agg && `;`.
      ENDIF.
      lv_agg = lv_agg && |{ ls_a-airport_from_id }:{ ls_a-asc_list }/{ ls_a-desc_list }|.
    ENDLOOP.

    " 2. TSTMP_IS_VALID, TSTMP_SECONDS_BETWEEN (positional & named), TSTMP_ADD_SECONDS (positional & named)
    SELECT SINGLE
           TSTMP_IS_VALID( '20260615143000' ) AS v_ok,
           TSTMP_IS_VALID( '20260230120000' ) AS v_bad_date,
           TSTMP_IS_VALID( '20260615250000' ) AS v_bad_time,
           TSTMP_SECONDS_BETWEEN( '20260615100000', '20260615100130' ) AS sec_pos,
           TSTMP_SECONDS_BETWEEN( tstmp1 => '20260615100000', tstmp2 => '20260615110000' ) AS sec_named,
           TSTMP_ADD_SECONDS( '20260615235930', 90 ) AS add_pos,
           TSTMP_ADD_SECONDS( tstmp => '20260615100000', seconds => -60 ) AS add_named
      FROM /dmo/carrier
      WHERE carrier_id = 'LH'
      INTO @FINAL(ls_ts).

    " 3. UTCLONG_ADD & UTCLONG_DIFF (both named and positional)
    SELECT SINGLE
           UTCLONG_ADD( val => '2026-06-15T10:00:00.0000000', days => 1, hours => 2, minutes => 30, seconds => 15 ) AS u_add_n,
           UTCLONG_ADD( '2026-06-15T10:00:00.0000000', 0, 1, 0, 0 ) AS u_add_p,
           UTCLONG_DIFF( high => '2026-06-15T12:30:15.0000000', low => '2026-06-15T10:00:00.0000000' ) AS u_diff_n,
           UTCLONG_DIFF( '2026-06-15T10:01:00.0000000', '2026-06-15T10:00:00.0000000' ) AS u_diff_p
      FROM /dmo/carrier
      WHERE carrier_id = 'LH'
      INTO @FINAL(ls_u).

    " 4. UUID(), HEXTOBIN(), BINTOHEX()
    SELECT SINGLE
           UUID( ) AS u1,
           UUID( ) AS u2,
           HEXTOBIN( '48656C6C6F' ) AS bin_hello,
           BINTOHEX( HEXTOBIN( '48656c6c6f' ) ) AS hex_rt,
           BINTOHEX( UUID( ) ) AS uuid_hex
      FROM /dmo/carrier
      WHERE carrier_id = 'LH'
      INTO @FINAL(ls_bin).

    FINAL(lv_u_distinct) = COND i( WHEN ls_bin-u1 <> ls_bin-u2 THEN 1 ELSE 0 ).
    out->write( |agg={ lv_agg }| ).
    out->write( |ts={ ls_ts-v_ok }/{ ls_ts-v_bad_date }/{ ls_ts-v_bad_time }/{ ls_ts-sec_pos }/{ ls_ts-sec_named }/{ ls_ts-add_pos }/{ ls_ts-add_named }| ).
    out->write( |utc={ ls_u-u_add_n }/{ ls_u-u_add_p }/{ ls_u-u_diff_n }/{ ls_u-u_diff_p }| ).
    out->write( |bin={ xstrlen( ls_bin-u1 ) }/{ lv_u_distinct }/{ xstrlen( ls_bin-bin_hello ) }/{ ls_bin-hex_rt }/{ strlen( ls_bin-uuid_hex ) }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_wt1_adt("zcl_s2_builtins_demo.clas.abap", code);
        assert!(res.runtime_error.is_none(), "{:?}", res.runtime_error);
        assert_eq!(
            res.console.plain_text(),
            concat!(
                "agg=FRA:JL,LH,SQ/SQ-LH-JL;JFK:AA,LH/LH-AA\n",
                "ts=1/0/0/90/3600/20260616000100/20260615095900\n",
                "utc=2026-06-16T12:30:15.0000000/2026-06-15T11:00:00.0000000/9015/60\n",
                "bin=16/1/5/48656C6C6F/32"
            )
        );

        // 5. Verify multi-dialect SQL compilation of STRING_AGG, UUID, HEXTOBIN, BINTOHEX!
        let main_stmts = &ws.classes[0].methods[0].body;
        let agg_plan = match &main_stmts[0].kind {
            abap_cloud_hir::HirStmtKind::Select(s) => &s.query,
            other => panic!("expected Select, got {other:?}"),
        };
        let empty = std::collections::HashMap::new();
        let hana_sql = compile_query_plan_to_sql(agg_plan, SqlDialect::Hana, &empty).unwrap();
        let pg_sql = compile_query_plan_to_sql(agg_plan, SqlDialect::Postgres, &empty).unwrap();
        let sqlite_sql = compile_query_plan_to_sql(agg_plan, SqlDialect::Sqlite, &empty).unwrap();
        assert!(
            hana_sql.sql.contains("STRING_AGG("),
            "HANA SQL: {}",
            hana_sql.sql
        );
        assert!(
            pg_sql.sql.contains("STRING_AGG("),
            "Postgres SQL: {}",
            pg_sql.sql
        );
        assert!(
            sqlite_sql.sql.contains("GROUP_CONCAT("),
            "SQLite SQL: {}",
            sqlite_sql.sql
        );

        // Also check UUID / HEXTOBIN / BINTOHEX SQL compilation across dialects
        let bin_plan = main_stmts
            .iter()
            .filter_map(|st| match &st.kind {
                abap_cloud_hir::HirStmtKind::Select(s) => Some(&s.query),
                _ => None,
            })
            .next_back()
            .expect("expected bin Select");
        let hana_bin = compile_query_plan_to_sql(bin_plan, SqlDialect::Hana, &empty).unwrap();
        let pg_bin = compile_query_plan_to_sql(bin_plan, SqlDialect::Postgres, &empty).unwrap();
        let sqlite_bin = compile_query_plan_to_sql(bin_plan, SqlDialect::Sqlite, &empty).unwrap();
        assert!(
            hana_bin.sql.contains("SYSUUID")
                && hana_bin.sql.contains("HEXTOBIN(")
                && hana_bin.sql.contains("BINTOHEX("),
            "HANA bin SQL: {}",
            hana_bin.sql
        );
        assert!(
            pg_bin.sql.contains("GEN_RANDOM_UUID()")
                && pg_bin.sql.contains("DECODE(")
                && pg_bin.sql.contains("UPPER(ENCODE("),
            "Postgres bin SQL: {}",
            pg_bin.sql
        );
        assert!(
            sqlite_bin.sql.contains("RANDOMBLOB(16)")
                && sqlite_bin.sql.contains("UNHEX(")
                && sqlite_bin.sql.contains("HEX("),
            "SQLite bin SQL: {}",
            sqlite_bin.sql
        );
    }

    #[test]
    fn s2_wt3_aunit_assertions_not_bound_float_tol_cp_np_table_that() {
        let code = r#"
CLASS lcl_dummy DEFINITION.
ENDCLASS.
CLASS lcl_dummy IMPLEMENTATION.
ENDCLASS.

CLASS lcl_positive_constraint DEFINITION.
  PUBLIC SECTION.
    INTERFACES if_constraint.
    METHODS if_constraint~is_valid
      IMPORTING data_object TYPE any
      RETURNING VALUE(result) TYPE abap_bool.
    METHODS if_constraint~get_description
      RETURNING VALUE(result) TYPE string.
ENDCLASS.

CLASS lcl_positive_constraint IMPLEMENTATION.
  METHOD if_constraint~is_valid.
    DATA lv_n TYPE i.
    lv_n = data_object.
    result = xsdbool( lv_n > 0 ).
  ENDMETHOD.

  METHOD if_constraint~get_description.
    result = 'value must be positive'.
  ENDMETHOD.
ENDCLASS.

CLASS ltcl_assert_suite DEFINITION FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.
  PRIVATE SECTION.
    METHODS test_all_passing FOR TESTING.
    METHODS test_not_bound_fails_obj FOR TESTING.
    METHODS test_not_bound_fails_dref FOR TESTING.
    METHODS test_float_fails FOR TESTING.
    METHODS test_tol_fails FOR TESTING.
    METHODS test_cp_fails FOR TESTING.
    METHODS test_np_fails FOR TESTING.
    METHODS test_table_contains_fails FOR TESTING.
    METHODS test_that_fails FOR TESTING.
ENDCLASS.

CLASS ltcl_assert_suite IMPLEMENTATION.
  METHOD test_all_passing.
    " 1. ASSERT_NOT_BOUND on unbound ObjRef and unbound DataRef
    DATA lo_empty TYPE REF TO lcl_dummy.
    DATA lr_empty TYPE REF TO i.
    cl_abap_unit_assert=>assert_not_bound( act = lo_empty ).
    cl_abap_unit_assert=>assert_not_bound( act = lr_empty ).

    " 2. ASSERT_EQUALS_FLOAT (default rtol=1e-12 & custom rtol)
    DATA lv_f1 TYPE f VALUE '1.0'.
    DATA lv_f2 TYPE f VALUE '1.0000000000001'.
    cl_abap_unit_assert=>assert_equals_float( act = lv_f2 exp = lv_f1 ).
    cl_abap_unit_assert=>assert_equals_float( act = '100.5' exp = '100.0' rtol = '0.01' ).

    " 3. ASSERT_EQUALS with optional TOL
    cl_abap_unit_assert=>assert_equals( act = '10.05' exp = '10.00' tol = '0.1' ).

    " 4. ASSERT_CHAR_CP & ASSERT_CHAR_NP
    cl_abap_unit_assert=>assert_char_cp( act = 'Hello ABAP Cloud' exp = '*ABAP*' ).
    cl_abap_unit_assert=>assert_char_cp( act = 'A7Z' exp = 'A+Z' ).
    cl_abap_unit_assert=>assert_char_np( act = 'Hello ABAP Cloud' exp = '*COBOL*' ).

    " 5. ASSERT_TABLE_CONTAINS (structured and scalar tables)
    TYPES: BEGIN OF ty_item,
             id   TYPE string,
             qty  TYPE i,
           END OF ty_item,
           tt_items TYPE STANDARD TABLE OF ty_item WITH EMPTY KEY.
    DATA(lt_items) = VALUE tt_items(
      ( id = 'A' qty = 3 )
      ( id = 'B' qty = 7 ) ).
    cl_abap_unit_assert=>assert_table_contains(
      line  = VALUE ty_item( id = 'B' qty = 7 )
      table = lt_items ).

    TYPES tt_str TYPE STANDARD TABLE OF string WITH EMPTY KEY.
    DATA(lt_names) = VALUE tt_str( ( `alpha` ) ( `beta` ) ).
    cl_abap_unit_assert=>assert_table_contains( line = `beta` table = lt_names ).

    " 6. ASSERT_THAT with IF_CONSTRAINT object
    DATA(lo_pos) = NEW lcl_positive_constraint( ).
    cl_abap_unit_assert=>assert_that( act = 42 exp = lo_pos ).
  ENDMETHOD.

  METHOD test_not_bound_fails_obj.
    DATA(lo_obj) = NEW lcl_dummy( ).
    cl_abap_unit_assert=>assert_not_bound( act = lo_obj msg = 'obj should be unbound' ).
  ENDMETHOD.

  METHOD test_not_bound_fails_dref.
    DATA lv_x TYPE i VALUE 5.
    DATA(lr_x) = REF #( lv_x ).
    cl_abap_unit_assert=>assert_not_bound( act = lr_x msg = 'dref should be unbound' ).
  ENDMETHOD.

  METHOD test_float_fails.
    cl_abap_unit_assert=>assert_equals_float( act = '1.01' exp = '1.00' ).
  ENDMETHOD.

  METHOD test_tol_fails.
    cl_abap_unit_assert=>assert_equals( act = '10.50' exp = '10.00' tol = '0.1' ).
  ENDMETHOD.

  METHOD test_cp_fails.
    cl_abap_unit_assert=>assert_char_cp( act = 'Hello' exp = '*WORLD*' ).
  ENDMETHOD.

  METHOD test_np_fails.
    cl_abap_unit_assert=>assert_char_np( act = 'Hello World' exp = '*WORLD*' ).
  ENDMETHOD.

  METHOD test_table_contains_fails.
    TYPES tt_i TYPE STANDARD TABLE OF i WITH EMPTY KEY.
    DATA(lt_nums) = VALUE tt_i( ( 1 ) ( 2 ) ( 3 ) ).
    cl_abap_unit_assert=>assert_table_contains( line = 99 table = lt_nums ).
  ENDMETHOD.

  METHOD test_that_fails.
    DATA(lo_pos) = NEW lcl_positive_constraint( ).
    cl_abap_unit_assert=>assert_that( act = -5 exp = lo_pos ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_sources(
            &[SourceFileInput {
                name: "zcl_s2_assert.clas.abap".into(),
                content: code.into(),
            }],
            VmConfig::default(),
            true,
        );
        assert!(
            !ws.has_errors(),
            "unexpected diagnostics: {:?}",
            ws.diagnostics
        );
        let exec = res.unwrap();
        assert!(exec.runtime_error.is_none());
        assert_eq!(exec.unit_tests.len(), 9);

        let by_name = |name: &str| {
            exec.unit_tests
                .iter()
                .find(|t| t.method_name == name)
                .unwrap_or_else(|| panic!("missing test {name}"))
        };
        assert!(
            by_name("TEST_ALL_PASSING").passed,
            "passing test failed: {:?}",
            by_name("TEST_ALL_PASSING")
        );
        assert!(!by_name("TEST_ALL_PASSING").skipped);
        assert!(!by_name("TEST_NOT_BOUND_FAILS_OBJ").passed);
        assert_eq!(
            by_name("TEST_NOT_BOUND_FAILS_OBJ")
                .failure_message
                .as_deref(),
            Some("obj should be unbound")
        );
        assert!(!by_name("TEST_NOT_BOUND_FAILS_DREF").passed);
        assert!(!by_name("TEST_FLOAT_FAILS").passed);
        assert!(!by_name("TEST_TOL_FAILS").passed);
        assert!(!by_name("TEST_CP_FAILS").passed);
        assert!(!by_name("TEST_NP_FAILS").passed);
        assert!(!by_name("TEST_TABLE_CONTAINS_FAILS").passed);
        assert!(!by_name("TEST_THAT_FAILS").passed);
        assert!(
            by_name("TEST_THAT_FAILS")
                .failure_message
                .as_deref()
                .unwrap_or("")
                .contains("value must be positive"),
            "expected constraint description in failure message: {:?}",
            by_name("TEST_THAT_FAILS").failure_message
        );
    }

    #[test]
    fn s2_wt3_aunit_skip_and_quit_modes() {
        let code = r#"
CLASS lcl_log DEFINITION.
  PUBLIC SECTION.
    CLASS-DATA gv_trace TYPE string.
ENDCLASS.
CLASS lcl_log IMPLEMENTATION.
ENDCLASS.

CLASS ltcl_quit_and_skip DEFINITION FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.
  PRIVATE SECTION.
    METHODS test_skip FOR TESTING.
    METHODS test_quit_no FOR TESTING.
    METHODS test_quit_class FOR TESTING.
    METHODS test_should_not_run_after_quit_class FOR TESTING.
ENDCLASS.

CLASS ltcl_quit_and_skip IMPLEMENTATION.
  METHOD test_skip.
    cl_abap_unit_assert=>skip( msg = 'Feature gated' detail = 'Requires HANA Cloud' ).
    " Must not reach this line
    cl_abap_unit_assert=>fail( msg = 'unreachable after skip' ).
  ENDMETHOD.

  METHOD test_quit_no.
    DATA(lv_failed1) = cl_abap_unit_assert=>assert_equals(
      act  = 1
      exp  = 2
      msg  = 'first soft failure'
      quit = if_aunit_constants=>quit-no ).
    IF lv_failed1 = abap_true.
      lcl_log=>gv_trace = |{ lcl_log=>gv_trace }AFTER_SOFT1;|.
    ENDIF.
    cl_abap_unit_assert=>assert_equals(
      act  = 'a'
      exp  = 'b'
      msg  = 'second soft failure'
      quit = if_aunit_constants=>quit-no ).
    lcl_log=>gv_trace = |{ lcl_log=>gv_trace }AFTER_SOFT2;|.
  ENDMETHOD.

  METHOD test_quit_class.
    cl_abap_unit_assert=>fail(
      msg  = 'aborting class'
      quit = if_aunit_constants=>quit-class ).
  ENDMETHOD.

  METHOD test_should_not_run_after_quit_class.
    lcl_log=>gv_trace = |{ lcl_log=>gv_trace }BAD_CLASS_CONT;|.
  ENDMETHOD.
ENDCLASS.

CLASS ltcl_second_class DEFINITION FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.
  PRIVATE SECTION.
    METHODS test_quit_test FOR TESTING.
ENDCLASS.

CLASS ltcl_second_class IMPLEMENTATION.
  METHOD test_quit_test.
    cl_abap_unit_assert=>assert_equals(
      act = lcl_log=>gv_trace
      exp = 'AFTER_SOFT1;AFTER_SOFT2;' ).
    lcl_log=>gv_trace = |{ lcl_log=>gv_trace }SECOND_CLASS_RAN;|.
    cl_abap_unit_assert=>fail(
      msg  = 'aborting whole test run'
      quit = if_aunit_constants=>quit-test ).
  ENDMETHOD.
ENDCLASS.

CLASS ltcl_third_class DEFINITION FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.
  PRIVATE SECTION.
    METHODS test_must_be_aborted FOR TESTING.
ENDCLASS.

CLASS ltcl_third_class IMPLEMENTATION.
  METHOD test_must_be_aborted.
    cl_abap_unit_assert=>assert_true( abap_true ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_sources(
            &[SourceFileInput {
                name: "zcl_s2_quit.clas.abap".into(),
                content: code.into(),
            }],
            VmConfig::default(),
            true,
        );
        assert!(
            !ws.has_errors(),
            "unexpected diagnostics: {:?}",
            ws.diagnostics
        );
        let exec = res.unwrap();
        assert!(exec.runtime_error.is_none());

        // Expected methods run: TEST_SKIP, TEST_QUIT_NO, TEST_QUIT_CLASS (skips 4th method in class 1),
        // TEST_QUIT_TEST (in class 2, aborts class 3).
        let names: Vec<&str> = exec
            .unit_tests
            .iter()
            .map(|u| u.method_name.as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "TEST_SKIP",
                "TEST_QUIT_NO",
                "TEST_QUIT_CLASS",
                "TEST_QUIT_TEST"
            ]
        );

        // 1. SKIP
        assert!(exec.unit_tests[0].passed);
        assert!(exec.unit_tests[0].skipped);
        assert_eq!(
            exec.unit_tests[0].failure_message.as_deref(),
            Some("Feature gated: Requires HANA Cloud")
        );

        // 2. QUIT-NO: ran both assertions AND failed overall with both messages
        assert!(!exec.unit_tests[1].passed);
        assert!(!exec.unit_tests[1].skipped);
        let qn_msg = exec.unit_tests[1].failure_message.as_deref().unwrap_or("");
        assert!(qn_msg.contains("first soft failure"), "msg: {qn_msg}");
        assert!(qn_msg.contains("second soft failure"), "msg: {qn_msg}");

        // 3. QUIT-CLASS & QUIT-TEST
        assert!(!exec.unit_tests[2].passed);
        assert!(!exec.unit_tests[3].passed);
        assert_eq!(
            exec.unit_tests[3].failure_message.as_deref(),
            Some("aborting whole test run")
        );
    }

    #[test]
    fn s2_wt3_testdouble_stubbing_params_raising_and_verify() {
        let code = r#"
INTERFACE zif_s2_price_svc.
  METHODS get_price
    IMPORTING iv_id TYPE string
    RETURNING VALUE(rv_price) TYPE i
    RAISING cx_sy_zerodivide.
  METHODS fetch_details
    IMPORTING iv_id TYPE string
    EXPORTING ev_label TYPE string
    CHANGING cv_hits TYPE i.
  METHODS audit_ping
    IMPORTING iv_code TYPE string.
ENDINTERFACE.

INTERFACE zif_s2_other.
  METHODS noop.
ENDINTERFACE.

CLASS zcx_s2_price_err DEFINITION PUBLIC INHERITING FROM cx_dynamic_check CREATE PUBLIC.
ENDCLASS.
CLASS zcx_s2_price_err IMPLEMENTATION.
ENDCLASS.

CLASS zcl_s2_order_calc DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS constructor IMPORTING io_svc TYPE REF TO zif_s2_price_svc.
    METHODS total_for_pair
      IMPORTING iv_a TYPE string iv_b TYPE string
      RETURNING VALUE(rv_sum) TYPE i.
  PRIVATE SECTION.
    DATA mo_svc TYPE REF TO zif_s2_price_svc.
ENDCLASS.

CLASS zcl_s2_order_calc IMPLEMENTATION.
  METHOD constructor.
    mo_svc = io_svc.
  ENDMETHOD.
  METHOD total_for_pair.
    rv_sum = mo_svc->get_price( iv_id = iv_a ) + mo_svc->zif_s2_price_svc~get_price( iv_b ).
  ENDMETHOD.
ENDCLASS.

CLASS ltcl_td_suite DEFINITION FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.
  PRIVATE SECTION.
    METHODS test_stub_match_export_raise_and_verify_pass FOR TESTING.
    METHODS test_verify_fails_on_wrong_count FOR TESTING.
    METHODS test_verify_fails_on_never_called FOR TESTING.
    METHODS test_verify_fails_on_at_least FOR TESTING.
ENDCLASS.

CLASS ltcl_td_suite IMPLEMENTATION.
  METHOD test_stub_match_export_raise_and_verify_pass.
    DATA lo_dbl TYPE REF TO zif_s2_price_svc.
    lo_dbl ?= cl_abap_testdouble=>create( 'ZIF_S2_PRICE_SVC' ).

    " Check IS INSTANCE OF & CAST compatibility
    cl_abap_unit_assert=>assert_true( xsdbool( lo_dbl IS INSTANCE OF zif_s2_price_svc ) ).
    cl_abap_unit_assert=>assert_true( xsdbool( lo_dbl IS INSTANCE OF object ) ).
    cl_abap_unit_assert=>assert_false( xsdbool( lo_dbl IS INSTANCE OF zif_s2_other ) ).

    DATA lv_cast_err TYPE abap_bool.
    TRY.
        DATA(lo_bad) = CAST zif_s2_other( lo_dbl ).
      CATCH cx_sy_move_cast_error.
        lv_cast_err = abap_true.
    ENDTRY.
    cl_abap_unit_assert=>assert_true( lv_cast_err ).

    " Named OBJECT_NAME + CAST works too
    DATA(lo_dbl2) = CAST zif_s2_price_svc( cl_abap_testdouble=>create( object_name = 'ZIF_S2_PRICE_SVC' ) ).
    cl_abap_unit_assert=>assert_bound( lo_dbl2 ).

    " Configure stub rules: last matching rule wins, exact arg matching + expectations
    cl_abap_testdouble=>configure_call( lo_dbl )->returning( 50 ).
    lo_dbl->get_price( iv_id = 'A' ).

    " Override 'A' with 100 and expect called once
    cl_abap_testdouble=>configure_call( lo_dbl )->returning( 100 )->and_expect( )->is_called_once( ).
    lo_dbl->get_price( iv_id = 'A' ).

    " 'B' -> 250, expected called once
    cl_abap_testdouble=>configure_call( lo_dbl )->returning( value = 250 )->and_expect( )->is_called_times( 1 ).
    lo_dbl->get_price( iv_id = 'B' ).

    " 'ERR' -> raises custom exception
    cl_abap_testdouble=>configure_call( lo_dbl )->raising_exception( NEW zcx_s2_price_err( ) ).
    lo_dbl->get_price( iv_id = 'ERR' ).

    " EXPORTING & CHANGING via SET_PARAMETER + IGNORE_PARAMETER
    cl_abap_testdouble=>configure_call( lo_dbl
      )->ignore_parameter( name = 'IV_ID'
      )->set_parameter( name = 'EV_LABEL' value = 'Widget'
      )->set_parameter( name = 'CV_HITS' value = 7
      )->and_expect( )->is_called_at_least_times( 2 ).
    DATA lv_dummy_lbl TYPE string.
    DATA lv_dummy_hits TYPE i.
    lo_dbl->fetch_details(
      EXPORTING iv_id    = 'IGNORED'
      IMPORTING ev_label = lv_dummy_lbl
      CHANGING  cv_hits  = lv_dummy_hits ).

    " IS_NEVER_CALLED + IGNORE_ALL_PARAMETERS
    cl_abap_testdouble=>configure_call( lo_dbl )->ignore_all_parameters( )->and_expect( )->is_never_called( ).
    lo_dbl->audit_ping( iv_code = 'ANY' ).

    " Exercise production class using mock
    DATA(lo_calc) = NEW zcl_s2_order_calc( lo_dbl ).
    cl_abap_unit_assert=>assert_equals( act = lo_calc->total_for_pair( iv_a = 'A' iv_b = 'B' ) exp = 350 ).
    " Unmatched argument returns typed initial value (0)
    cl_abap_unit_assert=>assert_equals( act = lo_dbl->get_price( iv_id = 'UNKNOWN' ) exp = 0 ).

    " Exercise configured EXPORTING/CHANGING twice (with different ignored iv_id)
    DATA lv_lbl TYPE string.
    DATA lv_hits TYPE i VALUE 1.
    lo_dbl->fetch_details( EXPORTING iv_id = 'X1' IMPORTING ev_label = lv_lbl CHANGING cv_hits = lv_hits ).
    cl_abap_unit_assert=>assert_equals( act = lv_lbl exp = 'Widget' ).
    cl_abap_unit_assert=>assert_equals( act = lv_hits exp = 7 ).
    lo_dbl->fetch_details( EXPORTING iv_id = 'X2' IMPORTING ev_label = lv_lbl CHANGING cv_hits = lv_hits ).

    " Exercise configured exception
    DATA lv_raised TYPE abap_bool.
    TRY.
        lo_dbl->get_price( iv_id = 'ERR' ).
      CATCH zcx_s2_price_err.
        lv_raised = abap_true.
    ENDTRY.
    cl_abap_unit_assert=>assert_true( lv_raised ).

    " All expectations satisfied -> passes!
    cl_abap_testdouble=>verify_expectations( lo_dbl ).
  ENDMETHOD.

  METHOD test_verify_fails_on_wrong_count.
    DATA(lo_dbl) = CAST zif_s2_price_svc( cl_abap_testdouble=>create( 'ZIF_S2_PRICE_SVC' ) ).
    cl_abap_testdouble=>configure_call( lo_dbl )->returning( 10 )->and_expect( )->is_called_times( 2 ).
    lo_dbl->get_price( iv_id = 'A' ).
    lo_dbl->get_price( iv_id = 'A' ).
    cl_abap_testdouble=>verify_expectations( lo_dbl ).
  ENDMETHOD.

  METHOD test_verify_fails_on_never_called.
    DATA(lo_dbl) = CAST zif_s2_price_svc( cl_abap_testdouble=>create( 'ZIF_S2_PRICE_SVC' ) ).
    cl_abap_testdouble=>configure_call( lo_dbl )->ignore_all_parameters( )->and_expect( )->is_never_called( ).
    lo_dbl->audit_ping( iv_code = 'X' ).
    lo_dbl->audit_ping( iv_code = 'Y' ).
    cl_abap_testdouble=>verify_expectations( lo_dbl ).
  ENDMETHOD.

  METHOD test_verify_fails_on_at_least.
    DATA(lo_dbl) = CAST zif_s2_price_svc( cl_abap_testdouble=>create( 'ZIF_S2_PRICE_SVC' ) ).
    cl_abap_testdouble=>configure_call( lo_dbl )->returning( 1 )->and_expect( )->is_called_at_least_times( 3 ).
    lo_dbl->get_price( iv_id = 'Z' ).
    lo_dbl->get_price( iv_id = 'Z' ).
    cl_abap_testdouble=>verify_expectations( lo_dbl ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_sources(
            &[SourceFileInput {
                name: "zcl_s2_td.clas.abap".into(),
                content: code.into(),
            }],
            VmConfig::default(),
            true,
        );
        assert!(
            !ws.has_errors(),
            "unexpected diagnostics: {:?}",
            ws.diagnostics
        );
        let exec = res.unwrap();
        assert!(exec.runtime_error.is_none());
        assert_eq!(exec.unit_tests.len(), 4);

        assert!(
            exec.unit_tests[0].passed,
            "passing testdouble test failed: {:?}",
            exec.unit_tests[0]
        );
        assert!(!exec.unit_tests[1].passed);
        assert_eq!(exec.unit_tests[1].expected.as_deref(), Some("2"));
        assert_eq!(exec.unit_tests[1].actual.as_deref(), Some("1"));

        assert!(!exec.unit_tests[2].passed);
        assert_eq!(exec.unit_tests[2].expected.as_deref(), Some("0"));
        assert_eq!(exec.unit_tests[2].actual.as_deref(), Some("1"));

        assert!(!exec.unit_tests[3].passed);
        assert_eq!(exec.unit_tests[3].expected.as_deref(), Some(">= 3"));
        assert_eq!(exec.unit_tests[3].actual.as_deref(), Some("1"));
    }

    #[test]
    fn s2_wt3_test_seam_and_test_injection() {
        let code = r#"
CLASS zcl_s2_tax_engine DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    DATA mv_audit TYPE string.
    METHODS compute_total
      IMPORTING iv_base TYPE i
      RETURNING VALUE(rv_total) TYPE i.
ENDCLASS.

CLASS zcl_s2_tax_engine IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA(lv_res) = compute_total( 100 ).
    out->write( |prod={ lv_res };audit={ mv_audit }| ).
  ENDMETHOD.

  METHOD compute_total.
    DATA lv_tax TYPE i.
    TEST-SEAM calc_tax.
      lv_tax = iv_base * 20 / 100.
    END-TEST-SEAM.

    TEST-SEAM audit_log.
      mv_audit = 'DEFAULT_AUDIT'.
    END-TEST-SEAM.

    rv_total = iv_base + lv_tax.
  ENDMETHOD.
ENDCLASS.

CLASS ltcl_seam_test DEFINITION FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.
  PRIVATE SECTION.
    METHODS test_default_seam FOR TESTING.
    METHODS test_injected_and_empty_noop FOR TESTING.
    METHODS test_cleared_between_methods FOR TESTING.
    METHODS test_injection_with_loop_synthetics FOR TESTING.
ENDCLASS.

CLASS ltcl_seam_test IMPLEMENTATION.
  METHOD test_default_seam.
    DATA(lo_cut) = NEW zcl_s2_tax_engine( ).
    cl_abap_unit_assert=>assert_equals( act = lo_cut->compute_total( 100 ) exp = 120 ).
    cl_abap_unit_assert=>assert_equals( act = lo_cut->mv_audit exp = 'DEFAULT_AUDIT' ).
  ENDMETHOD.

  METHOD test_injected_and_empty_noop.
    TEST-INJECTION calc_tax.
      lv_tax = 99.
    END-TEST-INJECTION.
    TEST-INJECTION audit_log.
    END-TEST-INJECTION.

    DATA(lo_cut) = NEW zcl_s2_tax_engine( ).
    cl_abap_unit_assert=>assert_equals( act = lo_cut->compute_total( 100 ) exp = 199 ).
    cl_abap_unit_assert=>assert_initial( act = lo_cut->mv_audit ).
  ENDMETHOD.

  METHOD test_cleared_between_methods.
    DATA(lo_cut) = NEW zcl_s2_tax_engine( ).
    cl_abap_unit_assert=>assert_equals( act = lo_cut->compute_total( 100 ) exp = 120 ).
    cl_abap_unit_assert=>assert_equals( act = lo_cut->mv_audit exp = 'DEFAULT_AUDIT' ).
  ENDMETHOD.

  METHOD test_injection_with_loop_synthetics.
    TEST-INJECTION calc_tax.
      DO 3 TIMES.
        lv_tax += 10.
      ENDDO.
    END-TEST-INJECTION.

    DATA(lo_cut) = NEW zcl_s2_tax_engine( ).
    cl_abap_unit_assert=>assert_equals( act = lo_cut->compute_total( 100 ) exp = 130 ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_sources(
            &[SourceFileInput {
                name: "zcl_s2_tax_engine.clas.abap".into(),
                content: code.into(),
            }],
            VmConfig::default(),
            true,
        );
        assert!(
            !ws.has_errors(),
            "unexpected diagnostics: {:?}",
            ws.diagnostics
        );
        let exec = res.unwrap();
        assert!(
            exec.runtime_error.is_none(),
            "runtime error: {:?}",
            exec.runtime_error
        );
        // Normal classrun executes default seam!
        assert_eq!(exec.console.plain_text(), "prod=120;audit=DEFAULT_AUDIT");
        assert_eq!(exec.unit_tests.len(), 4);
        for ut in &exec.unit_tests {
            assert!(
                ut.passed,
                "seam test {} failed: {:?}",
                ut.method_name, ut.failure_message
            );
        }
    }

    #[test]
    fn s2_wt1_string_byte_bit_ops_fdpos_and_get_set_bit() {
        let code = r#"
CLASS zcl_s2_ops DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s2_ops IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. String comparison operators + sy-fdpos
    DATA(lv_co1) = xsdbool( '12345' CO '0123456789' ).
    DATA(lv_fp_co1) = sy-fdpos.
    DATA(lv_co2) = xsdbool( '123a5' CO '0123456789' ).
    DATA(lv_fp_co2) = sy-fdpos.
    DATA(lv_cn1) = xsdbool( '123a5' CN '0123456789' ).
    DATA(lv_fp_cn1) = sy-fdpos.
    DATA(lv_co_sp) = xsdbool( 'hi me' CO 'hime ' ).

    DATA(lv_ca1) = xsdbool( 'abcdef' CA 'xd' ).
    DATA(lv_fp_ca1) = sy-fdpos.
    DATA(lv_na1) = xsdbool( 'abcdef' NA 'xyz' ).
    DATA(lv_fp_na1) = sy-fdpos.

    DATA(lv_cs1) = xsdbool( 'Hello World' CS 'world' ).
    DATA(lv_fp_cs1) = sy-fdpos.
    DATA(lv_ns1) = xsdbool( 'Hello World' NS 'xyz' ).
    DATA(lv_fp_ns1) = sy-fdpos.

    DATA(lv_cp1) = xsdbool( 'Hello World' CP '*world' ).
    DATA(lv_fp_cp1) = sy-fdpos.
    DATA(lv_cp_esc) = xsdbool( 'A*B' CP 'a#*b' ).
    DATA(lv_np1) = xsdbool( 'Hello' NP 'z*' ).
    DATA(lv_fp_np1) = sy-fdpos.

    " 2. Byte comparison operators + sy-fdpos
    DATA lv_x1 TYPE xstring VALUE '01020304'.
    DATA lv_xset TYPE xstring VALUE '010203'.
    DATA(lv_bco) = xsdbool( lv_x1 BYTE-CO lv_xset ).
    DATA(lv_fp_bco) = sy-fdpos.
    DATA(lv_bcn) = xsdbool( lv_x1 BYTE-CN lv_xset ).
    DATA(lv_bca) = xsdbool( lv_x1 BYTE-CA 'FF03' ).
    DATA(lv_fp_bca) = sy-fdpos.
    DATA(lv_bna) = xsdbool( lv_x1 BYTE-NA 'AAFF' ).
    DATA(lv_bcs) = xsdbool( lv_x1 BYTE-CS '0203' ).
    DATA(lv_fp_bcs) = sy-fdpos.
    DATA(lv_bns) = xsdbool( lv_x1 BYTE-NS '0302' ).

    " 3. Bit-mask comparison operators O / Z / M
    DATA lv_bits TYPE xstring VALUE 'F0'.
    DATA(lv_o1) = xsdbool( lv_bits O 'C0' ).
    DATA(lv_o2) = xsdbool( lv_bits O 'FF' ).
    DATA(lv_z1) = xsdbool( lv_bits Z '0F' ).
    DATA(lv_z2) = xsdbool( lv_bits Z '80' ).
    DATA(lv_m1) = xsdbool( lv_bits M '81' ).
    DATA(lv_m2) = xsdbool( lv_bits M 'C0' ).

    " Ensure identifiers named o / z / m are NOT misparsed as operators!
    TYPES: BEGIN OF ty_ozm,
             o TYPE i,
             z TYPE i,
             m TYPE i,
           END OF ty_ozm.
    DATA(o) = 1.
    DATA(z) = 2.
    DATA(m) = 3.
    DATA(ls_ozm) = VALUE ty_ozm( o = o z = z m = m ).

    " 4. GET BIT / SET BIT (1-based MSB-first, matching bit-set())
    DATA lv_bs TYPE x LENGTH 2.
    SET BIT 1 OF lv_bs.
    SET BIT 9 OF lv_bs TO 1.
    SET BIT 16 OF lv_bs TO 1.
    GET BIT 1 OF lv_bs INTO DATA(lv_b1).
    GET BIT 2 OF lv_bs INTO DATA(lv_b2).
    GET BIT 9 OF lv_bs INTO DATA(lv_b9).
    GET BIT 16 OF lv_bs INTO DATA(lv_b16).
    SET BIT 1 OF lv_bs TO 0.
    GET BIT 1 OF lv_bs INTO DATA(lv_b1_after).
    GET BIT 17 OF lv_bs INTO DATA(lv_oob).
    DATA(lv_oob_rc) = sy-subrc.

    DATA(lv_from_bitset) = bit-set( 9 ).
    GET BIT 9 OF lv_from_bitset INTO FINAL(lv_bs9).

    out->write( |str={ lv_co1 }:{ lv_fp_co1 }/{ lv_co2 }:{ lv_fp_co2 }/{ lv_cn1 }:{ lv_fp_cn1 }/{ lv_co_sp }/{ lv_ca1 }:{ lv_fp_ca1 }/{ lv_na1 }:{ lv_fp_na1 }/{ lv_cs1 }:{ lv_fp_cs1 }/{ lv_ns1 }:{ lv_fp_ns1 }/{ lv_cp1 }:{ lv_fp_cp1 }/{ lv_cp_esc }/{ lv_np1 }:{ lv_fp_np1 }| ).
    out->write( |byte={ lv_bco }:{ lv_fp_bco }/{ lv_bcn }/{ lv_bca }:{ lv_fp_bca }/{ lv_bna }/{ lv_bcs }:{ lv_fp_bcs }/{ lv_bns }| ).
    out->write( |bit={ lv_o1 }/{ lv_o2 }/{ lv_z1 }/{ lv_z2 }/{ lv_m1 }/{ lv_m2 } ozm={ ls_ozm-o + ls_ozm-z + ls_ozm-m }| ).
    out->write( |gs={ lv_b1 }{ lv_b2 }{ lv_b9 }{ lv_b16 }/{ lv_b1_after }/{ lv_oob_rc }/{ lv_bs9 }/{ lv_bs }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s2_ops.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "str=X:5/:3/X:3/X/X:3/X:6/X:6/X:11/X:6/X/X:5\nbyte=:3/X/X:2/X/X:1/X\nbit=X//X//X/ ozm=6\ngs=1011/0/4/1/0081"
        );
    }

    #[test]
    fn s2_wt1_interface_composition_attributes_events_and_defaults() {
        let code = r#"
INTERFACE zif_s2_grand.
  CONSTANTS gc_grand TYPE string VALUE 'GRAND_C'.
  METHODS get_grand RETURNING VALUE(rv_res) TYPE string.
ENDINTERFACE.

INTERFACE zif_s2_parent.
  INTERFACES zif_s2_grand.
  DATA mv_tag TYPE string VALUE 'init_tag'.
  CLASS-DATA sv_counter TYPE i VALUE 10.
  EVENTS changed EXPORTING VALUE(iv_new) TYPE string.
  METHODS opt_ignore DEFAULT IGNORE
    IMPORTING iv_x TYPE i
    EXPORTING ev_out TYPE i
    RETURNING VALUE(rv_val) TYPE i.
  METHODS opt_fail DEFAULT FAIL
    RETURNING VALUE(rv_val) TYPE string.
ENDINTERFACE.

INTERFACE zif_s2_child.
  INTERFACES zif_s2_parent.
  DATA mv_child TYPE i VALUE 7.
  METHODS do_work RETURNING VALUE(rv_out) TYPE string.
ENDINTERFACE.

CLASS zcl_s2_impl DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES zif_s2_child.
    METHODS fire IMPORTING iv_val TYPE string.
ENDCLASS.

CLASS zcl_s2_impl IMPLEMENTATION.
  METHOD zif_s2_grand~get_grand.
    rv_res = |{ zif_s2_grand~gc_grand }:{ zif_s2_parent~mv_tag }|.
  ENDMETHOD.

  METHOD zif_s2_child~do_work.
    zif_s2_parent~sv_counter += 5.
    rv_out = |child:{ zif_s2_child~mv_child }/cnt:{ zif_s2_parent~sv_counter }|.
  ENDMETHOD.

  METHOD fire.
    zif_s2_parent~mv_tag = iv_val.
    RAISE EVENT zif_s2_parent~changed EXPORTING iv_new = iv_val.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_s2_listener DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    DATA mv_log TYPE string.
    METHODS on_cls_evt FOR EVENT zif_s2_parent~changed OF zcl_s2_impl
      IMPORTING iv_new.
    METHODS on_intf_evt FOR EVENT changed OF zif_s2_parent
      IMPORTING iv_new.
ENDCLASS.

CLASS zcl_s2_listener IMPLEMENTATION.
  METHOD on_cls_evt.
    mv_log &&= |cls:{ iv_new };|.
  ENDMETHOD.

  METHOD on_intf_evt.
    mv_log &&= |intf:{ iv_new };|.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_s2_runner DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s2_runner IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA(lo_impl) = NEW zcl_s2_impl( ).
    DATA lo_child TYPE REF TO zif_s2_child.
    lo_child = lo_impl.

    " Transitive interface checks: upcast, IS INSTANCE OF, CAST
    DATA lo_parent TYPE REF TO zif_s2_parent.
    lo_parent = lo_child.
    DATA(lo_grand) = CAST zif_s2_grand( lo_child ).
    DATA(lv_is_g) = xsdbool( lo_impl IS INSTANCE OF zif_s2_grand ).
    DATA(lv_is_p) = xsdbool( lo_impl IS INSTANCE OF zif_s2_parent ).

    " Interface DATA & CLASS-DATA attribute access (qualified, interface-ref, and static)
    lo_impl->zif_s2_parent~mv_tag = 'alpha'.
    DATA(lv_via_p) = lo_parent->mv_tag.
    zif_s2_parent=>sv_counter = 20.
    DATA(lv_work) = lo_child->do_work( ).
    DATA(lv_stat_after) = zif_s2_parent=>sv_counter.
    DATA(lv_grand_res) = lo_grand->get_grand( ).

    " Interface EVENTS + SET HANDLER (both qualified on class and unqualified on interface)
    DATA(lo_lst) = NEW zcl_s2_listener( ).
    SET HANDLER lo_lst->on_cls_evt lo_lst->on_intf_evt FOR lo_impl.
    lo_impl->fire( 'beta' ).

    " DEFAULT IGNORE returns initial value without raising
    DATA lv_ign_out TYPE i VALUE 99.
    DATA(lv_ign_ret) = lo_parent->opt_ignore( EXPORTING iv_x = 12 IMPORTING ev_out = lv_ign_out ).

    " DEFAULT FAIL raises CX_SY_DYN_CALL_ILLEGAL_METHOD
    DATA lv_fail_caught TYPE string.
    TRY.
        DATA(lv_never) = lo_parent->opt_fail( ).
        lv_fail_caught = lv_never.
      CATCH cx_sy_dyn_call_illegal_method.
        lv_fail_caught = 'CAUGHT_FAIL'.
    ENDTRY.

    out->write( |inst={ lv_is_g }/{ lv_is_p } tag={ lv_via_p }/{ lo_parent->mv_tag } work={ lv_work } stat={ lv_stat_after }| ).
    out->write( |grand={ lv_grand_res } ev={ lo_lst->mv_log }| ).
    out->write( |def={ lv_ign_ret }/{ lv_ign_out }/{ lv_fail_caught }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s2_intf.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "inst=X/X tag=alpha/beta work=child:7/cnt:25 stat=25\ngrand=GRAND_C:alpha ev=cls:beta;intf:beta;\ndef=0/0/CAUGHT_FAIL"
        );

        // Verify unimplemented mandatory method on transitive parent interface still emits OO_UNIMPLEMENTED_METHOD
        let bad_code = r#"
INTERFACE zif_req_base.
  METHODS must_impl.
  METHODS can_skip DEFAULT IGNORE.
ENDINTERFACE.
INTERFACE zif_req_sub.
  INTERFACES zif_req_base.
ENDINTERFACE.
CLASS zcl_missing DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES zif_req_sub.
ENDCLASS.
CLASS zcl_missing IMPLEMENTATION.
ENDCLASS.
"#;
        let ws = lower_workspace(&[SourceFileInput {
            name: "zcl_missing.clas.abap".into(),
            content: bad_code.into(),
        }]);
        let unimpl: Vec<&str> = ws
            .diagnostics
            .iter()
            .filter(|d| d.code == "OO_UNIMPLEMENTED_METHOD")
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(
            unimpl.len(),
            1,
            "expected exactly 1 unimplemented diag: {unimpl:?}"
        );
        assert!(unimpl[0].contains("ZIF_REQ_BASE~MUST_IMPL"));
    }

    #[test]
    fn s2_wt1_clear_with_free_assign_casting_message_into_wait_assert_logpoint() {
        let code = r#"
CLASS zcl_s2_stmts DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s2_stmts IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. CLEAR ... WITH <val> [IN CHARACTER|BYTE MODE] & FREE
    DATA lv_stars TYPE c LENGTH 5 VALUE 'hello'.
    CLEAR lv_stars WITH '*'.
    DATA lv_flag TYPE abap_bool VALUE abap_false.
    CLEAR lv_flag WITH abap_true.
    DATA lv_raw TYPE x LENGTH 3 VALUE '010203'.
    CLEAR lv_raw WITH 'AB' IN BYTE MODE.
    DATA lt_nums TYPE STANDARD TABLE OF i WITH EMPTY KEY.
    APPEND 1 TO lt_nums.
    APPEND 2 TO lt_nums.
    FREE lt_nums.
    DATA lv_n TYPE i VALUE 42.
    FREE lv_n.

    " 2. ASSIGN ... TO <fs> CASTING [TYPE <ty> | LIKE <var>]
    TYPES: BEGIN OF ty_full,
             code TYPE c LENGTH 6,
           END OF ty_full.
    TYPES: BEGIN OF ty_split,
             p1 TYPE c LENGTH 2,
             p2 TYPE c LENGTH 4,
           END OF ty_split.
    DATA(ls_full) = VALUE ty_full( code = 'AB1234' ).
    ASSIGN ls_full TO FIELD-SYMBOL(<fs_split>) CASTING TYPE ty_split.
    DATA(lv_before) = |{ <fs_split>-p1 }-{ <fs_split>-p2 }|.
    <fs_split>-p1 = 'ZZ'.

    DATA ls_like TYPE ty_split.
    ASSIGN ls_full TO FIELD-SYMBOL(<fs_like>) CASTING LIKE ls_like.
    DATA(lv_like_res) = |{ <fs_like>-p1 }:{ <fs_like>-p2 }|.

    FIELD-SYMBOLS <fs_flat> TYPE c LENGTH 6.
    ASSIGN ls_full TO <fs_flat> CASTING.

    DATA lv_ab TYPE c LENGTH 2 VALUE 'AB'.
    ASSIGN lv_ab TO FIELD-SYMBOL(<fs_hex>) CASTING TYPE x LENGTH 2.

    " 3. Standalone MESSAGE ... INTO DATA(...) / FINAL(...) + sy-msg*
    MESSAGE e001(zmsg) WITH 'ORD' '42' INTO DATA(lv_msg1).
    DATA(lv_sy1) = |{ sy-msgid }/{ sy-msgty }/{ sy-msgno }/{ sy-msgv1 }/{ sy-msgv2 }|.
    MESSAGE ID 'ZAPP' TYPE 'W' NUMBER '099' WITH 'WARN' INTO FINAL(lv_msg2).
    DATA(lv_sy2) = |{ sy-msgid }/{ sy-msgty }/{ sy-msgno }/{ sy-msgv1 }|.

    " 4. WAIT UP TO <n> SECONDS
    sy-subrc = 4.
    WAIT UP TO 1 SECONDS.
    DATA(lv_wait_rc) = sy-subrc.

    " 5. ASSERT [ID <group>] [CONDITION] <expr> & LOG-POINT
    ASSERT lv_wait_rc = 0.
    ASSERT ID zchk CONDITION lv_n = 0.
    LOG-POINT ID zlog SUBKEY 'test' FIELDS lv_stars lv_n.

    out->write( |clr={ lv_stars }/{ lv_flag }/{ lv_raw }/{ lines( lt_nums ) }/{ lv_n }| ).
    out->write( |cast={ lv_before }->{ ls_full-code }/{ lv_like_res }/{ <fs_flat> }/{ <fs_hex> }| ).
    out->write( |m1={ lv_msg1 } [{ lv_sy1 }] m2={ lv_msg2 } [{ lv_sy2 }] w={ lv_wait_rc }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s2_stmts.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "clr=*****/X/ABABAB/0/0\ncast=AB-1234->ZZ1234/ZZ:1234/ZZ1234/4142\nm1=E001(ZMSG): ORD 42 [ZMSG/E/001/ORD/42] m2=W099(ZAPP): WARN [ZAPP/W/099/WARN] w=0"
        );
    }

    #[test]
    fn s2_wt1_constructor_let_in_cond_switch_and_corresponding_nested_default() {
        let code = r#"
CLASS zcl_s2_ctors DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s2_ctors IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. COND #( LET ... IN WHEN ... THEN ... ELSE ... )
    DATA(lv_cond) = COND string(
      LET base = 10 bonus = base * 2 IN
      WHEN bonus > 25 THEN 'high'
      WHEN bonus = 20 THEN |exact:{ bonus }|
      ELSE 'low'
    ).

    " 2. SWITCH #( LET ... IN <operand> WHEN ... THEN ... ELSE ... )
    DATA(lv_sw) = SWITCH string(
      LET code = 'B' prefix = 'tier_' IN
      code
      WHEN 'A' THEN prefix && '1'
      WHEN 'B' THEN prefix && '2'
      ELSE 'other'
    ).

    " 3. Nested CORRESPONDING sub-mappings & DEFAULT
    TYPES: BEGIN OF ty_sub_src,
             keep TYPE i,
             b    TYPE string,
           END OF ty_sub_src.
    TYPES: BEGIN OF ty_src,
             sub TYPE ty_sub_src,
             d   TYPE string,
             f   TYPE string,
           END OF ty_src.
    TYPES: BEGIN OF ty_sub_dst,
             keep TYPE i,
             a    TYPE string,
           END OF ty_sub_dst.
    TYPES: BEGIN OF ty_dst,
             sub TYPE ty_sub_dst,
             c   TYPE string,
             e   TYPE string,
           END OF ty_dst.

    DATA(ls_src) = VALUE ty_src(
      sub = VALUE #( keep = 7 b = 'inner_b' )
      d   = ''
      f   = 'present'
    ).
    DATA(ls_dst) = CORRESPONDING ty_dst(
      ls_src
      MAPPING ( sub = ( a = b ) )
              c = d DEFAULT 'X'
              e = f DEFAULT 'UNUSED'
    ).

    out->write( |cond={ lv_cond } sw={ lv_sw } corr={ ls_dst-sub-keep }/{ ls_dst-sub-a }/{ ls_dst-c }/{ ls_dst-e }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s2_ctors.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "cond=exact:20 sw=tier_2 corr=7/inner_b/X/present"
        );
    }

    #[test]
    fn s2_wt1_mesh_types_and_mesh_path_read_and_loop() {
        let code = r#"
CLASS zcl_s2_mesh DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s2_mesh IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TYPES: BEGIN OF ty_flight,
             carrid TYPE string,
             connid TYPE string,
           END OF ty_flight,
           tt_flights TYPE STANDARD TABLE OF ty_flight WITH NON-UNIQUE KEY carrid connid.

    TYPES: BEGIN OF ty_booking,
             carrid  TYPE string,
             connid  TYPE string,
             bookid  TYPE i,
             pass_id TYPE i,
             price   TYPE i,
           END OF ty_booking,
           tt_bookings TYPE STANDARD TABLE OF ty_booking WITH NON-UNIQUE KEY carrid connid.

    TYPES: BEGIN OF ty_passenger,
             pass_id TYPE i,
             name    TYPE string,
           END OF ty_passenger,
           tt_passengers TYPE STANDARD TABLE OF ty_passenger WITH NON-UNIQUE KEY pass_id.

    TYPES: BEGIN OF MESH ty_travel_mesh,
             flights    TYPE tt_flights
               ASSOCIATION _to_bookings TO bookings ON carrid = carrid AND connid = connid,
             bookings   TYPE tt_bookings
               ASSOCIATION _to_passengers TO passengers ON pass_id = pass_id,
             passengers TYPE tt_passengers,
           END OF MESH ty_travel_mesh.

    DATA ls_mesh TYPE ty_travel_mesh.
    ls_mesh-flights = VALUE #(
      ( carrid = 'LH' connid = '0400' )
      ( carrid = 'UA' connid = '0900' )
    ).
    ls_mesh-bookings = VALUE #(
      ( carrid = 'LH' connid = '0400' bookid = 101 pass_id = 1 price = 500 )
      ( carrid = 'LH' connid = '0400' bookid = 102 pass_id = 2 price = 750 )
      ( carrid = 'UA' connid = '0900' bookid = 201 pass_id = 3 price = 600 )
    ).
    ls_mesh-passengers = VALUE #(
      ( pass_id = 1 name = 'Alice' )
      ( pass_id = 2 name = 'Bob' )
      ( pass_id = 3 name = 'Carol' )
    ).

    DATA(ls_fl) = ls_mesh-flights[ 1 ].

    " 1. Single-row mesh path read expression + component access
    DATA(ls_first_b) = ls_mesh-flights\_to_bookings[ ls_fl ].
    DATA(lv_b1_price) = ls_mesh-flights\_to_bookings[ ls_fl ]-price.
    DATA(ls_miss) = VALUE #( ls_mesh-flights\_to_bookings[ VALUE ty_flight( carrid = 'XX' connid = '0000' ) ] OPTIONAL ).

    " 2. LOOP AT mesh path iterating all matching rows
    DATA lv_sum TYPE i VALUE 0.
    DATA lv_ids TYPE string.
    LOOP AT ls_mesh-flights\_to_bookings[ ls_fl ] INTO DATA(ls_b).
      lv_sum += ls_b-price.
      lv_ids &&= |{ ls_b-bookid },|.
    ENDLOOP.

    " 3. Chained 2-hop mesh path: flights -> bookings -> passengers
    DATA lv_names TYPE string.
    LOOP AT ls_mesh-flights\_to_bookings[ ls_fl ]\_to_passengers[ ] INTO DATA(ls_p).
      lv_names &&= |{ ls_p-name },|.
    ENDLOOP.

    out->write( |first={ ls_first_b-bookid }/{ lv_b1_price } miss={ ls_miss-bookid } sum={ lv_sum } ids={ lv_ids } names={ lv_names }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s2_mesh.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "first=101/500 miss=0 sum=1250 ids=101,102, names=Alice,Bob,"
        );
    }

    #[test]
    fn s3_wt2_rtti_typedescr_and_tabledescr_constants() {
        let code = r#"
CLASS zcl_s3_rtti_const DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s3_rtti_const IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. CL_ABAP_TYPEDESCR KIND_* and TYPEKIND_* constants
    DATA(lv_kinds) = |{ cl_abap_typedescr=>kind_elem }{ cl_abap_typedescr=>kind_struct }{ cl_abap_typedescr=>kind_table }{ cl_abap_typedescr=>kind_class }{ cl_abap_typedescr=>kind_intf }{ cl_abap_typedescr=>kind_ref }|.
    DATA(lv_tks) = |{ cl_abap_typedescr=>typekind_int }{ cl_abap_typedescr=>typekind_int8 }{ cl_abap_typedescr=>typekind_int1 }{ cl_abap_typedescr=>typekind_int2 }{ cl_abap_typedescr=>typekind_packed }{ cl_abap_typedescr=>typekind_float }{ cl_abap_typedescr=>typekind_decfloat16 }{ cl_abap_typedescr=>typekind_decfloat34 }{ cl_abap_typedescr=>typekind_char }{ cl_abap_typedescr=>typekind_num }{ cl_abap_typedescr=>typekind_string }{ cl_abap_typedescr=>typekind_xstring }{ cl_abap_typedescr=>typekind_hex }{ cl_abap_typedescr=>typekind_date }{ cl_abap_typedescr=>typekind_time }{ cl_abap_typedescr=>typekind_struct1 }{ cl_abap_typedescr=>typekind_struct2 }{ cl_abap_typedescr=>typekind_table }{ cl_abap_typedescr=>typekind_oref }{ cl_abap_typedescr=>typekind_dref }{ cl_abap_typedescr=>typekind_utclong }{ cl_abap_typedescr=>typekind_any }|.

    " 2. Inherited constants via subclasses
    DATA(lv_inh) = |{ cl_abap_datadescr=>kind_elem }{ cl_abap_elemdescr=>typekind_int1 }{ cl_abap_structdescr=>kind_struct }{ cl_abap_tabledescr=>kind_table }{ cl_abap_refdescr=>kind_ref }{ cl_abap_objectdescr=>kind_class }{ cl_abap_classdescr=>kind_class }{ cl_abap_intfdescr=>kind_intf }|.

    " 3. CL_ABAP_TABLEDESCR TABLEKIND_* and KEYDEFKIND_* constants
    DATA(lv_tabk) = |{ cl_abap_tabledescr=>tablekind_std }{ cl_abap_tabledescr=>tablekind_sorted }{ cl_abap_tabledescr=>tablekind_hashed }{ cl_abap_tabledescr=>tablekind_index }{ cl_abap_tabledescr=>tablekind_any }/{ cl_abap_tabledescr=>keydefkind_default }{ cl_abap_tabledescr=>keydefkind_user }{ cl_abap_tabledescr=>keydefkind_empty }{ cl_abap_tabledescr=>keydefkind_tableline }|.

    " 4. Live RTTI matching against constants (including narrow INT1/INT2)
    DATA lv_i1 TYPE int1 VALUE 5.
    DATA lv_i2 TYPE int2 VALUE -10.
    DATA lt_sorted TYPE SORTED TABLE OF string WITH UNIQUE KEY table_line.
    DATA(lo_i1) = cl_abap_typedescr=>describe_by_data( lv_i1 ).
    DATA(lo_i2) = cl_abap_typedescr=>describe_by_data( lv_i2 ).
    DATA(lo_tab) = CAST cl_abap_tabledescr( cl_abap_typedescr=>describe_by_data( lt_sorted ) ).
    DATA(lv_match) = xsdbool(
      lo_i1->kind = cl_abap_typedescr=>kind_elem AND
      lo_i1->type_kind = cl_abap_typedescr=>typekind_int1 AND
      lo_i2->type_kind = cl_abap_typedescr=>typekind_int2 AND
      lo_tab->kind = cl_abap_typedescr=>kind_table AND
      lo_tab->table_kind = cl_abap_tabledescr=>tablekind_sorted
    ).

    out->write( |kinds={ lv_kinds } tks={ lv_tks } inh={ lv_inh } tabk={ lv_tabk } match={ lv_match }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s3_rtti_const.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "kinds=ESTCIR tks=I8bsPFaeCNgyXDTuvhrlp~ inh=EbSTRCCI tabk=SOHIA/DUEL match=X"
        );
    }

    #[test]
    fn s3_wt2_sxml_writer_and_reader_xml_and_json() {
        let code = r#"
CLASS zcl_s3_sxml DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s3_sxml IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 0. Verify IF_SXML and IF_SXML_NODE constants
    DATA(lv_consts) = |{ if_sxml=>co_xt_xml10 }/{ if_sxml=>co_xt_json }/{ if_sxml_node=>co_nt_initial }{ if_sxml_node=>co_nt_element_open }{ if_sxml_node=>co_nt_element_close }{ if_sxml_node=>co_nt_attribute }{ if_sxml_node=>co_nt_value }{ if_sxml_node=>co_nt_final }|.

    " 1. XML 1.0 Writer + Reader round-trip
    DATA lo_xml_w TYPE REF TO cl_sxml_string_writer.
    lo_xml_w = cl_sxml_string_writer=>create( type = if_sxml=>co_xt_xml10 ).
    lo_xml_w->open_element( name = 'flight' ).
    lo_xml_w->write_attribute( name = 'id' value = 'LH400' ).
    lo_xml_w->open_element( name = 'note' ).
    lo_xml_w->write_value( 'A & B <ok>' ).
    lo_xml_w->close_element( ).
    lo_xml_w->close_element( ).
    DATA(lv_xml_xstr) = lo_xml_w->get_output( ).
    DATA(lv_xml_str) = cl_abap_conv_codepage=>create_in( )->convert( lv_xml_xstr ).

    DATA lo_xml_r TYPE REF TO if_sxml_reader.
    lo_xml_r = cl_sxml_string_reader=>create( input = lv_xml_xstr ).
    DATA lv_xml_trace TYPE string.
    DO.
      lo_xml_r->next_node( ).
      IF lo_xml_r->node_type = if_sxml_node=>co_nt_final.
        EXIT.
      ENDIF.
      IF lo_xml_r->node_type = if_sxml_node=>co_nt_element_open.
        DATA(lv_attr) = lo_xml_r->get_attribute_value( name = 'id' ).
        lv_xml_trace &&= |<{ lo_xml_r->name }:{ lv_attr }>|.
      ELSEIF lo_xml_r->node_type = if_sxml_node=>co_nt_value.
        lv_xml_trace &&= |={ lo_xml_r->value }|.
      ELSEIF lo_xml_r->node_type = if_sxml_node=>co_nt_element_close.
        lv_xml_trace &&= |</{ lo_xml_r->name }>|.
      ENDIF.
    ENDDO.

    " 2. JSON Writer (canonical SAP JSON-XML) + Reader round-trip
    DATA(lo_json_w) = cl_sxml_string_writer=>create( type = if_sxml=>co_xt_json ).
    lo_json_w->open_element( name = 'object' ).
    lo_json_w->open_element( name = 'str' ).
    lo_json_w->write_attribute( name = 'name' value = 'carrier' ).
    lo_json_w->write_value( 'LH' ).
    lo_json_w->close_element( ).
    lo_json_w->open_element( name = 'num' ).
    lo_json_w->write_attribute( name = 'name' value = 'seats' ).
    lo_json_w->write_value( '120' ).
    lo_json_w->close_element( ).
    lo_json_w->open_element( name = 'bool' ).
    lo_json_w->write_attribute( name = 'name' value = 'active' ).
    lo_json_w->write_value( 'true' ).
    lo_json_w->close_element( ).
    lo_json_w->open_element( name = 'array' ).
    lo_json_w->write_attribute( name = 'name' value = 'codes' ).
    lo_json_w->open_element( name = 'num' ).
    lo_json_w->write_value( '1' ).
    lo_json_w->close_element( ).
    lo_json_w->open_element( name = 'num' ).
    lo_json_w->write_value( '2' ).
    lo_json_w->close_element( ).
    lo_json_w->close_element( ).
    lo_json_w->close_element( ).
    DATA(lv_json_xstr) = lo_json_w->get_output( ).
    DATA(lv_json_str) = cl_abap_conv_codepage=>create_in( )->convert( lv_json_xstr ).

    DATA(lo_json_r) = cl_sxml_string_reader=>create( input = lv_json_xstr ).
    DATA lv_json_vals TYPE string.
    DATA lv_cur_prop TYPE string.
    DO.
      lo_json_r->next_node( ).
      IF lo_json_r->node_type = if_sxml_node=>co_nt_final.
        EXIT.
      ENDIF.
      IF lo_json_r->node_type = if_sxml_node=>co_nt_element_open.
        DATA(lv_pname) = lo_json_r->get_attribute_value( name = 'name' ).
        IF lv_pname IS NOT INITIAL.
          lv_cur_prop = lv_pname.
        ENDIF.
      ELSEIF lo_json_r->node_type = if_sxml_node=>co_nt_value.
        lv_json_vals &&= |{ lv_cur_prop }={ lo_json_r->value };|.
      ENDIF.
    ENDDO.

    " 3. JSON Writer with generic element nesting
    DATA(lo_gen_w) = cl_sxml_string_writer=>create( type = if_sxml=>co_xt_json ).
    lo_gen_w->open_element( name = 'order' ).
    lo_gen_w->open_element( name = 'id' ).
    lo_gen_w->write_value( '99' ).
    lo_gen_w->close_element( ).
    lo_gen_w->open_element( name = 'tag' ).
    lo_gen_w->write_value( 'fast' ).
    lo_gen_w->close_element( ).
    lo_gen_w->open_element( name = 'tag' ).
    lo_gen_w->write_value( 'vip' ).
    lo_gen_w->close_element( ).
    lo_gen_w->close_element( ).
    DATA(lv_gen_json) = cl_abap_conv_codepage=>create_in( )->convert( lo_gen_w->get_output( ) ).

    out->write( lv_consts ).
    out->write( lv_xml_str ).
    out->write( lv_xml_trace ).
    out->write( lv_json_str ).
    out->write( lv_json_vals ).
    out->write( lv_gen_json ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s3_sxml.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        let lines: Vec<String> = res
            .console
            .plain_text()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines[0], "0/4/012345");
        assert_eq!(
            lines[1],
            r#"<flight id="LH400"><note>A &amp; B &lt;ok&gt;</note></flight>"#
        );
        assert_eq!(lines[2], "<flight:LH400><note:>=A & B <ok></note></flight>");
        let parsed_json: serde_json::Value =
            serde_json::from_str(&lines[3]).expect("sXML JSON output must be valid JSON");
        assert_eq!(parsed_json["carrier"], "LH");
        assert_eq!(parsed_json["seats"], 120);
        assert_eq!(parsed_json["active"], true);
        assert_eq!(parsed_json["codes"], serde_json::json!([1, 2]));
        assert!(lines[4].contains("carrier=LH;"));
        assert!(lines[4].contains("seats=120;"));
        assert!(lines[4].contains("active=true;"));
        let gen_json: serde_json::Value =
            serde_json::from_str(&lines[5]).expect("generic sXML JSON must be valid JSON");
        assert_eq!(gen_json["order"]["id"], "99");
        assert_eq!(gen_json["order"]["tag"], serde_json::json!(["fast", "vip"]));
    }

    #[test]
    fn s3_wt2_abap_gzip_binary_and_text() {
        let code = r#"
CLASS zcl_s3_gzip DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s3_gzip IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. Binary compress & decompress
    DATA(lv_raw) = cl_abap_conv_codepage=>create_out( )->convert( repeat( val = 'ABAP-CLOUD-GZIP-' occ = 20 ) ).
    DATA lv_gz_bin TYPE xstring.
    DATA lv_gz_bin_len TYPE i.
    cl_abap_gzip=>compress_binary(
      EXPORTING
        raw_in       = lv_raw
      IMPORTING
        gzip_out     = lv_gz_bin
        gzip_out_len = lv_gz_bin_len
    ).
    DATA lv_raw_back TYPE xstring.
    DATA lv_raw_back_len TYPE i.
    cl_abap_gzip=>decompress_binary(
      EXPORTING
        gzip_in     = lv_gz_bin
      IMPORTING
        raw_out     = lv_raw_back
        raw_out_len = lv_raw_back_len
    ).
    DATA(lv_bin_ok) = xsdbool(
      lv_raw_back = lv_raw AND
      lv_raw_back_len = xstrlen( lv_raw ) AND
      lv_gz_bin_len = xstrlen( lv_gz_bin ) AND
      lv_gz_bin_len < lv_raw_back_len
    ).

    " 2. Text compress & decompress (including Unicode)
    DATA(lv_text) = |Hello ABAP Cloud GZIP! Café München 2026 — { repeat( val = 'clean-core ' occ = 10 ) }|.
    DATA lv_gz_txt TYPE xstring.
    DATA lv_gz_txt_len TYPE i.
    cl_abap_gzip=>compress_text(
      EXPORTING
        text_in      = lv_text
      IMPORTING
        gzip_out     = lv_gz_txt
        gzip_out_len = lv_gz_txt_len
    ).
    DATA lv_text_back TYPE string.
    DATA lv_text_back_len TYPE i.
    cl_abap_gzip=>decompress_text(
      EXPORTING
        gzip_in      = lv_gz_txt
      IMPORTING
        text_out     = lv_text_back
        text_out_len = lv_text_back_len
    ).
    DATA(lv_txt_ok) = xsdbool(
      lv_text_back = lv_text AND
      lv_text_back_len = strlen( lv_text ) AND
      lv_gz_txt_len = xstrlen( lv_gz_txt ) AND
      lv_gz_txt_len < strlen( lv_text )
    ).

    " 3. Invalid gzip input raises catchable exception
    DATA lv_caught TYPE abap_bool VALUE abap_false.
    TRY.
        DATA lv_bad TYPE xstring VALUE 'DEADBEEF'.
        DATA lv_dummy TYPE xstring.
        cl_abap_gzip=>decompress_binary(
          EXPORTING gzip_in = lv_bad
          IMPORTING raw_out = lv_dummy
        ).
      CATCH cx_root.
        lv_caught = abap_true.
    ENDTRY.

    out->write( |bin={ lv_bin_ok } txt={ lv_txt_ok } caught={ lv_caught }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s3_gzip.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(res.console.plain_text(), "bin=X txt=X caught=X");
    }

    #[test]
    fn s3_wt2_abap_runtime_and_exceptional_values() {
        let code = r#"
CLASS zcl_s3_rt_exc DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s3_rt_exc IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. CL_ABAP_RUNTIME static & HR timer monotonic microseconds
    DATA(lv_t1) = cl_abap_runtime=>get_runtime( ).
    DATA lo_timer TYPE REF TO if_abap_runtime.
    lo_timer = cl_abap_runtime=>create_hr_timer( ).
    DATA(lv_e1) = lo_timer->get_runtime( ).
    DATA lv_acc TYPE i VALUE 0.
    DO 5 TIMES.
      lv_acc += sy-index.
    ENDDO.
    DATA(lv_e2) = lo_timer->get_runtime( ).
    DATA(lv_t2) = cl_abap_runtime=>get_runtime( ).
    DATA(lv_rt_ok) = xsdbool( lv_t1 > 0 AND lv_t2 > lv_t1 AND lv_e1 > 0 AND lv_e2 > lv_e1 ).

    " 2. CL_ABAP_EXCEPTIONAL_VALUES for all 10 supported types
    DATA lv_i1 TYPE int1.
    DATA lv_i2 TYPE int2.
    DATA lv_i4 TYPE i.
    DATA lv_i8 TYPE int8.
    DATA lv_f  TYPE f.
    DATA lv_d16 TYPE decfloat16.
    DATA lv_d34 TYPE decfloat34.
    DATA lv_p  TYPE p LENGTH 4 DECIMALS 2.
    DATA lv_d  TYPE d.
    DATA lv_t  TYPE t.

    DATA(lr_i1_min) = cl_abap_exceptional_values=>get_min_value( in = lv_i1 ).
    DATA(lr_i1_max) = cl_abap_exceptional_values=>get_max_value( in = lv_i1 ).
    DATA(lr_i2_min) = cl_abap_exceptional_values=>get_min_value( in = lv_i2 ).
    DATA(lr_i2_max) = cl_abap_exceptional_values=>get_max_value( in = lv_i2 ).
    DATA(lr_i4_min) = cl_abap_exceptional_values=>get_min_value( in = lv_i4 ).
    DATA(lr_i4_max) = cl_abap_exceptional_values=>get_max_value( in = lv_i4 ).
    DATA(lr_i8_min) = cl_abap_exceptional_values=>get_min_value( in = lv_i8 ).
    DATA(lr_i8_max) = cl_abap_exceptional_values=>get_max_value( in = lv_i8 ).
    DATA(lr_f_min)  = cl_abap_exceptional_values=>get_min_value( in = lv_f ).
    DATA(lr_f_max)  = cl_abap_exceptional_values=>get_max_value( in = lv_f ).
    DATA(lr_16_min) = cl_abap_exceptional_values=>get_min_value( in = lv_d16 ).
    DATA(lr_16_max) = cl_abap_exceptional_values=>get_max_value( in = lv_d16 ).
    DATA(lr_34_min) = cl_abap_exceptional_values=>get_min_value( in = lv_d34 ).
    DATA(lr_34_max) = cl_abap_exceptional_values=>get_max_value( in = lv_d34 ).
    DATA(lr_p_min)  = cl_abap_exceptional_values=>get_min_value( in = lv_p ).
    DATA(lr_p_max)  = cl_abap_exceptional_values=>get_max_value( in = lv_p ).
    DATA(lr_d_min)  = cl_abap_exceptional_values=>get_min_value( in = lv_d ).
    DATA(lr_d_max)  = cl_abap_exceptional_values=>get_max_value( in = lv_d ).
    DATA(lr_t_min)  = cl_abap_exceptional_values=>get_min_value( in = lv_t ).
    DATA(lr_t_max)  = cl_abap_exceptional_values=>get_max_value( in = lv_t ).

    ASSIGN lr_i1_min->* TO FIELD-SYMBOL(<i1_min>).
    ASSIGN lr_i1_max->* TO FIELD-SYMBOL(<i1_max>).
    ASSIGN lr_i2_min->* TO FIELD-SYMBOL(<i2_min>).
    ASSIGN lr_i2_max->* TO FIELD-SYMBOL(<i2_max>).
    ASSIGN lr_i4_min->* TO FIELD-SYMBOL(<i4_min>).
    ASSIGN lr_i4_max->* TO FIELD-SYMBOL(<i4_max>).
    ASSIGN lr_i8_min->* TO FIELD-SYMBOL(<i8_min>).
    ASSIGN lr_i8_max->* TO FIELD-SYMBOL(<i8_max>).
    ASSIGN lr_f_min->*  TO FIELD-SYMBOL(<f_min>).
    ASSIGN lr_f_max->*  TO FIELD-SYMBOL(<f_max>).
    ASSIGN lr_16_min->* TO FIELD-SYMBOL(<d16_min>).
    ASSIGN lr_16_max->* TO FIELD-SYMBOL(<d16_max>).
    ASSIGN lr_34_min->* TO FIELD-SYMBOL(<d34_min>).
    ASSIGN lr_34_max->* TO FIELD-SYMBOL(<d34_max>).
    ASSIGN lr_p_min->*  TO FIELD-SYMBOL(<p_min>).
    ASSIGN lr_p_max->*  TO FIELD-SYMBOL(<p_max>).
    ASSIGN lr_d_min->*  TO FIELD-SYMBOL(<d_min>).
    ASSIGN lr_d_max->*  TO FIELD-SYMBOL(<d_max>).
    ASSIGN lr_t_min->*  TO FIELD-SYMBOL(<t_min>).
    ASSIGN lr_t_max->*  TO FIELD-SYMBOL(<t_max>).

    DATA(lv_bounds_ok) = xsdbool(
      <i1_min> = 0 AND <i1_max> = 255 AND
      <i2_min> = -32768 AND <i2_max> = 32767 AND
      <i4_min> = -2147483648 AND <i4_max> = 2147483647 AND
      <i8_min> < 0 AND <i8_max> > 0 AND
      <f_min> < 0 AND <f_max> > 0 AND
      <d16_min> < 0 AND <d16_max> > 0 AND
      <d34_min> < 0 AND <d34_max> > 0 AND
      <p_min> = '-99999.99' AND <p_max> = '99999.99' AND
      <d_min> = '00010101' AND <d_max> = '99991231' AND
      <t_min> = '000000' AND <t_max> = '235959'
    ).

    out->write( |rt={ lv_rt_ok } bounds={ lv_bounds_ok }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s3_rt_exc.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(res.console.plain_text(), "rt=X bounds=X");
    }

    #[test]
    fn s3_wt2_abap_random_float_packed_decfloat34() {
        let code = r#"
CLASS zcl_s3_random DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s3_random IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. CL_ABAP_RANDOM_FLOAT in [0.0, 1.0), deterministic per seed
    DATA(lo_rf1) = cl_abap_random_float=>create( seed = 42 ).
    DATA(lo_rf2) = cl_abap_random_float=>create( seed = 42 ).
    DATA(lv_f1) = lo_rf1->get_next( ).
    DATA(lv_f2) = lo_rf1->get_next( ).
    DATA(lv_f1_dup) = lo_rf2->get_next( ).
    DATA(lv_f_ok) = xsdbool(
      lv_f1 >= 0 AND lv_f1 < 1 AND
      lv_f2 >= 0 AND lv_f2 < 1 AND
      lv_f1 = lv_f1_dup AND lv_f1 <> lv_f2
    ).

    " 2. CL_ABAP_RANDOM_PACKED in [min, max] with decimals, deterministic per seed
    DATA lv_pmin TYPE p LENGTH 8 DECIMALS 2 VALUE '1.25'.
    DATA lv_pmax TYPE p LENGTH 8 DECIMALS 2 VALUE '9.75'.
    DATA(lo_rp1) = cl_abap_random_packed=>create( seed = 77 min = lv_pmin max = lv_pmax ).
    DATA(lo_rp2) = cl_abap_random_packed=>create( seed = 77 min = lv_pmin max = lv_pmax ).
    DATA(lv_p1) = lo_rp1->get_next( ).
    DATA(lv_p2) = lo_rp1->get_next( ).
    DATA(lv_p1_dup) = lo_rp2->get_next( ).
    DATA(lv_p_ok) = xsdbool(
      lv_p1 >= lv_pmin AND lv_p1 <= lv_pmax AND
      lv_p2 >= lv_pmin AND lv_p2 <= lv_pmax AND
      lv_p1 = lv_p1_dup AND lv_p1 <> lv_p2
    ).

    " 3. CL_ABAP_RANDOM_DECFLOAT34 in [0, 1), deterministic per seed
    DATA(lo_rd1) = cl_abap_random_decfloat34=>create( seed = 99 ).
    DATA(lo_rd2) = cl_abap_random_decfloat34=>create( seed = 99 ).
    DATA(lv_d1) = lo_rd1->get_next( ).
    DATA(lv_d2) = lo_rd1->get_next( ).
    DATA(lv_d1_dup) = lo_rd2->get_next( ).
    DATA(lv_d_ok) = xsdbool(
      lv_d1 >= 0 AND lv_d1 < 1 AND
      lv_d2 >= 0 AND lv_d2 < 1 AND
      lv_d1 = lv_d1_dup AND lv_d1 <> lv_d2
    ).

    out->write( |float={ lv_f_ok } packed={ lv_p_ok } df34={ lv_d_ok }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s3_random.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(res.console.plain_text(), "float=X packed=X df34=X");
    }

    #[test]
    fn s3_wt2_abap_datfm_and_timefm() {
        let code = r#"
CLASS zcl_s3_datfm_timefm DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s3_datfm_timefm IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lv_d TYPE d VALUE '20261225'.
    DATA: lv_e1 TYPE string, lv_e2 TYPE string, lv_e3 TYPE string,
          lv_e4 TYPE string, lv_e5 TYPE string, lv_e6 TYPE string.
    cl_abap_datfm=>conv_date_int_to_ext( EXPORTING im_datint = lv_d im_datfm = '1' IMPORTING ex_datext = lv_e1 ).
    cl_abap_datfm=>conv_date_int_to_ext( EXPORTING im_datint = lv_d im_datfm = '2' IMPORTING ex_datext = lv_e2 ).
    cl_abap_datfm=>conv_date_int_to_ext( EXPORTING im_datint = lv_d im_datfm = '3' IMPORTING ex_datext = lv_e3 ).
    cl_abap_datfm=>conv_date_int_to_ext( EXPORTING im_datint = lv_d im_datfm = '4' IMPORTING ex_datext = lv_e4 ).
    cl_abap_datfm=>conv_date_int_to_ext( EXPORTING im_datint = lv_d im_datfm = '5' IMPORTING ex_datext = lv_e5 ).
    cl_abap_datfm=>conv_date_int_to_ext( EXPORTING im_datint = lv_d im_datfm = '6' IMPORTING ex_datext = lv_e6 ).

    DATA: lv_i1 TYPE d, lv_i2 TYPE d, lv_i3 TYPE d,
          lv_i4 TYPE d, lv_i5 TYPE d, lv_i6 TYPE d.
    cl_abap_datfm=>conv_date_ext_to_int( EXPORTING im_datext = lv_e1 im_datfm = '1' IMPORTING ex_datint = lv_i1 ).
    cl_abap_datfm=>conv_date_ext_to_int( EXPORTING im_datext = lv_e2 im_datfm = '2' IMPORTING ex_datint = lv_i2 ).
    cl_abap_datfm=>conv_date_ext_to_int( EXPORTING im_datext = lv_e3 im_datfm = '3' IMPORTING ex_datint = lv_i3 ).
    cl_abap_datfm=>conv_date_ext_to_int( EXPORTING im_datext = lv_e4 im_datfm = '4' IMPORTING ex_datint = lv_i4 ).
    cl_abap_datfm=>conv_date_ext_to_int( EXPORTING im_datext = lv_e5 im_datfm = '5' IMPORTING ex_datint = lv_i5 ).
    cl_abap_datfm=>conv_date_ext_to_int( EXPORTING im_datext = lv_e6 im_datfm = '6' IMPORTING ex_datint = lv_i6 ).

    DATA(lv_dat_rt) = xsdbool(
      lv_i1 = lv_d AND lv_i2 = lv_d AND lv_i3 = lv_d AND
      lv_i4 = lv_d AND lv_i5 = lv_d AND lv_i6 = lv_d
    ).

    DATA lv_t_pm TYPE t VALUE '143509'.
    DATA lv_t_am TYPE t VALUE '000500'.
    DATA: lv_t24 TYPE string, lv_t12_pm TYPE string, lv_t12_am TYPE string.
    cl_abap_timefm=>conv_time_int_to_ext( EXPORTING time_int = lv_t_pm is_24_allowed = abap_true  IMPORTING time_ext = lv_t24 ).
    cl_abap_timefm=>conv_time_int_to_ext( EXPORTING time_int = lv_t_pm is_24_allowed = abap_false IMPORTING time_ext = lv_t12_pm ).
    cl_abap_timefm=>conv_time_int_to_ext( EXPORTING time_int = lv_t_am is_24_allowed = abap_false IMPORTING time_ext = lv_t12_am ).

    DATA: lv_tb1 TYPE t, lv_tb2 TYPE t, lv_tb3 TYPE t.
    cl_abap_timefm=>conv_time_ext_to_int( EXPORTING time_ext = lv_t24    IMPORTING time_int = lv_tb1 ).
    cl_abap_timefm=>conv_time_ext_to_int( EXPORTING time_ext = lv_t12_pm IMPORTING time_int = lv_tb2 ).
    cl_abap_timefm=>conv_time_ext_to_int( EXPORTING time_ext = lv_t12_am IMPORTING time_int = lv_tb3 ).

    DATA(lv_tim_rt) = xsdbool( lv_tb1 = lv_t_pm AND lv_tb2 = lv_t_pm AND lv_tb3 = lv_t_am ).

    out->write( |{ lv_e1 };{ lv_e2 };{ lv_e3 };{ lv_e4 };{ lv_e5 };{ lv_e6 }| ).
    out->write( |{ lv_t24 };{ lv_t12_pm };{ lv_t12_am }| ).
    out->write( |dat_rt={ lv_dat_rt } tim_rt={ lv_tim_rt }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s3_datfm_timefm.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        let lines: Vec<String> = res
            .console
            .plain_text()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            lines[0],
            "25.12.2026;12/25/2026;12-25-2026;2026.12.25;2026/12/25;2026-12-25"
        );
        assert_eq!(lines[1], "14:35:09;02:35:09 PM;12:05:00 AM");
        assert_eq!(lines[2], "dat_rt=X tim_rt=X");
    }

    #[test]
    fn s3_wt2_abap_behv_aux_handler_info() {
        let log_tab = r#"
@EndUserText.label : 'Handler Info Log'
define table z_s3_aux_log {
  key seq    : abap.int4;
      hook   : abap.char(20);
      local  : abap.char(1);
      phase  : abap.char(20);
      entity : abap.char(30);
}
"#;
        let cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_S3_AUX
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      agency_id      as AgencyId,
      description    as Description,
      overall_status as OverallStatus
}
"#;
        let bdef = r#"
managed implementation in class zbp_i_s3_aux unique;
strict ( 2 );

define behavior for ZI_S3_AUX alias Travel
persistent table /dmo/travel
with additional save
lock master
authorization master ( instance )
{
  create;
  update;
  delete;

  action stamp_info;
  validation check_info on save { create; }

  mapping for /dmo/travel
  {
    TravelId      = travel_id;
    AgencyId      = agency_id;
    Description   = description;
    OverallStatus = overall_status;
  }
}
"#;
        let bp = r#"
CLASS zbp_i_s3_aux DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_s3_aux.
ENDCLASS.
CLASS zbp_i_s3_aux IMPLEMENTATION.
ENDCLASS.

CLASS lhc_aux DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS stamp_info FOR MODIFY
      IMPORTING keys FOR ACTION travel~stamp_info.
    METHODS check_info FOR VALIDATE ON SAVE
      IMPORTING keys FOR travel~check_info.
ENDCLASS.

CLASS lhc_aux IMPLEMENTATION.
  METHOD stamp_info.
    DATA lv_local TYPE abap_bool.
    DATA lv_phase TYPE string.
    DATA lv_entity TYPE string.
    cl_abap_behv_aux=>get_current_handler_info(
      IMPORTING
        local  = lv_local
        phase  = lv_phase
        entity = lv_entity
    ).
    INSERT z_s3_aux_log FROM @( VALUE z_s3_aux_log(
      seq = 2 hook = 'ACTION' local = lv_local phase = lv_phase entity = lv_entity
    ) ).
  ENDMETHOD.

  METHOD check_info.
    DATA lv_local TYPE abap_bool.
    DATA lv_phase TYPE string.
    DATA lv_entity TYPE string.
    cl_abap_behv_aux=>get_current_handler_info(
      IMPORTING
        local  = lv_local
        phase  = lv_phase
        entity = lv_entity
    ).
    INSERT z_s3_aux_log FROM @( VALUE z_s3_aux_log(
      seq = 3 hook = 'VALIDATE' local = lv_local phase = lv_phase entity = lv_entity
    ) ).
  ENDMETHOD.
ENDCLASS.

CLASS lsc_aux DEFINITION INHERITING FROM cl_abap_behavior_saver.
  PROTECTED SECTION.
    METHODS save_modified REDEFINITION.
ENDCLASS.

CLASS lsc_aux IMPLEMENTATION.
  METHOD save_modified.
    DATA lv_local TYPE abap_bool.
    DATA lv_phase TYPE string.
    DATA lv_entity TYPE string.
    cl_abap_behv_aux=>get_current_handler_info(
      IMPORTING
        local  = lv_local
        phase  = lv_phase
        entity = lv_entity
    ).
    INSERT z_s3_aux_log FROM @( VALUE z_s3_aux_log(
      seq = 4 hook = 'SAVER' local = lv_local phase = lv_phase entity = lv_entity
    ) ).
  ENDMETHOD.
ENDCLASS.
"#;
        let runner = r#"
CLASS zcl_s3_aux_run DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_s3_aux_run IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. Outside any RAP handler
    DATA lv_local TYPE abap_bool.
    DATA lv_phase TYPE string.
    DATA lv_entity TYPE string.
    cl_abap_behv_aux=>get_current_handler_info(
      IMPORTING
        local  = lv_local
        phase  = lv_phase
        entity = lv_entity
    ).
    INSERT z_s3_aux_log FROM @( VALUE z_s3_aux_log(
      seq = 1 hook = 'OUTSIDE' local = lv_local phase = lv_phase entity = lv_entity
    ) ).

    " 2. Trigger CREATE + ACTION (INTERACTION) + COMMIT (VALIDATE + SAVER = SAVE)
    MODIFY ENTITIES OF zi_s3_aux
      ENTITY travel
      CREATE FIELDS ( TravelId AgencyId Description OverallStatus )
      WITH VALUE #( ( %cid = 'c1' TravelId = '00009301' AgencyId = '070001' Description = 'AuxTest' OverallStatus = 'O' ) ).

    MODIFY ENTITIES OF zi_s3_aux
      ENTITY travel
      EXECUTE stamp_info FROM VALUE #( ( TravelId = '00009301' ) ).

    COMMIT ENTITIES.

    SELECT seq, hook, local, phase, entity FROM z_s3_aux_log ORDER BY seq INTO TABLE @DATA(lt_log).
    LOOP AT lt_log INTO DATA(ls_l).
      out->write( |{ ls_l-seq }:{ ls_l-hook }:{ ls_l-local }:{ ls_l-phase }:{ ls_l-entity }| ).
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
"#;
        let (ws, res) = run_sources(
            &[
                SourceFileInput {
                    name: "z_s3_aux_log.tabl.acds".into(),
                    content: log_tab.into(),
                },
                SourceFileInput {
                    name: "zi_s3_aux.ddls.asddls".into(),
                    content: cds.into(),
                },
                SourceFileInput {
                    name: "zi_s3_aux.bdef.asbdef".into(),
                    content: bdef.into(),
                },
                SourceFileInput {
                    name: "zbp_i_s3_aux.clas.abap".into(),
                    content: bp.into(),
                },
                SourceFileInput {
                    name: "zcl_s3_aux_run.clas.abap".into(),
                    content: runner.into(),
                },
            ],
            VmConfig::default(),
            false,
        );
        assert!(
            !ws.has_errors(),
            "unexpected compile/cloud errors: {:?}",
            ws.diagnostics
        );
        let exec = res.expect("expected execution result");
        assert!(
            exec.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            exec.runtime_error
        );
        let lines: Vec<String> = exec
            .console
            .plain_text()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            lines,
            vec![
                "1:OUTSIDE:::",
                "2:ACTION:X:INTERACTION:ZI_S3_AUX",
                "3:VALIDATE:X:SAVE:ZI_S3_AUX",
                "4:SAVER:X:SAVE:ZI_S3_AUX",
            ]
        );
    }

    #[test]
    fn s3_wt1_loop_at_and_for_in_step_positive_negative_and_zero_exception() {
        let code = r#"
CLASS zcl_s3_step DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_s3_step IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TYPES tt_int TYPE STANDARD TABLE OF i WITH EMPTY KEY.
    DATA(lt) = VALUE tt_int( ( 10 ) ( 20 ) ( 30 ) ( 40 ) ( 50 ) ).

    " 1. LOOP AT ... STEP 2 (positive stride)
    DATA lv_pos TYPE string.
    LOOP AT lt INTO DATA(lv_v) STEP 2.
      lv_pos &&= |{ sy-tabix }:{ lv_v },|.
    ENDLOOP.

    " 2. LOOP AT ... STEP -1 (reverse traversal, default FROM = len, TO = 1)
    DATA lv_rev TYPE string.
    LOOP AT lt INTO lv_v STEP -1.
      lv_rev &&= |{ sy-tabix }:{ lv_v },|.
    ENDLOOP.

    " 3. LOOP AT ... FROM 4 TO 2 STEP -1
    DATA lv_sub TYPE string.
    LOOP AT lt INTO lv_v FROM 4 TO 2 STEP -1.
      lv_sub &&= |{ lv_v },|.
    ENDLOOP.

    " 4. LOOP AT ... STEP 0 raises CX_SY_ITAB_DYN_LOOP
    DATA lv_caught_loop TYPE string VALUE 'NO'.
    DATA(lv_zero) = 0.
    TRY.
        LOOP AT lt INTO lv_v STEP lv_zero.
        ENDLOOP.
      CATCH cx_sy_itab_dyn_loop.
        lv_caught_loop = 'YES'.
    ENDTRY.

    " 5. FOR ... IN <itab> STEP -1 and STEP 2 with INDEX INTO
    DATA(lt_rev) = VALUE tt_int( FOR x IN lt STEP -1 ( x ) ).
    DATA(lt_stride) = VALUE string_table( FOR x IN lt STEP 2 INDEX INTO idx ( |{ idx }={ x }| ) ).
    DATA(lv_red) = REDUCE i( INIT s = 0 FOR x IN lt FROM 5 TO 1 STEP -2 NEXT s = s + x ).

    " 6. FOR ... IN <itab> STEP 0 raises CX_SY_ITAB_DYN_LOOP
    DATA lv_caught_for TYPE string VALUE 'NO'.
    TRY.
        DATA(lt_bad) = VALUE tt_int( FOR x IN lt STEP lv_zero ( x ) ).
      CATCH cx_sy_itab_dyn_loop.
        lv_caught_for = 'YES'.
    ENDTRY.

    out->write( |pos={ lv_pos } rev={ lv_rev } sub={ lv_sub } loop0={ lv_caught_loop } for_rev={ lt_rev[ 1 ] }-{ lt_rev[ 5 ] } stride={ concat_lines_of( table = lt_stride sep = ',' ) } red={ lv_red } for0={ lv_caught_for }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s3_step.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "pos=1:10,3:30,5:50, rev=5:50,4:40,3:30,2:20,1:10, sub=40,30,20, loop0=YES for_rev=50-10 stride=1=10,3=30,5=50 red=90 for0=YES"
        );
    }

    #[test]
    fn s3_wt1_methods_preferred_parameter_positional_binding_and_visibility() {
        let code = r#"
CLASS zcl_s3_pref DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    METHODS format_msg
      IMPORTING iv_prefix TYPE string DEFAULT 'Hello'
                iv_target TYPE string OPTIONAL
                iv_suffix TYPE string DEFAULT '!'
      PREFERRED PARAMETER iv_target
      RETURNING VALUE(rv_out) TYPE string.
    METHODS scale_val
      IMPORTING iv_factor TYPE i DEFAULT 2
                iv_base   TYPE i
      PREFERRED PARAMETER iv_base
      RETURNING VALUE(rv_res) TYPE i.
ENDCLASS.
CLASS zcl_s3_pref IMPLEMENTATION.
  METHOD format_msg.
    rv_out = |{ iv_prefix } { iv_target }{ iv_suffix }|.
  ENDMETHOD.
  METHOD scale_val.
    rv_res = iv_base * iv_factor.
  ENDMETHOD.
  METHOD if_oo_adt_classrun~main.
    DATA(lv_a) = format_msg( 'ABAP' ).
    DATA(lv_b) = format_msg( iv_prefix = 'Hi' iv_target = 'Cloud' iv_suffix = '?' ).
    DATA(lv_c) = scale_val( 21 ).
    out->write( |a={ lv_a }| ).
    out->write( |b={ lv_b }| ).
    out->write( |c={ lv_c }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s3_pref.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(res.console.plain_text(), "a=Hello ABAP!\nb=Hi Cloud?\nc=42");
    }

    #[test]
    fn s3_wt1_include_type_as_group_renaming_with_suffix_and_boxed() {
        let code = r#"
CLASS zcl_s3_inc DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    TYPES: BEGIN OF ty_addr,
             city TYPE string,
             zip  TYPE string,
           END OF ty_addr.
    TYPES: BEGIN OF ty_person,
             name TYPE string.
             INCLUDE TYPE ty_addr AS home RENAMING WITH SUFFIX _home.
             INCLUDE TYPE ty_addr RENAMING WITH SUFFIX _work AS work.
    TYPES:   backup TYPE ty_addr BOXED,
           END OF ty_person.
ENDCLASS.
CLASS zcl_s3_inc IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA ls_p TYPE ty_person.
    ls_p-name = 'Ada'.
    " Flat suffixed write -> visible via group access
    ls_p-city_home = 'Walldorf'.
    " Group sub-field write -> visible via flat suffixed field
    ls_p-home-zip = '69190'.
    " Whole-group assignment -> populates flat suffixed fields
    ls_p-work = VALUE ty_addr( city = 'Berlin' zip = '10115' ).
    " Whole-group read -> returns typed sub-structure
    DATA(ls_h) = ls_p-home.
    " BOXED component access
    ls_p-backup-city = 'Munich'.
    " VALUE constructor with group alias
    DATA(ls_p2) = VALUE ty_person(
      name = 'Bob'
      home = VALUE #( city = 'Hamburg' zip = '20095' )
      work-city = 'Cologne'
    ).
    out->write( |h={ ls_p-home-city }/{ ls_p-zip_home } w={ ls_p-city_work }/{ ls_p-work-zip } copy={ ls_h-city } box={ ls_p-backup-city } v2={ ls_p2-city_home }/{ ls_p2-city_work }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s3_inc.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "h=Walldorf/69190 w=Berlin/10115 copy=Walldorf box=Munich v2=Hamburg/Cologne"
        );
    }

    #[test]
    fn s3_wt1_delete_itab_from_to_range_variants() {
        let code = r#"
CLASS zcl_s3_del DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_s3_del IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " 1. DELETE FROM i1 TO i2
    DATA(lt1) = VALUE string_table( ( `a` ) ( `b` ) ( `c` ) ( `d` ) ( `e` ) ).
    DELETE lt1 FROM 2 TO 4.
    DATA(lv_rc1) = sy-subrc.

    " 2. DELETE FROM i1 (alone: deletes i1..=len, literal & variable)
    DATA(lt2) = VALUE string_table( ( `a` ) ( `b` ) ( `c` ) ( `d` ) ).
    DELETE lt2 FROM 3.
    DATA(lt2b) = VALUE string_table( ( `a` ) ( `b` ) ( `c` ) ( `d` ) ).
    DATA(lv_from) = 2.
    DELETE lt2b FROM lv_from.

    " 3. DELETE TO i2 (alone: deletes 1..=i2)
    DATA(lt3) = VALUE string_table( ( `a` ) ( `b` ) ( `c` ) ( `d` ) ).
    DELETE lt3 TO 2.

    " 4. Out-of-bounds DELETE FROM 99 sets sy-subrc = 4
    DELETE lt3 FROM 99.
    DATA(lv_rc4) = sy-subrc.

    out->write( |r1={ concat_lines_of( table = lt1 sep = ',' ) }({ lv_rc1 }) r2={ concat_lines_of( table = lt2 sep = ',' ) } r2b={ concat_lines_of( table = lt2b sep = ',' ) } r3={ concat_lines_of( table = lt3 sep = ',' ) } rc4={ lv_rc4 }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s3_del.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "r1=a,e(0) r2=a,b r2b=a r3=c,d rc4=4"
        );
    }

    #[test]
    fn s3_wt1_select_into_new_and_into_table_new_data_ref() {
        let code = r#"
CLASS zcl_s3_sel_new DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_s3_sel_new IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT SINGLE carrier_id, name
      FROM /dmo/carrier
      WHERE carrier_id = 'LH'
      INTO NEW @DATA(lr_lh).

    SELECT carrier_id, name
      FROM /dmo/carrier
      WHERE carrier_id IN ( 'AA', 'LH' )
      ORDER BY carrier_id
      INTO TABLE NEW @DATA(lr_tab).

    SELECT SINGLE carrier_id
      FROM /dmo/carrier
      WHERE carrier_id = 'ZZZ'
      INTO NEW @DATA(lr_miss).
    DATA(lv_miss_rc) = sy-subrc.

    DATA(lv_lh_bound) = xsdbool( lr_lh IS BOUND ).
    DATA(lv_miss_bound) = xsdbool( lr_miss IS BOUND ).
    DATA(lv_cnt) = lines( lr_tab->* ).

    DATA lv_ids TYPE string.
    LOOP AT lr_tab->* INTO DATA(ls_c).
      lv_ids &&= |{ ls_c-carrier_id },|.
    ENDLOOP.

    out->write( |lh={ lv_lh_bound }:{ lr_lh->carrier_id } tab={ lv_cnt }:{ lv_ids } miss={ lv_miss_bound }:{ lv_miss_rc }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let (_, res) = run_wt1_adt("zcl_s3_sel_new.clas.abap", code);
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(res.console.plain_text(), "lh=X:LH tab=2:AA,LH, miss=:4");
    }

    #[test]
    fn s3_wt1_rap_projection_augmenting_entity_create_and_update() {
        let base_cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_S3_TRAVEL
  as select from /dmo/travel
{
  key travel_id   as TravelId,
      agency_id   as AgencyId,
      description as Description
}
"#;
        let base_bdef = r#"
managed implementation in class zbp_i_s3_travel unique;
strict ( 2 );
define behavior for ZI_S3_TRAVEL alias Travel
persistent table /dmo/travel
lock master
authorization master ( global )
{
  create;
  update;
  delete;
  mapping for /dmo/travel
  {
    TravelId = travel_id;
    AgencyId = agency_id;
    Description = description;
  }
}
"#;
        let proj_cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZC_S3_TRAVEL
  provider contract transactional_query
  as projection on ZI_S3_TRAVEL
{
  key TravelId,
      AgencyId,
      Description
}
"#;
        let proj_bdef = r#"
projection;
strict ( 2 );
implementation in class zbp_c_s3_travel unique;
define behavior for ZC_S3_TRAVEL alias Travel
{
  use create ( augment );
  use update ( augment );
  use delete;
}
"#;
        let proj_handler = r#"
CLASS zbp_c_s3_travel DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zc_s3_travel.
ENDCLASS.
CLASS zbp_c_s3_travel IMPLEMENTATION.
ENDCLASS.
CLASS lhc_proj_travel DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS augment_create FOR MODIFY
      IMPORTING entities FOR CREATE Travel.
    METHODS augment_update FOR AUGMENT
      IMPORTING entities FOR UPDATE Travel.
ENDCLASS.
CLASS lhc_proj_travel IMPLEMENTATION.
  METHOD augment_create.
    DATA lt_aug TYPE TABLE FOR CREATE zi_s3_travel.
    LOOP AT entities INTO DATA(ls_e).
      APPEND VALUE #( %cid = ls_e-%cid
                      Description = |AUG-CREATE:{ ls_e-AgencyId }| ) TO lt_aug.
    ENDLOOP.
    MODIFY AUGMENTING ENTITIES OF zi_s3_travel
      ENTITY Travel
        CREATE FIELDS ( Description ) WITH lt_aug.
  ENDMETHOD.
  METHOD augment_update.
    DATA lt_upd TYPE TABLE FOR UPDATE zi_s3_travel.
    LOOP AT entities INTO DATA(ls_e).
      APPEND VALUE #( TravelId = ls_e-TravelId
                      Description = |AUG-UPD:{ ls_e-Description }| ) TO lt_upd.
    ENDLOOP.
    MODIFY AUGMENTING ENTITY zi_s3_travel
      UPDATE FIELDS ( Description ) WITH lt_upd.
  ENDMETHOD.
ENDCLASS.
"#;
        let runner = r#"
CLASS zcl_s3_aug_run DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_s3_aug_run IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    MODIFY ENTITIES OF zc_s3_travel
      ENTITY Travel
        CREATE FIELDS ( TravelId AgencyId )
        WITH VALUE #( ( %cid = 'c1' TravelId = '00009001' AgencyId = '070001' ) )
      FAILED DATA(ls_f1).
    COMMIT ENTITIES.

    SELECT SINGLE description FROM /dmo/travel WHERE travel_id = '00009001' INTO @DATA(lv_d1).

    MODIFY ENTITIES OF zc_s3_travel
      ENTITY Travel
        UPDATE FIELDS ( Description )
        WITH VALUE #( ( TravelId = '00009001' Description = 'Manual' ) )
      FAILED DATA(ls_f2).
    COMMIT ENTITIES.

    SELECT SINGLE description FROM /dmo/travel WHERE travel_id = '00009001' INTO @DATA(lv_d2).
    out->write( |c={ lv_d1 } u={ lv_d2 }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let files = vec![
            SourceFileInput {
                name: "zi_s3_travel.ddls.asddls".into(),
                content: base_cds.into(),
            },
            SourceFileInput {
                name: "zi_s3_travel.bdef.asbdef".into(),
                content: base_bdef.into(),
            },
            SourceFileInput {
                name: "zc_s3_travel.ddls.asddls".into(),
                content: proj_cds.into(),
            },
            SourceFileInput {
                name: "zc_s3_travel.bdef.asbdef".into(),
                content: proj_bdef.into(),
            },
            SourceFileInput {
                name: "zbp_c_s3_travel.clas.abap".into(),
                content: proj_handler.into(),
            },
            SourceFileInput {
                name: "zcl_s3_aug_run.clas.abap".into(),
                content: runner.into(),
            },
        ];
        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(
            !ws.has_errors(),
            "unexpected HIR diagnostics: {:?}",
            ws.diagnostics
        );
        let res = res.expect("expected execution result");
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "c=AUG-CREATE:070001 u=AUG-UPD:Manual"
        );
    }

    #[test]
    fn s3_wt1_rap_modify_entities_update_and_delete_by_assoc() {
        let travel_cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_S3_TRV
  as select from /dmo/travel
  composition [0..*] of ZI_S3_BKG as _Booking
{
  key travel_id   as TravelId,
      agency_id   as AgencyId,
      description as Description,
      _Booking
}
"#;
        let booking_cds = r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_S3_BKG
  as select from /dmo/booking
  association to parent ZI_S3_TRV as _Travel on $projection.TravelId = _Travel.TravelId
{
  key travel_id    as TravelId,
  key booking_id   as BookingId,
      carrier_id   as CarrierId,
      flight_price as FlightPrice,
      _Travel
}
"#;
        let bdef = r#"
managed implementation in class zbp_i_s3_trv unique;
strict ( 2 );
define behavior for ZI_S3_TRV alias Travel
persistent table /dmo/travel
lock master
authorization master ( global )
{
  create;
  update;
  delete;
  association _Booking { create; }
  mapping for /dmo/travel
  {
    TravelId = travel_id;
    AgencyId = agency_id;
    Description = description;
  }
}
define behavior for ZI_S3_BKG alias Booking
persistent table /dmo/booking
lock dependent by _Travel
authorization dependent by _Travel
{
  update;
  delete;
  association _Travel;
  mapping for /dmo/booking
  {
    TravelId = travel_id;
    BookingId = booking_id;
    CarrierId = carrier_id;
    FlightPrice = flight_price;
  }
}
"#;
        let runner = r#"
CLASS zcl_s3_assoc_mod DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_s3_assoc_mod IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " Create Travel + 2 Bookings via CREATE BY \_Booking
    MODIFY ENTITIES OF zi_s3_trv
      ENTITY Travel
        CREATE FIELDS ( TravelId AgencyId Description )
        WITH VALUE #( ( %cid = 't1' TravelId = '00009100' AgencyId = '070001' Description = 'Assoc Test' ) )
        CREATE BY \_Booking
        FIELDS ( BookingId CarrierId FlightPrice )
        WITH VALUE #( ( %cid_ref = 't1'
                        %target = VALUE #( ( %cid = 'b1' BookingId = '0001' CarrierId = 'LH' FlightPrice = 400 )
                                           ( %cid = 'b2' BookingId = '0002' CarrierId = 'AA' FlightPrice = 500 ) ) ) ).
    COMMIT ENTITIES.

    " Update child booking via UPDATE BY \_Booking
    MODIFY ENTITIES OF zi_s3_trv
      ENTITY Travel
        UPDATE BY \_Booking
        FIELDS ( FlightPrice )
        WITH VALUE #( ( TravelId = '00009100' BookingId = '0001' FlightPrice = 999 ) ).
    COMMIT ENTITIES.

    SELECT SINGLE flight_price FROM /dmo/booking
      WHERE travel_id = '00009100' AND booking_id = '0001'
      INTO @DATA(lv_p1).

    " Delete second booking via DELETE BY \_Booking
    MODIFY ENTITIES OF zi_s3_trv
      ENTITY Travel
        DELETE BY \_Booking
        FROM VALUE #( ( TravelId = '00009100' BookingId = '0002' ) ).
    COMMIT ENTITIES.

    SELECT COUNT( * ) FROM /dmo/booking WHERE travel_id = '00009100' INTO @DATA(lv_cnt).
    out->write( |p1={ lv_p1 } cnt={ lv_cnt }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let files = vec![
            SourceFileInput {
                name: "zi_s3_trv.ddls.asddls".into(),
                content: travel_cds.into(),
            },
            SourceFileInput {
                name: "zi_s3_bkg.ddls.asddls".into(),
                content: booking_cds.into(),
            },
            SourceFileInput {
                name: "zi_s3_trv.bdef.asbdef".into(),
                content: bdef.into(),
            },
            SourceFileInput {
                name: "zcl_s3_assoc_mod.clas.abap".into(),
                content: runner.into(),
            },
        ];
        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(
            !ws.has_errors(),
            "unexpected HIR diagnostics: {:?}",
            ws.diagnostics
        );
        let res = res.expect("expected execution result");
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(res.console.plain_text(), "p1=999.00 cnt=1");
    }

    #[test]
    fn s3_wt1_dcl_define_aspect_enforces_row_level_authorization() {
        let auth_tab = r#"
@EndUserText.label : 'User Agency Auth'
@AbapCatalog.tableCategory : #TRANSPARENT
define table zuser_agency {
  key uname     : syuname not null;
  key agency_id : /dmo/agency_id not null;
  active        : abap_bool;
}
"#;
        let cds = r#"
@AccessControl.authorizationCheck: #CHECK
define view entity ZI_S3_ASP_TRAVEL
  as select from /dmo/travel
{
  key travel_id as TravelId,
      agency_id as AgencyId
}
"#;
        let dcl = r#"
define aspect z_user_agency as select from zuser_agency
  with user element uname
{
  agency_id
}
where active = 'X';

@MappingRole: true
define role zi_s3_asp_travel {
  grant select on zi_s3_asp_travel
    where ( AgencyId ) = aspect z_user_agency;
}
"#;
        let runner = r#"
CLASS zcl_s3_dcl_asp DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_s3_dcl_asp IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    " Before granting any aspect rows -> 0 rows visible
    SELECT * FROM zi_s3_asp_travel INTO TABLE @DATA(lt_before).

    " Insert active grant for current user on agency 070001, inactive grant on 070002, and other user grant on 070003
    DATA lt_auth TYPE STANDARD TABLE OF zuser_agency WITH EMPTY KEY.
    lt_auth = VALUE #(
      ( uname = sy-uname agency_id = '070001' active = abap_true )
      ( uname = sy-uname agency_id = '070002' active = abap_false )
      ( uname = 'OTHERUSER' agency_id = '070003' active = abap_true )
    ).
    INSERT zuser_agency FROM TABLE @lt_auth.

    SELECT * FROM zi_s3_asp_travel INTO TABLE @DATA(lt_after).
    DATA(lv_all_match) = abap_true.
    LOOP AT lt_after INTO DATA(ls_t).
      IF ls_t-AgencyId <> '070001'.
        lv_all_match = abap_false.
      ENDIF.
    ENDLOOP.

    out->write( |before={ lines( lt_before ) } after_gt0={ xsdbool( lines( lt_after ) > 0 ) } only_070001={ lv_all_match }| ).
  ENDMETHOD.
ENDCLASS.
"#;
        let files = vec![
            SourceFileInput {
                name: "zuser_agency.tabl.acds".into(),
                content: auth_tab.into(),
            },
            SourceFileInput {
                name: "zi_s3_asp_travel.ddls.asddls".into(),
                content: cds.into(),
            },
            SourceFileInput {
                name: "zi_s3_asp_travel.dcls.asdcls".into(),
                content: dcl.into(),
            },
            SourceFileInput {
                name: "zcl_s3_dcl_asp.clas.abap".into(),
                content: runner.into(),
            },
        ];
        let (ws, res) = run_sources(&files, VmConfig::default(), false);
        assert!(
            !ws.has_errors(),
            "unexpected HIR diagnostics: {:?}",
            ws.diagnostics
        );
        let res = res.expect("expected execution result");
        assert!(
            res.runtime_error.is_none(),
            "unexpected runtime error: {:?}",
            res.runtime_error
        );
        assert_eq!(
            res.console.plain_text(),
            "before=0 after_gt0=X only_070001=X"
        );
    }
}
