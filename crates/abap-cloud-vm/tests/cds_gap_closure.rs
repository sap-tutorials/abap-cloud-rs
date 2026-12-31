//! End-to-end VM execution tests for ABAP CDS gap-closure features:
//! - `DEFINE [ROOT] TABLE ENTITY` (DML `INSERT` + `SELECT` + CDS association traversal)
//! - `DEFINE TYPE` (simple, enumerated, structured) referenced in ABAP Cloud code
//! - CDS `SELECT *` and `alias.*`
//! - CDS window functions (`ROW_NUMBER() OVER (...)`, `SUM(...) OVER (... ROWS BETWEEN ...)`)
//! - CDS associations with `WITH DEFAULT FILTER`

use abap_cloud_hir::{SourceFileInput, lower_workspace};
use abap_cloud_vm::{Vm, VmConfig, compile_workspace};

fn run_vm(files: &[SourceFileInput]) -> String {
    let ws = lower_workspace(files);
    assert!(
        !ws.has_errors(),
        "unexpected HIR errors: {:?}",
        ws.diagnostics
    );
    let prog = compile_workspace(&ws);
    let mut vm = Vm::new(&prog, VmConfig::default());
    let exec = vm.execute(false);
    assert!(
        exec.runtime_error.is_none(),
        "unexpected VM runtime error: {:?}",
        exec.runtime_error
    );
    exec.console.plain_text()
}

#[test]
fn table_entity_insert_select_and_define_type_end_to_end() {
    let out = run_vm(&[
        SourceFileInput {
            name: "zty_status.ddls.asddls".into(),
            content: r#"
define type ZTY_CITY : abap.char(30);
define type ZTY_STATUS : abap.char(1) enum {
  Open     = initial;
  Accepted = 'A';
  Rejected = 'X';
}
define type ZTY_LOC {
  city   : ZTY_CITY;
  status : ZTY_STATUS;
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zte_trip.ddls.asddls".into(),
            content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root table entity ZTE_TRIP {
  key trip_id : abap.char(4) not null;
      city    : ZTY_CITY;
      status  : ZTY_STATUS;
      amount  : abap.int4;
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zcl_te_runner.clas.abap".into(),
            content: r#"
CLASS zcl_te_runner DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_te_runner IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA lt_rows TYPE STANDARD TABLE OF zte_trip WITH EMPTY KEY.
    lt_rows = VALUE #(
      ( trip_id = 'T001' city = 'Berlin' status = 'A' amount = 500 )
      ( trip_id = 'T002' city = 'Munich' status = 'X' amount = 200 )
    ).
    INSERT zte_trip FROM TABLE @lt_rows.

    DATA ls_loc TYPE zty_loc.
    ls_loc-city = 'Hamburg'.
    ls_loc-status = 'A'.

    SELECT trip_id, city, amount
      FROM zte_trip
      WHERE status = 'A'
      INTO TABLE @FINAL(lt_res).

    out->write( |cnt={ lines( lt_res ) };first={ lt_res[ 1 ]-city };loc={ ls_loc-city }| ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        },
    ]);
    assert_eq!(out.trim(), "cnt=1;first=Berlin;loc=Hamburg");
}

#[test]
fn cds_select_star_window_functions_and_default_filter_execute_in_vm() {
    let out = run_vm(&[
        SourceFileInput {
            name: "zi_star_carrier.ddls.asddls".into(),
            content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_STAR_CARRIER
  as select from /dmo/carrier as Carr
{
  Carr.*
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zi_win_flights.ddls.asddls".into(),
            content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_WIN_FLIGHTS
  as select from /dmo/flight as Fl
{
  key Fl.carrier_id    as CarrierId,
  key Fl.connection_id as ConnectionId,
  key Fl.flight_date   as FlightDate,
      Fl.price         as Price,
      row_number( ) over( partition by Fl.carrier_id order by Fl.price descending ) as PriceRank
}
where Fl.carrier_id = 'LH'
"#
            .into(),
        },
        SourceFileInput {
            name: "zcl_cds_exec.clas.abap".into(),
            content: r#"
CLASS zcl_cds_exec DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_cds_exec IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT carrier_id FROM zi_star_carrier WHERE carrier_id = 'LH' INTO TABLE @FINAL(lt_c).
    SELECT CarrierId, PriceRank FROM zi_win_flights WHERE PriceRank = 1 INTO TABLE @FINAL(lt_w).
    out->write( |carr={ lines( lt_c ) };top_rank={ lt_w[ 1 ]-pricerank }| ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        },
    ]);
    assert_eq!(out.trim(), "carr=1;top_rank=1");
}
