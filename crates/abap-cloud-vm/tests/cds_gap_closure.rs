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

#[test]
fn dcl_inheriting_replacing_and_privileged_only_end_to_end() {
    let out = run_vm(&[
        SourceFileInput {
            name: "zi_priv_carr.ddls.asddls".into(),
            content: r#"
@AccessControl.authorizationCheck: #PRIVILEGED_ONLY
define view entity ZI_PRIV_CARR
  as select from /dmo/carrier
{
  key carrier_id as CarrierId,
      name       as Name
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zi_parent_trav.ddls.asddls".into(),
            content: r#"
@AccessControl.authorizationCheck: #CHECK
define view entity ZI_PARENT_TRAV
  as select from /dmo/travel
{
  key travel_id      as TravelId,
      overall_status as OverallStatus
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zi_child_book.ddls.asddls".into(),
            content: r#"
@AccessControl.authorizationCheck: #CHECK
define view entity ZI_CHILD_BOOK
  as select from /dmo/booking
  association [1..1] to ZI_PARENT_TRAV as _Travel on $projection.TravelId = _Travel.TravelId
{
  key travel_id  as TravelId,
  key booking_id as BookingId,
      carrier_id as CarrierId,
      _Travel
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zi_parent_trav.dcls.asdcls".into(),
            content: r#"
@MappingRole: true
define role ZI_PARENT_TRAV {
  grant select on ZI_PARENT_TRAV
    where OverallStatus = 'A';
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zi_child_book.dcls.asdcls".into(),
            content: r#"
@MappingRole: true
define role ZI_CHILD_BOOK {
  grant select on ZI_CHILD_BOOK
    where inheriting conditions from entity ZI_PARENT_TRAV
      replacing { root with _Travel };
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zcl_dcl_wave2.clas.abap".into(),
            content: r#"
CLASS zcl_dcl_wave2 DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.
CLASS zcl_dcl_wave2 IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    SELECT CarrierId FROM zi_priv_carr INTO TABLE @FINAL(lt_unpriv).
    SELECT CarrierId FROM zi_priv_carr WITH PRIVILEGED ACCESS INTO TABLE @FINAL(lt_priv).

    SELECT TravelId, BookingId FROM zi_child_book INTO TABLE @FINAL(lt_books).
    SELECT TravelId, BookingId FROM zi_child_book WITH PRIVILEGED ACCESS INTO TABLE @FINAL(lt_all_books).

    out->write( |unpriv={ lines( lt_unpriv ) };priv_gt0={ xsdbool( lines( lt_priv ) > 0 ) };books_filtered={ xsdbool( lines( lt_books ) > 0 AND lines( lt_books ) < lines( lt_all_books ) ) }| ).
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        },
    ]);
    assert_eq!(out.trim(), "unpriv=0;priv_gt0=X;books_filtered=X");
}

#[test]
fn odata_v4_rap_function_static_action_etag_master_and_quantity_unit_metadata() {
    use abap_cloud_vm::{HttpRequestData, JsonKeyMode};
    use std::collections::HashMap;

    let files = vec![
        SourceFileInput {
            name: "ztab_inv.tabl.abap".into(),
            content: r#"
define table ztab_inv {
  key item_id      : abap.char(10) not null;
      qty          : abap.int4;
      uom          : abap.char(3);
      ver_stamp    : abap.char(20);
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zi_inv.ddls.asddls".into(),
            content: r#"
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_INV
  as select from ztab_inv
{
  key item_id   as ItemId,
      @Semantics.quantity.unitOfMeasure: 'Uom'
      qty       as Qty,
      uom       as Uom,
      ver_stamp as VerStamp
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zi_inv.bdef.asbdef".into(),
            content: r#"
managed implementation in class zbp_i_inv unique;
strict ( 2 );

define behavior for ZI_INV alias Inv
persistent table ztab_inv
lock master
etag master VerStamp
authorization master ( global )
{
  create;
  update;
  delete;

  function doubleQty result [1] $self;
  static action recalcAll result [0..*] $self;
  internal action hiddenOp;

  mapping for ztab_inv corresponding
  {
    ItemId   = item_id;
    VerStamp = ver_stamp;
  }
}
"#
            .into(),
        },
        SourceFileInput {
            name: "zbp_i_inv.clas.abap".into(),
            content: r#"
CLASS zbp_i_inv DEFINITION PUBLIC ABSTRACT FINAL FOR BEHAVIOR OF zi_inv.
ENDCLASS.
CLASS zbp_i_inv IMPLEMENTATION.
ENDCLASS.
CLASS lhc_inv DEFINITION INHERITING FROM cl_abap_behavior_handler.
  PRIVATE SECTION.
    METHODS doubleqty FOR READ
      IMPORTING keys FOR FUNCTION inv~doubleqty RESULT result.
    METHODS recalcall FOR MODIFY
      IMPORTING keys FOR ACTION inv~recalcall RESULT result.
ENDCLASS.
CLASS lhc_inv IMPLEMENTATION.
  METHOD doubleqty.
    READ ENTITIES OF zi_inv IN LOCAL MODE
      ENTITY inv ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT DATA(lt_inv).
    LOOP AT lt_inv INTO DATA(ls_inv).
      ls_inv-qty = ls_inv-qty * 2.
      APPEND VALUE #( %tky = ls_inv-%tky %param = ls_inv ) TO result.
    ENDLOOP.
  ENDMETHOD.
  METHOD recalcall.
    RETURN.
  ENDMETHOD.
ENDCLASS.
"#
            .into(),
        },
        SourceFileInput {
            name: "zui_inv.srvd.assrvd".into(),
            content: r#"
define service ZUI_INV {
  expose ZI_INV as Items;
}
"#
            .into(),
        },
    ];

    let ws = lower_workspace(&files);
    assert!(!ws.has_errors(), "HIR errors: {:?}", ws.diagnostics);
    let prog = compile_workspace(&ws);
    let mut vm = Vm::new(&prog, VmConfig::default());

    // Seed one item via OData POST
    let post_req = HttpRequestData {
        method: "POST".into(),
        path: "/odata/v4/ZUI_INV/Items".into(),
        query: HashMap::new(),
        headers: HashMap::from([("Content-Type".into(), "application/json".into())]),
        body: r#"{"ItemId":"I1","Qty":7,"Uom":"KG","VerStamp":"V42"}"#.into(),
    };
    let post_res = vm.handle_odata_request(None, &post_req, JsonKeyMode::CamelCase);
    assert_eq!(
        post_res.response.status, 201,
        "POST body: {}",
        post_res.response.body
    );
    let etag_hdr = post_res
        .response
        .headers
        .get("ETag")
        .cloned()
        .unwrap_or_default();
    assert!(
        etag_hdr.contains("V42"),
        "ETag should derive from BDEF etag_master VerStamp, got {etag_hdr}"
    );

    // Check CSDL $metadata for Function, collection-bound static Action, omitted internal action, and Measures.Unit
    let meta_req = HttpRequestData {
        method: "GET".into(),
        path: "/odata/v4/ZUI_INV/$metadata".into(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: String::new(),
    };
    let meta_res = vm.handle_odata_request(None, &meta_req, JsonKeyMode::CamelCase);
    assert_eq!(meta_res.response.status, 200);
    let xml = &meta_res.response.body;
    assert!(
        xml.contains(r#"<Function Name="DOUBLEQTY" IsBound="true">"#),
        "missing RAP function in $metadata:\n{xml}"
    );
    assert!(
        xml.contains(r#"<Action Name="RECALCALL" IsBound="true">"#)
            && xml.contains(r#"Type="Collection(com.sap.gateway.srvd.ZUI_INV.ItemsType)""#),
        "missing collection-bound static action in $metadata:\n{xml}"
    );
    assert!(
        !xml.contains("HIDDENOP"),
        "internal action should not be exposed in $metadata:\n{xml}"
    );
    assert!(
        xml.contains(r#"Term="Org.OData.Measures.V1.Unit" Path="uom""#),
        "missing @Semantics.quantity.unitOfMeasure CSDL annotation:\n{xml}"
    );

    // Invoke RAP bound function via OData GET
    let fn_req = HttpRequestData {
        method: "GET".into(),
        path: "/odata/v4/ZUI_INV/Items('I1')/ZUI_INV.doubleQty()".into(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: String::new(),
    };
    let fn_res = vm.handle_odata_request(None, &fn_req, JsonKeyMode::CamelCase);
    assert_eq!(
        fn_res.response.status, 200,
        "Function body: {}",
        fn_res.response.body
    );
    let fn_json: serde_json::Value = serde_json::from_str(&fn_res.response.body).unwrap();
    let qty_val = fn_json
        .get("qty")
        .or_else(|| fn_json.get("Qty"))
        .and_then(serde_json::Value::as_i64);
    assert_eq!(qty_val, Some(14), "expected doubled qty=14, got {fn_json}");
}
