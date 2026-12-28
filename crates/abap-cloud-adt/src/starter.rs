//! Pre-seeded educational starter objects for ephemeral ABAP Cloud Playground ADT sessions.

/// Starter class implementing `if_oo_adt_classrun` (runnable via `F9` in VS Code ADT)
/// with a query against the pre-seeded `/DMO/FLIGHT` reference dataset.
pub const STARTER_HELLO_CLASS_MAIN: &str = r#"CLASS zcl_demo_hello DEFINITION
  PUBLIC
  FINAL
  CREATE PUBLIC.

  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    CLASS-METHODS greet
      IMPORTING iv_name          TYPE string
      RETURNING VALUE(rv_result) TYPE string.
ENDCLASS.

CLASS zcl_demo_hello IMPLEMENTATION.
  METHOD greet.
    rv_result = |Hello, { iv_name }! Welcome to ABAP Cloud Playground.|.
  ENDMETHOD.

  METHOD if_oo_adt_classrun~main.
    out->write( greet( `ABAP Cloud Developer` ) ).

    SELECT carrier_id, connection_id, flight_date, price, currency_code
      FROM /dmo/flight
      INTO TABLE @FINAL(lt_flights)
      UP TO 5 ROWS.

    out->write( |Found { lines( lt_flights ) } sample flights from /DMO/FLIGHT:| ).
    out->write( lt_flights ).
  ENDMETHOD.
ENDCLASS.
"#;

/// Starter ABAP Unit test include for `ZCL_DEMO_HELLO`.
pub const STARTER_HELLO_CLASS_TESTS: &str = r#"CLASS ltcl_demo_hello DEFINITION FINAL FOR TESTING
  DURATION SHORT
  RISK LEVEL HARMLESS.

  PRIVATE SECTION.
    METHODS test_greet FOR TESTING.
ENDCLASS.

CLASS ltcl_demo_hello IMPLEMENTATION.
  METHOD test_greet.
    cl_abap_unit_assert=>assert_equals(
      act = zcl_demo_hello=>greet( `VS Code` )
      exp = `Hello, VS Code! Welcome to ABAP Cloud Playground.` ).
  ENDMETHOD.
ENDCLASS.
"#;

/// Starter executable ABAP CDS View Entity over `/DMO/FLIGHT` and `/DMO/CARRIER`.
pub const STARTER_FLIGHT_DDLS: &str = r#"@AccessControl.authorizationCheck: #NOT_REQUIRED
@EndUserText.label: 'Demo Flight View Entity'
define view entity ZI_DEMO_FLIGHT
  as select from /dmo/flight as Flight
    inner join   /dmo/carrier as Carrier
      on Flight.carrier_id = Carrier.carrier_id
{
  key Flight.carrier_id     as CarrierId,
  key Flight.connection_id  as ConnectionId,
  key Flight.flight_date    as FlightDate,
      Carrier.name          as CarrierName,
      Flight.price          as Price,
      Flight.currency_code  as CurrencyCode,
      Flight.seats_max      as SeatsMax,
      Flight.seats_occupied as SeatsOccupied
}
"#;
