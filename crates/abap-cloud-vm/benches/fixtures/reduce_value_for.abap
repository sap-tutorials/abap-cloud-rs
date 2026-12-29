CLASS zcl_bench_comprehension DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    TYPES: BEGIN OF ty_row,
             id     TYPE i,
             amount TYPE i,
             weight TYPE i,
             active TYPE abap_bool,
           END OF ty_row,
           tt_rows TYPE STANDARD TABLE OF ty_row WITH EMPTY KEY.
    CLASS-METHODS run RETURNING VALUE(rv_total) TYPE int8.
ENDCLASS.

CLASS zcl_bench_comprehension IMPLEMENTATION.
  METHOD run.
    DATA(lt_rows) = VALUE tt_rows(
      FOR lv_i = 1 UNTIL lv_i > 1500
      ( id     = lv_i
        amount = ( lv_i MOD 97 ) + 1
        weight = ( lv_i MOD 5 ) + 1
        active = COND abap_bool( WHEN lv_i MOD 3 <> 0 THEN abap_true ELSE abap_false ) ) ).

    rv_total = REDUCE int8(
      INIT lv_acc = CONV int8( 0 )
      FOR ls_r IN lt_rows WHERE ( active = abap_true )
      NEXT lv_acc = lv_acc + ls_r-amount * ls_r-weight + abs( ls_r-amount - 50 ) ).
  ENDMETHOD.
ENDCLASS.
