CLASS zcl_bench_arith DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS run RETURNING VALUE(rv_result) TYPE int8.
ENDCLASS.

CLASS zcl_bench_arith IMPLEMENTATION.
  METHOD run.
    DATA lv_acc TYPE int8 VALUE 0.
    DATA lv_sign TYPE int8 VALUE 1.
    DATA lv_term TYPE int8 VALUE 0.
    DO 5000 TIMES.
      lv_term = sy-index * 3 + ( sy-index MOD 7 ) - 2.
      lv_sign = COND int8( WHEN sy-index MOD 2 = 0 THEN 1 ELSE -1 ).
      lv_acc = lv_acc + lv_sign * abs( lv_term ) + ( sy-index DIV 5 ).
    ENDDO.
    rv_result = lv_acc.
  ENDMETHOD.
ENDCLASS.
