CLASS zcl_bench_templates DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS run RETURNING VALUE(rv_total_len) TYPE i.
ENDCLASS.

CLASS zcl_bench_templates IMPLEMENTATION.
  METHOD run.
    DATA lv_total TYPE i VALUE 0.
    DATA lv_tag TYPE string.
    DATA lv_line TYPE string.
    DO 2000 TIMES.
      lv_tag = SWITCH string( sy-index MOD 3
        WHEN 0 THEN 'alpha'
        WHEN 1 THEN 'beta'
        ELSE 'gamma' ).
      lv_line = |Row #{ sy-index WIDTH = 5 ALIGN = RIGHT PAD = '0' } [{ to_upper( lv_tag ) }] val={ sy-index * 7 }|.
      lv_total = lv_total + strlen( lv_line ).
    ENDDO.
    rv_total_len = lv_total.
  ENDMETHOD.
ENDCLASS.
