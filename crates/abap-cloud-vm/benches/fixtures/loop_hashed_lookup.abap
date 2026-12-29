CLASS zcl_bench_hashed DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    TYPES: BEGIN OF ty_rate,
             code   TYPE string,
             factor TYPE i,
           END OF ty_rate,
           tt_rates TYPE HASHED TABLE OF ty_rate WITH UNIQUE KEY code,
           BEGIN OF ty_item,
             id         TYPE i,
             code       TYPE string,
             qty        TYPE i,
             unit_price TYPE i,
           END OF ty_item,
           tt_items TYPE STANDARD TABLE OF ty_item WITH EMPTY KEY.
    CLASS-METHODS run RETURNING VALUE(rv_total) TYPE int8.
ENDCLASS.

CLASS zcl_bench_hashed IMPLEMENTATION.
  METHOD run.
    DATA lt_rates TYPE tt_rates.
    DATA ls_rate TYPE ty_rate.
    DO 50 TIMES.
      ls_rate-code = |C{ sy-index WIDTH = 2 ALIGN = RIGHT PAD = '0' }|.
      ls_rate-factor = 100 + ( sy-index MOD 13 ) * 5.
      INSERT ls_rate INTO TABLE lt_rates.
    ENDDO.

    DATA lt_items TYPE tt_items.
    DATA ls_item TYPE ty_item.
    DO 1500 TIMES.
      DATA(lv_idx) = ( sy-index MOD 50 ) + 1.
      ls_item-id = sy-index.
      ls_item-code = |C{ lv_idx WIDTH = 2 ALIGN = RIGHT PAD = '0' }|.
      ls_item-qty = ( sy-index MOD 9 ) + 1.
      ls_item-unit_price = 10 + ( sy-index MOD 40 ).
      APPEND ls_item TO lt_items.
    ENDDO.

    DATA lv_sum TYPE int8 VALUE 0.
    LOOP AT lt_items INTO ls_item.
      ls_rate = lt_rates[ code = ls_item-code ].
      DATA(lv_line) = ls_item-qty * ls_item-unit_price * ls_rate-factor.
      lv_sum = lv_sum + COND int8( WHEN lv_line > 50000 THEN lv_line - 500 ELSE lv_line ).
    ENDLOOP.
    rv_total = lv_sum.
  ENDMETHOD.
ENDCLASS.
