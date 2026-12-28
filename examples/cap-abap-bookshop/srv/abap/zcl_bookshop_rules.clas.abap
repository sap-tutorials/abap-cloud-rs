CLASS zcx_bookshop_error DEFINITION
  PUBLIC
  INHERITING FROM cx_static_check
  FINAL
  CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS constructor IMPORTING iv_text TYPE string.
    METHODS get_text REDEFINITION.
  PRIVATE SECTION.
    DATA mv_text TYPE string.
ENDCLASS.

CLASS zcx_bookshop_error IMPLEMENTATION.
  METHOD constructor.
    super->constructor( ).
    mv_text = iv_text.
  ENDMETHOD.

  METHOD get_text.
    result = mv_text.
  ENDMETHOD.
ENDCLASS.

CLASS zcl_bookshop_rules DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    TYPES: BEGIN OF ty_receipt,
             order_id     TYPE string,
             book_title   TYPE string,
             quantity     TYPE i,
             discount_pct TYPE i,
             total_price  TYPE p LENGTH 8 DECIMALS 2,
             stock_left   TYPE i,
             ordered_by   TYPE string,
             ordered_on   TYPE d,
           END OF ty_receipt.

    TYPES: BEGIN OF ty_order_check,
             book_id  TYPE string,
             quantity TYPE i,
           END OF ty_order_check.

    TYPES: BEGIN OF ty_restock_res,
             id    TYPE string,
             title TYPE string,
             stock TYPE i,
           END OF ty_restock_res.

    CLASS-METHODS validate_order
      IMPORTING is_order TYPE ty_order_check
      RAISING   zcx_bookshop_error.

    CLASS-METHODS restock_book
      IMPORTING iv_id     TYPE string
                iv_amount TYPE i
      RETURNING VALUE(rs_book) TYPE ty_restock_res
      RAISING   zcx_bookshop_error.

    CLASS-METHODS submit_order
      IMPORTING iv_book_id  TYPE string
                iv_quantity TYPE i
                out         TYPE REF TO if_oo_adt_classrun_out OPTIONAL
      RETURNING VALUE(rs_receipt) TYPE ty_receipt
      RAISING   zcx_bookshop_error.
ENDCLASS.

CLASS zcl_bookshop_rules IMPLEMENTATION.
  METHOD validate_order.
    IF is_order-quantity <= 0.
      RAISE EXCEPTION NEW zcx_bookshop_error( iv_text = `Order quantity must be greater than zero.` ).
    ENDIF.

    SELECT SINGLE id, stock
      FROM books
      WHERE id = @is_order-book_id
      INTO @DATA(ls_book).
    IF sy-subrc <> 0.
      RAISE EXCEPTION TYPE cx_sy_itab_line_not_found.
    ENDIF.

    IF ls_book-stock < is_order-quantity.
      RAISE EXCEPTION NEW zcx_bookshop_error(
        iv_text = |Insufficient stock for book { is_order-book_id }: available { ls_book-stock }, requested { is_order-quantity }.|
      ).
    ENDIF.
  ENDMETHOD.

  METHOD restock_book.
    IF iv_amount <= 0.
      RAISE EXCEPTION NEW zcx_bookshop_error( iv_text = `Restock amount must be greater than zero.` ).
    ENDIF.
    SELECT SINGLE id, title, stock
      FROM books
      WHERE id = @iv_id
      INTO @DATA(ls_book).
    IF sy-subrc <> 0.
      RAISE EXCEPTION TYPE cx_sy_itab_line_not_found.
    ENDIF.
    DATA(lv_updated) = ls_book-stock + iv_amount.
    UPDATE books SET stock = @lv_updated WHERE id = @iv_id.
    rs_book = VALUE ty_restock_res(
      id    = ls_book-id
      title = ls_book-title
      stock = lv_updated
    ).
  ENDMETHOD.

  METHOD submit_order.
    IF iv_quantity <= 0.
      RAISE EXCEPTION NEW zcx_bookshop_error( iv_text = `Quantity must be positive.` ).
    ENDIF.

    SELECT SINGLE id, title, stock, price
      FROM books
      WHERE id = @iv_book_id
      INTO @DATA(ls_book).
    IF sy-subrc <> 0.
      RAISE EXCEPTION TYPE cx_sy_itab_line_not_found.
    ENDIF.

    IF ls_book-stock < iv_quantity.
      RAISE EXCEPTION NEW zcx_bookshop_error(
        iv_text = |Only { ls_book-stock } copies of "{ ls_book-title }" left in stock.|
      ).
    ENDIF.

    " Exact commercial decimal pricing with tiered volume discount
    DATA(lv_discount) = COND i(
      WHEN iv_quantity >= 10 THEN 15
      WHEN iv_quantity >= 5  THEN 10
      ELSE 0
    ).
    DATA(lv_gross) = ls_book-price * iv_quantity.
    DATA(lv_net)   = lv_gross - ( lv_gross * lv_discount / 100 ).
    DATA(lv_new_stock) = ls_book-stock - iv_quantity.

    UPDATE books SET stock = @lv_new_stock WHERE id = @iv_book_id.

    DATA(lv_order_id) = cl_system_uuid=>create_uuid_c36_static( ).
    DATA(lv_user)     = cl_abap_context_info=>get_user_technical_name( ).
    DATA(lv_today)    = cl_abap_context_info=>get_system_date( ).

    DATA ls_order TYPE orders.
    ls_order-id           = lv_order_id.
    ls_order-book_id      = iv_book_id.
    ls_order-quantity     = iv_quantity.
    ls_order-discount_pct = lv_discount.
    ls_order-total_price  = lv_net.
    ls_order-ordered_by   = lv_user.
    ls_order-ordered_on   = lv_today.
    INSERT orders FROM @ls_order.

    out->write( |Created order { lv_order_id } for { lv_user }: { iv_quantity }x { ls_book-title } = { lv_net }| ).

    rs_receipt = VALUE ty_receipt(
      order_id     = lv_order_id
      book_title   = ls_book-title
      quantity     = iv_quantity
      discount_pct = lv_discount
      total_price  = lv_net
      stock_left   = lv_new_stock
      ordered_by   = lv_user
      ordered_on   = lv_today
    ).
  ENDMETHOD.
ENDCLASS.
