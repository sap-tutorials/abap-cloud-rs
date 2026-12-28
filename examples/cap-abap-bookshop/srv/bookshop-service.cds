using { my.bookshop as db } from '../db/schema';

@abap.dir: 'srv/abap'
service BookshopService {
  entity Books as projection on db.Books actions {
    @abap.on: 'zcl_bookshop_rules=>restock_book'
    @abap.tables: ['Books[ID=$params.ID]']
    action restock(amount: Integer) returns {
      id    : String;
      title : String;
      stock : Integer;
    };
  };

  @abap.before.CREATE: 'zcl_bookshop_rules=>validate_order'
  @abap.tables: ['Books[ID=book_ID]']
  entity Orders as projection on db.Orders;

  @abap.on: 'zcl_bookshop_rules=>submit_order'
  @abap.tables: ['Books[ID=bookId]', 'Orders:write']
  action submitOrder(
    bookId   : String,
    quantity : Integer
  ) returns {
    orderId     : String;
    bookTitle   : String;
    quantity    : Integer;
    discountPct : Integer;
    totalPrice  : Decimal(10, 2);
    stockLeft   : Integer;
    orderedBy   : String;
    orderedOn   : Date;
  };
}
