using { my.bookshop as db } from '../db/schema';

@abap.dir: 'srv/abap'
service BookshopService {
  entity Books as projection on db.Books;

  @abap.before.CREATE: 'zcl_bookshop_rules=>validate_order'
  @abap.tables: ['Books']
  entity Orders as projection on db.Orders;

  @abap.on: 'zcl_bookshop_rules=>submit_order'
  @abap.tables: ['Books', 'Orders']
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
