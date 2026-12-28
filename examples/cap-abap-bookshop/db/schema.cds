namespace my.bookshop;

entity Books {
  key ID    : String(36);
      title : String(120);
      stock : Integer;
      price : Decimal(10, 2);
      currency : String(5);
}

entity Orders {
  key ID          : String(36);
      book_ID     : String(36);
      quantity    : Integer;
      discountPct : Integer;
      totalPrice  : Decimal(10, 2);
      orderedBy   : String(40);
      orderedOn   : Date;
}
