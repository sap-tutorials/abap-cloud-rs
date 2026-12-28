# `@sap-tutorials/cap-abap-cloud`

Pure-Rust WebAssembly **ABAP Cloud Scripting Runtime & SAP CAP Plugin** powered by [`abap-cloud-rs`](https://github.com/sap-tutorials/abap-cloud-rs).

Execute strict ABAP Cloud (Language Version 5) business rules, commercial `TYPE p` decimal pricing, ABAP SQL (`SELECT`, `JOIN`, `GROUP BY`, `UPDATE`, `INSERT`, `DELETE`), Managed RAP, and `IF_HTTP_SERVICE_EXTENSION` handlers directly inside Node.js and SAP CAP services — with **zero native compilation**, **sub-millisecond cached invocations**, and **transactional CAP persistence** via `cds.ql`.

## Quick Start (SAP CAP Plugin)

1. Annotate your CAP service (`srv/bookshop-service.cds`):

```cds
@abap.dir: 'srv/abap'
service BookshopService {
  entity Books as projection on db.Books;

  @abap.before.CREATE: 'zcl_bookshop_rules=>validate_order'
  @abap.tables: ['Books']
  entity Orders as projection on db.Orders;

  @abap.on: 'zcl_bookshop_rules=>submit_order'
  @abap.tables: ['Books', 'Orders']
  action submitOrder(bookId: String, quantity: Integer) returns {
    orderId     : String;
    totalPrice  : Decimal(10, 2);
    discountPct : Integer;
    stockLeft   : Integer;
  };
}
```

2. Drop your ABAP Cloud class in `srv/abap/zcl_bookshop_rules.clas.abap` and add `@sap-tutorials/cap-abap-cloud` to `package.json`. CAP auto-discovers `cds-plugin.js`, converts your CSN entities into ABAP DDIC tables, compiles your ABAP Cloud classes once at startup, and runs every request inside a fuel-capped WASM VM — persisting `tableDeltas` atomically inside `cds.tx(req)`.

## Standalone Node.js Usage

```js
const { compileAbapWorkspace } = require('@sap-tutorials/cap-abap-cloud');

const mod = compileAbapWorkspace({
  dir: './srv/abap',
  tables: [/* optional ExternalTableDef[] */],
});

const res = mod.invoke('zcl_bookshop_rules=>submit_order', {
  bookId: 'B1',
  quantity: 5,
}, {
  tables: { Books: [{ ID: 'B1', title: 'Clean ABAP', stock: 20, price: 40.00 }], Orders: [] },
  context: { uname: 'ALICE' },
});

console.log(res.returning, res.tableDeltas);
mod.dispose();
```

## Documentation & Example

- Full architecture, API reference, CAP CSN type mapping, and `abap-cloud-serve` guide: [`docs/MICROSERVICE_RUNTIME.md`](../../docs/MICROSERVICE_RUNTIME.md)
- Complete SAP CAP Bookshop example: [`examples/cap-abap-bookshop/`](../../examples/cap-abap-bookshop/)

## Sandbox Boundaries & Licensing

This package is an **experimental, non-production developer prototyping & learning runtime** subject to all compile-time sandbox ceilings of `abap-cloud-rs` (fuel, heap, workspace size, DB row cap, and SAP-reserved namespace enforcement). It is **not** a production ABAP Application Server and cannot execute SAP S/4HANA standard code.

Licensed under the **SAP Developer License Agreement (Version 3.2)** — see [`LICENSE`](LICENSE).
