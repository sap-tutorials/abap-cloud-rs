# CAP Bookshop with ABAP Cloud Business Rules

Sample SAP CAP application demonstrating declarative ABAP Cloud scripting inside a CAP Node.js service using [`@sap-tutorials/cap-abap-cloud`](../../npm/cap-abap-cloud/).

## Project Layout

- `db/schema.cds` — CAP entities `Books` and `Orders` (with `Decimal(10, 2)` pricing and `Date` fields).
- `srv/bookshop-service.cds` — `BookshopService` annotated with:
  - `@abap.dir: 'srv/abap'`
  - `@abap.before.CREATE: 'zcl_bookshop_rules=>validate_order'` on `Orders`
  - `@abap.on: 'zcl_bookshop_rules=>submit_order'` + `@abap.tables: ['Books', 'Orders']` on `action submitOrder`
- `srv/abap/zcl_bookshop_rules.clas.abap` — Strict ABAP Cloud class implementing:
  - `validate_order`: checks quantity > 0, verifies book existence (`SELECT SINGLE ... FROM books`), and validates stock availability — raising typed `zcx_bookshop_error` (`400`) or `cx_sy_itab_line_not_found` (`404`).
  - `submit_order`: calculates commercial `TYPE p` tiered discounts (`>= 10` → 15%, `>= 5` → 10%), decrements `Books.stock` (`UPDATE books SET stock = ...`), inserts a new `Orders` row with `cl_system_uuid=>create_uuid_c36_static( )` and `cl_abap_context_info` metadata (`INSERT orders FROM @ls_order`), and returns a typed receipt structure.

## Running Verification

```bash
# Run the automated end-to-end CAP plugin & CSN bridge test suite
npm --prefix npm/cap-abap-cloud test

# Pipe real CAP CSN from `cds compile` directly into the ABAP Cloud runtime
cds compile examples/cap-abap-bookshop/srv/bookshop-service.cds --to json | node -e "
const fs = require('fs');
const csn = JSON.parse(fs.readFileSync(0, 'utf8'));
const { csnEntitiesToAbapTables, compileAbapWorkspace } = require('./npm/cap-abap-cloud');
const tables = csnEntitiesToAbapTables(csn, ['BookshopService.Books', 'BookshopService.Orders']);
const mod = compileAbapWorkspace({ dir: 'examples/cap-abap-bookshop/srv/abap', tables });
const res = mod.invoke('zcl_bookshop_rules=>submit_order', { bookId: 'B1', quantity: 10 }, {
  tables: {
    'BookshopService.Books': [{ ID: 'B1', title: 'ABAP Cloud Guide', stock: 25, price: 60.00, currency: 'EUR' }],
    'BookshopService.Orders': []
  },
  context: { uname: 'DEVELOPER' }
});
console.log(res.returning);
console.log(res.tableDeltas);
mod.dispose();
"
```
