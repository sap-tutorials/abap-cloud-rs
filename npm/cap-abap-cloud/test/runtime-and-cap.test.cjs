'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const {
  AbapCompileError,
  AbapRuntimeError,
  compileAbapWorkspace,
  createCapHandler,
  csnEntitiesToAbapTables,
  parseTableSpec,
  watchAbapWorkspace,
  wireCapService,
} = require('../index.cjs');

const BOOKSHOP_DIR = path.resolve(
  __dirname,
  '../../../examples/cap-abap-bookshop/srv/abap',
);

test('Node.js SDK: compile once, invoke repeatedly with real UUIDs & UTC clock', () => {
  const mod = compileAbapWorkspace({
    files: [
      {
        name: 'zcl_tax.clas.abap',
        content: `
CLASS zcl_tax DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    TYPES ty_amount TYPE p LENGTH 8 DECIMALS 2.
    TYPES: BEGIN OF ty_res,
             id    TYPE string,
             gross TYPE ty_amount,
             today TYPE d,
             user  TYPE string,
           END OF ty_res.
    CLASS-METHODS apply_vat
      IMPORTING iv_net  TYPE ty_amount
                iv_rate TYPE i
      RETURNING VALUE(rs) TYPE ty_res.
ENDCLASS.
CLASS zcl_tax IMPLEMENTATION.
  METHOD apply_vat.
    rs = VALUE ty_res(
      id    = cl_system_uuid=>create_uuid_c36_static( )
      gross = iv_net + ( iv_net * iv_rate / 100 )
      today = cl_abap_context_info=>get_system_date( )
      user  = cl_abap_context_info=>get_user_technical_name( )
    ).
  ENDMETHOD.
ENDCLASS.
`,
      },
    ],
  });

  try {
    const r1 = mod.invoke('zcl_tax=>apply_vat', { net: 100, rate: 19 }, { context: { uname: 'BOB' } });
    const r2 = mod.invoke('zcl_tax=>apply_vat', { net: 50.5, rate: 10 }, { context: { uname: 'SUE' } });

    assert.equal(r1.ok, true);
    assert.equal(r1.returning.gross, 119);
    assert.equal(r1.returning.user, 'BOB');
    assert.match(r1.returning.today, /^\d{4}-\d{2}-\d{2}$/);
    assert.equal(r2.returning.gross, 55.55);
    assert.notEqual(r1.returning.id, r2.returning.id, 'UUIDs must differ across invocations');
  } finally {
    mod.dispose();
  }
});

test('Node.js SDK: Gatekeeper rejects classic ABAP with AbapCompileError', () => {
  assert.throws(
    () =>
      compileAbapWorkspace({
        files: [{ name: 'z_bad.abap', content: "WRITE 'classic R/3'." }],
      }),
    (err) => {
      assert.ok(err instanceof AbapCompileError);
      assert.ok(err.diagnostics.some((d) => d.code === 'CLOUD_NO_WRITE'));
      return true;
    },
  );
});

test('Node.js SDK: IF_HTTP_SERVICE_EXTENSION & Express middleware bridge', () => {
  const mod = compileAbapWorkspace({
    files: [
      {
        name: 'zcl_ping_http.clas.abap',
        content: `
CLASS zcl_ping_http DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_http_service_extension.
ENDCLASS.
CLASS zcl_ping_http IMPLEMENTATION.
  METHOD if_http_service_extension~handle_request.
    response->set_status( i_code = 200 ).
    response->set_content_type( 'application/json' ).
    response->set_text( |\\{"ok":true,"path":"{ request->get_uri_path( ) }","who":"{ cl_abap_context_info=>get_user_technical_name( ) }"\\}| ).
  ENDMETHOD.
ENDCLASS.
`,
      },
    ],
  });

  try {
    const mw = mod.expressMiddleware();
    let sentStatus = 0;
    const sentHeaders = {};
    let sentBody = '';
    mw(
      {
        method: 'GET',
        path: '/abap/ping',
        query: {},
        headers: { 'x-user': 'EXPRESS_DEV' },
        body: '',
      },
      {
        status(c) {
          sentStatus = c;
        },
        setHeader(k, v) {
          sentHeaders[k] = v;
        },
        send(b) {
          sentBody = b;
        },
      },
    );

    assert.equal(sentStatus, 200);
    assert.equal(sentHeaders['Content-Type'], 'application/json');
    assert.deepEqual(JSON.parse(sentBody), {
      ok: true,
      path: '/abap/ping',
      who: 'EXPRESS_DEV',
    });
  } finally {
    mod.dispose();
  }
});

test('CAP Plugin + CSN Bridge: BookshopService @abap.on & @abap.before.CREATE end-to-end with transactional deltas', async () => {
  // Simulated CAP CSN service entities (matching examples/cap-abap-bookshop/srv/bookshop-service.cds)
  const BooksEntity = {
    kind: 'entity',
    name: 'BookshopService.Books',
    elements: {
      ID: { key: true, type: 'cds.String', length: 36 },
      title: { type: 'cds.String', length: 120 },
      stock: { type: 'cds.Integer' },
      price: { type: 'cds.Decimal', precision: 10, scale: 2 },
      currency: { type: 'cds.String', length: 5 },
      author: { type: 'cds.Association', target: 'Authors' }, // non-scalar: skipped cleanly
    },
  };

  const OrdersEntity = {
    kind: 'entity',
    name: 'BookshopService.Orders',
    '@abap.before.CREATE': 'zcl_bookshop_rules=>validate_order',
    '@abap.tables': ['Books'],
    elements: {
      ID: { key: true, type: 'cds.String', length: 36 },
      book_ID: { type: 'cds.String', length: 36 },
      quantity: { type: 'cds.Integer' },
      discountPct: { type: 'cds.Integer' },
      totalPrice: { type: 'cds.Decimal', precision: 10, scale: 2 },
      orderedBy: { type: 'cds.String', length: 40 },
      orderedOn: { type: 'cds.Date' },
    },
  };

  // Verify CSN -> ABAP DDIC table bridge
  const abapTables = csnEntitiesToAbapTables({ Books: BooksEntity, Orders: OrdersEntity });
  assert.equal(abapTables.length, 2);
  const booksTbl = abapTables.find((t) => t.name === 'BOOKS');
  assert.equal(booksTbl.externalName, 'BookshopService.Books');
  assert.deepEqual(booksTbl.keyFields, ['ID']);
  assert.ok(!booksTbl.columns.some((c) => c.name === 'AUTHOR'));
  const priceCol = booksTbl.columns.find((c) => c.name === 'PRICE');
  assert.equal(priceCol.type, 'packed');
  assert.equal(priceCol.decimals, 2);

  // In-memory mock CAP database & cds.ql runtime to verify exact transactional persistence
  const dbStore = {
    'BookshopService.Books': [
      { ID: 'B1', title: 'Clean ABAP Cloud', stock: 12, price: 50.0, currency: 'EUR' },
      { ID: 'B2', title: 'CAP in Action', stock: 2, price: 40.0, currency: 'EUR' },
    ],
    'BookshopService.Orders': [],
  };

  const cdsMock = {
    root: path.resolve(__dirname, '../../../examples/cap-abap-bookshop'),
    env: { abap: { dir: 'srv/abap', maxFuel: 250_000, seedDmo: false } },
    ql: {
      SELECT: {
        from(entity) {
          return { op: 'SELECT', entity: entity.name };
        },
      },
      INSERT: {
        into(entity) {
          return {
            entries(rows) {
              return { op: 'INSERT', entity: entity.name, rows };
            },
          };
        },
      },
      UPDATE(entity) {
        return {
          set(data) {
            return {
              where(filter) {
                return { op: 'UPDATE', entity: entity.name, data, filter };
              },
            };
          },
        };
      },
      DELETE: {
        from(entity) {
          return {
            where(filter) {
              return { op: 'DELETE', entity: entity.name, filter };
            },
          };
        },
      },
    },
    tx() {
      return {
        async run(q) {
          const rows = dbStore[q.entity];
          if (q.op === 'SELECT') return rows.map((r) => ({ ...r }));
          if (q.op === 'INSERT') {
            for (const r of q.rows) rows.push({ ...r });
            return q.rows.length;
          }
          if (q.op === 'UPDATE') {
            let cnt = 0;
            for (const r of rows) {
              if (Object.entries(q.filter).every(([k, v]) => r[k] === v)) {
                Object.assign(r, q.data);
                cnt++;
              }
            }
            return cnt;
          }
          if (q.op === 'DELETE') {
            const before = rows.length;
            dbStore[q.entity] = rows.filter(
              (r) => !Object.entries(q.filter).every(([k, v]) => r[k] === v),
            );
            return before - dbStore[q.entity].length;
          }
          throw new Error(`Unsupported query ${q.op}`);
        },
      };
    },
  };

  const registered = { before: [], on: [], after: [] };
  const srvMock = {
    name: 'BookshopService',
    definition: { '@abap.dir': 'srv/abap' },
    entities: { Books: BooksEntity, Orders: OrdersEntity },
    operations: {
      submitOrder: {
        '@abap.on': 'zcl_bookshop_rules=>submit_order',
        '@abap.tables': ['Books', 'Orders'],
      },
    },
    before(event, entity, fn) {
      registered.before.push({ event, entity, fn });
    },
    on(event, entityOrFn, maybeFn) {
      const fn = typeof entityOrFn === 'function' ? entityOrFn : maybeFn;
      const entity = typeof entityOrFn === 'function' ? null : entityOrFn;
      registered.on.push({ event, entity, fn });
    },
    after(event, entity, fn) {
      registered.after.push({ event, entity, fn });
    },
  };

  const wired = wireCapService(cdsMock, srvMock, { dir: BOOKSHOP_DIR });
  assert.ok(wired, 'expected BookshopService to be wired');
  assert.equal(registered.on.length, 1);
  assert.equal(registered.before.length, 1);

  try {
    // 1. Execute `submitOrder(bookId: 'B1', quantity: 5)` -> 10% tier discount!
    const submitHandler = registered.on[0].fn;
    const receipt = await submitHandler({
      data: { bookId: 'B1', quantity: 5 },
      user: { id: 'ALICE', locale: 'en' },
      tenant: 't01',
      reject(status, msg) {
        throw Object.assign(new Error(msg), { status });
      },
    });

    assert.equal(receipt.bookTitle, 'Clean ABAP Cloud');
    assert.equal(receipt.discountPct, 10);
    assert.equal(receipt.totalPrice, 225); // 5 * 50.00 * 0.90
    assert.equal(receipt.stockLeft, 7);
    assert.equal(receipt.orderedBy, 'ALICE');
    assert.match(receipt.orderId, /^[0-9a-f-]{36}$/i);

    // Verify CAP dbStore was updated atomically via cds.ql UPDATE + INSERT!
    assert.equal(dbStore['BookshopService.Books'][0].stock, 7);
    assert.equal(dbStore['BookshopService.Orders'].length, 1);
    assert.equal(dbStore['BookshopService.Orders'][0].book_ID, 'B1');
    assert.equal(dbStore['BookshopService.Orders'][0].totalPrice, 225);

    // 2. Verify `@abap.before.CREATE` validation rejects out-of-stock orders with HTTP 400
    const validateHandler = registered.before[0].fn;
    let rejected = null;
    await validateHandler({
      data: { book_ID: 'B2', quantity: 99 },
      user: { id: 'ALICE' },
      reject(status, msg) {
        rejected = { status, msg };
      },
    });
    assert.ok(rejected, 'expected out-of-stock order to be rejected');
    assert.equal(rejected.status, 400);
    assert.match(rejected.msg, /Insufficient stock/);

    // 3. Verify missing book maps `CX_SY_ITAB_LINE_NOT_FOUND` -> HTTP 404
    let notFound = null;
    await validateHandler({
      data: { book_ID: 'DOES_NOT_EXIST', quantity: 1 },
      user: { id: 'ALICE' },
      reject(status, msg) {
        notFound = { status, msg };
      },
    });
    assert.ok(notFound);
    assert.equal(notFound.status, 404);
  } finally {
    wired.module.dispose();
  }
});

test('Phase 2: Selective WHERE pushdown, write-only skip, auto table discovery, and bound actions', async () => {
  assert.deepEqual(parseTableSpec('Books[ID=bookId]'), {
    entity: 'Books',
    mode: 'readwrite',
    where: { ID: 'bookId' },
    limit: null,
  });
  assert.deepEqual(parseTableSpec('Orders:write'), {
    entity: 'Orders',
    mode: 'write',
    where: null,
    limit: null,
  });

  const BooksEntity = {
    kind: 'entity',
    name: 'BookshopService.Books',
    elements: {
      ID: { key: true, type: 'cds.String', length: 36 },
      title: { type: 'cds.String', length: 120 },
      stock: { type: 'cds.Integer' },
      price: { type: 'cds.Decimal', precision: 10, scale: 2 },
      currency: { type: 'cds.String', length: 5 },
    },
    actions: {
      restock: {
        '@abap.on': 'zcl_bookshop_rules=>restock_book',
        '@abap.tables': ['Books[ID=$params.ID]'],
      },
    },
  };
  const OrdersEntity = {
    kind: 'entity',
    name: 'BookshopService.Orders',
    elements: {
      ID: { key: true, type: 'cds.String', length: 36 },
      book_ID: { type: 'cds.String', length: 36 },
      quantity: { type: 'cds.Integer' },
      discountPct: { type: 'cds.Integer' },
      totalPrice: { type: 'cds.Decimal', precision: 10, scale: 2 },
      orderedBy: { type: 'cds.String', length: 40 },
      orderedOn: { type: 'cds.Date' },
    },
  };

  const dbStore = {
    'BookshopService.Books': [
      { ID: 'B1', title: 'Clean ABAP Cloud', stock: 10, price: 50.0, currency: 'EUR' },
      { ID: 'B2', title: 'CAP in Action', stock: 5, price: 40.0, currency: 'EUR' },
    ],
    'BookshopService.Orders': [
      { ID: 'EXISTING', book_ID: 'B2', quantity: 1, discountPct: 0, totalPrice: 40, orderedBy: 'X', orderedOn: '2026-01-01' },
    ],
  };

  const recordedQueries = [];
  const cdsMock = {
    root: path.resolve(__dirname, '../../../examples/cap-abap-bookshop'),
    env: { abap: { dir: 'srv/abap', maxFuel: 250_000, seedDmo: false } },
    ql: {
      SELECT: {
        from(entity) {
          const q = { op: 'SELECT', entity: entity.name, whereFilter: null, limitVal: null };
          q.where = (f) => {
            q.whereFilter = f;
            return q;
          };
          q.limit = (n) => {
            q.limitVal = n;
            return q;
          };
          return q;
        },
      },
      INSERT: {
        into(entity) {
          return {
            entries(rows) {
              return { op: 'INSERT', entity: entity.name, rows };
            },
          };
        },
      },
      UPDATE(entity) {
        return {
          set(data) {
            return {
              where(filter) {
                return { op: 'UPDATE', entity: entity.name, data, filter };
              },
            };
          },
        };
      },
      DELETE: {
        from(entity) {
          return {
            where(filter) {
              return { op: 'DELETE', entity: entity.name, filter };
            },
          };
        },
      },
    },
    tx() {
      return {
        async run(q) {
          recordedQueries.push(q);
          const rows = dbStore[q.entity];
          if (q.op === 'SELECT') {
            let out = rows.map((r) => ({ ...r }));
            if (q.whereFilter) {
              out = out.filter((r) =>
                Object.entries(q.whereFilter).every(([k, v]) => r[k] === v),
              );
            }
            if (q.limitVal) out = out.slice(0, q.limitVal);
            return out;
          }
          if (q.op === 'INSERT') {
            for (const r of q.rows) rows.push({ ...r });
            return q.rows.length;
          }
          if (q.op === 'UPDATE') {
            let cnt = 0;
            for (const r of rows) {
              if (Object.entries(q.filter).every(([k, v]) => r[k] === v)) {
                Object.assign(r, q.data);
                cnt++;
              }
            }
            return cnt;
          }
          return 0;
        },
      };
    },
  };

  const handlers = {};
  const srvMock = {
    name: 'BookshopService',
    definition: { '@abap.dir': 'srv/abap' },
    entities: { Books: BooksEntity, Orders: OrdersEntity },
    operations: {
      // Scoped WHERE pushdown + explicit `:write` skip
      submitScoped: {
        '@abap.on': 'zcl_bookshop_rules=>submit_order',
        '@abap.tables': ['Books[ID=bookId]', 'Orders:write'],
      },
      // NO `@abap.tables` declared at all -> auto-discovered via static WASM `reads`/`writes`!
      submitAuto: {
        '@abap.on': 'zcl_bookshop_rules=>submit_order',
      },
    },
    before() {},
    on(event, entityOrFn, maybeFn) {
      handlers[event] = typeof entityOrFn === 'function' ? entityOrFn : maybeFn;
    },
    after() {},
  };

  const wired = wireCapService(cdsMock, srvMock, { dir: BOOKSHOP_DIR });
  try {
    // Verify static table-access metadata exposed by WASM
    const access = wired.module.getMethodTableAccess('zcl_bookshop_rules=>submit_order');
    assert.deepEqual(access, { reads: ['BOOKS'], writes: ['BOOKS', 'ORDERS'] });

    // 1. Scoped pushdown: SELECT on Books MUST include `{ ID: 'B1' }` and NEVER SELECT Orders!
    recordedQueries.length = 0;
    const r1 = await handlers.submitScoped({
      data: { bookId: 'B1', quantity: 2 },
      user: { id: 'ALICE' },
    });
    assert.equal(r1.stockLeft, 8);
    const selects1 = recordedQueries.filter((q) => q.op === 'SELECT');
    assert.equal(selects1.length, 1, 'Orders:write must NOT issue a SELECT');
    assert.equal(selects1[0].entity, 'BookshopService.Books');
    assert.deepEqual(selects1[0].whereFilter, { ID: 'B1' });
    // Existing order untouched, new order appended
    assert.equal(dbStore['BookshopService.Orders'].length, 2);

    // 2. Auto-discovered tables (no @abap.tables annotation): reads ONLY Books, skips Orders!
    recordedQueries.length = 0;
    const r2 = await handlers.submitAuto({
      data: { bookId: 'B2', quantity: 1 },
      user: { id: 'BOB' },
    });
    assert.equal(r2.stockLeft, 4);
    const selects2 = recordedQueries.filter((q) => q.op === 'SELECT');
    assert.equal(selects2.length, 1);
    assert.equal(selects2[0].entity, 'BookshopService.Books');
    assert.equal(dbStore['BookshopService.Orders'].length, 3);

    // 3. Bound action `Books(ID='B1')/restock(amount=15)` extracts key from `req.params`
    recordedQueries.length = 0;
    const r3 = await handlers.restock({
      params: [{ ID: 'B1' }],
      data: { amount: 15 },
      user: { id: 'ADMIN' },
    });
    assert.equal(r3.id, 'B1');
    assert.equal(r3.stock, 23); // 8 + 15
    assert.equal(dbStore['BookshopService.Books'][0].stock, 23);
    const selects3 = recordedQueries.filter((q) => q.op === 'SELECT');
    assert.deepEqual(selects3[0].whereFilter, { ID: 'B1' });
  } finally {
    wired.module.dispose();
  }
});

test('Phase 2: Dev hot-reload (watchAbapWorkspace) and parameterized SQL compiler (compileSql)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'abap-watch-'));
  const abapFile = path.join(tmpDir, 'zcl_live.clas.abap');
  const cdsFile = path.join(tmpDir, 'zi_live_flights.ddls.asddls');

  try {
    fs.writeFileSync(
      abapFile,
      `
CLASS zcl_live DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS version RETURNING VALUE(rv) TYPE i.
ENDCLASS.
CLASS zcl_live IMPLEMENTATION.
  METHOD version.
    rv = 1.
  ENDMETHOD.
ENDCLASS.
`,
    );
    fs.writeFileSync(
      cdsFile,
      `
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_Live_Flights
  with parameters p_curr : abap.cuky(5)
  as select from /dmo/flight as f
{
  key f.carrier_id as CarrierId,
      sum( f.price ) as TotalPrice
}
where f.currency_code = $parameters.p_curr
group by f.carrier_id
`,
    );

    const live = watchAbapWorkspace({ dir: tmpDir });
    try {
      const pid1 = live.programId;
      assert.equal(live.invoke('zcl_live=>version').returning, 1);

      // Verify compileSql across Postgres & HANA dialects
      const pg = live.compileSql('ZI_Live_Flights', {
        dialect: 'postgres',
        params: { p_curr: 'EUR' },
      });
      assert.match(pg.sql, /WHERE "F"\."CURRENCY_CODE" = \$1/);
      assert.deepEqual(pg.params, [{ kind: 'text', value: 'EUR' }]);

      const hana = live.compileSql('ZI_Live_Flights', {
        dialect: 'hana',
        params: { p_curr: 'USD' },
      });
      assert.match(hana.sql, /WHERE "F"\."CURRENCY_CODE" = \?/);

      // Edit file on disk and trigger reload() -> new programId + updated return value!
      fs.writeFileSync(
        abapFile,
        `
CLASS zcl_live DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS version RETURNING VALUE(rv) TYPE i.
ENDCLASS.
CLASS zcl_live IMPLEMENTATION.
  METHOD version.
    rv = 2.
  ENDMETHOD.
ENDCLASS.
`,
      );
      live.reload();
      assert.notEqual(live.programId, pid1);
      assert.equal(live.invoke('zcl_live=>version').returning, 2);
    } finally {
      live.dispose();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Phase 3: SRVD -> OData V4 router, CSDL $metadata, DCL row authorization, and Express odataMiddleware', () => {
  const mod = compileAbapWorkspace({
    files: [
      {
        name: 'zi_tickets.ddls.asddls',
        content: `
@AccessControl.authorizationCheck: #CHECK
define view entity ZI_Tickets as select from tickets {
  key id       as TicketId,
      assignee as Assignee,
      subject  as Subject,
      priority as Priority
}
`,
      },
      {
        name: 'zui_tickets_o4.srvd.assrvd',
        content: `
@EndUserText.label: 'Tickets Service'
define service ZUI_Tickets_O4 {
  expose ZI_Tickets as Tickets;
}
`,
      },
      {
        name: 'zi_tickets.dcls.asdcls',
        content: `
@MappingRole: true
define role ZI_Tickets_Role {
  grant select on ZI_Tickets
    where Assignee = aspect user or ( Priority ) = aspect pfcg_auth( ZTICKET_SUPERVISOR, PRIORITY, ACTVT = '03' );
}
`,
      },
    ],
    tables: [
      {
        name: 'TICKETS',
        keyFields: ['ID'],
        columns: [
          { name: 'ID', externalName: 'id', type: 'string', key: true },
          { name: 'ASSIGNEE', externalName: 'assignee', type: 'string' },
          { name: 'SUBJECT', externalName: 'subject', type: 'string' },
          { name: 'PRIORITY', externalName: 'priority', type: 'int4' },
        ],
      },
    ],
  });

  try {
    assert.equal(mod.services.length, 1);
    assert.equal(mod.services[0].basePath, '/odata/v4/ZUI_Tickets_O4');
    assert.equal(mod.services[0].entities[0].hasDcl, true);

    const tableRows = {
      TICKETS: [
        { id: '1', assignee: 'ALICE', subject: 'Fix OData filter', priority: 1 },
        { id: '2', assignee: 'BOB', subject: 'Upgrade HANA', priority: 2 },
        { id: '3', assignee: 'ALICE', subject: 'Write docs', priority: 3 },
      ],
    };

    // 1. $metadata returns CSDL 4.0 XML
    const meta = mod.handleOdata({ method: 'GET', path: '/odata/v4/ZUI_Tickets_O4/$metadata' });
    assert.equal(meta.response.status, 200);
    assert.equal(meta.response.headers['OData-Version'], '4.0');
    assert.match(meta.response.body, /<EntitySet Name="Tickets"/);

    // 2. ALICE sees ONLY her own rows (`aspect user`) + $filter works
    const aliceRes = mod.handleOdata(
      {
        method: 'GET',
        path: '/odata/v4/ZUI_Tickets_O4/Tickets',
        query: { $filter: 'Priority le 2', $count: 'true' },
      },
      { tables: tableRows, context: { uname: 'ALICE' } },
    );
    const aliceBody = JSON.parse(aliceRes.response.body);
    assert.equal(aliceBody['@odata.count'], 1);
    assert.equal(aliceBody.value[0].subject, 'Fix OData filter');

    // 3. Supervisor middleware sees ALL rows via req.user.roles
    const mw = mod.odataMiddleware({ tables: tableRows });
    let status = 0;
    let body = '';
    mw(
      {
        method: 'GET',
        path: '/odata/v4/ZUI_Tickets_O4/Tickets',
        query: { $orderby: 'Priority asc', $count: 'true' },
        headers: {},
        user: { id: 'MANAGER', roles: { 'ZTICKET_SUPERVISOR:03': true } },
      },
      {
        status(c) {
          status = c;
        },
        setHeader() {},
        send(b) {
          body = b;
        },
      },
    );
    assert.equal(status, 200);
    assert.equal(JSON.parse(body)['@odata.count'], 3);
  } finally {
    mod.dispose();
  }
});

test('Phase 4: Outbound HTTP (invokeAsync with native fetch + SSRF allowlist) and multi-dialect compileDeltaSql', async () => {
  // Spin up a real local HTTP server that ABAP Cloud calls via `CL_WEB_HTTP_CLIENT_MANAGER`!
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ rate: 1.2, source: req.url }));
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const mod = compileAbapWorkspace({
    files: [
      {
        name: 'zcl_outbound_demo.clas.abap',
        content: `
CLASS zcl_outbound_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    TYPES: BEGIN OF ty_fx,
             rate   TYPE p LENGTH 8 DECIMALS 2,
             source TYPE string,
           END OF ty_fx.
    TYPES: BEGIN OF ty_quote,
             usd_amount TYPE p LENGTH 8 DECIMALS 2,
             source     TYPE string,
           END OF ty_quote.
    CLASS-METHODS quote_usd
      IMPORTING iv_eur TYPE i
      RETURNING VALUE(rs_out) TYPE ty_quote.
ENDCLASS.

CLASS zcl_outbound_demo IMPLEMENTATION.
  METHOD quote_usd.
    DATA(lo_dest)   = cl_http_destination_provider=>create_by_cloud_destination( i_name = 'FX_API' ).
    DATA(lo_client) = cl_web_http_client_manager=>create_by_http_destination( lo_dest ).
    DATA(lo_req)    = lo_client->get_http_request( ).
    lo_req->set_uri_path( '/rates' ).
    lo_req->set_query( 'base=EUR' ).
    DATA(lo_resp)   = lo_client->execute( i_method = if_web_http_client=>get ).
    DATA ls_fx TYPE ty_fx.
    /ui2/cl_json=>deserialize( EXPORTING json = lo_resp->get_text( ) CHANGING data = ls_fx ).
    lo_client->close( ).
    rs_out = VALUE ty_quote( usd_amount = iv_eur * ls_fx-rate source = ls_fx-source ).
  ENDMETHOD.
ENDCLASS.
`,
      },
    ],
    tables: [
      {
        name: 'QUOTES',
        keyFields: ['ID'],
        columns: [
          { name: 'ID', externalName: 'id', type: 'string', key: true },
          { name: 'AMOUNT', externalName: 'amount', type: 'packed', length: 8, decimals: 2 },
        ],
      },
    ],
  });

  try {
    // 1. SSRF protection blocks non-allowlisted host
    await assert.rejects(
      () =>
        mod.invokeAsync('zcl_outbound_demo=>quote_usd', { eur: 50 }, {
          destinations: { FX_API: baseUrl },
          allowOutbound: ['example.com'],
        }),
      (err) => {
        assert.ok(err instanceof AbapRuntimeError);
        assert.equal(err.exceptionClass, 'CX_WEB_HTTP_CLIENT_ERROR');
        return true;
      },
    );

    // 2. Allowlisted host executes real Node.js native fetch via deterministic effect replay!
    const res = await mod.invokeAsync('zcl_outbound_demo=>quote_usd', { eur: 50 }, {
      destinations: { FX_API: baseUrl },
      allowOutbound: ['127.0.0.1'],
    });
    assert.equal(res.ok, true);
    assert.equal(res.returning.usdAmount, 60);
    assert.equal(res.returning.source, '/rates?base=EUR');

    // 3. Multi-dialect compileDeltaSql generates Postgres ON CONFLICT & HANA UPSERT!
    const delta = {
      table: 'QUOTES',
      inserted: [{ id: 'Q1', amount: 60.0 }],
      updated: [],
      deleted: [],
    };
    const pgStmts = mod.compileDeltaSql(delta, { dialect: 'postgres' });
    assert.equal(pgStmts.length, 1);
    assert.match(pgStmts[0].sql, /ON CONFLICT \("ID"\) DO UPDATE SET "AMOUNT" = EXCLUDED\."AMOUNT"/);

    const hanaStmts = mod.compileDeltaSql(delta, { dialect: 'hana' });
    assert.equal(hanaStmts.length, 1);
    assert.match(hanaStmts[0].sql, /UPSERT "QUOTES".*WITH PRIMARY KEY/);
  } finally {
    mod.dispose();
    srv.close();
  }
});

test('Phase 5: CAP cds.connect.to destination bridge, IN-filter pushdown, and OData V4 $expand/$batch', async () => {
  const mod = compileAbapWorkspace({
    files: [
      {
        name: 'zcl_cap_remote.clas.abap',
        content: `
CLASS zcl_cap_remote DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    TYPES: BEGIN OF ty_s4_rate,
             factor TYPE p LENGTH 8 DECIMALS 2,
           END OF ty_s4_rate.
    TYPES ty_ids TYPE STANDARD TABLE OF string WITH EMPTY KEY.
    CLASS-METHODS reprice_books
      IMPORTING it_book_ids TYPE ty_ids
      RETURNING VALUE(rv_updated) TYPE i.
ENDCLASS.

CLASS zcl_cap_remote IMPLEMENTATION.
  METHOD reprice_books.
    DATA(lo_dest) = cl_http_destination_provider=>create_by_cloud_destination( i_name = 'S4_FX_API' ).
    DATA(lo_client) = cl_web_http_client_manager=>create_by_http_destination( lo_dest ).
    DATA(lo_req) = lo_client->get_http_request( ).
    lo_req->set_uri_path( '/v1/factor' ).
    DATA(lo_resp) = lo_client->execute( i_method = if_web_http_client=>get ).
    DATA ls_rate TYPE ty_s4_rate.
    /ui2/cl_json=>deserialize( EXPORTING json = lo_resp->get_text( ) CHANGING data = ls_rate ).
    lo_client->close( ).

    SELECT id, price FROM books INTO TABLE @DATA(lt_books).
    LOOP AT lt_books INTO DATA(ls_b).
      DATA(lv_new_price) = ls_b-price * ls_rate-factor.
      UPDATE books SET price = @lv_new_price WHERE id = @ls_b-id.
      rv_updated = rv_updated + 1.
    ENDLOOP.
  ENDMETHOD.
ENDCLASS.
`,
      },
      {
        name: 'zi_p5_booking.ddls.asddls',
        content: `
@AccessControl.authorizationCheck: #NOT_REQUIRED
define view entity ZI_P5_Booking as select from /dmo/booking {
  key travel_id  as TravelId,
  key booking_id as BookingId,
      carrier_id as CarrierId
}
`,
      },
      {
        name: 'zi_p5_travel.ddls.asddls',
        content: `
@AccessControl.authorizationCheck: #NOT_REQUIRED
define root view entity ZI_P5_Travel as select from /dmo/travel
  association [0..*] to ZI_P5_Booking as _Booking on $projection.TravelId = _Booking.TravelId
{
  key travel_id   as TravelId,
      description as Description,
      _Booking
}
`,
      },
      {
        name: 'zui_p5_travel.srvd.assrvd',
        content: `
define service ZUI_P5_Travel {
  expose ZI_P5_Travel  as Travel;
  expose ZI_P5_Booking as Booking;
}
`,
      },
    ],
    tables: [
      {
        name: 'BOOKS',
        externalName: 'CatalogService.Books',
        keyFields: ['ID'],
        columns: [
          { name: 'ID', externalName: 'ID', type: 'string', key: true },
          { name: 'PRICE', externalName: 'price', type: 'packed', length: 8, decimals: 2 },
        ],
      },
    ],
    seedDmo: true,
  });

  try {
    const BooksEntity = {
      name: 'CatalogService.Books',
      elements: {
        ID: { key: true, type: 'cds.String' },
        price: { type: 'cds.Decimal', precision: 10, scale: 2 },
      },
    };
    const rows = [
      { ID: 'B1', price: 10 },
      { ID: 'B2', price: 20 },
      { ID: 'B3', price: 30 },
    ];
    let capturedWhere = null;
    let remoteCalled = null;

    const cdsMock = {
      env: { requires: { S4_FX_API: { kind: 'rest' } } },
      connect: {
        async to(name) {
          return {
            async send(req) {
              remoteCalled = { name, ...req };
              return { factor: 1.5 };
            },
          };
        },
      },
      ql: {
        SELECT: {
          from(ent) {
            const q = { op: 'SELECT', entity: ent.name, whereFilter: null };
            q.where = (f) => {
              q.whereFilter = f;
              return q;
            };
            return q;
          },
        },
        INSERT: { into: () => ({ entries: () => ({ op: 'NOOP' }) }) },
        UPDATE(ent) {
          return {
            set(data) {
              return {
                where(filter) {
                  return { op: 'UPDATE', entity: ent.name, data, filter };
                },
              };
            },
          };
        },
        DELETE: { from: () => ({ where: () => ({ op: 'NOOP' }) }) },
      },
      tx() {
        return {
          async run(q) {
            if (q.op === 'SELECT') {
              capturedWhere = q.whereFilter;
              if (q.whereFilter?.ID?.in) {
                return rows.filter((r) => q.whereFilter.ID.in.includes(r.ID)).map((r) => ({ ...r }));
              }
              return rows.map((r) => ({ ...r }));
            }
            if (q.op === 'UPDATE') {
              for (const r of rows) {
                if (r.ID === q.filter.ID) Object.assign(r, q.data);
              }
            }
            return 1;
          },
        };
      },
    };

    const srvMock = { entities: { Books: BooksEntity } };
    const handler = createCapHandler(cdsMock, srvMock, mod, 'zcl_cap_remote=>reprice_books', {
      tables: ['Books[ID=bookIds]'],
    });

    const updatedCount = await handler({
      data: { bookIds: ['B1', 'B3'] },
      user: { id: 'ALICE', roles: { Admin: true } },
    });

    // 1. Verified IN-filter pushdown `{ ID: { in: ['B1', 'B3'] } }`!
    assert.deepEqual(capturedWhere, { ID: { in: ['B1', 'B3'] } });
    // 2. Verified automatic `cds.connect.to('S4_FX_API')` routing!
    assert.equal(remoteCalled.name, 'S4_FX_API');
    assert.equal(remoteCalled.path, '/v1/factor');
    // 3. Verified ONLY B1 & B3 were repriced (10->15, 30->45), B2 untouched (20)!
    assert.equal(updatedCount, 2);
    assert.equal(rows[0].price, 15);
    assert.equal(rows[1].price, 20);
    assert.equal(rows[2].price, 45);

    // 4. Verified OData V4 `$expand` + JSON `$batch` through WASM!
    const batchRes = mod.handleOdata({
      method: 'POST',
      path: '/odata/v4/ZUI_P5_Travel/$batch',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        requests: [
          { id: '1', method: 'GET', url: "Travel('00000001')?$expand=_Booking" },
        ],
      }),
    });
    assert.equal(batchRes.response.status, 200);
    const parsedBatch = JSON.parse(batchRes.response.body);
    assert.equal(parsedBatch.responses[0].body._Booking.length, 2);
  } finally {
    mod.dispose();
  }
});
