'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const pkg = require('../index.cjs');
const {
  compileAbapWorkspace,
  createCapHandler,
  csnEntitiesToAbapTables,
  csnEntityToAbapTable,
  forwardAbapMessagesToCapReq,
  watchAbapWorkspace,
  wireCapService,
} = pkg;

test('CSN Bridge: preserves scale: 0, explicit string length, localized flags, association FKs, and structured elements', () => {
  const Authors = {
    kind: 'entity',
    name: 'CatalogService.Authors',
    elements: {
      ID: { key: true, type: 'cds.UUID' },
      name: { type: 'cds.String', length: 80 },
    },
  };

  const Products = {
    kind: 'entity',
    name: 'CatalogService.Products',
    elements: {
      ID: { key: true, type: 'cds.String', length: 36 },
      code: { type: 'cds.String', length: 40 },
      title: { type: 'cds.String', length: 120, localized: true },
      wholeAmount: { type: 'cds.Decimal', precision: 9, scale: 0 },
      defaultScaleAmount: { type: 'cds.Decimal', precision: 10 },
      address: {
        elements: {
          street: { type: 'cds.String', length: 80 },
          city: { type: 'cds.String', length: 60 },
          geo: {
            elements: {
              lat: { type: 'cds.Decimal', precision: 9, scale: 6 },
            },
          },
        },
      },
      // Unmaterialized to-one association with explicit foreign key spec
      author: {
        type: 'cds.Association',
        target: 'CatalogService.Authors',
        keys: [{ ref: ['ID'] }],
      },
      // To-many association must NOT synthesize a scalar FK column
      reviews: {
        type: 'cds.Association',
        cardinality: { max: '*' },
        target: 'CatalogService.Reviews',
        keys: [{ ref: ['ID'] }],
      },
    },
  };

  const tables = csnEntitiesToAbapTables({ Authors, Products });
  const prod = tables.find((t) => t.name === 'PRODUCTS');
  assert.ok(prod, 'expected PRODUCTS table');

  // 1. scale: 0 must NOT silently fall back to 2
  const wholeCol = prod.columns.find((c) => c.name === 'WHOLE_AMOUNT');
  assert.equal(wholeCol.type, 'packed');
  assert.equal(wholeCol.decimals, 0);

  // Undefined scale still defaults to 2
  const defScaleCol = prod.columns.find((c) => c.name === 'DEFAULT_SCALE_AMOUNT');
  assert.equal(defScaleCol.decimals, 2);

  // 2. Explicit string length preserved
  const codeCol = prod.columns.find((c) => c.name === 'CODE');
  assert.equal(codeCol.type, 'string');
  assert.equal(codeCol.length, 40);

  // 3. Localized element metadata preserved
  const titleCol = prod.columns.find((c) => c.name === 'TITLE');
  assert.equal(titleCol.type, 'string');
  assert.equal(titleCol.length, 120);
  assert.equal(titleCol.localized, true);

  // 4. Structured elements flattened cleanly (`address_street`, `address_city`, `address_geo_lat`)
  const streetCol = prod.columns.find((c) => c.name === 'ADDRESS_STREET');
  assert.equal(streetCol.externalName, 'address_street');
  assert.equal(streetCol.length, 80);
  const cityCol = prod.columns.find((c) => c.name === 'ADDRESS_CITY');
  assert.equal(cityCol.externalName, 'address_city');
  const latCol = prod.columns.find((c) => c.name === 'ADDRESS_GEO_LAT');
  assert.equal(latCol.type, 'packed');
  assert.equal(latCol.decimals, 6);

  // 5. To-one association FK synthesized (`AUTHOR_ID` with target UUID type), to-many skipped
  const authorFk = prod.columns.find((c) => c.name === 'AUTHOR_ID');
  assert.ok(authorFk, 'expected synthesized AUTHOR_ID FK column');
  assert.equal(authorFk.externalName, 'author_ID');
  assert.equal(authorFk.type, 'uuid');
  assert.equal(authorFk.length, 36);
  assert.ok(!prod.columns.some((c) => c.name === 'REVIEWS_ID'));

  // 6. When compiled CSN already materializes `author_ID`, no duplicate column is emitted
  const withExplicitFk = csnEntityToAbapTable('CatalogService.Items', {
    elements: {
      ID: { key: true, type: 'cds.String', length: 10 },
      author_ID: { type: 'cds.String', length: 36 },
      author: { type: 'cds.Association', target: 'Authors', keys: [{ ref: ['ID'] }] },
    },
  });
  assert.equal(
    withExplicitFk.columns.filter((c) => c.name === 'AUTHOR_ID').length,
    1,
  );
});

test('CAP Plugin: maps ABAP warnings, info messages, and RAP events to req.warn / req.info without rejecting', async () => {
  const mod = compileAbapWorkspace({
    files: [
      {
        name: 'zcl_messages.clas.abap',
        content: `
CLASS zcl_messages DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS check_order
      IMPORTING iv_qty TYPE i
                out    TYPE REF TO if_oo_adt_classrun_out OPTIONAL
      RETURNING VALUE(rv_ok) TYPE abap_bool.
ENDCLASS.
CLASS zcl_messages IMPLEMENTATION.
  METHOD check_order.
    IF iv_qty > 10.
      out->write( data = \`Large order requires review\` name = 'WARNING' ).
      out->write( \`INFO: Priority fulfillment enabled\` ).
    ENDIF.
    rv_ok = abap_true.
  ENDMETHOD.
ENDCLASS.
`,
      },
    ],
  });

  try {
    const cdsMock = {
      ql: {
        SELECT: { from: () => ({}) },
        INSERT: { into: () => ({ entries: () => ({}) }) },
        UPDATE: () => ({ set: () => ({ where: () => ({}) }) }),
        DELETE: { from: () => ({ where: () => ({}) }) },
      },
      tx: () => ({ async run() { return []; } }),
    };
    const handler = createCapHandler(cdsMock, { entities: {} }, mod, 'zcl_messages=>check_order');

    const warnings = [];
    const infos = [];
    let rejected = false;

    const result = await handler({
      data: { qty: 25 },
      user: { id: 'ALICE' },
      warn(msg) {
        warnings.push(msg);
      },
      info(msg) {
        infos.push(msg);
      },
      reject() {
        rejected = true;
      },
    });

    assert.equal(rejected, false, 'warnings/info must not reject the CAP request');
    assert.equal(result, true);
    assert.deepEqual(warnings, ['Large order requires review']);
    assert.deepEqual(infos, ['Priority fulfillment enabled']);

    // Direct helper check for structured messages & rapEvents
    const w2 = [];
    const i2 = [];
    forwardAbapMessagesToCapReq(
      { warn: (m) => w2.push(m), info: (m) => i2.push(m) },
      {
        messages: [
          { severity: 'warning', message: 'Low inventory' },
          { severity: 'info', message: 'Cached rate used' },
        ],
        rapEvents: [
          { entity: 'ZI_TRAVEL', event: 'TRAVELCREATED', payloads: [{ id: '1' }], committed: true },
        ],
      },
    );
    assert.deepEqual(w2, ['Low inventory']);
    assert.equal(i2.length, 2);
    assert.equal(i2[0], 'Cached rate used');
    assert.match(i2[1], /ZI_TRAVEL~TRAVELCREATED/);
  } finally {
    mod.dispose();
  }
});

test('watchAbapWorkspace & wireCapService: supports options.dir alongside options.files and watch callbacks', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'abap-watch-mixed-'));
  const diskFile = path.join(tmpDir, 'zcl_disk.clas.abap');

  try {
    fs.writeFileSync(
      diskFile,
      `
CLASS zcl_disk DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS from_disk RETURNING VALUE(rv) TYPE i.
ENDCLASS.
CLASS zcl_disk IMPLEMENTATION.
  METHOD from_disk.
    rv = 10.
  ENDMETHOD.
ENDCLASS.
`,
    );

    const inlineFiles = [
      {
        name: 'zcl_inline.clas.abap',
        content: `
CLASS zcl_inline DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS combined RETURNING VALUE(rv) TYPE i.
ENDCLASS.
CLASS zcl_inline IMPLEMENTATION.
  METHOD combined.
    rv = zcl_disk=>from_disk( ) + 5.
  ENDMETHOD.
ENDCLASS.
`,
      },
    ];

    // 1. Direct watchAbapWorkspace with both dir + files
    const reloadLog = [];
    const live = watchAbapWorkspace({
      dir: tmpDir,
      files: inlineFiles,
      onReload: (m) => reloadLog.push(m.programId),
    });
    try {
      assert.equal(live.invoke('zcl_inline=>combined').returning, 15);

      fs.writeFileSync(
        diskFile,
        `
CLASS zcl_disk DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS from_disk RETURNING VALUE(rv) TYPE i.
ENDCLASS.
CLASS zcl_disk IMPLEMENTATION.
  METHOD from_disk.
    rv = 37.
  ENDMETHOD.
ENDCLASS.
`,
      );
      live.reload();
      assert.equal(live.invoke('zcl_inline=>combined').returning, 42);
      assert.equal(reloadLog.length, 1);
    } finally {
      live.dispose();
    }

    // 2. wireCapService with BOTH options.dir AND options.files AND watch: true + onReload
    const wiredReloads = [];
    const handlers = {};
    const cdsMock = {
      root: tmpDir,
      env: {},
      ql: {
        SELECT: { from: () => ({}) },
        INSERT: { into: () => ({ entries: () => ({}) }) },
        UPDATE: () => ({ set: () => ({ where: () => ({}) }) }),
        DELETE: { from: () => ({ where: () => ({}) }) },
      },
      tx: () => ({ async run() { return []; } }),
    };
    const srvMock = {
      name: 'MixedService',
      definition: {},
      entities: {},
      operations: {
        calc: { '@abap.on': 'zcl_inline=>combined' },
      },
      before() {},
      on(ev, fn) {
        handlers[ev] = fn;
      },
      after() {},
    };

    const wired = wireCapService(cdsMock, srvMock, {
      dir: tmpDir,
      files: inlineFiles,
      watch: true,
      onReload: (m) => wiredReloads.push(m.programId),
    });
    assert.ok(wired);
    try {
      const val1 = await handlers.calc({ data: {}, user: { id: 'DEV' } });
      assert.equal(val1, 42);
      wired.module.reload();
      assert.equal(wiredReloads.length, 1);
    } finally {
      wired.module.dispose();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('TypeScript declarations (index.d.ts) export parity with index.cjs', () => {
  const dtsPath = path.resolve(__dirname, '../index.d.ts');
  const dts = fs.readFileSync(dtsPath, 'utf8');

  const runtimeExports = Object.keys(pkg);
  for (const name of runtimeExports) {
    const pattern = new RegExp(`export\\s+(?:function|class|const|let|var)\\s+${name}\\b`);
    assert.match(
      dts,
      pattern,
      `Runtime export "${name}" from index.cjs is missing from index.d.ts`,
    );
  }

  // Verify watch / onReload / onError options are declared for wireCapService
  assert.match(dts, /interface WireCapServiceOptions[\s\S]*watch\?:\s*boolean/);
  assert.match(dts, /interface WireCapServiceOptions[\s\S]*onReload\?:/);
  assert.match(dts, /interface WireCapServiceOptions[\s\S]*onError\?:/);
});
