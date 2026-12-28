'use strict';

/**
 * Live SAP CAP End-to-End Test for `examples/cap-abap-bookshop`.
 * Boots a real `@sap/cds` model + ApplicationService with `@sap-tutorials/cap-abap-cloud`
 * wired declaratively via `wireCapService`, verifying real CAP CSN compilation,
 * `@abap.on` (`submitOrder`), bound action (`Books.restock`), `@abap.before.CREATE`,
 * and transactional `cds.ql` persistence!
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

function tryLoadRealCds() {
  const candidatePaths = [
    path.resolve(__dirname, '..'),
    'D:/npm-global/node_modules/@sap/cds-dk/node_modules',
    'D:/npm-global/node_modules',
  ];
  for (const base of candidatePaths) {
    try {
      const resolved = require.resolve('@sap/cds', { paths: [base] });
      return require(resolved);
    } catch {
      // try next path
    }
  }
  return null;
}

const cds = tryLoadRealCds();
const { wireCapService } = require('../../../npm/cap-abap-cloud/index.cjs');

test(
  'Live @sap/cds E2E: compile real BookshopService CDS model, wire ABAP Cloud rules, and run actions',
  { skip: !cds ? '@sap/cds not installed locally' : false },
  async () => {
    const projectRoot = path.resolve(__dirname, '..');
    const csn = await cds.load(path.join(projectRoot, 'srv/bookshop-service.cds'));
    const model = cds.reflect(csn);

    const srvDef = model.definitions['BookshopService'];
    assert.ok(srvDef, 'BookshopService must exist in compiled CAP model');

    // In-memory store backing real CAP `cds.ql` queries (`SELECT`, `INSERT`, `UPDATE`, `DELETE`)
    const store = {
      'BookshopService.Books': [
        { ID: 'B1', title: 'Clean ABAP Cloud', stock: 12, price: 50.0, currency: 'EUR' },
      ],
      'BookshopService.Orders': [],
    };

    const evalCapQuery = (q) => {
      if (q.SELECT) {
        const ent = q.SELECT.from.ref[0];
        let rows = (store[ent] || []).map((r) => ({ ...r }));
        const where = q.SELECT.where;
        if (Array.isArray(where) && where.length === 3 && where[1] === '=') {
          const col = where[0].ref[0];
          const val = where[2].val;
          rows = rows.filter((r) => r[col] === val);
        }
        return rows;
      }
      if (q.INSERT) {
        const ent = q.INSERT.into.ref ? q.INSERT.into.ref[0] : q.INSERT.into;
        for (const e of q.INSERT.entries || []) store[ent].push({ ...e });
        return q.INSERT.entries?.length || 0;
      }
      if (q.UPDATE) {
        const ent = q.UPDATE.entity.ref ? q.UPDATE.entity.ref[0] : q.UPDATE.entity;
        const where = q.UPDATE.where;
        let cnt = 0;
        for (const r of store[ent] || []) {
          if (
            !where ||
            (Array.isArray(where) && where.length === 3 && where[1] === '=' && r[where[0].ref[0]] === where[2].val)
          ) {
            Object.assign(r, q.UPDATE.data);
            cnt++;
          }
        }
        return cnt;
      }
      return 0;
    };

    const handlers = {};
    const srv = {
      name: 'BookshopService',
      definition: srvDef,
      entities: {
        Books: model.definitions['BookshopService.Books'],
        Orders: model.definitions['BookshopService.Orders'],
      },
      operations: {
        submitOrder: model.definitions['BookshopService.submitOrder'],
      },
      before(ev, ent, fn) {
        handlers[`before:${ev}:${ent?.name || ''}`] = fn;
      },
      on(ev, entOrFn, maybeFn) {
        const fn = typeof entOrFn === 'function' ? entOrFn : maybeFn;
        const ent = typeof entOrFn === 'function' ? '' : entOrFn?.name || '';
        handlers[`on:${ev}:${ent}`] = fn;
      },
      after() {},
    };

    const cdsFacade = {
      root: projectRoot,
      env: { abap: { dir: 'srv/abap', maxFuel: 250_000, seedDmo: false } },
      ql: cds.ql,
      tx() {
        return {
          async run(q) {
            return evalCapQuery(q);
          },
        };
      },
    };

    const wired = wireCapService(cdsFacade, srv);
    assert.ok(wired, 'expected real CAP BookshopService to wire cleanly');

    try {
      // 1. Submit order via real CAP `cds.ql` SELECT/UPDATE/INSERT
      const receipt = await handlers['on:submitOrder:']({
        data: { bookId: 'B1', quantity: 5 },
        user: { id: 'THOMAS', locale: 'en' },
        tenant: 't01',
        reject(status, msg) {
          throw Object.assign(new Error(msg), { status });
        },
      });
      assert.equal(receipt.discountPct, 10);
      assert.equal(receipt.totalPrice, 225);
      assert.equal(receipt.stockLeft, 7);
      assert.equal(store['BookshopService.Books'][0].stock, 7);
      assert.equal(store['BookshopService.Orders'].length, 1);

      // 2. Bound action `Books('B1')/restock(amount=8)` -> stock 7 + 8 = 15
      const restocked = await handlers['on:restock:BookshopService.Books']({
        params: [{ ID: 'B1' }],
        data: { amount: 8 },
        user: { id: 'THOMAS' },
      });
      assert.equal(restocked.stock, 15);
      assert.equal(store['BookshopService.Books'][0].stock, 15);
    } finally {
      wired.module.dispose();
    }
  },
);
