'use strict';

const path = require('node:path');
const { AbapRuntimeError, compileAbapWorkspace } = require('./runtime.cjs');
const { csnEntitiesToAbapTables, defaultAbapTableName } = require('./csn-bridge.cjs');

/**
 * Resolve a CAP entity from `srv.entities` by short name, qualified name, or ABAP table name.
 */
function resolveCapEntity(srv, name) {
  if (!srv?.entities || !name) return null;
  if (srv.entities[name]) return srv.entities[name];
  const lower = String(name).toLowerCase();
  const abapUpper = defaultAbapTableName(name);
  for (const [key, entity] of Object.entries(srv.entities)) {
    const fq = entity?.name || key;
    if (
      key.toLowerCase() === lower ||
      fq.toLowerCase() === lower ||
      defaultAbapTableName(key) === abapUpper ||
      defaultAbapTableName(fq) === abapUpper
    ) {
      return entity;
    }
  }
  return null;
}

function extractKeyFilter(entityDef, row) {
  const keys = Object.entries(entityDef?.elements || {})
    .filter(([, el]) => el?.key)
    .map(([k]) => k);
  const filter = {};
  for (const k of keys) {
    if (row[k] !== undefined) {
      filter[k] = row[k];
    }
  }
  return filter;
}

function stripKeys(entityDef, row) {
  const keySet = new Set(
    Object.entries(entityDef?.elements || {})
      .filter(([, el]) => el?.key)
      .map(([k]) => k),
  );
  const out = {};
  for (const [k, v] of Object.entries(row)) {
    if (!keySet.has(k)) {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Apply ABAP `tableDeltas` back into CAP's active `cds.tx(req)` using `cds.ql` (never raw SQL!).
 */
async function applyTableDeltasToCapTx(cds, srv, tx, tableDeltas) {
  const { INSERT, UPDATE, DELETE } = cds.ql;

  for (const delta of tableDeltas || []) {
    const entity =
      resolveCapEntity(srv, delta.externalName) || resolveCapEntity(srv, delta.table);
    if (!entity) continue;

    if (delta.deleted && delta.deleted.length > 0) {
      for (const row of delta.deleted) {
        const where = extractKeyFilter(entity, row);
        if (Object.keys(where).length > 0) {
          await tx.run(DELETE.from(entity).where(where));
        }
      }
    }

    if (delta.updated && delta.updated.length > 0) {
      for (const row of delta.updated) {
        const where = extractKeyFilter(entity, row);
        const setFields = stripKeys(entity, row);
        if (Object.keys(where).length > 0 && Object.keys(setFields).length > 0) {
          await tx.run(UPDATE(entity).set(setFields).where(where));
        }
      }
    }

    if (delta.inserted && delta.inserted.length > 0) {
      await tx.run(INSERT.into(entity).entries(delta.inserted));
    }
  }
}

/**
 * Create a CAP event handler (`srv.on` / `srv.before` / `srv.after`) backed by a compiled ABAP Cloud method.
 *
 * @param {object} cds - `@sap/cds` facade
 * @param {object} srv - CAP ApplicationService instance
 * @param {import('./runtime.cjs').CompiledAbapModule} abapModule
 * @param {string} target - `'zcl_class=>method'`
 * @param {object} [options]
 * @param {string[]} [options.tables] - CAP entity names to snapshot into the ABAP VM and persist deltas back from
 * @param {'on'|'before'|'after'} [options.phase]
 * @param {boolean} [options.persistDeltas] - Persist `tableDeltas` back into `cds.tx(req)` (default `true`)
 */
function createCapHandler(cds, srv, abapModule, target, options = {}) {
  const tableNames = options.tables || [];
  const phase = options.phase || 'on';
  const persistDeltas = options.persistDeltas !== false;
  const log = typeof cds.log === 'function' ? cds.log('abap') : null;

  return async function abapCapHandler(reqOrResults, maybeReq) {
    // CAP `after` handlers receive `(results, req)`; `before`/`on` receive `(req)`.
    const isAfter = phase === 'after';
    const req = isAfter ? maybeReq : reqOrResults;
    const afterResults = isAfter ? reqOrResults : undefined;

    const tx = cds.tx(req);
    const { SELECT } = cds.ql;

    // 1. Read declared CAP entities inside the active request transaction
    const snapshots = {};
    for (const tname of tableNames) {
      const entity = resolveCapEntity(srv, tname);
      if (!entity) continue;
      const rows = await tx.run(SELECT.from(entity));
      snapshots[entity.name || tname] = Array.isArray(rows) ? rows : [];
    }

    // 2. Map CAP request user/tenant/locale to ABAP RuntimeContext (`cl_abap_context_info` / `sy`)
    const context = {
      uname: req?.user?.id || 'ANONYMOUS',
      mandt: req?.tenant ? String(req.tenant).slice(0, 3) : '100',
      langu: req?.user?.locale ? String(req.user.locale).slice(0, 1).toUpperCase() : 'E',
      sysid: 'CAP',
    };

    const params = isAfter
      ? { results: afterResults, ...(req?.data || {}) }
      : { ...(req?.data || {}) };

    // 3. Execute cached ABAP Cloud method inside fuel-capped WASM VM
    let res;
    try {
      res = abapModule.invoke(target, params, {
        tables: snapshots,
        context,
        keyMode: options.keyMode || 'camelCase',
        maxFuel: options.maxFuel,
      });
    } catch (err) {
      if (err instanceof AbapRuntimeError) {
        if (typeof req?.reject === 'function') {
          return req.reject(err.status, err.message);
        }
      }
      throw err;
    }

    if (res.plainConsole && log) {
      log.info(`[${target}] ${res.plainConsole}`);
    }

    // 4. Persist ABAP SQL / RAP table deltas atomically inside CAP's transaction
    if (persistDeltas && res.tableDeltas && res.tableDeltas.length > 0) {
      await applyTableDeltasToCapTx(cds, srv, tx, res.tableDeltas);
    }

    // 5. Return or merge results according to CAP handler phase
    if (phase === 'before') {
      if (res.returning && typeof res.returning === 'object' && !Array.isArray(res.returning)) {
        Object.assign(req.data, res.returning);
      }
      for (const val of Object.values(res.changing || {})) {
        if (val && typeof val === 'object' && !Array.isArray(val)) {
          Object.assign(req.data, val);
        }
      }
      return;
    }

    if (phase === 'after') {
      return res.returning !== undefined ? res.returning : afterResults;
    }

    if (res.returning !== undefined) {
      return res.returning;
    }
    const expKeys = Object.keys(res.exporting || {});
    if (expKeys.length === 1) {
      return res.exporting[expKeys[0]];
    }
    if (expKeys.length > 1) {
      return res.exporting;
    }
    return undefined;
  };
}

/**
 * Inspect `@abap.*` CDS annotations on a CAP service and auto-wire ABAP Cloud handlers.
 *
 * Supported CDS annotations:
 * - On actions/functions: `@abap.on: 'zcl_cls=>method'`, `@abap.tables: ['Books', 'Orders']`
 * - On entities: `@abap.before.CREATE`, `@abap.before.UPDATE`, `@abap.before.DELETE`,
 *   `@abap.on.CREATE`, `@abap.after.READ`, `@abap.tables: [...]`
 * - On service: `@abap.dir: 'srv/abap'`
 */
function wireCapService(cds, srv, options = {}) {
  const bindings = [];
  const srvDef = srv.definition || {};

  // 1. Collect bindings on service-level actions & functions
  for (const [opName, opDef] of Object.entries(srv.operations || {})) {
    const target = opDef?.['@abap.on'];
    if (target) {
      bindings.push({
        phase: 'on',
        event: opName,
        entity: undefined,
        target,
        tables: normalizeTablesList(opDef['@abap.tables']),
      });
    }
  }

  // 2. Collect bindings on entities (and bound actions)
  for (const [entName, entDef] of Object.entries(srv.entities || {})) {
    for (const [annKey, annVal] of Object.entries(entDef || {})) {
      const m = /^@abap\.(before|on|after)\.([A-Z*]+)$/i.exec(annKey);
      if (m && typeof annVal === 'string') {
        bindings.push({
          phase: m[1].toLowerCase(),
          event: m[2].toUpperCase(),
          entity: entDef,
          target: annVal,
          tables: normalizeTablesList(entDef['@abap.tables']),
        });
      }
    }
    for (const [actName, actDef] of Object.entries(entDef?.actions || {})) {
      const target = actDef?.['@abap.on'];
      if (target) {
        bindings.push({
          phase: 'on',
          event: actName,
          entity: entDef,
          target,
          tables: normalizeTablesList(actDef['@abap.tables'] || entDef['@abap.tables']),
        });
      }
    }
  }

  if (bindings.length === 0) {
    return null;
  }

  const abapEnv = cds.env?.abap || {};
  const abapDir = options.dir || srvDef['@abap.dir'] || abapEnv.dir || 'srv/abap';
  const resolvedDir = path.isAbsolute(abapDir)
    ? abapDir
    : path.resolve(cds.root || process.cwd(), abapDir);

  const tables = csnEntitiesToAbapTables(srv.entities);
  const abapModule =
    options.module ||
    compileAbapWorkspace({
      dir: options.files ? undefined : resolvedDir,
      files: options.files,
      tables,
      maxFuel: options.maxFuel ?? abapEnv.maxFuel ?? 250_000,
      seedDmo: options.seedDmo ?? abapEnv.seedDmo ?? false,
    });

  for (const b of bindings) {
    const fn = createCapHandler(cds, srv, abapModule, b.target, {
      tables: b.tables,
      phase: b.phase,
    });
    if (b.entity) {
      srv[b.phase](b.event, b.entity, fn);
    } else {
      srv[b.phase](b.event, fn);
    }
  }

  return { module: abapModule, bindings };
}

function normalizeTablesList(raw) {
  if (!raw) return [];
  if (Array.isArray(raw)) return raw.map(String);
  return [String(raw)];
}

/**
 * Register the CAP plugin lifecycle hook (`cds.on('served', ...)`).
 */
function registerCapPlugin(cds) {
  const wired = [];
  cds.on('served', () => {
    for (const srv of Object.values(cds.services || {})) {
      if (!srv || typeof srv.on !== 'function') continue;
      const res = wireCapService(cds, srv);
      if (res) {
        wired.push({ service: srv.name, ...res });
      }
    }
  });
  return wired;
}

module.exports = {
  applyTableDeltasToCapTx,
  createCapHandler,
  registerCapPlugin,
  resolveCapEntity,
  wireCapService,
};
