'use strict';

const path = require('node:path');
const {
  AbapRuntimeError,
  compileAbapWorkspace,
  watchAbapWorkspace,
} = require('./runtime.cjs');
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

/**
 * Parse a declarative `@abap.tables` entry into a normalized `TableSpec`.
 *
 * Supported formats:
 * - `'Books'` -> `{ entity: 'Books', mode: 'auto', where: null, limit: null }`
 * - `'Orders:write'` -> `{ entity: 'Orders', mode: 'write', where: null, limit: null }`
 * - `'Books:read'` -> `{ entity: 'Books', mode: 'read', where: null, limit: null }`
 * - `'Books[ID=bookId]'` -> `{ entity: 'Books', mode: 'readwrite', where: { ID: 'bookId' }, limit: null }`
 * - `'Books[ID=$params.ID,currency="EUR"]'`
 * - `{ entity: 'Books', where: { ID: '$data.bookId' }, limit: 100, mode: 'readwrite' }`
 */
function parseTableSpec(entry) {
  if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
    return {
      entity: String(entry.entity || entry.name || '').trim(),
      mode: entry.mode || 'auto',
      where: entry.where || null,
      limit: Number.isInteger(entry.limit) ? entry.limit : null,
    };
  }
  const raw = String(entry || '').trim();
  const bracketMatch = /^([^:\[]+)\[([^\]]+)\](?::(read|write|readwrite|auto))?$/i.exec(raw);
  if (bracketMatch) {
    const entity = bracketMatch[1].trim();
    const filterExpr = bracketMatch[2].trim();
    const mode = (bracketMatch[3] || 'readwrite').toLowerCase();
    const where = {};
    for (const part of filterExpr.split(',')) {
      const eqIdx = part.indexOf('=');
      if (eqIdx <= 0) continue;
      const col = part.slice(0, eqIdx).trim();
      const val = part.slice(eqIdx + 1).trim();
      if (col) where[col] = val;
    }
    return {
      entity,
      mode,
      where: Object.keys(where).length > 0 ? where : null,
      limit: null,
    };
  }

  const colonMatch = /^([^:]+):(read|write|readwrite|auto)$/i.exec(raw);
  if (colonMatch) {
    return {
      entity: colonMatch[1].trim(),
      mode: colonMatch[2].toLowerCase(),
      where: null,
      limit: null,
    };
  }

  return { entity: raw, mode: 'auto', where: null, limit: null };
}

/**
 * Extract bound entity key-value pairs from CAP `req.params` (e.g. `[{ ID: 'B1' }]`).
 */
function extractBoundParams(req) {
  const out = {};
  if (!Array.isArray(req?.params)) return out;
  for (const seg of req.params) {
    if (seg && typeof seg === 'object' && !Array.isArray(seg)) {
      Object.assign(out, seg);
    }
  }
  return out;
}

/**
 * Resolve a scoping value expression in `where` against CAP `req` (`$data.*`, `$params.*`, `$user.id`, `$tenant`, literals).
 */
function resolveScopeValue(rawExpr, req, boundParams) {
  if (typeof rawExpr !== 'string') return rawExpr;
  const expr = rawExpr.trim();
  // Explicit quoted literal: `'EUR'` or `"EUR"`
  if (
    (expr.startsWith("'") && expr.endsWith("'")) ||
    (expr.startsWith('"') && expr.endsWith('"'))
  ) {
    return expr.slice(1, -1);
  }
  if (expr === '$user.id') return req?.user?.id;
  if (expr === '$tenant') return req?.tenant;
  if (expr.startsWith('$data.')) {
    return req?.data?.[expr.slice(6)];
  }
  if (expr.startsWith('$params.')) {
    return boundParams[expr.slice(8)];
  }
  // Bare identifier shorthand inside `Books[ID=bookId]`: check `req.data`, batch array `req.data`, then bound `req.params`
  if (Array.isArray(req?.data)) {
    const vals = req.data
      .map((item) => (item && typeof item === 'object' ? item[expr] : undefined))
      .filter((v) => v !== undefined);
    return vals.length > 0 ? vals : undefined;
  }
  if (req?.data && Object.prototype.hasOwnProperty.call(req.data, expr)) {
    return req.data[expr];
  }
  if (Object.prototype.hasOwnProperty.call(boundParams, expr)) {
    return boundParams[expr];
  }
  return undefined;
}

function resolveWhereFilter(whereSpec, req, boundParams) {
  if (!whereSpec) return null;
  const resolved = {};
  for (const [col, expr] of Object.entries(whereSpec)) {
    const val = resolveScopeValue(expr, req, boundParams);
    if (val === undefined) {
      // If a referenced key is missing on this request, skip pushdown filter rather than filtering by undefined.
      return null;
    }
    if (Array.isArray(val)) {
      const unique = [...new Set(val)];
      if (unique.length === 0) return null;
      resolved[col] = { in: unique };
    } else {
      resolved[col] = val;
    }
  }
  return Object.keys(resolved).length > 0 ? resolved : null;
}

function extractUserRoles(req) {
  const raw = req?.user?.roles;
  if (!raw) return [];
  if (Array.isArray(raw)) return raw.map(String);
  if (typeof raw === 'object') {
    return Object.entries(raw)
      .filter(([, enabled]) => Boolean(enabled))
      .map(([role]) => role);
  }
  return [];
}

/**
 * Create an `httpHandler` for `module.invokeAsync` that automatically routes ABAP Cloud
 * `cl_http_destination_provider=>create_by_cloud_destination( i_name = '<DEST>' )` calls
 * through SAP CAP's `cds.connect.to('<DEST>')` remote service / BTP Destination Service!
 */
function createCapHttpHandler(cds, options = {}) {
  const remoteAllow = Array.isArray(options.remoteServices)
    ? new Set(options.remoteServices.map((s) => String(s).toLowerCase()))
    : null;
  const allowOutbound = options.allowOutbound || [];
  const fetchImpl = options.fetch || globalThis.fetch;

  return async function capHttpHandler(pending) {
    const dest = pending.destination;
    const hasCapService =
      dest &&
      typeof cds?.connect?.to === 'function' &&
      (Boolean(cds?.env?.requires?.[dest]) ||
        (remoteAllow && remoteAllow.has(dest.toLowerCase())));

    if (hasCapService) {
      const remote = await cds.connect.to(dest);
      // Extract relative path+query after `destination://<DEST>` or base URL
      let relPath = pending.url;
      const destPrefix = `destination://${dest}`;
      if (relPath.toLowerCase().startsWith(destPrefix.toLowerCase())) {
        relPath = relPath.slice(destPrefix.length) || '/';
      } else {
        try {
          const parsed = new URL(relPath);
          relPath = `${parsed.pathname}${parsed.search}`;
        } catch {
          // keep as-is
        }
      }
      let data;
      if (pending.body) {
        try {
          data = JSON.parse(pending.body);
        } catch {
          data = pending.body;
        }
      }
      const result = await remote.send({
        method: pending.method,
        path: relPath,
        headers: pending.headers,
        data,
      });
      const bodyStr = typeof result === 'string' ? result : JSON.stringify(result ?? {});
      return {
        status: 200,
        reason: 'OK',
        headers: { 'Content-Type': 'application/json' },
        body: bodyStr,
      };
    }

    // Fallback to allowlisted native fetch for plain URLs
    let hostname = '';
    try {
      hostname = new URL(pending.url).hostname.toLowerCase();
    } catch {
      hostname = '';
    }
    const allowed = allowOutbound.some((a) => {
      const clean = String(a || '').trim().toLowerCase();
      return clean === '*' || clean === hostname || hostname.endsWith(`.${clean}`);
    });
    if (!allowed) {
      throw new AbapRuntimeError({
        exceptionClass: 'CX_WEB_HTTP_CLIENT_ERROR',
        message: `Outbound HTTP call to "${pending.url}" blocked: neither a configured CAP remote service nor in allowOutbound.`,
      });
    }
    const fetchRes = await fetchImpl(pending.url, {
      method: pending.method,
      headers: pending.headers,
      body:
        pending.body && !['GET', 'HEAD'].includes(pending.method.toUpperCase())
          ? pending.body
          : undefined,
    });
    const respHeaders = {};
    if (fetchRes.headers && typeof fetchRes.headers.forEach === 'function') {
      fetchRes.headers.forEach((v, k) => {
        respHeaders[k] = v;
      });
    }
    return {
      status: fetchRes.status,
      reason: fetchRes.statusText || 'OK',
      headers: respHeaders,
      body: await fetchRes.text(),
    };
  };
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
 * Forward non-fatal ABAP warnings, info messages, and committed RAP business events
 * to CAP's `req.warn(...)` / `req.info(...)` without rejecting the request.
 */
function forwardAbapMessagesToCapReq(req, res) {
  if (!req || !res) return;
  const emitWarn = (msg) => {
    if (msg && typeof req.warn === 'function') {
      req.warn(msg);
    }
  };
  const emitInfo = (msg) => {
    if (msg && typeof req.info === 'function') {
      req.info(msg);
    }
  };

  const inspectText = (name, text) => {
    const cleanText = String(text ?? '').trim();
    if (!cleanText) return;
    const normName = String(name || '').trim().toUpperCase();
    if (normName === 'WARN' || normName === 'WARNING') {
      emitWarn(cleanText);
      return;
    }
    if (normName === 'INFO' || normName === 'INFORMATION' || normName === 'SUCCESS') {
      emitInfo(cleanText);
      return;
    }
    const warnMatch =
      /^(?:WARN|WARNING)\s*:\s*(.+)$/i.exec(cleanText) ||
      /^\[(?:WARN|WARNING)\]\s*(.+)$/i.exec(cleanText);
    if (warnMatch) {
      emitWarn(warnMatch[1].trim());
      return;
    }
    const infoMatch =
      /^(?:INFO|INFORMATION)\s*:\s*(.+)$/i.exec(cleanText) ||
      /^\[(?:INFO|INFORMATION)\]\s*(.+)$/i.exec(cleanText);
    if (infoMatch) {
      emitInfo(infoMatch[1].trim());
    }
  };

  if (Array.isArray(res.console?.entries) && res.console.entries.length > 0) {
    for (const entry of res.console.entries) {
      if (entry && entry.kind === 'text') {
        inspectText(entry.name, entry.text);
      }
    }
  } else if (typeof res.plainConsole === 'string' && res.plainConsole.trim()) {
    for (const line of res.plainConsole.split(/\r?\n/)) {
      inspectText('', line);
    }
  }

  if (Array.isArray(res.warnings)) {
    for (const w of res.warnings) {
      emitWarn(typeof w === 'string' ? w : w?.message || w?.text);
    }
  }
  if (Array.isArray(res.infos)) {
    for (const info of res.infos) {
      emitInfo(typeof info === 'string' ? info : info?.message || info?.text);
    }
  }
  if (Array.isArray(res.messages)) {
    for (const m of res.messages) {
      if (!m || typeof m !== 'object') continue;
      const sev = String(m.severity || m.type || '').trim().toLowerCase();
      const msg = m.message || m.text || '';
      if (!msg) continue;
      if (sev === 'w' || sev === 'warn' || sev === 'warning') {
        emitWarn(msg);
      } else if (sev === 'i' || sev === 's' || sev === 'info' || sev === 'information' || sev === 'success') {
        emitInfo(msg);
      }
    }
  }
  if (Array.isArray(res.rapEvents) && res.rapEvents.length > 0) {
    for (const ev of res.rapEvents) {
      if (!ev) continue;
      const count = Array.isArray(ev.payloads) ? ev.payloads.length : 0;
      emitInfo(`RAP event ${ev.entity}~${ev.event} committed (${count} payload(s))`);
    }
  }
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
 * Phase 2 enhancements:
 * - Selective `WHERE` / key-scoped pre-fetching (`'Books[ID=bookId]'`, `{ entity, where, limit }`)
 * - Write-only table skip (`'Orders:write'` OR automatic skip via static WASM `reads` analysis!)
 * - Automatic table discovery when `options.tables` is omitted
 * - Bound action key extraction from `req.params`
 */
function createCapHandler(cds, srv, abapModule, target, options = {}) {
  const explicitSpecs = (options.tables || []).map(parseTableSpec).filter((s) => s.entity);
  const phase = options.phase || 'on';
  const persistDeltas = options.persistDeltas !== false;
  const autoOptimizeReads = options.autoOptimizeReads !== false;
  const log = typeof cds.log === 'function' ? cds.log('abap') : null;

  return async function abapCapHandler(reqOrResults, maybeReq) {
    // CAP `after` handlers receive `(results, req)`; `before`/`on` receive `(req)`.
    const isAfter = phase === 'after';
    const req = isAfter ? maybeReq : reqOrResults;
    const afterResults = isAfter ? reqOrResults : undefined;

    const tx = cds.tx(req);
    const { SELECT } = cds.ql;
    const boundParams = extractBoundParams(req);

    // Static read/write analysis from the compiled ABAP bytecode (supports hot-reload too!)
    const access =
      typeof abapModule.getMethodTableAccess === 'function'
        ? abapModule.getMethodTableAccess(target)
        : null;
    const staticReads = access ? new Set(access.reads.map((r) => r.toUpperCase())) : null;

    // Determine effective table specs: explicit `@abap.tables` OR auto-discovered from static `reads`!
    const specs =
      explicitSpecs.length > 0
        ? explicitSpecs
        : access
          ? access.reads.map((tbl) => ({
              entity: tbl,
              mode: 'read',
              where: null,
              limit: null,
            }))
          : [];

    // 1. Read only required CAP entities (with optional `WHERE` / `LIMIT` pushdown) inside `cds.tx(req)`
    const snapshots = {};
    for (const spec of specs) {
      const entity = resolveCapEntity(srv, spec.entity);
      if (!entity) continue;

      const entityKey = entity.name || spec.entity;
      const abapName = defaultAbapTableName(entityKey);

      // Write-only skip: explicit `:write` OR static analysis confirms ABAP never SELECTs from this table!
      if (
        spec.mode === 'write' ||
        (spec.mode === 'auto' &&
          autoOptimizeReads &&
          staticReads &&
          !staticReads.has(abapName))
      ) {
        snapshots[entityKey] = [];
        continue;
      }

      let query = SELECT.from(entity);
      const whereFilter = resolveWhereFilter(spec.where, req, boundParams);
      if (whereFilter && typeof query.where === 'function') {
        query = query.where(whereFilter);
      }
      if (spec.limit && typeof query.limit === 'function') {
        query = query.limit(spec.limit);
      }
      const rows = await tx.run(query);
      snapshots[entityKey] = Array.isArray(rows) ? rows : [];
    }

    // 2. Map CAP request user/tenant/locale/roles to ABAP RuntimeContext (`cl_abap_context_info` / `sy` / `DCL`)
    const context = {
      uname: req?.user?.id || 'ANONYMOUS',
      mandt: req?.tenant ? String(req.tenant).slice(0, 3) : '100',
      langu: req?.user?.locale ? String(req.user.locale).slice(0, 1).toUpperCase() : 'E',
      sysid: 'CAP',
      roles: extractUserRoles(req),
    };

    const rawData =
      req?.data && typeof req.data === 'object' && !Array.isArray(req.data)
        ? req.data
        : Array.isArray(req?.data)
          ? { items: req.data }
          : {};
    const params = isAfter
      ? { results: afterResults, ...boundParams, ...rawData }
      : { ...boundParams, ...rawData };

    // 3. Execute cached ABAP Cloud method inside fuel-capped WASM VM
    //    (use `invokeAsync` when outbound HTTP or CAP remote services are configured!)
    let res;
    try {
      const effectiveHttpHandler =
        options.httpHandler ||
        (typeof cds?.connect?.to === 'function' &&
        ((Array.isArray(options.remoteServices) && options.remoteServices.length > 0) ||
          (cds?.env?.requires && Object.keys(cds.env.requires).length > 0))
          ? createCapHttpHandler(cds, options)
          : undefined);
      const invokeOpts = {
        tables: snapshots,
        context,
        keyMode: options.keyMode || 'camelCase',
        maxFuel: options.maxFuel,
        allowOutbound: options.allowOutbound,
        destinations: options.destinations,
        httpHandler: effectiveHttpHandler,
      };
      const useAsync =
        typeof abapModule.invokeAsync === 'function' &&
        (effectiveHttpHandler ||
          (Array.isArray(options.allowOutbound) && options.allowOutbound.length > 0));
      res = useAsync
        ? await abapModule.invokeAsync(target, params, invokeOpts)
        : abapModule.invoke(target, params, invokeOpts);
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

    forwardAbapMessagesToCapReq(req, res);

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
  for (const [, entDef] of Object.entries(srv.entities || {})) {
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
  const hasExplicitDir = Boolean(options.dir);
  const abapDir = options.dir || srvDef['@abap.dir'] || abapEnv.dir || 'srv/abap';
  const resolvedDir = path.isAbsolute(abapDir)
    ? abapDir
    : path.resolve(cds.root || process.cwd(), abapDir);

  const tables = csnEntitiesToAbapTables(srv.entities);
  const enableWatch = Boolean(options.watch ?? srvDef['@abap.watch'] ?? abapEnv.watch);
  const compileOpts = {
    dir: options.files && !hasExplicitDir ? undefined : resolvedDir,
    files: options.files,
    tables,
    maxFuel: options.maxFuel ?? abapEnv.maxFuel ?? 250_000,
    seedDmo: options.seedDmo ?? abapEnv.seedDmo ?? false,
    debounceMs: options.debounceMs,
    onReload: options.onReload,
    onError: options.onError,
  };
  const abapModule =
    options.module ||
    (enableWatch ? watchAbapWorkspace(compileOpts) : compileAbapWorkspace(compileOpts));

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
  if (Array.isArray(raw)) return raw;
  return [raw];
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
  createCapHttpHandler,
  extractBoundParams,
  forwardAbapMessagesToCapReq,
  parseTableSpec,
  registerCapPlugin,
  resolveCapEntity,
  wireCapService,
};
