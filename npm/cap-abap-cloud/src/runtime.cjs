'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function loadWasmBindings() {
  try {
    return require('@sap-tutorials/abap-cloud-wasm');
  } catch {
    return require(path.resolve(__dirname, '../../abap-cloud-wasm/index.cjs'));
  }
}

const wasm = loadWasmBindings();

const ABAP_EXTENSIONS = new Set([
  '.abap',
  '.acds',
  '.asddls',
  '.ddls',
  '.asbdef',
  '.bdef',
  '.asddlx',
  '.asdcls',
  '.assrvd',
  '.srvdsrv',
]);

const AFF_JSON_SUFFIXES = ['.dtel.json', '.doma.json', '.msag.json', '.srvb.json'];

function isAbapSourceFileName(fileName) {
  const low = String(fileName || '').toLowerCase();
  if (ABAP_EXTENSIONS.has(path.extname(low))) return true;
  return AFF_JSON_SUFFIXES.some((sfx) => low.endsWith(sfx));
}

class AbapCompileError extends Error {
  constructor(message, diagnostics = []) {
    super(message);
    this.name = 'AbapCompileError';
    this.diagnostics = diagnostics;
  }
}

class AbapRuntimeError extends Error {
  constructor(runtimeError, extras = {}) {
    super(runtimeError?.message || 'ABAP Cloud runtime error');
    this.name = 'AbapRuntimeError';
    this.exceptionClass = runtimeError?.exceptionClass || 'CX_ROOT';
    this.loc = runtimeError?.loc || null;
    this.stackTrace = runtimeError?.stackTrace || [];
    this.fuelUsed = extras.fuelUsed ?? 0;
    this.plainConsole = extras.plainConsole ?? '';
    this.status = mapAbapExceptionToHttpStatus(this.exceptionClass);
  }
}

function mapAbapExceptionToHttpStatus(exceptionClass = '') {
  const up = String(exceptionClass).toUpperCase();
  if (up.includes('NOT_FOUND') || up === 'CX_SY_ITAB_LINE_NOT_FOUND') return 404;
  if (up.includes('AUTH') || up.includes('FORBIDDEN')) return 403;
  if (up.includes('CONFLICT') || up.includes('DUPLICATE')) return 409;
  if (up.includes('FUEL_LIMIT') || up.includes('HEAP_LIMIT')) return 503;
  if (up.startsWith('CX_ABAP_HTTP_')) return 500;
  return 400;
}

function currentUtcAbapTimestamp(now = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  const datum =
    String(now.getUTCFullYear()) +
    pad(now.getUTCMonth() + 1) +
    pad(now.getUTCDate());
  const uzeit =
    pad(now.getUTCHours()) +
    pad(now.getUTCMinutes()) +
    pad(now.getUTCSeconds());
  return { datum, uzeit };
}

function randomUuidSeed() {
  // 48-bit unsigned integer fits safely in IEEE-754 number & Rust u64
  const seed = crypto.randomBytes(6).readUIntBE(0, 6);
  return seed === 0 ? 1 : seed;
}

function parseTarget(classOrTarget, maybeMethod) {
  if (typeof maybeMethod === 'string' && maybeMethod.length > 0) {
    return { className: classOrTarget, methodName: maybeMethod };
  }
  const str = String(classOrTarget || '').trim();
  const sep = str.includes('=>') ? '=>' : str.includes('->') ? '->' : '.';
  const idx = str.indexOf(sep);
  if (idx <= 0 || idx === str.length - sep.length) {
    throw new Error(
      `Invalid ABAP target "${str}". Expected "zcl_class=>method" or separate (className, methodName).`,
    );
  }
  return {
    className: str.slice(0, idx).trim(),
    methodName: str.slice(idx + sep.length).trim(),
  };
}

/**
 * Recursively load ABAP Cloud / CDS / BDEF files from a directory.
 * @param {string} dirPath
 * @returns {Array<{ name: string, content: string }>}
 */
function loadAbapDirectory(dirPath) {
  if (!fs.existsSync(dirPath)) {
    return [];
  }
  const out = [];
  const walk = (cur) => {
    const entries = fs.readdirSync(cur, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile()) {
        if (isAbapSourceFileName(ent.name)) {
          out.push({
            name: path.relative(dirPath, full).replace(/\\/g, '/'),
            content: fs.readFileSync(full, 'utf8'),
          });
        }
      }
    }
  };
  walk(dirPath);
  return out;
}

function buildContext(userContext = {}, defaultSeedDmo = false) {
  const { datum, uzeit } = currentUtcAbapTimestamp();
  return {
    uname: userContext.uname ?? 'NODE_USER',
    mandt: userContext.mandt ?? '100',
    datum: userContext.datum ?? datum,
    uzeit: userContext.uzeit ?? uzeit,
    langu: userContext.langu ?? 'E',
    sysid: userContext.sysid ?? 'CAP',
    systemUrl: userContext.systemUrl ?? undefined,
    uuidSeed: userContext.uuidSeed ?? randomUuidSeed(),
    seedDmo: userContext.seedDmo ?? defaultSeedDmo,
    roles: Array.isArray(userContext.roles) ? userContext.roles.map(String) : [],
    destinations: userContext.destinations || {},
    outboundResponses: userContext.outboundResponses || {},
    allowAsyncHttpReplay: Boolean(userContext.allowAsyncHttpReplay),
  };
}

function isUrlHostAllowed(urlStr, allowOutbound) {
  if (!Array.isArray(allowOutbound) || allowOutbound.length === 0) {
    return false;
  }
  let hostname;
  try {
    hostname = new URL(urlStr).hostname.toLowerCase();
  } catch {
    return false;
  }
  return allowOutbound.some((entry) => {
    const a = String(entry || '').trim().toLowerCase();
    return a === '*' || a === hostname || hostname.endsWith(`.${a}`);
  });
}

class CompiledAbapModule {
  constructor(meta, defaults) {
    this.programId = meta.programId;
    this.classes = meta.classes || [];
    this.httpHandlers = meta.httpHandlers || [];
    this.services = meta.services || [];
    this.tables = meta.tables || [];
    this.diagnostics = meta.diagnostics || [];
    this._defaults = defaults;
    this._disposed = false;
  }

  _assertAlive() {
    if (this._disposed) {
      throw new Error(`CompiledAbapModule (programId=${this.programId}) has been disposed.`);
    }
  }

  /**
   * Invoke an ABAP Cloud static or instance method.
   * Accepts either `invoke('zcl_foo=>bar', params, opts)` or `invoke('zcl_foo', 'bar', params, opts)`.
   */
  invoke(classOrTarget, methodOrParams, paramsOrOpts, maybeOpts) {
    this._assertAlive();

    let className;
    let methodName;
    let params;
    let opts;

    if (typeof methodOrParams === 'string') {
      ({ className, methodName } = parseTarget(classOrTarget, methodOrParams));
      params = paramsOrOpts || {};
      opts = maybeOpts || {};
    } else {
      ({ className, methodName } = parseTarget(classOrTarget));
      params = methodOrParams || {};
      opts = paramsOrOpts || {};
    }

    const req = {
      programId: this.programId,
      className,
      methodName,
      params,
      tables: opts.tables || {},
      context: buildContext(opts.context, this._defaults.seedDmo),
      keyMode: opts.keyMode || 'camelCase',
      maxFuel: opts.maxFuel ?? this._defaults.maxFuel,
      maxHeapObjects: opts.maxHeapObjects ?? this._defaults.maxHeapObjects,
    };

    const raw = JSON.parse(wasm.invokeScriptJson(JSON.stringify(req)));
    if (!raw.result) {
      throw new Error(raw.error || 'ABAP invokeScriptJson failed without result');
    }

    const res = raw.result;
    if (Array.isArray(raw.rapEvents)) {
      res.rapEvents = raw.rapEvents;
    }
    if (!res.ok && !res.pendingHttpRequest && opts.throwOnError !== false) {
      throw new AbapRuntimeError(res.runtimeError, {
        fuelUsed: res.fuelUsed,
        plainConsole: res.plainConsole,
      });
    }
    return res;
  }

  /**
   * Async invocation supporting live ABAP Cloud outbound HTTP calls
   * (`CL_HTTP_DESTINATION_PROVIDER` + `CL_WEB_HTTP_CLIENT_MANAGER` + `IF_WEB_HTTP_CLIENT`)
   * using Node.js native `fetch` (or a custom `opts.httpHandler` such as CAP `cds.connect.to`)
   * via non-blocking deterministic effect replay!
   */
  async invokeAsync(classOrTarget, methodOrParams, paramsOrOpts, maybeOpts) {
    this._assertAlive();

    let className;
    let methodName;
    let params;
    let opts;
    if (typeof methodOrParams === 'string') {
      ({ className, methodName } = parseTarget(classOrTarget, methodOrParams));
      params = paramsOrOpts || {};
      opts = maybeOpts || {};
    } else {
      ({ className, methodName } = parseTarget(classOrTarget));
      params = methodOrParams || {};
      opts = paramsOrOpts || {};
    }

    const maxCalls = opts.maxOutboundCalls ?? 8;
    const outboundResponses = {
      ...(opts.context?.outboundResponses || {}),
      ...(opts.outboundResponses || {}),
    };
    const destinations = {
      ...(opts.context?.destinations || {}),
      ...(opts.destinations || {}),
    };
    const allowOutbound = opts.allowOutbound || [];
    const fetchImpl = opts.fetch || globalThis.fetch;

    // Pin deterministic timestamp & UUID seed across replay passes so replayed execution is identical.
    const pinnedContext = buildContext(
      {
        ...(opts.context || {}),
        destinations,
        outboundResponses,
        allowAsyncHttpReplay: true,
      },
      this._defaults.seedDmo,
    );

    for (let step = 0; step <= maxCalls; step++) {
      const res = this.invoke(className, methodName, params, {
        ...opts,
        context: {
          ...pinnedContext,
          outboundResponses,
        },
        throwOnError: opts.throwOnError,
      });

      if (!res.pendingHttpRequest) {
        return res;
      }

      if (step >= maxCalls) {
        throw new AbapRuntimeError(
          {
            exceptionClass: 'CX_WEB_HTTP_CLIENT_ERROR',
            message: `Exceeded maximum outbound HTTP call ceiling (${maxCalls}) in invokeAsync.`,
          },
          { fuelUsed: res.fuelUsed, plainConsole: res.plainConsole },
        );
      }

      const pending = res.pendingHttpRequest;
      let outResp;

      if (typeof opts.httpHandler === 'function') {
        outResp = await opts.httpHandler(pending);
      } else {
        if (!isUrlHostAllowed(pending.url, allowOutbound)) {
          throw new AbapRuntimeError(
            {
              exceptionClass: 'CX_WEB_HTTP_CLIENT_ERROR',
              message: `Outbound HTTP request to "${pending.url}" blocked: host is not in allowOutbound.`,
            },
            { fuelUsed: res.fuelUsed, plainConsole: res.plainConsole },
          );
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
        outResp = {
          status: fetchRes.status,
          reason: fetchRes.statusText || 'OK',
          headers: respHeaders,
          body: await fetchRes.text(),
        };
      }

      const cacheKey = `${String(pending.method).toUpperCase()} ${pending.url}`;
      outboundResponses[cacheKey] = {
        status: outResp.status ?? 200,
        reason: outResp.reason || 'OK',
        headers: outResp.headers || {},
        body: outResp.body ?? '',
      };
    }
  }

  /**
   * Compile `TableDelta` batches into dialect-native parameterized SQL
   * (`sqlite` INSERT OR REPLACE, `postgres` ON CONFLICT DO UPDATE, `hana` UPSERT ... WITH PRIMARY KEY).
   */
  compileDeltaSql(deltas, opts = {}) {
    this._assertAlive();
    const resp = JSON.parse(
      wasm.compileDeltaSqlJson(
        JSON.stringify({
          programId: this.programId,
          deltas: Array.isArray(deltas) ? deltas : [deltas],
          dialect: opts.dialect || 'sqlite',
        }),
      ),
    );
    if (!resp.ok) {
      throw new Error(resp.error || 'Failed to compile TableDelta SQL');
    }
    return resp.statements || [];
  }

  /**
   * Dispatch an HTTP request to an `IF_HTTP_SERVICE_EXTENSION` ABAP Cloud class.
   */
  handleHttp(request, opts = {}) {
    this._assertAlive();
    const req = {
      programId: this.programId,
      className: opts.className || undefined,
      request: {
        method: request.method || 'GET',
        path: request.path || '/',
        query: request.query || {},
        headers: request.headers || {},
        body: request.body ?? '',
      },
      tables: opts.tables || {},
      context: buildContext(opts.context, this._defaults.seedDmo),
      keyMode: opts.keyMode || 'camelCase',
      maxFuel: opts.maxFuel ?? this._defaults.maxFuel,
      maxHeapObjects: opts.maxHeapObjects ?? this._defaults.maxHeapObjects,
    };

    const raw = JSON.parse(wasm.handleHttpJson(JSON.stringify(req)));
    if (!raw.result) {
      throw new Error(raw.error || 'ABAP handleHttpJson failed without result');
    }
    if (Array.isArray(raw.rapEvents)) {
      raw.result.rapEvents = raw.rapEvents;
    }
    return raw.result;
  }

  /**
   * Dispatch an OData V4 request against a compiled CDS `DEFINE SERVICE` (`SRVD`)
   * with automatic CDS `DCL` row-level authorization and Managed RAP CRUD/Action execution.
   */
  handleOdata(request, opts = {}) {
    this._assertAlive();
    const req = {
      programId: this.programId,
      serviceName: opts.serviceName || undefined,
      request: {
        method: request.method || 'GET',
        path: request.path || '/',
        query: request.query || {},
        headers: request.headers || {},
        body: request.body ?? '',
      },
      tables: opts.tables || {},
      context: buildContext(opts.context, this._defaults.seedDmo),
      keyMode: opts.keyMode || 'camelCase',
      maxFuel: opts.maxFuel ?? this._defaults.maxFuel,
      maxHeapObjects: opts.maxHeapObjects ?? this._defaults.maxHeapObjects,
    };

    const raw = JSON.parse(wasm.handleOdataJson(JSON.stringify(req)));
    if (!raw.result) {
      throw new Error(raw.error || 'ABAP handleOdataJson failed without result');
    }
    if (Array.isArray(raw.rapEvents)) {
      raw.result.rapEvents = raw.rapEvents;
    }
    return raw.result;
  }

  /**
   * Mount a CDS `DEFINE SERVICE` (`SRVD`) OData V4 endpoint directly on Express or CAP `cds.app`.
   */
  odataMiddleware(opts = {}) {
    return (req, res, next) => {
      try {
        const body =
          typeof req.body === 'string'
            ? req.body
            : req.body && Object.keys(req.body).length > 0
              ? JSON.stringify(req.body)
              : '';
        const query = {};
        if (req.query) {
          for (const [k, v] of Object.entries(req.query)) {
            query[k] = Array.isArray(v) ? String(v[0]) : String(v ?? '');
          }
        }
        const headers = {};
        if (req.headers) {
          for (const [k, v] of Object.entries(req.headers)) {
            headers[k] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
          }
        }
        const roles = [...(opts.context?.roles || [])];
        if (req.user?.roles && typeof req.user.roles === 'object') {
          for (const [rk, rv] of Object.entries(req.user.roles)) {
            if (rv) roles.push(rk);
          }
        }
        if (headers['x-roles']) {
          for (const part of headers['x-roles'].split(';')) {
            const t = part.trim();
            if (t) roles.push(t);
          }
        }
        const out = this.handleOdata(
          {
            method: req.method,
            path: req.path || req.url,
            query,
            headers,
            body,
          },
          {
            ...opts,
            context: {
              ...(opts.context || {}),
              uname: req.user?.id || headers['x-user'] || opts.context?.uname,
              mandt: req.tenant || headers['x-tenant'] || opts.context?.mandt,
              roles,
            },
          },
        );
        res.status(out.response.status);
        for (const [hk, hv] of Object.entries(out.response.headers || {})) {
          res.setHeader(hk, hv);
        }
        res.send(out.response.body);
      } catch (err) {
        if (typeof next === 'function') next(err);
        else throw err;
      }
    };
  }

  /**
   * Mount an ABAP `IF_HTTP_SERVICE_EXTENSION` class directly on Express / CAP `cds.app`.
   */
  expressMiddleware(opts = {}) {
    return (req, res, next) => {
      try {
        const body =
          typeof req.body === 'string'
            ? req.body
            : req.body && Object.keys(req.body).length > 0
              ? JSON.stringify(req.body)
              : '';
        const query = {};
        if (req.query) {
          for (const [k, v] of Object.entries(req.query)) {
            query[k] = Array.isArray(v) ? String(v[0]) : String(v ?? '');
          }
        }
        const headers = {};
        if (req.headers) {
          for (const [k, v] of Object.entries(req.headers)) {
            headers[k] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
          }
        }
        const out = this.handleHttp(
          {
            method: req.method,
            path: req.path || req.url,
            query,
            headers,
            body,
          },
          {
            ...opts,
            context: {
              ...(opts.context || {}),
              uname: req.user?.id || headers['x-user'] || undefined,
              mandt: req.tenant || headers['x-tenant'] || undefined,
            },
          },
        );
        res.status(out.response.status);
        for (const [hk, hv] of Object.entries(out.response.headers || {})) {
          res.setHeader(hk, hv);
        }
        res.send(out.response.body);
      } catch (err) {
        if (typeof next === 'function') next(err);
        else throw err;
      }
    };
  }

  /**
   * Look up static database table read/write metadata for a compiled method.
   * @returns {{ reads: string[], writes: string[] } | null}
   */
  getMethodTableAccess(classOrTarget, maybeMethod) {
    const { className, methodName } = parseTarget(classOrTarget, maybeMethod);
    const clsUp = className.toUpperCase();
    const methUp = methodName.toUpperCase();
    const cls = this.classes.find((c) => c.name.toUpperCase() === clsUp);
    if (!cls) return null;
    const meth = (cls.methods || []).find((m) => m.name.toUpperCase() === methUp);
    if (!meth) return null;
    return {
      reads: Array.isArray(meth.reads) ? [...meth.reads] : [],
      writes: Array.isArray(meth.writes) ? [...meth.writes] : [],
    };
  }

  /**
   * Compile a workspace ABAP CDS View Entity into parameterized SQL (`sqlite` | `postgres` | `hana`).
   */
  compileSql(entityName, opts = {}) {
    this._assertAlive();
    const resp = JSON.parse(
      wasm.compileSqlJson(
        JSON.stringify({
          programId: this.programId,
          entityName,
          dialect: opts.dialect || 'sqlite',
          params: opts.params || {},
        }),
      ),
    );
    if (!resp.ok) {
      throw new Error(resp.error || `Failed to compile SQL for entity "${entityName}"`);
    }
    return resp.compiled;
  }

  dispose() {
    if (!this._disposed) {
      wasm.disposeProgramJson(JSON.stringify({ programId: this.programId }));
      this._disposed = true;
    }
  }
}

/**
 * Dev-mode hot-reloading wrapper around `compileAbapWorkspace` for `cds watch`.
 * Watches `options.dir` for `.abap` / CDS edits, compiles a fresh `programId`,
 * swaps atomically, and disposes the previous bytecode program.
 */
function watchAbapWorkspace(options = {}) {
  let current = compileAbapWorkspace(options);
  let watcher = null;
  let timer = null;
  const debounceMs = options.debounceMs ?? 120;

  const reload = () => {
    const next = compileAbapWorkspace(options);
    const prev = current;
    current = next;
    prev.dispose();
    if (typeof options.onReload === 'function') {
      options.onReload(current);
    }
    return current;
  };

  if (options.dir && fs.existsSync(options.dir)) {
    watcher = fs.watch(options.dir, { recursive: true }, (_event, filename) => {
      if (filename && !isAbapSourceFileName(filename)) {
        return;
      }
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        try {
          reload();
        } catch (err) {
          if (typeof options.onError === 'function') {
            options.onError(err);
          }
        }
      }, debounceMs);
      if (typeof timer.unref === 'function') timer.unref();
    });
    if (typeof watcher.unref === 'function') watcher.unref();
  }

  return {
    get programId() {
      return current.programId;
    },
    get classes() {
      return current.classes;
    },
    get httpHandlers() {
      return current.httpHandlers;
    },
    get services() {
      return current.services;
    },
    get tables() {
      return current.tables;
    },
    get diagnostics() {
      return current.diagnostics;
    },
    invoke(...args) {
      return current.invoke(...args);
    },
    invokeAsync(...args) {
      return current.invokeAsync(...args);
    },
    handleHttp(...args) {
      return current.handleHttp(...args);
    },
    handleOdata(...args) {
      return current.handleOdata(...args);
    },
    getMethodTableAccess(...args) {
      return current.getMethodTableAccess(...args);
    },
    compileSql(...args) {
      return current.compileSql(...args);
    },
    compileDeltaSql(...args) {
      return current.compileDeltaSql(...args);
    },
    expressMiddleware(opts) {
      return (req, res, next) => current.expressMiddleware(opts)(req, res, next);
    },
    odataMiddleware(opts) {
      return (req, res, next) => current.odataMiddleware(opts)(req, res, next);
    },
    reload,
    dispose() {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (watcher) {
        watcher.close();
        watcher = null;
      }
      current.dispose();
    },
  };
}

/**
 * Compile ABAP Cloud sources + optional external table schemas once into a reusable WASM module.
 * When both `options.files` and `options.dir` are provided, files are merged by normalized name
 * so disk edits in `options.dir` override any identically named initial entry without duplicates.
 */
function compileAbapWorkspace(options = {}) {
  const byName = new Map();
  for (const f of options.files || []) {
    if (!f || !f.name) continue;
    const key = String(f.name).replace(/\\/g, '/').toLowerCase();
    byName.set(key, { name: String(f.name).replace(/\\/g, '/'), content: String(f.content ?? '') });
  }
  if (options.dir) {
    for (const f of loadAbapDirectory(options.dir)) {
      const key = String(f.name).replace(/\\/g, '/').toLowerCase();
      byName.set(key, f);
    }
  }
  const files = [...byName.values()];
  if (files.length === 0) {
    throw new AbapCompileError('No ABAP Cloud source files provided.');
  }

  const extraTables = options.tables || options.extraTables || [];
  const resp = JSON.parse(
    wasm.compileScriptWorkspaceJson(JSON.stringify({ files, extraTables })),
  );

  if (!resp.ok || !resp.programId) {
    const summary = (resp.diagnostics || [])
      .map((d) => `${d.loc?.file}:${d.loc?.line}:${d.loc?.column} [${d.code}] ${d.message}`)
      .join('\n');
    throw new AbapCompileError(
      resp.error || `ABAP Cloud compilation failed:\n${summary}`,
      resp.diagnostics || [],
    );
  }

  return new CompiledAbapModule(resp, {
    maxFuel: options.maxFuel ?? 250_000,
    maxHeapObjects: options.maxHeapObjects ?? 50_000,
    seedDmo: options.seedDmo ?? false,
  });
}

module.exports = {
  AbapCompileError,
  AbapRuntimeError,
  CompiledAbapModule,
  compileAbapWorkspace,
  loadAbapDirectory,
  mapAbapExceptionToHttpStatus,
  parseTarget,
  wasm,
  watchAbapWorkspace,
};
