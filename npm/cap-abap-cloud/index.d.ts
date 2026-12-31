export interface SourceFileInput {
  name: string;
  content: string;
}

export interface ExternalColumnDef {
  name: string;
  externalName?: string;
  type:
    | 'string'
    | 'int4'
    | 'int8'
    | 'float'
    | 'bool'
    | 'date'
    | 'time'
    | 'utclong'
    | 'char'
    | 'numc'
    | 'packed'
    | 'uuid'
    | 'xstring';
  length?: number;
  decimals?: number;
  key?: boolean;
  localized?: boolean;
}

export interface ExternalTableDef {
  name: string;
  externalName?: string;
  keyFields?: string[];
  columns: ExternalColumnDef[];
}

export interface OutboundHttpRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string;
  destination?: string;
}

export interface OutboundHttpResponse {
  status: number;
  reason?: string;
  headers?: Record<string, string>;
  body: string;
}

export interface RuntimeContext {
  uname?: string;
  mandt?: string;
  datum?: string;
  uzeit?: string;
  langu?: string;
  sysid?: string;
  systemUrl?: string;
  uuidSeed?: number;
  seedDmo?: boolean;
  roles?: string[];
  destinations?: Record<string, string>;
  outboundResponses?: Record<string, OutboundHttpResponse>;
  allowAsyncHttpReplay?: boolean;
}

export interface TableDelta {
  table: string;
  externalName?: string;
  inserted: Array<Record<string, unknown>>;
  updated: Array<Record<string, unknown>>;
  deleted: Array<Record<string, unknown>>;
}

export interface RapRaisedEvent {
  entity: string;
  event: string;
  payloads: Array<Record<string, unknown>>;
  committed: boolean;
}

export interface ScriptInvokeResult {
  ok: boolean;
  returning?: unknown;
  exporting?: Record<string, unknown>;
  changing?: Record<string, unknown>;
  tableDeltas?: TableDelta[];
  rapEvents?: RapRaisedEvent[];
  console?: {
    entries: Array<{
      kind: 'text' | 'struct' | 'table';
      name?: string;
      text?: string;
      fields?: Array<[string, string]>;
      columns?: string[];
      rows?: string[][];
    }>;
  };
  plainConsole: string;
  fuelUsed: number;
  runtimeError?: {
    exceptionClass: string;
    message: string;
    loc: { file: string; line: number; column: number };
    stackTrace: Array<{ className: string; methodName: string }>;
  };
}

export interface HttpRequestData {
  method?: string;
  path?: string;
  query?: Record<string, string>;
  headers?: Record<string, string>;
  body?: string;
}

export interface HttpInvokeResult {
  ok: boolean;
  response: {
    status: number;
    reason: string;
    headers: Record<string, string>;
    body: string;
  };
  tableDeltas?: TableDelta[];
  rapEvents?: RapRaisedEvent[];
  plainConsole: string;
  fuelUsed: number;
}

export interface CompileOptions {
  files?: SourceFileInput[];
  dir?: string;
  tables?: ExternalTableDef[];
  maxFuel?: number;
  maxHeapObjects?: number;
  seedDmo?: boolean;
}

export interface InvokeOptions {
  tables?: Record<string, Array<Record<string, unknown>>>;
  context?: RuntimeContext;
  keyMode?: 'camelCase' | 'lower' | 'upper';
  maxFuel?: number;
  maxHeapObjects?: number;
  throwOnError?: boolean;
}

export class AbapCompileError extends Error {
  diagnostics: unknown[];
}

export class AbapRuntimeError extends Error {
  exceptionClass: string;
  status: number;
  fuelUsed: number;
  plainConsole: string;
}

export interface MethodTableAccess {
  reads: string[];
  writes: string[];
}

export interface CompiledSql {
  dialect: 'sqlite' | 'postgres' | 'hana';
  sql: string;
  params: Array<{ kind: string; value?: unknown }>;
}

export interface TableSpec {
  entity: string;
  mode?: 'auto' | 'read' | 'write' | 'readwrite';
  where?: Record<string, unknown> | null;
  limit?: number | null;
}

export interface ODataServiceInfo {
  name: string;
  displayName: string;
  label?: string;
  basePath: string;
  entities: Array<{
    alias: string;
    entityName: string;
    keys: string[];
    actions: string[];
    hasBdef: boolean;
    hasDcl: boolean;
  }>;
}

export interface InvokeAsyncOptions extends InvokeOptions {
  allowOutbound?: string[];
  destinations?: Record<string, string>;
  outboundResponses?: Record<string, OutboundHttpResponse>;
  maxOutboundCalls?: number;
  fetch?: typeof globalThis.fetch;
  httpHandler?: (req: OutboundHttpRequest) => Promise<OutboundHttpResponse> | OutboundHttpResponse;
}

export class CompiledAbapModule {
  programId: number;
  classes: Array<{
    name: string;
    interfaces: string[];
    methods: Array<{
      name: string;
      isStatic: boolean;
      params: string[];
      reads: string[];
      writes: string[];
    }>;
  }>;
  httpHandlers: string[];
  services: ODataServiceInfo[];
  tables: string[];
  diagnostics: unknown[];

  invoke(
    target: string,
    params?: Record<string, unknown>,
    opts?: InvokeOptions,
  ): ScriptInvokeResult;
  invoke(
    className: string,
    methodName: string,
    params?: Record<string, unknown>,
    opts?: InvokeOptions,
  ): ScriptInvokeResult;

  invokeAsync(
    target: string,
    params?: Record<string, unknown>,
    opts?: InvokeAsyncOptions,
  ): Promise<ScriptInvokeResult>;
  invokeAsync(
    className: string,
    methodName: string,
    params?: Record<string, unknown>,
    opts?: InvokeAsyncOptions,
  ): Promise<ScriptInvokeResult>;

  handleHttp(
    request: HttpRequestData,
    opts?: InvokeOptions & { className?: string },
  ): HttpInvokeResult;

  handleOdata(
    request: HttpRequestData,
    opts?: InvokeOptions & { serviceName?: string },
  ): HttpInvokeResult;

  getMethodTableAccess(
    classOrTarget: string,
    methodName?: string,
  ): MethodTableAccess | null;

  compileSql(
    entityName: string,
    opts?: { dialect?: 'sqlite' | 'postgres' | 'hana'; params?: Record<string, string> },
  ): CompiledSql;

  compileDeltaSql(
    deltas: TableDelta | TableDelta[],
    opts?: { dialect?: 'sqlite' | 'postgres' | 'hana' },
  ): CompiledSql[];

  expressMiddleware(
    opts?: InvokeOptions & { className?: string },
  ): (req: any, res: any, next?: any) => void;

  odataMiddleware(
    opts?: InvokeOptions & { serviceName?: string },
  ): (req: any, res: any, next?: any) => void;

  dispose(): void;
}

export interface WatchOptions extends CompileOptions {
  debounceMs?: number;
  onReload?: (mod: CompiledAbapModule) => void;
  onError?: (err: Error) => void;
}

export interface LiveAbapModule extends CompiledAbapModule {
  reload(): CompiledAbapModule;
}

export interface WireCapServiceOptions extends CompileOptions {
  module?: CompiledAbapModule;
  watch?: boolean;
  debounceMs?: number;
  onReload?: (mod: CompiledAbapModule) => void;
  onError?: (err: Error) => void;
}

export const wasm: Record<string, unknown>;
export function compileAbapWorkspace(options: CompileOptions): CompiledAbapModule;
export function watchAbapWorkspace(options: WatchOptions): LiveAbapModule;
export function parseTarget(
  classOrTarget: string,
  maybeMethod?: string,
): { className: string; methodName: string };
export function mapAbapExceptionToHttpStatus(exceptionClass?: string): number;
export function parseTableSpec(entry: string | TableSpec): TableSpec;
export function loadAbapDirectory(dirPath: string): SourceFileInput[];
export function toAbapIdentifier(name: string): string;
export function defaultAbapTableName(entityName: string): string;
export function csnEntityToAbapTable(
  entityName: string,
  entityDef: any,
  options?: { abapName?: string; definitions?: Record<string, any> },
): ExternalTableDef;
export function csnEntitiesToAbapTables(
  entityMap: Record<string, any>,
  onlyNames?: string[],
): ExternalTableDef[];
export function resolveCapEntity(srv: any, name: string): any | null;
export function extractBoundParams(req: any): Record<string, unknown>;
export function forwardAbapMessagesToCapReq(req: any, res: any): void;
export function applyTableDeltasToCapTx(
  cds: any,
  srv: any,
  tx: any,
  tableDeltas: TableDelta[],
): Promise<void>;
export function createCapHttpHandler(
  cds: any,
  options?: {
    remoteServices?: string[];
    allowOutbound?: string[];
    fetch?: typeof globalThis.fetch;
  },
): (req: OutboundHttpRequest) => Promise<OutboundHttpResponse>;
export function createCapHandler(
  cds: any,
  srv: any,
  abapModule: CompiledAbapModule,
  target: string,
  options?: {
    tables?: Array<string | TableSpec>;
    phase?: 'on' | 'before' | 'after';
    persistDeltas?: boolean;
    autoOptimizeReads?: boolean;
    keyMode?: 'camelCase' | 'lower' | 'upper';
    maxFuel?: number;
    allowOutbound?: string[];
    destinations?: Record<string, string>;
    remoteServices?: string[];
    httpHandler?: (req: OutboundHttpRequest) => Promise<OutboundHttpResponse> | OutboundHttpResponse;
  },
): (...args: any[]) => Promise<any>;
export function wireCapService(
  cds: any,
  srv: any,
  options?: WireCapServiceOptions,
): { module: CompiledAbapModule | LiveAbapModule; bindings: any[] } | null;
export function registerCapPlugin(cds: any): any[];
